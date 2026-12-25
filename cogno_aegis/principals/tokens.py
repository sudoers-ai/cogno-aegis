"""
cogno_aegis.principals.tokens — who a signed token says is calling.

:class:`TokenVerifier` checks a JWT signed with a secret the host shares with whatever mints it, and
returns a :class:`Principal`. It refuses what it cannot check: a token without an expiry, without a
subject, signed any other way, or meant for another audience. Its answer to a bad token is an
exception, so there is no value a caller could mistake for a pass.

A signature proves what the login WAS when the token was minted. What it is now is
:mod:`cogno_aegis.principals.login`. Needs the ``jwt`` extra.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, ClassVar, Mapping, Optional, Sequence, Tuple

from cogno_aegis.errors import MissingExtraError
from cogno_aegis.hmac_auth import is_blank_secret
from cogno_aegis.principals.errors import TokenRefused

logger = logging.getLogger(__name__)

#: :attr:`Principal.credential` of a caller with a signed token of its own.
CREDENTIAL_JWT = "jwt"
#: :attr:`Principal.credential` of whoever holds the service's own key, which is no login.
CREDENTIAL_MASTER_KEY = "master_key"

#: The shared-secret algorithms. A verifier that holds a secret accepts no other family: a public
#: key is not a secret, and a list that mixes both lets one be used as the other.
#: With each, the bytes its secret must have: as many as the hash (RFC 7518 §3.2).
HMAC_ALGORITHMS: Mapping[str, int] = {"HS256": 32, "HS384": 48, "HS512": 64}
#: A longer token is refused unread.
MAX_TOKEN_CHARS = 8192


@dataclass(frozen=True)
class Principal:
    """Who is making a call.

    * ``actor`` — the id to write in an audit line;
    * ``is_global_admin`` — manages every company. Read as ``is True`` everywhere;
    * ``tenant_id`` — the one company of a principal that is not global;
    * ``role`` — the role claim as the token carries it, not normalised; ``None`` when it has none;
    * ``credential`` — what it was authenticated by (:data:`CREDENTIAL_JWT`,
      :data:`CREDENTIAL_MASTER_KEY`, or the name of a call door);
    * ``pw`` — the mark of the password the login had when the token was minted;
    * ``grant`` — for a per-call credential, what it was minted for.
    """

    actor: str
    is_global_admin: bool
    tenant_id: Optional[str] = None
    role: Optional[str] = None
    credential: str = ""
    pw: Optional[str] = field(default=None, repr=False)
    grant: Any = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class LoginClaims:
    """The facts of a login that a token must still agree with: what a guard authorises on, and
    ``pw``, the mark of the password, so that a changed one ends the sessions opened under the old.

    Built from the token and from the login's row, and compared field by field. Equality and
    nothing else: a token that claims LESS than the row is as out of date as one that claims more."""

    role: Optional[str]
    tenant_id: Optional[str]
    is_global_admin: bool
    pw: Optional[str] = field(default=None, repr=False)

    #: The field names, in order: the closed set :meth:`stale_fields` answers with.
    FIELDS: ClassVar[Tuple[str, ...]] = ("role", "tenant_id", "is_global_admin", "pw")

    @classmethod
    def of_principal(cls, principal: Any) -> "LoginClaims":
        """What the token behind ``principal`` says the login is."""
        return cls(role=getattr(principal, "role", None),
                   tenant_id=getattr(principal, "tenant_id", None),
                   is_global_admin=getattr(principal, "is_global_admin", False) is True,
                   pw=getattr(principal, "pw", None))

    @classmethod
    def of_login(cls, login: Any, *, password_mark: Callable[[str], str]) -> "LoginClaims":
        """What the login's row says it is NOW. ``password_mark`` is the function the host marks a
        password hash with when it mints a token."""
        return cls(role=_said(getattr(login, "role", None)),
                   tenant_id=_said(getattr(login, "tenant_id", None)),
                   is_global_admin=login.is_global_admin is True,
                   pw=password_mark(str(getattr(login, "password_hash", "") or "")))

    def stale_fields(self, current: "LoginClaims") -> Tuple[str, ...]:
        """The fields in which this token differs from the login's ``current`` row."""
        return tuple(f for f in self.FIELDS if getattr(self, f) != getattr(current, f))


def check_secret(value: Any, what: str, *, needed: int, allow_short: Any, holder: str) -> None:
    """``ValueError`` for a secret the host configured that is blank
    (:func:`cogno_aegis.is_blank_secret`: a key of NULs is the empty key, whatever its length), is not
    text or has fewer than ``needed`` bytes, naming ``what`` it is and never what it holds.

    ``allow_short``, when it is the literal ``True``, lets a short one through. It is logged each
    time, short or not, with the class that holds the secret and nothing about it, its length included:
    the option somebody left on is seen, and whoever reads the log is not told how much there is to
    guess."""
    try:
        size = len(value.encode("utf-8")) if isinstance(value, str) and not is_blank_secret(value) else 0
    except UnicodeError:
        size = 0
    if not size:
        raise ValueError(f"{what} must be a text that is not blank")
    if allow_short is True:
        logger.warning("event=short_secret_allowed class=%s", holder)
    elif size < needed:
        raise ValueError(f"{what} is shorter than {needed} bytes")


def _said(value: Any) -> Optional[str]:
    return None if value is None else str(value)


def token_claims(claims: Mapping[str, Any]) -> LoginClaims:
    """The :class:`LoginClaims` of a decoded token: ``role``, ``tenant_id``, ``is_global_admin`` and
    ``pw``. A claim that is absent is ``None``, and only the literal ``true`` is a global
    administrator: the text ``"false"`` is not one."""
    return LoginClaims(role=_said(claims.get("role")), tenant_id=_said(claims.get("tenant_id")),
                       is_global_admin=claims.get("is_global_admin") is True,
                       pw=_said(claims.get("pw")))


class TokenVerifier:
    """Checks the signed token of one login.

    * ``secret`` — shared with whatever mints the tokens. Shorter than its algorithms need
      (:data:`HMAC_ALGORITHMS`) is refused, unless ``unsafe_allow_short_secret=True``: it can be
      guessed from one token. It is for a host that has not changed its secret yet, and it is logged
      every time a verifier is built;
    * ``audience`` — who the token must be meant for. ``None`` is refused, unless
      ``accept_without_audience=True``. Unsafe: a token minted for another service with the same
      secret then opens this one. A token that names an audience is refused in that mode;
    * ``algorithms`` — some of :data:`HMAC_ALGORITHMS`;
    * ``subject_when_missing`` — the actor of a token that names no subject. By default such a token
      is refused: nobody could be written in the audit line;
    * ``read_claims`` — how the host's claims are read (:func:`token_claims`).

    The switches are armed by the literal ``True`` and by nothing else."""

    def __init__(self, secret: str, *, audience: Optional[str],
                 algorithms: Sequence[str] = ("HS256",),
                 read_claims: Callable[[Mapping[str, Any]], LoginClaims] = token_claims,
                 subject_when_missing: Optional[str] = None,
                 accept_without_audience: bool = False,
                 unsafe_allow_short_secret: bool = False,
                 max_chars: int = MAX_TOKEN_CHARS) -> None:
        if (isinstance(algorithms, (str, bytes)) or not algorithms
                or any(a not in HMAC_ALGORITHMS for a in algorithms)):
            raise ValueError("algorithms must be a list of shared-secret algorithms")
        needed = max(HMAC_ALGORITHMS[a] for a in algorithms)
        check_secret(secret, "the secret", needed=needed, allow_short=unsafe_allow_short_secret,
                     holder="TokenVerifier")
        if audience is None:
            if accept_without_audience is not True:
                raise ValueError("an audience is required")
        elif not isinstance(audience, str) or not audience.strip():
            raise ValueError("the audience cannot be blank")
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
            raise ValueError("max_chars must be a positive whole number")
        try:
            import jwt
        except ImportError as exc:
            raise MissingExtraError("jwt", "PyJWT") from exc
        self._jwt = jwt
        self._secret = secret
        self._audience = audience
        self._algorithms = list(algorithms)
        self._read_claims = read_claims
        self._no_subject = subject_when_missing
        self._max_chars = max_chars

    def verify(self, token: Any) -> Principal:
        """The principal of ``token``, or :class:`TokenRefused`. The three reasons let a log tell an
        expired session from a swapped secret from garbage; whoever answers the caller should give
        the same answer to all three."""
        if not isinstance(token, str) or not token or len(token) > self._max_chars:
            raise TokenRefused("malformed")
        try:
            claims = self._jwt.decode(token, self._secret, algorithms=self._algorithms,
                                      audience=self._audience, options={"require": ["exp"]})
            subject = claims.get("sub")
            if not isinstance(subject, str) or not subject.strip():
                subject = self._no_subject
            said = self._read_claims(claims)
            if not isinstance(subject, str) or not isinstance(said, LoginClaims):
                raise TokenRefused("malformed")
        except self._jwt.ExpiredSignatureError:
            raise TokenRefused("expired") from None
        except self._jwt.InvalidSignatureError:
            raise TokenRefused("bad_signature") from None
        except Exception:  # noqa: BLE001 — whatever else could not be decoded or read
            raise TokenRefused("malformed") from None
        return Principal(actor=subject, is_global_admin=said.is_global_admin is True,
                         tenant_id=said.tenant_id, role=said.role, credential=CREDENTIAL_JWT,
                         pw=said.pw)
