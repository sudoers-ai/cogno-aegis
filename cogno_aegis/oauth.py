"""
cogno_aegis.oauth — a tenant's OAuth grant: asked for, kept encrypted, read back by scope.

**This is a grant of access to a provider's account, not a login:** it says what the tenant may now
read or write there, and nothing about who the person at the browser is. What a login needs and a
grant does not is left out on purpose: no ID token is read, so there is no ``nonce``, no verified
e-mail and no hosted-domain (``hd``) check. There is no PKCE either: the code is exchanged by a
server that holds the client's secret. Where several tenants share one client, nothing here ties a code
to the tenant that asked for it; the integration guide says what that means.

Four pieces a host puts together, none of which decides what the product asks for:

* **the vault** — :class:`OAuthVault` (a protocol) and :class:`InMemoryOAuthVault`: the tenant's
  app credentials and its tokens, one set per tenant and provider, encrypted by the cipher the
  host hands over;
* **the state** — :func:`sign_oauth_state` / :func:`verify_oauth_state`: a signed, time-bound
  ``state``, so the callback accepts only what this deployment's own connect endpoint minted, only
  from the browser it was minted for, and once (:class:`UsedStates`);
* **Google's side of the flow** — the consent URL, the client file an admin downloads, and the
  exchange of a ``code`` for tokens (``httpx``, from the ``oauth`` extra, imported on first use);
* **the scopes** — what a grant holds, what it lacks, and which feature a missing scope stops.

The scopes, the features and the table of broader scopes are the host's: every function takes
them as an argument. Anything that cannot be read (an answer without a token, a state with no
valid signature, a scope list that is not text) is a refusal, never a grant. No exception and no
``repr`` of this module carries a token, a secret or text the provider sent. It logs one thing, the
class of the failure of a :class:`UsedStates` that could not answer.
"""

from __future__ import annotations

import logging
import math
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Protocol,
    Tuple,
    Union,
    runtime_checkable,
)

from cogno_aegis.errors import MissingExtraError, OAuthExchangeError
from cogno_aegis.hmac_auth import hmac_sign, hmac_verify, is_blank_secret

logger = logging.getLogger(__name__)

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"  # nosec B105 — a public endpoint, not a secret

#: How far ahead of this clock a state may have been issued (two machines never agree exactly).
_CLOCK_SKEW_SECONDS = 60.0
#: Longest state :func:`sign_oauth_state` mints and :func:`verify_oauth_state` reads.
_MAX_STATE_CHARS = 2048
#: What the browser holds: long enough that nobody guesses it, short enough for a cookie.
_MIN_BROWSER_CHARS, _MAX_BROWSER_CHARS = 16, 4096
#: What the signature of a state is over begins with this, so that nothing else the host signs with
#: the same secret reads as a state.
_STATE_PURPOSE = "cogno-aegis:oauth-state:"
#: A lifetime beyond this is not one a provider gives an access token; it is read as "expired".
_MAX_TOKEN_SECONDS = 366 * 24 * 3600.0


# The same answer as `cogno_homeo.vocabulary.figures.finite`.
def _finite(value: Any) -> Optional[float]:
    """``value`` as a finite float, or ``None`` for whatever is not a number (a bool, NaN, an
    infinity, an int too large for a float)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _blank(value: Any) -> bool:
    return not isinstance(value, (str, bytes)) or not value.strip()


def _scope_list(scopes: Iterable[str]) -> Tuple[str, ...]:
    """The scopes as a tuple. One string is refused (it would be read letter by letter), and so is
    an empty list: "nothing is required" would answer "nothing is missing"."""
    if isinstance(scopes, (str, bytes)):
        raise TypeError("scopes must be a sequence of strings, not one string")
    out = tuple(scopes)
    if not out or any(not isinstance(s, str) or len(s.split()) != 1 or s != s.strip() for s in out):
        raise ValueError("scopes must be one or more strings with no whitespace")
    return out


# ── what is kept ─────────────────────────────────────────────────────────────────────
@runtime_checkable
class TextCipher(Protocol):
    """What the vault needs of a cipher; :class:`cogno_aegis.Cipher` is one."""

    def encrypt(self, plaintext: str) -> str: ...
    def decrypt(self, value: str) -> str: ...


@dataclass(frozen=True)
class OAuthCredentials:
    """The credentials of a tenant's own OAuth application. The secret is left out of ``repr``."""

    client_id: str
    client_secret: str = field(repr=False)


@dataclass(frozen=True)
class OAuthTokens:
    """What a consent granted. The tokens and the scopes are left out of ``repr``.

    ``expires_at`` is a Unix time; ``0.0`` reads as already expired. ``scopes`` holds the scopes
    the provider said it granted, separated by spaces; ``""`` means they were not recorded, which
    :func:`granted_scopes` reads as no scope at all unless its caller knows better.
    """

    access_token: str = field(repr=False)
    refresh_token: str = field(default="", repr=False)
    expires_at: float = 0.0
    scopes: str = field(default="", repr=False)


@runtime_checkable
class OAuthVault(Protocol):
    """Credentials and tokens, one set per tenant and provider. Async: a durable one does I/O."""

    async def set_credentials(self, tenant_id: str, provider: str, client_id: str,
                              client_secret: str) -> None: ...
    async def get_credentials(self, tenant_id: str, provider: str) -> Optional[OAuthCredentials]: ...
    async def set_tokens(self, tenant_id: str, provider: str, tokens: OAuthTokens) -> None: ...
    async def get_tokens(self, tenant_id: str, provider: str) -> Optional[OAuthTokens]: ...
    async def disconnect(self, tenant_id: str, provider: str) -> None: ...
    async def status(self, tenant_id: str) -> List[Dict[str, Any]]: ...


class InMemoryOAuthVault:
    """An :class:`OAuthVault` in this process's memory, for development and tests.

    ``cipher`` has no default, so that keeping secrets in the clear is always something somebody
    wrote down: ``cipher=None`` holds them as they came. A tenant or a provider with no name owns
    nothing: a write under it raises ``ValueError`` and a read under it finds nothing.
    """

    def __init__(self, *, cipher: Optional[TextCipher]) -> None:
        self._cipher = cipher
        self._creds: Dict[Tuple[str, str], OAuthCredentials] = {}
        self._tokens: Dict[Tuple[str, str], OAuthTokens] = {}

    def _enc(self, value: str) -> str:
        return self._cipher.encrypt(value) if self._cipher is not None and value else value

    def _dec(self, value: str) -> str:
        return self._cipher.decrypt(value) if self._cipher is not None and value else value

    @staticmethod
    def _owner(tenant_id: str, provider: str) -> Tuple[str, str]:
        if _blank(tenant_id) or _blank(provider):
            raise ValueError("tenant_id and provider must be non-empty strings")
        return tenant_id, provider

    async def set_credentials(self, tenant_id: str, provider: str, client_id: str,
                              client_secret: str) -> None:
        self._creds[self._owner(tenant_id, provider)] = OAuthCredentials(
            client_id, self._enc(client_secret))

    async def get_credentials(self, tenant_id: str, provider: str) -> Optional[OAuthCredentials]:
        held = self._creds.get((tenant_id, provider))
        return OAuthCredentials(held.client_id, self._dec(held.client_secret)) if held else None

    async def set_tokens(self, tenant_id: str, provider: str, tokens: OAuthTokens) -> None:
        self._tokens[self._owner(tenant_id, provider)] = OAuthTokens(
            self._enc(tokens.access_token), self._enc(tokens.refresh_token), tokens.expires_at,
            self._enc(tokens.scopes))

    async def get_tokens(self, tenant_id: str, provider: str) -> Optional[OAuthTokens]:
        held = self._tokens.get((tenant_id, provider))
        return OAuthTokens(self._dec(held.access_token), self._dec(held.refresh_token),
                           held.expires_at, self._dec(held.scopes)) if held else None

    async def disconnect(self, tenant_id: str, provider: str) -> None:
        """Forget the tokens; the application's credentials stay."""
        self._tokens.pop((tenant_id, provider), None)

    async def status(self, tenant_id: str) -> List[Dict[str, Any]]:
        """One row per provider this tenant has something of, by name. ``connected`` needs an
        access token, not just a stored row."""
        mine = {p for t, p in (*self._creds, *self._tokens) if t == tenant_id}
        return [{"provider": p,
                 "has_credentials": (tenant_id, p) in self._creds,
                 "connected": bool(getattr(self._tokens.get((tenant_id, p)), "access_token", ""))}
                for p in sorted(mine)]


# ── the state ────────────────────────────────────────────────────────────────────────
@runtime_checkable
class UsedStates(Protocol):
    """What the host keeps so that a state is good once: the keys of the states already used.

    ``claim`` is ``True`` the first time it is given a key and ``False`` for the next
    ``ttl_seconds``. It is ONE atomic operation, so that of two callbacks at once one gets ``True``:
    a Redis ``SET key 1 NX EX ttl``, or an ``INSERT`` into a table where the key is unique. It is
    shared by every process that may answer the callback. After ``ttl_seconds`` the state has
    expired and the key may be forgotten. The key holds no tenant and no secret."""

    async def claim(self, key: str, ttl_seconds: int) -> bool: ...


class InMemoryUsedStates:
    """A :class:`UsedStates` in this process's memory, for development, tests and a deployment
    that is one process."""

    def __init__(self) -> None:
        self._until: Dict[str, float] = {}

    async def claim(self, key: str, ttl_seconds: int) -> bool:
        moment = time.monotonic()
        self._until = {k: until for k, until in self._until.items() if until > moment}
        if key in self._until:
            return False
        self._until[key] = moment + ttl_seconds
        return True


def _browser_value(value: Any) -> bool:
    return (isinstance(value, str) and not is_blank_secret(value)
            and _MIN_BROWSER_CHARS <= len(value) <= _MAX_BROWSER_CHARS)


def _signed_part(payload: str, browser: str) -> bytes:
    """What the signature is over. No part of ``payload`` holds a ``:`` of its own and ``browser``
    comes last, so no two states sign the same bytes."""
    return f"{_STATE_PURPOSE}{payload}:{browser}".encode("utf-8")


def sign_oauth_state(provider: str, tenant_id: str, secret: Union[str, bytes], *, browser: str,
                     now: Optional[float] = None) -> str:
    """``provider:tenant_id:issued_at:serial:signature`` for :func:`verify_oauth_state` to read back.

    ``browser`` is a value only this browser holds: a random one in a cookie of its own
    (:func:`cogno_aegis.generate_secret` makes one; ``HttpOnly``, ``Secure``, ``SameSite=Lax``), or
    the id of its session. It goes into the signature, not into the state, which travels in URLs.

    Without a signature anybody could write a callback for a tenant they name; the signature is an
    HMAC-SHA256 of the first four parts and of ``browser``. ``serial`` is random, so that no two
    states are the same. Raises ``ValueError`` for what could not be verified afterwards: a blank
    secret, a blank part, a part holding the ``:`` that separates them, a ``browser`` too short to
    be a secret, a clock that is not a time, or a state longer than a callback would read."""
    if is_blank_secret(secret):
        raise ValueError("a secret is required to sign a state")
    if any(not isinstance(part, str) or _blank(part) or ":" in part
           for part in (provider, tenant_id)):
        raise ValueError("provider and tenant_id must be non-empty strings without ':'")
    if not _browser_value(browser):
        raise ValueError(f"browser must be a random string of {_MIN_BROWSER_CHARS} to "
                         f"{_MAX_BROWSER_CHARS} characters that only this browser holds")
    moment = _finite(time.time() if now is None else now)
    if moment is None or moment < 0:
        raise ValueError("now must be a Unix time")
    payload = f"{provider}:{tenant_id}:{int(moment)}:{secrets.token_urlsafe(16)}"
    try:
        state = f"{payload}:{hmac_sign(secret, _signed_part(payload, browser), prefix='')}"
    except UnicodeError:                                     # its error would hold the secret
        state = ""
    if not state:
        raise ValueError("the secret, browser, provider and tenant_id must be text that UTF-8 can write")
    if len(state) > _MAX_STATE_CHARS:
        raise ValueError(f"a state holds at most {_MAX_STATE_CHARS} characters")
    return state


async def verify_oauth_state(state: Any, secret: Union[str, bytes], *, provider: str, browser: Any,
                             used: UsedStates, max_age: float,
                             now: Optional[float] = None) -> Optional[Tuple[str, str]]:
    """``(provider, tenant_id)`` of a state this secret signed for this ``browser`` no more than
    ``max_age`` seconds ago and nobody has used, else ``None``. Whatever the request holds, it
    does not raise.

    ``provider`` is the one this callback belongs to: a state minted for another is refused.
    ``browser`` is what the request's cookie (or session) says now, ``None`` when it says nothing.
    ``used`` is asked last, so that a state shown by another browser is refused and is still good
    in its own. One that fails, or answers anything but ``True``, is a refusal; the failure is
    logged by its class.

    The signature is compared in constant time and before anything in the state is read. A blank
    secret verifies nothing, and neither does a ``max_age`` that is not a positive, finite number:
    a limit nobody can read is not "no limit". A state issued more than a minute ahead of this
    clock is refused too."""
    if not isinstance(used, UsedStates):
        raise TypeError("used must be a store of the states already used")
    limit = _finite(max_age)
    moment = _finite(time.time() if now is None else now)
    if (limit is None or limit <= 0 or moment is None or is_blank_secret(secret)
            or not _browser_value(browser)):
        return None
    if not isinstance(state, str) or len(state) > _MAX_STATE_CHARS:
        return None
    payload, _, signature = state.rpartition(":")
    try:
        if hmac_verify(secret, _signed_part(payload, browser), signature, prefix="") is not True:
            return None
    except UnicodeError:                                     # a lone surrogate has no bytes
        return None
    parts = payload.split(":")
    if len(parts) != 4 or any(_blank(part) for part in parts):
        return None
    minted_for, tenant_id, issued, _serial = parts
    if minted_for != provider:
        return None
    if not (issued.isascii() and issued.isdigit() and len(issued) <= 20):
        return None
    if not -_CLOCK_SKEW_SECONDS <= moment - int(issued) <= limit:
        return None
    try:
        # Remembered for as long as any machine whose clock is within the skew could still accept it.
        first = await used.claim(f"oauth-state:{signature}", int(limit + 2 * _CLOCK_SKEW_SECONDS) + 1)
    except Exception as exc:  # noqa: BLE001 — a store that cannot say it is unused has not said so
        logger.warning("event=oauth_state_unclaimed error=%s", type(exc).__name__)
        return None
    return (minted_for, tenant_id) if first is True else None


# ── Google's side ────────────────────────────────────────────────────────────────────
#: The closed reasons :func:`google_client_credentials` refuses a client with.
CLIENT_JSON_MISSING = "client_json_missing"
CLIENT_JSON_SERVICE_ACCOUNT = "client_json_service_account"

#: The wrappers around an OAuth client in the file Google lets an admin download: ``web`` for a
#: Web application client, ``installed`` for a desktop one.
GOOGLE_CLIENT_JSON_WRAPPERS: Tuple[str, ...] = ("web", "installed")


def google_client_credentials(body: Any) -> Tuple[str, str]:
    """The ``(client_id, client_secret)`` of an OAuth client an admin uploaded, or ``ValueError``
    with one of the two reasons above, never a value of the body.

    Read in this order: the two fields at the top, then inside ``web``, then inside ``installed``
    (the file exactly as Google hands it out). Every other field is ignored. The key of a service
    account is refused with a reason of its own: it is not an OAuth client and cannot open a
    consent screen."""
    if not isinstance(body, dict):
        raise ValueError(CLIENT_JSON_MISSING)
    if body.get("type") == "service_account":
        raise ValueError(CLIENT_JSON_SERVICE_ACCOUNT)
    for source in (body, *(body.get(key) for key in GOOGLE_CLIENT_JSON_WRAPPERS)):
        if not isinstance(source, dict):
            continue
        found = [value.strip() if isinstance(value, str) else ""
                 for value in (source.get("client_id"), source.get("client_secret"))]
        if all(found):
            return found[0], found[1]
    raise ValueError(CLIENT_JSON_MISSING)


def build_google_auth_url(client_id: str, *, redirect_uri: str, state: str,
                          scopes: Iterable[str]) -> str:
    """The URL of Google's consent screen for ``scopes``: offline access, and the consent asked
    for again each time, which is what makes Google issue a refresh token. Raises ``ValueError``
    without a ``state``: a callback that cannot check one accepts anybody's."""
    if any(_blank(value) for value in (client_id, redirect_uri, state)):
        raise ValueError("client_id, redirect_uri and state are required")
    params = {"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
              "scope": " ".join(_scope_list(scopes)), "access_type": "offline",
              "prompt": "consent", "state": state}
    return f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(params)}"


def read_token_response(data: Any, *, requested_scopes: Iterable[str],
                        now: Optional[float] = None) -> OAuthTokens:
    """The tokens in the parsed body of a token endpoint's answer, or :class:`OAuthExchangeError`.

    An answer with no access token granted nothing. An answer that does not mention ``scope`` at
    all granted exactly what was asked (RFC 6749 §5.1), so ``requested_scopes`` is recorded; a
    ``scope`` that is there and cannot be read is a refusal, not the whole request. A lifetime
    that cannot be read is no lifetime: the token reads as expired and is refreshed at once."""
    requested = _scope_list(requested_scopes)
    if not isinstance(data, dict):
        raise OAuthExchangeError("unreadable")
    access, refresh = data.get("access_token"), data.get("refresh_token")
    if not isinstance(access, str) or not access.strip():
        raise OAuthExchangeError("no_access_token")
    granted = data.get("scope", " ".join(requested))
    if not isinstance(granted, str) or not granted.strip():
        raise OAuthExchangeError("unreadable_scope")
    moment = _finite(time.time() if now is None else now)
    if moment is None:
        raise ValueError("now must be a Unix time")
    return OAuthTokens(access_token=access, refresh_token=refresh if isinstance(refresh, str) else "",
                       expires_at=moment + _lifetime(data.get("expires_in")), scopes=granted)


def _lifetime(value: Any) -> float:
    """Seconds a token lives, from a number or its decimal text; ``0.0`` for anything else."""
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 20:
        value = int(value)
    seconds = _finite(value)
    return seconds if seconds is not None and 0 < seconds <= _MAX_TOKEN_SECONDS else 0.0


async def exchange_google_code(creds: OAuthCredentials, *, code: str, redirect_uri: str,
                               requested_scopes: Iterable[str], timeout: float = 10.0,
                               transport: Any = None) -> OAuthTokens:
    """Exchange an authorization ``code`` for tokens at Google's token endpoint.

    Every failure is an :class:`OAuthExchangeError` with a closed reason and, when there was an
    answer, its HTTP status. It carries nothing else, and no other exception hangs from it: the
    HTTP client's own holds the request, and the request holds the client secret. ``transport``
    is an ``httpx`` transport for a host (or a test) that brings its own. Needs the ``oauth``
    extra."""
    requested = _scope_list(requested_scopes)
    seconds = _finite(timeout)
    if seconds is None or seconds <= 0:
        raise ValueError("timeout must be a positive number of seconds")
    try:
        import httpx
    except ImportError as exc:
        raise MissingExtraError("oauth", "httpx") from exc
    form = {"client_id": creds.client_id, "client_secret": creds.client_secret, "code": code,
            "grant_type": "authorization_code", "redirect_uri": redirect_uri}
    status, data, reason = None, None, "unreachable"
    try:
        async with httpx.AsyncClient(timeout=seconds, transport=transport) as client:
            answer = await client.post(GOOGLE_TOKEN_URL, data=form)
        status, reason = answer.status_code, "refused"
        if 200 <= status < 300:
            reason = "unreadable"
            data = answer.json()
            reason = ""
    except Exception:  # noqa: BLE001 — whatever it was, `reason` says how far the exchange got
        pass
    if reason:                                               # raised out here: nothing hangs from it
        raise OAuthExchangeError(reason, status)
    return read_token_response(data, requested_scopes=requested)


# ── scopes ───────────────────────────────────────────────────────────────────────────
def holds_scope(granted: Iterable[str], scope: str, *,
                supersets: Optional[Mapping[str, Iterable[str]]] = None) -> bool:
    """Does a grant of ``granted`` hold ``scope``, itself or through a broader one?

    ``supersets`` names, for a scope, the other scopes that allow everything it allows (or that
    are the provider's second name for it). It is a table the host writes out, pair by pair: with
    none, only the scope itself counts. There is no rule by prefix, because a longer name is not
    always a narrower permission."""
    if isinstance(granted, (str, bytes)):
        raise TypeError("granted must be a collection of strings, not one string")
    held = frozenset(granted)
    return scope in held or any(broader in held for broader in (supersets or {}).get(scope, ()))


def granted_scopes(tokens: Optional[OAuthTokens], *,
                   unrecorded: Iterable[str] = ()) -> FrozenSet[str]:
    """The scopes this grant holds; none without a grant or without an access token.

    ``unrecorded`` is what a grant with no recorded scopes reads as. It is empty unless the host
    knows, for its own older grants, the one list they were all asked for."""
    if isinstance(unrecorded, (str, bytes)):
        raise TypeError("unrecorded must be a collection of strings, not one string")
    if tokens is None or _blank(tokens.access_token):
        return frozenset()
    recorded = getattr(tokens, "scopes", "")
    if not isinstance(recorded, str):
        return frozenset()
    return frozenset(recorded.split()) or frozenset(unrecorded)


def missing_scopes(tokens: Optional[OAuthTokens], required: Iterable[str], *,
                   supersets: Optional[Mapping[str, Iterable[str]]] = None,
                   unrecorded: Iterable[str] = ()) -> Tuple[str, ...]:
    """The ``required`` scopes this grant does not hold, in their order. With no grant every one
    is missing; that is "not connected", which the caller tells apart. An empty ``required``
    raises ``ValueError``: it would read as "nothing is missing"."""
    wanted = _scope_list(required)
    have = granted_scopes(tokens, unrecorded=unrecorded)
    return tuple(s for s in wanted if not holds_scope(have, s, supersets=supersets))


def feature_status(tokens: Optional[OAuthTokens], features: Mapping[str, Iterable[str]], *,
                   supersets: Optional[Mapping[str, Iterable[str]]] = None,
                   unrecorded: Iterable[str] = ()) -> Dict[str, Dict[str, Any]]:
    """For each feature: the scopes it needs, those the grant lacks, and whether consent must be
    asked for again.

    A person can untick one scope on the consent screen and keep the rest, so the answer is per
    feature: one that lost its scope says so and leaves the others alone. With no grant at all
    nothing is missing and nothing needs a new consent: it is "not connected"."""
    out: Dict[str, Dict[str, Any]] = {}
    for name, needed in features.items():
        required = _scope_list(needed)
        missing = [] if tokens is None else list(
            missing_scopes(tokens, required, supersets=supersets, unrecorded=unrecorded))
        out[name] = {"scopes": list(required), "missing_scopes": missing,
                     "needs_reconsent": bool(tokens is not None and not _blank(tokens.access_token)
                                             and missing)}
    return out
