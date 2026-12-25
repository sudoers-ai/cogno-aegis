"""
cogno_aegis.principals.guard — may this caller make this call?

Two questions, asked in this order for every request:

* :meth:`AccessGuard.authenticate` — who is it? A per-call credential (:class:`CallDoor`), the
  service's own key, or the signed token of a login.
* :meth:`AccessGuard.authorize` — may it make THIS call? Which company it may touch, and what it may
  do there. EVERY company the call names, in the path, in the query and in a body that was read, has
  to be the caller's own: one that is not refuses the call, whatever route it is. The routes are the
  host's (:class:`RouteTable`) and a route that is in no list is the platform's alone, so one that is
  added tomorrow is born closed.

Nothing here knows an HTTP framework: a refusal is an :class:`AccessRefused` with the status and the
sentence to answer with. :mod:`cogno_aegis.principals.fastapi_auth` turns both into dependencies.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, fields, replace
from typing import Any, Callable, Dict, FrozenSet, Optional, Protocol, Sequence, Tuple

from cogno_aegis.hmac_auth import compare_secret
from cogno_aegis.principals.errors import AccessRefused, NoCredentialError, TokenRefused
from cogno_aegis.principals.login import RefusalHook, tell
from cogno_aegis.principals.roles import LoginRoles
from cogno_aegis.principals.tokens import (CREDENTIAL_JWT, CREDENTIAL_MASTER_KEY, Principal,
                                           TokenVerifier, check_secret)

logger = logging.getLogger(__name__)

#: The methods that do not write. Any other, one nobody has heard of included, is a write.
SAFE_METHODS: FrozenSet[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_KNOWN_METHODS = SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"}
#: A service key has at least this many bytes: whoever holds it manages every company.
MIN_SERVICE_KEY_BYTES = 32
#: What of a request could not be read, and how it is answered: no list could be asked about it.
_UNREADABLE: Dict[str, Tuple[int, str]] = {
    "route": (403, "forbidden: unknown route"),
    "body_size": (413, "body too large"),
    "body_time": (408, "body too slow"),
}


@dataclass(frozen=True)
class RouteCall:
    """One request, as the guard sees it: the method, the route's TEMPLATE (never the address that
    was typed, and with every mount and prefix the route is served under) and every company it names.

    ``body_tenants`` is ``None`` when nobody read the body, or nobody could: an unknown answer, which
    a route of :attr:`RouteTable.body_scoped` refuses."""

    method: str
    template: str
    path_tenant: Optional[str] = None
    query_tenants: Tuple[str, ...] = ()
    body_tenants: Optional[Tuple[str, ...]] = None

    @property
    def tenants(self) -> Tuple[str, ...]:
        """Every company the request names: in the query, in the path and in the body."""
        return (self.query_tenants + (() if self.path_tenant is None else (self.path_tenant,))
                + (self.body_tenants or ()))


@dataclass(frozen=True)
class RouteTable:
    """Which question each route of the host is asked. A route in no list needs a global
    administrator, so an empty table opens nothing to anybody else. A template is the whole path, as
    the outermost application serves it: ``/internal/plans``, for ``/plans`` in a router that is
    included, or an application that is mounted, under ``/internal``.

    * ``tenant_fragments`` — a template that contains one is about the company in its path: a global
      administrator, or somebody of that company;
    * ``self_fragments`` / ``self_suffixes`` — a template that contains, or ends with, one is about
      the caller's own company, so the caller needs one, and the ENDPOINT keeps to it;
    * ``catalogue_reads`` — templates anybody signed in may ``GET``: what the build ships, with
      nothing of a company in it;
    * ``body_scoped`` — templates that name the company in a JSON body, open to somebody of that
      company. The call must bring what the body names (:attr:`RouteCall.body_tenants`), and one that
      names none is refused. A route that names it in its path AND in its body belongs here as well.
      EVERY route that reads a company in its body is written here: of any other, nobody looks;
    * ``query_scoped`` — templates that name it in the query, open to somebody of that company. A
      request that names none is refused;
    * ``open_reads`` — reads of a company that need no administrator of it, each by its whole template,
      whichever list says how it names the company: one of ``query_scoped`` or ``body_scoped`` is open
      only if it is written here too. Every other read of a company, and every write, asks for its
      administrator.
    """

    tenant_fragments: Tuple[str, ...] = ()
    self_fragments: Tuple[str, ...] = ()
    self_suffixes: Tuple[str, ...] = ()
    catalogue_reads: FrozenSet[str] = frozenset()
    body_scoped: FrozenSet[str] = frozenset()
    query_scoped: FrozenSet[str] = frozenset()
    open_reads: FrozenSet[str] = frozenset()

    def __post_init__(self) -> None:
        for one in fields(self):
            listed = getattr(self, one.name)
            if isinstance(listed, (str, bytes)):
                raise TypeError(f"{one.name} must be a list of paths, not one string")
            if any(not isinstance(p, str) or not p.startswith("/") or p == "/" for p in listed):
                raise ValueError(f"{one.name}: every entry must be a path that starts with '/'")
            kept = tuple(listed) if one.name.startswith(("tenant", "self")) else frozenset(listed)
            object.__setattr__(self, one.name, kept)

    def about_a_tenant(self, template: str) -> bool:
        return any(part in template for part in self.tenant_fragments)

    def about_the_caller(self, template: str) -> bool:
        return (any(part in template for part in self.self_fragments)
                or any(template.endswith(end) for end in self.self_suffixes))


class CallRegistry(Protocol):
    """Where the per-call credentials of a door live
    (:class:`cogno_aegis.principals.internal_calls.CallCredentials`)."""

    prefix: str

    def verify(self, token: Any) -> Any: ...


@dataclass(frozen=True)
class CallDoor:
    """A door that mints a credential for ONE call and sends it back to this guard.

    * ``registry`` — where its credentials are; a token with the registry's prefix is this door's
      and nobody else's;
    * ``credential`` — the name its principals carry;
    * ``principal_of`` — ``grant -> Principal``;
    * ``covers`` — ``(grant, call) -> bool``: is this the call it was minted for? Only the literal
      ``True`` lets it through;
    * ``settles`` — ``principal -> bool``: ``True`` when ``covers`` was the whole answer (a closed
      list opened the route, not the role). Otherwise the ordinary questions are asked too;
    * ``refusal`` — what a call it does not cover is answered with.
    """

    registry: CallRegistry
    credential: str
    principal_of: Callable[[Any], Principal]
    covers: Callable[[Any, RouteCall], bool]
    settles: Callable[[Principal], bool] = lambda principal: False
    refusal: str = "forbidden: not this credential's call"


class AccessGuard:
    """The guard of a set of routes.

    * ``roles`` and ``routes`` — the host's tables;
    * ``service_key`` — a key whose holder is a global administrator and no login, so a long random
      one (:func:`cogno_aegis.generate_secret`): the guard is not built with fewer than
      :data:`MIN_SERVICE_KEY_BYTES` bytes. Compared in constant time. ``None`` turns it off;
    * ``unsafe_allow_short_service_key`` — ``True`` builds it with a shorter one all the same, for a
      host that has not changed its key yet. Unsafe: whoever guesses it is the platform. It is logged
      every time a guard is built;
    * ``tokens`` — checks the logins' signed tokens. ``None`` turns them off;
    * ``doors`` — the per-call credentials it accepts;
    * ``service_actor`` — the actor of whoever holds the service key;
    * ``on_refused`` — called with every :class:`AccessRefused` before it is raised, for the host's
      own audit line. It cannot change the answer.

    A guard with no key, no tokens and no doors raises :class:`NoCredentialError`: an application
    that forgot its secret must not start, and must not start open. ``closed=True`` builds one on
    purpose: it takes no credential and refuses everybody."""

    def __init__(self, *, roles: LoginRoles, routes: RouteTable, service_key: Optional[str] = None,
                 unsafe_allow_short_service_key: bool = False,
                 tokens: Optional[TokenVerifier] = None, doors: Sequence[CallDoor] = (),
                 service_actor: str = "service", closed: bool = False,
                 on_refused: Optional[RefusalHook] = None) -> None:
        if service_key is not None:
            check_secret(service_key, "the service key", needed=MIN_SERVICE_KEY_BYTES,
                         allow_short=unsafe_allow_short_service_key, holder="AccessGuard")
        doors = tuple(doors)
        if (service_key is None and tokens is None and not doors) is not (closed is True):
            raise NoCredentialError("a guard needs a key, a token verifier or a door, and a closed one "
                                    "takes none")
        prefixes = [door.registry.prefix for door in doors]
        if any(not isinstance(p, str) or not p.strip() for p in prefixes) or any(
                a.startswith(b) for i, a in enumerate(prefixes)
                for j, b in enumerate(prefixes) if i != j):
            raise ValueError("every door needs a prefix of its own")
        names = [CREDENTIAL_JWT, CREDENTIAL_MASTER_KEY, *(door.credential for door in doors)]
        if any(not isinstance(n, str) or not n.strip() for n in names) or len(set(names)) != len(names):
            raise ValueError("every door needs a credential name of its own")
        self._roles = roles
        self._routes = routes
        self._service_key = service_key
        self._tokens = tokens
        self._doors = doors
        self._service_actor = service_actor
        self._on_refused = on_refused

    @property
    def roles(self) -> LoginRoles:
        return self._roles

    @property
    def routes(self) -> RouteTable:
        return self._routes

    def is_login(self, principal: Any) -> bool:
        """Is there a login behind this principal, to be read again? The service key and the per-call
        credentials have none. Anything else is taken for one, a principal that does not say what it
        was authenticated by included."""
        credential = getattr(principal, "credential", "")
        return credential != CREDENTIAL_MASTER_KEY and all(
            credential != door.credential for door in self._doors)

    # ── who is it ────────────────────────────────────────────────────────────────────
    def authenticate(self, token: Any) -> Principal:
        """The principal behind a bearer ``token``. ``401`` for whoever cannot be told, and the
        answer does not say why: only the log does, with a closed word."""
        if not isinstance(token, str) or not token:
            raise self._denied("missing_credential", "missing bearer credential")
        for door in self._doors:
            if token.startswith(door.registry.prefix):
                return self._through(door, token)
        if self._service_key is not None and _same(token, self._service_key):
            return Principal(actor=self._service_actor, is_global_admin=True,
                             credential=CREDENTIAL_MASTER_KEY)
        if self._tokens is None:
            raise self._denied("invalid_credential")
        try:
            return self._tokens.verify(token)
        except TokenRefused as exc:
            raise self._denied(exc.reason) from None

    def _through(self, door: CallDoor, token: str) -> Principal:
        error = ""
        try:
            grant = door.registry.verify(token)
            if grant is not None:
                return replace(door.principal_of(grant), credential=door.credential, grant=grant)
        except Exception as exc:  # noqa: BLE001 — a grant nobody can read opens nothing
            error = type(exc).__name__
        raise self._denied("call_invalid", error=error)

    # ── may it make this call ────────────────────────────────────────────────────────
    def authorize(self, principal: Principal, call: RouteCall) -> Principal:
        """``principal``, when it may make ``call``. Otherwise ``403``."""
        return self._authorize(principal, call, body_read=True)

    def awaits_body(self, principal: Principal, call: RouteCall) -> bool:
        """Is the body of ``call`` still to be read before :meth:`authorize` is asked? Only on a route
        of :attr:`RouteTable.body_scoped`, and not for whoever manages every company, whatever it
        names (a door's credential aside: its ``covers`` may look). It raises the ``403`` of a call that
        no body could save, so that none is read for it. It is never a permission."""
        if call.template not in self._routes.body_scoped:
            return False
        if principal.credential in (CREDENTIAL_JWT, CREDENTIAL_MASTER_KEY):
            self._authorize(principal, call, body_read=False)
            return principal.is_global_admin is not True
        return True

    def _authorize(self, principal: Principal, call: RouteCall, *, body_read: bool) -> Principal:
        known = principal.credential in (CREDENTIAL_JWT, CREDENTIAL_MASTER_KEY)
        settled = False
        for door in self._doors:
            if principal.credential == door.credential:
                known = True
                covered, settled = self._ask(door, principal, call)
                if not covered:
                    raise self._forbidden("call", principal, call, door.refusal)
        if not known:
            raise self._forbidden("credential", principal, call, "forbidden: unknown credential")

        everywhere = principal.is_global_admin is True
        about_a_tenant = self._routes.about_a_tenant(call.template)
        about_the_caller = self._routes.about_the_caller(call.template)
        # The first question, before any list and whoever minted the credential: no company but the
        # caller's own is named, and where the route is about one it is named.
        if not everywhere and not self._keeps_to_its_own(principal, call, about_a_tenant,
                                                         about_the_caller, body_read):
            raise self._forbidden("tenant", principal, call, "forbidden: outside tenant scope")
        if settled:
            return principal
        if not (about_a_tenant or about_the_caller):
            if call.method == "GET" and call.template in self._routes.catalogue_reads:
                return principal                    # what the build ships: no company's
            if not everywhere and call.template not in (
                    self._routes.body_scoped | self._routes.query_scoped):
                # By template and never by the mere presence of a company in the request: adding one's
                # own to the address must not open a route that is in no list.
                raise self._forbidden("global", principal, call, "forbidden: global-admin required")
        # Which company was the first question. What the caller may do there is the second.
        if call.method in SAFE_METHODS and call.template in self._routes.open_reads:
            return principal
        self.require_tenant_admin(principal, call.path_tenant if about_a_tenant else principal.tenant_id,
                                  call)
        return principal

    def _keeps_to_its_own(self, principal: Principal, call: RouteCall, about_a_tenant: bool,
                          about_the_caller: bool, body_read: bool) -> bool:
        """Is every company of ``call`` the principal's own? One that is not, or that nobody can
        read, says no, and so does a route that is about a company when the call names none. Of a body
        that was not read yet, the question is whether it could name the principal's."""
        if not all(_is_own(principal, tenant_id) for tenant_id in call.tenants):
            return False
        if call.template in self._routes.body_scoped and not (
                call.body_tenants if body_read else _is_own(principal, principal.tenant_id)):
            return False
        if about_a_tenant:
            return call.path_tenant is not None
        if about_the_caller:
            return _is_own(principal, principal.tenant_id)
        return call.template not in self._routes.query_scoped or bool(call.query_tenants)

    def require_tenant_admin(self, principal: Any, tenant_id: Optional[str],
                             call: Optional[RouteCall] = None) -> None:
        """``403`` unless ``principal`` manages ``tenant_id`` (:meth:`LoginRoles.is_tenant_admin`)."""
        if self._roles.is_tenant_admin(principal, tenant_id) is not True:
            raise self._forbidden("role", principal, call, "forbidden: tenant admin required")

    @staticmethod
    def _ask(door: CallDoor, principal: Principal, call: RouteCall) -> Tuple[bool, bool]:
        """What ``door`` says of the call: covered, and settled."""
        try:
            if principal.grant is None or door.covers(principal.grant, call) is not True:
                return False, False
            return True, door.settles(principal) is True
        except Exception as exc:  # noqa: BLE001 — a door that cannot answer covers nothing
            logger.warning("event=call_check_failed error=%s", type(exc).__name__)
            return False, False

    # ── saying no ────────────────────────────────────────────────────────────────────
    def unreadable(self, what: str, principal: Any, call: RouteCall) -> AccessRefused:
        """The refusal, to raise, of a request that nobody could read: ``route`` (its full path cannot
        be told, and nobody passes, the platform included), ``body_size`` or ``body_time``."""
        status, detail = _UNREADABLE[what]
        return self._forbidden(what, principal, call, detail, status)

    def _denied(self, reason: str, detail: str = "invalid credential", *,
                error: str = "") -> AccessRefused:
        logger.warning("event=access_denied reason=%s error=%s", reason, error or "none")
        return tell(self._on_refused, AccessRefused(401, detail, reason=reason, error=error))

    def _forbidden(self, scope: str, principal: Any, call: Optional[RouteCall],
                   detail: str, status: int = 403) -> AccessRefused:
        method = call.method if call is not None and call.method in _KNOWN_METHODS else "other"
        logger.warning("event=access_forbidden scope=%s method=%s route=%s", scope, method,
                       call.template if call is not None else "none")
        return tell(self._on_refused, AccessRefused(
            status, detail, reason="forbidden", scope=scope, principal=principal, call=call))


def _is_own(principal: Principal, tenant_id: Optional[str]) -> bool:
    """Is ``tenant_id`` the principal's own company? A company nobody named is nobody's."""
    return (isinstance(tenant_id, str) and bool(tenant_id.strip())
            and principal.tenant_id == tenant_id)


def _same(presented: str, secret: str) -> bool:
    """Constant-time equality in which a value that has no bytes matches nothing."""
    try:
        return compare_secret(presented, secret) is True
    except UnicodeError:
        return False
