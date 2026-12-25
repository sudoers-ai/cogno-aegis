"""
cogno_aegis.principals.internal_calls — a credential that lives for ONE call.

Code of the server sometimes has to call the server's own routes on somebody's behalf. It must not
do it with the service's key, which opens everything. It mints a credential for the one call it is
about to make, sends it as the bearer token and revokes it when the call returns, error included.

* :class:`CallCredentials` — the registry: 256 random bits, only their SHA-256 kept, and a lifetime
  that bounds a credential whose revoke never ran;
* :class:`CallPolicy` — which calls a credential can be minted for at all, by role. The lists are
  the host's;
* :class:`LinkCallCredentials` — credentials that name the call: one company, one method, one route.
  They are checked against the policy when minted and again when presented;
* :func:`link_call_door` — the :class:`~cogno_aegis.principals.guard.CallDoor` that lets a guard
  accept them.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Collection, Dict, FrozenSet, Mapping, Optional, Tuple

from cogno_aegis.principals.errors import CallRefused
from cogno_aegis.principals.guard import CallDoor, RouteCall
from cogno_aegis.principals.roles import RoleSet
from cogno_aegis.principals.tokens import Principal

#: How long a credential lives when nobody revokes it, unless the host says otherwise.
DEFAULT_CALL_TTL_S = 30.0
#: The most it can be, whatever the host says.
MAX_CALL_TTL_S = 600.0
#: How many can be live at once in one registry.
MAX_LIVE_CALLS = 10_000

#: A path with one parameter in it.
_FRAGMENT = re.compile(r"/[^{}]*\{[^{}]+\}[^{}]*")
_NO_ROUTES: FrozenSet[Tuple[str, str]] = frozenset()


class CallCredentials:
    """A registry of per-call credentials. It keeps digests only, so a dump of it holds nothing that
    opens a door.

    ``prefix`` tells this registry's tokens from every other kind and is required, here or as the
    class attribute of a subclass. It grants nothing by itself. A grant is any object with an
    ``expires_at`` on this registry's clock."""

    prefix = ""

    def __init__(self, *, prefix: Optional[str] = None, ttl_s: float = DEFAULT_CALL_TTL_S,
                 clock: Callable[[], float] = time.monotonic, max_live: int = MAX_LIVE_CALLS) -> None:
        if prefix is not None:
            self.prefix = prefix
        if not isinstance(self.prefix, str) or not self.prefix.strip():
            raise ValueError("a registry needs a prefix of its own")
        if (isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float))
                or not 0 < ttl_s <= MAX_CALL_TTL_S):            # NaN is within nothing
            raise ValueError(f"ttl_s must be above 0 and at most {MAX_CALL_TTL_S:g} seconds")
        if isinstance(max_live, bool) or not isinstance(max_live, int) or max_live < 1:
            raise ValueError("max_live must be a positive whole number")
        self._ttl = float(ttl_s)
        self._clock = clock
        self._max_live = max_live
        self._grants: Dict[str, Any] = {}
        self._lock = threading.Lock()                 # a revoke must not be lost to a mint

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()

    def issue(self, build: Callable[[float], Any]) -> str:
        """A fresh token for the grant ``build(expires_at)`` returns. The token is returned and kept
        nowhere. A grant that would outlive ``expires_at`` is refused, and so is one more than
        ``max_live``."""
        now = self._clock()
        limit = now + self._ttl
        grant = build(limit)
        if not grant.expires_at <= limit:
            raise ValueError("a grant cannot outlive its registry's lifetime")
        token = self.prefix + secrets.token_urlsafe(32)
        with self._lock:
            live = {k: g for k, g in self._grants.items() if g.expires_at > now}
            if len(live) >= self._max_live:
                raise CallRefused("too many calls are open")
            live[self._digest(token)] = grant
            self._grants = live
        return token

    def verify(self, token: Any) -> Any:
        """The grant behind ``token``, or ``None``: unknown, revoked or expired."""
        if not isinstance(token, str) or not token.startswith(self.prefix):
            return None
        grant = self._grants.get(self._digest(token))
        if grant is None or not grant.expires_at > self._clock():
            return None
        return grant

    def revoke(self, token: Any) -> None:
        """End a credential. One that is not there is not an error."""
        if isinstance(token, str):
            with self._lock:
                self._grants.pop(self._digest(token), None)

    def live(self) -> int:
        """How many are live now. A count, never a token."""
        now = self._clock()
        return sum(1 for g in self._grants.values() if g.expires_at > now)


@dataclass(frozen=True, eq=False)
class CallPolicy:
    """Which calls a credential can name. Everything is a list of the host's; a policy with no list
    lets the administrator read the routes that name a company, and nobody else anything.

    * ``roles`` — the host's roles. ``roles.admin`` is the one role with a rule of its own;
    * ``tenant_fragment`` — a template that contains it names the company in its path. It is the
      host's to say, with the parameter in it (``"/company/{tenant_id}"``);
    * ``methods`` — the methods of an administrator's call. ``GET`` alone unless the host says more;
    * ``query_tenant_routes`` — templates that name it in the query;
    * ``tenantless_routes`` — templates that belong to no company and may be READ all the same: a
      closed list, so a route that names no company cannot be opened by forgetting to say so;
    * ``listed`` — ``{role: {(method, template)}}``: the WHOLE of what each other role can name;
    * ``also_open`` — ``(method, template) -> bool``: routes the administrator can name besides. It
      opens on the literal ``True`` only, a failure opens nothing, and a route it opens still has to
      name its company or be in ``tenantless_routes``.
    """

    roles: RoleSet
    tenant_fragment: str
    methods: Collection[str] = frozenset({"GET"})
    query_tenant_routes: Collection[str] = frozenset()
    tenantless_routes: Collection[str] = frozenset()
    listed: Mapping[str, Collection[Tuple[str, str]]] = field(default_factory=dict)
    also_open: Optional[Callable[[str, str], bool]] = None

    def __post_init__(self) -> None:
        for name in ("methods", "query_tenant_routes", "tenantless_routes"):
            if isinstance(getattr(self, name), (str, bytes)):
                raise TypeError(f"{name} must be a list, not one string")
            object.__setattr__(self, name, frozenset(getattr(self, name)))
        if not isinstance(self.tenant_fragment, str) or not _FRAGMENT.fullmatch(self.tenant_fragment):
            raise ValueError("tenant_fragment must be a path with the parameter that names the company")
        listed = {role: frozenset(calls) for role, calls in self.listed.items()}
        if any(role not in self.roles.staff or role == self.roles.admin for role in listed):
            raise ValueError("only a role of the staff other than the administrator has a list")
        object.__setattr__(self, "listed", MappingProxyType(listed))

    @property
    def _parameter(self) -> str:
        fragment = self.tenant_fragment
        return fragment[fragment.index("{"):fragment.index("}") + 1]

    def names_tenant(self, template: str) -> bool:
        """Does the route name the company it serves, in its path or in its query?"""
        return self.tenant_fragment in template or template in self.query_tenant_routes

    def must_name_tenant(self, template: str) -> bool:
        """:meth:`names_tenant`, or the company's parameter anywhere in the path."""
        return self.names_tenant(template) or self._parameter in template

    def is_open(self, role: Any, method: str, template: str) -> bool:
        """Can a credential of ``role`` name this call? The one definition that the mint and the
        guard share. A role that is not in the set can name none."""
        said = self.roles.coerce(role)
        if said != self.roles.admin:
            return (method, template) in self.listed.get(said, _NO_ROUTES)
        if method in self.methods and (
                self.names_tenant(template)
                or (method == "GET" and template in self.tenantless_routes)):
            return True
        return self._also(method, template) and (
            self.must_name_tenant(template) or template in self.tenantless_routes)

    def _also(self, method: str, template: str) -> bool:
        if self.also_open is None:
            return False
        try:
            return self.also_open(method, template) is True
        except Exception:  # noqa: BLE001 — a list nobody can read opens nothing
            return False


@dataclass(frozen=True)
class CallGrant:
    """What ONE credential names: the link it acts for, its company and role, and the call."""

    link_id: str
    tenant_id: str
    role: str
    method: str
    template: str
    expires_at: float
    policy: CallPolicy = field(compare=False, repr=False)

    def covers(self, method: str, template: str, tenant_ids: Tuple[str, ...]) -> bool:
        """Is this request the call the credential was minted for? ``tenant_ids`` is every company
        the request names, and all of them must be the grant's. A route that carries one must name
        it."""
        if method != self.method or template != self.template:
            return False
        if not self.policy.is_open(self.role, method, template):
            return False
        if self.policy.must_name_tenant(template) and not tenant_ids:
            return False
        return all(tenant_id == self.tenant_id for tenant_id in tenant_ids)


class LinkCallCredentials(CallCredentials):
    """The credentials of a link: something outside that acts for one company with one role (an
    agent somebody connected, an integration)."""

    def __init__(self, policy: CallPolicy, *, prefix: Optional[str] = None,
                 ttl_s: float = DEFAULT_CALL_TTL_S, clock: Callable[[], float] = time.monotonic,
                 max_live: int = MAX_LIVE_CALLS) -> None:
        super().__init__(prefix=prefix, ttl_s=ttl_s, clock=clock, max_live=max_live)
        self.policy = policy

    def mint(self, *, link_id: str, tenant_id: str, role: Any, method: str, template: str) -> str:
        """A token for ONE call of ONE link. :class:`CallRefused` when the link or the company is
        not named, or the route is not open to the role."""
        if any(not isinstance(text, str) or not text.strip() for text in (link_id, tenant_id)):
            raise CallRefused("a call needs its link and its company")
        said = self.policy.roles.coerce(role)
        if not self.policy.is_open(said, method, template):
            raise CallRefused("this route is not open to the link's role")
        return self.issue(lambda expires_at: CallGrant(
            link_id=link_id, tenant_id=tenant_id, role=said, method=method, template=template,
            expires_at=expires_at, policy=self.policy))


def link_call_door(credentials: LinkCallCredentials, *, credential: str = "link_call",
                   actor_prefix: str = "link:",
                   refusal: str = "forbidden: not this link's call") -> CallDoor:
    """The door of ``credentials``, for :class:`~cogno_aegis.principals.guard.AccessGuard`.

    Its principals belong to one company and are never global. For the administrator the guard's
    ordinary questions are asked as well; for another role the list that opened the route was the
    whole answer, and a route that asks the role again inside still refuses."""

    def _principal(grant: CallGrant) -> Principal:
        return Principal(actor=actor_prefix + grant.link_id, is_global_admin=False,
                         tenant_id=grant.tenant_id, role=grant.role)

    def _covers(grant: CallGrant, call: RouteCall) -> bool:
        return grant.covers(call.method, call.template, call.tenants)

    return CallDoor(registry=credentials, credential=credential, principal_of=_principal,
                    covers=_covers, refusal=refusal,
                    settles=lambda principal: principal.role != credentials.policy.roles.admin)
