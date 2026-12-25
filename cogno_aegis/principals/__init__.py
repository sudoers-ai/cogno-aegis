"""
cogno_aegis.principals — who is calling, and what they may do.

Nothing here knows a role, a route or a company of its own: the host's tables come in as arguments.
What the library fixes is the direction of every doubt, which is a refusal.

* :mod:`~cogno_aegis.principals.roles` — what a role name means (:class:`RoleSet`,
  :class:`LoginRoles`). Unknown, blank or malformed is the least privileged;
* :mod:`~cogno_aegis.principals.resolvers` — from a request to a caller and a company;
* :mod:`~cogno_aegis.principals.tokens` — the signed token of a login (``jwt`` extra);
* :mod:`~cogno_aegis.principals.login` — the login behind the token, read again;
* :mod:`~cogno_aegis.principals.guard` — may this caller make this call;
* :mod:`~cogno_aegis.principals.fastapi_auth` — the guard as dependencies (``fastapi`` extra);
* :mod:`~cogno_aegis.principals.request_path` — the full path of a route, with its mounts and prefixes;
* :mod:`~cogno_aegis.principals.request_body` — the companies a body names, up to a size and a time;
* :mod:`~cogno_aegis.principals.internal_calls` — a credential that lives for one call;
* :mod:`~cogno_aegis.principals.marking` — who may give or take a role or a persona;
* :mod:`~cogno_aegis.principals.grants` — who may reach a persona that administers;
* :mod:`~cogno_aegis.principals.company_status` — may this company still be served.
"""

from cogno_aegis.principals.company_status import company_disabled, disabled_from_settings
from cogno_aegis.principals.errors import (
    AccessRefused,
    CallRefused,
    MissingPackageError,
    NoCredentialError,
    RequestRefused,
    ReservedIdError,
    TokenRefused,
)
from cogno_aegis.principals.grants import (
    adds_admin_mark,
    admin_class_ids,
    admin_grants,
    admin_reach,
    admin_turn_grants,
    is_admin_class,
)
from cogno_aegis.principals.guard import AccessGuard, CallDoor, RouteCall, RouteTable
from cogno_aegis.principals.internal_calls import (
    CallCredentials,
    CallGrant,
    CallPolicy,
    LinkCallCredentials,
    link_call_door,
)
from cogno_aegis.principals.login import ActiveLoginCheck
from cogno_aegis.principals.marking import (
    AdminMarks,
    MarkingRefused,
    MarkingRule,
    check_marking_authority,
    is_global_admin,
)
from cogno_aegis.principals.resolvers import (
    ApiKeyTenantResolver,
    HeaderIdentityResolver,
    IdentityDirectory,
    IdentityFactory,
    IdentityResolver,
    IdentityStore,
    InMemoryIdentityStore,
    ServerMark,
    StaticTenantResolver,
    TenantResolver,
    in_reserved_ids,
    patch_refusal,
)
from cogno_aegis.principals.roles import LoginRoles, RoleSet
from cogno_aegis.principals.tokens import LoginClaims, Principal, TokenVerifier, token_claims

__all__ = [
    # roles
    "RoleSet",
    "LoginRoles",
    # resolvers
    "ApiKeyTenantResolver",
    "HeaderIdentityResolver",
    "IdentityDirectory",
    "IdentityFactory",
    "IdentityResolver",
    "IdentityStore",
    "InMemoryIdentityStore",
    "ServerMark",
    "StaticTenantResolver",
    "TenantResolver",
    "in_reserved_ids",
    "patch_refusal",
    # tokens and logins
    "Principal",
    "LoginClaims",
    "TokenVerifier",
    "token_claims",
    "ActiveLoginCheck",
    # the guard
    "AccessGuard",
    "RouteCall",
    "RouteTable",
    "CallDoor",
    # calls the server makes to itself
    "CallCredentials",
    "CallGrant",
    "CallPolicy",
    "LinkCallCredentials",
    "link_call_door",
    # marking
    "AdminMarks",
    "MarkingRule",
    "check_marking_authority",
    "is_global_admin",
    # grants
    "adds_admin_mark",
    "admin_class_ids",
    "admin_grants",
    "admin_reach",
    "admin_turn_grants",
    "is_admin_class",
    # companies
    "company_disabled",
    "disabled_from_settings",
    # errors
    "AccessRefused",
    "CallRefused",
    "MarkingRefused",
    "MissingPackageError",
    "NoCredentialError",
    "RequestRefused",
    "ReservedIdError",
    "TokenRefused",
]
