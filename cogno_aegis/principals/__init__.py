"""
cogno_aegis.principals — who is calling, and what they may do.

Nothing here knows a role, a route or a company of its own: the host's tables come in as arguments.
What the library fixes is the direction of every doubt, which is a refusal.

* :mod:`~cogno_aegis.principals.roles` — what a role name means (:class:`RoleSet`,
  :class:`LoginRoles`). Unknown, blank or malformed is the least privileged.
"""

from cogno_aegis.principals.errors import (
    AccessRefused,
    CallRefused,
    MissingPackageError,
    NoCredentialError,
    RequestRefused,
    ReservedIdError,
    TokenRefused,
)
from cogno_aegis.principals.roles import LoginRoles, RoleSet

__all__ = [
    # roles
    "RoleSet",
    "LoginRoles",
    # errors
    "AccessRefused",
    "CallRefused",
    "MissingPackageError",
    "NoCredentialError",
    "RequestRefused",
    "ReservedIdError",
    "TokenRefused",
]
