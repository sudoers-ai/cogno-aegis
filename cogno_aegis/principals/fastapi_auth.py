"""
cogno_aegis.principals.fastapi_auth — the guard as FastAPI dependencies.

* :func:`make_access_dependency` — the credential, the company and the role, for a router;
* :func:`require_tenant_admin` — for a router whose reads need the administrator too;
* :func:`require_active_login` — reads the login behind the token again.

They compose (``require_tenant_admin(require_active_login(auth, …), …)``) and FastAPI resolves each
once per request. A dependency of a router runs before the endpoint and before the body is read.

Needs the ``fastapi`` extra. The import is inside each function, so this module loads without it.
"""

# No `from __future__ import annotations` here: FastAPI reads the annotations of the dependencies
# below, and the names in them are imported inside the functions.

from typing import Any, Awaitable, Callable, Optional

from cogno_aegis.principals.errors import AccessRefused, MissingPackageError
from cogno_aegis.principals.guard import AccessGuard, RouteCall
from cogno_aegis.principals.login import ActiveLoginCheck
from cogno_aegis.principals.tokens import LoginClaims, Principal

#: What the functions below return: a dependency for ``Depends``.
AccessDependency = Callable[..., Awaitable[Principal]]


def _needs_fastapi() -> None:
    try:
        import fastapi  # noqa: F401
    except ImportError as exc:
        raise MissingPackageError("fastapi", "fastapi") from exc


def _answer(refused: AccessRefused) -> Exception:
    from fastapi import HTTPException
    return HTTPException(refused.status, refused.detail, headers=refused.headers)


def route_call(request: Any, *, tenant_param: str = "tenant_id") -> RouteCall:
    """What a guard asks about ``request``: its method, the template of the route that answers it
    and the companies under ``tenant_param``. No route is the empty template, which is in no list."""
    in_path = request.path_params.get(tenant_param)
    return RouteCall(method=request.method,
                     template=getattr(request.scope.get("route"), "path", "") or "",
                     path_tenant=None if in_path is None else str(in_path),
                     query_tenants=tuple(request.query_params.getlist(tenant_param)))


def make_access_dependency(guard: AccessGuard, *, tenant_param: str = "tenant_id") -> AccessDependency:
    """A dependency that returns the :class:`Principal` of the request, or answers ``401`` or
    ``403``. The credential is the bearer token of the ``Authorization`` header."""
    _needs_fastapi()
    from fastapi import Depends, Request
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
    bearer = HTTPBearer(auto_error=False)

    async def _authenticate(
            presented: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    ) -> Principal:
        try:
            return guard.authenticate(presented.credentials if presented else "")
        except AccessRefused as refused:
            raise _answer(refused) from None

    async def _guard(request: Request,
                     principal: Principal = Depends(_authenticate)) -> Principal:
        try:
            return guard.authorize(principal, route_call(request, tenant_param=tenant_param))
        except AccessRefused as refused:
            raise _answer(refused) from None

    return _guard


def require_tenant_admin(auth: AccessDependency, guard: AccessGuard, *,
                         tenant_param: str = "tenant_id") -> AccessDependency:
    """``auth``, and then the administrator of the company in the path, on EVERY method: for a
    router whose reads carry the company's own content. A route with no company in its path is
    refused to whoever does not manage all of them."""
    _needs_fastapi()
    from fastapi import Depends, Request

    async def _tenant_admin(request: Request,
                            principal: Principal = Depends(auth)) -> Principal:
        call = route_call(request, tenant_param=tenant_param)
        try:
            guard.require_tenant_admin(principal, call.path_tenant, call)
        except AccessRefused as refused:
            raise _answer(refused) from None
        return principal

    return _tenant_admin


def require_active_login(auth: AccessDependency, logins: ActiveLoginCheck,
                         guard: AccessGuard) -> AccessDependency:
    """``auth``, and then the login behind the token, read again. To be handed to EVERY router that
    accepts the token, so that no route has to remember it.

    A principal with no login (:meth:`AccessGuard.is_login`) is let through. The order is on
    purpose: a call that is refused for its company or its role costs no read of the store."""
    _needs_fastapi()
    from fastapi import Depends

    async def _active_login(principal: Principal = Depends(auth)) -> Principal:
        if guard.is_login(principal):
            try:
                await logins.require_active(principal.actor, LoginClaims.of_principal(principal))
            except AccessRefused as refused:
                raise _answer(refused) from None
        return principal

    return _active_login
