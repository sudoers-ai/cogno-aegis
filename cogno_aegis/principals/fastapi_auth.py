"""
cogno_aegis.principals.fastapi_auth — the guard as FastAPI dependencies.

* :func:`make_access_dependency` — the credential, the company and the role, for a router;
* :func:`require_tenant_admin` — for a router whose reads need the administrator too;
* :func:`require_active_login` — reads the login behind the token again.

They compose (``require_tenant_admin(require_active_login(auth, …), …)``) and FastAPI resolves each
once per request. A dependency of a router runs before the endpoint. It reads the body of a route of
``body_scoped`` and of no other, up to a size and a time, when the credential, the role and the rest of
the call have already passed, and the endpoint can read it again.

The guard is asked about the FULL path of the route, so the templates of a :class:`RouteTable` are
written with the prefix of the router and the path of the mount. A request whose full path cannot be
told is a ``403`` for everybody, whatever its own end is. ``docs/GUARD.md`` says what a host declares.

Needs the ``fastapi`` extra. The import is inside each function, so this module loads without it.
"""

# No `from __future__ import annotations` here: FastAPI reads the annotations of the dependencies
# below, and the names in them are imported inside the functions.

import math
from dataclasses import replace
from typing import Any, Awaitable, Callable, Optional

from cogno_aegis.errors import MissingExtraError
from cogno_aegis.principals.errors import AccessRefused, NoCredentialError
from cogno_aegis.principals.guard import AccessGuard, RouteCall
from cogno_aegis.principals.login import ActiveLoginCheck
from cogno_aegis.principals.request_body import (BODY_DEADLINE_S, MAX_BODY_SIZE, BodyNotRead,
                                                 body_tenants)
from cogno_aegis.principals.request_path import full_template
from cogno_aegis.principals.tokens import LoginClaims, Principal

#: What the functions below return: a dependency for ``Depends``.
AccessDependency = Callable[..., Awaitable[Principal]]


def _needs_fastapi() -> None:
    try:
        import fastapi  # noqa: F401
    except ImportError as exc:
        raise MissingExtraError("fastapi", "fastapi") from exc


def _needs_a_guard(guard: Any) -> None:
    if guard is None:
        raise NoCredentialError("there is no guard: these routes cannot be served without one")


def _answer(refused: AccessRefused) -> Exception:
    from fastapi import HTTPException
    return HTTPException(refused.status, refused.detail, headers=refused.headers)


def route_call(request: Any, *, tenant_param: str = "tenant_id") -> RouteCall:
    """What a guard asks about ``request``: its method, the FULL template of the route that answers it
    (:func:`~cogno_aegis.principals.request_path.full_template`: every mount and every prefix, and not
    a proxy's) and the companies under ``tenant_param`` in the path and in the query, each time it is
    repeated. A route nobody can tell is the empty template. For the body, :func:`body_tenants`.

    A company that a route reads under another name, or in a header, is not seen here: its endpoint
    compares it with the principal's."""
    in_path = request.path_params.get(tenant_param)
    return RouteCall(method=request.method, template=full_template(request),
                     path_tenant=None if in_path is None else str(in_path),
                     query_tenants=tuple(request.query_params.getlist(tenant_param)))


def _known_call(request: Any, guard: AccessGuard, principal: Principal, tenant_param: str) -> RouteCall:
    """:func:`route_call`, or the refusal of a route nobody can tell: no list could be asked about it."""
    call = route_call(request, tenant_param=tenant_param)
    if not call.template:
        raise guard.unreadable("route", principal, call)
    return call


def make_access_dependency(guard: AccessGuard, *, tenant_param: str = "tenant_id",
                           max_body_size: int = MAX_BODY_SIZE,
                           body_deadline_s: float = BODY_DEADLINE_S) -> AccessDependency:
    """A dependency that returns the :class:`Principal` of the request, or answers ``401`` or
    ``403``. The credential is the bearer token of the ``Authorization`` header. With ``None`` for a
    guard there is no dependency (:class:`NoCredentialError`), here and below: an application that
    has nothing to check with does not get to serve the routes open.

    On a route of ``body_scoped``, a body of more than ``max_body_size`` bytes is a ``413`` and one that is
    not all here in ``body_deadline_s`` seconds a ``408``."""
    _needs_fastapi()
    _needs_a_guard(guard)
    if isinstance(max_body_size, bool) or not isinstance(max_body_size, int) or max_body_size < 1:
        raise ValueError("max_body_size must be a positive whole number")
    if (isinstance(body_deadline_s, bool) or not isinstance(body_deadline_s, (int, float))
            or not 0 < body_deadline_s < math.inf):         # NaN is within nothing
        raise ValueError("body_deadline_s must be a positive number of seconds")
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
            call = _known_call(request, guard, principal, tenant_param)
            if guard.awaits_body(principal, call):
                try:
                    named = await body_tenants(request, tenant_param=tenant_param, max_bytes=max_body_size,
                                               deadline_s=body_deadline_s)
                except BodyNotRead as over:
                    raise guard.unreadable(over.limit, principal, call) from None
                call = replace(call, body_tenants=named)
            return guard.authorize(principal, call)
        except AccessRefused as refused:
            raise _answer(refused) from None

    return _guard


def require_tenant_admin(auth: AccessDependency, guard: AccessGuard, *,
                         tenant_param: str = "tenant_id") -> AccessDependency:
    """``auth``, and then the administrator of the company in the path, on EVERY method: for a
    router whose reads carry the company's own content. A route with no company in its path is
    refused to whoever does not manage all of them."""
    _needs_fastapi()
    _needs_a_guard(guard)
    from fastapi import Depends, Request

    async def _tenant_admin(request: Request,
                            principal: Principal = Depends(auth)) -> Principal:
        try:
            call = _known_call(request, guard, principal, tenant_param)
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
    _needs_a_guard(guard)
    from fastapi import Depends

    async def _active_login(principal: Principal = Depends(auth)) -> Principal:
        if guard.is_login(principal):
            try:
                await logins.require_active(principal.actor, LoginClaims.of_principal(principal))
            except AccessRefused as refused:
                raise _answer(refused) from None
        return principal

    return _active_login
