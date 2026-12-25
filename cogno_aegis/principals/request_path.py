"""
cogno_aegis.principals.request_path — the full path of the route that answers a request.

A route knows its own end of the path and no more: ``/plans``, for what is served at
``/internal/plans`` because its router was included with a prefix, or its application is mounted. A
guard that decides by that end reads one route's rules for another. So the template here has every
mount, every prefix and the route's own path, as the OUTERMOST application serves it. What is before
that application is not part of it: the prefix a proxy adds (``root_path``) is in no template.

Where the framework keeps the pieces changes from one version to the next, so what is read is also
PROVED: the template has to spell the whole address, with the values the route was given. An end of
the path spells only an end, and a template that is not proved is no template.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Dict, Iterator, Optional, Tuple

#: Mounts inside mounts. An application mounted in itself has no last one.
_MAX_MOUNTS = 16


def full_template(request: Any) -> str:
    """The full path template of the route that answers ``request``, or ``""`` when nobody can tell,
    which is in no list and which the dependencies refuse."""
    try:
        return _proved(request.scope)
    except Exception:  # noqa: BLE001 — a scope nobody can read names no route
        return ""


def _proved(scope: Dict[str, Any]) -> str:
    address, root = scope["path"], scope.get("root_path") or ""
    values = scope.get("path_params") or {}
    within = address == root or address.startswith(root + "/")
    if not _mounts_are_marked():
        return ""
    if "app_root_path" not in scope:            # no mount was crossed: `root` is the proxy's
        template = _own_path(scope)
        return template if _spells(template, address[len(root):] if within else address, values) else ""
    before = scope["app_root_path"] or ""       # the proxy's; the mounts are what `root` adds to it
    if not within or not root.startswith(before):
        return ""
    address = address[len(before):]
    template = _mounts(scope, root[len(before):], address) + _own_path(scope)
    # A value that is in no part of the template is a mount's that was not found.
    return template if _spells(template, address, values) and len(_pattern(template)[1]) == len(values) else ""


@lru_cache(maxsize=1)
def _mounts_are_marked() -> bool:
    """Does a mount still leave in the scope where it is? A version that stopped would be taken for one
    with no mounts, and the end of a path for the whole of it."""
    from starlette.routing import Mount
    left = Mount("/a", routes=[]).matches({"type": "http", "path": "/p/a/b", "root_path": "/p"})[1]
    return (left.get("app_root_path"), left.get("root_path")) == ("/p", "/p/a")


def _own_path(scope: Dict[str, Any]) -> str:
    """The path of the route inside its application, with the prefixes it was included under. Some
    versions copy an included route with its whole path, and others keep that path beside it."""
    route = scope["route"]
    beside = scope.get("fastapi", {}).get("effective_route_context")
    return beside.path if getattr(beside, "original_route", None) is route else route.path


@lru_cache(maxsize=1024)
def _pattern(template: str) -> Tuple[Any, Dict[str, Any]]:
    """How the framework reads ``template``. A parameter that is there twice is a ``ValueError``."""
    from starlette.routing import compile_path
    pattern, _, convertors = compile_path(template)
    return pattern, convertors


def _spells(template: str, address: str, values: Dict[str, Any]) -> bool:
    """Is ``address`` the whole of ``template``, with these values in it?"""
    pattern, convertors = _pattern(template)
    found = pattern.match(address)
    return found is not None and all(
        name in values and values[name] == convertors[name].convert(text)
        for name, text in found.groupdict().items())


def _mounts(scope: Dict[str, Any], spelled: str, address: str) -> str:
    """The template of the mounts whose addresses, one inside the other, are ``spelled``: found as
    the framework finds them, the first that matches at each level, from the outermost application
    (``scope["router"]``). ``ValueError`` when they cannot be followed."""
    template, routes = "", scope["router"].routes
    for _ in range(_MAX_MOUNTS + 1):
        if not spelled:
            return template
        path, taken, routes = _first_mount(scope, routes, address)
        template, spelled, address = template + path, spelled[len(taken):], address[len(taken):]
    raise ValueError("the mounts of this address cannot be followed")


def _first_mount(scope: Dict[str, Any], routes: Any, address: str) -> Tuple[str, str, Any]:
    """The first of ``routes`` that takes ``address`` for an application below it: its path, what it
    took of the address, and the routes of that application. A route of a kind nobody knows could be
    one, so it ends the search."""
    from starlette.routing import Host, Match, Mount, Route, WebSocketRoute
    for route, served in _as_served(routes):
        if isinstance(route, Host):
            if served.matches(scope)[0] is Match.FULL:
                return "", "", served.routes
        elif isinstance(route, Mount):
            found = _pattern(served.path + "/{path:path}")[0].match(address)
            if found is not None:
                return served.path, address[:len(address) - len(found["path"]) - 1], served.routes
        elif not isinstance(route, (Route, WebSocketRoute)):
            break
    raise ValueError("no mount takes this address")


def _as_served(routes: Any) -> Iterator[Tuple[Any, Any]]:
    """Each of ``routes``, and the same one with the prefix it is served under. In the versions that
    keep an included router whole, the framework itself opens it."""
    from fastapi import routing
    opened: Optional[Any] = getattr(routing, "iter_route_contexts", None)
    for one in routes if opened is None else opened(routes):
        yield getattr(one, "original_route", one), getattr(one, "starlette_route", None) or one
