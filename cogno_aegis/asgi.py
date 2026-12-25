"""
cogno_aegis.asgi — guards in front of a route of an ASGI application.

* :class:`InternalOnlyMiddleware` keeps a set of paths (a metrics endpoint, a debug page) for
  whoever holds a key. Everybody else reads the 404 of a path that is not there.
* :class:`GatewayOnlyMiddleware` is for a route that believes what the request says about its
  caller (which tenant, which role), and so may only be called by the trusted gateway that wrote
  it. The gateway holds a shared secret; without one the route is closed.
  :func:`make_gateway_guard` is the same rule as a FastAPI dependency.

**Nothing in a request proves that it started on this machine.** A reverse proxy or a tunnel on
the same machine opens a local connection for every visitor. It adds a header that says so only if
it was told to, and the ``Host`` it passes on is the visitor's to choose, or a local name of its
own. So a caller on this machine sends ``Authorization: Bearer <key>`` like any other, and with no
key configured nobody gets in. The one door with no key is ``local_without_key=True``, for a host
that knows nothing on its machine relays requests; :func:`is_internal_request` is what it looks at.

**A path is compared as the application behind reads it:** with its ``root_path`` and without it,
and in every spelling that its router, or a file server mounted on it, takes for the same path. A
``.`` is a name to the first and nothing to the second, so it is read both ways, and one guarded
reading is enough. The middlewares answer before the router is asked, so a refusal is the same for
every method and body. One that may lead somewhere else than it says (it has a ``..``, a backslash or
a NUL in it, or an escape that hides one of them) is refused like a guarded one, whatever it is for:
``/files/../<folder>`` is the folder that ``/files`` serves, and only the file server knows its name.

**The work a path can ask for is bounded.** The first 64 segments of it are compared, of its first
8192 characters. A longer one passes when these already say that it is no guarded path; when they do
not (``/./././`` and so on), it is refused like a guarded one.

Keys and secrets are the host's: this module reads no environment, and it never logs what a request
carried, a path or an address.
"""

from __future__ import annotations

import ipaddress
import itertools
import json
import logging
import re
import urllib.parse
from typing import (
    Any,
    Awaitable,
    Callable,
    Iterable,
    Iterator,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from cogno_aegis.errors import MissingExtraError
from cogno_aegis.hmac_auth import compare_secret, is_blank_secret

logger = logging.getLogger(__name__)

Secret = Union[str, bytes, None]
#: A key, or a function that returns it, called at each request so that a rotated key counts at once.
KeySource = Union[Secret, Callable[[], Secret]]

#: Any of these means somebody relayed the request. None of them means nothing: a proxy adds what
#: it was configured to add.
FORWARDED_HEADERS = frozenset({
    b"forwarded", b"x-forwarded-for", b"x-forwarded-host", b"x-forwarded-proto",
    b"x-forwarded-port", b"x-forwarded-server", b"x-real-ip", b"via", b"cf-connecting-ip",
    b"true-client-ip", b"x-original-host", b"x-original-forwarded-for"})

#: A ``Host`` header: a bracketed address or a name, then an optional port. Nothing after it.
_HOST = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[^\[\]:/@?#\\\s]+)(?::[0-9]*)?")
#: A path parameter that may hold a ``/``: ``path``, and any convertor this module does not know.
_SPANNING = re.compile(r"\{[^}]*:(?!(?:str|int|float|uuid)\})")
#: How many wrappers around an application are looked through for its own ``root_path``.
_MAX_WRAPPERS = 32
#: How much of a path, or of a ``root_path``, is compared: so many characters of it, and so many
#: segments, the empty one before its first ``/`` among them.
_MAX_CHARACTERS, _MAX_SEGMENTS = 8192, 64

#: The characters of a header's name (RFC 9110 §5.6.2).
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def _is_loopback(host: Any) -> bool:
    if not isinstance(host, str):
        return False
    name = host.strip().strip("[]").rstrip(".").lower()
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _same(presented: str, secret: Union[str, bytes]) -> bool:
    """Constant-time equality in which a value that has no bytes matches nothing."""
    try:
        return compare_secret(presented, secret) is True
    except UnicodeError:
        return False


# ── the paths ────────────────────────────────────────────────────────────────────────
#: The segments a path must begin with, with none of ``_IDLE``; ``None`` is any one segment.
_Pattern = Tuple[Optional[str], ...]
#: The segments of a path that was asked for; ``None`` is a rest that was not read.
_Parts = List[Optional[str]]
#: The segments that a file server leaves out. To a router they are names like any other.
_IDLE = ("", ".")


def _may_climb(path: str) -> bool:
    """Could a program behind the guard take this path out of the folder, or the prefix, it names? It
    has a ``..``, a backslash or a NUL, as the server decoded it or decoded once more, or an escape
    that hides an absolute path."""
    return "/%2f" in path.lower() or any(
        "\0" in one or "\\" in one or ".." in re.split(r"[/\n]", one)
        for one in (path, urllib.parse.unquote(path)))


def _pattern(path: Any) -> _Pattern:
    """A path, or a route template, as a :data:`_Pattern`: ``{name}`` stands for one segment and
    ``{rest:path}`` for whatever follows. Where a template is ambiguous the pattern covers more,
    never less."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("a guarded path must be a string that starts with '/'")
    if _may_climb(path):
        raise ValueError("a guarded path is written plainly: no '..', no backslash, no NUL")
    out: List[Optional[str]] = []
    for part in path.split("/"):
        if _SPANNING.search(part):
            if not part.startswith("{"):
                raise ValueError("a path parameter that spans segments must start its own")
            break
        if part not in _IDLE:
            out.append(None if "{" in part else part)
    return tuple(out)


def _roots(app: Any, scope: Any) -> List[str]:
    """Every ``root_path`` the router may take off a path: the one the server gave, and the
    application's own, which it puts in the scope only after a guard around it has run. One that
    ends in a slash is here with it and without it."""
    found = [scope.get("root_path")]
    for _ in range(_MAX_WRAPPERS):
        if app is None:
            break
        found.append(getattr(app, "root_path", None))
        app = getattr(app, "app", None)
    given = [root for root in found if isinstance(root, str) and root]
    return given + [root.rstrip("/") for root in given if root.endswith("/")]


def _without(path: str, root: str) -> str:
    """What a router compares: the path after ``root``, or the whole of one not under it."""
    return path[len(root):] if path == root or path.startswith(root + "/") else path


def _segments(path: str) -> _Parts:
    """The segments of a path up to the caps, and one ``None`` for whatever comes after them."""
    parts: _Parts = [*path[:_MAX_CHARACTERS].split("/", _MAX_SEGMENTS)]
    if len(path) > _MAX_CHARACTERS or len(parts) > _MAX_SEGMENTS:
        parts[-1] = None                                     # the last one may be cut in two
    return parts


def _spellings(paths: Iterable[str]) -> List[_Parts]:
    """The segments of each path, as it is and without the line breaks and slashes at its end: a
    router matches a path that ends in one as if it did not, and a file server drops the slashes."""
    return [_segments(one) for one in {end for path in paths for end in (path, path.rstrip("/\n"))}]


def _reached(pattern: _Pattern, parts: Iterable[Optional[str]]) -> Iterator[Set[int]]:
    """How much of ``pattern`` the segments may stand for, up to each of them. One in ``_IDLE`` is
    read both ways, whatever its neighbours were read as: ``/{name}/x`` is reached by ``/./x``, by
    ``/a/./x`` and by ``/././x``. A rest that was not read may be the whole of what is missing. The
    walk ends at the segment that leaves nothing to reach."""
    at = {0}
    for part in parts:
        if part is None:
            yield set(range(len(pattern) + 1))
            return
        onward = {n + 1 for n in at if n < len(pattern)
                  and (part if pattern[n] is None else pattern[n] == part)}
        at = onward | at if part in _IDLE else onward
        yield at
        if not at:
            return


def _under(pattern: _Pattern, spellings: Sequence[_Parts]) -> bool:
    return any(len(pattern) in at for parts in spellings for at in _reached(pattern, parts))


def _under_past_mounts(pattern: _Pattern, spellings: Sequence[_Parts]) -> bool:
    """:func:`_under` where an application that is mounted may read the path from its beginning,
    the prefix it is mounted on included: the pattern is cut wherever a prefix may end, and the
    path has to be under every piece. It covers more than one application does, never less."""
    reached = {0}
    for end in range(1, len(pattern) + 1):
        if any(_under(pattern[start:end], spellings) for start in reached):
            reached.add(end)
    return len(pattern) in reached


# ── a guard in front of the router ───────────────────────────────────────────────────
#: The status, the headers and the body of a refusal.
_Answer = Tuple[int, List[Tuple[bytes, bytes]], bytes]


def _answer(status: int, detail: str, *headers: Tuple[bytes, bytes]) -> _Answer:
    body = json.dumps({"detail": detail}, ensure_ascii=False, separators=(",", ":")).encode()
    return status, [(b"content-length", str(len(body)).encode()),
                    (b"content-type", b"application/json"), *headers], body


_NOT_FOUND = _answer(404, "Not Found")


class _PathGuard:
    """Asks :meth:`_refusal` about every request for ``paths``, each one and everything under it, and
    for a path that :func:`_may_climb`, before the application sees it. Every other path passes
    untouched."""

    def __init__(self, app: Any, paths: Iterable[str]) -> None:
        if isinstance(paths, (str, bytes)):
            raise TypeError("paths must be a list of paths, not one string")
        self.app = app
        self._paths = tuple(_pattern(path) for path in paths)
        if not self._paths:
            raise ValueError("paths is empty: there would be nothing to guard")

    def _refusal(self, scope: Any) -> Optional[_Answer]:
        raise NotImplementedError

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        asked = scope["type"] in ("http", "websocket") and self._covers(scope)
        refused = self._refusal(scope) if asked else None
        if refused is None:
            await self.app(scope, receive, send)
        elif scope["type"] == "websocket":                   # as for a path that is not there
            await send({"type": "websocket.close", "code": 1000, "reason": ""})
        else:
            status, headers, body = refused
            await send({"type": "http.response.start", "status": status, "headers": list(headers)})
            await send({"type": "http.response.body", "body": body})

    def _covers(self, scope: Any) -> bool:
        path = scope.get("path")
        if not isinstance(path, str) or (path and not path.startswith("/")) or _may_climb(path):
            return True                                      # not a path anybody can compare
        roots = _roots(self.app, scope)
        read = {path, urllib.parse.unquote(path)}            # and as one that decodes it again
        seen = {_without(one, root) for one in read for root in roots} or read
        under = _under
        if (roots and seen & read) or any(one.rstrip("/").endswith("\n") for one in read):
            # What a mount takes off a path is not at the start of one like these.
            seen |= read
            under = _under_past_mounts
        spellings = _spellings(seen)
        return any(under(pattern, spellings) for pattern in set(self._listed(roots)))

    def _listed(self, roots: Iterable[str]) -> Iterable[_Pattern]:
        """The guarded paths, and without the ``root_path`` those that were listed with it, or with
        the end of it: a mount may be inside another, or under a prefix the list knows nothing of. A
        parameter stands for any one segment there too, since inside ``/t/{tenant}`` the
        ``root_path`` is ``/t/acme``. One that is itself under a guarded path leaves nothing open."""
        yield from self._paths
        for parts in map(_segments, roots):
            for pattern, start in itertools.product(self._paths, range(len(parts))):
                reached = list(_reached(pattern, parts[start:]))
                if any(len(pattern) in at for at in reached):
                    yield ()
                yield from (pattern[done:] for done in reached[-1])


# ── the key, or this machine ─────────────────────────────────────────────────────────
def is_internal_request(scope: Any) -> bool:
    """Does this request LOOK like one that started on this machine? The peer is loopback, it has
    no header of :data:`FORWARDED_HEADERS`, and its ``Host`` names this machine. One with no peer,
    with two ``Host`` headers or with a header that cannot be read does not.

    **It is no proof.** Behind a reverse proxy or a tunnel on this machine that adds no header, the
    request of any visitor can look the same. Let nobody in for this alone unless nothing on the
    machine relays requests to the application."""
    try:
        client = scope.get("client")
        if not client or not _is_loopback(client[0]):
            return False
        headers = [(bytes(name).lower(), bytes(value)) for name, value in scope.get("headers") or ()]
    except Exception:  # noqa: BLE001 — a scope nobody can read is not from here
        return False
    if any(name in FORWARDED_HEADERS for name, _ in headers):
        return False
    hosts = [value.decode("latin-1").strip() for name, value in headers if name == b"host"]
    named = _HOST.fullmatch(hosts[0]) if len(hosts) == 1 else None
    return named is not None and _is_loopback(named.group(1))


def has_bearer_key(scope: Any, key: Secret) -> bool:
    """Does the request carry ``key`` as its bearer token? Compared in constant time. A blank key
    (:func:`cogno_aegis.is_blank_secret`) is no key: nothing matches it."""
    if not isinstance(key, (str, bytes)) or is_blank_secret(key):
        return False
    expected = key.strip()
    try:
        for name, value in scope.get("headers") or ():
            if bytes(name).lower() == b"authorization":
                scheme, _, token = bytes(value).decode("latin-1").partition(" ")
                if scheme.lower() == "bearer" and _same(token.strip(), expected):
                    return True
    except Exception:  # noqa: BLE001 — a header nobody can read carries no key
        return False
    return False


class InternalOnlyMiddleware(_PathGuard):
    """404 on ``paths``, each one and everything under it, unless the request carries ``key``
    (:func:`has_bearer_key`). Every other path passes untouched, unless it may lead somewhere else than
    it says (a ``..``, a backslash, a NUL): that one needs the key too.

    ``paths`` are paths or route templates, with the application's ``root_path`` or without it;
    ``"/"`` is the whole application. One that could not be guarded, and an empty list, raise
    ``ValueError`` here instead of being left out.

    ``key`` is a string, a function that returns one (called at each request), or ``None``. With
    ``None`` or a blank one nobody holds it, and the paths are closed to everybody. A function that
    fails opens nothing: the request is refused and the class of the failure logged.

    ``local_without_key`` also lets in, with no key, a request that looks local
    (:func:`is_internal_request`). **It is unsafe wherever a reverse proxy or a tunnel on this
    machine reaches the application**, because the request of a stranger can look local there. Only
    the literal ``True`` turns it on.

    What was configured is said once, as a warning, when the guard is built: that nobody holds the key,
    because it is missing or blank, and that the door with no key is open. A function that returns the
    key is not asked then, so nothing is said about it."""

    def __init__(self, app: Any, *, paths: Iterable[str], key: KeySource = None,
                 local_without_key: bool = False) -> None:
        super().__init__(app, paths)
        if key is not None and not isinstance(key, (str, bytes)) and not callable(key):
            raise TypeError("key must be a string, a function that returns one, or None")
        self._key = key
        self._local = local_without_key is True
        if self._local:
            logger.warning("event=internal_open_to_local — built with local_without_key: a request that "
                           "looks local gets in with no key, and behind a proxy or a tunnel all of them may")
        if not callable(key) and is_blank_secret(key):
            logger.warning("event=internal_no_key reason=%s — nobody holds this key, so it lets nobody in",
                           "blank" if key else "missing")

    def _refusal(self, scope: Any) -> Optional[_Answer]:
        if self._local and is_internal_request(scope):
            return None
        return None if has_bearer_key(scope, self._current_key()) else _NOT_FOUND

    def _current_key(self) -> Secret:
        if not callable(self._key):
            return self._key
        try:
            return self._key()
        except Exception as exc:  # noqa: BLE001 — no key to compare with is no way in
            logger.warning("event=internal_key_unreadable error=%s", type(exc).__name__)
            return None


def added_paths(app: Any, before: Iterable[Any]) -> List[str]:
    """The paths of the routes added to ``app`` since ``before``, for :class:`InternalOnlyMiddleware`
    to guard whatever a plugin mounted. ``before`` is a copy, ``list(app.router.routes)``, made
    before the plugin ran.

    Raises ``ValueError`` rather than leave anything out: for the list of the application itself in
    place of a copy, for a plugin that added nothing, and for a new route that has no path of its
    own (a router included whole, a host, a folder of files served as the site), whose paths the
    host writes down itself. What a plugin adds to a router or an application that was already
    mounted is not a new route here."""
    routes = app.router.routes
    if before is routes:
        raise ValueError("before must be a copy of the routes, made before the plugin ran")
    old = list(before)                                       # held, so that no id is used again
    known = {id(route) for route in old}
    out: List[str] = []
    for route in (*routes, *getattr(app.router, "_low_priority_routes", ())):
        if id(route) in known:
            continue
        path = getattr(route, "path", None)
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("a new route has no path of its own (a router included whole, a host): "
                             "pass the paths to guard yourself")
        out.append(path)
    if not out:
        raise ValueError("no route was added: there is no path to guard")
    return out


# ── the gateway's secret ─────────────────────────────────────────────────────────────
class _Gateway:
    """What both forms of the gateway guard decide, and log."""

    def __init__(self, secret: Secret, header: str, open_without_secret: bool) -> None:
        if secret is not None and not isinstance(secret, (str, bytes)):
            raise TypeError("secret must be a string or None")
        if not isinstance(header, str) or not _HEADER_NAME.fullmatch(header):
            raise ValueError("header must be the name of an HTTP header")
        self.header = header
        self.secret = secret or None
        self._open = self.secret is None and open_without_secret is True
        if self._open:
            logger.warning("event=gateway_open header=%s — built with no secret and opened on "
                           "purpose: whoever reaches the route is believed about who they are", header)
        elif self.secret is None:
            logger.info("event=gateway_closed header=%s — no secret was given: the route answers 404",
                        header)
        elif is_blank_secret(self.secret):
            # Not turned into "no secret": the switch would then open the route to everybody.
            logger.warning("event=gateway_blank_secret header=%s — the secret given is only blanks: "
                           "nothing matches it, and every request is refused", header)

    def refusal(self, presented: Optional[str]) -> Optional[int]:
        """``None`` for a request to let in, else the status that refuses it."""
        if self._open:
            return None
        if self.secret is None:
            logger.warning("event=gateway_denied header=%s reason=closed", self.header)
            return 404
        if presented and _same(presented, self.secret):
            return None
        logger.warning("event=gateway_denied header=%s reason=%s", self.header,
                       "mismatch" if presented else "missing")
        return 401


class GatewayOnlyMiddleware(_PathGuard):
    """Lets only the caller that sends ``secret`` in ``header`` reach ``paths``, each one and
    everything under it. Every other path passes untouched, unless it may lead somewhere else than it
    says (a ``..``, a backslash, a NUL): that one needs the secret too.

    * ``secret`` set: the header must equal it (constant time), else 401 with ``detail`` and the
      header's name in ``WWW-Authenticate``. ``open_without_secret`` is ignored: a secret that is
      configured is never disarmed by a switch.
    * ``secret`` set, and nothing but blanks (:func:`cogno_aegis.is_blank_secret`): 401 to everybody.
      It was meant to be a secret, so ``open_without_secret`` does not open it either.
    * ``secret`` missing (``None`` or empty): the 404 of a path that is not there.
    * ``secret`` missing and ``open_without_secret`` the literal ``True``: everybody gets in, and
      so does whatever identity they claim. It is for a development machine, and it warns when it
      is built. No other value opens it, however true it looks.

    The answer comes before the router and before the body is read: one refusal, the same for every
    method and whatever was sent, so a closed route does not show that it exists.

    ``header`` is required, so that two deployments do not share a name nobody chose; ``paths`` are
    those of :class:`InternalOnlyMiddleware`. A guard that is closed, open or has a blank secret says so
    once, when it is built; each refusal is logged with a closed reason (``missing``, ``mismatch``,
    ``closed``) and the header's name, never what it held."""

    def __init__(self, app: Any, *, paths: Iterable[str], secret: Secret, header: str,
                 open_without_secret: bool = False, detail: str = "Unauthorized") -> None:
        super().__init__(app, paths)
        self._gateway = _Gateway(secret, header, open_without_secret)
        self._name = header.lower().encode()
        self._unauthorized = _answer(401, detail, (b"www-authenticate", header.encode()))

    def _refusal(self, scope: Any) -> Optional[_Answer]:
        status = self._gateway.refusal(self._presented(scope))
        return None if status is None else self._unauthorized if status == 401 else _NOT_FOUND

    def _presented(self, scope: Any) -> Optional[str]:
        """What the header holds. Two of them are one value, as HTTP reads them, and not the secret."""
        try:
            held = [bytes(value).decode("latin-1") for name, value in scope.get("headers") or ()
                    if bytes(name).lower() == self._name]
        except Exception:  # noqa: BLE001 — a header nobody can read carries no secret
            return None
        return ", ".join(held)


#: What :func:`make_gateway_guard` returns: a dependency for ``Depends``.
GatewayGuard = Callable[..., Awaitable[None]]


def make_gateway_guard(secret: Secret, *, header: str, open_without_secret: bool = False,
                       detail: str = "Unauthorized") -> GatewayGuard:
    """The rule of :class:`GatewayOnlyMiddleware`, with the same arguments, as a FastAPI dependency
    of one route.

    A dependency runs after the router chose the route and after the body was parsed. So it keeps
    the route from running, and does not hide it: another method still reads 405 and a body that is
    not JSON 422, with the secret or without it. Where that matters, and always for a route that may
    be closed, put the middleware in front. Needs the ``fastapi`` extra."""
    gateway = _Gateway(secret, header, open_without_secret)
    try:
        from fastapi import Header, HTTPException
    except ImportError as exc:
        raise MissingExtraError("fastapi", "fastapi") from exc

    if gateway.secret is None:
        async def _without_secret() -> None:
            if gateway.refusal(None) is not None:
                raise HTTPException(404, "Not Found")

        return _without_secret

    async def _require(presented: Optional[str] = Header(default=None, alias=header.lower())) -> None:
        if gateway.refusal(presented) is not None:
            raise HTTPException(401, detail, headers={"WWW-Authenticate": header})

    return _require
