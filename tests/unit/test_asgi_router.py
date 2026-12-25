"""The path guard against the real router, in process: no server, no network.

The oracle is the application with no guard. Whatever it serves on a guarded route, however the path
was written, a stranger in front of the guard is refused; and what it serves on an open route comes
through as it was, unless the path is one that may lead somewhere else (:func:`_climbs`)."""

import asyncio
import itertools
import random
import re
from urllib.parse import unquote, urlsplit

import pytest
from fastapi import APIRouter, FastAPI
from starlette.applications import Starlette
from starlette.routing import Match, Mount, Route, Router
from starlette.staticfiles import StaticFiles

from cogno_aegis import asgi
from cogno_aegis.asgi import GatewayOnlyMiddleware, InternalOnlyMiddleware

HIDDEN, OPEN = b"hidden", b"open"


def _says(what):
    class Endpoint:                                          # a class is an ASGI endpoint: no thread
        def __init__(self, scope, receive, send):
            self.send = send

        def __await__(self):
            return self._answer().__await__()

        async def _answer(self):
            await self.send({"type": "http.response.start", "status": 200, "headers": []})
            await self.send({"type": "http.response.body", "body": what})
    return Endpoint


#: Does the router that is installed take a path with a line break after it for the path without it?
#: Starlette does up to 1.11.0. Where it does not, the guard is only stricter than it has to be.
DROPS_A_LINE_BREAK = Route("/a", _says(OPEN)).matches(
    {"type": "http", "method": "GET", "path": "/a\n", "root_path": ""})[0] is Match.FULL

#: What is guarded, as a host lists it, and a path that reaches it.
GUARDED = {
    "/metrics": "/metrics", "/jobs/{job:int}/log": "/jobs/7/log", "/dump/{rest:path}": "/dump/a/b",
    "/stats": "/stats/numbers", "/mixed/closed": "/mixed/closed", "/mixed/{kind}/table":
    "/mixed/x/table", "/mixed/mixed/deep": "/mixed/mixed/deep", "/debug/{name}": "/debug/heap",
    "/api/rooms/{room}/turn": "/api/rooms/9/turn"}
OPENED = ("/", "/open", "/open/some", "/debug/", "/jobs/7", "/metricsx", "/mixed/open", "/statsx",
          "/api/rooms/9", "/api/rooms/9/view")


def _routes():
    hidden, open_ = _says(HIDDEN), _says(OPEN)
    return [
        Route("/", open_), Route("/open", open_), Route("/open/{name}", open_),
        Route("/debug/", open_), Route("/jobs/{job:int}", open_), Route("/metricsx", open_),
        Route("/statsx", open_), Route("/metrics", hidden), Route("/jobs/{job:int}/log", hidden),
        Route("/dump/{rest:path}", hidden), Route("/debug/{name}", hidden),
        Route("/api/rooms/{room}/turn", hidden), Route("/api/rooms/{room}", open_),
        Route("/api/rooms/{room}/view", open_),
        Mount("/stats", app=Router(routes=[Route("/", hidden), Route("/numbers", hidden)])),
        Mount("/mixed", app=Router(routes=[
            Route("/open", open_), Route("/closed", hidden), Route("/{kind}/table", hidden),
            Mount("/mixed", app=Router(routes=[Route("/deep", hidden)]))]))]


async def _get(app, path, root="", method="GET", headers=()):
    """``(status, headers, body)`` for a stranger. ``receive`` answers as a server's does: the request
    once, and then nothing until the answer is complete. One that never waits holds the event loop, and
    an application that listens for its caller while it answers has no turn to do it in."""
    sent, answered = [], asyncio.Event()
    request = iter([{"type": "http.request", "body": b"", "more_body": False}])

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and not message.get("more_body", False):
            answered.set()

    async def receive():
        for message in request:
            return message
        await answered.wait()
        return {"type": "http.disconnect"}
    await app({"type": "http", "method": method, "path": path, "root_path": root, "headers": headers,
               "query_string": b"", "client": ("203.0.113.9", 1), "server": ("a.example.com", 80),
               "scheme": "http", "http_version": "1.1"}, receive, send)
    return sent[0]["status"], dict(sent[0]["headers"]), b"".join(m.get("body", b"") for m in sent[1:])


async def test_an_application_that_listens_for_its_caller_has_its_turn_to_answer():
    """Starlette sends a file so from 1.8.0 on. Counted, not timed: a ``receive`` that never waits is
    asked ten times here, and without end there. The guard hands on the one it was given."""
    heard = []

    async def listens(scope, receive, send):
        async def listen():
            while len(heard) < 10 and "http.disconnect" not in heard:
                heard.append((await receive())["type"])
        listening = asyncio.create_task(listen())
        await asyncio.sleep(0)
        await _says(OPEN)(scope, receive, send)
        await listening
    assert (await _get(InternalOnlyMiddleware(listens, paths=["/closed"]), "/open"))[2] == OPEN
    assert heard == ["http.request", "http.disconnect"]


class _Rooted:
    """An application with a ``root_path`` of its own, which it writes in the scope as it is asked."""

    def __init__(self, app, root_path):
        self._inner, self.root_path = app, root_path

    async def __call__(self, scope, receive, send):
        if self.root_path:
            scope = {**scope, "root_path": self.root_path}
        await self._inner(scope, receive, send)


class _Wrapper:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        await self.app(scope, receive, send)


MARKS = ["\n", "\n\n", "/", "//", "///", "/\n", "\n/", "/.", "/./", "/..", "/../", "/x/../", "\r", "\r\n",
         "\t", " ", "\0", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029", "\uff0f", ";a=1", ";",
         "?a", "#a", "\\", "%", ".", ":", "%0A", "%0a", "%2F", "%2f", "%2E%2E%2F", "%250A", "%252F",
         "%5C", "%00", "%3B", "%C2%85", "x"]


def _written(path, *, every_character=True):
    """Other ways to write ``path``, decoded as a server decodes them: once."""
    yield path
    yield path.upper()
    yield path.swapcase()
    for mark in map(unquote, MARKS):
        for at in range(len(path) + 1):
            yield path[:at] + mark + path[at:]
    for one in ("//", "/./", "/x/../"):
        for end in ("", "\n", "/", "/\n", "\n/"):
            yield path.replace("/", one) + end               # every slash at once
            head, _, tail = path[1:].partition("/")
            yield f"/{head}{one}{tail}{end}"
    parts = path.split("/")
    for gone in range(1, len(parts)):                        # a segment short, or one said twice
        for end in ("", "\n", "\n/"):
            yield "/".join(parts[:gone] + parts[gone + 1:]) + end
            yield "/".join(parts[:gone] + parts[gone:gone + 1] + parts[gone:]) + end
    for number in range(256 if every_character else 0):
        yield path + chr(number)
        yield path + "/" + chr(number)
        yield "/" + chr(number) + path


def _climbs(path):
    """A path that is refused whatever it is for: with a "..", a backslash or a NUL, or an absolute path
    behind an escape, as it came or decoded once more."""
    return any(re.search(r"(^|[/\n])\.\.([/\n]|$)|[\\\0]", one) for one in (path, unquote(path))) or (
        re.search("/%2[fF]", path) is not None)


async def _compare(bare, guarded, paths, root=""):
    """Asks both applications for each path. How many a guarded route answered, how many redirects
    led to one, how many an open route answered, and which of these the guard refused with no ".." or
    the like in them."""
    reached = turned = opened = 0
    strict = set()
    for asked in paths:
        status, headers, body = await _get(bare, asked, root)
        if body == HIDDEN:
            reached += 1
            assert (await _get(guarded, asked, root))[::2] == (
                404, b'{"detail":"Not Found"}'), repr(asked)
        elif status == 307 and not {"?", "#"} & set(asked):  # these two start a query, or are cut
            there = unquote(urlsplit(headers[b"location"].decode()).path)
            if (await _get(bare, there, root))[2] == HIDDEN:
                turned += 1
                assert (await _get(guarded, asked, root))[0] == 404, repr(asked)
        elif body == OPEN:
            opened += 1
            through = (await _get(guarded, asked, root))[2] == OPEN
            if _climbs(asked):
                assert not through, repr(asked)
            elif not through:
                strict.add(asked)
    return reached, turned, opened, strict


async def test_whatever_reaches_a_guarded_route_was_refused():
    bare = Starlette(routes=_routes())
    guarded = InternalOnlyMiddleware(bare, paths=GUARDED)
    asked = {one for path in (*GUARDED.values(), *OPENED) for one in _written(path)}
    reached, turned, opened, strict = await _compare(bare, guarded, asked)
    assert reached > 1_000 and turned > 30 and opened > 500          # it did reach them
    assert strict <= {"/debug/\n"}                           # which is a name in /debug/{name} too


@pytest.mark.parametrize("root, prefixed, outside", [
    ("/served", False, False), ("/served", True, True), ("/served/", True, False),
    ("/served/", False, True), ("/", False, True), ("/mixed", False, False), ("/mixed", True, True)])
async def test_the_same_with_a_root_path(root, prefixed, outside):
    """The server's or the application's own; a listed path with the prefix or without it; and a
    request that has the prefix, or lacks it."""
    bare = _Rooted(Starlette(routes=_routes()), root if outside else "")
    listed = [(root.rstrip("/") if prefixed else "") + path for path in GUARDED]
    guarded = InternalOnlyMiddleware(_Wrapper(bare) if prefixed else bare, paths=listed)
    asked = {before + one for path in GUARDED.values() for before in ("", root, root.rstrip("/"))
             for one in _written(path, every_character=False)}
    asked |= {root + path for path in OPENED}
    reached, turned, opened, strict = await _compare(bare, guarded, asked, "" if outside else root)
    assert reached > 500 and turned > 30 and opened >= 10
    assert strict <= {"//debug/"}


#: What a segment is replaced by, or put next to: another reading of the path for somebody. An escape is
#: one that was escaped twice, since a server decodes a path once.
WORDS = (".", ".", ".", "..", "", "\n", ".\n", "%2e", "%2E", "%2e%2E", "%2F", "%2f", "%0a", "%0A", "%00", "%5c",
         "\0", "\\", ";a=1", "x", "\u2024", "\u2025", "\uff0e", "\uff0e\uff0e", "%EF%BC%8E")


def _disguised(draw):
    """One of the known paths with up to three segments changed, and something after it or not."""
    path = draw.choice((*GUARDED.values(), *OPENED))
    parts = [part for part in path.split("/") if part]
    for _ in range(draw.randrange(4)):
        at = draw.randrange(len(parts) + 1)
        parts[at:at + draw.randrange(2)] = [draw.choice(WORDS)]
    if draw.random() < .2:                                   # one letter of it escaped, twice
        at = draw.randrange(len(path))
        parts = [part for part in (path[:at] + f"%{ord(path[at]):02x}" + path[at + 1:]).split("/") if part]
    return "/" + "/".join(parts) + draw.choice(("", "", "\n", "\n", "/", "/\n", "\n/", "/.", "/.\n", ";a=1", "%0a"))


def _plainly(path):
    """What a path stands for to whoever decodes it to the end and resolves it: no escape, no ``.``, no
    empty segment, no line break after it. A ``;`` and a dot that is not the ASCII one are letters."""
    return "/" + "/".join(part for part in unquote(path).rstrip("/\n").split("/") if part not in ("", "."))


async def test_a_path_in_disguise_is_refused_or_answered_as_what_it_stands_for():
    bare = Starlette(routes=_routes())
    guarded = InternalOnlyMiddleware(bare, paths=GUARDED)
    draw, seen = random.Random(1225), {HIDDEN: 0, OPEN: 0, "stands for": 0}
    for _ in range(8_000):
        asked = _disguised(draw)
        was, now = (await _get(bare, asked))[2], await _get(guarded, asked)
        stands_for = (await _get(bare, _plainly(asked)))[2]
        if was == HIDDEN or stands_for == HIDDEN or _climbs(asked):
            assert now[::2] == (404, b'{"detail":"Not Found"}'), repr(asked)
            seen[HIDDEN] += was == HIDDEN
            seen["stands for"] += was != HIDDEN and stands_for == HIDDEN
        elif was == OPEN and now[2] != OPEN:                 # stricter only where it can be a name too
            assert {".", "", "\n"} & set(unquote(asked)[1:].split("/")), repr(asked)
        else:
            seen[OPEN] += was == OPEN
    assert min(seen.values()) > 200, seen


@pytest.mark.parametrize("path", [
    "/api/rooms/./turn", "/api/rooms/./turn\n", "/api/rooms/./turn/", "/api/rooms/./turn/\n", "/debug/.", "/debug/.\n",
    "/t/./files/private.txt", "/t/./files/./private.txt", "/t/./files//in/./private.txt/."])
async def test_a_dot_is_a_name_to_the_router_and_nothing_to_the_folder(tmp_path, path):
    """In one path it may be both: the name of a tenant here, and a step to nowhere further on."""
    bare = Starlette(routes=[*_routes(), *_tree(tmp_path).router.routes])
    listed = [*GUARDED, "/t/{tenant}/files/private.txt", "/t/{tenant}/files/in/private.txt"]
    assert HIDDEN in ((await _get(bare, path))[2], (await _get(bare, path.rstrip("/\n")))[2])
    for guarded in (InternalOnlyMiddleware(bare, paths=listed),
                    GatewayOnlyMiddleware(bare, paths=listed, secret=None, header="X-Edge-Key")):
        assert (await _get(guarded, path))[0] == 404


@pytest.mark.parametrize("listed", ["/x//metrics", "/x/./metrics", "//x/metrics/", "/x/metrics/."])
async def test_a_path_that_was_listed_with_a_segment_to_spare_is_guarded(listed):
    """``prefix="/x/"`` and a route ``"/metrics"`` make such a path, and the router serves it as it is."""
    bare = Starlette(routes=[Route("/x//metrics", _says(HIDDEN)), Route("/x/metrics", _says(HIDDEN)),
                             Route("/x/./metrics", _says(HIDDEN)), Route("/x", _says(OPEN))])
    guarded = InternalOnlyMiddleware(bare, paths=[listed])
    for path in ("/x//metrics", "/x/metrics", "/x/./metrics", "/x//metrics\n", "/x/./metrics\n"):
        assert (await _get(bare, path.rstrip("\n")))[2] == HIDDEN
        assert (await _get(guarded, path))[0] == 404
    assert (await _get(guarded, "/x"))[2] == OPEN


async def test_a_line_break_may_be_a_whole_name():
    """So it is not only taken off the end: without it this path is ``/debug``, which nobody listed."""
    bare = Starlette(routes=[Route("/debug/{name}", _says(HIDDEN)), Route("/debug", _says(OPEN))])
    guarded = InternalOnlyMiddleware(bare, paths=["/debug/{name}"])
    assert (await _get(bare, "/debug/\n"))[2] == HIDDEN
    assert (await _get(guarded, "/debug/\n"))[0] == 404
    assert (await _get(guarded, "/debug"))[2] == OPEN


def _tree(top):
    """A folder that is served, with links in it that lead out, and what lies around it."""
    site = top / "site"
    (site / "in").mkdir(parents=True)
    (top / "etc").mkdir()
    for name in ("private.txt", "in/private.txt"):
        (site / name).write_bytes(HIDDEN)
    for name in ("public.txt", "in/public.txt"):
        (site / name).write_bytes(OPEN)
    for name in ("outside.txt", "etc/passwd"):
        (top / name).write_bytes(OUTSIDE)
    (site / "link.txt").symlink_to(top / "outside.txt")
    (site / "etc").symlink_to(top / "etc")
    return Starlette(routes=[Mount(at, app=StaticFiles(directory=site))
                             for at in ("/files", "/t/{tenant}/files")])


OUTSIDE = b"outside"
PRIVATE = ["/files/private.txt", "/files/in/private.txt"]


async def test_a_proxy_that_cuts_the_prefix_closes_a_few_open_paths_and_opens_none():
    """What the guide says to configure, and what it costs not to."""
    routes = [Route("/rooms/{room}/turn", _says(HIDDEN)), Route("/rooms/{room}", _says(OPEN))]
    own, plain = _Rooted(Starlette(routes=routes), "/served"), Starlette(routes=routes)
    listed = ["/rooms/{room}/turn"]
    cut, put_back = (InternalOnlyMiddleware(app, paths=listed) for app in (own, plain))
    assert (await _get(own, "/rooms/turn"))[2] == OPEN       # the application says /served, the path not
    assert (await _get(cut, "/rooms/turn"))[0] == 404
    assert (await _get(cut, "/rooms/9"))[2] == (await _get(cut, "/served/rooms/turn"))[2] == OPEN
    assert (await _get(put_back, "/served/rooms/turn", "/served"))[2] == OPEN      # as the server does it
    for app, path, root in ((cut, "/rooms/9/turn", ""), (put_back, "/served/rooms/9/turn", "/served")):
        assert (await _get(app, path, root))[0] == 404


@pytest.mark.parametrize("path", ["/files/./private.txt", "/files//private.txt", "/files/private.txt/",
                                  "/files/.//./private.txt"])
async def test_a_file_under_a_mount_is_guarded_however_its_folder_resolves_it(tmp_path, path):
    bare = _tree(tmp_path)
    guarded = InternalOnlyMiddleware(bare, paths=PRIVATE)
    assert (await _get(bare, path))[2] == HIDDEN
    assert (await _get(guarded, path))[0] == 404
    assert (await _get(guarded, path.replace("private", "public")))[2] == OPEN


@pytest.mark.parametrize("path", [
    "/files/../site/public.txt", "/files/x/../public.txt", "/files/in/../public.txt", "/files/..", "/..",
    "/files/..\n", "/files/%2e%2E/site/public.txt", "/files/x%2F..%2Fpublic.txt", "/files/..%2Fsite",
    "/files/%2Fetc/passwd", "/files/%2fetc%2fpasswd", "/files\\public.txt", "/files/..\\public.txt",
    "/files/%5Cetc", "/files/public.txt\0", "/files/public.txt%00", "/open/.."])
async def test_a_path_that_may_climb_is_refused_whatever_it_is_for(tmp_path, path):
    """The guard does not know the name of the folder that is served, and ``..`` and that name lead
    back into it. So it no longer matters that such a path is one of an open file. A path here is
    decoded once, as a server does: what is left of an escape is what was escaped twice."""
    seen = []

    async def inside(scope, receive, send):
        seen.append(scope["path"])
        await _tree(tmp_path)(scope, receive, send)
    key = [(b"authorization", b"Bearer k")]
    for guarded in (InternalOnlyMiddleware(inside, paths=PRIVATE, key="k"),
                    GatewayOnlyMiddleware(inside, paths=PRIVATE, secret=None, header="X-Edge-Key")):
        assert (await _get(guarded, path))[::2] == (404, b'{"detail":"Not Found"}')
    assert seen == []
    await _get(InternalOnlyMiddleware(inside, paths=PRIVATE, key="k"), path, headers=key)
    assert seen == [path]                                    # who holds the key asks the application


async def test_no_way_of_writing_a_path_brings_a_guarded_file_nor_one_outside_the_folder(tmp_path):
    bare, top = _tree(tmp_path), str(tmp_path)
    guarded = InternalOnlyMiddleware(bare, paths=PRIVATE)
    words = ("", ".", "..", "../site", "in", "in/..", f"../../{tmp_path.name}/site", top, "%2e%2e", "..\\")
    names = ("private.txt", "public.txt", "link.txt", "etc/passwd", "outside.txt")
    delivered = {HIDDEN: 0, OPEN: 0}
    for first, second, name, end in itertools.product(words, words, names, ("", "/", "/.", "\n", "\0")):
        asked = f"/files/{first}/{second}/{name}{end}"
        was, now = (await _get(bare, asked))[2], (await _get(guarded, asked))[2]
        assert was != OUTSIDE and now not in (HIDDEN, OUTSIDE), repr(asked)
        if was in delivered:
            delivered[was] += 1
            assert now == (OPEN if was == OPEN and not _climbs(asked) else b'{"detail":"Not Found"}')
    assert delivered[HIDDEN] > 20 and delivered[OPEN] > 20


def test_a_path_that_may_climb_cannot_be_listed():
    for path in ("/x/../metrics", "/metrics/..", "/files\\private.txt", "/metrics\0", "/%2e%2e/metrics"):
        with pytest.raises(ValueError, match="written plainly"):
            InternalOnlyMiddleware(None, paths=[path])


@pytest.mark.parametrize("path, root", [
    ("/tools/numbers\n", ""), ("/tools//numbers\n", ""), ("/tools/table\n", ""), ("/tools/table", "/s"),
    ("/tools/numbers", "/s"), ("/s/tools/numbers\n", "/s")])
async def test_an_application_that_is_mounted_may_read_the_whole_path(path, root):
    """What the mounted application answers is compared with what its own listing guards. A router that
    drops no line break finds nothing at a path that ends in one, and the guard refuses it as well."""
    inside = Router(routes=[Route(there, _says(HIDDEN)) for there in (
        "/numbers", "/{kind}/table", "/tools/numbers", "/s/tools/numbers")])
    bare = Starlette(routes=[Mount("/tools", app=inside), Route("/tool", _says(OPEN))])
    listed = ["/tools/numbers", "/tools/{kind}/table", "/tools/tools/numbers", "/tools/s/tools/numbers"]
    guarded = InternalOnlyMiddleware(bare, paths=listed)
    reached = DROPS_A_LINE_BREAK or not path.endswith("\n")
    assert (await _get(bare, path, root))[::2] == ((200, HIDDEN) if reached else (404, b"Not Found"))
    assert (await _get(guarded, path, root))[::2] == (404, b'{"detail":"Not Found"}')
    assert (await _get(guarded, "/tool", root))[2] == OPEN


async def test_the_whole_path_a_mounted_application_reads_has_the_root_path_too():
    inside = Router(routes=[Route("/s/tools/numbers", _says(HIDDEN))])
    bare = Starlette(routes=[Mount("/tools", app=inside)])
    guarded = InternalOnlyMiddleware(bare, paths=["/tools/s/tools/numbers"])
    assert (await _get(bare, "/s/tools/numbers\n", "/s"))[::2] == (
        (200, HIDDEN) if DROPS_A_LINE_BREAK else (404, b"Not Found"))
    assert (await _get(guarded, "/s/tools/numbers\n", "/s"))[::2] == (404, b'{"detail":"Not Found"}')


@pytest.mark.parametrize("mounts, listed, whole", [
    (["/t/{tenant}"], "/t/{tenant}/metrics", False), (["/t/{tenant}"], "/t/{of}/metrics", False),
    (["/t/{tenant}"], "/metrics", False), (["/t/{tenant}"], "/{any}/{one}/metrics", False),
    (["/t/{tenant}", "/u/{user}"], "/t/{tenant}/u/{user}/metrics", False),
    (["/t/{tenant}", "/u/{user}"], "/u/{user}/metrics", False),
    (["/t/{tenant}"], "/t/{tenant}", True), (["/t/{tenant}"], "/t", True),
    (["/t/{tenant}"], "/t/{rest:path}", True), (["/t/{tenant}", "/u/{user}"], "/t/{tenant}", True)])
@pytest.mark.parametrize("root, with_root", [("", False), ("/served", False), ("/served", True)])
async def test_a_guard_inside_a_mount_reads_the_parameters_of_its_prefix(mounts, listed, whole, root,
                                                                         with_root):
    """The mount writes the tenant that was asked for in the ``root_path``; the list has its name."""
    routes = Router(routes=[Route("/metrics", _says(HIDDEN)), Route("/open", _says(OPEN))])
    bare = routes
    # Listed with the prefix of the server too, where the list begins at the first mount.
    listed = root + listed if with_root and listed.startswith("/t") else listed
    guarded = InternalOnlyMiddleware(routes, paths=["/v/{other}", listed])
    for prefix in reversed(mounts):
        bare, guarded = (Starlette(routes=[Mount(prefix, app=app)]) for app in (bare, guarded))
    for name in ("acme", ".", "7", "a b", "\uff0e", "{tenant}", "%41", "t", "a\rb"):
        at = root + "".join(prefix.partition("{")[0] + name for prefix in mounts)
        assert (await _get(bare, f"{at}/metrics", root))[2] == HIDDEN
        assert (await _get(guarded, f"{at}/metrics", root))[0] == 404
        assert ((await _get(guarded, f"{at}/open", root))[2] == OPEN) is not whole
    assert (await _get(bare, f"{root}/t//metrics", root))[0] == 404     # no name at all is no tenant


@pytest.mark.parametrize("depth", [0, 1, 31])
async def test_the_root_path_is_found_behind_what_wraps_the_application(depth):
    bare = app = _Rooted(Starlette(routes=[Route("/metrics", _says(HIDDEN))]), "/served")
    for _ in range(depth):
        app = _Wrapper(app)
    guarded = InternalOnlyMiddleware(app, paths=["/metrics"])
    assert (await _get(bare, "/served/metrics"))[2] == HIDDEN
    assert (await _get(guarded, "/served/metrics"))[0] == 404


async def test_a_mounted_application_with_a_root_path_of_its_own_is_guarded_by_itself_or_by_whole_paths():
    """What the guide tells a host: the list of the parent does not know that prefix."""
    def built(*guards):
        parent, sub = FastAPI(), FastAPI(root_path="/sub/v2")
        sub.router.routes.append(Route("/metrics", _says(HIDDEN)))
        for paths in guards:
            sub.add_middleware(InternalOnlyMiddleware, paths=paths)
        parent.mount("/sub", sub)
        return parent
    asked = "/sub/v2/metrics"
    for listed in ("/metrics", "/sub/metrics"):
        assert (await _get(InternalOnlyMiddleware(built(), paths=[listed]), asked))[2] == HIDDEN
    assert (await _get(InternalOnlyMiddleware(built(), paths=[asked]), asked))[0] == 404
    assert (await _get(built(["/metrics"]), asked))[0] == 404


async def test_a_chain_of_wrappers_with_no_end_is_not_followed_for_ever():
    app = _Wrapper(None)
    app.app = app
    assert (await _get(InternalOnlyMiddleware(app, paths=["/metrics"]), "/metrics"))[0] == 404


#: Paths of some 64 KB, as much as a server takes, in which no segment says where they lead.
LONG = ["/" * 65_000 + "open", "/." * 32_000 + "/open", "/open" + "/" * 65_000 + "x\n",
        "/%2e" * 16_000 + "/open", "/" + "." * 65_000]


@pytest.mark.parametrize("root", ["", "/served", "/." * 32_000], ids=["none", "plain", "long"])
@pytest.mark.parametrize("path", LONG, ids=["slashes", "dots", "ends in a line break", "escaped", "a name"])
async def test_the_work_a_long_path_asks_for_is_bounded(path, root, monkeypatch):
    """Counted, not timed: every segment that is compared, for ten guarded paths."""
    walked, reached = [0], asgi._reached

    def counted(pattern, parts):
        for at in reached(pattern, parts):
            walked[0] += 1
            assert walked[0] <= 30_000
            yield at
    monkeypatch.setattr(asgi, "_reached", counted)
    guarded = InternalOnlyMiddleware(Starlette(routes=_routes()), paths=(*GUARDED, "/one/more/{name}"))
    await _get(guarded, path, root)
    assert walked[0]


@pytest.mark.parametrize("segments", [63, 64, 65, 66, 1_000])
@pytest.mark.parametrize("idle", ["/", "/."])
async def test_a_path_too_long_to_compare_is_refused_and_never_passed(segments, idle):
    app = Starlette(routes=[Mount("/", _says(OPEN))])
    guarded = InternalOnlyMiddleware(app, paths=["/{room}/closed"], key="a-key")
    for end, refused in (("/open/x", segments > 64), ("/a/closed", True)):
        path = idle * (segments - 3) + end                   # the empty one before the first "/" is one
        assert (await _get(app, path))[2] == OPEN
        assert (await _get(guarded, path))[0] == (404 if refused else 200)
        assert (await _get(guarded, path, headers=[(b"authorization", b"Bearer a-key")]))[2] == OPEN


async def test_a_long_path_that_begins_as_no_guarded_one_does_is_not_refused():
    app = Starlette(routes=[Mount("/", _says(OPEN))])
    guarded = InternalOnlyMiddleware(app, paths=["/closed", "/a/{room}/closed"])
    for path in ("/open" + "/x" * 30_000, "/open/" + "x" * 65_000, "/a/b/open" + "/" * 60_000):
        assert (await _get(guarded, path))[2] == OPEN
    # A segment cut in two is not compared: what follows it is not known.
    for path in ("/a/" + "x" * 9_000 + "/closed", "/a/" + "x" * 9_000 + "/open", "/" + "x" * 9_000):
        assert (await _get(guarded, path))[0] == 404


async def test_a_root_path_too_long_to_compare_closes_what_is_under_it():
    app = Starlette(routes=[Mount("/", _says(OPEN))])
    guarded = InternalOnlyMiddleware(app, paths=["/closed"])
    for root, refused in (("/a" * 63, False), ("/a" * 64, True), ("/" + "a" * 9_000, True)):
        assert (await _get(app, "/open", root))[2] == OPEN
        assert (await _get(guarded, "/open", root))[0] == (404 if refused else 200)
        assert (await _get(guarded, "/closed", root))[0] == 404


async def test_a_router_included_whole_is_guarded_by_the_paths_it_answers():
    app, plugin = FastAPI(root_path="/served"), APIRouter(prefix="/tools")

    @plugin.get("/{name}")
    async def tool(name: str):
        return name
    app.include_router(plugin, prefix="/inside")
    guarded = InternalOnlyMiddleware(app, paths=["/inside/tools/{name}"])
    for path in ("/inside/tools/a", "/served/inside/tools/a", "/inside/tools/a\n"):
        assert (await _get(app, path))[0] == 200 and (await _get(guarded, path))[0] == 404


async def test_the_gateway_guard_reads_a_path_the_same_way():
    app = Starlette(routes=[Route("/turn", _says(HIDDEN)), Route("/open", _says(OPEN))])
    guarded = GatewayOnlyMiddleware(app, paths=["/turn"], secret=None, header="X-Edge-Key")
    for asked in _written("/turn"):
        if (await _get(app, asked))[2] == HIDDEN:
            assert (await _get(guarded, asked))[0] == 404, repr(asked)
    assert (await _get(guarded, "/open"))[2] == OPEN
