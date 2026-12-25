"""Unit tests for cogno_aegis.asgi — who may reach a guarded route. No server, no network."""

import hmac
import ipaddress
import logging
from types import SimpleNamespace

import pytest

from cogno_aegis.asgi import (
    FORWARDED_HEADERS,
    InternalOnlyMiddleware,
    added_paths,
    has_bearer_key,
    is_internal_request,
)

KEY = "an-operator-key"
LOCAL, REMOTE = ("127.0.0.1", 40000), ("203.0.113.9", 40000)
HERE = (b"host", b"127.0.0.1:9000")


def _scope(path="/metrics", *, client=LOCAL, headers=(HERE,), kind="http", **more):
    return {"type": kind, "path": path, "client": client, "headers": list(headers), **more}


def _bearer(token):
    return (b"authorization", b"Bearer " + token.encode("latin-1"))


async def _inner(scope, receive, send):
    await send({"type": "reached"})


async def _ask(scope, *, app=_inner, paths=("/metrics",), **kw):
    sent = []

    async def send(message):
        sent.append(message)
    await InternalOnlyMiddleware(app, paths=paths, **kw)(scope, None, send)
    return sent


async def _reaches(scope, **kw):
    sent = await _ask(scope, **kw)
    if sent == [{"type": "reached"}]:
        return True
    assert sent[0].get("status") == 404 or sent[0]["type"] == "websocket.close"
    return False


# ── this machine ─────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("peer, host", [
    ("127.0.0.1", b"127.0.0.1:9000"), ("127.0.0.1", b"localhost"), ("127.8.8.8", b"LOCALHOST:1"),
    ("::1", b"[::1]:9000"), ("::1", b"[::1]"), ("127.0.0.1", b"localhost.:80"),
    ("127.0.0.1", b"127.0.0.1:"),
])
def test_a_request_of_this_machine_is_internal(peer, host):
    assert is_internal_request(_scope(client=(peer, 1), headers=[(b"Host", host)]))


@pytest.mark.parametrize("client", [REMOTE, ("10.0.0.4", 1), ("::2", 1), ("0.0.0.0", 1), None, (),
                                    ("", 0), (None, 1), (2130706433, 1), ("testclient", 1), 7,
                                    (ipaddress.ip_address("127.0.0.1"), 1)])
def test_a_peer_that_is_not_loopback_is_not(client):
    assert not is_internal_request(_scope(client=client))


def test_every_header_a_relay_is_known_to_add_is_listed():
    assert FORWARDED_HEADERS == {name.encode() for name in (
        "forwarded via x-forwarded-for x-forwarded-host x-forwarded-proto x-forwarded-port "
        "x-forwarded-server x-real-ip cf-connecting-ip true-client-ip x-original-host "
        "x-original-forwarded-for").split()}


@pytest.mark.parametrize("name", sorted(FORWARDED_HEADERS), ids=lambda n: n.decode())
def test_a_relayed_request_is_not(name):
    assert is_internal_request(_scope())
    assert not is_internal_request(_scope(headers=[HERE, (name, b"")]))
    assert not is_internal_request(_scope(headers=[HERE, (name.upper(), b"127.0.0.1")]))


@pytest.mark.parametrize("host", [
    b"panel.example.com", b"panel.example.com:9000", b"localhost.example.com",
    b"127.0.0.1.example.com", b"", b"::1", b"[::1].example.com", b"[::1", b"localhost:80@example.com",
    b"localhost:80 example.com", b"localhost/x", b"user@localhost", b"127.0.0.1\\x", b"\xff",
    b"0.0.0.0", b"[]", b"localhost:80:80"])
def test_a_host_that_is_not_this_machine_is_not(host):
    assert not is_internal_request(_scope(headers=[(b"host", host)]))


@pytest.mark.parametrize("headers", [
    [], None, [HERE, HERE], [HERE, (b"HOST", b"panel.example.com")], [("host", "127.0.0.1")],
    [HERE, ("x-forwarded-for", "203.0.113.9")], [HERE, None], [HERE, (b"a",)], 7,
], ids=str.split("none-sent none twice two-names text text-relayed nothing short number"))
def test_headers_nobody_can_read_are_not(headers):
    scope = _scope()
    scope["headers"] = headers
    assert not is_internal_request(scope)


def test_a_scope_nobody_can_read_is_not():
    assert not is_internal_request(None) and not is_internal_request({})


# ── the key ──────────────────────────────────────────────────────────────────────────
def test_the_key_is_a_bearer_token():
    for header in (_bearer(KEY), (b"Authorization", b"bEaReR  " + KEY.encode() + b" ")):
        assert has_bearer_key({"headers": [header]}, KEY)
        assert has_bearer_key({"headers": [header]}, KEY.encode())
    assert has_bearer_key({"headers": [_bearer("other"), _bearer(KEY)]}, f" {KEY}\n")


@pytest.mark.parametrize("header", [
    _bearer(""), _bearer(KEY[:-1]), _bearer(KEY + "x"), _bearer(KEY.upper()), _bearer("ç" * 9),
    (b"authorization", KEY.encode()), (b"authorization", b"Basic " + KEY.encode()),
    (b"authorization", b""), (b"x-authorization", b"Bearer " + KEY.encode()),
    ("authorization", f"Bearer {KEY}"), (b"authorization", None), (b"authorization",), None,
], ids=str.split("empty shorter longer case latin bare basic blank other-name text none short nothing"))
def test_anything_else_is_not_the_key(header):
    assert not has_bearer_key({"headers": [header]}, KEY)


@pytest.mark.parametrize("key", ["", "  ", b"", None, 0, False, "\ud800", "\0", "\u00ad", b"\xa0"],
                         ids=str.split("empty blank bytes none zero false surrogate nul hyphen no-break"))
def test_a_blank_key_matches_nothing(key):
    for token in ("", " ", "None", "0", "False", "\0", "\u00ad", "\u00c2\u00ad", "\u00a0"):
        assert not has_bearer_key({"headers": [_bearer(token)]}, key)
    assert not has_bearer_key({"headers": None}, key) and not has_bearer_key(None, KEY)


# ── the middleware ───────────────────────────────────────────────────────────────────
async def test_a_stranger_reads_the_404_of_a_path_that_is_not_there():
    for _ in range(2):
        sent = await _ask(_scope(client=REMOTE))
        assert sent == [
            {"type": "http.response.start", "status": 404,
             "headers": [(b"content-length", b"22"), (b"content-type", b"application/json")]},
            {"type": "http.response.body", "body": b'{"detail":"Not Found"}'}]
        sent[0]["headers"].append((b"x-later", b"1"))        # another middleware: this answer only
    assert await _ask(_scope(client=REMOTE, kind="websocket")) == [
        {"type": "websocket.close", "code": 1000, "reason": ""}]


@pytest.mark.parametrize("switch", [False, None, 0, 1, "true", "", [True]],
                         ids=str.split("false none zero one text empty list"))
async def test_a_request_that_looks_local_needs_the_key_like_any_other(switch):
    """A proxy or a tunnel on this machine that adds no header makes a visitor's look like this."""
    for kind in ("http", "websocket"):
        looks = _scope(kind=kind)
        assert is_internal_request(looks)
        assert not await _reaches(looks) and not await _reaches(looks, key=KEY)
        assert not await _reaches(looks, local_without_key=switch)
        assert await _reaches(_scope(kind=kind, headers=[HERE, _bearer(KEY)]), key=KEY)


async def test_the_door_with_no_key_is_opened_by_name_and_only_to_what_looks_local():
    door = {"local_without_key": True}
    assert await _reaches(_scope(), **door) and await _reaches(_scope(kind="websocket"), **door)
    for scope in (_scope(client=REMOTE), _scope(headers=[(b"host", b"panel.example.com")]),
                  _scope(headers=[HERE, (b"via", b"1.1 edge")])):
        assert not await _reaches(scope, **door)


async def test_the_key_gets_through():
    away = _scope(client=REMOTE, headers=[_bearer(KEY)])
    assert await _reaches(away, key=KEY)
    assert await _reaches(away, key=lambda: KEY)
    assert not await _reaches(away)
    assert not await _reaches(away, key="another")


@pytest.mark.parametrize("path, guarded", [
    ("/metrics", True), ("/metrics/", True), ("/metrics/a/b", True), ("/metrics//", True),
    ("/metrics\n", True), ("/metrics\n/", True), ("//metrics", True), ("/x/../metrics", True),
    ("/./metrics", True), ("/metrics/../x", True), ("/metric", False), ("/metricsx", False),
    ("/", False), ("", False), ("/\n", False), ("/x/metrics", False), ("/METRICS", False),
    ("/metrics;a", False), ("/metrics\nx", False), ("/jobs/7/log", True), ("/jobs/7/log/more", True),
    ("/jobs/7/log\n", True), ("/jobs//log", False), ("/jobs/7", False), ("/jobs/", False),
    ("/jobs/7/other", False), ("/dump", True), ("/dump/any/thing", True),
])
async def test_what_is_guarded_is_the_path_and_everything_under_it(path, guarded):
    paths = ("/metrics/", "/jobs/{job:int}/log", "/dump/{rest:path}")
    assert await _reaches(_scope(path, client=REMOTE), paths=paths) is not guarded


async def test_a_convertor_this_module_does_not_know_may_span_segments():
    assert not await _reaches(_scope("/dump/a/b", client=REMOTE), paths=["/dump/{x:own}/tail"])


async def test_the_whole_application_can_be_guarded():
    for path in ("/", "", "/anything", "/a/b"):
        assert not await _reaches(_scope(path, client=REMOTE), paths=["/"])


@pytest.mark.parametrize("path, root, guarded", [
    ("/in/metrics", "/in", True), ("/metrics", "/in", True), ("/in/metrics/x", "/in", True),
    ("/in/metrics\n", "/in", True), ("/in/metrics", "/in/", True), ("/in//metrics", "/in/", True),
    ("/metrics", "/", True), ("//metrics", "/", True), ("/metrics", "/metrics", True),
    ("/in/other", "/in", False), ("/inn/metrics", "/in", False), ("/in", "/in", False),
    ("/inmetrics", "/in", False),
    ("/in/metrics", "", False), ("/in/metrics", None, False), ("/in/metrics", b"/in", False)])
async def test_a_root_path_does_not_open_a_guarded_path(path, root, guarded):
    assert await _reaches(_scope(path, client=REMOTE, root_path=root)) is not guarded
    if root == "/in":                                        # and so when it is listed with it
        assert await _reaches(_scope(path, client=REMOTE, root_path=root),
                              paths=["/in/metrics"]) is not guarded


async def test_the_root_path_itself_is_the_whole_application():
    for path in ("/in", "/in/", "/in/x", "/x"):
        assert not await _reaches(_scope(path, client=REMOTE, root_path="/in"), paths=["/in"])
    assert await _reaches(_scope("/x", client=REMOTE), paths=["/in"])
    assert await _reaches(_scope("/in", client=REMOTE, root_path="/in"), paths=["/on/{name}"])
    # A parameter is any segment, one of the root path too: this list may be "/in", so nothing is open.
    assert not await _reaches(_scope("/in", client=REMOTE, root_path="/in"), paths=["/{name}"])


@pytest.mark.parametrize("path", [None, b"/metrics", 7, "metrics", "*", "http://a.example.com/x"])
async def test_a_path_nobody_can_compare_is_guarded(path):
    assert not await _reaches(_scope(path, client=REMOTE))


async def test_other_messages_pass():
    assert await _reaches({"type": "lifespan"})


@pytest.mark.parametrize("path", ["", "metrics", None, 5, b"/metrics", "/a/x{rest:path}"])
def test_a_path_that_could_not_be_guarded_is_refused_at_the_start(path):
    with pytest.raises(ValueError):
        InternalOnlyMiddleware(_inner, paths=["/metrics", path])


def test_the_arguments_are_what_they_say():
    for nothing in ([], (), iter(())):
        with pytest.raises(ValueError, match="paths is empty"):
            InternalOnlyMiddleware(_inner, paths=nothing)
    with pytest.raises(TypeError):
        InternalOnlyMiddleware(_inner, paths="/metrics")
    with pytest.raises(TypeError):
        InternalOnlyMiddleware(_inner, paths=["/metrics"], key=5)


async def test_a_key_that_is_read_at_each_request_can_change():
    held, sent = {"key": "old"}, []

    async def send(message):
        sent.append(message)
    guard = InternalOnlyMiddleware(_inner, paths=["/metrics"], key=lambda: held["key"])

    async def reaches():                                     # ONE guard, asked again and again
        sent.clear()
        await guard(_scope(client=REMOTE, headers=[_bearer("new")]), None, send)
        return sent == [{"type": "reached"}]
    assert not await reaches()
    held["key"] = "new"
    assert await reaches()
    held["key"] = ""
    assert not await reaches()


def test_the_key_is_compared_in_constant_time(monkeypatch):
    real, seen = hmac.compare_digest, []
    monkeypatch.setattr("cogno_aegis.hmac_auth.hmac.compare_digest",
                        lambda a, b: seen.append((a, b)) or real(a, b))
    assert has_bearer_key({"headers": [_bearer(KEY)]}, KEY)
    assert not has_bearer_key({"headers": [_bearer("a-guess")]}, KEY)
    assert seen == [(KEY.encode(), KEY.encode()), (b"a-guess", KEY.encode())]


async def test_a_key_that_cannot_be_read_opens_nothing_and_says_so(caplog):
    def broken():
        raise KeyError(KEY)
    with caplog.at_level(logging.DEBUG):
        assert not await _reaches(_scope(client=REMOTE, headers=[_bearer(KEY)]), key=broken)
        assert await _reaches(_scope(), key=broken, local_without_key=True)    # it asks for no key
    line, built = caplog.records
    assert line.getMessage() == "event=internal_key_unreadable error=KeyError"
    assert line.levelno == logging.WARNING and line.exc_info is None
    assert built.getMessage().startswith("event=internal_open_to_local ")


# ── what is said when the guard is built ─────────────────────────────────────────────
def _said(caplog, **kw):
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        InternalOnlyMiddleware(_inner, paths=["/metrics"], **kw)
    assert {line.levelno for line in caplog.records} <= {logging.WARNING}
    return [" ".join(word for word in line.getMessage().split(" — ")[0].split()) for line in caplog.records]


@pytest.mark.parametrize("key, reason", [
    (None, "missing"), ("", "missing"), (b"", "missing"), ("   ", "blank"), (b"\t\n", "blank"),
    ("\u00a0", "blank"), ("\u200b", "blank"), (b"\0\0", "blank")],
    ids=str.split("none empty empty-bytes spaces tab-bytes no-break zero-width nul"))
async def test_a_guard_whose_key_nobody_holds_says_so_and_stays_closed(key, reason, caplog):
    assert _said(caplog, key=key) == [f"event=internal_no_key reason={reason}"]
    [line] = caplog.records
    assert not any(char.isdigit() for char in line.getMessage())      # nor how long it was
    assert _said(caplog, key=key, local_without_key=True) == [
        "event=internal_open_to_local", f"event=internal_no_key reason={reason}"]
    sent = key.decode() if isinstance(key, bytes) else key or ""
    for token in (sent, "", " "):
        header = (b"authorization", b"Bearer " + token.encode())
        assert not await _reaches(_scope(client=REMOTE, headers=[header]), key=key)
        assert not await _reaches(_scope(client=REMOTE, headers=[header]), key=key, local_without_key=True)


def test_a_guard_with_a_key_says_nothing_until_the_door_with_none_is_opened(caplog):
    for key in (KEY, KEY.encode(), lambda: KEY, lambda: ""):  # a function is not asked yet
        assert _said(caplog, key=key) == _said(caplog, key=key, local_without_key=1) == []
        assert _said(caplog, key=key, local_without_key=True) == ["event=internal_open_to_local"]
        assert KEY not in caplog.text


# ── what a plugin mounted ────────────────────────────────────────────────────────────
def _app(*paths):
    routes = [SimpleNamespace(path=path) for path in paths]
    return SimpleNamespace(router=SimpleNamespace(routes=routes))


def test_the_added_paths_are_those_of_the_new_routes():
    app = _app("/a", "/b")
    before = list(app.router.routes)
    app.router.routes += _app("/metrics", "/b").router.routes
    assert added_paths(app, before) == ["/metrics", "/b"]
    assert added_paths(app, []) == ["/a", "/b", "/metrics", "/b"]


def test_nothing_added_is_not_an_empty_list_of_paths():
    app = _app("/a")
    with pytest.raises(ValueError, match="no route was added"):
        added_paths(app, list(app.router.routes))
    app.router.routes += _app("/metrics").router.routes
    with pytest.raises(ValueError, match="must be a copy"):  # what it is compared with has grown too
        added_paths(app, app.router.routes)


@pytest.mark.parametrize("route", [
    SimpleNamespace(), SimpleNamespace(path=None), SimpleNamespace(path=""),
    SimpleNamespace(path="metrics")], ids=["absent", "none", "empty", "no-slash"])
@pytest.mark.parametrize("where", ["routes", "_low_priority_routes"])
def test_a_new_route_with_no_path_is_not_left_out_in_silence(route, where):
    app = _app("/a")
    before = list(app.router.routes)
    app.router.routes += _app("/metrics").router.routes
    vars(app.router).setdefault(where, []).append(route)
    with pytest.raises(ValueError, match="pass the paths to guard yourself"):
        added_paths(app, before)
