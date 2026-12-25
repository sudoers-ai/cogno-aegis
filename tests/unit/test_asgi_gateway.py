"""Unit tests for cogno_aegis.asgi: the gateway's secret, as a middleware and as a dependency, and
the internal-only guard on a real FastAPI application (in process: no server, no network)."""

import builtins
import hmac
import logging

import pytest
from fastapi import APIRouter, Depends, FastAPI, WebSocket
from fastapi.testclient import TestClient
from pydantic import BaseModel
from starlette.websockets import WebSocketDisconnect

from cogno_aegis.asgi import (
    GatewayOnlyMiddleware,
    InternalOnlyMiddleware,
    added_paths,
    make_gateway_guard,
)
from cogno_aegis.errors import MissingExtraError

HEADER, SECRET = "X-Edge-Key", "between-the-two-of-us"


@pytest.fixture(params=["middleware", "dependency"])
def _client(request):
    """The same route behind either form of the guard: what one answers, the other answers."""
    def client_of(secret, **kw):
        kw.setdefault("header", HEADER)
        app, ran = FastAPI(), []
        guards = [Depends(make_gateway_guard(secret, **kw))] if request.param == "dependency" else []

        @app.post("/turn", dependencies=guards)
        def turn():
            ran.append(1)
            return {"ok": True}
        if not guards:
            app = GatewayOnlyMiddleware(app, paths=["/turn"], secret=secret, **kw)
        client = TestClient(app, raise_server_exceptions=False)
        client.ran = ran
        return client
    return client_of


def _lines(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "cogno_aegis.asgi"]


@pytest.mark.parametrize("secret", [SECRET, SECRET.encode()], ids=["text", "bytes"])
def test_the_secret_opens_the_route(_client, secret, caplog):
    with caplog.at_level(logging.DEBUG):
        client = _client(secret)
        assert client.post("/turn", headers={HEADER.lower(): SECRET}).json() == {"ok": True}
    assert client.ran == [1] and _lines(caplog) == []


@pytest.mark.parametrize("sent, reason", [
    (None, "missing"), (b"", "missing"), (b"wrong", "mismatch"), (SECRET[:-1].encode(), "mismatch"),
    (SECRET.upper().encode(), "mismatch"), (b"\xe9" * 32, "mismatch")],
    ids=str.split("absent empty wrong shorter case latin"))
def test_anything_else_is_401_and_runs_nothing(_client, sent, reason, caplog):
    client = _client(SECRET, detail="no key, no turn")
    caplog.clear()
    answer = client.post("/turn", headers={} if sent is None else {HEADER: sent})
    assert (answer.status_code, answer.json()) == (401, {"detail": "no key, no turn"})
    assert answer.headers["WWW-Authenticate"] == HEADER
    assert client.ran == []
    assert _lines(caplog) == [f"event=gateway_denied header={HEADER} reason={reason}"]


@pytest.mark.parametrize("secret", [None, "", b""], ids=["none", "empty", "bytes"])
def test_without_a_secret_the_route_is_not_there(_client, secret, caplog):
    with caplog.at_level(logging.INFO):
        client = _client(secret)
        for headers in ({}, {HEADER: ""}, {HEADER: "None"}):
            answer = client.post("/turn", headers=headers)
            gone = client.post("/nowhere")
            assert (answer.status_code, answer.content) == (gone.status_code, gone.content)
            assert answer.status_code == 404 and "WWW-Authenticate" not in answer.headers
    assert client.ran == []
    built, *denied = _lines(caplog)
    assert built.startswith(f"event=gateway_closed header={HEADER} ")
    assert denied == [f"event=gateway_denied header={HEADER} reason=closed"] * 3


@pytest.mark.parametrize("switch", [None, 0, 1, "", "true", "false", "1", [True], object()],
                         ids=str.split("none zero one empty true false digit list object"))
def test_only_the_literal_true_opens_a_route_with_no_secret(_client, switch):
    assert _client(None, open_without_secret=switch).post("/turn").status_code == 404


def test_opened_on_purpose_it_says_so(_client, caplog):
    client = _client(None, open_without_secret=True)
    assert client.post("/turn").status_code == 200
    [line] = [r for r in caplog.records if r.name == "cogno_aegis.asgi"]
    assert line.levelno == logging.WARNING
    assert line.getMessage().startswith(f"event=gateway_open header={HEADER} ")


@pytest.mark.parametrize("secret", [SECRET, "   ", b"   ", "\t\n", "\u00a0", "\u200b", "\0", b"\0\0"],
                         ids=str.split("set blank blank-bytes tab no-break zero-width nul nul-bytes"))
@pytest.mark.parametrize("switch", [True, False], ids=["open", "closed"])
def test_a_configured_secret_is_never_disarmed(_client, secret, switch, caplog):
    """A secret of nothing but blanks was meant to be one. Read as "no secret" it would open the route
    to everybody, with the switch on; so it is kept, matches nothing, and the log says so."""
    with caplog.at_level(logging.DEBUG):
        client = _client(secret, open_without_secret=switch)
        assert client.post("/turn").status_code == 401
        for blank in (b" ", b"  ", b"   ", b"\xa0", b"\xe2\x80\x8b"):
            assert client.post("/turn", headers={HEADER: blank}).status_code == 401
    assert client.ran == []
    built = [line for line in _lines(caplog) if "event=gateway_denied" not in line]
    if secret == SECRET:
        assert built == []
    else:
        [line] = built
        assert line.startswith(f"event=gateway_blank_secret header={HEADER} — ")
        assert not any(char.isdigit() for char in line)      # nor how long it was
        assert {r.levelno for r in caplog.records if r.name == "cogno_aegis.asgi"} == {logging.WARNING}


def test_the_secret_is_compared_in_constant_time(_client, monkeypatch):
    real, seen = hmac.compare_digest, []
    monkeypatch.setattr("cogno_aegis.hmac_auth.hmac.compare_digest",
                        lambda a, b: seen.append((a, b)) or real(a, b))
    client = _client(SECRET)
    client.post("/turn", headers={HEADER: SECRET})
    client.post("/turn", headers={HEADER: "a-guess"})
    assert seen == [(SECRET.encode(), SECRET.encode()), (b"a-guess", SECRET.encode())]


# ── one refusal, before the router ───────────────────────────────────────────────────
JSON = {"Content-Type": "application/json"}
ASKED = [(method, kw) for method in ("GET", "PUT", "DELETE", "PATCH", "OPTIONS", "POST", "BREW")
         for kw in ({}, {"content": b"{not json", "headers": JSON}, {"json": {"text": 5}},
                    {"headers": {HEADER: "a-guess"}})]


@pytest.mark.parametrize("secret, status", [(None, 404), ("", 404), (SECRET, 401)],
                         ids=["closed", "empty", "set"])
def test_the_middleware_answers_every_method_and_body_the_same(secret, status):
    app, ran = FastAPI(), []

    class Turn(BaseModel):
        text: str

    @app.post("/turn")
    def turn(body: Turn):
        ran.append(body.text)
        return {"ok": True}

    @app.websocket("/turn/live")
    async def live(socket: WebSocket):
        ran.append("live")

    @app.get("/open")
    def open_():
        return "open"
    app.add_middleware(GatewayOnlyMiddleware, paths=["/turn"], secret=secret, header=HEADER)
    client = TestClient(app)
    gone = client.get("/nowhere")
    answers = {(answer.status_code, answer.content, tuple(sorted(answer.headers.items())))
               for answer in (client.request(method, "/turn", **kw) for method, kw in ASKED)}
    [(code, content, headers)] = answers
    assert code == status and ran == []
    head = client.head("/turn")
    assert (head.status_code, tuple(sorted(head.headers.items()))) == (code, headers)
    if status == 404:                                        # it is not there at all
        assert (code, content, dict(headers)) == (gone.status_code, gone.content, dict(gone.headers))
    for there in ("/turn/live", "/nowhere"):
        with pytest.raises(WebSocketDisconnect) as closed, client.websocket_connect(there):
            pass
        assert (closed.value.code, closed.value.reason) == (1000, "")
    assert ran == [] and client.get("/open").json() == "open"
    if status == 401:
        assert client.post("/turn", json={"text": "hi"}, headers={HEADER: SECRET}).json() == {"ok": True}
        assert client.get("/turn", headers={HEADER: SECRET}).status_code == 405


async def _raw(headers):
    sent = []

    async def send(message):
        sent.append(message)

    async def inner(scope, receive, send):
        await send({"type": "reached"})
    guard = GatewayOnlyMiddleware(inner, paths=["/turn"], secret=SECRET, header=HEADER)
    await guard({"type": "http", "path": "/turn", "headers": headers}, None, send)
    return sent[0].get("status", 200)


async def test_a_header_sent_twice_or_that_cannot_be_read_is_not_the_secret():
    name, value = HEADER.lower().encode(), SECRET.encode()
    assert await _raw([(b"a", b"b"), (name, value)]) == await _raw([(HEADER.encode(), value)]) == 200
    for headers in ([(name, value), (name, value)], [(name, b"other"), (name, value)], [(name, None)],
                    [(name, value[:5]), (name, value[5:])],
                    [None, (name, value)], None, [], [(b"x-" + name, value)], 7):
        assert await _raw(headers) == 401


def test_the_dependency_says_what_it_cannot_hide():
    """It runs once the router has chosen and the body is parsed; the route itself never runs."""
    app, ran = FastAPI(), []

    @app.post("/turn", dependencies=[Depends(make_gateway_guard(None, header=HEADER))])
    def turn(body: dict):
        ran.append(body)
    client = TestClient(app)
    assert client.post("/turn", json={}).status_code == 404
    assert client.get("/turn").status_code == 405
    assert client.post("/turn", content=b"{not json", headers=JSON).status_code == 422 and ran == []


def test_a_secret_with_no_bytes_matches_nothing(_client):
    client = _client("\ud800")
    assert client.post("/turn", headers={HEADER: b"\xed\xa0\x80"}).status_code == 401


def test_the_secret_is_never_logged(_client, caplog):
    with caplog.at_level(logging.DEBUG):
        client = _client(SECRET)
        client.post("/turn", headers={HEADER: "their-guess"})
        client.post("/turn", headers={HEADER: SECRET})
    assert SECRET not in caplog.text and "their-guess" not in caplog.text


@pytest.mark.parametrize("secret", [0, 5, False, [SECRET]])
def test_a_secret_of_another_type_is_refused_when_it_is_given(secret):
    with pytest.raises(TypeError):
        make_gateway_guard(secret, header=HEADER)
    with pytest.raises(TypeError):
        GatewayOnlyMiddleware(None, paths=["/turn"], secret=secret, header=HEADER)


@pytest.mark.parametrize("header", ["", "X Key", "X-Key\r\nSet-Cookie", "X-Kéy", None, b"X-Key"])
def test_the_header_has_to_be_a_header(header):
    with pytest.raises(ValueError):
        make_gateway_guard(SECRET, header=header)
    with pytest.raises(ValueError):
        GatewayOnlyMiddleware(None, paths=["/turn"], secret=SECRET, header=header)
    with pytest.raises(TypeError):
        make_gateway_guard(SECRET)


def test_without_fastapi_the_error_names_the_extra(monkeypatch):
    real = builtins.__import__

    def missing(name, *a, **kw):
        if name == "fastapi":
            raise ImportError("no fastapi here")
        return real(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", missing)
    with pytest.raises(MissingExtraError, match=r"cogno-aegis\[fastapi\]") as err:
        make_gateway_guard(SECRET, header=HEADER)
    assert (err.value.extra, err.value.package) == ("fastapi", "fastapi")


# ── the internal-only guard, on a real application ───────────────────────────────────
def _instrumented(*, root_path, **local):
    app = FastAPI(root_path=root_path)

    @app.get("/open")
    def open_():
        return "open"
    before = list(app.router.routes)
    inner = FastAPI()

    @inner.get("/")
    def numbers():
        return "numbers"
    app.mount("/metrics", inner)

    @app.get("/debug/{name}")
    def debug(name: str):
        return name
    app.add_middleware(InternalOnlyMiddleware, paths=added_paths(app, before), key=SECRET, **local)
    return app


@pytest.mark.parametrize("root", ["", "/served"])
def test_what_a_plugin_mounted_is_closed_and_the_rest_is_as_it_was(root):
    app = _instrumented(root_path=root)
    away = TestClient(app, client=("203.0.113.9", 1))
    here = TestClient(app, client=("127.0.0.1", 1), base_url="http://127.0.0.1")
    door = TestClient(_instrumented(root_path=root, local_without_key=True), client=("127.0.0.1", 1),
                      base_url="http://127.0.0.1")
    gone = away.get("/nowhere")
    for path in ("/metrics/", "/metrics", "/debug/heap"):
        for asked in {path, root + path}:
            refused = away.get(asked)
            assert (refused.status_code, refused.content, refused.headers) == (
                404, gone.content, gone.headers), asked
        assert away.get(root + path, headers={"Authorization": f"Bearer {SECRET}"}).is_success
        assert here.get(root + path).status_code == 404      # it needs the key as well
        assert door.get(root + path).is_success
        assert door.get(root + path, headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 404
    assert away.get(root + "/open").json() == "open"


def test_a_router_included_whole_is_never_left_unguarded():
    app = FastAPI()
    before = list(app.router.routes)
    plugin = APIRouter()

    @plugin.get("/numbers")
    def numbers():
        return "numbers"
    app.include_router(plugin, prefix="/metrics")
    try:
        paths = added_paths(app, before)
    except ValueError as err:                                # it says so: the host lists the paths
        assert "a router included whole" in str(err)
        paths = ["/metrics/numbers"]
    assert paths == ["/metrics/numbers"]                     # or it unrolls them, by its version


def test_a_folder_served_as_the_site_is_never_left_unguarded(tmp_path):
    app = FastAPI()
    if not hasattr(app, "frontend"):
        pytest.skip("this FastAPI has no such route")
    before = list(app.router.routes)
    app.frontend("/site", directory=tmp_path)
    app.get("/metrics")(lambda: "numbers")
    with pytest.raises(ValueError, match="pass the paths to guard yourself"):
        added_paths(app, before)
