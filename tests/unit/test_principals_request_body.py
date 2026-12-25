"""What the guard reads of a body before the endpoint does: how much, for how long, and what it names."""

import asyncio
import json
from urllib.parse import parse_qs

import pytest
from fastapi import Depends, FastAPI, Request

from cogno_aegis.principals import AccessGuard, CallDoor, LoginRoles, Principal, RouteTable, TokenRefused
from cogno_aegis.principals.fastapi_auth import make_access_dependency
from cogno_aegis.principals.request_body import MAX_BODY_SIZE, BodyNotRead, body_tenants, read_body

KEY = "invented-service-key-0123456789abcdef"
CHECKOUT, UPLOAD = "/v1/checkout", "/v1/company/{tenant_id}/files"
PIECE = 64 * 1024
OUTSIDE = "forbidden: outside tenant scope"


def someone(actor, role, tenant_id):
    return Principal(actor, False, tenant_id, role, credential="jwt")


class Tokens:
    known = {"owner": someone("nara", "OWNER", "acorn"), "clerk": someone("ivo", "CLERK", "acorn"),
             "nobody's": someone("lia", "OWNER", None), "blank": someone("rui", "OWNER", " ")}

    def verify(self, token):
        if token not in self.known:
            raise TokenRefused("bad_signature")
        return self.known[token]


class Registry:
    prefix = "once_"

    def verify(self, token):
        return token


DOOR = CallDoor(registry=Registry(), credential="once", principal_of=lambda grant: Principal("once:1", True),
                covers=lambda grant, call: call.body_tenants == ("acorn",))


class Sender:
    """A client that sends a body piece by piece and then waits, as a server's ``receive`` does. One
    that ``stops`` never says that the body is complete."""

    def __init__(self, pieces, *, stops=False, pause=0.0):
        self.pieces, self.stops, self.pause, self.sent = list(pieces), stops, pause, 0

    async def receive(self):
        await asyncio.sleep(self.pause)
        if not self.pieces:
            await asyncio.Event().wait()
        piece = self.pieces.pop(0)
        self.sent += len(piece)
        return {"type": "http.request", "body": piece, "more_body": bool(self.pieces) or self.stops}


def scope(path, token="", content_type="application/json"):
    headers = [(b"host", b"testserver"), (b"authorization", b"Bearer " + token.encode())]
    headers += [(b"content-type", one.encode()) for one in ([content_type] if isinstance(content_type, str) else content_type)]
    return {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "path": path,
            "raw_path": path.encode(), "root_path": "", "scheme": "http", "query_string": b"", "headers": headers,
            "client": ("127.0.0.1", 5000), "server": ("testserver", 80)}


class Rig:
    """One guarded route that keeps what it was given."""

    def __init__(self, endpoint=None, body_scoped=frozenset({CHECKOUT}), **options):
        self.served, self.told = [], []

        async def nothing():
            self.served.append(None)

        guard = AccessGuard(roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})), service_key=KEY,
                            tokens=Tokens(), doors=[DOOR], on_refused=self.told.append,
                            routes=RouteTable(body_scoped=body_scoped,
                                              tenant_fragments=("/company/{tenant_id}",)))
        self.app = FastAPI()
        for path in (CHECKOUT, UPLOAD):
            self.app.add_api_route(path, endpoint(self.served) if endpoint else nothing, methods=["POST"],
                                   dependencies=[Depends(make_access_dependency(guard, **options))])

    async def ask(self, sender, token="owner", path=CHECKOUT, **options):
        answer = []

        async def send(message):
            answer.append(message)

        await asyncio.wait_for(self.app(scope(path, token, **options), sender.receive, send), 3)
        said = json.loads(b"".join(m.get("body", b"") for m in answer if m["type"] == "http.response.body"))
        return answer[0]["status"], said and said.get("detail")


def named(tenant_id="acorn", size=0):
    """A body that names one company, of ``size`` bytes at least."""
    return json.dumps({"tenant_id": tenant_id, "note": "x" * max(0, size - 36)}).encode()


# ── how much ─────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("token, status, detail", [
    ("forged", 401, "invalid credential"), ("nobody's", 403, OUTSIDE), ("blank", 403, OUTSIDE),
    ("clerk", 403, "forbidden: tenant admin required"),
])
async def test_not_a_byte_is_read_for_a_caller_no_body_could_let_in(token, status, detail):
    rig, sender = Rig(), Sender([b"x" * PIECE] * 768)
    assert await rig.ask(sender, token) == (status, detail)
    assert (sender.sent, rig.served) == (0, [])
    assert rig.told[-1].call is None or rig.told[-1].call.body_tenants is None


async def test_a_long_body_is_read_up_to_the_limit_and_no_further():
    rig, sender = Rig(), Sender([b"x" * PIECE] * 768)
    assert await rig.ask(sender) == (413, "body too large")
    assert sender.sent <= MAX_BODY_SIZE + PIECE and rig.served == []
    assert [(one.status, one.reason, one.scope, one.actor) for one in rig.told] == [
        (413, "forbidden", "body_size", "nara")]
    assert rig.told[0].headers is None


async def test_the_limit_is_the_last_length_that_passes():
    body = named()
    for limit, answer in ((len(body), (200, None)), (len(body) - 1, (413, "body too large"))):
        for pieces in ([body], [body[:7], body[7:]], [bytes([one]) for one in body]):
            rig = Rig(max_body_size=limit)
            assert await rig.ask(Sender(pieces)) == answer
            assert len(rig.served) == (answer[0] == 200)


@pytest.mark.parametrize("sender", [Sender([], stops=True), Sender([named()], stops=True),
                                    Sender([b" "] * 1000, pause=0.01)], ids=["nothing", "no end", "a drip"])
async def test_a_slow_body_is_answered(sender):
    rig = Rig(body_deadline_s=0.05)
    assert await rig.ask(sender) == (408, "body too slow")
    assert rig.served == [] and [(one.status, one.scope) for one in rig.told] == [(408, "body_time")]


async def test_the_platform_does_not_wait_for_a_body_and_a_door_does():
    rig, sender = Rig(), Sender([b"x" * PIECE] * 768)
    assert await rig.ask(sender, KEY) == (200, None) and sender.sent == 0
    assert await rig.ask(sender, "once_1") == (413, "body too large")
    assert await rig.ask(Sender([named()]), "once_1") == (200, None)
    assert await rig.ask(Sender([named("birch")]), "once_1") == (403, "forbidden: not this credential's call")


async def test_the_body_of_another_route_is_the_endpoints_alone():
    rig, sender = Rig(), Sender([b"x" * PIECE] * 768)
    assert await rig.ask(sender, path="/v1/company/acorn/files", content_type="image/png") == (200, None)
    assert sender.sent == 0


@pytest.mark.parametrize("options", [
    *(dict(max_body_size=wrong) for wrong in (0, -1, True, None, "1", 1.5)),
    *(dict(body_deadline_s=wrong) for wrong in (0, -1, True, None, "1", float("nan"), float("inf")))], ids=repr)
def test_there_is_no_reading_without_a_limit(options):
    with pytest.raises(ValueError):
        Rig(**options)


# ── and the endpoint reads it again ──────────────────────────────────────────────────
def as_bytes(served):
    async def endpoint(request: Request):
        served.append(await request.body())
    return endpoint


def as_a_stream(served):
    async def endpoint(request: Request):
        served.append(b"".join([piece async for piece in request.stream()]))
    return endpoint


def as_json(served):
    async def endpoint(request: Request):
        served.append(await request.json())
    return endpoint


def as_a_parameter(served):
    async def endpoint(body: dict):
        served.append(body)
    return endpoint


@pytest.mark.parametrize("endpoint", [as_bytes, as_a_stream, as_json, as_a_parameter])
async def test_the_endpoint_receives_the_same_bytes(endpoint):
    body = b'\n{ "tenant_id" :"acorn", "note": "caf\xc3\xa9 \\u00e9", "lines":[ 1.0,\t2 ] }\r\n'
    for pieces in ([body], [body[:40], b"", body[40:]], [bytes([one]) for one in body]):
        rig = Rig(endpoint)
        assert await rig.ask(Sender(pieces)) == (200, None)
        assert rig.served == [body if endpoint in (as_bytes, as_a_stream) else json.loads(body)]


async def test_a_body_that_cannot_be_read_again_is_refused(monkeypatch):
    """What a version that kept the bytes somewhere else would do."""
    async def body(self):
        return b"".join([piece async for piece in self.stream()])

    for other in (body, lambda self: asyncio.sleep(0, b"{}")):
        monkeypatch.setattr(Request, "body", other)
        rig = Rig()
        monkeypatch.setattr(Request, "stream", once(Request.stream))
        assert await rig.ask(Sender([named()])) == (403, OUTSIDE) and rig.served == []
        monkeypatch.undo()


def once(stream):
    """A ``Request.stream`` that does not give twice what it gave."""
    async def streamed(self):
        if self.scope.setdefault("read_before", False):
            raise RuntimeError("Stream consumed")
        self.scope["read_before"] = True
        async for piece in stream(self):
            yield piece
    return streamed


async def test_a_route_is_body_scoped_only_under_the_paths_that_are_declared():
    """`docs/GUARD.md`: one endpoint served under two paths, and the table names one of them. Under the
    other nobody reads the body, so its company is the endpoint's to compare."""
    both = frozenset({CHECKOUT, UPLOAD})
    for declared, undeclared in ((frozenset({CHECKOUT}), (200, None)), (both, (403, OUTSIDE))):
        rig = Rig(as_bytes, body_scoped=declared)
        for body in (named("birch"), named("acorn")):
            own = body == named("acorn")
            assert await rig.ask(Sender([body])) == ((200, None) if own else (403, OUTSIDE))
            assert await rig.ask(Sender([body]), path=UPLOAD.replace("{tenant_id}", "acorn")) == (
                (200, None) if own else undeclared)


# ── what it names ────────────────────────────────────────────────────────────────────
def sent(*pieces, **options):
    return Request(scope(CHECKOUT, **options), Sender(pieces).receive)


@pytest.mark.parametrize("body", [
    b"", b"tenant_id=acorn", b"[]", b'[{"tenant_id": "acorn"}]', b'"tenant_id"', b"null", b'{"tenant_id": "acorn"',
    b"\xff\xfe", b"[" * 60_000, b'{"tenant_id": 7}', b'{"tenant_id": null}', b'{"tenant_id": ["acorn"]}',
    b'{"tenant_id": "acorn", "x": {"tenant_id": 7}}'],
    ids=["empty", "a form", "a list", "a list of objects", "text", "null", "cut short", "bytes", "too deep", "a number",
         "nothing", "a list of ids", "a number inside"])
async def test_a_body_that_says_nothing_is_not_an_empty_answer(body):
    assert await body_tenants(sent(body)) is None


async def test_a_body_somebody_read_before_is_an_unknown_one():
    request = sent(b'{"tenant_id": ', b'"acorn"}')
    async for _ in request.stream():
        pass
    assert await body_tenants(request) is None


async def test_the_companies_of_a_body():
    assert await body_tenants(sent(b'{"firm": "acorn", "x": [{"firm": "birch"}, {"y": {"firm": "cedar"}}]}'),
                              tenant_param="firm") == ("birch", "cedar", "acorn")


@pytest.mark.parametrize("body", [
    b'{"tenant_id": "acorn", "tenant_id": "acorn"}', b'{"tenant_id": "birch", "tenant_id": "acorn"}',
    b'{"tenant_id": "acorn", "ten\\u0061nt_id": "birch"}', b'{"tenant_id": "acorn", "x": 1, "x": 2}',
    b'{"tenant_id": "acorn", "x": {"tenant_id": "acorn", "tenant_id": "acorn"}}',
    b'{"tenant_id": "acorn", "x": [{"y": 1, "y": 1}]}'],
    ids=["the same", "another", "written another way", "another name", "inside", "in a list"])
async def test_a_name_that_is_there_twice_is_an_unknown_answer(body):
    assert await body_tenants(sent(body)) is None


@pytest.mark.parametrize("body", [
    '{"tenant_id": "acorn"}'.encode("utf-16"), '{"tenant_id": "acorn"}'.encode("utf-16-le"),
    '{"tenant_id": "acorn"}'.encode("utf-32"), '{"tenant_id": "acorn"}'.encode("utf-8-sig"),
    '{"tenant_id": "acorn", "note": "\u00e9"}'.encode("latin-1"), b'\x00{"tenant_id": "acorn"}'],
    ids=["utf-16", "utf-16-le", "utf-32", "a mark at the start", "latin-1", "a zero"])
async def test_a_body_is_read_in_one_charset(body):
    assert await body_tenants(sent(body)) is None


# ── what it says it is ───────────────────────────────────────────────────────────────
JSON = ["application/json", "Application/JSON", "application/json; charset=utf-8", "application/json;charset=UTF-8",
        'application/json; charset="utf-8"', " application/json "]
OTHER = ["application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/plain", "text/json", "",
         "application/vnd.shop+json", "application/json, application/x-www-form-urlencoded", "application/jsonp",
         "application/x-www-form-urlencoded; application/json", "application/json; charset=utf-7",
         "application/json; charset=latin-1", "application/json; charset=utf-16", "application/json; charset=",
         "application/json; charset=utf-8; charset=utf-7", "application/json; boundary=x", "application/json;", [],
         ["application/json", "application/x-www-form-urlencoded"], ["application/x-www-form-urlencoded", "application/json"],
         ["application/json", "application/json"]]


@pytest.mark.parametrize("content_type", JSON)
async def test_a_body_that_says_it_is_json(content_type):
    assert await body_tenants(sent(named(), content_type=content_type)) == ("acorn",)


@pytest.mark.parametrize("content_type", OTHER, ids=repr)
async def test_a_body_that_says_anything_else_is_not_read(content_type):
    sender = Sender([named()])
    assert await body_tenants(Request(scope(CHECKOUT, content_type=content_type), sender.receive)) is None
    assert sender.sent == 0


def as_a_form(served):
    """An endpoint that takes the body for a form, as ``Request.form()`` does."""
    async def endpoint(request: Request):
        served.append(parse_qs((await request.body()).decode())["tenant_id"][0])
    return endpoint


async def test_one_body_does_not_name_two_companies():
    """JSON that names ``acorn``, and a form that names ``birch``, are the same bytes."""
    body = b'{"tenant_id": "acorn", "note": "&tenant_id=birch&"}'
    assert json.loads(body)["tenant_id"] == "acorn" and parse_qs(body.decode())["tenant_id"] == ["birch"]
    for content_type in OTHER:
        rig = Rig(as_a_form)
        assert await rig.ask(Sender([body]), content_type=content_type) == (403, OUTSIDE)
        assert rig.served == [] and [one.scope for one in rig.told] == ["tenant"]


async def test_a_limit_is_told_by_its_name():
    with pytest.raises(BodyNotRead) as caught:
        await body_tenants(sent(b"12345"), max_bytes=4)
    assert (caught.value.limit, str(caught.value)) == ("body_size", "body not read: body_size")
    with pytest.raises(BodyNotRead) as caught:
        await read_body(Request(scope(CHECKOUT), Sender([b"1"], stops=True).receive), deadline_s=0.01)
    assert caught.value.limit == "body_time"
