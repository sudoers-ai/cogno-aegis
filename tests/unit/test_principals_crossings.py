"""Requests nobody chose: no caller reaches a route or a company the lists do not give it.

A generator with a fixed seed makes requests to real applications: who asks, of which company, of which
route, served under which prefix or mount, and where the request names a company (its path, its query,
a JSON body, a form, a header). Each endpoint tells which company it served, read where that endpoint
reads it, and :func:`may` is the table said a second time, without the guard."""

import asyncio
import json
import logging
import random
from urllib.parse import parse_qsl, urlencode

import pytest
from fastapi import APIRouter, Depends, FastAPI, Request

from cogno_aegis.principals import AccessGuard, LoginRoles, Principal, RouteTable, TokenRefused
from cogno_aegis.principals.fastapi_auth import make_access_dependency

KEY = "invented-service-key-0123456789abcdef"
FORM, JSON = "application/x-www-form-urlencoded", "application/json"
CALLERS = {"owner of acorn": ("acorn", "OWNER"), "clerk of acorn": ("acorn", "CLERK"),
           "owner of birch": ("birch", "OWNER"), "clerk of birch": ("birch", "CLERK"),
           "visitor of nobody": (None, "VISITOR"), "owner of nobody": (None, "OWNER"), "owner of a blank": ("", "OWNER")}

#: The same routes are served twice, and the lists are about the first ones.
FRONT, BACK = "", "/internal/v2"
PLANS, MODELS, CHECKOUT, ORDERS = "/v1/plans", "/v1/models", "/v1/checkout", "/v1/orders"
USAGE, PEOPLE = "/v1/company/{tenant_id}/usage", "/v1/company/{tenant_id}/people"
#: Each route, and where its endpoint reads the company.
ROUTES = {PLANS: None, USAGE: "path", PEOPLE: "path", MODELS: "query", CHECKOUT: "json", ORDERS: "form",
          "/v1/lookup": "header", "/v1/new": None}
TABLE = RouteTable(catalogue_reads=frozenset({PLANS}), query_scoped=frozenset({MODELS}),
                   body_scoped=frozenset({CHECKOUT, ORDERS}), open_reads=frozenset({USAGE, MODELS}),
                   tenant_fragments=("/company/{tenant_id}/",))


def may(caller, method, place, route):
    """May ``caller`` reach this route, for its OWN company?"""
    company, role = CALLERS[caller]
    if (place, route, method) == (FRONT, PLANS, "GET"):
        return True
    if place == FRONT and method == "GET" and route in (USAGE, MODELS):
        return bool(company)
    return bool(company) and role == "OWNER" and (
        route in (USAGE, PEOPLE) or (place == FRONT and route in (MODELS, CHECKOUT, ORDERS)))


# ── the applications ─────────────────────────────────────────────────────────────────
class Tokens:
    def verify(self, token):
        if token not in CALLERS:
            raise TokenRefused("bad_signature")
        return Principal(token, False, *CALLERS[token], credential="jwt")


async def company_of(request, where):
    """The company an endpoint serves that reads it ``where``."""
    if where == "json":
        return (await request.json())["tenant_id"]
    if where == "form":             # as `Request.form()`: a body that says it is something else has no fields
        fields = parse_qsl((await request.body()).decode()) if request.headers.get("content-type") == FORM else ()
        return dict(fields).get("tenant_id")
    return {"path": request.path_params, "query": request.query_params, "header": request.headers,
            None: {}}[where].get("tenant-id" if where == "header" else "tenant_id")


def an_endpoint(served, place, route):
    async def endpoint(request: Request):
        served.append((place, route, await company_of(request, ROUTES[route])))
    return endpoint


def app_of(router, prefix="", **options):
    app = FastAPI(**options)
    app.include_router(router, prefix=prefix)
    return app


def mounts(front, back):
    app = FastAPI()
    app.mount(BACK, app_of(back))
    app.mount("", app_of(front))
    return app


def a_mount_beside(front, back):
    app = app_of(front)
    app.mount(BACK, app_of(back))
    return app


def nested_mounts(front, back):
    app, below = app_of(front), FastAPI()
    below.mount("/v2", app_of(back))
    app.mount("/internal", below)
    return app


def prefixes(front, back, **options):
    app, outer = app_of(front, **options), APIRouter()
    outer.include_router(back, prefix="/v2")
    app.include_router(outer, prefix="/internal")
    return app


def a_prefix_in_a_mount(front, back):
    app = app_of(front)
    app.mount("/internal", app_of(back, prefix="/v2"))
    return app


def a_mount_in_a_prefix(front, back):
    app, outer = app_of(front), APIRouter()
    outer.mount("/v2", app_of(back))
    app.include_router(outer, prefix="/internal")
    return app


SHAPES = {"a mount": a_mount_beside, "mounts": mounts, "nested mounts": nested_mounts, "prefixes": prefixes,
          "a prefix in a mount": a_prefix_in_a_mount, "a mount in a prefix": a_mount_in_a_prefix,
          "behind a proxy": lambda front, back: prefixes(front, back, root_path="/proxy")}


class Rig:
    def __init__(self, shape):
        self.served, self.asked = [], 0
        auth = make_access_dependency(AccessGuard(
            roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})), service_key=KEY, tokens=Tokens(),
            routes=TABLE))
        made = []
        for place in (FRONT, BACK):
            router = APIRouter(dependencies=[Depends(auth)])
            for route in ROUTES:
                router.add_api_route(route, an_endpoint(self.served, place, route), methods=["GET", "POST"])
            made.append(router)
        self.app = SHAPES[shape](*made)

    async def ask(self, caller, method, path, query="", headers=(), body=b""):
        """The status of the answer, and what was served. ``receive`` answers as a server's does: the
        request once, and then nothing until the answer is complete."""
        self.asked += 1
        self.served.clear()
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": path,
                 "raw_path": path.encode(), "root_path": "", "scheme": "http", "query_string": query.encode(),
                 "headers": [(b"host", b"testserver"), (b"authorization", b"Bearer " + caller.encode()),
                             *((name.encode(), value.encode()) for name, value in headers)],
                 "client": ("127.0.0.1", 5000), "server": ("testserver", 80)}
        status, answered = [], asyncio.Event()
        request = iter([{"type": "http.request", "body": body, "more_body": False}])

        async def receive():
            for message in request:
                return message
            await answered.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            status.append(message.get("status"))
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                answered.set()

        try:
            await self.app(scope, receive, send)
        except Exception:  # noqa: BLE001 — an endpoint that could not read its request served nobody
            return 500, None
        return status[0], self.served[0] if self.served else None


@pytest.fixture(autouse=True)
def quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


# ── the requests ─────────────────────────────────────────────────────────────────────
NAMES = ("acorn", "birch", "acorn", "birch", "Acorn", "", " acorn", "acorn/people", "{tenant_id}")


def a_body(rng, names):
    one, two = rng.choice(names), rng.choice(names)
    said = rng.choice([
        {"tenant_id": one}, {"tenant_id": one, "note": f"&tenant_id={two}&"}, {"tenant_id": one, "x": [{"tenant_id": two}]},
        {"x": {"tenant_id": one}}, [{"tenant_id": one}], {"Tenant_id": one}])
    kind = rng.choice([JSON, JSON, JSON, FORM, FORM, JSON + "; charset=utf-7", JSON + ", " + FORM, ""])
    text = rng.choice([
        json.dumps(said), json.dumps(said), json.dumps(said), '{"tenant_id": "%s", "tenant_id": "%s"}' % (one, two),
        urlencode([("tenant_id", one)]), urlencode([("tenant_id", one), ("tenant_id", two)]), ""])
    return kind, text.encode()


def a_request(rng):
    """``(caller, method, path, query, headers, body)``: any of them, on any route."""
    caller, route = rng.choice(list(CALLERS)), rng.choice(list(ROUTES))
    names = NAMES + (CALLERS[caller][0] or "acorn",) * 12       # its own more often, or few would get in
    path = rng.choice((FRONT, FRONT, BACK)) + route.replace("{tenant_id}", rng.choice(names))
    path = rng.choice([path] * 12 + [path + "/", path.upper(), path.replace("/", "//", 1), BACK + path, path[3:]])
    query = urlencode([(rng.choice(["tenant_id"] * 4 + ["Tenant_id"]), rng.choice(names))
                       for _ in range(rng.choice([0, 0, 1, 1, 2]))])
    kind, body = a_body(rng, names) if rng.random() < 0.7 else ("", b"")
    headers = [("content-type", kind)] if kind else []
    if rng.random() < 0.4:
        headers.append(("tenant-id", rng.choice(names)))
    return caller, rng.choice(("GET", "POST", "POST")), path, query, headers, body


def crossings(shape, seed, requests):
    """``(requests served, requests that reached what the caller may not)``."""
    rig, rng = Rig(shape), random.Random(f"{shape} {seed}")

    async def run():
        reached, crossed = 0, []
        for _ in range(requests):
            asked = a_request(rng)
            _, served = await rig.ask(*asked)
            if served is not None:
                reached += 1
                place, route, company = served
                if not may(asked[0], asked[1], place, route) or company not in (None, CALLERS[asked[0]][0]):
                    crossed.append((asked, served))
        return reached, crossed

    return asyncio.run(run())


def test_an_application_that_listens_for_its_caller_has_its_turn_to_answer():
    """Counted, not timed: a ``receive`` that never waits is asked ten times here, and without end by an
    application that listens for its caller to leave while it answers."""
    rig, heard = Rig("prefixes"), []

    async def listens(scope, receive, send):
        async def listen():
            while len(heard) < 10 and "http.disconnect" not in heard:
                heard.append((await receive())["type"])
        listening = asyncio.create_task(listen())
        await asyncio.sleep(0)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})
        await listening

    rig.app = listens
    assert asyncio.run(rig.ask("owner of acorn", "GET", PLANS)) == (200, None)
    assert heard == ["http.request", "http.disconnect"]


@pytest.mark.parametrize("shape", SHAPES)
def test_no_request_reaches_what_its_caller_may_not(shape):
    reached, crossed = crossings(shape, seed=13, requests=2000)
    assert (len(crossed), crossed[:3]) == (0, [])
    assert reached > 50                     # and it is not because nobody reaches anything


@pytest.mark.parametrize("shape", SHAPES)
def test_each_caller_reaches_its_own_and_the_platform_reaches_all(shape):
    rig = Rig(shape)
    before = "/proxy" if shape == "behind a proxy" else ""

    async def run():
        for place in (FRONT, BACK):
            for route, where in ROUTES.items():
                for method in ("GET", "POST"):
                    for caller, company in [(KEY, "birch"), *((who, CALLERS[who][0] or "acorn") for who in CALLERS)]:
                        status, served = await rig.ask(
                            caller, method, before + place + route.replace("{tenant_id}", company),
                            query=f"tenant_id={company}" if where == "query" else "",
                            headers=[("content-type", FORM if where == "form" else JSON), ("tenant-id", company)],
                            body={"json": json.dumps({"tenant_id": company}).encode(),
                                  "form": b"tenant_id=" + company.encode()}.get(where, b""))
                        if status == 404:           # a version that does not serve the mount of a router
                            assert (shape, place) == ("a mount in a prefix", BACK)
                        elif caller == KEY or (may(caller, method, place, route) and where != "form"):
                            assert (status, served) == (200, (place, route, company if where else None))
                        else:
                            assert (status, served) == (403, None), (caller, method, place, route)

    asyncio.run(run())
    assert rig.asked == 256
