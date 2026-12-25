"""The guard as dependencies, through a real application."""

import builtins
from types import SimpleNamespace

import pytest
from fastapi import Depends, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient

from cogno_aegis import MissingExtraError
from cogno_aegis.principals import (
    AccessGuard,
    ActiveLoginCheck,
    LoginRoles,
    NoCredentialError,
    Principal,
    RouteTable,
    TokenRefused,
)
from cogno_aegis.principals.fastapi_auth import (
    make_access_dependency,
    require_active_login,
    require_tenant_admin,
    route_call,
)

PEOPLE = "/v1/company/{tenant_id}/people"
USAGE = "/v1/company/{tenant_id}/usage"
MODELS = "/v1/models"
HOME = "/v1/home"
KEY = "invented-service-key-0123456789abcdef"


def someone(actor, role, tenant="acorn"):
    return Principal(actor, False, tenant, role, credential="jwt", pw="h1")


class Tokens:
    known = {"owner": someone("nara", "OWNER"), "clerk": someone("ivo", "CLERK"),
             "gone": someone("lia", "OWNER"), "demoted": someone("ivo", "OWNER")}

    def verify(self, token):
        if token not in self.known:
            raise TokenRefused("bad_signature")
        return self.known[token]


class Accounts:
    def __init__(self):
        self.reads, self.down = 0, False

    async def get(self, user_id):
        self.reads += 1
        if self.down:
            raise RuntimeError("down")
        roles = {"nara": "OWNER", "ivo": "CLERK"}
        return SimpleNamespace(role=roles[user_id], tenant_id="acorn", is_global_admin=False,
                               password_hash="h1", active=True) if user_id in roles else None


class Rig:
    def __init__(self):
        self.ran, self.accounts = [], Accounts()
        guard = AccessGuard(
            roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})), service_key=KEY, tokens=Tokens(),
            routes=RouteTable(tenant_fragments=("/company/{tenant_id}",),
                              open_reads=frozenset({USAGE, "/content" + USAGE}),
                              query_scoped=frozenset({MODELS, "/content" + MODELS})))
        logins = ActiveLoginCheck(self.accounts, password_mark=lambda hashed: hashed, ttl_s=0)
        auth = require_active_login(make_access_dependency(guard), logins, guard)
        content = require_tenant_admin(auth, guard)
        app = FastAPI()

        def endpoint(principal: Principal = Depends(auth)):
            self.ran.append(principal.actor)
            return {"actor": principal.actor}

        for path in (PEOPLE, USAGE, MODELS, HOME):
            app.add_api_route(path, endpoint, methods=["GET", "POST"])
        app.add_api_route("/content" + USAGE, endpoint, dependencies=[Depends(content)])

        def read(principal: Principal = Depends(content)):
            return endpoint(principal)

        app.add_api_route("/content" + MODELS, read)
        self.client = TestClient(app)

    def ask(self, method, path, token=None):
        headers = {} if token is None else {"Authorization": f"Bearer {token}"}
        before = len(self.ran)
        answer = self.client.request(method, path, headers=headers)
        assert (len(self.ran) > before) is (answer.status_code == 200)
        return answer.status_code, answer.json().get("detail"), answer.headers.get("www-authenticate")


@pytest.fixture
def rig():
    return Rig()


def test_the_credential_comes_first(rig):
    assert rig.ask("GET", "/v1/company/acorn/people") == (401, "missing bearer credential", "Bearer")
    assert rig.ask("GET", "/v1/company/acorn/people", "forged") == (401, "invalid credential", "Bearer")
    answer = rig.client.get("/v1/company/acorn/people", headers={"Authorization": f"Basic {KEY}"})
    assert answer.status_code == 401 and rig.accounts.reads == 0


def test_the_company_and_the_role(rig):
    assert rig.ask("GET", "/v1/company/acorn/people", "owner") == (200, None, None)
    assert rig.ask("GET", "/v1/company/birch/people", "owner") == (403, "forbidden: outside tenant scope", None)
    assert rig.ask("GET", "/v1/company/acorn/people", "clerk") == (403, "forbidden: tenant admin required", None)
    assert rig.ask("GET", "/v1/company/acorn/usage", "clerk") == (200, None, None)
    assert rig.ask("POST", "/v1/company/acorn/usage", "clerk")[0] == 403
    assert rig.ask("GET", "/v1/home", "owner") == (403, "forbidden: global-admin required", None)
    assert rig.ask("GET", "/v1/home", KEY) == (200, None, None)


def test_every_company_of_the_query_counts(rig):
    assert rig.ask("GET", "/v1/models?tenant_id=acorn", "owner")[0] == 200
    assert rig.ask("GET", "/v1/models?tenant_id=acorn", "clerk") == (403, "forbidden: tenant admin required", None)
    for query in ("", "?tenant_id=birch", "?tenant_id=birch&tenant_id=acorn", "?tenant_id=acorn&tenant_id=birch"):
        assert rig.ask("GET", "/v1/models" + query, "owner") == (403, "forbidden: outside tenant scope", None)


def test_the_path_and_the_query_have_to_agree(rig):
    for path in ("/v1/company/acorn/people?tenant_id=birch", "/v1/company/acorn/usage?tenant_id=acorn&tenant_id=birch",
                 "/v1/company/birch/people?tenant_id=acorn", "/v1/company/acorn%20/people", "/v1/company/Acorn/people",
                 "/v1/company/acorn/people?tenant_id="):
        for method in ("GET", "POST"):
            assert rig.ask(method, path, "owner") == (403, "forbidden: outside tenant scope", None)
    assert rig.ask("GET", "/v1/company/acorn/people?tenant_id=acorn", "owner")[0] == 200
    assert rig.ask("GET", "/v1/company/acorn/people?tenant_id=birch", KEY)[0] == 200


CHECKOUT = "/v1/checkout"


@pytest.mark.parametrize("read", ["parsed", "raw", "nothing"])
def test_the_body_names_the_callers_company_or_the_call_is_refused(read):
    guard = AccessGuard(roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})), service_key=KEY,
                        tokens=Tokens(), routes=RouteTable(body_scoped=frozenset({CHECKOUT})))
    app, served = FastAPI(), []

    async def parsed(body: dict):
        served.append(body["tenant_id"])

    async def raw(request: Request):
        served.append((await request.json())["tenant_id"])

    async def nothing():
        served.append("acorn")

    app.add_api_route(CHECKOUT, {"parsed": parsed, "raw": raw, "nothing": nothing}[read], methods=["POST"],
                      dependencies=[Depends(make_access_dependency(guard))])
    client = TestClient(app)

    def ask(body, token="owner"):
        return client.post(CHECKOUT, content=body, headers={"Authorization": f"Bearer {token}",
                                                            "Content-Type": "application/json"}).status_code

    assert ask('{"tenant_id": "acorn", "plan": 2}') == 200 and served == ["acorn"]
    assert ask('{"tenant_id": "acorn", "lines": [{"tenant_id": "acorn"}]}') == 200
    for body in ('{"tenant_id": "birch"}', '{"tenant_id": "birch", "tenant_id": "acorn"}',
                 '{"tenant_id": "acorn", "tenant_id": "acorn"}', '{"tenant_id": "acorn", "plan": 1, "plan": 2}',
                 '{"tenant_id": "acorn", "tenant_id": "birch"}', '{"tenant_id": "acorn", "lines": [{"tenant_id": "birch"}]}',
                 '{"tenant_id": ""}', '{"tenant_id": null}', '{"tenant_id": ["acorn"]}', '{"tenant_id": 7}',
                 '{"Tenant_id": "acorn"}', '{"plan": {"tenant_id": "acorn"}}', "{}"):
        assert ask(body) == 403
    assert client.post(CHECKOUT + "?tenant_id=birch", json={"tenant_id": "acorn"},
                       headers={"Authorization": "Bearer owner"}).status_code == 403
    assert ask('{"tenant_id": "acorn"}', "clerk") == 403 and ask('{"tenant_id": "acorn"}', "forged") == 401
    assert served == ["acorn", "acorn"]
    assert ask('{"tenant_id": "birch"}', KEY) == 200


def test_a_router_whose_reads_need_the_administrator(rig):
    assert rig.ask("GET", "/content/v1/company/acorn/usage", "clerk") == (
        403, "forbidden: tenant admin required", None)
    assert rig.ask("GET", "/content/v1/company/acorn/usage", "owner")[0] == 200
    assert rig.ask("GET", "/content/v1/models?tenant_id=acorn", "owner") == (
        403, "forbidden: tenant admin required", None)
    assert rig.ask("GET", "/content/v1/models", KEY)[0] == 200


def test_the_login_is_read_again_after_the_refusals_that_cost_nothing(rig):
    assert rig.ask("GET", "/v1/company/birch/people", "gone")[0] == 403 and rig.accounts.reads == 0
    assert rig.ask("GET", "/v1/company/acorn/people", "gone") == (401, "login inactive", "Bearer")
    assert rig.ask("GET", "/v1/company/acorn/people", "demoted") == (401, "login claims stale", "Bearer")
    rig.accounts.down = True
    assert rig.ask("GET", "/v1/company/acorn/people", "owner") == (503, "login check unavailable", None)
    reads = rig.accounts.reads
    assert rig.ask("GET", "/v1/home", KEY)[0] == 200 and rig.accounts.reads == reads


def test_what_the_guard_is_asked_about():
    app, seen = FastAPI(), []

    @app.get("/v1/firm/{firm}/x")
    def endpoint(request: Request):
        seen.append((route_call(request, tenant_param="firm"), route_call(request)))

    TestClient(app).get("/v1/firm/acorn/x?firm=birch&firm=cedar")
    ours, other = seen[0]
    assert ours.method == "GET" and ours.template == "/v1/firm/{firm}/x"
    assert ours.path_tenant == "acorn" and ours.query_tenants == ("birch", "cedar")
    assert other.path_tenant is None and other.tenants == ()
    bare = SimpleNamespace(method="GET", scope={}, path_params={}, query_params=SimpleNamespace(
        getlist=lambda name: []))
    assert route_call(bare).template == ""


def test_a_websocket_is_refused_whoever_asks():
    """`docs/GUARD.md`: the guard is for HTTP routes, and it opens a websocket to nobody."""
    ran, path = [], "/v1/company/{tenant_id}/live"
    guard = AccessGuard(roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})), service_key=KEY,
                        tokens=Tokens(), routes=RouteTable(tenant_fragments=("/company/{tenant_id}",),
                                                           open_reads=frozenset({path})))

    async def live(websocket: WebSocket):
        ran.append(websocket.url.path)
        await websocket.accept()
        await websocket.close()

    auth = make_access_dependency(guard)
    for dependency, opens in ((auth, False), (require_tenant_admin(auth, guard), False), (lambda: None, True)):
        app = FastAPI()
        app.add_api_websocket_route(path, live, dependencies=[Depends(dependency)])
        for headers in ({}, *({"Authorization": f"Bearer {token}"} for token in (KEY, "owner", "clerk", "forged"))):
            ran.clear()
            try:
                with TestClient(app).websocket_connect("/v1/company/acorn/live", headers=headers):
                    opened = True
            except Exception:  # noqa: BLE001 — how it is refused is the framework's
                opened = False
            assert (opened, bool(ran)) == (opens, opens)


def test_no_guard_is_no_dependency_and_never_an_open_route():
    for build in (lambda: make_access_dependency(None), lambda: require_tenant_admin(None, None),
                  lambda: require_active_login(None, None, None)):
        with pytest.raises(NoCredentialError) as caught:
            build()
        assert str(caught.value) == "there is no guard: these routes cannot be served without one"
    shut = AccessGuard(roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})), closed=True,
                       routes=RouteTable(catalogue_reads=frozenset({HOME})))
    app = FastAPI()
    app.add_api_route(HOME, lambda: "served", dependencies=[Depends(make_access_dependency(shut))])
    client = TestClient(app)
    for headers in ({}, {"Authorization": f"Bearer {KEY}"}, {"Authorization": "Bearer "}):
        assert client.get(HOME, headers=headers).status_code == 401


def test_without_the_package_it_says_so_when_it_is_built(monkeypatch):
    real = builtins.__import__

    def missing(name, *args, **kwargs):
        if name.partition(".")[0] == "fastapi":
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    for build in (lambda: make_access_dependency(None), lambda: require_tenant_admin(None, None),
                  lambda: require_active_login(None, None, None)):
        with pytest.raises(MissingExtraError) as caught:
            build()
        assert caught.value.extra == "fastapi"
