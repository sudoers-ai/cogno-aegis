"""The guard decides by the full path of a route: every mount, every prefix, and its own end.

The applications are real ones, and what a test takes away from the framework is taken from the
request, so that they say the same of every version of it."""

from types import SimpleNamespace

import pytest
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.testclient import TestClient
from starlette.applications import Starlette
from starlette.routing import BaseRoute, Host, Match, Mount

from cogno_aegis.principals import AccessGuard, LoginRoles, Principal, RouteTable, TokenRefused, request_path
from cogno_aegis.principals.fastapi_auth import make_access_dependency, require_tenant_admin, route_call
from cogno_aegis.principals.request_path import full_template

KEY = "invented-service-key-0123456789abcdef"
PLANS, PEOPLE, FILES = "/plans", "/company/{tenant_id}/people", "/files/{name:path}"
UNDER = "/internal/v2"
UNKNOWN = (403, "forbidden: unknown route")


class Tokens:
    known = {"visitor": Principal("ana", False, None, "VISITOR", credential="jwt"),
             "owner": Principal("nara", False, "acorn", "OWNER", credential="jwt")}

    def verify(self, token):
        if token not in self.known:
            raise TokenRefused("bad_signature")
        return self.known[token]


def a_guard(on_refused=None, **lists):
    return AccessGuard(roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})), service_key=KEY,
                       tokens=Tokens(), routes=RouteTable(**lists), on_refused=on_refused)


def endpoint(request: Request):
    return request.url.path


def a_router(auth, *paths, prefix="", first=()):
    made = APIRouter(prefix=prefix, dependencies=[*(Depends(one) for one in first), Depends(auth)])
    for path in paths or (PLANS, PEOPLE, FILES):
        made.add_api_route(path, endpoint, methods=["GET", "POST"])
    return made


def an_app(*routers, prefix="", mounts=(), **options):
    app = FastAPI(**options)
    for path, below in mounts:
        app.mount(path, below)
    for one in routers:
        app.include_router(one, prefix=prefix)
    return app


def ask(app, path, who="owner", method="GET", **options):
    answer = TestClient(app, **options).request(method, path, headers={"Authorization": f"Bearer {who}"})
    return (200, None) if answer.status_code == 200 else (answer.status_code, answer.json()["detail"])


def nested(auth):
    outer = APIRouter()
    outer.include_router(a_router(auth), prefix="/v2")
    return an_app(outer, prefix="/internal")


def mount_in_a_prefix(auth):
    outer = APIRouter()
    outer.mount("/v2", an_app(a_router(auth)))
    return an_app(outer, prefix="/internal")


#: Every way of serving the same routes under UNDER.
SHAPES = {
    "a prefix": lambda auth: an_app(a_router(auth), prefix=UNDER),
    "the router's own prefix": lambda auth: an_app(a_router(auth, prefix=UNDER)),
    "both prefixes": lambda auth: an_app(a_router(auth, prefix="/v2"), prefix="/internal"),
    "nested prefixes": nested,
    "a mount": lambda auth: an_app(mounts=[(UNDER, an_app(a_router(auth)))]),
    "a mounted router": lambda auth: an_app(mounts=[(UNDER, a_router(auth))]),
    "nested mounts": lambda auth: an_app(mounts=[("/internal", an_app(mounts=[("/v2", an_app(a_router(auth)))]))]),
    "an empty mount": lambda auth: an_app(mounts=[("", an_app(mounts=[(UNDER, an_app(a_router(auth)))]))]),
    "a prefix in a mount": lambda auth: an_app(mounts=[("/internal", an_app(a_router(auth), prefix="/v2"))]),
    "a mount in a prefix": mount_in_a_prefix,
    "a mount of Starlette": lambda auth: Starlette(routes=[Mount(UNDER, app=an_app(a_router(auth)))]),
    "a mount behind a host": lambda auth: Starlette(routes=[
        Host("elsewhere.example", app=Starlette(routes=[Mount("/{any}", app=an_app())])),
        Host("testserver", app=an_app(mounts=[(UNDER, an_app(a_router(auth)))]))]),
}


def served(app):
    """Before a mount of a router was served with the router, including one dropped it."""
    return ask(app, UNDER + PLANS, KEY)[0] != 404


@pytest.fixture(params=SHAPES)
def shape(request):
    return SHAPES[request.param]


def test_a_route_is_not_opened_by_the_list_of_another_with_the_same_end(shape):
    """``/plans`` is what the build ships. ``/internal/v2/plans`` is in no list."""
    guard = a_guard(catalogue_reads=frozenset({PLANS}), open_reads=frozenset({PEOPLE}),
                    tenant_fragments=("/v1/company/{tenant_id}",))
    app = shape(make_access_dependency(guard))
    refused = 403 if served(app) else 404
    for who in ("visitor", "owner"):
        for path in (PLANS, "/files/a", "/files/a/plans", "/files/a%2Fplans", "/company/acorn/people"):
            for method in ("GET", "POST"):
                assert ask(app, UNDER + path, who, method)[0] == refused, (who, path)
    assert ask(app, UNDER + PLANS, KEY)[0] == (200 if served(app) else 404)


def test_a_route_is_opened_by_its_whole_path(shape):
    guard = a_guard(catalogue_reads=frozenset({UNDER + PLANS, UNDER + FILES}),
                    tenant_fragments=(UNDER + "/company/{tenant_id}",))
    app = shape(make_access_dependency(guard))
    good, outside = ((200, None), (403, "forbidden: outside tenant scope")) if served(app) else [(404, "Not Found")] * 2
    for path in (PLANS, "/files/a", "/files/a/b", "/files/a%2Fb", "/files/"):
        assert ask(app, UNDER + path, "visitor") == good
    assert ask(app, UNDER + "/company/acorn/people") == good
    assert ask(app, UNDER + "/company/acorn%2Fpeople") == good
    for path in ("/company/birch/people", "/company/acorn/people?tenant_id=birch", "/company/birch%2Fpeople"):
        assert ask(app, UNDER + path) == outside


def test_what_the_guard_is_asked_about_has_the_whole_path(shape):
    seen = []

    def auth(request: Request):
        seen.append(route_call(request))

    app = shape(auth)
    if served(app):
        assert TestClient(app).get(UNDER + "/company/acorn/people").status_code == 200
        assert (seen[-1].template, seen[-1].path_tenant) == (UNDER + PEOPLE, "acorn")


@pytest.mark.parametrize("before, app_options, client_options", [
    ("", {}, {"root_path": "/proxy"}), ("/proxy", {}, {"root_path": "/proxy"}),
    ("", {"root_path": "/proxy"}, {}), ("/proxy", {"root_path": "/proxy"}, {}),
    ("", {}, {"root_path": "/internal"}),
], ids=["of the server", "of the server, in the address", "of the application", "of the application, in the address",
        "spelled like a prefix"])
def test_the_prefix_of_a_proxy_is_no_part_of_the_path(before, app_options, client_options):
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({PLANS, "/v2/plans"})))
    app = an_app(a_router(auth, PLANS, "/v2/plans", "/new", "/internal/new"), **app_options)
    for path in (PLANS, "/v2/plans"):
        assert ask(app, before + path, "visitor", **client_options) == (200, None)
    for path in ("/new", "/internal/new"):
        assert ask(app, before + path, "visitor", **client_options) == (403, "forbidden: global-admin required")


def test_a_mount_behind_a_proxy():
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/internal/plans", "/new"})))
    app = an_app(mounts=[("/internal", an_app(a_router(auth, PLANS, "/new")))], root_path="/proxy")
    assert ask(app, "/proxy/internal/plans", "visitor") == (200, None)
    assert ask(app, "/proxy/internal/new", "visitor") == (403, "forbidden: global-admin required")


def test_a_slash_at_the_end_and_the_case_of_a_letter_are_other_routes():
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/internal/plans", "/internal/new"})))
    for app in (an_app(a_router(auth, PLANS, "/Plans", "/new/"), prefix="/internal"),
                an_app(mounts=[("/internal", an_app(a_router(auth, PLANS, "/Plans", "/new/")))])):
        assert ask(app, "/internal/plans", "visitor") == ask(app, "/internal/plans/", "visitor") == (200, None)
        for path in ("/internal/Plans", "/internal/new", "/internal/new/"):
            assert ask(app, path, "visitor") == (403, "forbidden: global-admin required")
        assert ask(app, "/Internal/plans", "visitor")[0] == 404


# ── a mount whose path has a parameter ───────────────────────────────────────────────
def test_a_mount_can_name_the_company():
    auth = make_access_dependency(a_guard(tenant_fragments=("/company/{tenant_id}",)))
    app = an_app(mounts=[("/company/{tenant_id}", an_app(a_router(auth, "/people")))])
    assert ask(app, "/company/acorn/people") == (200, None)
    assert ask(app, "/company/birch/people") == (403, "forbidden: outside tenant scope")
    assert ask(app, "/company/acorn/people", "visitor") == (403, "forbidden: outside tenant scope")


def test_a_caller_does_not_choose_the_path_with_a_parameter():
    """``/{shelf}/plans`` typed as ``/public/plans`` is still ``/{shelf}/plans``."""
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/public/plans"})))
    inner = an_app(a_router(auth, PLANS))
    assert ask(an_app(mounts=[("/{shelf}", inner)]), "/public/plans", "visitor") == (
        403, "forbidden: global-admin required")
    assert ask(an_app(mounts=[("/{shelf}", inner), ("/public", inner)]), "/public/plans", "visitor") == (
        403, "forbidden: global-admin required")
    assert ask(an_app(mounts=[("/public", inner), ("/{shelf}", inner)]), "/public/plans", "visitor") == (200, None)


def test_a_parameter_that_hides_another_is_an_unknown_route():
    """The route keeps one of the two values, and nobody can tell what the other one was."""
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/public/usage/{tenant_id}"}),
                                          tenant_fragments=("/usage/{tenant_id}",)))
    app = an_app(mounts=[("/{tenant_id}", an_app(a_router(auth, "/usage/{tenant_id}")))])
    for path in ("/public/usage/birch", "/public/usage/acorn", "/birch/usage/acorn", "/acorn/usage/acorn"):
        assert ask(app, path) == ask(app, path, "visitor") == UNKNOWN


def test_a_parameter_of_the_host_is_a_company_too():
    auth = make_access_dependency(a_guard(tenant_fragments=("/people",)))
    app = Starlette(routes=[Host("{tenant_id}.example", app=an_app(a_router(auth, "/people")))])
    assert ask(app, "/people", base_url="http://acorn.example") == (200, None)
    assert ask(app, "/people", base_url="http://birch.example") == (403, "forbidden: outside tenant scope")


# ── where nobody can tell ────────────────────────────────────────────────────────────
class Other(BaseRoute):
    """A route of a kind the library does not know, that takes nothing."""

    def matches(self, scope):
        return Match.NONE, {}


def lose(**changes):
    """A dependency that leaves the request as a framework that keeps things elsewhere would."""
    def lost(request: Request):
        for name, value in changes.items():
            request.scope.pop(name, None)
            if value is not None:
                request.scope[name] = value
    return lost


@pytest.mark.parametrize("mounted, changes", [
    (False, dict(fastapi=None, route=SimpleNamespace(path=PLANS))), (False, dict(route=None)),
    (False, dict(route=SimpleNamespace(path=None))), (False, dict(route=SimpleNamespace(path="plans"))),
    (False, dict(fastapi=None, route=SimpleNamespace(path=FILES))), (False, dict(path="/internal/v2/plans")),
    (True, dict(app_root_path=None, root_path=None)), (True, dict(app_root_path=None, router=None, root_path=None)),
    (True, dict(router=None)), (True, dict(router=SimpleNamespace(routes=[]))),
    (True, dict(router=SimpleNamespace(routes=[Other()]))), (True, dict(root_path="/elsewhere")),
    (True, dict(app_root_path="/elsewhere")), (True, dict(route=None)),
], ids=["the end of a path", "no route", "no path", "no slash", "an end with a name", "another address", "no root",
        "nothing of the mount", "no outermost application", "no mounts", "a route of another kind", "another root",
        "another proxy", "no route in a mount"])
def test_a_path_that_is_not_proved_is_no_path(mounted, changes):
    """Nobody passes, the platform included, and the end of the path is not taken for the whole."""
    told = []
    guard = a_guard(on_refused=told.append, catalogue_reads=frozenset({PLANS, FILES, "/internal/plans"}))
    auth = make_access_dependency(guard)
    below = a_router(auth, PLANS, first=[lose(**changes)])
    app = an_app(mounts=[("/internal", an_app(below))]) if mounted else an_app(below, prefix="/internal")
    for who in ("visitor", "owner", KEY):
        assert ask(app, "/internal/plans", who) == UNKNOWN
    assert [(one.reason, one.scope, one.call.template) for one in told] == [("forbidden", "route", "")] * 3
    assert [one.actor for one in told] == ["ana", "nara", "service"]


def test_an_end_that_takes_any_address_is_not_the_whole_path():
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/{name:path}"})))
    below = a_router(auth, "/{name:path}", first=[lose(fastapi=None, route=SimpleNamespace(path="/{name:path}"))])
    assert ask(an_app(below), "/internal/x", "visitor") == (200, None)
    assert ask(an_app(below, prefix="/internal"), "/internal/x", "visitor") == UNKNOWN


def test_a_scope_that_does_not_agree_with_itself_names_no_route():
    kept = []

    def keep(request: Request):
        kept.append(dict(request.scope))

    assert TestClient(an_app(mounts=[("/internal", an_app(a_router(keep, PLANS)))], root_path="/proxy")).get(
        "/proxy/internal/plans").status_code == 200

    def told(**changes):
        return full_template(SimpleNamespace(scope={**kept[0], **changes}))

    assert told() == "/internal/plans"
    for changes in (dict(path="/other/internal/plans"), dict(app_root_path="/other"), dict(root_path="/proxy/int"),
                    dict(path="/proxy/internalplans"), dict(path_params={"shelf": "internal"}), dict(path=None),
                    dict(path_params={"tenant_id": "acorn"}), dict(root_path="/proxy"), dict(router=None)):
        assert told(**changes) == "", changes
    bare = dict(kept[0], root_path="/pla", path="/plans")
    del bare["app_root_path"]
    assert full_template(SimpleNamespace(scope=bare)) == PLANS      # a proxy whose name is not a whole piece of it


def test_a_mount_after_a_route_of_another_kind_is_unknown_and_before_it_is_not():
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/internal/plans"})))
    mount = Mount("/internal", app=an_app(a_router(auth, PLANS)))
    assert ask(Starlette(routes=[Other(), mount]), "/internal/plans", "visitor") == UNKNOWN
    assert ask(Starlette(routes=[mount, Other()]), "/internal/plans", "visitor") == (200, None)


@pytest.mark.parametrize("dropped", ["app_root_path", "root_path"])
def test_a_version_whose_mounts_leave_no_mark_opens_nothing(monkeypatch, dropped):
    as_it_is = Mount.matches

    def matches(self, scope):
        match, child = as_it_is(self, scope)
        return match, {name: value for name, value in child.items() if name != dropped}

    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({PLANS, "/internal/plans"})))
    app = an_app(a_router(auth, PLANS), mounts=[("/internal", an_app(a_router(auth, PLANS, "/internal/plans")))])
    monkeypatch.setattr(Mount, "matches", matches)
    request_path._mounts_are_marked.cache_clear()
    try:
        assert ask(app, "/internal/plans", "visitor") == ask(app, PLANS, "visitor") == UNKNOWN
    finally:
        monkeypatch.undo()
        request_path._mounts_are_marked.cache_clear()
    assert ask(app, PLANS, "visitor") == (200, None)


def test_an_application_that_changes_its_root_does_not_change_its_address():
    """A mounted application with a ``root_path`` of its own forgets where it was mounted."""
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({PLANS, "/public/plans"})))
    inner = an_app(a_router(auth, PLANS, "/internal/plans"), root_path="/public")
    assert ask(an_app(mounts=[("/internal", inner)]), "/internal/plans", "visitor") == UNKNOWN


def test_a_mount_that_a_middleware_hides_is_unknown():
    def hidden(app):
        async def middleware(scope, receive, send):
            await app(scope, receive, send)
        return middleware

    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/internal/plans", UNDER + PLANS})))
    inner = an_app(a_router(auth, PLANS))
    assert ask(an_app(mounts=[("/internal", hidden(inner))]), "/internal/plans", "visitor") == (200, None)
    assert ask(an_app(mounts=[("/internal", hidden(an_app(mounts=[("/v2", inner)])))]), UNDER + PLANS,
               "visitor") == UNKNOWN


def test_an_application_mounted_in_itself_has_an_end():
    auth = make_access_dependency(a_guard(catalogue_reads=frozenset({"/a/plans"})))
    app = an_app(a_router(auth, PLANS))
    app.mount("/a", app)
    assert ask(app, "/a/plans", "visitor") == (200, None)
    assert ask(app, "/a" * 16 + "/plans", "visitor") == (403, "forbidden: global-admin required")
    assert ask(app, "/a" * 17 + "/plans", "visitor") == UNKNOWN


def test_a_router_of_an_administrator_asks_for_a_known_route_too():
    guard = a_guard(tenant_fragments=("/company/{tenant_id}",))

    def who():
        return Tokens.known["owner"]

    app = an_app(a_router(require_tenant_admin(who, guard), PEOPLE))
    assert ask(app, "/company/acorn/people") == (200, None)
    lost = a_router(require_tenant_admin(who, guard), PEOPLE, first=[lose(route=None)])
    assert ask(an_app(lost), "/company/acorn/people") == UNKNOWN
