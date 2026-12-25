"""One company never reaches another: every combination of caller, route and named company.

The calls are generated and the rule is written here a second time, without the guard: a caller that
is not the platform's names its own company and no other, wherever the call names one."""

import itertools
import logging

import pytest

from cogno_aegis.principals import (
    AccessGuard,
    AccessRefused,
    CallDoor,
    LoginRoles,
    Principal,
    RouteCall,
    RouteTable,
)

KEY = "invented-service-key-0123456789abcdef"
LOGINS = LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"}))
IN_PATH = ("/v1/company/{tenant_id}/people", "/v1/company/{tenant_id}/usage", "/v1/guild/{tenant_id}/lines/x",
           "/v1/firms/{tenant_id}/members", "/v1/firms/{tenant_id}/members/{member_id}",
           "/v1/company/{tenant_id}/members", "/v1/firms/{tenant_id}", "/v1/firms/{tenant_id}/catalogue")
IN_NONE = ("/v1/members", "/v1/members/{member_id}", "/v1/catalogue", "/v1/models", "/v1/new", "")
IN_BODY = ("/v1/checkout", "/v1/company/{tenant_id}/orders")
READS = frozenset({"/v1/company/{tenant_id}/usage", "/v1/models", "/v1/members", "/v1/checkout"})
ROUTES = RouteTable(
    tenant_fragments=("/company/{tenant_id}", "/guild/{tenant_id}/lines/"), self_suffixes=("/members",),
    self_fragments=("/members/",), catalogue_reads=frozenset({"/v1/catalogue", "/v1/firms/{tenant_id}/catalogue"}),
    body_scoped=frozenset(IN_BODY), query_scoped=frozenset({"/v1/models"}), open_reads=READS)

#: Two or three companies whose ids are easy to take for each other.
FAMILIES = {
    "two": ("acorn", "birch"),
    "prefixes of one another": ("acorn", "acorn-2", "acor"),
    "case": ("acorn", "Acorn", "ACORN"),
    "blanks around": ("acorn", " acorn", "acorn\n"),
    "composed and decomposed": ("caf\u00e9", "cafe\u0301", "cafe"),
    "lookalike and invisible letters": ("acorn", "\u0430corn", "acorn\u200b"),
    "fullwidth and dotless": ("mint", "m\u0131nt", "\uff4dint"),
}
ROLES = ("OWNER", "CLERK", "VISITOR", "OPERATOR", None)
METHODS = ("GET", "HEAD", "POST", "DELETE")


@pytest.fixture(autouse=True)
def quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def names(ids):
    """What one place of a call can name: nothing, one, two in either order, and one repeated."""
    return [(), *((one,) for one in ids), *itertools.product(ids, repeat=2), (ids[0], ids[0], ids[-1]), ("",)]


def passes(guard, principal, call):
    try:
        return guard.authorize(principal, call) is principal
    except AccessRefused as refusal:
        assert refusal.status == 403
        return False


def crossings(guard, ids, calls, everywhere=False):
    """``(calls asked, calls let through that name a company that is not the caller's)``."""
    asked, crossed = 0, []
    calls = list(calls)
    for own, role in itertools.product((*ids, "", None), ROLES):
        caller = Principal("login-1", everywhere, own, role, credential="jwt")
        for call, named in calls:
            asked += 1
            if any(company != own for company in named) and passes(guard, caller, call):
                crossed.append((own, role, call))
    return asked, crossed


@pytest.mark.parametrize("ids", FAMILIES.values(), ids=FAMILIES)
def test_no_call_that_names_another_company_goes_through(ids):
    calls = [(RouteCall(method, template, path, query), query + (() if path is None else (path,)))
             for method, query in itertools.product(METHODS, names(ids))
             for template, path in (*itertools.product(IN_PATH, (*ids, "", None)),
                                    *itertools.product(IN_NONE, (None,)))]
    asked, crossed = crossings(AccessGuard(roles=LOGINS, routes=ROUTES, service_key=KEY), ids, calls)
    assert asked > 10_000
    assert (len(crossed), crossed[:3]) == (0, [])


@pytest.mark.parametrize("ids", FAMILIES.values(), ids=FAMILIES)
def test_no_call_whose_body_names_another_company_goes_through(ids):
    calls = [(RouteCall(method, template, path, query, body),
              query + (() if path is None else (path,)) + body)
             for method, body, query in itertools.product(METHODS, names(ids), ((), ids[:1], ids[-1:]))
             for template, path in ((IN_BODY[0], None), *((IN_BODY[1], one) for one in ids))]
    asked, crossed = crossings(AccessGuard(roles=LOGINS, routes=ROUTES, service_key=KEY), ids, calls)
    assert asked > 1_000
    assert (len(crossed), crossed[:3]) == (0, [])


def test_the_owner_reaches_its_own_and_the_platform_reaches_all():
    guard = AccessGuard(roles=LOGINS, routes=ROUTES, service_key=KEY)
    owner = Principal("login-1", False, "acorn", "OWNER", credential="jwt")
    platform = Principal("login-2", True, None, "OPERATOR", credential="jwt")
    for method in ("GET", "POST"):
        own = [RouteCall(method, IN_PATH[0], "acorn"), RouteCall(method, IN_PATH[0], "acorn", ("acorn", "acorn")),
               RouteCall(method, IN_PATH[2], "acorn"), RouteCall(method, IN_PATH[3], "acorn"),
               RouteCall(method, "/v1/members"), RouteCall(method, "/v1/members", None, ("acorn",)),
               RouteCall(method, "/v1/models", None, ("acorn", "acorn")),
               RouteCall(method, IN_BODY[0], None, (), ("acorn",)), RouteCall(method, IN_BODY[1], "acorn", (), ("acorn",))]
        assert all(passes(guard, owner, call) for call in own)
    for template, path in (*itertools.product((*IN_PATH, IN_BODY[1]), ("birch",)), *itertools.product(IN_NONE, (None,))):
        assert passes(guard, platform, RouteCall("DELETE", template, path, ("acorn", "birch")))


@pytest.mark.parametrize("call", [
    RouteCall("GET", "/v1/company/{tenant_id}/people"), RouteCall("GET", "/v1/company/{tenant_id}/people", None, ("acorn",)),
    RouteCall("GET", "/v1/models"), RouteCall("POST", "/v1/checkout"), RouteCall("POST", "/v1/checkout", None, (), ()),
    RouteCall("POST", "/v1/checkout", None, ("acorn",)), RouteCall("POST", "/v1/company/{tenant_id}/orders", "acorn"),
], ids=["path", "path, named in the query", "query", "body nobody read", "body that names none",
        "body, named in the query", "path and a body nobody read"])
def test_a_route_about_a_company_that_names_none_is_refused(call):
    guard = AccessGuard(roles=LOGINS, routes=ROUTES, service_key=KEY)
    with pytest.raises(AccessRefused) as caught:
        guard.authorize(Principal("login-1", False, "acorn", "OWNER", credential="jwt"), call)
    assert (caught.value.scope, caught.value.detail) == ("tenant", "forbidden: outside tenant scope")


def test_a_caller_with_no_company_has_no_routes_of_its_own():
    guard = AccessGuard(roles=LOGINS, routes=ROUTES, service_key=KEY)
    for own in (None, "", "  "):
        for role in ROLES:
            assert not passes(guard, Principal("x", False, own, role, credential="jwt"), RouteCall("GET", "/v1/members"))


@pytest.mark.parametrize("everywhere, reached", [(False, False), (True, True)], ids=["of a company", "of the platform"])
def test_a_door_that_settles_a_call_does_not_settle_whose_company_it_is(everywhere, reached):
    class Registry:
        prefix = "once_"

        def verify(self, token):
            return token

    door = CallDoor(registry=Registry(), credential="once", covers=lambda grant, call: True,
                    settles=lambda principal: True,
                    principal_of=lambda grant: Principal("once:1", everywhere, None if everywhere else "acorn", "CLERK"))
    guard = AccessGuard(roles=LOGINS, routes=ROUTES, doors=[door])
    who = guard.authenticate("once_1")
    assert passes(guard, who, RouteCall("GET", IN_PATH[0], "acorn"))
    for call in (RouteCall("GET", IN_PATH[0], "birch"), RouteCall("GET", IN_PATH[0], "acorn", ("birch",)),
                 RouteCall("GET", "/v1/new", None, ("birch",))):
        assert passes(guard, who, call) is reached
