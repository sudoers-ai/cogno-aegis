"""A credential that lives for one call: one company, one method, one route."""

import threading
from types import SimpleNamespace

import pytest

from cogno_aegis.principals import (
    AccessGuard,
    AccessRefused,
    CallCredentials,
    CallPolicy,
    CallRefused,
    LinkCallCredentials,
    LoginRoles,
    RoleSet,
    RouteCall,
    RouteTable,
    link_call_door,
)

ROLES = RoleSet(names=("VISITOR", "CLERK", "MANAGER", "OWNER"), least="VISITOR", admin="OWNER",
                aliases={"MANAGER": "OWNER"})
PEOPLE = "/v1/company/{tenant_id}/people"
SALES = "/v1/company/{tenant_id}/sales"
CHANNEL = "/v1/lines/{tenant_id}/status"
MODELS = "/v1/models"
PLANS = "/v1/plans"
USERS = "/v1/users"


def policy(**options):
    return CallPolicy(**{**dict(roles=ROLES, tenant_fragment="/company/{tenant_id}",
                                methods={"GET", "POST"}, query_tenant_routes={MODELS},
                                tenantless_routes={PLANS}, listed={"MANAGER": {("GET", SALES)}}), **options})


class Clock:
    at = 50.0

    def __call__(self):
        return self.at


@pytest.fixture
def clock():
    return Clock()


def links(clock, **options):
    return LinkCallCredentials(policy(**options), prefix="link_", clock=clock)


WANTED = dict(link_id="l-1", tenant_id="acorn", role="OWNER", method="GET", template=PEOPLE)


# ── the registry ─────────────────────────────────────────────────────────────────────
class Once(CallCredentials):
    prefix = "once_"

    def mint(self, **grant):
        return self.issue(lambda until: SimpleNamespace(**{"expires_at": until, **grant}))


def test_a_token_opens_its_grant_until_it_is_revoked(clock):
    registry = Once(clock=clock)
    token, other = registry.mint(name="a"), registry.mint(name="b")
    assert token.startswith("once_") and len(token) > 40 and token != other
    assert registry.verify(token).name == "a" and registry.live() == 2
    registry.revoke(token)
    registry.revoke(token)
    assert registry.verify(token) is None and registry.verify(other).name == "b" and registry.live() == 1


def test_a_token_ends_by_itself(clock):
    registry = Once(clock=clock, ttl_s=10)
    token = registry.mint()
    clock.at += 9.99
    assert registry.verify(token) is not None
    clock.at += 0.01
    assert registry.verify(token) is None and registry.live() == 0
    registry.mint()
    assert len(registry._grants) == 1


@pytest.mark.parametrize("token", [None, "", 7, b"once_", "once_", "once_unknown", "other_x", "once_\udcff"], ids=ascii)
def test_what_opens_nothing(token, clock):
    registry = Once(clock=clock)
    registry.mint()
    assert registry.verify(token) is None
    registry.revoke(token)
    assert registry.live() == 1


def test_the_registry_holds_no_token(clock):
    registry = Once(clock=clock)
    token = registry.mint()
    assert token not in repr(vars(registry)) and token[5:] not in repr(vars(registry))


def test_a_token_of_another_registry_is_not_this_ones(clock):
    one, two = Once(clock=clock), CallCredentials(prefix="two_", clock=clock)
    token = one.mint()
    two._grants = dict(one._grants)
    assert two.verify(token) is None


@pytest.mark.parametrize("ttl", [0, -1, 600.1, float("nan"), float("inf"), 10 ** 5000, True, "30", None],
                         ids=["zero", "negative", "over", "nan", "inf", "huge", "bool", "text", "none"])
def test_a_lifetime_that_is_not_one(ttl):
    with pytest.raises(ValueError):
        Once(ttl_s=ttl)


@pytest.mark.parametrize("options", [dict(prefix=""), dict(prefix=" "), dict(prefix=3), dict(max_live=0),
                                     dict(max_live=True), dict(max_live=1.5)], ids=repr)
def test_a_registry_that_contradicts_itself(options):
    with pytest.raises(ValueError):
        Once(**options)


def test_the_limits_themselves_are_allowed(clock):
    assert Once(ttl_s=600, clock=clock).mint() and Once(ttl_s=0.5, clock=clock).mint()
    one = Once(max_live=1, clock=clock)
    one.mint()
    with pytest.raises(CallRefused):
        one.mint()


def test_a_prefix_is_required():
    with pytest.raises(ValueError):
        CallCredentials()


def test_a_grant_cannot_outlive_the_registry(clock):
    registry = Once(clock=clock, ttl_s=10)
    for until in (clock.at + 10.01, float("inf"), float("nan")):
        with pytest.raises(ValueError):
            registry.mint(expires_at=until)
    assert registry.live() == 0
    token = registry.mint(expires_at=clock.at + 1)
    clock.at += 1
    assert registry.verify(token) is None


def test_how_many_are_live_is_bounded(clock):
    registry = Once(clock=clock, ttl_s=10, max_live=2)
    first = registry.mint()
    registry.mint()
    with pytest.raises(CallRefused):
        registry.mint()
    registry.revoke(first)
    registry.mint()
    clock.at += 10
    registry.mint()
    assert registry.live() == 1


def test_a_revoke_is_not_lost_to_a_mint(clock):
    registry = Once(clock=clock)
    revoked = []

    def work():
        for _ in range(300):
            token = registry.mint()
            registry.revoke(token)
            revoked.append(token)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(revoked) == 1200 and registry.live() == 0


# ── which calls can be named ─────────────────────────────────────────────────────────
def test_the_administrator_names_the_routes_of_its_company():
    rules = policy()
    for method in ("GET", "POST"):
        assert rules.is_open("owner", method, PEOPLE) and rules.is_open("OWNER", method, MODELS)
    for method in ("PUT", "PATCH", "DELETE", "HEAD", "get", ""):
        assert not rules.is_open("OWNER", method, PEOPLE)
    assert rules.is_open("OWNER", "GET", PLANS) and not rules.is_open("OWNER", "POST", PLANS)
    assert not rules.is_open("OWNER", "GET", USERS) and not rules.is_open("OWNER", "GET", CHANNEL)


def test_another_role_names_its_list_and_nothing_else():
    rules = policy()
    assert rules.is_open("manager", "GET", SALES)
    for method, template in (("POST", SALES), ("GET", PEOPLE), ("GET", PLANS), ("GET", MODELS)):
        assert not rules.is_open("MANAGER", method, template)


@pytest.mark.parametrize("role", [None, "", " ", "VISITOR", "CLERK", "CHIEF", "OPERATOR", 5], ids=repr)
def test_a_role_with_no_list_names_nothing(role):
    for method, template in (("GET", PEOPLE), ("GET", SALES), ("GET", PLANS), ("GET", MODELS)):
        assert not policy(also_open=lambda m, t: True).is_open(role, method, template)


def test_a_policy_nobody_filled_in_is_for_reading():
    bare = CallPolicy(roles=ROLES, tenant_fragment="/company/{tenant_id}")
    assert bare.is_open("OWNER", "GET", PEOPLE)
    for method, template in (("POST", PEOPLE), ("GET", MODELS), ("GET", PLANS)):
        assert not bare.is_open("OWNER", method, template)
    assert not bare.is_open("MANAGER", "GET", SALES)


def test_the_host_says_how_its_routes_name_the_company():
    with pytest.raises(TypeError):
        CallPolicy(roles=ROLES)
    ours = CallPolicy(roles=ROLES, tenant_fragment="/firm/{firm}/")
    assert ours.is_open("OWNER", "GET", "/v1/firm/{firm}/people") and ours.must_name_tenant("/v1/lines/{firm}/x")
    for other in (PEOPLE, "/v1/firm/{firm}", "/v1/firm/{other}/people", "/v1/firm/people", ""):
        assert not ours.is_open("OWNER", "GET", other)


def test_what_else_the_administrator_can_name():
    rules = policy(also_open=lambda method, template: method == "DELETE" and template != SALES)
    assert rules.is_open("OWNER", "DELETE", PEOPLE) and not rules.is_open("OWNER", "DELETE", SALES)
    assert rules.is_open("OWNER", "DELETE", CHANNEL) and rules.is_open("OWNER", "DELETE", PLANS)
    assert not rules.is_open("OWNER", "DELETE", USERS)
    for almost in (lambda m, t: 1, lambda m, t: "yes", lambda m, t: None, lambda m, t: 1 / 0):
        assert not policy(also_open=almost).is_open("OWNER", "DELETE", PEOPLE)


@pytest.mark.parametrize("wrong, error", [
    (dict(methods="GET"), TypeError), (dict(tenantless_routes=PLANS), TypeError),
    (dict(query_tenant_routes=MODELS), TypeError), (dict(tenant_fragment="/company"), ValueError),
    (dict(tenant_fragment=""), ValueError), (dict(tenant_fragment=None), ValueError),
    (dict(tenant_fragment="{tenant_id}"), ValueError), (dict(tenant_fragment="/company/{}"), ValueError),
    (dict(tenant_fragment="/}company{"), ValueError), (dict(tenant_fragment="/a/{b}/{c}"), ValueError),
    (dict(listed={"VISITOR": {("GET", SALES)}}), ValueError),
    (dict(listed={"OWNER": {("GET", SALES)}}), ValueError), (dict(listed={"CHIEF": {("GET", SALES)}}), ValueError),
], ids=lambda value: repr(value) if isinstance(value, dict) else value.__name__)
def test_a_policy_that_contradicts_itself(wrong, error):
    with pytest.raises(error):
        policy(**wrong)


def test_the_lists_cannot_be_changed_afterwards():
    calls, methods, bare, asked = {("GET", SALES)}, ["GET"], [PLANS], [MODELS]
    rules = policy(listed={"MANAGER": calls}, methods=methods, tenantless_routes=bare, query_tenant_routes=asked)
    calls.add(("GET", PEOPLE))
    methods.append("DELETE")
    bare.append(USERS)
    asked.append(USERS)
    assert not rules.is_open("MANAGER", "GET", PEOPLE) and not rules.is_open("OWNER", "GET", USERS)
    assert not rules.is_open("OWNER", "DELETE", PEOPLE) and rules.is_open("OWNER", "GET", MODELS)
    with pytest.raises(TypeError):
        rules.listed["CLERK"] = calls


# ── one call of one link ─────────────────────────────────────────────────────────────
def test_a_credential_names_its_call(clock):
    credentials = links(clock)
    grant = credentials.verify(credentials.mint(**{**WANTED, "role": " owner "}))
    assert (grant.link_id, grant.tenant_id, grant.role, grant.method, grant.template) == (
        "l-1", "acorn", "OWNER", "GET", PEOPLE)
    assert grant.covers("GET", PEOPLE, ("acorn",)) and grant.covers("GET", PEOPLE, ("acorn", "acorn"))
    for method, template, tenants in (("POST", PEOPLE, ("acorn",)), ("GET", SALES, ("acorn",)), ("GET", PEOPLE, ()),
                                      ("GET", PEOPLE, ("birch",)), ("GET", PEOPLE, ("acorn", "birch")),
                                      ("GET", PEOPLE, ("",))):
        assert not grant.covers(method, template, tenants)


@pytest.mark.parametrize("wrong", [
    dict(link_id=""), dict(link_id=" "), dict(link_id=None), dict(tenant_id=""), dict(tenant_id="  "),
    dict(tenant_id=None), dict(role=None), dict(role="CLERK"), dict(role="OPERATOR"), dict(role="MANAGER"),
    dict(method="DELETE"), dict(template=USERS)], ids=repr)
def test_a_call_that_cannot_be_named(wrong, clock):
    credentials = links(clock)
    with pytest.raises(CallRefused) as refused:
        credentials.mint(**{**WANTED, **wrong})
    assert credentials.live() == 0 and "acorn" not in str(refused.value)


def test_a_route_that_names_no_company_is_covered_only_when_it_is_listed(clock):
    credentials = links(clock, also_open=lambda method, template: template == CHANNEL)
    plans = credentials.verify(credentials.mint(**{**WANTED, "template": PLANS}))
    assert plans.covers("GET", PLANS, ()) and not plans.covers("GET", PLANS, ("birch",))
    channel = credentials.verify(credentials.mint(**{**WANTED, "template": CHANNEL}))
    assert channel.covers("GET", CHANNEL, ("acorn",)) and not channel.covers("GET", CHANNEL, ())


def test_a_route_that_closed_since_is_not_covered(clock):
    open_now = [True]
    credentials = links(clock, also_open=lambda method, template: open_now[0])
    grant = credentials.verify(credentials.mint(**{**WANTED, "method": "DELETE"}))
    assert grant.covers("DELETE", PEOPLE, ("acorn",))
    open_now[0] = False
    assert not grant.covers("DELETE", PEOPLE, ("acorn",))


# ── through the guard ────────────────────────────────────────────────────────────────
def through(credentials, asked, *, routes=None, **wanted):
    guard = AccessGuard(
        roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})),
        routes=routes or RouteTable(tenant_fragments=("/company/{tenant_id}",)),
        doors=[link_call_door(credentials, credential="link", actor_prefix="agent:")])
    who = guard.authenticate(credentials.mint(**{**WANTED, **wanted}))
    assert who.actor == "agent:l-1" and who.is_global_admin is False and who.credential == "link"
    try:
        guard.authorize(who, asked)
        return None
    except AccessRefused as refusal:
        return refusal.scope, refusal.detail


def test_the_guard_lets_the_named_call_through_and_no_other(clock):
    credentials = links(clock)
    no = ("call", "forbidden: not this link's call")
    assert through(credentials, RouteCall("GET", PEOPLE, "acorn")) is None
    assert through(credentials, RouteCall("GET", PEOPLE, "birch")) == no
    assert through(credentials, RouteCall("GET", PEOPLE, "acorn", ("birch",))) == no
    assert through(credentials, RouteCall("POST", PEOPLE, "acorn")) == no
    assert through(credentials, RouteCall("GET", SALES, "acorn"), role="MANAGER", template=SALES) is None


def test_the_administrators_call_is_asked_the_ordinary_questions_too(clock):
    credentials = links(clock)
    assert through(credentials, RouteCall("GET", PLANS), template=PLANS) == (
        "global", "forbidden: global-admin required")
    assert through(credentials, RouteCall("GET", PLANS), template=PLANS,
                   routes=RouteTable(catalogue_reads=frozenset({PLANS}))) is None
