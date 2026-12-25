"""May this caller make this call: a route in no list is closed, and every doubt is a refusal."""

import itertools
import logging
from types import SimpleNamespace

import pytest

from cogno_aegis.principals import (
    AccessGuard,
    AccessRefused,
    CallDoor,
    LoginRoles,
    NoCredentialError,
    Principal,
    RouteCall,
    RouteTable,
    TokenRefused,
)

KEY = "invented-service-key-0123456789abcdef"
LOGINS = LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"}))
PEOPLE = "/v1/company/{tenant_id}/people"
USAGE = "/v1/company/{tenant_id}/usage"
MEMBERS = "/v1/members"
MEMBER = "/v1/members/{member_id}"
CATALOGUE = "/v1/catalogue"
CHECKOUT = "/v1/checkout"
MODELS = "/v1/models"
COMPANIES = "/v1/companies/{tenant_id}"
ROUTES = RouteTable(tenant_fragments=("/company/{tenant_id}",), self_suffixes=("/members",),
                    self_fragments=("/members/",), catalogue_reads=frozenset({CATALOGUE}),
                    body_scoped=frozenset({CHECKOUT}), query_scoped=frozenset({MODELS}),
                    open_reads=frozenset({USAGE}))


class Tokens:
    """Stands for a TokenVerifier: the tokens it knows, and a reason for the others."""

    def __init__(self, **known):
        self.known = known

    def verify(self, token):
        if token not in self.known:
            raise TokenRefused("expired")
        return self.known[token]


def login(role="OWNER", tenant="acorn", everywhere=False):
    return Principal("login-1", everywhere, tenant, role, credential="jwt")


OWNER, CLERK, ROLELESS = login(), login("CLERK"), login(None)
OPERATOR = login("OPERATOR", None, True)
HOMELESS = login("OWNER", None)


def guard(**options):
    return AccessGuard(**{**dict(roles=LOGINS, routes=ROUTES, service_key=KEY), **options})


def call(method, template, path=None, *query):
    return RouteCall(method, template, path, tuple(query))


def scope_of(principal, asked, using=None):
    """``None`` when the call goes through, else which question refused it."""
    try:
        assert (using or guard()).authorize(principal, asked) is principal
        return None
    except AccessRefused as refusal:
        assert refusal.status == 403 and refusal.headers is None and refusal.reason == "forbidden"
        assert refusal.principal is principal and refusal.call is asked
        return refusal.scope


# ── who is it ────────────────────────────────────────────────────────────────────────
def denied(token, using):
    with pytest.raises(AccessRefused) as caught:
        using.authenticate(token)
    assert caught.value.status == 401 and caught.value.headers == {"WWW-Authenticate": "Bearer"}
    return caught.value


@pytest.mark.parametrize("token", [None, "", 5, KEY.encode()], ids=repr)
def test_no_credential(token, caplog):
    refusal = denied(token, guard())
    assert (refusal.reason, refusal.detail) == ("missing_credential", "missing bearer credential")
    assert caplog.records[-1].getMessage() == "event=access_denied reason=missing_credential error=none"


def test_the_service_key_is_the_platform_and_no_login():
    who = guard(service_actor="robot").authenticate(KEY)
    assert who == Principal("robot", True, credential="master_key") and not guard().is_login(who)


@pytest.mark.parametrize("token", [KEY[:-1] + "x", KEY.title(), KEY + " ", KEY[:-1], "\udcff", "chave-\u00e9"], ids=ascii)
def test_a_wrong_key_does_not_say_what_was_wrong(token, caplog):
    refusal = denied(token, guard())
    assert (refusal.reason, refusal.detail) == ("invalid_credential", "invalid credential")
    assert "service" not in caplog.text


def test_a_token_is_verified_and_its_reason_only_logged(caplog):
    using = guard(tokens=Tokens(good=OWNER))
    assert using.authenticate("good") is OWNER and using.is_login(OWNER)
    refusal = denied("bad", using)
    assert (refusal.reason, refusal.detail) == ("expired", "invalid credential")
    assert caplog.records[-1].getMessage() == "event=access_denied reason=expired error=none"
    assert using.authenticate(KEY).credential == "master_key"


def test_a_guard_with_nothing_to_check_is_not_built():
    for almost in (False, None, 1, "true"):
        with pytest.raises(NoCredentialError):
            guard(service_key=None, closed=almost)
    shut = guard(service_key=None, closed=True)
    for token in ("anything", KEY):
        assert denied(token, shut).reason == "invalid_credential"
    with pytest.raises(NoCredentialError):
        guard(closed=True)


@pytest.mark.parametrize("key", ["", "  ", 7, "\udcff"], ids=ascii)
def test_a_service_key_that_is_not_one(key):
    with pytest.raises(ValueError) as caught:
        guard(service_key=key)
    assert str(caught.value) == "the service key must be a text that is not blank"
    with pytest.raises(ValueError):
        guard(service_key=key, unsafe_allow_short_service_key=True)


@pytest.mark.parametrize("key", ["k", "k" * 31, "\u00e9" * 15 + "k"], ids=["one letter", "31 bytes", "31 bytes in 16"])
def test_a_short_service_key_builds_no_guard(key, caplog):
    for almost in ({}, *({"unsafe_allow_short_service_key": value} for value in (False, None, 1, "true"))):
        with pytest.raises(ValueError) as caught:
            guard(service_key=key, tokens=Tokens(good=OWNER), **almost)
        assert str(caught.value) == "the service key is shorter than 32 bytes"
    assert caplog.records == []


def test_a_key_as_long_as_it_has_to_be():
    for key in ("k" * 32, "\u00e9" * 16):
        assert guard(service_key=key).authenticate(key).credential == "master_key"


def test_a_short_service_key_is_only_by_the_named_option_and_is_logged_every_time(caplog):
    for _ in range(2):
        short = guard(service_key="hidden-word", unsafe_allow_short_service_key=True)
    assert short.authenticate("hidden-word").is_global_admin is True
    guard(unsafe_allow_short_service_key=True)
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ("WARNING", f"event=short_secret_allowed class=AccessGuard bytes={size}") for size in (11, 11, len(KEY))]
    guard(service_key=None, tokens=Tokens(), unsafe_allow_short_service_key=True)
    assert len(caplog.records) == 3 and "hidden" not in caplog.text


# ── which company, and what it may do there ──────────────────────────────────────────
READS, WRITES = ("GET", "HEAD", "OPTIONS"), ("POST", "PUT", "PATCH", "DELETE", "BREW", "get", "")


@pytest.mark.parametrize("method", READS + WRITES)
def test_the_owner_has_its_company_and_no_other(method):
    assert scope_of(OWNER, call(method, PEOPLE, "acorn")) is None
    assert scope_of(OWNER, call(method, PEOPLE, "birch")) == "tenant"
    assert scope_of(OWNER, call(method, PEOPLE, "birch", "acorn")) == "tenant"


@pytest.mark.parametrize("principal", [CLERK, ROLELESS, login("CHIEF"), login(""), login(" OWNER")],
                         ids=["clerk", "no role", "unknown", "blank", "with a blank"])
def test_being_of_the_company_is_not_managing_it(principal):
    for method in READS + WRITES:
        assert scope_of(principal, call(method, PEOPLE, "acorn")) == "role"
        assert scope_of(principal, call(method, USAGE, "acorn")) == (None if method in READS else "role")
        assert scope_of(principal, call(method, MEMBERS)) == scope_of(principal, call(method, MEMBER)) == "role"


@pytest.mark.parametrize("path", [None, "", "  "], ids=repr)
def test_a_company_nobody_named_belongs_to_nobody(path):
    for principal in (HOMELESS, login("OWNER", ""), login("OWNER", "  "), OWNER):
        assert scope_of(principal, call("GET", PEOPLE, path)) == "tenant"
        assert scope_of(principal, call("GET", USAGE, path)) == "tenant"


def test_the_platform_goes_everywhere():
    for template, method in itertools.product((PEOPLE, USAGE, MEMBERS, CATALOGUE, CHECKOUT, MODELS, COMPANIES,
                                               "/v1/new", ""), READS + WRITES):
        assert scope_of(OPERATOR, call(method, template, "birch")) is None


def test_a_flag_that_is_not_the_literal_true_is_not_the_platform():
    for almost in (1, "true", "false"):
        assert scope_of(login("CLERK", "acorn", almost), call("GET", COMPANIES, "acorn")) == "global"
        assert scope_of(login("OWNER", "acorn", almost), call("GET", PEOPLE, "birch")) == "tenant"


@pytest.mark.parametrize("template", [COMPANIES, "/v1/new", "", "/v1/audit"], ids=repr)
def test_a_route_in_no_list_is_the_platforms(template):
    for method in READS + WRITES:
        assert scope_of(OWNER, call(method, template, "acorn", "acorn")) == "global"


def test_the_callers_own_routes():
    for template in (MEMBERS, MEMBER):
        assert scope_of(OWNER, call("GET", template)) is None and scope_of(OWNER, call("DELETE", template)) is None
        assert scope_of(HOMELESS, call("GET", template)) == "tenant"


def test_the_catalogue_is_read_and_not_written():
    assert scope_of(CLERK, call("GET", CATALOGUE)) is None
    for method in ("HEAD", "POST", "DELETE"):
        assert scope_of(OWNER, call(method, CATALOGUE)) == "global"


def test_a_company_in_the_body_is_the_callers_and_the_role_is_asked_too():
    def checkout(method, *body):
        return RouteCall(method, CHECKOUT, body_tenants=body)

    assert scope_of(OWNER, checkout("POST", "acorn")) is None and scope_of(OWNER, checkout("GET", "acorn")) is None
    assert scope_of(CLERK, checkout("POST", "acorn")) == scope_of(CLERK, checkout("GET", "acorn")) == "role"
    for body in ((), ("birch",), ("acorn", "birch"), ("",)):
        assert scope_of(OWNER, checkout("POST", *body)) == scope_of(HOMELESS, checkout("POST", *body)) == "tenant"
    assert scope_of(OWNER, call("POST", CHECKOUT)) == "tenant" and scope_of(OPERATOR, call("POST", CHECKOUT)) is None


def test_a_company_in_the_query_opens_only_the_listed_routes():
    assert scope_of(OWNER, call("GET", MODELS, None, "acorn")) is None
    assert scope_of(CLERK, call("GET", MODELS, None, "acorn")) == scope_of(CLERK, call("POST", MODELS, None, "acorn")) == "role"
    for asked in ((), ("birch",), ("",), ("birch", "acorn"), ("acorn", "birch")):
        assert scope_of(OWNER, call("GET", MODELS, None, *asked)) == "tenant"
    assert scope_of(HOMELESS, call("GET", MODELS, None, "")) == "tenant"
    assert scope_of(OWNER, call("DELETE", COMPANIES, "acorn", "acorn")) == "global"
    assert scope_of(OWNER, call("DELETE", COMPANIES, "birch", "acorn")) == "tenant"


# One route of each way of naming the company, and the call its own people make of it.
ABOUT_A_COMPANY = {
    "path": (PEOPLE, lambda method: call(method, PEOPLE, "acorn")),
    "caller": (MEMBERS, lambda method: call(method, MEMBERS)),
    "caller, one of them": (MEMBER, lambda method: call(method, MEMBER)),
    "query": (MODELS, lambda method: call(method, MODELS, None, "acorn")),
    "body": (CHECKOUT, lambda method: RouteCall(method, CHECKOUT, body_tenants=("acorn",))),
}


@pytest.mark.parametrize("template, asked", ABOUT_A_COMPANY.values(), ids=ABOUT_A_COMPANY)
@pytest.mark.parametrize("role", ["VISITOR", "CLERK", "CHIEF", "", None], ids=repr)
def test_a_read_is_the_administrators_until_its_whole_template_is_listed_as_open(template, asked, role):
    lists = {name: getattr(ROUTES, name) for name in ("tenant_fragments", "self_suffixes", "self_fragments",
                                                      "catalogue_reads", "body_scoped", "query_scoped")}
    closed = guard(routes=RouteTable(**lists, open_reads={template + "/x", template[:-1], template.upper()}))
    opened = guard(routes=RouteTable(**lists, open_reads={template}))
    for method in READS:
        assert scope_of(login(role), asked(method), closed) == "role"
        assert scope_of(login(role), asked(method), opened) is None
        assert scope_of(OWNER, asked(method), closed) is None and scope_of(OPERATOR, asked(method), closed) is None
    for method in WRITES:
        assert scope_of(login(role), asked(method), opened) == "role" and scope_of(OWNER, asked(method), opened) is None


def test_listing_a_read_as_open_does_not_say_whose_it_is():
    using = guard(routes=RouteTable(open_reads={"/v1/new"}))
    assert scope_of(OWNER, call("GET", "/v1/new"), using) == scope_of(CLERK, call("GET", "/v1/new"), using) == "global"


def test_one_fragment_is_enough_to_say_a_route_is_about_the_company_in_its_path():
    """And that question comes before «is it about the caller?», which would not look at the path."""
    lines = "/v1/guild/{tenant_id}/lines/members"
    routes = RouteTable(tenant_fragments=("/company/{tenant_id}", "/guild/{tenant_id}/lines/"),
                        self_fragments=("/members/", "/me/"), self_suffixes=("/members", "/me"))
    company, member = "/v1/company/{tenant_id}/members", "/v1/company/{tenant_id}/members/{member_id}"
    using = guard(routes=routes)
    for template in (company, member, lines):
        assert routes.about_a_tenant(template)
        assert scope_of(OWNER, call("GET", template, "acorn"), using) is None
        for path in ("birch", None, ""):
            assert scope_of(OWNER, call("GET", template, path), using) == "tenant"
    for template in (MEMBERS, MEMBER, "/v1/me", "/v1/me/photo"):
        assert routes.about_the_caller(template) and not routes.about_a_tenant(template)
        assert scope_of(OWNER, call("GET", template), using) is None
    assert not RouteTable().about_a_tenant(company) and not RouteTable().about_the_caller(company)


def test_an_empty_table_opens_nothing():
    using = guard(routes=RouteTable())
    for template in (PEOPLE, MEMBERS, CATALOGUE, CHECKOUT, MODELS):
        assert scope_of(OWNER, call("GET", template, "acorn", "acorn"), using) == "global"


def test_the_role_question_alone():
    using = guard()
    using.require_tenant_admin(OWNER, "acorn")
    for principal, tenant in ((OWNER, "birch"), (OWNER, None), (CLERK, "acorn"), (None, "acorn")):
        with pytest.raises(AccessRefused) as caught:
            using.require_tenant_admin(principal, tenant)
        assert caught.value.scope == "role" and caught.value.detail == "forbidden: tenant admin required"


def test_what_is_logged_is_closed_words_and_the_template(caplog):
    scope_of(login("a role\nof their own", "acorn"), call("INJECT\nED", PEOPLE, "birch\nx", "q\nz"))
    assert caplog.records[-1].getMessage() == f"event=access_forbidden scope=tenant method=other route={PEOPLE}"
    scope_of(CLERK, call("PATCH", PEOPLE, "acorn"))
    assert caplog.records[-1].getMessage() == f"event=access_forbidden scope=role method=PATCH route={PEOPLE}"


def test_the_host_hears_every_refusal_and_cannot_change_it(caplog):
    heard = []

    def hook(refusal):
        heard.append((refusal.status, refusal.scope or refusal.reason, refusal.actor))
        raise RuntimeError("audit is down")

    using = guard(on_refused=hook)
    with caplog.at_level(logging.WARNING):
        denied("nope", using)
        assert scope_of(OWNER, call("GET", PEOPLE, "birch"), using) == "tenant"
    assert heard == [(401, "invalid_credential", None), (403, "tenant", "login-1")]


@pytest.mark.parametrize("wrong", [dict(tenant_fragments=("",)), dict(self_fragments=("/",)), dict(self_suffixes=("members",)),
                                   dict(open_reads={None}), dict(catalogue_reads={" /x"})], ids=repr)
def test_a_table_entry_that_would_match_everything_is_refused(wrong):
    with pytest.raises(ValueError):
        RouteTable(**wrong)


def test_a_table_takes_lists_and_not_one_string():
    with pytest.raises(TypeError):
        RouteTable(open_reads="/v1/x")
    assert RouteTable(open_reads=["/v1/x"], self_suffixes=["/y"]) == RouteTable(
        open_reads=frozenset({"/v1/x"}), self_suffixes=("/y",))


# ── a door of its own ────────────────────────────────────────────────────────────────
class Registry:
    prefix = "once_"

    def __init__(self):
        self.grants = {"once_1": SimpleNamespace(routes={PEOPLE}, role="CLERK", tenant="acorn")}

    def verify(self, token):
        if token == "once_broken":
            raise RuntimeError("hidden words")
        return self.grants.get(token)


def door(**options):
    return CallDoor(**{**dict(
        registry=Registry(), credential="once", refusal="forbidden: not that call",
        principal_of=lambda grant: Principal("once:7", False, grant.tenant, grant.role, credential="jwt"),
        covers=lambda grant, asked: asked.template in grant.routes), **options})


def test_a_credential_of_a_door_opens_the_call_it_covers_and_no_other():
    using = guard(doors=[door(settles=lambda principal: True)])
    who = using.authenticate("once_1")
    assert who.credential == "once" and who.grant is not None and not using.is_login(who)
    assert scope_of(who, call("GET", PEOPLE, "acorn"), using) is None
    assert scope_of(who, call("GET", USAGE, "acorn"), using) == "call"


def test_a_door_that_does_not_settle_leaves_the_other_questions_standing():
    for settles in (lambda principal: False, lambda principal: 1, lambda principal: None):
        using = guard(doors=[door(settles=settles)])
        assert scope_of(using.authenticate("once_1"), call("GET", PEOPLE, "acorn"), using) == "role"
    plain = guard(doors=[door()])
    assert scope_of(plain.authenticate("once_1"), call("GET", PEOPLE, "birch"), plain) == "tenant"


def test_a_credential_nobody_issued(caplog):
    using = guard(doors=[door()], tokens=Tokens(once_9=OPERATOR))
    for token, error in (("once_9", "none"), ("once_", "none"), ("once_broken", "RuntimeError")):
        refusal = denied(token, using)
        assert (refusal.reason, refusal.detail) == ("call_invalid", "invalid credential")
        assert caplog.records[-1].getMessage() == f"event=access_denied reason=call_invalid error={error}"
    assert "hidden words" not in caplog.text
    broken = guard(doors=[door(principal_of=lambda grant: grant.nothing)])
    assert denied("once_1", broken).error == "AttributeError"


@pytest.mark.parametrize("covers", [lambda grant, asked: 1, lambda grant, asked: "yes", lambda grant, asked: None,
                                    lambda grant, asked: 1 / 0], ids=["one", "text", "none", "error"])
def test_only_the_literal_true_covers_a_call(covers):
    using = guard(doors=[door(covers=covers, settles=lambda principal: True)])
    assert scope_of(using.authenticate("once_1"), call("GET", PEOPLE, "acorn"), using) == "call"


def test_a_door_that_fails_to_settle_covers_nothing(caplog):
    using = guard(doors=[door(settles=lambda principal: 1 / 0)])
    assert scope_of(using.authenticate("once_1"), call("GET", PEOPLE, "acorn"), using) == "call"
    assert "event=call_check_failed error=ZeroDivisionError" in caplog.text


def test_a_principal_without_its_grant_or_from_another_guard():
    using = guard(doors=[door(settles=lambda principal: True)])
    bare = Principal("once:7", True, None, "OPERATOR", credential="once")
    assert scope_of(bare, call("GET", PEOPLE, "acorn"), using) == "call"
    for credential in ("", "elsewhere", None):
        stranger = Principal("x", True, None, "OPERATOR", credential=credential)
        assert scope_of(stranger, call("GET", PEOPLE, "acorn"), using) == "credential"
        assert using.is_login(stranger)
    assert using.is_login(object())


def test_a_credential_of_any_door_is_no_login():
    using = guard(doors=[door(), door(registry=SimpleNamespace(prefix="twice_", verify=lambda token: None),
                                      credential="twice")])
    assert not using.is_login(Principal("x", False, credential="once"))
    assert not using.is_login(Principal("x", False, credential="twice"))
    assert using.is_login(OWNER)


def test_two_doors_that_could_be_taken_for_each_other():
    def named(prefix, credential):
        return door(registry=SimpleNamespace(prefix=prefix, verify=lambda token: None), credential=credential)

    assert guard(doors=[named("a_", "a"), named("b_", "b")])
    for pair in ([named("a_", "a"), named("a_b", "b")], [named("a_", "a"), named("a_", "b")],
                 [named("a_", "a"), named("b_", "a")], [named("", "a")], [named(" ", "a")], [named(None, "a")],
                 [named("a_", "jwt")], [named("a_", "master_key")], [named("a_", "")], [named("a_", " ")],
                 [named("a_", None)]):
        with pytest.raises(ValueError):
            guard(doors=pair)


def test_a_door_alone_is_enough_to_build_a_guard():
    only = guard(service_key=None, doors=iter([door()]))
    assert only.roles is LOGINS and only.authenticate("once_1").actor == "once:7"
    assert denied(KEY, only).reason == "invalid_credential"


def test_a_token_verifier_alone_is_enough_and_a_closed_guard_takes_none():
    only = guard(service_key=None, tokens=Tokens(good=OWNER))
    assert only.authenticate("good") is OWNER
    assert denied(KEY, only).reason == "expired"
    for credential in (dict(tokens=Tokens()), dict(doors=[door()])):
        with pytest.raises(NoCredentialError):
            guard(service_key=None, closed=True, **credential)


def test_every_company_a_request_names():
    assert call("GET", PEOPLE, "acorn", "birch", "acorn").tenants == ("birch", "acorn", "acorn")
    assert call("GET", MODELS, None, "birch").tenants == ("birch",) and call("GET", MODELS).tenants == ()
    assert RouteCall("POST", CHECKOUT, "a", ("b",), ("c", "d")).tenants == ("b", "a", "c", "d")
