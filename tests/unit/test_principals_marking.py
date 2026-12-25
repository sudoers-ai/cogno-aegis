"""Who may give or take a role or a persona: a rule that cannot answer has not allowed it."""

from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from cogno_aegis.principals import (
    AccessRefused,
    AdminMarks,
    LoginRoles,
    MarkingRefused,
    MarkingRule,
    Principal,
    RoleSet,
    check_marking_authority,
    is_global_admin,
)

ROLES = RoleSet(names=("VISITOR", "CLERK", "MANAGER", "OWNER"), least="VISITOR", admin="OWNER",
                aliases={"MANAGER": "OWNER"})
LOGINS = LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"}))
MARKS = AdminMarks(roles=ROLES, admin_ids=lambda: {"KEEPER"})


@dataclass
class Person:
    role: str = "CLERK"
    allowed_personas: object = ()


OWNER = Principal("login-1", False, "acorn", "OWNER")
CLERK = Principal("login-2", False, "acorn", "CLERK")
OPERATOR = Principal("login-3", True, None, "OPERATOR")
KEEPER = Person("OWNER", ("KEEPER",))

RULES = (
    MarkingRule("admin_role", MARKS.touches_admin_role, LOGINS.is_tenant_admin, "Ask the owner."),
    MarkingRule("platform_removal", MARKS.removes_platform_subject, is_global_admin, "Ask the platform.", True),
    MarkingRule("keeper_mark", MARKS.changes_admin_mark, is_global_admin, "The mark is the platform's."),
    MarkingRule("keeper_role", MARKS.changes_marked_role, is_global_admin, "The role is the platform's."),
    MarkingRule("keeper_list", MARKS.changes_marked_personas, is_global_admin, "The list is the platform's."),
)


def verdict(principal, before, after, *, tenant="acorn", rules=RULES, **options):
    try:
        check_marking_authority(principal, before, after, tenant_id=tenant, rules=rules, **options)
        return None
    except MarkingRefused as refused:
        assert isinstance(refused, AccessRefused) and refused.status == 403 and refused.headers is None
        assert refused.principal is principal
        return refused.rule


CASES = [
    # an ordinary edit
    (Person("CLERK"), Person("MANAGER"), None, None, None),
    (None, Person("VISITOR"), None, None, None),
    # the administrator's role, given or taken
    (None, Person("owner "), "admin_role", None, None),
    (Person("CLERK"), Person("OWNER"), "admin_role", None, None),
    (Person("OWNER"), Person("CLERK"), "admin_role", None, None),
    # the mark, given or taken; sending the list back is not a change
    (Person("CLERK"), Person("CLERK", ("STOCK", "keeper ")), "keeper_mark", "keeper_mark", None),
    (None, Person("CLERK", ("KEEPER",)), "keeper_mark", "keeper_mark", None),
    (Person("CLERK", ("KEEPER",)), Person("CLERK"), "keeper_mark", "keeper_mark", None),
    (Person("CLERK", ("KEEPER",)), Person("CLERK", ("keeper",)), None, None, None),
    # the role and the list of somebody marked
    (Person("CLERK", ("KEEPER",)), Person("MANAGER", ("KEEPER",)), "keeper_role", "keeper_role", None),
    (Person("CLERK", ("KEEPER",)), Person("CLERK", ("KEEPER", "STOCK")), "keeper_list", "keeper_list", None),
    (Person("CLERK", ("KEEPER", "STOCK")), Person("CLERK", ("STOCK", "", "KEEPER")), None, None, None),
    (Person("CLERK", ("STOCK",)), Person("CLERK", ("DESK",)), None, None, None),
    # a removal asks the removal rule and no other
    (Person("OWNER"), None, None, None, None),
    (KEEPER, None, "platform_removal", "platform_removal", None),
    (SimpleNamespace(is_global_admin=True), None, "platform_removal", "platform_removal", None),
    (SimpleNamespace(is_global_admin=False), None, None, None, None),
    (None, None, None, None, None),
]


@pytest.mark.parametrize("before, after, clerk, owner, operator", CASES, ids=[str(i) for i in range(len(CASES))])
def test_who_may_write_what(before, after, clerk, owner, operator):
    assert verdict(CLERK, before, after) == clerk
    assert verdict(OWNER, before, after) == owner
    assert verdict(OPERATOR, before, after) == operator
    assert verdict(None, before, after) == clerk


def test_the_owner_of_another_company_and_a_company_nobody_named():
    assert verdict(OWNER, None, Person("OWNER"), tenant="birch") == "admin_role"
    assert verdict(OWNER, None, Person("OWNER"), tenant="") == "admin_role"


def test_the_refusal_says_the_rules_own_sentence_and_the_log_its_name(caplog):
    heard = []
    with pytest.raises(MarkingRefused) as refused:
        check_marking_authority(CLERK, None, Person("OWNER"), tenant_id="acorn\nx", rules=RULES,
                                on_refused=heard.append)
    assert refused.value.detail == str(refused.value) == "Ask the owner." and heard == [refused.value]
    assert refused.value.actor == "login-2" and refused.value.scope == "marking"
    assert [r.getMessage() for r in caplog.records] == ["event=marking_refused rule=admin_role error=none"]


def test_with_no_rule_nobody_was_asked():
    assert verdict(OPERATOR, None, Person(), rules=()) == "no_rules"
    assert verdict(OPERATOR, KEEPER, None, rules=RULES[:1]) == "no_rules"
    assert verdict(OPERATOR, None, Person(), rules=RULES[1:2]) == "no_rules"
    for almost in (False, None, 1, "true"):
        assert verdict(OPERATOR, None, Person(), rules=(), allow_without_rules=almost) == "no_rules"
    assert verdict(None, None, Person("OWNER"), rules=(), allow_without_rules=True) is None
    assert verdict(None, None, Person("OWNER"), allow_without_rules=True) == "admin_role"


def rule(applies, allowed, **options):
    return (MarkingRule("one_rule", applies, allowed, "No.", **options),)


@pytest.mark.parametrize("applies", [lambda b, a: None, lambda b, a: 0, lambda b, a: "", lambda b, a: 1,
                                     lambda b, a: True, lambda b, a: 1 / 0],
                         ids=["none", "zero", "empty", "one", "true", "error"])
def test_only_the_literal_false_says_a_rule_is_not_about_this(applies):
    assert verdict(OWNER, None, Person(), rules=rule(applies, lambda p, t: False)) == "one_rule"
    assert verdict(OWNER, None, Person(), rules=rule(lambda b, a: False, lambda p, t: False)) is None


def test_a_rule_that_fails_is_named_in_the_log(caplog):
    assert verdict(OWNER, None, Person(), rules=rule(lambda b, a: 1 / 0, lambda p, t: True)) == "one_rule"
    assert caplog.messages == ["event=marking_refused rule=one_rule error=ZeroDivisionError"]


@pytest.mark.parametrize("allowed", [lambda p, t: None, lambda p, t: 1, lambda p, t: "yes", lambda p, t: 1 / 0],
                         ids=["none", "one", "text", "error"])
def test_only_the_literal_true_allows(allowed, caplog):
    assert verdict(OWNER, None, Person(), rules=rule(lambda b, a: True, allowed)) == "one_rule"
    assert caplog.records[-1].getMessage() in ("event=marking_refused rule=one_rule error=none",
                                               "event=marking_refused rule=one_rule error=ZeroDivisionError")
    assert verdict(OWNER, None, Person(), rules=rule(lambda b, a: True, lambda p, t: True)) is None


def test_a_list_nobody_can_read_and_marks_nobody_declared_refuse():
    assert verdict(OWNER, None, Person("CLERK", "KEEPER")) == "keeper_mark"
    assert verdict(OWNER, None, Person("CLERK", 7)) == "keeper_mark"
    lost = AdminMarks(roles=ROLES, admin_ids=lambda: ())
    assert not lost.is_platform_subject(None)
    with pytest.raises(ValueError):
        lost.is_platform_subject(Person("CLERK"))
    rules = (MarkingRule("keeper_mark", lost.changes_admin_mark, is_global_admin, "No."),)
    assert verdict(OWNER, None, Person("CLERK"), rules=rules) == "keeper_mark"
    assert verdict(OPERATOR, None, Person("CLERK"), rules=rules) == "keeper_mark"


def test_somebody_marked_before_or_after_is_marked():
    plain, marked = Person("CLERK", ("STOCK",)), Person("MANAGER", ("KEEPER",))
    for before, after in ((plain, marked), (marked, plain), (marked, Person("CLERK", ("KEEPER", "DESK")))):
        assert MARKS.changes_marked_role(before, after) and MARKS.changes_marked_personas(before, after)
    other = Person("MANAGER", ("DESK",))
    assert not MARKS.changes_marked_role(plain, other) and not MARKS.changes_marked_personas(plain, other)


def test_what_is_the_platforms_own():
    assert not MARKS.is_platform_subject(None) and not MARKS.is_platform_subject(Person("OWNER"))
    assert MARKS.is_platform_subject(KEEPER) and MARKS.is_platform_subject(Person("CLERK", ["keeper"]))
    for flag in (True, 1, "false", 0):
        assert MARKS.is_platform_subject(SimpleNamespace(is_global_admin=flag))
    for flag in (False, None):
        assert not MARKS.is_platform_subject(SimpleNamespace(is_global_admin=flag))
    assert MARKS.removes_platform_subject(KEEPER, None) and not MARKS.removes_platform_subject(KEEPER, KEEPER)


def test_only_the_flag_is_a_global_administrator():
    assert is_global_admin(OPERATOR) and not is_global_admin(OWNER) and not is_global_admin(None)
    for almost in (1, "true", None):
        assert not is_global_admin(SimpleNamespace(is_global_admin=almost), "acorn")


@pytest.mark.parametrize("name", ["", "Has Spaces", "UPPER", "9x", "x\n", "a" * 65, None, "née"], ids=repr)
def test_the_name_of_a_rule_is_a_closed_word(name):
    with pytest.raises(ValueError):
        MarkingRule(name, lambda b, a: True, lambda p, t: True, "No.")
    assert MarkingRule("a" * 64, lambda b, a: True, lambda p, t: True, "No.")


@pytest.mark.parametrize("kind", [None, 1, "yes"], ids=repr)
def test_a_rule_is_for_removals_or_it_is_not(kind):
    with pytest.raises(TypeError):
        rule(lambda b, a: True, lambda p, t: True, on_removal=kind)
