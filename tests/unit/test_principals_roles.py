"""Role names: every doubt is the least privileged role, and nothing raises one."""

from dataclasses import fields
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cogno_aegis.principals import LoginRoles, RoleSet
from cogno_aegis.principals.roles import fold_role

NAMES = ("VISITOR", "CLERK", "MANAGER", "OWNER")
ROLES = RoleSet(names=NAMES, least="VISITOR", admin="OWNER", aliases={"MANAGER": "OWNER"})
LOGINS = LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"}))

NOBODY = [None, "", "   ", "\t\n", 7, True, b"OWNER", ["OWNER"], {"role": "OWNER"}]


@pytest.mark.parametrize("role", NOBODY, ids=repr)
def test_a_role_nobody_can_read_is_the_least(role):
    assert ROLES.normalize(role) == ROLES.coerce(role) == ROLES.canonical(role) == "VISITOR"
    assert ROLES.is_least(role) is True and ROLES.is_staff(role) is False
    assert ROLES.has_oversight(role) is False and ROLES.is_admin(role) is False


@pytest.mark.parametrize("role", ["owner", " OWNER ", "Owner\n"])
def test_case_and_blanks_around_a_name_are_the_one_normalisation(role):
    assert ROLES.normalize(role) == ROLES.coerce(role) == "OWNER"
    assert ROLES.is_admin(role) and ROLES.is_staff(role)


@pytest.mark.parametrize("role", ["OWNERS", "OWN ER", "OWNER!", "0WNER", "OWNER\x00", "OWNER,CLERK", "CHIEF"])
def test_a_name_that_is_not_in_the_set_is_not_staff(role):
    assert ROLES.normalize(role) == role.upper()
    assert ROLES.coerce(role) == "VISITOR"
    assert not ROLES.is_staff(role) and ROLES.is_least(role)
    assert not ROLES.is_admin(role) and not ROLES.has_oversight(role)


def test_no_option_makes_an_unknown_name_staff():
    assert [f.name for f in fields(RoleSet)] == ["names", "least", "admin", "aliases", "fold_unicode_case"]
    folding = RoleSet(names=NAMES, least="VISITOR", admin="OWNER", fold_unicode_case=True)
    for name in ("CHIEF", "OWNERS", "\u0131ntern"):
        assert not folding.is_staff(name) and folding.is_least(name)


@pytest.mark.parametrize("role, answer", [
    ("VISITOR", True), (" visitor\n", True), (None, True), ("", True), ("  \t", True),
    ("CLERK", False), ("manager", False), ("OWNER", False),
    ("CHIEF", False), ("VISITORS", False), ("VISITOR!", False), ("v\u0131s\u0131tor", False),
    (0, False), (7, False), (False, False), (b"VISITOR", False), (["VISITOR"], False), ([], False)], ids=ascii)
def test_the_least_by_its_own_name_is_not_whoever_nobody_knows(role, answer):
    assert ROLES.is_declared_least(role) is answer
    if answer:
        assert ROLES.is_least(role)


@given(st.text(max_size=12))
def test_whoever_is_declared_least_is_least_and_no_one_else_is(text):
    assert ROLES.is_declared_least(text) is (text.strip().lower() in ("", "visitor"))
    assert not ROLES.is_declared_least(text) or not ROLES.is_staff(text)


# U+0131 upper-cases to a plain I, U+017F to a plain S.
LOOKALIKE_SET = RoleSet(names=("VISITOR", "ADMINISTRATOR"), least="VISITOR", admin="ADMINISTRATOR")


@pytest.mark.parametrize("role", ["adm\u0131nistrator", "admini\u017ftrator", "ADM\u0131NISTRATOR"])
def test_a_letter_that_only_becomes_plain_by_changing_case_is_not_that_letter(role):
    assert role.upper() == "ADMINISTRATOR"
    assert LOOKALIKE_SET.normalize(role) == LOOKALIKE_SET.coerce(role) == "VISITOR"
    assert not LOOKALIKE_SET.is_admin(role) and not LOOKALIKE_SET.is_staff(role)
    assert LOOKALIKE_SET.key_candidates(role, default_key="ANY") == ("", "ANY", "VISITOR")
    assert fold_role(role) == "" and fold_role(role, fold_unicode_case=1) == ""
    folding = RoleSet(names=("VISITOR", "ADMINISTRATOR"), least="VISITOR", admin="ADMINISTRATOR",
                      fold_unicode_case=True)
    assert folding.is_admin(role)


@given(st.text(max_size=12))
def test_no_text_is_more_than_what_it_says(text):
    said = text.strip().lower()
    assert ROLES.is_admin(text) is (said == "owner")
    assert ROLES.has_oversight(text) is (said in ("owner", "manager"))
    assert ROLES.is_staff(text) is (said in ("owner", "manager", "clerk"))
    assert ROLES.coerce(text) in NAMES


def test_an_alias_is_for_reading_and_for_oversight_and_never_makes_an_administrator():
    assert ROLES.canonical(" manager ") == "OWNER" and ROLES.canonical("CLERK") == "CLERK"
    assert ROLES.canonical("chief") == "CHIEF"
    assert ROLES.canonical_names == ("VISITOR", "CLERK", "OWNER")
    assert ROLES.oversight == {"MANAGER", "OWNER"} and ROLES.staff == ("CLERK", "MANAGER", "OWNER")
    assert ROLES.has_oversight("manager") and not ROLES.is_admin("manager")
    assert ROLES.coerce("manager") == "MANAGER"
    plain = RoleSet(names=NAMES, least="VISITOR", admin="OWNER", aliases={"MANAGER": "CLERK"})
    assert plain.oversight == {"OWNER"}


def test_the_least_role_is_the_last_key_only_for_a_reader_nobody_knows():
    keys = ROLES.key_candidates
    assert keys(" Clerk ", default_key="ANY") == ("CLERK", "clerk", "ANY")
    assert keys("Clerk", default_key="ANY") == ("CLERK", "clerk", "ANY")
    assert keys("Manager", default_key="ANY") == ("MANAGER", "OWNER", "manager", "ANY")
    assert keys("visitor", default_key="ANY") == ("VISITOR", "visitor", "ANY")
    assert keys("Chief", default_key="ANY") == ("CHIEF", "chief", "ANY", "VISITOR")
    for nobody in (None, "  ", 5):
        assert keys(nobody, default_key="ANY") == ("", "ANY", "VISITOR")


@pytest.mark.parametrize("key", ["", "  ", None, "OWNER", "CLERK"])
def test_the_key_for_everybody_cannot_be_a_role_of_the_staff(key):
    with pytest.raises(ValueError):
        ROLES.key_candidates("CLERK", default_key=key)


@pytest.mark.parametrize("wrong", [
    dict(names=()), dict(names=("VISITOR", "visitor", "OWNER")), dict(names=("VISITOR", " OWNER")),
    dict(names=("VISITOR", "OWNER", "OWNER")), dict(names=("VISITOR", "OWNER", "")),
    dict(names=("VISITOR", "OWNER", 3)), dict(least="NOBODY"), dict(admin="CHIEF"), dict(admin="VISITOR"),
    dict(aliases={"VISITOR": "OWNER"}), dict(aliases={"OWNER": "CLERK"}), dict(aliases={"CHIEF": "OWNER"}),
    dict(aliases={"CLERK": "CHIEF"}), dict(aliases={"CLERK": "MANAGER", "MANAGER": "OWNER"}),
    dict(aliases={"CLERK": "CLERK"}),
], ids=repr)
def test_a_set_that_contradicts_itself_is_refused(wrong):
    with pytest.raises(ValueError):
        RoleSet(**{**dict(names=NAMES, least="VISITOR", admin="OWNER"), **wrong})


def test_one_string_is_not_a_list_of_roles():
    with pytest.raises(TypeError):
        RoleSet(names="AB", least="A", admin="B")
    with pytest.raises(TypeError):
        LoginRoles(admin="OWNER", platform="OPERATOR")


def test_a_list_that_changes_later_changes_no_role():
    names, platform = list(NAMES), {"OPERATOR"}
    roles, logins = RoleSet(names=names, least="VISITOR", admin="OWNER"), LoginRoles("OWNER", platform)
    names.append("CHIEF")
    platform.add("CHIEF")
    assert roles.names == NAMES and not roles.is_staff("CHIEF") and not logins.is_platform("CHIEF")


def test_the_aliases_cannot_be_changed_afterwards():
    table = {"MANAGER": "OWNER"}
    roles = RoleSet(names=NAMES, least="VISITOR", admin="OWNER", aliases=table)
    table["CLERK"] = "OWNER"
    assert roles.oversight == {"MANAGER", "OWNER"}
    with pytest.raises(TypeError):
        roles.aliases["CLERK"] = "OWNER"


# ── the people who sign in ───────────────────────────────────────────────────────────
def someone(role, *, tenant="acorn", everywhere=False):
    return SimpleNamespace(actor="login-1", is_global_admin=everywhere, tenant_id=tenant, role=role)


def test_the_administrator_manages_its_own_company_and_no_other():
    assert LOGINS.is_tenant_admin(someone("owner"), "acorn")
    assert not LOGINS.is_tenant_admin(someone("OWNER"), "birch")


@pytest.mark.parametrize("role", [None, "", "MANAGER", "CLERK", "VISITOR", " OWNER", "OWNER\n", "OWNERS", 1, ["OWNER"]],
                         ids=repr)
def test_every_other_role_manages_nothing(role):
    assert not LOGINS.is_tenant_admin(someone(role), "acorn")
    assert not LOGINS.is_platform(role)


@pytest.mark.parametrize("tenant", [None, "", "  ", 0, 7], ids=repr)
def test_a_company_nobody_named_is_nobodys(tenant):
    assert not LOGINS.is_tenant_admin(someone("OWNER", tenant=tenant), tenant)


def test_the_platform_manages_every_company_by_its_flag_or_its_role():
    assert LOGINS.is_tenant_admin(someone("operator", tenant=None), "birch") and LOGINS.is_platform("operator")
    assert LOGINS.is_tenant_admin(someone(None, tenant=None, everywhere=True), "birch")
    for almost in (1, "true", "false", [1]):
        assert not LOGINS.is_tenant_admin(someone("CLERK", everywhere=almost), "acorn")


def test_nobody_manages_nothing():
    assert not LOGINS.is_tenant_admin(None, "acorn") and not LOGINS.is_tenant_admin(object(), "acorn")


def test_a_lookalike_is_not_a_login_role_either():
    roles = LoginRoles(admin="CHIEF", platform=frozenset({"SITE_ADMIN"}))
    assert not roles.is_platform("s\u0131te_admin") and not roles.is_tenant_admin(someone("ch\u0131ef"), "acorn")
    folding = LoginRoles(admin="CHIEF", platform=frozenset({"SITE_ADMIN"}), fold_unicode_case=True)
    assert folding.is_platform("s\u0131te_admin")


@pytest.mark.parametrize("wrong", [dict(admin=""), dict(admin="owner"), dict(platform={"operator"}),
                                   dict(platform={""}), dict(platform={"OWNER"})], ids=repr)
def test_login_roles_that_contradict_themselves_are_refused(wrong):
    with pytest.raises(ValueError):
        LoginRoles(**{**dict(admin="OWNER", platform=frozenset({"OPERATOR"})), **wrong})
