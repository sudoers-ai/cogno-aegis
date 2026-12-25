"""Who may reach a persona that administers: written in the list, administrator, and read."""

from types import SimpleNamespace

import pytest

from cogno_aegis.principals import (
    RoleSet,
    adds_admin_mark,
    admin_class_ids,
    admin_grants,
    admin_reach,
    admin_turn_grants,
    is_admin_class,
)
from cogno_aegis.principals.grants import persona_ids

ROLES = RoleSet(names=("VISITOR", "CLERK", "MANAGER", "OWNER"), least="VISITOR", admin="OWNER",
                aliases={"MANAGER": "OWNER"})
CATALOGUE = {"KEEPER": SimpleNamespace(admin_only=True), "AUDITOR": SimpleNamespace(admin_only=True),
             "STOCK": SimpleNamespace(admin_only=False), "DESK": SimpleNamespace()}


def person(role="OWNER", personas=("KEEPER",), user_id="own:1"):
    return SimpleNamespace(role=role, allowed_personas=personas, user_id=user_id)


def reach(who, persona="KEEPER", catalogue=CATALOGUE, read_ok=True):
    return admin_reach(who, persona, catalogue, roles=ROLES, read_ok=read_ok)


def test_all_three_conditions_open_it():
    assert reach(person()) and reach(person(" owner ", ["stock", " keeper "]), " Keeper ")


@pytest.mark.parametrize("role", [None, "", "VISITOR", "CLERK", "MANAGER", "CHIEF", "OPERATOR", 5], ids=repr)
def test_no_other_role_reaches_it(role):
    assert reach(person(role)) is False and admin_grants(person(role), CATALOGUE, roles=ROLES, read_ok=True) == set()


@pytest.mark.parametrize("personas", [(), None, ("STOCK",), ("AUDITOR",), "KEEPER", b"KEEPER", ("",), 7], ids=repr)
def test_no_list_is_not_every_persona(personas):
    assert reach(person(personas=personas)) is False
    assert not reach(SimpleNamespace(role="OWNER"))


@pytest.mark.parametrize("read_ok", [False, None, 1, "true"], ids=repr)
def test_a_read_that_did_not_succeed_is_a_refusal(read_ok):
    assert reach(person(), read_ok=read_ok) is False
    assert admin_grants(person(), CATALOGUE, roles=ROLES, read_ok=read_ok) == set()


@pytest.mark.parametrize("catalogue", [None, {}, {"STOCK": CATALOGUE["STOCK"]}, {"KEEPER": None}], ids=[
    "none", "empty", "without it", "no spec"])
def test_a_persona_the_catalogue_does_not_say_administers_is_not_granted(catalogue):
    assert reach(person(), catalogue=catalogue) is False and not is_admin_class("KEEPER", catalogue)


def test_the_class_is_the_catalogues():
    assert is_admin_class(" keeper", CATALOGUE) and admin_class_ids(CATALOGUE) == {"KEEPER", "AUDITOR"}
    for other in ("STOCK", "DESK", "", None, "NOBODY"):
        assert not is_admin_class(other, CATALOGUE)
        assert not reach(person(personas=("STOCK", "DESK", "NOBODY")), other)
    assert admin_class_ids(None) == admin_class_ids({}) == frozenset()


def test_what_somebody_may_reach_is_what_is_written():
    everything = person(personas=("KEEPER", "STOCK", "auditor"))
    assert admin_grants(everything, CATALOGUE, roles=ROLES, read_ok=True) == {"KEEPER", "AUDITOR"}
    assert admin_grants(person(), CATALOGUE, roles=ROLES, read_ok=True) == {"KEEPER"}


def turn(who, in_own_scope, read_ok=True):
    return admin_turn_grants(who, CATALOGUE, roles=ROLES, read_ok=read_ok, in_own_scope=in_own_scope)


def test_a_turn_runs_it_only_in_its_own_scope():
    def own(user_id):
        return user_id.startswith("own:")

    assert turn(person(), own) == {"KEEPER"}
    assert turn(person(user_id="u-9"), own) == turn(person("CLERK"), own) == turn(person(), own, False) == set()
    for almost in (lambda uid: 1, lambda uid: None, lambda uid: 1 / 0):
        assert turn(person(), almost) == set()
    assert turn(SimpleNamespace(role="OWNER", allowed_personas=("KEEPER",)), own) == set()


def test_what_an_edit_adds():
    def adds(new, current, catalogue=CATALOGUE, declared=()):
        return adds_admin_mark(new, current, catalogue, declared=declared)

    assert adds(["keeper", "STOCK"], []) == {"KEEPER"} and adds(["KEEPER"], [" keeper "]) == set()
    assert adds([], ["KEEPER"]) == set() and adds(None, None) == set()
    assert adds(["KEEPER", "STOCK"], [], None, {"keeper"}) == {"KEEPER"}
    assert adds(["KEEPER", "AUDITOR"], [], {"AUDITOR": CATALOGUE["AUDITOR"]}, {"KEEPER"}) == {"KEEPER", "AUDITOR"}
    assert adds(["KEEPER"], [], {}) == set()
    with pytest.raises(ValueError):
        adds(["KEEPER"], [], None)
    for new, current in (("KEEPER", []), (["KEEPER"], "KEEPER"), (b"KEEPER", [])):
        with pytest.raises(TypeError):
            adds(new, current)


def test_the_ids_of_a_list():
    assert persona_ids(["a ", "A", "", None, " b"]) == {"A", "B"} and persona_ids(None) == frozenset()
