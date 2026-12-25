"""The invite a new company starts from: its terms, its life, who issues it, how one is asked for."""

import asyncio
import logging
import unicodedata
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from cogno_aegis import AegisError
from cogno_aegis.recovery import (
    InMemoryInviteStore,
    Invite,
    InviteDesk,
    InviteGrammar,
    InvitePlan,
    InvitePolicy,
    InviteRefused,
    InviteTerms,
    invite_digest,
    invite_problem,
    mint_invite,
    serves_email,
    signup_mode,
    take_invite,
    terms_problem,
    why_not,
)
from cogno_aegis.recovery import invites as module

T0 = datetime(2031, 5, 4, 9, 30, tzinfo=timezone.utc)
HOLD = timedelta(minutes=4)
ANA = "ana@a.example"
POLICY = InvitePolicy(
    prefix="iv-", validity=timedelta(days=3), reservation=HOLD, keep=timedelta(days=40),
    plans={"free": InvitePlan(paid=False, daily_ceiling=8.0),
           "studio": InvitePlan(paid=True, daily_ceiling=50.0, ceiling_fixed=False),
           "fleet": InvitePlan(paid=True, daily_ceiling=90.0)},
    max_plan_days=200, name_problem=lambda name: "\n" in name,
    is_email=lambda text: "@" in text and " " not in text)


class Office:
    def __init__(self, audit=None, address=lambda plaintext: f"https://x.example/i/{plaintext}"):
        self.now = T0
        self.store = InMemoryInviteStore(POLICY)
        self.desk = InviteDesk(self.store, POLICY, address=address, audit=audit,
                               now=lambda: self.now)

    async def issue(self, **terms):
        invite, url = await self.desk.create(InviteTerms(**terms), by="admin-1")
        return invite, url.rsplit("/", 1)[-1]

    async def take(self, token, email="", **more):
        return await take_invite(self.store, token, email, now=self.now, reservation=HOLD, **more)


@pytest.fixture
def office():
    return Office()


# ── the switch and the secret ────────────────────────────────────────────────


@pytest.mark.parametrize("value,mode", [
    ("invite", "invite"), (" Open ", "open"), ("off", "off"), ("", "off"), ("on", "off"),
    ("true", "off"), (None, "off"), (True, "off"), (1, "off"), (["open"], "off")], ids=repr)
def test_nobody_signs_up_unless_the_value_names_a_way(value, mode):
    assert signup_mode(value) == mode


def test_the_words_a_store_keeps_do_not_change():
    assert (module.STATE_NEW, module.STATE_HELD, module.STATE_USED, module.STATE_CANCELLED) == (
        "new", "held", "used", "cancelled")
    assert (module.MODE_OFF, module.MODE_INVITE, module.MODE_OPEN) == ("off", "invite", "open")


def test_a_row_or_terms_that_say_nothing_more_grant_nothing():
    bare = Invite(digest="d", created_by="admin-1", created_at=T0, expires_at=T0)
    assert (bare.number, bare.state, bare.plan_id, bare.rehearsal) == (0, "new", "free", False)
    assert bare.daily_ceiling is None and bare.plan_until is None and bare.tenant_id == ""
    terms = InviteTerms()
    assert (terms.plan_id, terms.plan_days, terms.daily_ceiling, terms.rehearsal) == (
        "free", 0, None, False)


def test_an_address_is_random_and_only_its_digest_is_kept():
    one, two = mint_invite("iv-"), mint_invite("iv-")
    assert one != two and one[0].startswith("iv-") and len(one[0]) == 46
    assert one[1] == invite_digest(one[0]) and len(one[1]) == 64 and one[1] not in one[0]
    assert invite_digest("\ud800") == invite_digest("?")            # odd text is no crash


async def test_the_address_is_in_the_answer_and_nowhere_else(office, caplog):
    caplog.set_level(logging.DEBUG)
    invite, token = await office.issue(name="Blue Kite", email=ANA)
    said = caplog.text + repr(invite) + repr(InviteTerms(name="Blue Kite", email=ANA)) + repr(
        office.desk)
    for secret in (token, invite.digest, "Kite", "ana@", "admin-1"):
        assert secret not in said
    assert token not in str(office.store._rows) and invite.digest == invite_digest(token)


# ── the terms ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("terms,why", [
    ({}, ""),
    ({"name": "Blue Kite"}, ""),
    ({"name": "Blue\nKite"}, "name"),
    ({"email": ANA}, ""),
    ({"email": "ana"}, "email"),
    ({"email": "Ana@a.example"}, "email"),
    ({"email": " ana@a.example"}, "email"),
    ({"plan_id": "gold"}, "plan"),
    ({"plan_id": ""}, "plan"),
    ({"plan_days": 200}, ""),
    ({"plan_days": 201}, "days"),
    ({"plan_days": -1}, "days"),
    ({"plan_id": "studio", "plan_days": 1, "email": ANA}, ""),
    ({"plan_id": "studio", "plan_days": 200, "email": ANA}, ""),
    ({"plan_id": "studio", "plan_days": 0, "email": ANA}, "days"),
    ({"plan_id": "studio", "plan_days": 201, "email": ANA}, "days"),
    ({"plan_id": "studio", "plan_days": 10}, "needs_email"),
    ({"plan_id": "studio", "plan_days": True, "email": ANA}, "days"),
    ({"plan_id": "studio", "plan_days": 9.5, "email": ANA}, "days"),
    ({"plan_id": "studio", "plan_days": None, "email": ANA}, "days"),
    ({"plan_id": "studio", "plan_days": 10 ** 40, "email": ANA}, "days"),
    ({"daily_ceiling": 8.0}, ""),
    ({"daily_ceiling": 0.5}, ""),
    ({"daily_ceiling": 8.1, "email": ANA}, "ceiling"),
    ({"daily_ceiling": 0}, "ceiling"),
    ({"daily_ceiling": -1}, "ceiling"),
    ({"daily_ceiling": True}, "ceiling"),
    ({"daily_ceiling": "5"}, "ceiling"),
    ({"plan_id": "studio", "plan_days": 9, "email": ANA, "daily_ceiling": 51.0}, ""),
    ({"plan_id": "studio", "plan_days": 9, "email": ANA, "daily_ceiling": float("inf")}, "ceiling"),
    ({"plan_id": "studio", "plan_days": 9, "email": ANA, "daily_ceiling": float("nan")}, "ceiling"),
    ({"plan_id": "studio", "plan_days": 9, "email": ANA, "daily_ceiling": 10 ** 400}, "ceiling"),
    ({"plan_id": "fleet", "plan_days": 9, "email": ANA, "daily_ceiling": 90.5}, "ceiling"),
], ids=[f"case-{n}" for n in range(33)])
def test_what_an_invite_may_carry(terms, why):
    assert terms_problem(InviteTerms(**terms), POLICY) == why


def test_a_ceiling_above_an_open_plan_s_needs_the_e_mail_too():
    policy = replace(POLICY, plans={"free": InvitePlan(paid=False, daily_ceiling=8.0,
                                                       ceiling_fixed=False)})
    assert terms_problem(InviteTerms(daily_ceiling=9.0), policy) == "needs_email"
    assert terms_problem(InviteTerms(daily_ceiling=9.0, email=ANA), policy) == ""
    assert terms_problem(InviteTerms(daily_ceiling=8.0), policy) == ""


def test_a_plan_is_free_and_its_ceiling_open_only_when_it_says_so():
    odd = replace(POLICY, plans={"free": InvitePlan(paid=None, daily_ceiling=8.0,
                                                    ceiling_fixed=None)})
    assert terms_problem(InviteTerms(), odd) == "days"
    assert terms_problem(InviteTerms(plan_days=3, email=ANA, daily_ceiling=9.0), odd) == "ceiling"
    unknown = replace(POLICY, plans={"free": InvitePlan(paid=False, daily_ceiling=float("nan"))})
    assert terms_problem(InviteTerms(daily_ceiling=1.0), unknown) == "ceiling"


def test_a_company_with_no_name_yet_is_not_asked_about_it():
    strict = replace(POLICY, name_problem=lambda name: not name.strip())
    assert terms_problem(InviteTerms(), strict) == ""
    assert terms_problem(InviteTerms(name=" "), strict) == "name"


def test_only_true_from_the_host_s_rule_is_an_address():
    for answer in (None, 1, "yes"):
        assert terms_problem(InviteTerms(email=ANA),
                             replace(POLICY, is_email=lambda text: answer)) == "email"


@pytest.mark.parametrize("change,name", [
    ({"prefix": ""}, "prefix"), ({"max_plan_days": 0}, "max_plan_days"),
    ({"validity": timedelta(0)}, "validity"), ({"reservation": timedelta(-1)}, "reservation"),
    ({"keep": timedelta(0)}, "keep")], ids=lambda value: str(value)[:20])
def test_a_policy_has_real_numbers(change, name):
    with pytest.raises(ValueError, match=f"^{name} "):
        replace(POLICY, **change)


# ── the life of an invite ────────────────────────────────────────────────────


ROW = Invite(digest="d", created_by="admin-1", created_at=T0, expires_at=T0 + timedelta(days=3))


@pytest.mark.parametrize("change,at,why", [
    ({}, timedelta(0), ""),
    ({}, timedelta(days=3, seconds=-1), ""),
    ({}, timedelta(days=3), "expired"),
    ({"state": "used"}, timedelta(0), "used"),
    ({"state": "used"}, timedelta(days=9), "used"),
    ({"state": "cancelled"}, timedelta(days=9), "cancelled"),
    ({"state": "held", "held_at": T0}, HOLD - timedelta(seconds=1), "busy"),
    ({"state": "held", "held_at": T0}, HOLD, ""),
    ({"state": "held", "held_at": T0}, timedelta(days=3), "expired"),
    ({"state": "held", "held_at": T0 + HOLD}, timedelta(0), "busy"),
    ({"state": "held"}, timedelta(days=2), "busy"),
    ({"state": ""}, timedelta(0), "unknown"),
    ({"state": "NEW"}, timedelta(0), "unknown"),
], ids=[f"case-{n}" for n in range(13)])
def test_why_an_invite_starts_no_company(change, at, why):
    assert why_not(replace(ROW, **change), now=T0 + at, reservation=HOLD) == why


def test_an_invite_nobody_issued_is_unknown():
    assert why_not(None, now=T0, reservation=HOLD) == "unknown"
    assert invite_problem(None, ANA, now=T0, reservation=HOLD) == "unknown"


def test_an_invite_with_an_e_mail_serves_that_one_only():
    own = replace(ROW, email=ANA)
    assert serves_email(ROW, "bia@a.example") and serves_email(own, " ANA@a.example ")
    for other in ("bia@a.example", "", None, "ana"):
        assert not serves_email(own, other)
        assert invite_problem(own, other or "", now=T0, reservation=HOLD) == "email"
    assert invite_problem(own, None, now=T0, reservation=HOLD) == ""       # nobody was asked yet
    assert invite_problem(own, ANA, now=T0, reservation=HOLD) == ""
    late = replace(own, state="used")
    assert invite_problem(late, "bia@a.example", now=T0, reservation=HOLD) == "used"


async def test_one_invite_makes_one_company(office):
    invite, token = await office.issue()
    held, why = await office.take(token)
    assert why == "" and (held.state, held.held_at, held.number) == ("held", T0, invite.number)
    assert await office.take(token) == (None, "busy")
    assert await office.store.spend(held, "co-1", T0) is True
    row = await office.store.get(invite.digest)
    assert (row.state, row.tenant_id, row.used_at, row.held_at) == ("used", "co-1", T0, None)
    assert await office.take(token) == (None, "used")
    assert await office.store.spend(held, "co-2", T0) is False
    assert await office.store.release(held) is False and await office.desk.cancel(
        invite.number, by="admin-1") is False


async def test_many_at_once_with_one_invite_reserve_it_once(office):
    class Slow(InMemoryInviteStore):
        async def get(self, digest):
            row = await super().get(digest)
            await asyncio.sleep(0)
            return row

    office.store = Slow(POLICY)
    office.desk.store = office.store
    _, token = await office.issue()
    got = await asyncio.gather(*(office.take(token) for _ in range(6)))
    assert [why for _, why in got].count("") == 1 and [why for _, why in got].count("busy") == 5


async def test_a_reservation_given_back_is_over(office):
    _, token = await office.issue()
    first, _ = await office.take(token)
    assert await office.store.release(first) is True
    office.now += timedelta(seconds=30)
    second, _ = await office.take(token)
    assert await office.store.spend(first, "late", office.now) is False
    assert await office.store.release(first) is False
    assert await office.store.spend(second, "co-1", office.now) is True


async def test_a_reservation_whose_process_died_ends_by_itself(office):
    _, token = await office.issue()
    dead, _ = await office.take(token)
    office.now += HOLD - timedelta(seconds=1)
    assert await office.take(token) == (None, "busy")
    office.now += timedelta(seconds=1)
    held, why = await office.take(token)
    assert why == "" and await office.store.spend(dead, "late", office.now) is False
    assert await office.store.spend(held, "co-1", office.now) is True


async def test_the_store_itself_refuses_what_is_over(office):
    invite, _ = await office.issue()
    assert await office.store.reserve("another", T0) is None
    assert await office.store.reserve(invite.digest, T0 + timedelta(days=3)) is None
    assert (await office.store.reserve(invite.digest, T0)).number == invite.number


async def test_a_spent_invite_names_its_company(office):
    _, token = await office.issue()
    held, _ = await office.take(token)
    for nothing in ("", None, " "):
        with pytest.raises(ValueError, match="^tenant_id "):
            await office.store.spend(held, nothing, T0)
    assert (await office.store.get(held.digest)).state == "held"


async def test_an_invite_of_somebody_else_is_not_taken(office):
    _, token = await office.issue(email=ANA)
    for other in ("bia@a.example", "", None):
        assert await office.take(token, other) == (None, "email")
    held, why = await office.take(token, "Ana@A.example")
    assert why == "" and held.email == ANA


async def test_an_e_mail_nobody_gave_is_let_through_only_by_name(office):
    _, token = await office.issue(email=ANA)
    for value in (False, None, 1, "yes"):
        assert await office.take(token, "", allow_missing_email=value) == (None, "email")
    assert await office.take(token, "bia@a.example", allow_missing_email=True) == (None, "email")
    held, why = await office.take(token, "", allow_missing_email=True)
    assert why == "" and held is not None


@pytest.mark.parametrize("token", ["", None, "nope", 5, b"iv-x", ["x"], "\ud800"], ids=ascii)
async def test_what_is_no_address_takes_nothing(office, token):
    await office.issue()
    assert await office.take(token) == (None, "unknown")


async def test_what_is_no_address_is_not_even_looked_up(office):
    for odd in ("", None, 7):
        await office.store.create(replace(ROW, digest=invite_digest(odd)))
        assert await office.take(odd) == (None, "unknown")


async def test_digests_are_compared_in_constant_time(office, monkeypatch):
    invite, _ = await office.issue()
    seen = []

    class Hmac:
        @staticmethod
        def compare_digest(a, b):
            seen.append((a, b))
            return False

    monkeypatch.setattr(module, "hmac", Hmac)
    assert await office.store.get(invite.digest) is None and len(seen) == 1


async def test_only_who_reserved_an_invite_spends_it_or_gives_it_back(office):
    invite, token = await office.issue()
    assert await office.store.spend(invite, "co-1", T0) is False      # nobody reserved it
    assert await office.store.release(invite) is False
    held, _ = await office.take(token)
    office.now += timedelta(days=50)
    await office.issue()                                              # the old row leaves
    assert await office.store.spend(held, "co-1", T0) is False
    assert await office.store.release(held) is False
    assert (await office.store.list())[0].state == "new"


async def test_a_hundred_rows_are_listed_unless_more_are_asked_for(office):
    for _ in range(101):
        await office.issue()
    assert len(await office.store.list()) == 100 and len(await office.store.list(101)) == 101


async def test_an_odd_digest_is_no_invite(office):
    await office.issue()
    assert await office.store.get("\ud800") is None


def test_what_was_agreed_does_not_change_in_place():
    for made, name in ((POLICY, "max_plan_days"), (POLICY.plans["free"], "paid"), (ROW, "state"),
                       (InviteTerms(), "plan_id"), (GRAMMAR, "default_plan_days")):
        with pytest.raises(FrozenInstanceError):
            setattr(made, name, 1)


async def test_rows_are_listed_newest_first_and_the_old_ones_leave(office):
    for _ in range(3):
        await office.issue()
    assert [row.number for row in await office.store.list()] == [3, 2, 1]
    assert [row.number for row in await office.store.list(2)] == [3, 2]
    for limit in (0, -1, None):
        with pytest.raises(ValueError, match="^limit "):
            await office.store.list(limit)
    office.now += timedelta(days=40)
    await office.issue()
    assert [row.number for row in await office.store.list()] == [4, 3, 2, 1]
    office.now += timedelta(seconds=1)
    await office.issue()
    assert [row.number for row in await office.store.list()] == [5, 4]


# ── the desk ─────────────────────────────────────────────────────────────────


async def test_the_row_says_what_was_agreed(office):
    invite, token = await office.issue(name="Blue Kite", email=ANA, plan_id="studio", plan_days=20,
                                       daily_ceiling=60.0, rehearsal=True)
    assert token.startswith("iv-")
    assert invite == Invite(
        digest=invite_digest(token), created_by="admin-1", created_at=T0,
        expires_at=T0 + timedelta(days=3), number=1, name="Blue Kite", email=ANA, plan_id="studio",
        plan_until=T0 + timedelta(days=20), daily_ceiling=60.0, rehearsal=True)
    assert (await office.issue())[0].plan_until is None


async def test_sent_again_the_previous_address_stops(office):
    invite, token = await office.issue(email=ANA)
    office.now += timedelta(days=5)                                  # over already
    again, url = await office.desk.send_again(invite.number, by="admin-1")
    new = url.rsplit("/", 1)[-1]
    assert new != token and (again.number, again.email) == (invite.number, ANA)
    assert again.expires_at == office.now + timedelta(days=3)
    assert await office.take(token, ANA) == (None, "unknown")
    assert (await office.take(new, ANA))[1] == ""
    assert await office.desk.send_again(invite.number, by="admin-1") is None      # held
    assert await office.desk.send_again(99, by="admin-1") is None


async def test_an_invite_that_left_while_it_was_sent_again_is_none(office):
    invite, _ = await office.issue()

    async def gone(digest):
        return None

    office.store.get = gone
    assert await office.desk.send_again(invite.number, by="admin-1") is None


async def test_cancelled_is_over(office):
    invite, token = await office.issue()
    assert await office.desk.cancel(invite.number, by="admin-1") is True
    assert await office.desk.cancel(invite.number, by="admin-1") is False
    assert await office.desk.cancel(99, by="admin-1") is False
    assert await office.store.cancel(99) is False
    assert await office.take(token) == (None, "cancelled")
    assert await office.desk.send_again(invite.number, by="admin-1") is None


async def test_only_true_from_the_store_is_a_change(office, caplog):
    caplog.set_level(logging.INFO)

    async def almost(*args):
        return 1

    office.store.cancel = office.store.renew = almost
    assert await office.desk.cancel(1, by="admin-1") is False
    office.store.get = almost
    assert await office.desk.send_again(1, by="admin-1") is None
    assert caplog.text == ""


async def test_no_trail_asked_for_is_no_failure(office, caplog):
    await office.issue()
    assert "invite_audit_failed" not in caplog.text


async def test_terms_that_make_no_invite_write_nothing(office):
    with pytest.raises(InviteRefused) as refused:
        await office.issue(plan_id="gold", name="Blue Kite")
    assert refused.value.code == "plan" and str(refused.value) == "plan"
    assert isinstance(refused.value, AegisError) and isinstance(refused.value, ValueError)
    assert await office.store.list() == []


async def test_no_public_address_no_invite():
    for nothing in ("", None):
        office = Office(address=lambda plaintext: nothing)
        with pytest.raises(InviteRefused) as refused:
            await office.issue()
        assert refused.value.code == "no_address" and await office.store.list() == []
        await office.store.create(ROW)
        with pytest.raises(InviteRefused):
            await office.desk.send_again(1, by="admin-1")
        assert (await office.store.get("d")).expires_at == ROW.expires_at


async def test_the_trail_has_the_terms_and_nothing_of_the_client(caplog):
    caplog.set_level(logging.INFO)
    trail = []

    async def audit(action, number, by, detail):
        trail.append((action, number, by, detail))

    office = Office(audit=audit)
    invite, token = await office.issue(name="Blue Kite", email=ANA, plan_id="studio", plan_days=20)
    await office.desk.send_again(1, by="admin-2")
    await office.desk.cancel(1, by="admin-3")
    await office.desk.cancel(1, by="admin-3")
    assert trail == [
        ("created", 1, "admin-1", {"plan_id": "studio", "plan_days": 20, "daily_ceiling": None,
                                   "rehearsal": False, "has_email": True}),
        ("sent_again", 1, "admin-2", {}), ("cancelled", 1, "admin-3", {})]
    assert [r.getMessage() for r in caplog.records] == [
        f"event=invite_changed action={action} invite=1"
        for action in ("created", "sent_again", "cancelled")]


async def test_a_trail_that_fails_costs_no_invite(caplog):
    async def audit(*args):
        raise RuntimeError("Blue Kite")

    invite, _ = await Office(audit=audit).issue(name="Blue Kite")
    assert invite.number == 1 and "Kite" not in caplog.text
    assert "event=invite_audit_failed invite=1 error=RuntimeError" in caplog.text


async def test_the_desk_s_own_clock_is_aware():
    desk = InviteDesk(InMemoryInviteStore(POLICY), POLICY, address=lambda plaintext: plaintext)
    invite, _ = await desk.create(InviteTerms(), by="admin-1")
    assert invite.created_at.tzinfo is timezone.utc


# ── asking for one in writing ────────────────────────────────────────────────


def fold(text):
    text = unicodedata.normalize("NFKD", text).casefold()
    return "".join(ch for ch in text if not unicodedata.combining(ch))


GRAMMAR = InviteGrammar(
    fold=fold, commands={"new invite", "convite novo"}, rehearsal_commands={"practice invite"},
    plan_words={"free": "free", "studio": "studio", "estudio": "studio"}, default_plan_days=15,
    plan_marks=("plano", "plan"), day_words=("day", "days", "dia", "dias"),
    ceiling_words=("limit", "teto"), currency_words=("coins",), per_day_words=("a day", "por dia"))


@pytest.mark.parametrize("text,terms", [
    ("New invite", {}),
    ("  NEW   invite!? ", {}),
    ("new invite: Blue Kite", {"name": "Blue Kite"}),
    ("practice invite: Blue Kite", {"name": "Blue Kite", "rehearsal": True}),
    ("new invite: Kite, Sons, Ana@A.example.", {"name": "Kite, Sons", "email": ANA}),
    ("Convite novo: Pipa, plano estúdio por 40 dias", {
        "name": "Pipa", "plan_id": "studio", "plan_days": 40}),
    ("new invite: studio plan", {"plan_id": "studio", "plan_days": 15}),
    ("new invite: plan free for 9 days", {"plan_id": "free"}),
    ("new invite: plan gold", {"plan_id": "plan gold", "plan_days": 15}),
    ("new invite: plan " + "g" * 60, {"plan_id": "plan " + "g" * 35, "plan_days": 15}),
    ("new invite: my plan", {"name": "my plan"}),
    ("new invite: Studio Kite", {"name": "Studio Kite"}),
    ("new invite .", {}),
    ("new invite: limit 12,5 coins a day", {"daily_ceiling": 12.5}),
    ("new invite: teto R$ 7 por dia", {"daily_ceiling": 7.0}),
    ("new invite: limit 3", {"daily_ceiling": 3.0}),
    ("new invite: limits 3", {"name": "limits 3"}),
    ("new invite: limit 3 a week", {"name": "limit 3 a week"}),
    ("new invite: ana @a.example", {"name": "ana @a.example"}),
    ("new invite: , ., ;", {}),
], ids=[f"case-{n}" for n in range(20)])
def test_the_request_carries_the_terms(text, terms):
    assert GRAMMAR.read(text) == InviteTerms(**terms)


@pytest.mark.parametrize("text", ["", "invite", "a new invite", "new invite please", "new, invite",
                                  None, 5, b"new invite"], ids=repr)
def test_any_other_text_asks_for_nothing(text):
    assert GRAMMAR.read(text) is None


def test_a_number_without_end_makes_no_invite():
    terms = GRAMMAR.read("new invite: Kite, ana@a.example, studio plan, limit " + "9" * 5000)
    assert terms_problem(terms, POLICY) == "ceiling"


def test_the_grammar_has_defaults_in_english_and_no_currency():
    plain = InviteGrammar(fold=fold, commands={"new invite"}, plan_words={"pro": "pro"},
                          default_plan_days=5)
    assert plain.read("new invite: Kite, pro plan for 1 day, ceiling 2.5 per day") == InviteTerms(
        name="Kite", plan_id="pro", plan_days=1, daily_ceiling=2.5)
    assert plain.read("new invite: pro plan for 9 days, limit 3 a day") == InviteTerms(
        plan_id="pro", plan_days=9, daily_ceiling=3.0)
    assert plain.read("practice invite") is None
    with pytest.raises(ValueError, match="^default_plan_days "):
        InviteGrammar(fold=fold, commands={"x"}, plan_words={}, default_plan_days=0)
