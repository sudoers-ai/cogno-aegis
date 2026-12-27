"""A conversation that waits for a code: one door, one person, a bounded number of tries."""

import asyncio
import hashlib
import json
import logging
import random
from dataclasses import FrozenInstanceError, dataclass, field, replace

import pytest
from recovery_doubles import Carrier, Clock, Codes, FakeRedis, StoredFirst, scoped

from cogno_aegis.recovery import (
    MAX_PLACES,
    CodeHold,
    CodeHoldRules,
    CodeHoldStore,
    CodeOutcome,
    CodesNotScopedError,
    ProcessMemoryStore,
    RedisKeyValueStore,
    answer_code_hold,
    elevated_role,
    hold_purpose,
    mail_new_code,
    make_role_elevation,
    start_code_hold,
)

ANA = "ana@a.example"
TTL = 600
HOUR = 3600
DAY = 24 * HOUR


class World:
    """One deployment: a clock, a shared store, a mailbox and whoever was given something."""

    def __init__(self, redis=True, **rules):
        self.clock = Clock()
        self.kv = (RedisKeyValueStore(FakeRedis(self.clock), prefix="t:") if redis
                   else ProcessMemoryStore(clock=self.clock))
        self.codes, self.given, self.gives = Codes(self.kv), [], True
        self.rules = CodeHoldRules(**{"scope": scoped, "max_tries": 3, "max_codes": 2, **rules})
        self.holds = self.worker()

    def worker(self, **options):
        return CodeHoldStore(self.kv, ttl_seconds=TTL, clock=self.clock, **options)

    async def on_verified(self, identity_id, tenant_id):
        self.given.append((tenant_id, identity_id))
        return self.gives

    async def start(self, tenant="acme", who="v1", email=ANA, **more):
        return await start_code_hold(self.holds, self.codes, self.rules, tenant_id=tenant,
                                     identity_id=who, email=email, **more)

    async def say(self, text, tenant="acme", who="v1", holds=None, **more):
        holds = holds or self.holds
        return await answer_code_hold(await holds.get(tenant, who), text, store=holds,
                                      codes=self.codes, rules=self.rules,
                                      on_verified=self.on_verified, **more)

    @property
    def code(self):
        return self.codes.mails[-1][1]

    def counts(self):
        """What is counted now, by key. A number of a day that came back to zero counts nothing."""
        kept = self.kv._r._kept if hasattr(self.kv, "_r") else self.kv._kept
        return {key.removeprefix("t:"): value for key, (value, ends) in kept.items()
                if key.removeprefix("t:").startswith("#") and self.clock() < ends and value != "0"}


@pytest.fixture(params=["memory", "redis"])
def world(request):
    return World(redis=request.param == "redis")


# ── the ordinary way ─────────────────────────────────────────────────────────


async def test_the_right_code_gives_once_and_closes_the_hold(world):
    assert await world.start(name="Ana") is CodeOutcome.SENT
    hold = await world.holds.get("acme", "v1")
    assert hold == CodeHold("v1", "acme", ANA, "Ana", 5_000.0)
    assert await world.say("hello there") is CodeOutcome.NEEDS_CODE and world.given == []
    assert await world.say(f" it is {world.code[:3]}-{world.code[3:]}! ") is CodeOutcome.GRANTED
    assert world.given == [("acme", "v1")] and await world.holds.get("acme", "v1") is None


async def test_a_code_works_once(world):
    await world.start()
    hold, code = await world.holds.get("acme", "v1"), world.code
    assert await world.say(code) is CodeOutcome.GRANTED
    again = await answer_code_hold(hold, code, store=world.holds, codes=world.codes,
                                   rules=world.rules, on_verified=world.on_verified)
    assert again is CodeOutcome.WRONG and world.given == [("acme", "v1")]


async def test_the_proof_may_be_worth_nothing(world):
    """Only ``True`` from the host is a yes. The code is spent all the same."""
    world.rules = replace(world.rules, max_tries=4, max_codes=4)
    for answer in (False, None, 1, "yes"):
        world.gives = answer
        world.clock.now += 1
        await world.start()
        assert await world.say(world.code) is CodeOutcome.NOT_GRANTED
        assert await world.holds.get("acme", "v1") is None


async def test_only_true_from_the_service_is_a_yes(world):
    await world.start()

    async def almost(email, code):
        return 1

    world.codes.verify = almost
    assert await world.say(world.code) is CodeOutcome.WRONG and world.given == []

    async def sent(email):
        return 1

    world.codes.send = sent
    assert await world.say("resend") is CodeOutcome.NOT_SENT


async def test_only_true_from_the_store_is_a_hold_that_opened(world):
    async def almost(key, value, ttl):
        return 1

    world.kv.add = almost
    assert await world.start() is CodeOutcome.NOT_STARTED and world.codes.mails == []


async def test_a_person_with_no_name_has_a_hold_like_any_other(world):
    await world.start(name=None)
    assert (await world.holds.get("acme", "v1")).name == ""


@pytest.mark.parametrize("text", ["", "12345", "1234567", "1 2 3", "resend it please", None, 111111,
                                  b"111111", ["1"]], ids=repr)
async def test_what_is_no_code_costs_no_try(world, text):
    await world.start()
    for _ in range(5):
        assert await world.say(text) is CodeOutcome.NEEDS_CODE
    assert world.codes.asked == [] and await world.say(world.code) is CodeOutcome.GRANTED


async def test_digits_of_another_script_are_a_wrong_code_and_reach_no_comparison(world):
    await world.start()
    arabic = "".join(chr(0x660 + int(d)) for d in world.code)
    assert [await world.say(arabic) for _ in range(4)] == [CodeOutcome.WRONG] * 3 + [
        CodeOutcome.LOCKED]
    assert world.codes.asked == []


async def test_the_length_of_a_code_is_the_deployment_s():
    world = World(code_digits=4)
    await world.start()
    assert await world.say("123456") is CodeOutcome.NEEDS_CODE
    assert await world.say("1234") is CodeOutcome.WRONG


def test_the_outcomes_are_these_words():
    assert [outcome.value for outcome in CodeOutcome] == [
        "sent", "not_sent", "not_started", "no_more_codes", "no_more_codes_today", "needs_code",
        "wrong", "locked", "granted", "not_granted"]


# ── bounded ──────────────────────────────────────────────────────────────────


PLACES = ["max_tries", "max_codes", "max_codes_per_mailbox", "max_codes_per_company",
          "max_sends_per_person", "max_sends_per_mailbox", "max_sends_per_company"]
DAYS = {"max_codes_per_company_day": "company_day", "max_codes_per_deployment_day": "platform"}
#: The log's names of the limits of a code, in the order they are taken.
LIMITS = ["person", "mailbox", "company", "company_day", "platform", "person_sends", "mailbox_sends",
          "company_sends"]


def limit_of(key):
    """The limit a key counts for, or ``tries``."""
    what, whose = key.rpartition("#")[2].split(":")[:2]
    if what.startswith("day-"):
        return "company_day" if whose == "company" else whose
    return {"codes": whose, "sends": f"{whose}_sends"}.get(what, what)


def told(limit):
    """What a person is told where ``limit`` is the one with nothing left."""
    if limit in DAYS.values():
        return CodeOutcome.NO_MORE_CODES_TODAY
    return CodeOutcome.NOT_SENT if limit.endswith("_sends") else CodeOutcome.NO_MORE_CODES


def breaks(world, call, how):
    """That call of the store fails wherever something is counted: it raises ``how``, or answers it."""
    works = getattr(world.kv, call)

    async def broken(key, *given):
        if not key.startswith("#"):
            return await works(key, *given)
        if isinstance(how, type):
            raise how
        return how

    setattr(world.kv, call, broken)


async def test_after_the_last_try_the_right_code_opens_nothing(world):
    await world.start()
    assert [await world.say("000000") for _ in range(3)] == [CodeOutcome.WRONG] * 3
    asked = len(world.codes.asked)
    assert await world.say(world.code) is CodeOutcome.LOCKED
    assert world.given == [] and len(world.codes.asked) == asked


async def test_the_last_try_may_be_the_right_one(world):
    await world.start()
    assert [await world.say("000000") for _ in range(2)] == [CodeOutcome.WRONG] * 2
    assert await world.say(world.code) is CodeOutcome.GRANTED


async def test_another_code_gives_no_try_back(world):
    await world.start()
    for _ in range(3):
        await world.say("000000")
    assert await world.say("Resend") is CodeOutcome.LOCKED and len(world.codes.mails) == 1
    assert await world.say(world.code) is CodeOutcome.LOCKED and world.given == []


async def test_a_new_hold_gives_no_try_back(world):
    """Not after the first ended, nor written over it, nor with another address."""
    await world.start()
    await world.say("000000")
    assert await world.start() is CodeOutcome.NOT_STARTED
    world.clock.now += TTL
    assert await world.start(email="bia@a.example") is CodeOutcome.SENT
    assert [await world.say("000000") for _ in range(3)] == [CodeOutcome.WRONG] * 2 + [
        CodeOutcome.LOCKED]
    world.clock.now += TTL
    mails = len(world.codes.mails)
    for replace_live in (False, True):
        assert await world.start(replace_live=replace_live) is CodeOutcome.LOCKED
        assert await world.holds.get("acme", "v1") is None and len(world.codes.mails) == mails
    world.clock.now += HOUR - 2 * TTL - 0.5
    assert await world.start() is CodeOutcome.LOCKED
    world.clock.now += 0.5                                          # an hour from the first try
    assert await world.start() is CodeOutcome.SENT
    assert await world.say(world.code) is CodeOutcome.GRANTED


async def test_a_new_hold_gives_no_code_back(world, caplog):
    await world.start()
    await world.say("resend")
    assert await world.say("resend") is CodeOutcome.NO_MORE_CODES
    assert "event=code_hold_no_more_codes tenant=acme limit=person" in caplog.text
    await world.holds.clear("acme", "v1")
    assert await world.start() is CodeOutcome.NO_MORE_CODES and len(world.codes.mails) == 2
    assert await world.holds.get("acme", "v1") is None              # nobody waits for no code
    world.clock.now += HOUR
    assert await world.start() is CodeOutcome.SENT


async def test_a_count_never_ends_before_the_hold_does():
    world = World(count_seconds=1)
    await world.start()
    got = []
    for _ in range(5):
        got.append(await world.say("000000"))
        world.clock.now += 100
    assert got == [CodeOutcome.WRONG] * 3 + [CodeOutcome.LOCKED] * 2


async def test_no_stretch_of_time_holds_more_than_a_limit_wherever_it_begins(world):
    """By somebody who never stops: one thing as an hour begins, the rest as it ends, and all they can
    just after it."""
    world.rules = replace(world.rules, max_tries=5, max_codes=3)
    tries, codes = [], []
    for at in [0, *range(3_500, 3_600, 20), *range(3_600, 11_000, 100)]:
        world.clock.now = 5_000.0 + at
        for text in ["resend", *["000000"] * 6] if at else ["000000"]:
            if await world.holds.get("acme", "v1") is None:
                await world.start()
            if await world.holds.get("acme", "v1") is not None:
                await world.say(text)
            tries += [at] * (len(world.codes.asked) - len(tries))
            codes += [at] * (len(world.codes.mails) - len(codes))
    for made, most in ((tries, 5), (codes, 3)):
        assert max(sum(at <= then < at + HOUR for then in made) for at in made) == most


@pytest.mark.parametrize("mailbox,hour,day", [("ana{}@a.example", 100, 1_500),
                                              ("ana+{}@a.example", 25, 600)],
                         ids=["one company", "one mailbox"])
async def test_how_many_guesses_many_people_have_in_a_day(mailbox, hour, day):
    """Forty who never stop, by the numbers a host gets when it passes only what it must."""
    world = World(redis=False, max_tries=5, max_codes=3)
    in_an_hour = 0
    for at in range(0, DAY, 600):
        world.clock.now = float(at)
        for n in range(40):
            if await world.start(who=f"v{n}", email=mailbox.format(n)) is not CodeOutcome.SENT:
                continue
            while await world.say("000000", who=f"v{n}") is CodeOutcome.WRONG:
                pass
        if at == HOUR - 600:
            in_an_hour = len(world.codes.asked)
    assert (in_an_hour, len(world.codes.asked)) == (hour, day) and world.given == []


async def test_each_count_has_a_key_and_a_time_of_its_own():
    """The keys are what a deployment keeps from one version to the next: with others, everybody's
    counts would begin again."""
    mailbox = hashlib.sha256(ANA.encode()).hexdigest()
    for seconds, person, sends in ((HOUR, HOUR, 900), (1, TTL, 1)):         # never less than the hold
        world = World(count_seconds=seconds, sends_seconds=sends)
        await world.start(email=" Ana+news@A.example")
        await world.say("000000")
        assert set(world.counts().values()) == {"1"}
        assert {key: world.kv._r.ttl(f"t:{key}") for key in world.counts()} == {
            "#0#tries:person:acme:v1": person,
            "#0#codes:person:acme:v1": person,
            f"#0#codes:mailbox:{mailbox}": person,
            "#0#codes:company:acme": person,
            "#day-1970-01-01:company:acme": 26 * HOUR,
            "#day-1970-01-01:platform:": 26 * HOUR,
            "#0#sends:person:acme:v1": person,
            f"#0#sends:mailbox:{mailbox}": sends,
            "#0#sends:company:acme": sends}


async def test_every_limit_is_asked_before_anything_is_taken_and_the_day_s_first():
    world = World(redis=False)
    calls = []

    def noting(call):
        works = getattr(world.kv, call)

        async def noted(key, *given):
            if key.startswith("#"):
                calls.append((call, limit_of(key)))
            return await works(key, *given)

        setattr(world.kv, call, noted)

    for call in ("get", "add", "incr", "decr", "delete"):
        noting(call)
    assert await world.start() is CodeOutcome.SENT
    day, others = LIMITS[3:5], LIMITS[:3] + LIMITS[5:]
    assert calls == [("get", "tries"), *(("get", limit) for limit in day + others),
                     *(("incr" if limit in day else "add", limit) for limit in LIMITS),
                     ("get", "platform")]                   # was it the last of the deployment's day?


@pytest.mark.parametrize("limit", LIMITS)
async def test_a_refusal_in_the_middle_gives_back_what_was_taken_before_it(world, limit, caplog):
    """Everybody was asked and had room, and then another took the last place. How often the code
    service may be asked is not given back."""
    world.rules = replace(world.rules, **{name: 1 for name in (*PLACES, *DAYS)})
    take, order = world.holds.take_place, iter(LIMITS)

    async def late(*given, **named):
        if next(order) == limit:
            assert await take(*given, **named) != ""                        # the other's
        return await take(*given, **named)

    world.holds.take_place = late
    assert await world.start() is told(limit) and world.codes.mails == []
    assert f"event=code_hold_no_more_codes tenant=acme limit={limit}" in caplog.text
    sends = [name for name in LIMITS[:LIMITS.index(limit)] if name.endswith("_sends")]
    assert sorted(limit_of(key) for key in world.counts()) == sorted([limit, *sends])


async def test_what_is_given_back_is_what_was_taken_and_nothing_else(world):
    hold, holds = CodeHold("v1", "acme", ANA), world.holds

    async def one_more(what="codes"):
        return await holds.take_place(what, hold, "person", 3, seconds=60)

    taken = [await one_more() for _ in range(4)]
    assert taken == [*(f"#{n}#codes:person:acme:v1" for n in range(3)), ""]
    assert await holds.is_spent("codes", hold, "person", 3) is True
    await holds.free_places(taken[1:2])
    assert await holds.is_spent("codes", hold, "person", 3) is False and await one_more() == taken[1]
    await holds.free_places(taken[2])                               # one place, and not its letters
    assert [await one_more(), await one_more()] == [taken[2], ""]
    days = [await one_more("day") for _ in range(4)]
    assert days == ["#day-1970-01-01:person:acme:v1"] * 3 + [""] and world.counts()[days[0]] == "3"
    await holds.free_places([days[0], *taken])
    assert world.counts() == {days[0]: "2"}


async def test_many_people_together_send_one_mailbox_a_few_codes(world, caplog):
    """However each of them writes the address, and whichever company they write to."""
    world.rules = CodeHoldRules(scope=scoped, max_tries=5, max_codes=3,
                                max_codes_per_company=MAX_PLACES)
    spelled = ["ana@a.example", "ANA@A.example ", "ana+1@a.example", "Ana+new+2@a.example"]

    async def crowd(first):
        before = len(world.codes.mails)
        for n in range(first, first + 200):
            await world.start(("acme", "bravo")[n % 2], f"v{n}", spelled[n % 4])
            if await world.holds.get(("acme", "bravo")[n % 2], f"v{n}"):
                await world.say("resend", ("acme", "bravo")[n % 2], f"v{n}")
        return len(world.codes.mails) - before

    assert await crowd(0) == 5 and "event=code_hold_no_more_codes tenant=bravo limit=mailbox" in (
        caplog.text)
    assert "ana" not in caplog.text.lower()
    assert await world.start("acme", "other", "bia@a.example") is CodeOutcome.SENT
    world.clock.now += HOUR
    assert await crowd(200) == 5


async def test_an_address_that_is_not_plain_text_is_counted_like_any_other(world):
    assert await world.start(email="a\ud800@a.example") is CodeOutcome.SENT


async def test_a_company_sends_so_many_codes_and_another_company_its_own(world, caplog):
    world.rules = CodeHoldRules(scope=scoped, max_tries=5, max_codes=3)
    got = [await world.start("acme", f"v{n}", f"ana{n}@a.example") for n in range(200)]
    assert got == [CodeOutcome.SENT] * 20 + [CodeOutcome.NO_MORE_CODES] * 180
    assert "event=code_hold_no_more_codes tenant=acme limit=company" in caplog.text
    assert await world.start("bravo", "v1", "ana1@a.example") is CodeOutcome.SENT


async def test_who_may_have_no_code_takes_none_from_the_others(world):
    world.rules = CodeHoldRules(scope=scoped, max_tries=5, max_codes=1, max_codes_per_mailbox=2,
                                max_codes_per_company=3)
    await world.start()
    for _ in range(9):
        assert await world.say("resend") is CodeOutcome.NO_MORE_CODES
    assert await world.start(who="v2") is CodeOutcome.SENT          # the mailbox still had one
    for n in range(9):
        assert await world.start(who=f"w{n}") is CodeOutcome.NO_MORE_CODES
    assert await world.start(who="v3", email="bia@a.example") is CodeOutcome.SENT


@pytest.mark.parametrize("limit", ["mailbox", "company"])
async def test_a_refusal_that_is_the_traffic_of_others_costs_the_person_nothing(world, caplog,
                                                                                limit):
    """Refused again and again by a count that others filled, the person has every code of theirs
    once it ends, and not an hour after the last refusal."""
    world.rules = CodeHoldRules(**{"scope": scoped, "max_tries": 5, "max_codes": 3,
                                   "max_codes_per_mailbox": 99, "max_codes_per_company": 99,
                                   f"max_codes_per_{limit}": 4})
    for n in range(4):
        assert await world.start(who=f"w{n}") is CodeOutcome.SENT
    world.clock.now += HOUR / 2
    for _ in range(5):
        assert await world.start() is CodeOutcome.NO_MORE_CODES
        assert await world.holds.get("acme", "v1") is None
    assert "limit=person" not in caplog.text and f"tenant=acme limit={limit}" in caplog.text
    world.clock.now += HOUR / 2
    assert await world.start() is CodeOutcome.SENT
    assert [await world.say("resend") for _ in range(3)] == [CodeOutcome.SENT] * 2 + [
        CodeOutcome.NO_MORE_CODES]


async def test_the_last_code_of_a_company_costs_nothing_to_who_came_second(world):
    world.rules = replace(world.rules, max_codes=1, max_codes_per_company=1)
    got = await asyncio.gather(*(world.start(who=who, email=f"{who}@a.example")
                                 for who in ("v1", "v2")))
    assert sorted(got) == [CodeOutcome.NO_MORE_CODES, CodeOutcome.SENT]
    world.rules = replace(world.rules, max_codes_per_company=99)
    second = ("v1", "v2")[got.index(CodeOutcome.NO_MORE_CODES)]
    assert await world.start(who=second, email=f"{second}@a.example") is CodeOutcome.SENT


# ── the codes of a day ───────────────────────────────────────────────────────


@pytest.mark.parametrize("field,limit", DAYS.items(), ids=DAYS.values())
async def test_the_codes_of_a_day_come_back_with_the_next_utc_day(world, field, limit, caplog):
    """Until then nobody has one more, and to be refused moves no count: not the day's, and nothing
    of the person's or of the others'."""
    world.rules = replace(world.rules, max_codes=3, **{field: 3})
    for n in range(1, 4):
        assert await world.start(who=f"v{n}", email=f"ana{n}@a.example") is CodeOutcome.SENT
    before = world.counts()
    for _ in range(9):
        assert await world.say("resend") is CodeOutcome.NO_MORE_CODES_TODAY
        assert await world.start(who="v9") is CodeOutcome.NO_MORE_CODES_TODAY
    assert world.counts() == before and len(world.codes.mails) == 3
    assert f"event=code_hold_no_more_codes tenant=acme limit={limit}" in caplog.text
    assert await world.holds.get("acme", "v9") is None
    assert await world.say(world.codes.mails[0][1]) is CodeOutcome.GRANTED  # the one that arrived
    world.clock.now = DAY - 0.5
    assert await world.start(who="v9") is CodeOutcome.NO_MORE_CODES_TODAY
    world.clock.now += 0.5
    assert await world.start(who="v9") is CodeOutcome.SENT


@pytest.mark.parametrize("field", DAYS)
async def test_another_code_asked_after_midnight_is_one_of_the_new_day(world, field):
    """Whenever its hold was opened."""
    world.rules = replace(world.rules, **{field: 1})
    world.clock.now = DAY - 1.0
    assert await world.start() is CodeOutcome.SENT
    assert await world.say("resend") is CodeOutcome.NO_MORE_CODES_TODAY
    world.clock.now += 1
    assert await world.say("resend") is CodeOutcome.SENT


@pytest.mark.parametrize("field", DAYS)
async def test_who_has_to_wait_for_the_day_is_not_told_to_come_back_in_an_hour(world, field):
    """The person, the mailbox and the company have no code left in this hour either."""
    world.rules = replace(world.rules, max_codes=1, max_codes_per_mailbox=1, max_codes_per_company=1,
                          max_sends_per_person=1, **{field: 1})
    await world.start()
    assert await world.say("resend") is CodeOutcome.NO_MORE_CODES_TODAY


@pytest.mark.parametrize("field", DAYS)
async def test_codes_in_flight_together_do_not_pass_the_day(world, field):
    world.rules = replace(world.rules, **{field: 2})
    got = await asyncio.gather(*(world.start(who=f"v{n}", email=f"ana{n}@a.example")
                                 for n in range(6)))
    assert sorted(got) == [CodeOutcome.NO_MORE_CODES_TODAY] * 4 + [CodeOutcome.SENT] * 2
    assert {value for key, value in world.counts().items() if "#day-" in key} == {"2"}


async def test_a_crowd_at_one_company_takes_no_code_from_another(world, caplog):
    """By the numbers a host gets when it passes only what it must: what shuts is the company the crowd
    is at, until its day is over."""
    world.rules = CodeHoldRules(scope=scoped, max_tries=5, max_codes=3)
    for hour in range(20):
        world.clock.now = float(hour * HOUR)
        for n in range(25):
            await world.start(who=f"v{hour}-{n}", email=f"ana{hour}-{n}@a.example")
    assert len(world.codes.mails) == 300 and "tenant=acme limit=company_day" in caplog.text
    for n in range(20):
        assert await world.start("bravo", f"v{n}", f"bia{n}@b.example") is CodeOutcome.SENT
    world.clock.now = float(DAY)
    assert await world.start() is CodeOutcome.SENT


async def test_the_last_code_of_the_deployment_s_day_is_an_error_in_the_log(world, caplog):
    """Once, when it is reached, and not at each refusal after it."""
    world.rules = replace(world.rules, max_codes_per_deployment_day=2)
    got = [await world.start(tenant, "v1", f"ana@{tenant}.example")
           for tenant in ("acme", "bravo", "cedar", "delta")]
    assert got == [CodeOutcome.SENT] * 2 + [CodeOutcome.NO_MORE_CODES_TODAY] * 2
    assert [r.getMessage() for r in caplog.records if r.levelno > logging.WARNING] == [
        "event=code_hold_platform_ceiling tenant=bravo limit=2"]
    assert caplog.text.count("limit=platform") == 2


@pytest.mark.parametrize("kept,error", [("many", "ValueError"), ([5], "list"),
                                        (ConnectionError, "ConnectionError")])
async def test_a_number_that_could_not_be_read_is_no_ceiling_reached(world, kept, error, caplog):
    """The store fails at the last look, when the code is counted already: it goes out, and nobody is
    told that the day of the deployment is over."""
    read = world.kv.get

    async def get(key):
        there = await read(key)
        if there is None or ":platform:" not in key:
            return there
        if isinstance(kept, type):
            raise kept
        return kept

    world.kv.get = get
    assert await world.start() is CodeOutcome.SENT and len(world.codes.mails) == 1
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ("WARNING", f"event=code_hold_count_unreadable error={error}")]


# ── a code that did not leave ────────────────────────────────────────────────


def fails_with(world, how):
    """The code service, until ``mend()``: it raises ``how``, or answers it."""
    asked = []

    async def send(email, *, sender=None):
        asked.append(email)
        await asyncio.sleep(0)
        if isinstance(how, (type, Exception)):
            raise how
        return how

    def mend():
        del world.codes.send                            # the one of its class again

    world.codes.send = send
    return asked, mend


async def test_a_send_that_raises_leaves_no_hold_and_costs_no_code(world, caplog):
    """It is one more code that did not leave, and the log has the class of the failure."""
    world.rules = replace(world.rules, max_codes=1)
    _, mend = fails_with(world, ConnectionError("smtp.a.example refused ana@a.example"))
    for replace_live in (False, True):
        assert await world.start(replace_live=replace_live) is CodeOutcome.NOT_SENT
        assert await world.holds.get("acme", "v1") is None
    assert [r.getMessage() for r in caplog.records] == [
        "event=code_hold_not_sent tenant=acme error=ConnectionError"] * 2
    mend()
    assert await world.start() is CodeOutcome.SENT
    assert await world.say(world.code) is CodeOutcome.GRANTED


@pytest.mark.parametrize("answer", [False, None, 0, 1, "", "sent", {"sent": False}], ids=repr)
async def test_a_send_that_did_not_say_true_leaves_no_hold_and_costs_no_code(world, answer, caplog):
    world.rules = replace(world.rules, max_codes=1)
    _, mend = fails_with(world, answer)
    assert [await world.start() for _ in range(2)] == [CodeOutcome.NOT_SENT] * 2
    assert await world.holds.get("acme", "v1") is None
    assert caplog.text.count("event=code_hold_not_sent tenant=acme error=refused") == 2
    mend()
    assert await world.start() is CodeOutcome.SENT


@pytest.mark.parametrize("how", [False, ConnectionError], ids=["says-no", "raises"])
async def test_a_code_that_did_not_leave_is_nobody_s(world, how):
    """Not the person's, the mailbox's, the company's nor the day's: the one there is goes to whoever
    asks when the mail server is back. Only how often it was asked stays counted."""
    world.rules = replace(world.rules, max_codes=1, max_codes_per_mailbox=1, max_codes_per_company=1,
                          max_codes_per_company_day=1, max_codes_per_deployment_day=1)
    asked, mend = fails_with(world, how)
    for who in ("v1", "v2", "v1", "v3"):
        assert await world.start(who=who) is CodeOutcome.NOT_SENT
    assert len(asked) == 4 and {limit_of(key) for key in world.counts()} == set(LIMITS[5:])
    mend()
    assert await world.start() is CodeOutcome.SENT
    assert {limit_of(key) for key in world.counts()} == set(LIMITS)


async def cancelled(world, asking):
    """Cancel ``asking`` while the code service is at work, and mend the service."""
    begun = asyncio.Event()

    async def hangs(email):
        begun.set()
        await asyncio.Event().wait()

    world.codes.send = hangs
    task = asyncio.ensure_future(asking)
    await begun.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    del world.codes.send


async def test_a_send_that_is_cancelled_leaves_no_hold(world):
    await cancelled(world, world.start())
    assert await world.holds.get("acme", "v1") is None


@pytest.mark.parametrize("asking", ["start", "resend"])
async def test_a_mail_cut_on_its_way_is_a_code_that_counts(world, caplog, asking):
    """A mail server asked in a thread goes on when the wait for it is cancelled. Were its mail
    nobody's, one mailbox could be sent ten in fifteen minutes and not five in an hour."""
    async def ask():
        return await (world.start() if asking == "start" else world.say("resend"))

    if asking == "resend":
        await world.start()
    for _ in range(1 if asking == "resend" else 2):
        await cancelled(world, ask())
    assert {limit_of(key) for key in world.counts()} == set(LIMITS)
    assert "code_hold_not_sent" not in caplog.text                  # nobody knows whether it was
    assert await ask() is CodeOutcome.NO_MORE_CODES


async def test_another_code_whose_sending_is_cancelled_leaves_the_hold_as_it_was(world):
    await world.start()
    before = await world.holds.get("acme", "v1")
    await cancelled(world, world.say("resend"))
    assert await world.holds.get("acme", "v1") == before
    assert await world.say(world.code) is CodeOutcome.GRANTED


async def test_a_wait_that_is_cancelled_while_it_counts_gives_back_what_it_took(world):
    """Before the code service is asked at all: the store itself was slow."""
    count, begun = world.kv.incr, asyncio.Event()

    async def hangs(key, ttl):
        begun.set()
        await asyncio.Event().wait()

    world.kv.incr = hangs
    task = asyncio.ensure_future(world.start())
    await begun.wait()
    assert {limit_of(key) for key in world.counts()} == set(LIMITS[:3])
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert world.counts() == {} and await world.holds.get("acme", "v1") is None
    world.kv.incr = count
    assert await world.start() is CodeOutcome.SENT


@pytest.mark.parametrize("again", [False, True], ids=["once", "at-every-wait"])
@pytest.mark.parametrize("while_it", ["counts", "sends", "gives back", "closes"])
async def test_a_wait_that_is_cut_closes_the_hold_gives_back_and_ends_cancelled(world, while_it,
                                                                                again):
    """Cut once, or again at each of its waits, as the cancel scope of a web framework does it."""
    begun = asyncio.Event()

    async def hangs(*given):
        begun.set()
        await asyncio.Event().wait()

    async def slow(key, delete=world.kv.delete):
        if while_it != "closes" or not key.startswith("#"):
            begun.set()
        await asyncio.sleep(0)
        await delete(key)

    world.kv.delete = slow
    if while_it == "counts":
        world.kv.incr = hangs
    elif while_it == "sends":
        world.codes.send = hangs
    else:
        fails_with(world, False)
    task = asyncio.ensure_future(world.start())
    await begun.wait()
    task.cancel()
    for _ in range(60):                                             # and what it left to finish finishes
        await asyncio.sleep(0)
        if again:
            task.cancel()
    assert task.cancelled() and await world.holds.get("acme", "v1") is None
    assert {limit_of(key) for key in world.counts()} == {
        "counts": set(), "sends": set(LIMITS)}.get(while_it, set(LIMITS[5:]))


@pytest.mark.parametrize("limit", ["mailbox", "company"])
async def test_a_send_that_fails_after_its_place_ended_frees_nobody_else_s(world, limit):
    """The place ends an hour after the store WROTE it, and the store may be slow to answer."""
    world.rules = replace(world.rules, **{f"max_codes_per_{limit}": 1})
    begun, answer, add, written = asyncio.Event(), asyncio.Event(), world.kv.add, {}

    async def answers_late(key, *given):
        written.setdefault(limit_of(key), world.clock.now)
        done = await add(key, *given)
        world.clock.now += 1
        return done

    async def hangs(email):
        begun.set()
        await answer.wait()
        return False

    world.kv.add, world.codes.send = answers_late, hangs
    late = asyncio.ensure_future(world.start())
    await begun.wait()
    world.kv.add = add
    del world.codes.send
    world.clock.now = written[limit] + HOUR
    assert await world.start(who="v2") is CodeOutcome.SENT           # the place is this one's now
    answer.set()
    assert await late is CodeOutcome.NOT_SENT
    assert await world.start(who="v3") is CodeOutcome.NO_MORE_CODES and len(world.codes.mails) == 1


async def test_another_code_that_does_not_go_leaves_the_hold_open_and_costs_no_code(world):
    await world.start()
    for how in (ConnectionError, False):
        _, mend = fails_with(world, how)
        assert await world.say("resend") is CodeOutcome.NOT_SENT
        mend()
        assert await world.holds.get("acme", "v1") is not None
    assert await world.say("resend") is CodeOutcome.SENT
    assert await world.say(world.code) is CodeOutcome.GRANTED


@pytest.mark.parametrize("how", [False, ConnectionError], ids=["says-no", "raises"])
@pytest.mark.parametrize("limit,most,seconds", [("person", 5, HOUR), ("mailbox", 10, 900),
                                                ("company", 40, 900)])
async def test_a_transport_that_fails_is_not_asked_without_end(world, caplog, how, limit, most,
                                                               seconds):
    """By one person who changes the address, by many with one mailbox, by the whole of a company."""
    asked, mend = fails_with(world, how)

    async def one_more(n):
        return await world.start(who="v1" if limit == "person" else f"v{n}",
                                 email=ANA if limit == "mailbox" else f"ana{n}@a.example")

    assert {await one_more(n) for n in range(60)} == {CodeOutcome.NOT_SENT} and len(asked) == most
    assert f"event=code_hold_no_more_codes tenant=acme limit={limit}_sends" in caplog.text
    mend()
    world.clock.now += seconds - 0.5
    assert await one_more(60) is CodeOutcome.NOT_SENT and world.codes.mails == []
    world.clock.now += 0.5
    assert await one_more(60) is CodeOutcome.SENT


async def test_with_no_limits_a_send_that_fails_counts_nothing(world):
    given_back, decr = [], world.kv.decr

    async def noted(key):
        given_back.append(key)
        await decr(key)

    world.kv.decr = noted
    fails_with(world, False)
    for unlimited, days in ((True, 0), (1, 2)):                     # ``1`` is not the option's name
        world.rules = replace(world.rules, unlimited_tries=unlimited)
        assert await world.start() is CodeOutcome.NOT_SENT and len(given_back) == days
        assert bool(world.counts()) is (days > 0)


async def test_resends_in_flight_together_leave_the_count_at_its_limit(world):
    """Those refused in that moment are not kept in it, so one that did not go can be asked again."""
    await world.start()
    _, mend = fails_with(world, False)
    got = await asyncio.gather(*(world.say("resend") for _ in range(5)))
    assert set(got) <= {CodeOutcome.NOT_SENT, CodeOutcome.NO_MORE_CODES}
    mend()
    assert await world.say("resend") is CodeOutcome.SENT
    assert await world.say("resend") is CodeOutcome.NO_MORE_CODES


@pytest.mark.parametrize("kept", ["many", "", [5], b"1", 1, True, ConnectionError], ids=repr)
@pytest.mark.parametrize("limit", LIMITS)
async def test_a_count_of_codes_that_cannot_be_read_is_a_limit_reached(world, limit, kept, caplog):
    """Each of the eight alone. In a place, a text is a place taken, whatever it says."""
    read = world.kv.get

    async def get(key):
        if not key.startswith("#") or limit_of(key) != limit:
            return await read(key)
        if kept is ConnectionError:
            raise kept
        return kept

    world.kv.get = get
    assert await world.start() is told(limit)
    assert world.codes.mails == [] and world.counts() == {}
    lines = [r.getMessage() for r in caplog.records]
    if isinstance(kept, str) and limit not in DAYS.values():
        assert lines == [f"event=code_hold_no_more_codes tenant=acme limit={limit}"]
    else:
        error = {str: "ValueError", type: "ConnectionError"}.get(type(kept), type(kept).__name__)
        assert lines == [f"event=code_hold_count_unreadable error={error}",
                         f"event=code_hold_no_more_codes tenant=acme limit={limit}"]


@pytest.mark.parametrize("seconds,a_day", [(3600, 5 * 24), (900, 5 * 4 * 24)])
async def test_how_many_guesses_a_person_has_in_a_day(seconds, a_day):
    """Whoever writes a code every ten seconds, and begins again as soon as they may."""
    world = World(max_tries=5, max_codes=3, count_seconds=seconds, max_codes_per_mailbox=MAX_PLACES,
                  max_codes_per_company=MAX_PLACES)
    world.holds = CodeHoldStore(world.kv, ttl_seconds=900, clock=world.clock)
    for _ in range(24 * 360):
        if await world.holds.get("acme", "v1") is None:
            await world.start()
        else:
            await world.say("000000")
        world.clock.now += 10
    assert 0.9 * a_day <= len(world.codes.asked) <= a_day


@pytest.mark.parametrize("kept", ["many", "", [5], b"1", ConnectionError], ids=repr)
async def test_a_count_of_tries_that_cannot_be_read_is_a_limit_reached(world, kept, caplog):
    breaks(world, "get", kept)
    assert await world.start() is CodeOutcome.LOCKED and world.codes.mails == []
    assert ("event=code_hold_count_unreadable" in caplog.text) is not isinstance(kept, str)


async def test_a_person_has_a_number_of_codes_and_the_first_is_one(world):
    await world.start()
    assert await world.say("resend code") is CodeOutcome.SENT
    assert await world.say("resend") is CodeOutcome.NO_MORE_CODES and len(world.codes.mails) == 2
    assert await world.say(world.code) is CodeOutcome.GRANTED        # the last one sent


async def test_tries_in_flight_together_on_two_workers_do_not_pass_the_limit():
    world = World()
    await world.start()
    workers = [world.worker(), world.worker()]
    got = await asyncio.gather(*(world.say(f"{n:06d}", holds=workers[n % 2]) for n in range(20)))
    assert got.count(CodeOutcome.WRONG) == 3 and got.count(CodeOutcome.LOCKED) == 17
    assert len(world.codes.asked) == 3


class Generous(Codes):
    """A service that looks, thinks, and only then spends: right answers together all pass."""

    async def verify(self, email, code):
        kept = await self.store.get(f"code:{email}")
        for _ in range(9):
            await asyncio.sleep(0)
        await self.store.delete(f"code:{email}")
        return kept == code


async def test_right_answers_in_flight_together_are_granted_once(world):
    world.codes = Generous(world.kv)
    world.rules = replace(world.rules, max_tries=5)
    workers = [world.worker(), world.worker()]
    await world.start()
    got = await asyncio.gather(*(world.say(world.code, holds=workers[n % 2]) for n in range(5)))
    assert sorted(got) == [CodeOutcome.GRANTED] + [CodeOutcome.WRONG] * 4
    assert world.given == [("acme", "v1")] and await world.holds.get("acme", "v1") is None


async def test_the_hold_is_over_before_the_host_gives_anything(world):
    async def on_verified(identity_id, tenant_id):
        assert await world.holds.get(tenant_id, identity_id) is None
        raise ConnectionError

    await world.start()
    hold = await world.holds.get("acme", "v1")
    with pytest.raises(ConnectionError):
        await answer_code_hold(hold, world.code, store=world.holds, codes=world.codes,
                               rules=world.rules, on_verified=on_verified)
    assert await world.start() is CodeOutcome.SENT                  # the person begins again


async def test_a_store_that_cannot_take_a_hold_grants_nothing(world):
    """As a Redis with no ``GETDEL``: the right code is spent, and nobody is let in."""
    async def missing(key):
        raise RuntimeError("unknown command")

    world.kv.take = missing
    await world.start()
    code = world.code
    with pytest.raises(RuntimeError):
        await world.say(code)
    assert await world.say(code) is CodeOutcome.WRONG and world.given == []


async def test_an_answer_to_a_hold_that_another_one_replaced_is_granted_nothing(world):
    await world.start()
    first, code = await world.holds.get("acme", "v1"), world.code
    await world.holds.open(replace(first, email="bia@a.example"), replace_live=True)
    assert await answer_code_hold(first, code, store=world.holds, codes=world.codes,
                                  rules=world.rules, on_verified=world.on_verified) is (
        CodeOutcome.WRONG)
    assert world.given == []


async def test_two_messages_together_open_one_hold_and_send_one_code():
    world = World()
    got = await asyncio.gather(world.start(), world.start())
    assert sorted(got) == [CodeOutcome.NOT_STARTED, CodeOutcome.SENT]
    assert len(world.codes.mails) == 1


async def test_a_live_hold_is_replaced_only_by_name():
    world = World()
    await world.start()
    for truthy in (False, None, 1, "yes"):
        assert await world.start(replace_live=truthy) is CodeOutcome.NOT_STARTED
    other = CodeHold("v1", "acme", "bia@a.example", created_at=world.clock())
    assert await world.holds.open(other) is False
    world.clock.now += 1
    assert await world.start(replace_live=True) is CodeOutcome.SENT
    assert (await world.holds.get("acme", "v1")).created_at == world.clock.now
    assert await world.start(replace_live=True) is CodeOutcome.NO_MORE_CODES


async def test_no_limit_only_by_name():
    for truthy in (1, "yes", None):
        world = World(unlimited_tries=truthy)
        await world.start()
        await world.say("resend")
        assert await world.say("resend") is CodeOutcome.NO_MORE_CODES
        assert [await world.say("000000") for _ in range(4)][-1] is CodeOutcome.LOCKED
    world = World(unlimited_tries=True)
    await world.start()
    for _ in range(9):
        assert await world.say("000000") is CodeOutcome.WRONG
        assert await world.say("resend") is CodeOutcome.SENT
    assert await world.say(world.code) is CodeOutcome.GRANTED


@pytest.mark.parametrize("call,made", [
    *(("add", made) for made in (None, 0, 1, "OK", b"1", [True], ConnectionError)),
    *(("incr", made) for made in (0, -1, None, True, 1.0, "1", b"1", float("nan"), [1],
                                  ConnectionError))], ids=repr)
async def test_a_store_that_does_not_count_lets_nothing_through(world, call, made, caplog):
    """No try is compared, no code is sent, nothing is raised, and what was taken before the store
    failed is given back."""
    await world.start()
    before = world.counts()
    breaks(world, call, made)
    refused = told("person" if call == "add" else "company_day")
    if call == "add":
        assert await world.say(world.code) is CodeOutcome.LOCKED and world.given == []
    assert await world.say("resend") is refused and len(world.codes.mails) == 1
    assert await world.start(who="v2") is refused and world.codes.asked == []
    assert await world.holds.get("acme", "v2") is None and world.counts() == before
    error = made.__name__ if isinstance(made, type) else type(made).__name__
    assert caplog.text.count(f"event=code_hold_count_unreadable error={error}") == (
        3 if call == "add" else 2)


@pytest.mark.parametrize("call,not_back", [("delete", {"person", "mailbox", "company"}),
                                           ("decr", {"company_day", "platform"})])
async def test_what_the_store_does_not_take_back_only_brings_the_limit_closer(world, call, not_back,
                                                                              caplog):
    fails_with(world, False)
    breaks(world, call, ConnectionError)
    assert await world.start() is CodeOutcome.NOT_SENT
    assert await world.holds.get("acme", "v1") is None
    assert {limit_of(key) for key in world.counts()} == not_back | set(LIMITS[5:])
    assert caplog.text.count("event=code_hold_count_unreadable error=ConnectionError") == len(not_back)


@pytest.mark.parametrize("call,what", [("delete", "codes"), ("decr", "day")])
async def test_a_place_the_store_does_not_take_back_stays_taken_and_stops_nothing(world, call, what,
                                                                                  caplog):
    hold = CodeHold("v1", "acme", ANA)
    taken = [await world.holds.take_place(what, hold, "person", 3, seconds=60) for _ in range(2)]
    before = world.counts()
    breaks(world, call, ConnectionError)
    await world.holds.free_places(taken)
    assert world.counts() == before
    assert caplog.text.count("event=code_hold_count_unreadable error=ConnectionError") == 2


async def test_a_count_that_cannot_be_read_is_a_limit_reached_only_for_who_would_refuse(world):
    hold = CodeHold("v1", "acme", ANA)
    breaks(world, "get", ConnectionError)
    for what in ("codes", "day"):
        assert await world.holds.is_spent(what, hold, "company", 5) is True
        assert await world.holds.is_spent(what, hold, "company", 5, unread=False) is False


async def test_a_limit_nobody_could_count_is_an_error_of_the_host(world):
    hold = CodeHold("v1", "acme", ANA)

    async def refused(name, what="codes", whose="person", most=5, seconds=60):
        with pytest.raises(ValueError, match=f"^{name} "):
            await world.holds.take_place(what, hold, whose, most, seconds=seconds)
        if name != "seconds":
            with pytest.raises(ValueError, match=f"^{name} "):
                await world.holds.is_spent(what, hold, whose, most)

    for most in (0, True, None, "5", MAX_PLACES + 1):
        await refused("most", most=most)
    for number in (0, None, 1.5):
        await refused("most", what="day", most=number)
        await refused("seconds", seconds=number)
    await refused("whose", whose="everybody")
    assert world.counts() == {}


@pytest.mark.parametrize("name", PLACES)
def test_a_limit_has_a_hundred_places_and_a_higher_number_is_the_day_s(name):
    """Each place is one read of the store."""
    numbers = {"scope": scoped, "max_tries": 3, "max_codes": 2}
    assert MAX_PLACES == 100 and getattr(CodeHoldRules(**{**numbers, name: 100}), name) == 100
    with pytest.raises(ValueError, match=f"^{name} must be 100 or less.* max_codes_per_company_day$"):
        CodeHoldRules(**{**numbers, name: 101})


def test_the_numbers_a_host_gets_when_it_passes_only_what_it_must():
    rules = CodeHoldRules(scope=scoped, max_tries=5, max_codes=3)
    assert (rules.max_codes_per_mailbox, rules.max_codes_per_company, rules.count_seconds) == (
        5, 20, 3_600)
    assert (rules.max_codes_per_company_day, rules.max_codes_per_deployment_day) == (300, 3_000)
    assert (rules.max_sends_per_person, rules.max_sends_per_mailbox, rules.max_sends_per_company,
            rules.sends_seconds) == (5, 10, 40, 900)
    assert replace(rules, max_codes_per_company_day=10**6, max_codes_per_deployment_day=10**7)


@pytest.mark.parametrize("name", [*PLACES, *DAYS, "count_seconds", "sends_seconds", "code_digits"])
@pytest.mark.parametrize("value", [0, -1, None, True, 2.0, float("inf"), "3"], ids=repr)
def test_the_numbers_of_the_rules_are_whole_and_above_zero(name, value):
    with pytest.raises(ValueError, match=f"^{name} "):
        CodeHoldRules(**{"scope": scoped, "max_tries": 3, "max_codes": 2, name: value})


class Ledger:
    """What was done and when, kept the plain way: everything is written down, and a limit is read by
    counting what is young enough. ``ends_with`` a day is what counts for that UTC day."""

    def __init__(self, rules):
        self.rules, self.done = rules, {}

    def limits(self, now, tenant, who, email):
        """The limits of a code, in the order they are asked: the name, the count, how many, how long."""
        r, day = self.rules, f"day {int(now // DAY)}"
        local, _, domain = email.lower().partition("@")
        mailbox = f"{local.partition('+')[0]}@{domain}"
        return [("company_day", (day, tenant), r.max_codes_per_company_day, DAY),
                ("platform", (day,), r.max_codes_per_deployment_day, DAY),
                ("person", ("codes", tenant, who), r.max_codes, r.count_seconds),
                ("mailbox", ("codes", mailbox), r.max_codes_per_mailbox, r.count_seconds),
                ("company", ("codes", tenant), r.max_codes_per_company, r.count_seconds),
                ("person_sends", ("sends", tenant, who), r.max_sends_per_person, r.count_seconds),
                ("mailbox_sends", ("sends", mailbox), r.max_sends_per_mailbox, r.sends_seconds),
                ("company_sends", ("sends", tenant), r.max_sends_per_company, r.sends_seconds)]

    def is_spent(self, now, count, most, seconds):
        return sum(now - at < seconds for at in self.done.get(count, ())) >= most

    def note(self, now, count):
        self.done.setdefault(count, []).append(now)

    def ask_for_a_code(self, now, tenant, who, email, leaves):
        """``(the outcome, the limit that refused)`` of one more code."""
        if self.is_spent(now, ("tries", tenant, who), self.rules.max_tries, self.rules.count_seconds):
            return CodeOutcome.LOCKED, None
        limits = self.limits(now, tenant, who, email)
        for name, count, most, seconds in limits:
            if self.is_spent(now, count, most, seconds):
                return told(name), name
        for name, count, _, _ in limits:
            if leaves or name.endswith("_sends"):
                self.note(now, count)
        return CodeOutcome.SENT if leaves else CodeOutcome.NOT_SENT, None


async def test_every_outcome_is_the_one_a_plain_count_of_everything_foretells():
    """Random stories: three people, two companies and two mailboxes in several spellings, a mail
    server that takes the message, refuses it or fails, and a clock that jumps."""
    seen = set()
    for seed in range(60):
        dice = random.Random(seed)
        world = World(redis=False, sends_seconds=dice.choice((60, 900)),
                      **{name: dice.choice((1, 2, 3, 50)) for name in PLACES},
                      **{name: dice.choice((2, 5, 50)) for name in DAYS})
        ledger, right, given = Ledger(world.rules), {}, []
        for _ in range(80):
            world.clock.now += dice.choice([*[0] * 9, 1, 59, 60, 299, TTL, 1_800, 3_599, HOUR, 20_000])
            now, tenant, who = world.clock.now, dice.choice(["acme", "bravo"]), dice.choice("xyz")
            answer = dice.choice([True, True, True, False, ConnectionError])
            _, mend = fails_with(world, answer) if answer is not True else (None, lambda: None)
            hold, limit = await world.holds.get(tenant, who), None
            act = "start" if hold is None else dice.choice(["start", "resend", "right", *["000000"] * 3])
            if act == "start":
                email = dice.choice([ANA, "Ana+news@a.example", "bia@a.example", "BIA@A.example"])
                foretold = CodeOutcome.NOT_STARTED
                if hold is None:
                    foretold, limit = ledger.ask_for_a_code(now, tenant, who, email, answer is True)
                got = await world.start(tenant, who, email)
            elif act == "resend":
                foretold, limit = ledger.ask_for_a_code(now, tenant, who, hold.email, answer is True)
                got = await world.say("resend", tenant, who)
            else:
                tries = ("tries", tenant, who)
                foretold = CodeOutcome.LOCKED
                if not ledger.is_spent(now, tries, world.rules.max_tries, HOUR):
                    ledger.note(now, tries)
                    foretold = CodeOutcome.WRONG if act == "000000" else CodeOutcome.GRANTED
                got = await world.say(right[tenant, who] if act == "right" else act, tenant, who)
            mend()
            assert got is foretold, (seed, act, limit)
            if got is CodeOutcome.SENT:
                right[tenant, who] = world.code
            if got is CodeOutcome.GRANTED:
                given.append((tenant, who))
            open_now = got not in (CodeOutcome.GRANTED,) if hold else got is CodeOutcome.SENT
            assert (await world.holds.get(tenant, who) is not None) is open_now
            assert world.given == given
            seen |= {got, limit}
    assert seen >= {*LIMITS, *CodeOutcome} - {CodeOutcome.NEEDS_CODE, CodeOutcome.NOT_GRANTED}


def test_one_word_is_not_a_collection_of_words():
    with pytest.raises(ValueError, match="^resend_words "):
        CodeHoldRules(scope=scoped, max_tries=3, max_codes=2, resend_words="resend")


# ── a code opens the door it was sent for ────────────────────────────────────


async def test_a_code_opens_only_the_hold_of_its_company_and_person(world):
    await world.start("acme", "v1")
    first = world.code
    await world.start("acme", "v2")                                 # the same address
    await world.start("bravo", "v1")
    assert await world.say(first, "acme", "v2") is CodeOutcome.WRONG
    assert await world.say(first, "bravo", "v1") is CodeOutcome.WRONG
    assert await world.say(first, "acme", "v1") is CodeOutcome.GRANTED
    assert world.given == [("acme", "v1")]


async def test_a_code_of_another_door_is_no_code_here(world):
    await scoped(world.codes, "sign-up").send(ANA)
    sign_up = world.codes.mails[-1][1]
    await world.start()
    assert sign_up != world.code and await world.say(sign_up) is CodeOutcome.WRONG
    assert await scoped(world.codes, "sign-up").verify(ANA, world.code) is False


def test_a_purpose_reads_as_one_company_and_one_person_only():
    pairs = [("a", "b"), ("a:b", "c"), ("a", "b:c"), ("a%3Ab", "c"), ("ab", "c")]
    purposes = {hold_purpose(CodeHold(who, tenant, ANA)) for tenant, who in pairs}
    assert len(purposes) == len(pairs) and hold_purpose(CodeHold("v 1", "acme", ANA)) == (
        "hold:acme:v%201")


class Storeless:
    """A code service that shows no store."""

    def __init__(self, codes):
        self._codes = codes
        self.send, self.verify = codes.send, codes.verify


def unscoped_same_store(codes, purpose):
    import copy
    return copy.copy(codes)


@pytest.mark.parametrize("scope", [lambda codes, purpose: codes, lambda codes, purpose: None,
                                   unscoped_same_store], ids=["itself", "nothing", "same-store"])
async def test_a_service_that_cannot_be_narrowed_is_refused(world, scope):
    world.rules = replace(world.rules, scope=scope)
    with pytest.raises(CodesNotScopedError):
        await world.start()
    assert world.codes.mails == [] and await world.holds.get("acme", "v1") is None
    await world.holds.open(CodeHold("v1", "acme", ANA, created_at=world.clock()))
    with pytest.raises(CodesNotScopedError):
        await world.say("111111")
    assert world.codes.asked == []


@pytest.mark.parametrize("scope", [lambda codes, purpose: codes, lambda codes, purpose: None],
                         ids=["itself", "nothing"])
async def test_a_service_that_shows_no_store_is_refused_as_it_is(world, scope):
    mailbox, world.codes = world.codes, Storeless(world.codes)
    world.rules = replace(world.rules, scope=scope)
    with pytest.raises(CodesNotScopedError):
        await world.start()
    assert mailbox.mails == []


async def test_a_view_of_a_service_that_shows_no_store_is_accepted_when_it_is_another_object(world):
    plain = Codes(world.kv)

    class View:
        def __init__(self, purpose):
            self._inner = scoped(plain, purpose)

        async def send(self, email):
            return await self._inner.send(email)

        async def verify(self, email, code):
            return await self._inner.verify(email, code)

    world.codes = object()
    world.rules = replace(world.rules, scope=lambda codes, purpose: View(purpose))
    assert await world.start() is CodeOutcome.SENT
    assert await world.say(plain.mails[-1][1]) is CodeOutcome.GRANTED


async def test_codes_are_shared_between_doors_only_by_name(world):
    for value in (False, None, 1, "yes"):
        with pytest.raises(ValueError, match="^scope "):
            CodeHoldRules(scope=None, max_tries=3, max_codes=2, shared_codes=value)
        world.rules = CodeHoldRules(scope=scoped, max_tries=3, max_codes=2, shared_codes=value)
        assert world.rules.codes_of(world.codes, CodeHold("v1", "acme", ANA)) is not world.codes
    world.rules = CodeHoldRules(scope=None, max_tries=3, max_codes=2, shared_codes=True)
    await world.start()
    await world.codes.send(ANA)                                     # another door, no purpose
    assert await world.say(world.code) is CodeOutcome.GRANTED


async def test_the_purpose_may_be_the_host_s_and_never_empty(world):
    seen = []

    def scope(codes, purpose):
        seen.append(purpose)
        return scoped(codes, purpose)

    world.rules = replace(world.rules, scope=scope, purpose=lambda hold: f"chat-{hold.tenant_id}")
    await world.start()
    assert seen == ["chat-acme"]
    world.rules = replace(world.rules, purpose=lambda hold: "")
    with pytest.raises(ValueError, match="^purpose "):
        await world.say("111111")


async def test_the_sender_of_the_company_goes_with_the_code(world):
    mailbox = object()
    await world.start(sender=mailbox)
    await world.say("resend", sender=mailbox)
    assert [m[2] for m in world.codes.mails] == [mailbox, mailbox]


# ── whose hold it is, and until when ─────────────────────────────────────────


async def test_a_hold_is_of_one_company(world):
    await world.start("acme")
    assert await world.holds.get("bravo", "v1") is None
    assert await world.start("bravo") is CodeOutcome.SENT
    await world.holds.clear("bravo", "v1")
    assert await world.holds.get("acme", "v1") is not None


async def test_a_company_and_a_person_are_never_read_as_another_pair(world):
    """Two pairs that make one text when they are joined: each has its hold and its tries."""
    world.rules = replace(world.rules, max_codes_per_mailbox=9)
    pairs = [("acme:x", "1"), ("acme", "x:1")]
    for tenant, who in pairs:
        assert await world.start(tenant, who) is CodeOutcome.SENT
        for _ in range(3):
            assert await world.say("000000", tenant, who) is CodeOutcome.WRONG
    for tenant, who in pairs:
        assert (await world.holds.get(tenant, who)).tenant_id == tenant
        assert await world.say("000000", tenant, who) is CodeOutcome.LOCKED


async def test_what_a_person_has_used_in_one_company_is_not_used_in_another(world):
    world.rules = replace(world.rules, max_codes_per_mailbox=9)
    await world.start("acme")
    assert [await world.say("000000", "acme") for _ in range(4)][-1] is CodeOutcome.LOCKED
    assert await world.start("bravo") is CodeOutcome.SENT
    assert await world.say("resend", "bravo") is CodeOutcome.SENT
    assert [await world.say("000000", "bravo") for _ in range(2)] == [CodeOutcome.WRONG] * 2
    assert await world.say(world.code, "bravo") is CodeOutcome.GRANTED
    assert world.given == [("bravo", "v1")]


@pytest.mark.parametrize("tenant", ["", " "], ids=repr)
async def test_a_hold_that_names_no_company_is_an_error_and_never_a_count_of_everybody(world, tenant):
    hold = CodeHold("v1", tenant, ANA, created_at=world.clock())
    for text in ("111111", "resend"):
        with pytest.raises(ValueError, match="^tenant_id is required"):
            await answer_code_hold(hold, text, store=world.holds, codes=world.codes,
                                   rules=world.rules, on_verified=world.on_verified)
    assert world.codes.asked == [] and world.codes.mails == [] and world.given == []


async def test_each_place_lasts_so_many_seconds_from_when_it_was_taken_whatever_the_others_do():
    world = World(count_seconds=1000, max_tries=9)
    await world.start()
    world.clock.now += 550
    assert await world.say("resend") is CodeOutcome.SENT
    world.clock.now += 449.5
    assert await world.start() is CodeOutcome.NO_MORE_CODES
    world.clock.now += 0.5                                          # the first one's end, not both's
    assert await world.start() is CodeOutcome.SENT
    assert await world.say("resend") is CodeOutcome.NO_MORE_CODES
    world.clock.now += 549.5
    assert await world.say("resend") is CodeOutcome.NO_MORE_CODES
    world.clock.now += 0.5
    assert await world.say("resend") is CodeOutcome.SENT


async def test_one_hold_for_every_company_only_by_name():
    world = World()
    for truthy in (1, "yes"):
        world.holds = world.worker(shared_between_companies=truthy)
        await world.start("acme", str(truthy))
        assert await world.holds.get("bravo", str(truthy)) is None
    world.holds = world.worker(shared_between_companies=True)
    await world.start("acme")
    assert (await world.holds.get("bravo", "v1")).tenant_id == "acme"
    assert (await world.holds.get("", "v1")).tenant_id == "acme"
    assert "t:v1" in world.kv._r.keys()


async def test_the_company_and_the_person_are_required(world):
    for tenant, who, name in (("", "v1", "tenant_id"), (None, "v1", "tenant_id"),
                              (" ", "v1", "tenant_id"), ("acme", "", "identity_id"),
                              ("acme", None, "identity_id")):
        with pytest.raises(ValueError, match=f"^{name} is required"):
            await world.start(tenant, who)
        with pytest.raises(ValueError, match=f"^{name} is required"):
            await world.holds.get(tenant, who)
    with pytest.raises(ValueError, match="^email is required"):
        await world.start(email="")
    assert world.codes.mails == []


async def test_a_hold_ends_by_the_clock_even_where_the_store_keeps_it():
    class Keeps(ProcessMemoryStore):
        """A store whose keys outlive their TTL."""

        def _live(self, key):
            return self._kept.get(key)

    world = World()
    world.kv = Keeps(clock=world.clock)
    world.holds, world.codes = world.worker(), Codes(world.kv)
    await world.start()
    world.clock.now += TTL - 0.5
    assert await world.holds.get("acme", "v1") is not None
    world.clock.now += 0.5
    assert await world.holds.get("acme", "v1") is None
    for truthy in (1, None):
        assert await world.worker(trust_store_ttl=truthy).get("acme", "v1") is None
    assert await world.worker(trust_store_ttl=True).get("acme", "v1") is not None
    world.clock.now = 5_000.0 - TTL                                 # a date far in the future
    assert await world.holds.get("acme", "v1") is None
    world.clock.now = float("nan")
    assert await world.holds.get("acme", "v1") is None


async def test_an_answer_that_comes_after_the_end_opens_nothing(world):
    await world.start()
    hold, code = await world.holds.get("acme", "v1"), world.code
    world.clock.now += TTL
    for text in (code, "resend", "hello"):
        assert await answer_code_hold(hold, text, store=world.holds, codes=world.codes,
                                      rules=world.rules, on_verified=world.on_verified) is (
            CodeOutcome.WRONG)
    assert world.codes.asked == [] and world.given == [] and len(world.codes.mails) == 1


async def test_only_the_open_hold_keeps_the_address_and_the_name():
    """What else is kept, for as long as a count lasts, is digests and numbers."""
    world = World()
    await world.start(name="Ana Prado")
    await world.say("resend")
    await world.say("000000")
    kept = {k: v for k, (v, _) in world.kv._r._kept.items() if "|code:" not in k}   # the service's
    assert [k for k, v in kept.items() if "ana" in (k + v).lower()] == ["t:acme:v1"]
    assert set(kept) == {"t:acme:v1", *(f"t:{key}" for key in world.counts())}
    assert world.kv._r.ttl("t:acme:v1") == TTL
    await world.say(world.code)
    assert "t:acme:v1" not in world.kv._r.keys()


async def test_a_person_with_no_hold_is_no_news(world, caplog):
    assert await world.holds.get("acme", "v1") is None and caplog.text == ""


def test_the_rules_and_a_hold_do_not_change_after_they_are_made(world):
    with pytest.raises(FrozenInstanceError):
        world.rules.unlimited_tries = True
    with pytest.raises(FrozenInstanceError):
        CodeHold("v1", "acme", ANA).tenant_id = "bravo"


@pytest.mark.parametrize("record", [
    "not json", "[]", "7", "null", "{}", "[" * 100_000,
    json.dumps({"identity_id": "v1", "tenant_id": "acme"}),
    json.dumps({"identity_id": "v1", "tenant_id": "acme", "email": 5, "created_at": 5000.0}),
    json.dumps({"identity_id": "v1", "tenant_id": "acme", "email": ANA, "created_at": "5000"}),
    json.dumps({"identity_id": "v1", "tenant_id": "acme", "email": ANA, "created_at": True}),
    '{"identity_id": "v1", "tenant_id": "acme", "email": "ana@a.example", "created_at": NaN}',
    json.dumps({"identity_id": "v2", "tenant_id": "acme", "email": ANA, "created_at": 5000.0}),
    json.dumps({"identity_id": "v1", "tenant_id": "bravo", "email": ANA, "created_at": 5000.0}),
], ids=[f"record-{n}" for n in range(13)])
async def test_a_record_that_cannot_be_read_is_no_hold(world, record, caplog):
    await world.kv.set("acme:v1", record, 100)
    assert await world.worker(trust_store_ttl=True).get("acme", "v1") is None
    assert "event=code_hold_unreadable" in caplog.text and "ana@" not in caplog.text


async def test_a_record_with_no_date_ends_with_the_store_s_ttl_only_by_name(world):
    await world.kv.set("acme:v1", json.dumps(
        {"identity_id": "v1", "tenant_id": "acme", "email": ANA}), 100)
    assert await world.holds.get("acme", "v1") is None
    assert await world.worker(trust_store_ttl=True).get("acme", "v1") == CodeHold("v1", "acme", ANA)


@pytest.mark.parametrize("ttl", [0, -5, None, True, 1.5, float("inf")], ids=str)
def test_a_hold_has_an_end(ttl):
    with pytest.raises(ValueError, match="^ttl_seconds "):
        CodeHoldStore(ProcessMemoryStore(), ttl_seconds=ttl)
    with pytest.raises(ValueError, match="^store "):
        CodeHoldStore(None, ttl_seconds=60)


async def test_nothing_secret_is_written_anywhere(world, caplog):
    caplog.set_level(logging.DEBUG)
    await world.start(name="Ana Prado")
    hold = await world.holds.get("acme", "v1")
    for _ in range(4):
        await world.say("000000")
    said = caplog.text + repr(hold)
    assert [r.getMessage() for r in caplog.records] == ["event=code_hold_locked tenant=acme"]
    for secret in (ANA, "Prado", world.code, "v1", "000000"):
        assert secret not in said


# ── a question asked once ────────────────────────────────────────────────────


async def test_a_question_is_asked_once_in_a_time_of_one_person_in_one_company(world):
    async def once(tenant="acme", who="v1", what="which_address", **more):
        return await world.holds.once(what, tenant_id=tenant, identity_id=who, **more)

    assert [await once() for _ in range(3)] == [True, False, False]
    assert world.counts() == {"#0#which_address:person:acme:v1": "1"}
    assert [await once(who="v2"), await once("bravo"), await once(what="which_name")] == [True] * 3
    world.clock.now += HOUR - 0.5
    assert await once() is False
    world.clock.now += 0.5
    assert [await once(count_seconds=2 * HOUR), await once()] == [True, False]
    world.clock.now += HOUR
    assert await once() is False
    world.clock.now += HOUR
    assert sorted(await asyncio.gather(*(once() for _ in range(5)))) == [False] * 4 + [True]
    assert await world.start() is CodeOutcome.SENT                  # it is none of the flow's counts


@pytest.mark.parametrize("answer", [None, 1, ConnectionError], ids=repr)
async def test_a_question_is_not_asked_where_the_store_cannot_say(world, answer, caplog):
    breaks(world, "add", answer)
    assert await world.holds.once("which_address", tenant_id="acme", identity_id="v1") is False
    assert "event=code_hold_count_unreadable" in caplog.text


async def test_a_question_has_a_name_of_its_own_and_a_person(world):
    for name, wrong in (("tenant_id", {"tenant_id": ""}), ("identity_id", {"identity_id": None}),
                        ("count_seconds", {"count_seconds": 0}), ("what", {"what": " "}),
                        *(("what", {"what": taken}) for taken in ("tries", "codes", "sends", "day"))):
        given = {"what": "which_address", "tenant_id": "acme", "identity_id": "v1", **wrong}
        with pytest.raises(ValueError, match=f"^{name} "):
            await world.holds.once(given.pop("what"), **given)
    assert world.counts() == {}


async def test_a_question_is_asked_once_while_a_hold_lasts_whatever_the_seconds(world):
    async def once():
        return await world.holds.once("which_address", tenant_id="acme", identity_id="v1",
                                      count_seconds=1)

    assert await once() is True
    world.clock.now += TTL - 0.5
    assert await once() is False
    world.clock.now += 0.5
    assert await once() is True


# ── a service that stores a code before it mails it ──────────────────────────


NOT_TAKEN = pytest.mark.parametrize("answer", [False, None, 0, 1, "sent", {"sent": True},
                                               ConnectionError], ids=repr)


async def mailed(codes, answer, email=ANA, sender=None):
    """``mail_new_code``, where the exception of a carrier is let through."""
    if not isinstance(answer, type):
        return await mail_new_code(codes, email, sender)
    with pytest.raises(answer):
        await mail_new_code(codes, email, sender)
    return False


@NOT_TAKEN
async def test_the_code_that_arrived_stays_good_when_the_next_one_does_not_leave(world, answer):
    mail = Carrier()
    codes = StoredFirst(world.kv, mail)
    assert await mail_new_code(codes, ANA) is True
    mail.answer = answer
    assert await mailed(codes, answer) is False
    arrived, never_left = mail.seen
    assert await codes.verify(ANA, never_left) is False
    assert [await codes.verify(ANA, arrived) for _ in range(2)] == [True, False]


async def test_the_code_that_leaves_ends_the_one_before_it(world):
    mail = Carrier()
    codes = StoredFirst(world.kv, mail)
    await world.kv.incr(f"tries:{ANA}", TTL)                        # what the service deletes, too
    assert [await mail_new_code(codes, ANA) for _ in range(2)] == [True, True]
    assert await world.kv.get(f"tries:{ANA}") is None
    assert [await codes.verify(ANA, code) for code in mail.seen] == [False, True]


async def test_a_service_that_asked_no_carrier_is_believed(world):
    class HasAWayOfItsOwn(StoredFirst):
        async def send(self, email, *, sender=None):
            return await StoredFirst(self.store).send(email)

    codes = HasAWayOfItsOwn(world.kv, Carrier(False))
    assert await mail_new_code(codes, ANA) is True and codes.sender.seen == []


async def test_what_the_service_wrote_is_written_in_its_order(world):
    class EndsTheOneBefore(StoredFirst):
        async def send(self, email, *, sender=None):
            await self.store.delete(f"code:{email}")
            return await super().send(email, sender=sender)

    codes = EndsTheOneBefore(world.kv, Carrier())
    assert await mail_new_code(codes, ANA) is True
    assert await codes.verify(ANA, codes.sender.seen[0]) is True


@NOT_TAKEN
async def test_a_code_that_did_not_leave_is_kept_nowhere(world, answer):
    codes = StoredFirst(world.kv, Carrier(answer))
    assert await mailed(codes, answer) is False
    assert await world.kv.get(f"code:{ANA}") is None


async def test_with_no_carrier_at_all_the_code_is_only_stored(world):
    codes = StoredFirst(world.kv)
    assert await mail_new_code(codes, ANA) is True
    assert await codes.verify(ANA, await world.kv.get(f"code:{ANA}")) is True


async def test_the_carrier_of_one_mail_stands_before_the_service_s_own(world):
    own, company_s = Carrier(), Carrier()
    codes = StoredFirst(world.kv, own)
    assert await mail_new_code(codes, ANA, company_s) is True
    assert own.seen == [] and len(company_s.seen) == 1
    company_s.answer = False
    assert await mail_new_code(codes, ANA, company_s) is False and own.seen == []


async def test_a_service_that_hides_how_its_carrier_failed_is_not_believed(world):
    class Hides(StoredFirst):
        async def send(self, email, *, sender=None):
            try:
                return await super().send(email, sender=sender)
            except ConnectionError:
                return True

    codes = Hides(world.kv, Carrier(ConnectionError))
    assert await mail_new_code(codes, ANA) is False and await world.kv.get(f"code:{ANA}") is None


async def test_a_service_that_tries_again_is_believed_by_the_last_answer(world):
    class Insists(StoredFirst):
        async def send(self, email, *, sender=None):
            await super().send(email, sender=sender)
            return await super().send(email, sender=sender)

    class Moody(Carrier):
        async def __call__(self, to, subject, body):
            await super().__call__(to, subject, body)
            return self.answer.pop(0)

    for answers, left in (([False, True], True), ([True, False], False)):
        codes = Insists(world.kv, Moody(list(answers)))
        assert await mail_new_code(codes, ANA) is left


@pytest.mark.parametrize("answer", [False, None, 1], ids=repr)
async def test_a_service_that_says_no_is_believed_whatever_its_carrier_said(world, answer):
    class Refuses(StoredFirst):
        async def send(self, email, *, sender=None):
            await super().send(email, sender=sender)
            return answer

    for carrier in (Carrier(), None):
        assert await mail_new_code(Refuses(world.kv, carrier), ANA) is False
        assert await world.kv.get(f"code:{ANA}") is None


async def test_the_service_is_asked_on_a_copy_and_two_mails_at_once_do_not_mix(world):
    codes, yes, no = StoredFirst(world.kv), Carrier(), Carrier(False)
    got = await asyncio.gather(mail_new_code(codes, ANA, yes), mail_new_code(codes, ANA, no))
    assert got == [True, False] and codes.store is world.kv and codes.sender is None
    assert await codes.verify(ANA, no.seen[0]) is False and await codes.verify(ANA, yes.seen[0]) is True


async def test_a_service_that_shows_no_store_is_asked_as_it_is(world):
    inner = StoredFirst(world.kv, Carrier())

    class Shows:
        send, sender = inner.send, inner.sender

    assert await mail_new_code(Shows, ANA) is True
    inner.sender.answer = False
    assert await mail_new_code(Shows, ANA) is False


class Believed:
    """A host's ``CodeService`` over a service that says yes too soon, as the host's guide shows it."""

    def __init__(self, service):
        self.service, self.store = service, service.store

    async def send(self, email, *, sender=None):
        return await mail_new_code(self.service, email, sender)

    async def verify(self, email, code):
        return await self.service.verify(email, code)


async def test_a_person_whose_next_code_does_not_leave_gets_in_with_the_one_that_did(world):
    mail = Carrier()
    world.codes = Believed(StoredFirst(world.kv, mail))
    world.rules = replace(world.rules, scope=lambda codes, purpose: Believed(codes.service))
    with pytest.raises(CodesNotScopedError):                        # the purpose has no keys of its own
        await world.start()
    world.rules = replace(world.rules, scope=lambda codes, purpose: Believed(
        scoped(codes.service, purpose)))
    assert await world.start() is CodeOutcome.SENT
    for answer in (False, ConnectionError):
        mail.answer = answer
        assert await world.say("resend") is CodeOutcome.NOT_SENT
    assert await world.say(mail.seen[-1]) is CodeOutcome.WRONG
    assert await world.start(who="v2") is CodeOutcome.NOT_SENT
    assert await world.say(mail.seen[0]) is CodeOutcome.GRANTED and world.given == [("acme", "v1")]


# ── what the proof is worth ──────────────────────────────────────────────────


@dataclass(frozen=True)
class Row:
    user_id: str
    role: object
    extra: dict = field(default_factory=dict)


class Rows:
    def __init__(self, *rows):
        self.rows, self.written, self.asked = rows, [], []

    async def list_identities(self, tenant_id):
        self.asked.append(tenant_id)
        return list(self.rows)

    async def upsert(self, tenant_id, row):
        self.written.append((tenant_id, row))


async def never(tenant_id, identity_id):
    return False


ROLES = {"to": "MEMBER", "staff": {"MEMBER", "OWNER"}, "guests": {"GUEST"}}


def elevation(rows, **more):
    return make_role_elevation(rows, **{**ROLES, "was_erased": never, **more})


@pytest.mark.parametrize("current,after", [
    ("GUEST", "MEMBER"), (" guest ", "MEMBER"), ("MEMBER", "MEMBER"), ("owner", "OWNER"),
    ("OWNER", "OWNER"), ("strange", "STRANGE"), ("", ""), (None, None), ("  ", "  ")], ids=repr)
def test_a_role_only_goes_up_and_only_from_guest(current, after):
    assert elevated_role(current, to="MEMBER", guests={"GUEST"}) == after


def test_a_row_with_no_role_is_a_guest_s_only_by_name():
    for blank in ("", None, "  "):
        assert elevated_role(blank, to="MEMBER", guests={"GUEST"}, blank_is_guest=True) == "MEMBER"
        assert elevated_role(blank, to="MEMBER", guests={"GUEST"}, blank_is_guest=1) == blank
    assert elevated_role("strange", to="MEMBER", guests={"GUEST"}, blank_is_guest=True) == "STRANGE"


async def test_the_person_s_own_row_is_raised_and_no_other():
    rows = Rows(Row("v2", "GUEST"), Row("v1", "GUEST", {"a": 1}), Row("v1", "GUEST"))
    assert await elevation(rows)("v1", "acme") is True
    assert rows.asked == ["acme"] and rows.written == [("acme", Row("v1", "MEMBER", {"a": 1}))]


@pytest.mark.parametrize("role,given,written", [
    ("OWNER", True, 0), ("owner", True, 1), ("STRANGE", False, 0), ("strange", False, 1),
    ("", False, 0), (None, False, 0)], ids=repr)
async def test_the_answer_says_whether_the_person_is_staff_now(role, given, written):
    rows = Rows(Row("v1", role))
    assert await elevation(rows)("v1", "acme") is given and len(rows.written) == written


async def test_a_blank_role_is_raised_by_name():
    rows = Rows(Row("v1", None))
    assert await elevation(rows, blank_is_guest=True)("v1", "acme") is True
    assert rows.written == [("acme", Row("v1", "MEMBER"))]


async def test_nobody_is_brought_back_from_erasure():
    for answer in (True, None, 0, "", "no"):
        rows, after = Rows(Row("v1", "GUEST")), []

        async def erased(tenant_id, identity_id):
            assert (tenant_id, identity_id) == ("acme", "v1")
            return answer

        async def after_check(*args):
            after.append(args)

        assert await elevation(rows, was_erased=erased, after_check=after_check)("v1", "acme") is (
            False)
        assert rows.written == [] and after == []


async def test_a_check_of_erasure_that_fails_writes_nothing():
    async def broken(tenant_id, identity_id):
        raise ConnectionError

    rows = Rows(Row("v1", "GUEST"))
    with pytest.raises(ConnectionError):
        await elevation(rows, was_erased=broken)("v1", "acme")
    assert rows.written == []


async def test_a_person_the_company_does_not_have_gets_nothing():
    rows = Rows(Row("v2", "GUEST"))
    assert await elevation(rows)("v1", "acme") is False and rows.written == []
    with pytest.raises(ValueError, match="^tenant_id "):
        await elevation(rows)("v1", "")


async def test_the_host_shapes_the_row_and_hears_of_the_change():
    rows, heard = Rows(Row("v1", "GUEST", {"mine": 1, "theirs": 2})), []

    async def after_check(before, after, tenant_id):
        heard.append((before.role, after.role, tenant_id, len(rows.written)))

    raised = elevation(rows, after_check=after_check,
                       row_to_write=lambda row: replace(row, extra={"mine": row.extra["mine"]}))
    assert await raised("v1", "acme") is True
    assert rows.written == [("acme", Row("v1", "MEMBER", {"mine": 1}))]
    rows.rows = (Row("v1", "OWNER"),)
    assert await raised("v1", "acme") is True
    assert heard == [("GUEST", "MEMBER", "acme", 1), ("OWNER", "OWNER", "acme", 1)]


@pytest.mark.parametrize("to", ["GUEST", "STRANGE", ""])
def test_the_role_given_has_to_be_a_staff_one(to):
    with pytest.raises(ValueError, match="^to must be a staff role"):
        elevation(Rows(), to=to)
    with pytest.raises(ValueError, match="^to must be a staff role"):
        elevation(Rows(), staff={"MEMBER", "GUEST"}, to="GUEST")


async def test_from_the_first_message_to_the_role(world):
    rows = Rows(Row("v1", "GUEST"))
    await world.start()
    assert await answer_code_hold(
        await world.holds.get("acme", "v1"), world.code, store=world.holds, codes=world.codes,
        rules=world.rules, on_verified=elevation(rows)) is CodeOutcome.GRANTED
    assert rows.written == [("acme", Row("v1", "MEMBER"))]
