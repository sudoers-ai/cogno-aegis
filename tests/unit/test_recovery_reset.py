"""The one-use link that gives a login a new password."""

import asyncio
import hashlib
import itertools
import json
import logging
import random
from dataclasses import FrozenInstanceError, replace

import pytest
from recovery_doubles import Clock, FakeRedis

from cogno_aegis.recovery import (
    PasswordResets,
    ProcessMemoryStore,
    RedisKeyValueStore,
    ResetAccount,
    mark_matches,
    password_mark,
    password_problem,
)
from cogno_aegis.recovery import reset as module

CONTEXT = b"panel:"
PAGE = "https://panel.example/new-password"
ANA = ResetAccount("login-1", "ana@a.example", "salt$old", proven=True)
BIA = ResetAccount("login-2", "bia@a.example", "salt$two", proven=True)


class Desk:
    """A deployment: the links, the mails that left, and the logins as they are stored."""

    def __init__(self, redis=True, **options):
        self.clock, self.mails, self.sends = Clock(), [], True
        self.page, self.has_sender = PAGE, True
        self.kv = (RedisKeyValueStore(FakeRedis(self.clock), prefix="t:") if redis
                   else ProcessMemoryStore(clock=self.clock))
        self.logins = {"login-1": ANA, "login-2": BIA}
        self.links = self.worker(**options)

    def worker(self, **options):
        return PasswordResets(**{
            "store": self.kv, "ttl_seconds": 600, "mark_context": CONTEXT, "clock": self.clock,
            "page": lambda: self.page, "sender": lambda: self.send if self.has_sender else None,
            "reset_mail": lambda lang, link: (f"new password {lang}", f"open {link}"),
            "invited_mail": lambda lang, link, who: (f"invited {lang}", f"{who}: open {link}"),
            "name_form": lambda name: name.strip(), **options})

    async def send(self, email, subject, body):
        self.mails.append((email, subject, body))
        return self.sends

    @property
    def hashes(self):
        return {account_id: login.password_hash for account_id, login in self.logins.items()}

    def move(self, email, account_id="login-1"):
        self.logins[account_id] = replace(self.logins[account_id], email=email)

    async def current(self, account_id):
        await asyncio.sleep(0)
        return self.logins.get(account_id)

    def change_to(self, new):
        async def change(account_id, expected_hash, address):
            await asyncio.sleep(0)
            login = self.logins[account_id]
            if (login.password_hash, login.email) != (expected_hash, address):
                return False
            self.logins[account_id] = replace(login, password_hash=new)
            return True
        return change

    async def confirm(self, token, new="salt$new", links=None):
        return await (links or self.links).confirm(token, current=self.current,
                                                   change=self.change_to(new))


@pytest.fixture(params=["memory", "redis"])
def desk(request):
    return Desk(redis=request.param == "redis")


# ── one link ─────────────────────────────────────────────────────────────────


async def test_a_link_changes_the_password_of_its_login_once(desk):
    token = await desk.links.issue(ANA)
    assert await desk.confirm(token) == "login-1"
    assert desk.hashes == {"login-1": "salt$new", "login-2": "salt$two"}
    assert await desk.confirm(token, "salt$again") is None and desk.hashes["login-1"] == "salt$new"
    assert await desk.links.read(token) is None


async def test_every_pending_link_dies_with_a_change(desk):
    first, second = await desk.links.issue(ANA), await desk.links.issue(ANA)
    assert first != second and await desk.confirm(first) == "login-1"
    assert await desk.links.read(second) is not None
    assert await desk.confirm(second, "salt$again") is None
    assert desk.hashes["login-1"] == "salt$new"


async def test_two_links_used_at_once_on_two_workers_change_it_once():
    desk = Desk()
    tokens = [await desk.links.issue(ANA) for _ in range(4)]
    got = await asyncio.gather(*(desk.confirm(t, f"salt${n}", desk.worker())
                                 for n, t in enumerate(tokens)))
    assert sorted(map(str, got)) == ["None", "None", "None", "login-1"]


async def test_a_link_is_good_until_its_time_and_not_at_it(desk):
    token = await desk.links.issue(ANA)
    desk.clock.now += 599.5
    assert await desk.links.read(token) == "login-1"
    desk.clock.now += 0.5
    assert await desk.links.read(token) is None and await desk.confirm(token) is None


async def test_a_link_ends_by_the_clock_even_where_the_store_keeps_it():
    class Keeps(ProcessMemoryStore):
        def _live(self, key):
            return self._kept.get(key)

    desk = Desk()
    links = desk.worker(store=Keeps(clock=desk.clock), trust_store_ttl=True)
    token = await links.issue(ANA)
    desk.clock.now += 599
    assert await links.read(token) is not None
    desk.clock.now += 1
    assert await links.read(token) is None
    desk.clock.now = float("nan")
    assert await links.read(token) is None


async def test_the_store_holds_neither_the_token_nor_the_password(desk):
    token = await desk.links.issue(ANA)
    kept = str(desk.kv._kept if hasattr(desk.kv, "_kept") else desk.kv._r._kept)
    assert hashlib.sha256(token.encode()).hexdigest() in kept
    for secret in (token, "salt$old", "ana@"):
        assert secret not in kept
    assert len(token) == 43


async def test_the_change_is_refused_when_the_login_is_gone_or_the_write_did_not_land(desk):
    token = await desk.links.issue(replace(ANA, account_id="login-9"))
    assert await desk.confirm(token) is None                        # no active login
    token = await desk.links.issue(ANA)
    for answer in (False, None, 1, "yes"):
        async def change(*given):
            assert given == ("login-1", "salt$old", "ana@a.example")
            return answer
        assert await desk.links.confirm(token, current=desk.current, change=change) is None
    assert await desk.confirm(token) == "login-1"                   # a failed write spends nothing


async def test_a_link_that_cannot_be_forgotten_is_dead_all_the_same(desk, caplog):
    token = await desk.links.issue(ANA)

    async def broken(key):
        raise ConnectionError("where the store is")

    desk.kv.delete = broken
    assert await desk.confirm(token) == "login-1" and await desk.confirm(token) is None
    assert "event=password_link_kept error=ConnectionError" in caplog.text
    assert "where the store is" not in caplog.text and token not in caplog.text


@pytest.mark.parametrize("token", ["", "nope", None, 7, b"x", ["x"], "x" * 513, "\ud800"],
                         ids=ascii)
async def test_what_is_no_token_is_refused(desk, token):
    await desk.links.issue(ANA)
    assert await desk.links.read(token) is None and await desk.confirm(token) is None


async def test_a_text_too_long_to_be_a_token_is_not_looked_up():
    desk = Desk()
    asked = []

    async def get(key):
        asked.append(key)

    desk.kv.get = get
    await desk.links.read("x" * 513)
    await desk.links.read("")
    assert asked == []
    await desk.links.read("x" * 512)
    assert len(asked) == 1


GOOD = {"user_id": "login-1", "mark": "00", "address": "00", "since": "", "until": 9_000.0}


@pytest.mark.parametrize("record", [
    "not json", "7", "null", "[]", "[" * 100_000, "{}",
    json.dumps({**GOOD, "user_id": 7}), json.dumps({**GOOD, "user_id": ""}),
    json.dumps({**GOOD, "mark": None}), json.dumps({**GOOD, "address": None}),
    json.dumps({**GOOD, "since": 0}), json.dumps({"user_id": "login-1", "mark": "00"}),
], ids=[f"record-{n}" for n in range(12)])
async def test_a_record_that_cannot_be_read_is_no_link(desk, record, caplog):
    await desk.kv.set("password-reset:" + hashlib.sha256(b"tok").hexdigest(), record, 100)
    assert await desk.worker(trust_store_ttl=True).read("tok") is None
    assert "event=password_link_unreadable" in caplog.text and "login-1" not in caplog.text


@pytest.mark.parametrize("until", ["9000", True, float("nan"), float("inf"), 5_000.0, [], {}],
                         ids=str)
async def test_a_date_that_is_no_future_moment_is_no_link(desk, until):
    key = "password-reset:" + hashlib.sha256(b"tok").hexdigest()
    await desk.kv.set(key, json.dumps({**GOOD, "until": until}), 100)
    assert await desk.links.read("tok") is None
    assert await desk.worker(trust_store_ttl=True).read("tok") is None
    await desk.kv.set(key, json.dumps(GOOD), 100)
    assert await desk.links.read("tok") == "login-1"


async def test_a_record_with_no_date_is_accepted_only_by_name(desk):
    undated = {k: v for k, v in GOOD.items() if k != "until"}
    await desk.kv.set("password-reset:" + hashlib.sha256(b"tok").hexdigest(),
                      json.dumps(undated), 100)
    assert await desk.links.read("tok") is None
    for value in (False, None, 1, "yes"):
        assert await desk.worker(trust_store_ttl=value).read("tok") is None
    assert await desk.worker(trust_store_ttl=True).read("tok") == "login-1"


# ── a link belongs to the address it was sent to ─────────────────────────────


async def test_a_mailbox_the_login_has_left_sets_no_password(desk):
    """The address of a login is put right while a link is in the wrong mailbox."""
    wrong = await desk.links.issue(ANA)
    desk.move("ana.prado@a.example")
    assert await desk.confirm(wrong) is None and desk.hashes["login-1"] == "salt$old"
    right = await desk.links.issue(desk.logins["login-1"])
    assert await desk.confirm(wrong) is None and await desk.confirm(right) == "login-1"


async def test_the_address_is_compared_again_where_the_password_is_written(desk):
    """It changes between the two: the write is told which address the link was sent to."""
    token, real = await desk.links.issue(ANA), desk.change_to("salt$new")

    async def late(account_id, expected_hash, address):
        desk.move("ana.prado@a.example")
        assert address == "ana@a.example"
        return await real(account_id, expected_hash, address)

    assert await desk.links.confirm(token, current=desk.current, change=late) is None
    assert desk.hashes["login-1"] == "salt$old"


async def test_an_address_the_login_comes_back_to_opens_none_of_its_old_links(desk):
    token, other = await desk.links.issue(ANA), await desk.links.issue(BIA)
    desk.move("ana.prado@a.example")
    await desk.links.address_changed("login-1")
    desk.move("ana@a.example")
    await desk.links.address_changed("login-1")
    assert await desk.links.read(token) is None and await desk.confirm(token) is None
    assert await desk.confirm(other) == "login-2"
    assert await desk.confirm(await desk.links.issue(ANA)) == "login-1"


async def test_a_link_that_was_being_issued_while_the_address_changed_dies_with_the_others(desk):
    real = desk.kv.get

    async def slow(key):
        kept = await real(key)
        desk.kv.get = real
        await desk.links.address_changed("login-1")
        desk.clock.now += 50
        return kept

    desk.kv.get = slow
    token = await desk.links.issue(ANA)                             # it ends 650 s after the change
    assert await desk.confirm(token) is None
    desk.clock.now += 599
    assert await desk.confirm(token) is None


async def test_the_change_of_address_is_remembered_for_as_long_as_a_link_may_live():
    desk = Desk()
    token = await desk.links.issue(ANA)
    await desk.links.address_changed("login-1")
    key, = [k for k in desk.kv._r.keys() if ":address:" in k]
    assert desk.kv._r.ttl(key) == 1200 and "login-1" not in key
    desk.clock.now += 1200
    assert await desk.links.read(token) is None
    assert await desk.confirm(await desk.links.issue(ANA)) == "login-1"


async def test_the_store_tests_no_guess_of_the_address(desk):
    """The same address leaves two marks that have nothing in common, and not its plain digest."""
    for _ in range(2):
        await desk.links.issue(ANA)
    kept = desk.kv._kept if hasattr(desk.kv, "_kept") else desk.kv._r._kept
    marks = {json.loads(value)["address"] for value, _ in kept.values()}
    assert len(marks) == 2 and hashlib.sha256(b"ana@a.example").hexdigest() not in marks


@pytest.mark.parametrize("login", [
    None, "salt$old", ("login-1", "ana@a.example", "salt$old"), replace(ANA, email=None),
    replace(ANA, email=""), replace(ANA, email="Ana@a.example"), replace(ANA, account_id="login-2")],
    ids=[f"answer-{n}" for n in range(7)])
async def test_a_link_opens_only_the_very_login_it_was_sent_to(desk, login):
    token = await desk.links.issue(ANA)
    desk.logins["login-1"] = login

    async def never(*given):
        raise AssertionError("nothing may be written")

    assert await desk.links.confirm(token, current=desk.current, change=never) is None


async def test_text_that_is_not_plain_breaks_nothing(desk):
    odd = desk.logins["login-\ud800"] = ResetAccount("login-\ud800", "a\ud800@a.example", "salt$old")
    before = await desk.links.issue(odd)
    await desk.links.address_changed("login-\ud800")
    after = await desk.links.issue(odd)
    assert await desk.confirm(before) is None and await desk.confirm(after) == "login-\ud800"
    await desk.kv.set("password-reset:" + hashlib.sha256(b"tok").hexdigest(), json.dumps(
        {**GOOD, "mark": password_mark("salt$old", context=CONTEXT), "address": "\ud800"}), 100)
    assert await desk.links.read("tok") == "login-1" and await desk.confirm("tok") is None


async def test_a_link_goes_to_an_address():
    for email in ("", " ", None):
        with pytest.raises(ValueError, match="^email is required"):
            await Desk().links.issue(replace(ANA, email=email))
    with pytest.raises(ValueError, match="^account_id "):
        await Desk().links.address_changed("")


class Story:
    """A login whose owner asks for links, moves between two addresses and changes the password
    while time goes by. ``told`` — is ``address_changed`` called? The story keeps its own account of
    each link: where it went, and what has happened since."""

    STEPS = ("ask", "move", "password", "old", "new", "twice", "time")

    def __init__(self, told, redis=False):
        self.desk, self.told = Desk(redis=redis), told
        self.sent, self.used, self.changes, self.moves = [], set(), 0, 0

    @property
    def login(self):
        return self.desk.logins["login-1"]

    async def use(self, link):
        token, address, ends, changes, moves = link
        good = (self.desk.clock.now < ends and changes == self.changes
                and (moves == self.moves if self.told else address == self.login.email))
        before = self.login
        done = await self.desk.confirm(token, f"salt$set-{self.changes + 1}")
        assert done == ("login-1" if good else None)
        if done:
            assert address == before.email and token not in self.used
            self.used.add(token)
            self.changes += 1
        else:
            assert self.login == before

    async def step(self, step):
        if step == "ask":
            self.sent.append((await self.desk.links.issue(self.login), self.login.email,
                              self.desk.clock.now + 600, self.changes, self.moves))
        elif step == "move":
            self.moves += 1
            self.desk.move(("ana@a.example", "ana.prado@a.example")[self.moves % 2])
            if self.told:
                await self.desk.links.address_changed("login-1")
        elif step == "password":
            self.changes += 1
            self.desk.logins["login-1"] = replace(self.login,
                                                  password_hash=f"salt$own-{self.changes}")
        elif step == "time":
            self.desk.clock.now += 300
        elif self.sent:
            for link in {"old": self.sent[:1], "new": self.sent[-1:],
                         "twice": self.sent[-1:] * 2}[step]:
                await self.use(link)

    async def tell(self, steps):
        for step in steps:
            await self.step(step)
        for link in self.sent:
            await self.use(link)
        return len(self.used)


@pytest.mark.parametrize("told", [True, False], ids=["told", "not-told"])
async def test_in_every_order_of_events_a_password_is_set_through_the_current_address_once(told):
    set_through = 0
    for steps in itertools.product(Story.STEPS, repeat=4):
        set_through += await Story(told).tell(steps)
    dice = random.Random(7)
    for _ in range(150):
        set_through += await Story(told, redis=True).tell(dice.choices(Story.STEPS, k=25))
    assert set_through > 1_000                                      # and the good links still open


# ── the mail ─────────────────────────────────────────────────────────────────


async def test_the_token_rides_after_the_hash_to_the_login_s_own_address(desk):
    assert await desk.links.mail(ANA, "en", "Blue Kite") is True
    (email, subject, body), = desk.mails
    assert email == "ana@a.example" and subject == "new password en" and "Blue" not in body
    page, _, token = body.removeprefix("open ").partition("#t=")
    assert page == PAGE and await desk.confirm(token) == "login-1"


def test_a_login_is_unproven_until_somebody_says_otherwise():
    account = ResetAccount("login-1", "ana@a.example", "salt$old")
    assert account.proven is False
    with pytest.raises(FrozenInstanceError):
        account.proven = True


async def test_a_token_nobody_was_given_is_no_news(desk, caplog):
    assert await desk.links.read("tok") is None and caplog.text == ""


async def test_the_mail_of_an_unproven_login_names_the_company(desk):
    for proven in (False, None, 1, "yes"):
        assert await desk.links.mail(replace(ANA, proven=proven), "en", " kite.example/x ") is True
        email, subject, body = desk.mails[-1]
        assert subject == "invited en" and body.startswith(f"kite example x: open {PAGE}#t=")


@pytest.mark.parametrize("company", ["", "  ", "://", "«»"])
async def test_an_unproven_login_with_no_company_to_name_gets_no_mail(desk, company):
    assert await desk.links.mail(replace(ANA, proven=False), "en", company) is False
    assert desk.mails == []
    assert await desk.links.mail(ANA, "en", company) is True


async def test_no_mail_and_no_token_without_a_sender_or_a_page():
    desk = Desk()
    desk.has_sender = False
    assert desk.links.unavailable() == "no_sender" and await desk.links.mail(ANA, "en") is False
    desk.has_sender = True
    for page in ("", None):
        desk.page = page
        assert desk.links.unavailable() == "no_page" and await desk.links.mail(ANA, "en") is False
    assert desk.mails == [] and desk.kv._r.keys() == []
    desk.page = PAGE
    assert desk.links.unavailable() is None and await desk.links.mail(ANA, "en") is True


@pytest.mark.parametrize("answer", [False, None, 1, {"sent": True}], ids=repr)
async def test_only_true_from_the_sender_is_a_mail_that_left(desk, answer):
    desk.sends = answer
    assert await desk.links.mail(ANA, "en") is False


@pytest.mark.parametrize("page", [
    "http://panel.example/x", "ftp://panel.example/x", "panel.example/x", "//panel.example/x",
    "https:///x", "javascript:alert(1)", "https://panel.example/#x", "https://panel.example/ x",
    "https://panel.example/\nx", "https://[bad/x", 7, b"https://panel.example/x"], ids=repr)
async def test_a_token_goes_to_no_page_that_is_not_https(desk, page):
    desk.page = page
    assert desk.links.unavailable() == "unsafe_page"
    assert await desk.links.mail(ANA, "en") is False and desk.mails == []


async def test_a_page_without_tls_only_by_name(desk):
    desk.page = "http://localhost:3000/new-password"
    for value in (False, None, 1, "yes"):
        assert desk.worker(allow_http=value).unavailable() == "unsafe_page"
    links = desk.worker(allow_http=True)
    assert links.unavailable() is None and await links.mail(ANA, "en") is True
    desk.page = PAGE
    assert links.unavailable() is None
    desk.page = "ftp://localhost/x"
    assert links.unavailable() == "unsafe_page"


# ── the mark and the password ────────────────────────────────────────────────


def test_a_mark_changes_with_the_password_and_with_the_deployment():
    mark = password_mark("salt$old", context=CONTEXT)
    assert mark == hashlib.sha256(b"panel:salt$old").hexdigest()[:16]
    assert mark != password_mark("salt$new", context=CONTEXT)
    assert mark != password_mark("salt$old", context=b"other:")


@pytest.mark.parametrize("mark", ["", "0" * 16, None, 5, b"x", "é" * 16, "\ud800"], ids=ascii)
def test_only_the_mark_of_the_password_matches(mark):
    good = password_mark("salt$old", context=CONTEXT)
    assert mark_matches("salt$old", good, context=CONTEXT) is True
    assert mark_matches("salt$old", good[:-1], context=CONTEXT) is False
    assert mark_matches("salt$old", mark, context=CONTEXT) is False


def test_marks_are_compared_in_constant_time(monkeypatch):
    seen = []

    class Hmac:
        @staticmethod
        def compare_digest(a, b):
            seen.append((a, b))
            return False

    monkeypatch.setattr(module, "hmac", Hmac)
    good = password_mark("salt$old", context=CONTEXT)
    assert mark_matches("salt$old", good, context=CONTEXT) is False and seen == [
        (good.encode(), good.encode())]


@pytest.mark.parametrize("stored", [None, 5, b"salt$old"], ids=repr)
def test_a_mark_needs_a_text_and_a_context(stored):
    with pytest.raises(ValueError, match="^password_hash "):
        password_mark(stored, context=CONTEXT)
    for context in (b"", None, "panel:"):
        with pytest.raises(ValueError, match="^context "):
            password_mark("salt$old", context=context)
        with pytest.raises(ValueError, match="^context "):
            Desk(mark_context=context)


@pytest.mark.parametrize("password,why", [
    ("", "too_short"), ("x" * 11, "too_short"), ("x" * 12, None), ("é" * 12, None),
    ("x" * 1024, None), ("x" * 1025, "too_long"), (None, "too_short"), (b"x" * 20, "too_short"),
], ids=[f"case-{n}" for n in range(8)])
def test_a_password_has_a_shortest_and_a_longest(password, why):
    assert password_problem(password, min_chars=12) == why


def test_the_limits_of_a_password_are_the_deployment_s():
    assert password_problem("x" * 30, min_chars=12, max_chars=20) == "too_long"
    for value in (0, None, True, -1):
        with pytest.raises(ValueError, match="^min_chars "):
            password_problem("x", min_chars=value)


@pytest.mark.parametrize("change,name", [
    ({"store": None}, "store"), ({"ttl_seconds": 0}, "ttl_seconds"),
    ({"ttl_seconds": float("inf")}, "ttl_seconds"), ({"ttl_seconds": None}, "ttl_seconds"),
    ({"prefix": ""}, "prefix")], ids=lambda value: str(value)[:24])
def test_nothing_is_kept_without_a_store_a_prefix_and_an_end(change, name):
    with pytest.raises(ValueError, match=f"^{name} "):
        Desk(**change)


async def test_a_link_belongs_to_a_login():
    with pytest.raises(ValueError, match="^account_id "):
        await Desk().links.issue(replace(ANA, account_id=""))


async def test_nothing_secret_is_written_anywhere(desk, caplog):
    caplog.set_level(logging.DEBUG)
    token = await desk.links.issue(ANA)
    await desk.confirm(token)
    await desk.confirm(token)
    said = caplog.text + repr(ANA) + repr(desk.links)
    for secret in (token, "salt$old", "ana@"):
        assert secret not in said
    assert "login-1" in repr(ANA)
