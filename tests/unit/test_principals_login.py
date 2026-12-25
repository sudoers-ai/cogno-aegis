"""The login behind a token, read again."""

import asyncio
import logging
from types import SimpleNamespace

import pytest

from cogno_aegis.accounts import ANY_TENANT, MIN_ITERATIONS, InMemoryAccountStore
from cogno_aegis.principals import AccessRefused, ActiveLoginCheck, LoginClaims
from cogno_aegis.principals import login as login_module

pytestmark = pytest.mark.filterwarnings("error")


def mark(hashed):
    return "mark:" + hashed


def row(**changes):
    return SimpleNamespace(**{**dict(role="OWNER", tenant_id="acorn", is_global_admin=False,
                                     password_hash="h1", active=True), **changes})


GOOD = LoginClaims("OWNER", "acorn", False, "mark:h1")


class Accounts:
    def __init__(self, **rows):
        self.rows, self.reads, self.error = rows, 0, None

    async def get(self, user_id):
        self.reads += 1
        if self.error is not None:
            raise self.error
        return self.rows.get(user_id)


class Rig:
    def __init__(self, ttl_s=30, **options):
        self.at = 100.0
        self.accounts = Accounts(nara=row())
        self.heard = []
        self.check = ActiveLoginCheck(self.accounts, password_mark=mark, ttl_s=ttl_s,
                                      clock=lambda: self.at, on_refused=self.heard.append, **options)

    async def refused(self, user_id="nara", claims=GOOD):
        with pytest.raises(AccessRefused) as caught:
            await self.check.require_active(user_id, claims)
        assert self.heard[-1] is caught.value and caught.value.actor == user_id
        return caught.value


async def test_a_live_login_passes_and_is_read_once_per_ttl():
    rig = Rig()
    for _ in range(3):
        await rig.check.require_active("nara", GOOD)
    assert rig.accounts.reads == 1 and await rig.check.is_active("nara")
    rig.at += 29.9
    await rig.check.require_active("nara", GOOD)
    assert rig.accounts.reads == 1
    rig.at += 0.1
    await rig.check.require_active("nara", GOOD)
    assert rig.accounts.reads == 2 and rig.heard == []


async def test_a_login_that_is_gone_or_switched_off_is_a_401(caplog):
    rig = Rig()
    for gone in (None, row(active=False), row(active=1), row(active=None), SimpleNamespace(role="OWNER")):
        rig.accounts.rows["nara"] = gone
        refusal = await rig.refused()
        assert (refusal.status, refusal.detail, refusal.reason) == (401, "login inactive", "inactive_login")
        assert refusal.headers == {"WWW-Authenticate": "Bearer"}
        assert await rig.check.current("nara") is None
    assert {r.getMessage() for r in caplog.records} == {"event=access_denied reason=inactive_login"}
    rig.accounts.rows["nara"] = row()
    await rig.check.require_active("nara", GOOD)


async def test_switching_off_is_felt_within_the_ttl_and_at_once_where_it_was_done():
    rig = Rig()
    await rig.check.require_active("nara", GOOD)
    rig.accounts.rows["nara"] = row(active=False)
    await rig.check.require_active("nara", GOOD)
    rig.check.forget("nara")
    await rig.refused()
    rig.check.forget("nobody")


@pytest.mark.parametrize("now, fields", [
    (row(role="CLERK"), ("role",)), (row(tenant_id="birch"), ("tenant_id",)),
    (row(is_global_admin=True), ("is_global_admin",)), (row(password_hash="h2"), ("pw",)),
    (row(role="CLERK", tenant_id=None), ("role", "tenant_id")),
], ids=lambda value: ",".join(value) if isinstance(value, tuple) else "row")
async def test_a_token_that_no_longer_says_what_the_login_is(now, fields, caplog):
    rig = Rig()
    rig.accounts.rows["nara"] = now
    refusal = await rig.refused()
    assert (refusal.status, refusal.detail, refusal.reason) == (401, "login claims stale", "claims_stale")
    assert refusal.fields == fields
    assert caplog.records[-1].getMessage() == f"event=access_denied reason=claims_stale fields={','.join(fields)}"


async def test_a_token_that_claims_less_is_as_stale_as_one_that_claims_more():
    rig = Rig()
    assert (await rig.refused(claims=LoginClaims("CLERK", "acorn", False, "mark:h1"))).fields == ("role",)
    assert (await rig.refused(claims=LoginClaims("OWNER", "acorn", False, None))).fields == ("pw",)


async def test_a_refusal_is_never_decided_on_what_is_remembered():
    rig = Rig()
    await rig.check.require_active("nara", GOOD)
    rig.accounts.rows["nara"] = row(role="CLERK")
    await rig.check.require_active("nara", LoginClaims("CLERK", "acorn", False, "mark:h1"))
    assert rig.accounts.reads == 2
    await rig.refused()
    assert rig.accounts.reads == 3


async def test_a_login_found_gone_is_not_remembered_as_active():
    rig = Rig()
    await rig.check.require_active("nara", GOOD)
    rig.accounts.rows.clear()
    assert (await rig.refused(claims=LoginClaims("CLERK", "acorn", False, "mark:h1"))).status == 401
    assert (await rig.refused()).reason == "inactive_login"


async def test_a_store_that_cannot_answer_is_a_503_and_says_only_its_class(caplog):
    rig = Rig()
    await rig.check.require_active("nara", GOOD)
    rig.accounts.error = RuntimeError("postgres://reader:hidden-word@example.com/accounts")
    rig.check.forget("nara")
    refusal = await rig.refused()
    assert (refusal.status, refusal.detail, refusal.reason) == (503, "login check unavailable",
                                                                "login_store_error")
    assert refusal.error == "RuntimeError" and refusal.headers is None
    assert refusal.__cause__ is None and refusal.__suppress_context__ is True
    assert "hidden-word" not in caplog.text + str(refusal) + repr(refusal)
    assert caplog.records[-1].getMessage() == (
        "event=access_unavailable reason=login_store_error error=RuntimeError")
    with pytest.raises(RuntimeError):
        await rig.check.is_active("nara")


async def test_a_mark_that_fails_is_not_a_pass():
    accounts = Accounts(nara=row())
    check = ActiveLoginCheck(accounts, password_mark=lambda hashed: 1 / 0)
    with pytest.raises(AccessRefused) as caught:
        await check.require_active("nara", GOOD)
    assert caught.value.status == 503


@pytest.mark.parametrize("user_id", ["", "  ", None, 7], ids=repr)
async def test_nobody_is_not_a_login_and_costs_no_read(user_id):
    rig = Rig()
    rig.accounts.rows[user_id] = row()
    assert (await rig.refused(user_id)).reason == "inactive_login"
    assert rig.accounts.reads == 0


async def test_with_no_ttl_every_request_reads():
    rig = Rig(ttl_s=0)
    for _ in range(3):
        await rig.check.require_active("nara", GOOD)
    assert rig.accounts.reads == 3 and rig.check.ttl_s == 0


async def test_a_read_that_was_under_way_when_the_login_changed_is_not_remembered():
    release = asyncio.Event()

    class Slow(Accounts):
        async def get(self, user_id):
            self.reads += 1
            seen = self.rows.get(user_id)
            await release.wait()
            return seen

    accounts = Slow(nara=row())
    check = ActiveLoginCheck(accounts, password_mark=mark, ttl_s=60)
    reading = asyncio.ensure_future(check.require_active("nara", GOOD))
    await asyncio.sleep(0)
    accounts.rows["nara"] = row(active=False)
    check.forget("nara")
    release.set()
    await reading
    with pytest.raises(AccessRefused):
        await check.require_active("nara", GOOD)


async def test_what_is_remembered_is_bounded(monkeypatch):
    monkeypatch.setattr(login_module, "MAX_REMEMBERED_LOGINS", 4)
    rig = Rig()
    for i in range(20):
        rig.accounts.rows[f"login-{i}"] = row()
        await rig.check.require_active(f"login-{i}", GOOD)
        assert len(rig.check._cache) <= 4
    rig.at += 31
    await rig.check.require_active("nara", GOOD)
    rig.accounts.rows["nara"] = row(active=False)
    for i in range(4):
        await rig.check.require_active(f"login-{i}", GOOD)
        assert len(rig.check._cache) <= 4


@pytest.mark.parametrize("ttl", [-1, 60.1, float("nan"), float("inf"), 10 ** 5000, True, "30", None],
                         ids=["negative", "over", "nan", "inf", "huge", "bool", "text", "none"])
def test_a_lifetime_that_is_not_one(ttl):
    with pytest.raises(ValueError):
        ActiveLoginCheck(Accounts(), password_mark=mark, ttl_s=ttl)


def test_the_mark_of_the_password_is_required():
    with pytest.raises(TypeError):
        ActiveLoginCheck(Accounts(), password_mark=None)
    assert ActiveLoginCheck(Accounts(), password_mark=mark, ttl_s=60).ttl_s == 60


async def test_a_hook_that_fails_does_not_change_the_answer(caplog):
    def broken(refusal):
        raise KeyError("private words")

    check = ActiveLoginCheck(Accounts(), password_mark=mark, on_refused=broken)
    with caplog.at_level(logging.WARNING), pytest.raises(AccessRefused) as caught:
        await check.require_active("nara", GOOD)
    assert caught.value.status == 401 and "private words" not in caplog.text
    assert caplog.records[-1].getMessage() == "event=refusal_hook_failed error=KeyError"


async def test_the_account_store_is_read_through_a_view_of_it():
    """`docs/HOST_INTEGRATION.md`: an `AccountStore` wants the company and says nothing of the platform, so
    handed over as it is nobody passes. An account nobody has proven does not pass either way."""
    accounts = InMemoryAccountStore(iterations=MIN_ITERATIONS)
    address = "nara@example.com"
    proven = await accounts.create(email=address, password="a long password", tenant_id="acorn", role="OWNER",
                                   confirmed_address=address)
    invited = await accounts.create(email="ivo@example.com", password="another password", tenant_id="acorn",
                                    role="OWNER", confirmed_address=None)

    class LoginRows:
        async def get(self, user_id):
            account = await accounts.get(user_id, tenant_id=ANY_TENANT)
            if account is None or account.may_log_in is not True:
                return None
            return row(role=account.role, tenant_id=account.tenant_id, password_hash=account.password_hash)

    def claims(account):
        return LoginClaims("OWNER", "acorn", False, mark(account.password_hash))

    for store, answers in ((accounts, (503, 503)), (LoginRows(), (200, 401))):
        check, seen = ActiveLoginCheck(store, password_mark=mark, ttl_s=0), []
        for account in (proven, invited):
            try:
                await check.require_active(account.id, claims(account))
                seen.append(200)
            except AccessRefused as refusal:
                seen.append(refusal.status)
        assert tuple(seen) == answers
