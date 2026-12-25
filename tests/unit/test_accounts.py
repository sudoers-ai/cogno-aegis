"""Unit tests for cogno_aegis.accounts — passwords, unproven addresses, the store, scoped codes."""

import asyncio
import base64
import builtins
import hashlib
import hmac
import logging
from dataclasses import dataclass, replace

import bcrypt
import pytest

from cogno_aegis import accounts as mod
from cogno_aegis.accounts import (
    ANY_TENANT,
    DEFAULT_BCRYPT_COST,
    DEFAULT_ITERATIONS,
    MIN_ITERATIONS,
    UNPROVEN_PREFIX,
    Account,
    AccountStore,
    CodeStore,
    InMemoryAccountStore,
    ScopedCodeStore,
    checked_login,
    has_role,
    hash_password,
    is_password_hash,
    needs_rehash,
    normalize_email,
    read_address,
    stored_address,
    verify_password,
)
from cogno_aegis.errors import AccountConflictError, AegisError

ROUNDS, COST = MIN_ITERATIONS, 6                             # a test does not need the real cost
CHEAP = {"iterations": ROUNDS, "bcrypt_cost": COST}
WORD = "seven green kites"
IRIS = "iris@example.com"
NORTH, SOUTH = "north-co", "south-co"


def _store(**kw):
    return InMemoryAccountStore(**{**CHEAP, **kw})


async def _create(store, email=IRIS, tenant_id=NORTH, *, proven=True, password=WORD, **kw):
    given = {"role": "EDITOR", "confirmed_address": email if proven else None, **kw}
    return await store.create(email=email, password=password, tenant_id=tenant_id, **given)


# ── passwords ────────────────────────────────────────────────────────────────────────
def test_a_password_matches_its_own_hash_and_no_other():
    stored = hash_password(WORD, iterations=ROUNDS)
    assert stored.startswith(f"pbkdf2_sha256${ROUNDS}$") and is_password_hash(stored)
    assert verify_password(WORD, stored) is True
    for other in (WORD + " ", WORD.upper(), "", None, 7, WORD.encode(), WORD + "\ud800"):
        assert verify_password(other, stored) is False
    salts = {hash_password(WORD, iterations=ROUNDS).split("$")[2] for _ in range(3)}
    assert len(salts) == 3 and {len(base64.b64decode(salt)) for salt in salts} == {16}


def test_the_cost_nobody_chose_is_the_high_one():
    stored = hash_password(WORD)
    assert stored.split("$")[1] == str(DEFAULT_ITERATIONS) and DEFAULT_ITERATIONS >= 600_000
    assert verify_password(WORD, stored) is True


def test_the_hash_is_plain_pbkdf2():
    salt = b"0123456789abcdef"
    digest = hashlib.pbkdf2_hmac("sha256", "senha é".encode(), salt, 77)
    stored = "$".join(("pbkdf2_sha256", "77", base64.b64encode(salt).decode(),
                       base64.b64encode(digest).decode()))
    assert verify_password("senha é", stored) is True


def test_an_empty_password_does_not_match_even_its_own_hash():
    salt = b"0123456789abcdef"
    stored = mod._written(77, salt, hashlib.pbkdf2_hmac("sha256", b"", salt, 77))
    assert is_password_hash(stored) and verify_password("", stored) is False


@pytest.mark.parametrize("password", ["", None, 7, b"bytes", "x\ud800", "x" * 4097, "é" * 2049, "\0",
                                      WORD + "\0", "a\0b"],
                         ids=str.split("empty none number bytes surrogate long long-in-bytes nul nul-after "
                                       "nul-inside"))
def test_what_is_no_password_is_not_hashed(password):
    with pytest.raises(ValueError) as err:
        hash_password(password, iterations=ROUNDS)
    assert err.value.__context__ is None
    assert str(err.value) == "a password of 1 to 4096 bytes, with no NUL, is required"


def test_the_longest_password_is_one():
    stored = hash_password("x" * 4096, iterations=ROUNDS)
    assert verify_password("x" * 4096, stored) and not verify_password("x" * 4097, stored)


@pytest.mark.parametrize("other", [WORD + "\0", WORD + "\0" * 9, "\0" + WORD, WORD + "\0" + WORD])
def test_a_password_with_a_nul_is_not_the_one_without_it(other):
    """HMAC pads a short key with NULs and bcrypt repeats it with one in between, so the hashes agree."""
    salt = b"0123456789abcdef"
    own = "$".join(("pbkdf2_sha256", "77", base64.b64encode(salt).decode(), base64.b64encode(
        hashlib.pbkdf2_hmac("sha256", WORD.encode(), salt, 77)).decode()))
    for stored in (own, bcrypt.hashpw(WORD.encode(), bcrypt.gensalt(rounds=4)).decode()):
        assert verify_password(WORD, stored) is True
        assert verify_password(other, stored) is False


@pytest.mark.parametrize("cuts", [True, False], ids=["older", "installed"])
def test_a_password_that_bcrypt_would_cut_does_not_match(monkeypatch, cuts):
    """The older packages check the first 72 bytes and say nothing; a newer one raises."""
    longest = "x" * 70 + "é"                                 # 72 bytes in 71 characters
    stored = bcrypt.hashpw(longest.encode(), bcrypt.gensalt(rounds=4)).decode()
    if cuts:
        real = bcrypt.checkpw
        monkeypatch.setattr(bcrypt, "checkpw", lambda given, hashed: real(given[:72], hashed))
    assert verify_password(longest, stored) is True
    for longer in (longest + "x", longest + "anything at all", longest + longest):
        assert verify_password(longer, stored) is False
    own = hash_password(longest, iterations=ROUNDS)          # and PBKDF2 reads all of it
    assert verify_password(longest, own) and not verify_password(longest + "x", own)


@pytest.mark.parametrize("iterations", [0, 1, -1, MIN_ITERATIONS - 1, True, 1.5, None, "200000", 10 ** 9],
                         ids=str.split("zero one negative low bool float none text huge"))
def test_a_cost_that_protects_nothing_or_nobody_can_pay_is_refused(iterations):
    with pytest.raises(ValueError):
        hash_password(WORD, iterations=iterations)
    with pytest.raises(ValueError):
        asyncio.run(checked_login(None, WORD, iterations=iterations))
    with pytest.raises(ValueError):
        InMemoryAccountStore(iterations=iterations)
    with pytest.raises(ValueError):
        needs_rehash("", iterations=iterations)


@pytest.mark.parametrize("cost", [0, 3, 17, -4, True, 6.0, "6"],
                         ids=str.split("zero low high negative bool float text"))
def test_a_bcrypt_cost_that_is_none_is_refused(cost):
    with pytest.raises(ValueError):
        asyncio.run(checked_login(None, WORD, iterations=ROUNDS, bcrypt_cost=cost))
    with pytest.raises(ValueError):
        InMemoryAccountStore(bcrypt_cost=cost)


def test_the_limits_themselves_are_taken():
    for iterations in (MIN_ITERATIONS, 10_000_000):
        assert not needs_rehash(f"pbkdf2_sha256${iterations}$c2FsdA==$" + "A" * 43 + "=",
                                iterations=iterations)
    for cost in (4, 16, None):
        assert InMemoryAccountStore(bcrypt_cost=cost)
        assert cost is None or is_password_hash(f"$2b${cost:02}$" + "a" * 53)


def test_a_hash_made_with_less_work_or_in_another_scheme_is_to_be_made_again():
    stored = hash_password(WORD, iterations=ROUNDS)
    assert not needs_rehash(stored, iterations=ROUNDS)
    assert needs_rehash(stored) and needs_rehash(stored, iterations=ROUNDS + 1)
    assert not needs_rehash(hash_password(WORD))
    for other in ("$2b$12$" + "a" * 53, "", None, 5, "not a hash", stored[:-4]):
        assert needs_rehash(other, iterations=ROUNDS)


def _broken_hashes():
    algorithm, rounds, salt, digest = hash_password(WORD, iterations=ROUNDS).split("$")
    short = base64.b64encode(base64.b64decode(digest)[:16]).decode()
    return {
        "empty": "", "none": None, "clear": WORD, "number": 5, "name-only": algorithm,
        "algorithm": f"md5${rounds}${salt}${digest}", "short": f"{algorithm}${rounds}${salt}",
        "long": f"{algorithm}${rounds}${salt}${digest}$x", "no-salt": f"{algorithm}${rounds}$${digest}",
        "no-digest": f"{algorithm}${rounds}${salt}$", "half-digest": f"{algorithm}${rounds}${salt}${short}",
        "not-base64": f"{algorithm}${rounds}${salt}${digest[:-2]}!=",
        "base64-and-more": f"{algorithm}${rounds}${salt}${digest[:4]}!{digest[4:]}",
        "zero": f"{algorithm}$0${salt}${digest}", "minus": f"{algorithm}$-1000${salt}${digest}",
        "digits": f"{algorithm}${'9' * 6000}${salt}${digest}",
        "over": f"{algorithm}$99999999${salt}${digest}",
        "other-digits": f"{algorithm}$١٠٠٠${salt}${digest}",
        "underscore": f"{algorithm}$1_000${salt}${digest}",
        "bcrypt-cost": "$2b$17$" + "a" * 53, "bcrypt-no-cost": "$2b$03$" + "a" * 53,
        "bcrypt-short": "$2b$04$abc",
        "bcrypt-kind": "$2x$04$" + "a" * 53}


@pytest.mark.parametrize("stored", _broken_hashes().values(), ids=_broken_hashes().keys())
def test_a_hash_that_does_not_read_matches_nothing(stored):
    assert is_password_hash(stored) is False
    assert verify_password(WORD, stored) is False


@pytest.mark.parametrize("kind", [b"$2a$", b"$2b$", b"$2y$"], ids=["a", "b", "y"])
def test_a_bcrypt_hash_from_elsewhere_still_opens(kind):
    stored = (kind + bcrypt.hashpw(WORD.encode(), bcrypt.gensalt(rounds=4))[4:]).decode()
    assert is_password_hash(stored)
    assert verify_password(WORD, stored) is True
    assert verify_password(WORD + "x", stored) is False
    assert verify_password("a\x00b" + "c" * 200, stored) is False


def test_without_the_package_a_bcrypt_hash_does_not_open_and_the_log_says_why(monkeypatch, caplog):
    stored = bcrypt.hashpw(WORD.encode(), bcrypt.gensalt(rounds=4)).decode()
    real = builtins.__import__

    def missing(name, *a, **kw):
        if name == "bcrypt":
            raise ImportError("no bcrypt here")
        return real(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", missing)
    with caplog.at_level(logging.DEBUG):
        assert verify_password(WORD, stored) is False
    [line] = caplog.records
    assert line.getMessage().startswith("event=bcrypt_unavailable reason=not_installed ")
    assert WORD not in caplog.text and stored not in caplog.text


def test_what_bcrypt_refuses_is_no_match(monkeypatch):
    def refuse(*_a):
        raise ValueError(WORD)
    monkeypatch.setattr(bcrypt, "checkpw", refuse)
    assert verify_password(WORD, "$2b$04$" + "a" * 53) is False


# ── the account ──────────────────────────────────────────────────────────────────────
def _account(**kw):
    return Account(**{"id": "a-1", "email": IRIS, "tenant_id": NORTH, "proven": True, **kw})


def test_an_account_is_unproven_until_somebody_says_otherwise():
    account = Account(id="a-1", email=IRIS, tenant_id=NORTH)
    assert account.active is True and account.proven is False and account.role == ""
    assert not account.may_log_in and replace(account, proven=True).may_log_in


@pytest.mark.parametrize("field", ["active", "proven"])
@pytest.mark.parametrize("value", [False, None, 0, 1, "true", ""])
async def test_only_the_literal_true_lets_an_account_in(field, value):
    account = _account(password_hash=hash_password(WORD, iterations=ROUNDS))
    assert await checked_login(account, WORD, **CHEAP) == account
    assert await checked_login(replace(account, **{field: value}), WORD, **CHEAP) is None


async def test_a_password_that_matches_does_not_open_an_account_that_may_not(monkeypatch):
    monkeypatch.setattr(mod, "verify_password", lambda _password, _stored: True)
    assert await checked_login(_account(proven=False), WORD, **CHEAP) is None
    assert await checked_login(_account(active=False), WORD, **CHEAP) is None
    assert await checked_login(None, WORD, **CHEAP) is None


def test_what_somebody_typed_and_the_hash_stay_out_of_the_repr():
    shown = repr(_account(name="Iris Nobody", password_hash="the-hash", role="EDITOR"))
    assert "a-1" in shown and "EDITOR" in shown
    for hidden in (IRIS, "Iris", "the-hash"):
        assert hidden not in shown


def test_what_an_api_may_show():
    account = _account(name="Iris", role="EDITOR", password_hash="the-hash", identity_id="i-9")
    assert account.public() == {
        "id": "a-1", "email": IRIS, "name": "Iris", "tenant_id": NORTH, "role": "EDITOR",
        "identity_id": "i-9", "active": True}
    assert replace(account, proven=False).public() == account.public()


def test_a_role_is_one_of_those_the_host_names():
    roles = frozenset({"KEEPER", "OWNER"})
    assert has_role(_account(role="keeper"), roles) and has_role(_account(role="OWNER"), roles)
    for role in ("", "EDITOR", "KEEPERS", " KEEPER", "K", None, 5, "\u017fKEEPER", "\u212aEEPER"):
        assert not has_role(_account(role=role), roles)
    assert not has_role(_account(role="KEEPER"), ()) and not has_role(_account(role=""), {""})
    assert not has_role(_account(role="OW\u0149ER"), roles)
    assert "\u0131".upper() == "I" and not has_role(_account(role="ADM\u0131N"), {"ADMIN"})
    with pytest.raises(TypeError):
        has_role(_account(role="KEEPER"), "KEEPER,OWNER")


@pytest.fixture
def work(monkeypatch):
    """The rounds of PBKDF2 and of bcrypt that were really run."""
    done = {"pbkdf2": 0, "bcrypt": 0}
    pbkdf2, hashpw = hashlib.pbkdf2_hmac, bcrypt.hashpw

    def counted_pbkdf2(name, password, salt, iterations):
        done["pbkdf2"] += iterations
        return pbkdf2(name, password, salt, iterations)

    def counted_bcrypt(password, salt):
        out = hashpw(password, salt)                         # one it refuses is no work
        done["bcrypt"] += 2 ** int(salt[4:6])
        return out
    monkeypatch.setattr(mod.hashlib, "pbkdf2_hmac", counted_pbkdf2)
    monkeypatch.setattr(bcrypt, "hashpw", counted_bcrypt)
    monkeypatch.setattr(bcrypt, "checkpw", lambda given, stored: counted_bcrypt(given, stored) == stored)

    def taken():
        out = tuple(done.values())
        done.update(pbkdf2=0, bcrypt=0)
        return out
    return taken


def _old_hash(rounds):
    salt = b"0123456789abcdef"
    return mod._written(rounds, salt, hashlib.pbkdf2_hmac("sha256", WORD.encode(), salt, rounds))


def _bcrypt_hash(cost):
    return bcrypt.hashpw(WORD.encode(), bcrypt.gensalt(rounds=cost)).decode()


@pytest.mark.parametrize("password", ["another word", WORD, "", "x" * 100, "a\x00b", "x" * 5000],
                         ids=str.split("wrong right empty over-72 nul too-long"))
async def test_a_login_costs_the_same_whoever_is_asked_about(work, password):
    good = _account(password_hash=hash_password(WORD, iterations=ROUNDS))
    asked = {
        "good": good, "nobody": None, "switched off": replace(good, active=False),
        "unproven": replace(good, proven=False), "no hash": replace(good, password_hash=""),
        "not a hash": replace(good, password_hash="not a hash"),
        **{f"pbkdf2 {n}": replace(good, password_hash=_old_hash(n)) for n in (1, 77, ROUNDS - 1)},
        **{f"bcrypt {n}": replace(good, password_hash=_bcrypt_hash(n)) for n in (4, 5, COST)}}
    work()
    costs, opened = {}, set()
    for name, account in asked.items():
        if await checked_login(account, password, **CHEAP):
            opened.add(name)
        costs[name] = work()
    assert len(set(costs.values())) == 1, costs
    if password in ("another word", WORD):
        assert costs["nobody"] == (ROUNDS, 2 ** COST)
    assert opened == ({name for name in asked if name.split()[0] in ("good", "pbkdf2", "bcrypt")}
                      if password == WORD else set())


async def test_a_password_that_bcrypt_would_cut_costs_the_same_too(work, monkeypatch):
    for name in ("hashpw", "checkpw"):                       # as the older packages do
        real = getattr(bcrypt, name)
        monkeypatch.setattr(bcrypt, name, lambda given, stored, real=real: real(given[:72], stored))
    own = _account(password_hash=hash_password(WORD, iterations=ROUNDS))
    costs = set()
    for account in (None, own, replace(own, password_hash=_bcrypt_hash(4)), replace(own, active=False)):
        work()
        assert await checked_login(account, "x" * 100, **CHEAP) is None
        costs.add(work())
    assert costs == {(ROUNDS, 0)}


async def test_the_store_asks_for_the_cost_it_was_given(work):
    store = _store(iterations=ROUNDS + 5)
    await _create(store)
    work()
    for email in (IRIS, "rob@example.com", "not an address", None):
        assert await store.authenticate(email, "another word") is None
        assert work() == (ROUNDS + 5, 2 ** COST), email


async def test_the_cost_nobody_chose_covers_the_usual_bcrypt(work, monkeypatch):
    spent = []
    monkeypatch.setattr(mod, "_checked_at_full_cost", lambda *given: spent.append(given[2:]) or False)
    await checked_login(None, WORD)
    await InMemoryAccountStore().authenticate(IRIS, WORD)
    assert spent == [(DEFAULT_ITERATIONS, DEFAULT_BCRYPT_COST)] * 2 and DEFAULT_BCRYPT_COST >= 12


async def test_a_host_with_no_bcrypt_hash_spends_nothing_on_one(work, caplog):
    account = _account(password_hash=_bcrypt_hash(4))
    own = replace(account, password_hash=hash_password(WORD, iterations=ROUNDS))
    work()
    with caplog.at_level(logging.DEBUG):
        assert await checked_login(None, WORD, iterations=ROUNDS, bcrypt_cost=None) is None
        assert work() == (ROUNDS, 0) and caplog.records == []
        assert await checked_login(own, WORD, iterations=ROUNDS, bcrypt_cost=None) is own
        assert work() == (ROUNDS, 0) and caplog.records == []
        assert await checked_login(account, WORD, iterations=ROUNDS, bcrypt_cost=None) is None
        assert work() == (ROUNDS, 0)
    [line] = caplog.records
    assert line.getMessage().startswith("event=bcrypt_unavailable reason=switched_off ")
    assert IRIS not in caplog.text and "$2b$" not in caplog.text


async def test_without_the_package_a_login_still_costs_the_same(work, monkeypatch):
    good = _account(password_hash=hash_password(WORD, iterations=ROUNDS))
    other = replace(good, password_hash=_bcrypt_hash(4))
    real = builtins.__import__

    def missing(name, *a, **kw):
        if name == "bcrypt":
            raise ImportError("no bcrypt here")
        return real(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", missing)
    work()
    for account, opens in ((good, True), (other, False), (None, False)):
        assert bool(await checked_login(account, WORD, **CHEAP)) is opens
        assert work() == (ROUNDS, 0)


async def test_a_hash_is_compared_in_constant_time(monkeypatch):
    real, seen = hmac.compare_digest, []
    monkeypatch.setattr("cogno_aegis.hmac_auth.hmac.compare_digest",
                        lambda a, b: seen.append((a, b)) or real(a, b))
    stored = hash_password(WORD, iterations=ROUNDS)
    assert verify_password(WORD, stored) and not verify_password("another word", stored)
    assert len(seen) == 2 and all(base64.b64encode(b).decode() == stored.split("$")[3] for _a, b in seen)
    store = _store()
    account = await _create(store)
    seen.clear()
    assert not await store.change_password(account.id, stored, stored, confirmed_address=None)
    assert seen == [(account.password_hash.encode(), stored.encode())]


# ── the address ──────────────────────────────────────────────────────────────────────
def test_one_form_of_an_address():
    assert normalize_email("  Iris@Example.COM\n") == IRIS
    assert normalize_email("josé@example.com") == "josé@example.com"


@pytest.mark.parametrize("value", [
    None, 5, "", " ", "iris", "@example.com", "iris@", "a@b@example.com", "iris @example.com",
    "iris@example.com,rob@example.com", "iris@example.com rob@example.com",
    "Iris <iris@example.com>", '"a:b"@example.com', "unproven:north-co:iris@example.com",
    "iris@example.com;", "iris@example.com\r\nBcc: rob@example.com", "iris\x00@example.com",
    "\u212aate@example.com", "i" * 320 + "@example.com"])
async def test_what_is_not_one_plain_address_belongs_to_nobody(value):
    with pytest.raises(ValueError) as err:
        normalize_email(value)
    assert str(err.value) == "one plain e-mail address is required"
    store = _store()
    with pytest.raises(ValueError):
        await _create(store, value)
    await _create(store)
    await _create(store, tenant_id=SOUTH, proven=False)
    assert await store.get_by_email(value) is None and await store.list_unproven(value) == []
    assert await store.authenticate(value, WORD) is None


def test_the_longest_address_is_still_one():
    longest = "i" * (320 - len("@example.com")) + "@example.com"
    assert normalize_email(longest) == longest
    with pytest.raises(ValueError):
        normalize_email("i" + longest)


@pytest.mark.parametrize("kept", ["", "no address", None], ids=["empty", "text", "none"])
def test_what_is_no_address_is_not_the_address_of_a_row_that_has_none(kept):
    assert mod._is_address_of(IRIS.upper(), _account()) is True
    for confirmed in (kept, None, "", True, "rob@example.com", IRIS):
        assert mod._is_address_of(confirmed, _account(email=kept)) is False


def test_an_unproven_address_is_kept_inside_its_company():
    account = _account(email=" Iris@Example.com", tenant_id="Co:1", proven=False)
    assert stored_address(account) == f"{UNPROVEN_PREFIX}Co:1:{IRIS}"
    assert read_address(stored_address(account)) == (IRIS, False)
    assert stored_address(replace(account, proven=True)) == IRIS
    assert read_address(IRIS) == (IRIS, True)
    assert stored_address(replace(account, proven=1)) == stored_address(account)
    assert read_address(UNPROVEN_PREFIX) == ("", False)      # broken, and still not proven


@pytest.mark.parametrize("tenant", ["", "  ", None, 5])
def test_an_invitation_from_no_company_has_no_address(tenant):
    with pytest.raises(ValueError):
        stored_address(_account(tenant_id=tenant, proven=False))
    if not isinstance(tenant, str):
        with pytest.raises(ValueError):
            stored_address(_account(tenant_id=tenant))


# ── the store ────────────────────────────────────────────────────────────────────────
def test_the_store_fits_its_protocol():
    assert isinstance(_store(), AccountStore)


async def test_an_account_is_made_found_and_logs_in():
    store = _store()
    made = await _create(store, " Iris@Example.com ", name="Iris", identity_id="i-9")
    assert (made.email, made.tenant_id, made.role, made.name) == (IRIS, NORTH, "EDITOR", "Iris")
    assert made.password_hash.split("$")[1] == str(ROUNDS)
    assert await store.get_by_email("IRIS@example.com") == made
    assert await store.get(made.id, tenant_id=NORTH) == made
    assert await store.authenticate(IRIS, WORD) == made
    assert await store.authenticate(IRIS, WORD + "x") is None
    assert await store.authenticate("rob@example.com", WORD) is None


async def test_an_address_and_an_identity_are_taken_once():
    store = _store()
    await _create(store, identity_id="i-9")
    for kw, reason in (({}, "address_taken"), ({"tenant_id": SOUTH}, "address_taken"),
                       ({"email": "rob@example.com", "identity_id": "i-9"}, "identity_linked")):
        with pytest.raises(AccountConflictError) as err:
            await _create(store, **kw)
        assert err.value.reason == reason
        assert isinstance(err.value, ValueError) and isinstance(err.value, AegisError)
        assert "@" not in f"{err.value}{err.value!r}"
    await _create(store, "rob@example.com", SOUTH, identity_id="i-9")      # another company's i-9
    for n in range(2):                                       # no identity is not an identity
        await _create(store, f"extra{n}@example.com")
        await _create(store, f"blank{n}@example.com", identity_id="")
    assert len(await store.list_accounts(ANY_TENANT)) == 6


async def test_an_account_without_a_company_or_a_password_is_not_made():
    store = _store()
    for kw in ({"tenant_id": None}, {"tenant_id": "", "proven": False}, {"password": ""}):
        with pytest.raises(ValueError):
            await _create(store, **kw)
    assert (await _create(store, tenant_id="")).tenant_id == ""       # the deployment's own
    with pytest.raises(TypeError):
        await store.create(email="rob@example.com", password=WORD, tenant_id=NORTH, role="EDITOR")


@pytest.mark.parametrize("confirmed", ["rob@example.com", "", True, 1, "yes", b"iris@example.com",
                                       "unproven:north-co:iris@example.com",
                                       "iris@example.com,rob@example.com"])
async def test_an_account_is_not_made_for_an_address_other_than_the_confirmed_one(confirmed):
    store = _store()
    with pytest.raises(AccountConflictError) as err:
        await _create(store, confirmed_address=confirmed)
    assert err.value.reason == "address_unconfirmed" and await store.list_accounts(ANY_TENANT) == []
    assert (await _create(store, confirmed_address=" Iris@Example.com ")).proven is True


async def test_of_two_at_once_one_is_made():
    store = _store()
    made = await asyncio.gather(*(_create(store, tenant_id=t) for t in (NORTH, SOUTH)),
                                return_exceptions=True)
    assert sorted(type(m).__name__ for m in made) == ["Account", "AccountConflictError"]


async def test_a_company_reads_only_its_own():
    store = _store()
    here = await _create(store)
    there = await _create(store, "rob@example.com", SOUTH)
    root = await _create(store, "ada@example.com", "")
    assert await store.list_accounts(NORTH) == [here]
    assert await store.list_accounts(ANY_TENANT) == [root, here, there]
    for nobody in ("", " ", None, "any", 0):
        assert await store.list_accounts(nobody) == []
        assert await store.get(here.id, tenant_id=nobody) is None
        assert await store.get(root.id, tenant_id=nobody) is None
        assert await store.delete(root.id, tenant_id=nobody) is False
    assert await store.get(there.id, tenant_id=NORTH) is None
    assert await store.delete(there.id, tenant_id=NORTH) is False
    assert await store.get(there.id, tenant_id=ANY_TENANT) == there
    assert await store.delete(there.id, tenant_id=SOUTH) is True
    for tenant in (SOUTH, ANY_TENANT):
        assert await store.get(there.id, tenant_id=tenant) is None
        assert await store.delete(there.id, tenant_id=tenant) is False
    assert await store.list_accounts(ANY_TENANT) == [root, here]


async def test_a_host_brings_an_account_of_its_own():
    @dataclass(frozen=True)
    class Login(Account):
        tenant_id: str = ""
        theme: str = "plain"
    store = _store(account_type=Login)
    made = await _create(store)
    assert isinstance(made, Login) and made.theme == "plain"
    await store.put(replace(made, theme="dark"))
    assert (await store.get(made.id, tenant_id=NORTH)).theme == "dark"


# ── an address somebody else typed ───────────────────────────────────────────────────
async def test_an_invited_account_opens_nothing_and_holds_no_address():
    store = _store()
    invited = await _create(store, proven=False)
    assert invited.proven is False
    assert await store.get_by_email(IRIS) is None
    assert await store.authenticate(IRIS, WORD) is None
    assert await store.authenticate(stored_address(invited), WORD) is None
    assert await store.list_unproven(" IRIS@example.com") == [invited]
    other = await _create(store, tenant_id=SOUTH, proven=False)           # nobody is in the way
    assert await store.list_unproven(IRIS) == [invited, other]
    with pytest.raises(AccountConflictError):                             # one per company
        await _create(store, proven=False)
    hers = await _create(store, tenant_id="her-own")
    assert await store.get_by_email(IRIS) == hers
    assert await store.get(invited.id, tenant_id=NORTH) == invited         # nothing was written on it


async def test_what_was_mailed_to_the_address_is_what_proves_it():
    store = _store()
    invited = await _create(store, proven=False)
    new = hash_password("a word of hers", iterations=ROUNDS)
    for confirmed in (None, False, True, 1, "", "yes", "rob@example.com", stored_address(invited)):
        assert not await store.change_password(invited.id, new, invited.password_hash,
                                               confirmed_address=confirmed)
    with pytest.raises(TypeError):
        await store.change_password(invited.id, new, invited.password_hash)
    assert await store.get(invited.id, tenant_id=NORTH) == invited
    assert await store.change_password(invited.id, new, invited.password_hash,
                                       confirmed_address=" Iris@example.com")
    hers = await store.authenticate(IRIS, "a word of hers")
    assert hers == replace(invited, password_hash=new, proven=True)
    assert await store.list_unproven(IRIS) == []


async def test_a_link_mailed_to_one_address_never_proves_another():
    """The company invites itself, keeps the link, and then writes somebody else's address."""
    store, theirs = _store(), "invited@example.com"
    invited = await _create(store, theirs, proven=False)
    await store.put(replace(invited, email=IRIS))
    new = hash_password("a word of theirs", iterations=ROUNDS)
    assert not await store.change_password(invited.id, new, invited.password_hash,
                                           confirmed_address=theirs)
    assert await store.get_by_email(IRIS) is None and await store.get_by_email(theirs) is None
    assert await store.authenticate(IRIS, "a word of theirs") is None
    now = await store.get(invited.id, tenant_id=NORTH)
    assert now.proven is False and now.password_hash == invited.password_hash
    assert await store.change_password(invited.id, new, invited.password_hash, confirmed_address=IRIS)


async def test_a_link_mailed_to_an_address_the_account_left_changes_no_password():
    store = _store()
    account = await _create(store)
    moved = replace(account, email="iris.moved@example.com", proven=False)
    await store.put(moved)
    new = hash_password("a second word", iterations=ROUNDS)
    assert not await store.change_password(account.id, new, account.password_hash, confirmed_address=IRIS)
    assert await store.change_password(account.id, new, account.password_hash,
                                       confirmed_address=moved.email)
    assert not await store.change_password(account.id, account.password_hash, new,
                                           confirmed_address=IRIS)          # proven, and it moved
    assert await store.authenticate(moved.email, "a second word")


async def test_the_code_of_one_company_proves_nothing_once_the_address_is_somebodys():
    store = _store()
    a, b = [await _create(store, tenant_id=t, proven=False) for t in (NORTH, SOUTH)]
    new = hash_password("a word of hers", iterations=ROUNDS)
    assert await store.change_password(b.id, new, b.password_hash, confirmed_address=IRIS)
    assert not await store.change_password(a.id, new, a.password_hash, confirmed_address=IRIS)
    assert (await store.authenticate(IRIS, "a word of hers")).tenant_id == SOUTH
    assert (await store.get(a.id, tenant_id=NORTH)) == a


async def test_a_password_changes_once_for_one_link():
    store = _store()
    account = await _create(store)
    one, two = (hash_password(word, iterations=ROUNDS) for word in ("first word", "second word"))
    change = store.change_password
    for wrong in ("", None, two, account.password_hash + "x"):
        assert not await change(account.id, one, wrong, confirmed_address=IRIS)
    assert not await change("nobody", one, account.password_hash, confirmed_address=IRIS)
    assert await change(account.id, one, account.password_hash, confirmed_address=None)
    assert not await change(account.id, two, account.password_hash, confirmed_address=IRIS)
    now = await store.get(account.id, tenant_id=NORTH)
    assert now == replace(account, password_hash=one)
    with pytest.raises(ValueError) as err:
        await change(account.id, "a clear word", one, confirmed_address=IRIS)
    assert "clear" not in str(err.value)
    await store.put(replace(now, active=False))
    assert not await change(account.id, two, one, confirmed_address=IRIS)


async def test_an_account_with_no_hash_is_not_opened_by_a_missing_one():
    store = _store()
    await store.put(_account(password_hash=""))
    new = hash_password(WORD, iterations=ROUNDS)
    assert not await store.change_password("a-1", new, "", confirmed_address=IRIS)


async def test_put_writes_an_account_as_it_is():
    store = _store()
    old = _account(email="Iris@Example.com", password_hash="$2b$12$from-elsewhere")
    await store.put(old)
    kept = await store.get("a-1", tenant_id=NORTH)
    assert kept == replace(old, email=IRIS) and await store.get_by_email(IRIS) == kept
    await store.put(replace(kept, active=False, role="READER"))
    assert (await store.get("a-1", tenant_id=NORTH)).role == "READER"
    for clash, reason in ((_account(id="a-2", tenant_id=SOUTH), "address_taken"),):
        with pytest.raises(AccountConflictError) as err:
            await store.put(clash)
        assert err.value.reason == reason
    await store.put(_account(id="a-2", email="rob@example.com", identity_id="i-9"))
    with pytest.raises(AccountConflictError) as err:
        await store.put(replace(kept, identity_id="i-9"))
    assert err.value.reason == "identity_linked"


async def test_put_proves_no_address():
    store = _store()
    invited = await _create(store, proven=False)
    held = await _create(store, "rob@example.com", SOUTH)
    for change in (replace(invited, proven=True), replace(held, email="ada@example.com")):
        with pytest.raises(AccountConflictError) as err:
            await store.put(change)
        assert err.value.reason == "address_unconfirmed"
    await store.put(replace(held, email="ada@example.com", proven=False))      # to be confirmed
    assert await store.get_by_email("ada@example.com") is None
    assert await store.get_by_email("rob@example.com") is None


# ── one-time codes ───────────────────────────────────────────────────────────────────
class _Codes:
    def __init__(self):
        self.kept = {}

    async def set(self, key, value, ttl_seconds):
        self.kept[key] = (value, ttl_seconds)

    async def get(self, key):
        return self.kept.get(key, (None,))[0]

    async def delete(self, key):
        self.kept.pop(key, None)

    async def incr(self, key, ttl_seconds):
        count = int(self.kept.get(key, ("0",))[0]) + 1
        self.kept[key] = (str(count), ttl_seconds)
        return count

    async def exists(self, key):
        return key in self.kept


async def test_a_code_opens_the_door_and_the_company_it_was_sent_for():
    codes, key = _Codes(), f"code:{IRIS}"
    views = [ScopedCodeStore(codes, door=door, tenant_id=tenant)
             for door in ("join", "raise") for tenant in (None, NORTH, SOUTH)]
    assert all(isinstance(view, CodeStore) for view in views)
    for n, view in enumerate(views):
        await view.set(key, f"{n:06}", 600)
        assert await view.incr(f"tries:{IRIS}", 600) == 1             # and its tries are its own
    assert len(codes.kept) == 2 * len(views)
    for n, view in enumerate(views):
        assert await view.get(key) == f"{n:06}" and await view.exists(key)
    await views[0].delete(key)
    assert not await views[0].exists(key) and await views[0].get(key) is None
    assert [await view.exists(key) for view in views[1:]] == [True] * 5
    assert await codes.get(key) is None                      # none of them is a bare code
    assert {ttl for _value, ttl in codes.kept.values()} == {600}


async def test_no_company_reads_a_code_by_the_shape_of_its_name():
    codes = _Codes()
    pairs = [("a", "b:k"), ("a:b", "k"), (None, "a:b:k"), ("-", "a:b:k"), ("1:a", "b:k"),
             ("1", "a:b:k")]
    for n, (tenant, key) in enumerate(pairs):
        await ScopedCodeStore(codes, door="join", tenant_id=tenant).set(key, str(n), 60)
    assert len(codes.kept) == len(pairs)


@pytest.mark.parametrize("change", [{"door": ""}, {"door": " "}, {"door": "a:b"}, {"door": None},
                                    {"tenant_id": ""}, {"tenant_id": "  "}, {"tenant_id": 5}])
def test_a_door_or_a_company_that_went_missing_is_refused(change):
    with pytest.raises(ValueError):
        ScopedCodeStore(_Codes(), **{"door": "join", "tenant_id": NORTH, **change})
    with pytest.raises(TypeError):
        ScopedCodeStore(_Codes(), door="join")
    with pytest.raises(TypeError):
        ScopedCodeStore(None, door="join", tenant_id=NORTH)
