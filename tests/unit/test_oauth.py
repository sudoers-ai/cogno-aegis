"""Unit tests for cogno_aegis.oauth — the vault, the signed state, the exchange, the scopes.

No network: the exchange runs over an ``httpx`` mock transport."""

import asyncio
import builtins
import hashlib
import hmac
import logging
import math
import re
import ssl
import urllib.parse

import httpx
import pytest

from cogno_aegis import AegisError, Cipher, DecryptionError, generate_secret, hmac_sign
from cogno_aegis.errors import MissingExtraError, OAuthExchangeError
from cogno_aegis.oauth import (
    CLIENT_JSON_MISSING,
    CLIENT_JSON_SERVICE_ACCOUNT,
    GOOGLE_AUTH_URL,
    GOOGLE_TOKEN_URL,
    InMemoryOAuthVault,
    InMemoryUsedStates,
    OAuthCredentials,
    OAuthTokens,
    OAuthVault,
    TextCipher,
    UsedStates,
    build_google_auth_url,
    exchange_google_code,
    feature_status,
    google_client_credentials,
    granted_scopes,
    holds_scope,
    missing_scopes,
    read_token_response,
    sign_oauth_state,
    verify_oauth_state,
)

READ, WRITE, SEND = "files.read", "files.write", "mail.send"
SECRET = "a-long-state-secret"
CLOCK = 1_750_000_000.0
MINE, ANOTHERS = "a-cookie-of-this-browser", "a-cookie-of-some-other-one"


def _vault(**kw):
    kw.setdefault("cipher", Cipher(key=bytes(range(32))))
    return InMemoryOAuthVault(**kw)


# ── the vault ────────────────────────────────────────────────────────────────────────
def test_the_vault_and_the_cipher_fit_their_protocols():
    assert isinstance(_vault(), OAuthVault)
    assert isinstance(Cipher(key=bytes(32)), TextCipher)


def test_a_vault_without_a_cipher_has_to_be_written_down():
    with pytest.raises(TypeError):
        InMemoryOAuthVault()


async def test_credentials_and_tokens_come_back_as_they_were_kept():
    vault = _vault()
    assert await vault.status("north") == []
    assert await vault.get_credentials("north", "google") is None
    assert await vault.get_tokens("north", "google") is None

    await vault.set_credentials("north", "google", "client-7", "shh")
    assert await vault.status("north") == [
        {"provider": "google", "has_credentials": True, "connected": False}]
    held = OAuthTokens("access-1", "refresh-1", 99.5, f"{READ} {SEND}")
    await vault.set_tokens("north", "google", held)
    assert await vault.get_tokens("north", "google") == held
    assert await vault.get_credentials("north", "google") == OAuthCredentials("client-7", "shh")

    await vault.disconnect("north", "google")
    assert await vault.get_tokens("north", "google") is None
    assert await vault.status("north") == [
        {"provider": "google", "has_credentials": True, "connected": False}]
    await vault.disconnect("north", "google")                # again, with nothing there


async def test_everything_secret_is_encrypted_where_it_is_kept():
    vault = _vault()
    await vault.set_credentials("north", "google", "client-7", "shh")
    await vault.set_tokens("north", "google", OAuthTokens("access-1", "refresh-1", 5.0, READ))
    creds, tokens = vault._creds[("north", "google")], vault._tokens[("north", "google")]
    assert creds.client_id == "client-7" and tokens.expires_at == 5.0
    for kept in (creds.client_secret, tokens.access_token, tokens.refresh_token, tokens.scopes):
        assert Cipher.is_encrypted(kept)
    # a blank is stored blank, so "not recorded" is still readable
    await vault.set_tokens("north", "google", OAuthTokens("access-1"))
    assert vault._tokens[("north", "google")].scopes == ""


async def test_a_cipher_that_looks_empty_still_encrypts():
    class Falsy:
        def __bool__(self):
            return False

        def encrypt(self, plaintext):
            return "sealed:" + plaintext

        def decrypt(self, value):
            return value[len("sealed:"):]

    vault = _vault(cipher=Falsy())
    await vault.set_tokens("north", "google", OAuthTokens("access-1"))
    assert vault._tokens[("north", "google")].access_token == "sealed:access-1"
    assert (await vault.get_tokens("north", "google")).access_token == "access-1"


async def test_a_value_the_cipher_cannot_open_raises():
    vault = _vault()
    await vault.set_tokens("north", "google", OAuthTokens("access-1"))
    vault._cipher = Cipher(key=bytes(32))
    with pytest.raises(DecryptionError):
        await vault.get_tokens("north", "google")


async def test_no_cipher_keeps_the_text_as_it_came():
    vault = _vault(cipher=None)
    await vault.set_credentials("north", "google", "client-7", "shh")
    assert vault._creds[("north", "google")].client_secret == "shh"
    assert (await vault.get_credentials("north", "google")).client_secret == "shh"


async def test_one_tenant_never_reads_anothers():
    vault = _vault()
    await vault.set_credentials("north", "google", "client-7", "shh")
    await vault.set_tokens("north", "google", OAuthTokens("access-1"))
    for tenant, provider in (("south", "google"), ("north", "other"), ("", "google"), ("north", "")):
        assert await vault.get_tokens(tenant, provider) is None
        assert await vault.get_credentials(tenant, provider) is None
    assert await vault.status("south") == [] and await vault.status("") == []
    await vault.disconnect("south", "google")
    assert await vault.get_tokens("north", "google") is not None


@pytest.mark.parametrize("tenant, provider", [("", "google"), ("  ", "google"), (None, "google"),
                                              ("north", ""), ("north", None)])
async def test_nothing_is_written_under_no_name(tenant, provider):
    vault = _vault()
    with pytest.raises(ValueError):
        await vault.set_credentials(tenant, provider, "client-7", "shh")
    with pytest.raises(ValueError):
        await vault.set_tokens(tenant, provider, OAuthTokens("access-1"))
    assert vault._creds == {} and vault._tokens == {}


async def test_a_row_with_no_access_token_is_not_connected():
    vault = _vault()
    await vault.set_tokens("north", "google", OAuthTokens(""))
    assert (await vault.status("north"))[0]["connected"] is False


def test_no_secret_in_a_repr():
    shown = repr(OAuthCredentials("client-7", "shh-secret")) + repr(
        OAuthTokens("access-1", "refresh-1", 3.0, "scope-text"))
    assert "client-7" in shown and "3.0" in shown
    for hidden in ("shh-secret", "access-1", "refresh-1", "scope-text"):
        assert hidden not in shown


# ── the state ────────────────────────────────────────────────────────────────────────
def _mint(provider="google", tenant="north", secret=SECRET, *, browser=MINE, now=CLOCK):
    return sign_oauth_state(provider, tenant, secret, browser=browser, now=now)


async def _read(state, secret=SECRET, **kw):
    given = {"provider": "google", "browser": MINE, "used": InMemoryUsedStates(), "max_age": 90,
             "now": CLOCK, **kw}
    return await verify_oauth_state(state, secret, **given)


def _forged(payload, *, secret=SECRET, browser=MINE):
    """What only somebody with the secret could write, to reach what is read after the signature. It is
    signed with the standard library: :func:`hmac_sign` refuses the blank secrets a forger would try."""
    signed = f"cogno-aegis:oauth-state:{payload}:{browser}".encode()
    return f"{payload}:{hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()}"


async def test_a_signed_state_reads_back():
    state = _mint()
    assert re.fullmatch(r"google:north:1750000000:[\w-]{22}:[0-9a-f]{64}", state)
    assert await _read(state, now=CLOCK + 90) == ("google", "north")
    assert await _read(state, now=CLOCK + 90.5) is None
    assert await _read(state, max_age=0.5) == ("google", "north")
    assert await _read(_forged("google:north:1750000000:serial")) == ("google", "north")


async def test_the_clock_of_the_machine_is_the_default():
    state = sign_oauth_state("google", "north", SECRET, browser=MINE)
    assert await _read(state, max_age=30, now=None) == ("google", "north")
    assert await _read(_mint(), max_age=30, now=None) is None


async def test_a_state_minted_in_one_browser_is_refused_in_another():
    state, used = _mint(), InMemoryUsedStates()
    for browser in (ANOTHERS, MINE + "x", MINE.upper(), None, "", " " * 20, "short", b"x" * 20,
                    MINE.encode(), 7, "\ud800" * 20, "x" * 5000):
        assert await _read(state, browser=browser, used=used) is None
    assert await _read(state, used=used) == ("google", "north")     # and it was not spent on them
    assert MINE not in state


@pytest.mark.parametrize("browser", [None, "", "short", " " * 16, "\u200b" * 16, "\0" * 16, 7],
                         ids=str.split("none empty short blank zero-width nul number"))
async def test_a_browser_that_holds_no_secret_is_no_browser_even_if_it_was_signed(browser):
    state = _forged("google:north:1750000000:serial", browser=browser)
    assert await _read(state, browser=browser) is None


async def test_a_state_is_good_once():
    state, used = _mint(), InMemoryUsedStates()
    assert await _read(state, used=used) == ("google", "north")
    assert await _read(state, used=used) is None
    assert await _read(_mint(), used=used) == ("google", "north")   # the next one is another


async def test_of_two_callbacks_at_once_one_is_answered():
    state, used = _mint(), InMemoryUsedStates()
    answers = await asyncio.gather(*(_read(state, used=used) for _ in range(5)))
    assert sorted(answers, key=str) == [("google", "north")] + [None] * 4


async def test_a_state_of_another_provider_is_not_for_this_callback():
    state, used = _mint("other"), InMemoryUsedStates()
    for provider in ("google", "", None, "Other"):
        assert await _read(state, provider=provider, used=used) is None
    assert await _read(state, provider="other", used=used) == ("other", "north")


class _Ledger:
    def __init__(self, answer):
        self.answer, self.asked = answer, []

    async def claim(self, key, ttl_seconds):
        self.asked.append((key, ttl_seconds))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.mark.parametrize("answer", [False, None, 0, 1, "OK", RuntimeError("words of the store")],
                         ids=str.split("used none zero one text broken"))
async def test_only_a_true_from_the_store_makes_a_state_good(answer, caplog):
    with caplog.at_level(logging.DEBUG):
        assert await _read(_mint(), used=_Ledger(answer)) is None
    said = [r.getMessage() for r in caplog.records]
    broken = isinstance(answer, Exception)
    assert said == (["event=oauth_state_unclaimed error=RuntimeError"] if broken else [])
    assert all(r.exc_info is None for r in caplog.records)


async def test_a_used_state_is_remembered_for_longer_than_it_could_be_accepted():
    ledger, state = _Ledger(True), _mint(now=CLOCK + 60)
    assert await _read(state, used=ledger, max_age=90.5) == ("google", "north")
    [(key, ttl)] = ledger.asked
    assert key == "oauth-state:" + state.rpartition(":")[2] and "north" not in key
    assert isinstance(ttl, int) and ttl >= 60 + 90.5 + 60


async def test_the_store_is_asked_only_about_a_state_that_is_otherwise_good():
    ledger = _Ledger(True)
    for state, kw in ((_mint()[:-1] + "x", {}), (_mint(), {"browser": ANOTHERS}),
                      (_mint(), {"provider": "other"}), (_mint(), {"now": CLOCK + 91})):
        assert await _read(state, used=ledger, **kw) is None
    assert ledger.asked == []


async def test_a_callback_says_where_the_used_states_are():
    assert isinstance(InMemoryUsedStates(), UsedStates)
    for used in (None, object(), {}):
        with pytest.raises(TypeError):
            await _read(_mint(), used=used)
    with pytest.raises(TypeError):
        await verify_oauth_state(_mint(), SECRET, provider="google", browser=MINE, max_age=90)
    with pytest.raises(TypeError):
        sign_oauth_state("google", "north", SECRET)


async def test_the_memory_forgets_a_state_only_when_its_time_is_over(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr("cogno_aegis.oauth.time.monotonic", lambda: clock[0])
    used = InMemoryUsedStates()
    assert await used.claim("a", 10) is True
    clock[0] = 109.9
    assert await used.claim("a", 10) is False and await used.claim("b", 10) is True
    clock[0] = 110.0
    assert await used.claim("a", 10) is True
    clock[0] = 300.0
    assert await used.claim("c", 10) is True and set(used._until) == {"c"}


@pytest.mark.parametrize("change", [
    lambda s: s.replace("north", "south"),
    lambda s: s.replace("google", "other"),
    lambda s: s.replace("1750000000", "1750000060"),
    lambda s: s[:-66] + ("A" if s[-66] != "A" else "B") + s[-65:],
    lambda s: s[:-1] + ("0" if s[-1] != "0" else "1"),
    lambda s: s[:-64],
    lambda s: s.upper(),
    lambda s: s + ":x",
    lambda s: s + "\ud800",
    lambda s: s.replace("north", "nor\ud800"),
    lambda s: s.replace("north", "nörth"),
    lambda s: s.encode(),
    lambda s: None,
    lambda s: 7,
    lambda s: "",
    lambda s: "google:north",
    lambda s: ":" * 5000,
], ids=str.split("tenant provider time serial signature unsigned upper longer surrogate-signature "
                 "surrogate-tenant accent bytes none number empty short colons"))
async def test_anything_else_is_none_and_never_an_exception(change):
    assert await _read(change(_mint())) is None


async def test_another_secret_verifies_nothing():
    assert await _read(_mint(), SECRET + "x") is None


async def test_the_signature_is_compared_in_constant_time(monkeypatch):
    real, seen = hmac.compare_digest, []
    monkeypatch.setattr("cogno_aegis.hmac_auth.hmac.compare_digest",
                        lambda a, b: seen.append(a) or real(a, b))
    state = _mint()
    assert await _read(state) is not None
    assert seen == [state.rpartition(":")[2].encode()]


async def test_nothing_else_signed_with_the_same_secret_reads_as_a_state():
    payload = f"google:north:{int(CLOCK)}:serial"
    for signed in (payload, f"{payload}:{MINE}"):
        assert await _read(f"{payload}:{hmac_sign(SECRET, signed.encode(), prefix='')}") is None


async def test_a_browser_value_cannot_be_read_as_part_of_the_state():
    """Whoever holds a browser chooses what its cookie says, ``:`` included."""
    mine = "south:1750000000:" + "x" * 20
    state = _mint(browser=mine)
    head, _, signature = state.rpartition(":")
    first, _, rest = mine.partition(":")
    assert await _read(f"{head}:{first}:{signature}", browser=rest) is None
    head, _, serial = head.rpartition(":")
    assert await _read(f"{head}:{signature}", browser=f"{serial}:{mine}") is None
    assert await _read(state, browser=mine) == ("google", "north")


@pytest.mark.parametrize("secret", ["", "   ", b"", None, 0, "\u200b", b"\0\0"], ids=str.split(
    "empty spaces bytes none zero zero-width nul"))
async def test_a_blank_secret_signs_and_verifies_nothing(secret):
    with pytest.raises(ValueError):
        _mint(secret=secret)
    for key in ("", "   ", "\u200b"):                        # what an attacker would try
        assert await _read(_forged("google:north:1750000000:serial", secret=key), secret) is None


@pytest.mark.parametrize("max_age", [0, -1, math.nan, math.inf, 10 ** 400, None, "90", True])
async def test_a_limit_nobody_can_read_is_not_no_limit(max_age):
    assert await _read(_mint(), max_age=max_age) is None


@pytest.mark.parametrize("now", [math.nan, math.inf, -math.inf, 10 ** 400, "now"])
async def test_a_clock_nobody_can_read_verifies_nothing(now):
    assert await _read(_mint(), now=now) is None
    with pytest.raises(ValueError):
        _mint(now=now)


async def test_a_state_from_the_future_is_refused_past_the_skew():
    assert await _read(_mint(now=CLOCK + 60)) == ("google", "north")
    assert await _read(_mint(now=CLOCK + 61)) is None


@pytest.mark.parametrize("payload", ["google:north:soon:s", "google:north:-5:s", "google:north:1e9:s",
                                     "google:north:" + "9" * 400 + ":s", "google:north:٥:s",
                                     ":north:5:s", "google: :5:s", "google:north:5:", "google:north:5",
                                     "google:north:5:s:s", "google:" + "n" * 3000 + ":5:s"],
                         ids=str.split("word minus float digits other-digits no-provider no-tenant "
                                       "no-serial short longer long"))
async def test_a_signed_payload_that_does_not_read_is_still_refused(payload):
    for provider in ("google", ""):
        assert await _read(_forged(payload), provider=provider, now=5.0) is None


@pytest.mark.parametrize("provider, tenant", [("", "north"), ("google", ""), ("google", " "),
                                              ("google", "a:b"), ("go:ogle", "north"),
                                              ("google", None), ("google", b"north"),
                                              ("google", "n" * 3000)])
def test_a_state_that_could_not_be_read_back_is_not_minted(provider, tenant):
    with pytest.raises(ValueError) as err:
        _mint(provider, tenant)
    assert SECRET not in str(err.value) and "nnn" not in str(err.value)


@pytest.mark.parametrize("browser", ["", " " * 20, "fifteen-letters", None, b"x" * 20, 10 ** 20,
                                     "x" * 4097], ids=str.split("empty blank short none bytes int long"))
def test_a_browser_value_somebody_could_guess_mints_nothing(browser):
    with pytest.raises(ValueError) as err:
        _mint(browser=browser)
    assert "xxx" not in str(err.value) and "fifteen" not in str(err.value)
    assert _mint(browser=generate_secret()) and _mint(browser="x" * 16) and _mint(browser="x" * 4096)


@pytest.mark.parametrize("change", [{"tenant": "nor\ud800"}, {"secret": SECRET + "\ud800"},
                                    {"browser": MINE + "\ud800"}], ids=["tenant", "secret", "browser"])
def test_text_with_no_bytes_signs_nothing_and_is_not_repeated(change):
    with pytest.raises(ValueError) as err:
        _mint(**change)
    assert err.value.__context__ is None and not isinstance(err.value, UnicodeError)
    assert SECRET not in repr(err.value) and MINE not in repr(err.value)


def test_a_time_before_the_epoch_signs_nothing():
    with pytest.raises(ValueError):
        _mint(now=-1)
    assert _mint(now=0).startswith("google:north:0:")


async def test_the_longest_state_that_is_minted_is_read():
    room = 2048 - len(_mint(tenant="n"))
    assert await _read(_mint(tenant="n" * (room + 1))) == ("google", "n" * (room + 1))
    with pytest.raises(ValueError):
        _mint(tenant="n" * (room + 2))


# ── the client file ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("body, found", [
    ({"client_id": " id-1 ", "client_secret": "s1\n"}, ("id-1", "s1")),
    ({"web": {"client_id": "id-2", "client_secret": "s2", "project_id": "x"}}, ("id-2", "s2")),
    ({"installed": {"client_id": "id-3", "client_secret": "s3"}}, ("id-3", "s3")),
    ({"client_id": "id-1", "web": {"client_id": "id-2", "client_secret": "s2"}}, ("id-2", "s2")),
    ({"client_id": "id-1", "client_secret": "s1",
      "web": {"client_id": "id-2", "client_secret": "s2"}}, ("id-1", "s1")),
])
def test_the_client_is_read_where_google_puts_it(body, found):
    assert google_client_credentials(body) == found


@pytest.mark.parametrize("body, reason", [
    (None, CLIENT_JSON_MISSING), ([], CLIENT_JSON_MISSING), ("{}", CLIENT_JSON_MISSING),
    ({}, CLIENT_JSON_MISSING), ({"web": "text"}, CLIENT_JSON_MISSING),
    ({"client_id": "id-1", "client_secret": "  "}, CLIENT_JSON_MISSING),
    ({"client_id": 5, "client_secret": 6}, CLIENT_JSON_MISSING),
    ({"web": {"client_id": "id-1"}, "installed": {"client_secret": "s"}}, CLIENT_JSON_MISSING),
    ({"type": "service_account", "client_id": "id-1", "client_secret": "s"},
     CLIENT_JSON_SERVICE_ACCOUNT),
])
def test_a_body_that_is_no_client_is_refused_by_a_closed_reason(body, reason):
    with pytest.raises(ValueError) as err:
        google_client_credentials(body)
    assert str(err.value) == reason


# ── the consent URL ──────────────────────────────────────────────────────────────────
def test_the_consent_url_asks_for_the_scopes_it_was_given():
    url = build_google_auth_url("id-1", redirect_uri="https://panel.example.com/back?x=1",
                                state="a:b", scopes=[READ, SEND])
    assert url.startswith(GOOGLE_AUTH_URL + "?")
    query = urllib.parse.parse_qs(url.partition("?")[2])
    assert query == {
        "client_id": ["id-1"], "redirect_uri": ["https://panel.example.com/back?x=1"],
        "response_type": ["code"], "scope": [f"{READ} {SEND}"], "access_type": ["offline"],
        "prompt": ["consent"], "state": ["a:b"]}


@pytest.mark.parametrize("change", [{"state": ""}, {"state": " "}, {"redirect_uri": ""},
                                    {"client_id": None}, {"scopes": ()}, {"scopes": ["a b"]},
                                    {"scopes": [""]}, {"scopes": [None]}])
def test_a_consent_url_with_a_part_missing_is_not_built(change):
    given = {"client_id": "id-1", "redirect_uri": "https://a.example.com", "state": "s",
             "scopes": (READ,), **change}
    with pytest.raises(ValueError):
        build_google_auth_url(given.pop("client_id"), **given)


def test_one_string_is_not_a_list_of_scopes():
    with pytest.raises(TypeError):
        build_google_auth_url("id-1", redirect_uri="https://a.example.com", state="s", scopes=READ)
    with pytest.raises(TypeError):
        missing_scopes(OAuthTokens("t"), READ)
    with pytest.raises(TypeError):
        holds_scope(READ + SEND, READ)
    with pytest.raises(TypeError):
        granted_scopes(OAuthTokens("t"), unrecorded=READ)


# ── the exchange ─────────────────────────────────────────────────────────────────────
def _answer(status=200, **kw):
    seen = []

    def handle(request):
        seen.append(request)
        return httpx.Response(status, **kw)
    return httpx.MockTransport(handle), seen


async def _exchange(transport, **kw):
    kw.setdefault("requested_scopes", (READ, SEND))
    return await exchange_google_code(OAuthCredentials("id-1", "shh-secret"), code="the-code",
                                      redirect_uri="https://a.example.com/back",
                                      transport=transport, **kw)


async def test_the_exchange_sends_the_code_and_reads_the_grant(monkeypatch):
    monkeypatch.setattr("cogno_aegis.oauth.time.time", lambda: CLOCK)
    transport, seen = _answer(json={"access_token": "at", "refresh_token": "rt",
                                    "expires_in": 3599, "scope": READ})
    assert await _exchange(transport) == OAuthTokens("at", "rt", CLOCK + 3599, READ)
    [request] = seen
    assert request.method == "POST" and str(request.url) == GOOGLE_TOKEN_URL
    assert urllib.parse.parse_qs(request.content.decode()) == {
        "client_id": ["id-1"], "client_secret": ["shh-secret"], "code": ["the-code"],
        "grant_type": ["authorization_code"], "redirect_uri": ["https://a.example.com/back"]}


async def _failure(transport):
    with pytest.raises(OAuthExchangeError) as err:
        await _exchange(transport)
    return err.value


@pytest.mark.parametrize("status, reason", [(400, "refused"), (401, "refused"), (500, "refused"),
                                            (300, "refused"), (302, "refused"), (304, "refused")])
async def test_an_answer_that_is_not_a_success_is_refused(status, reason):
    transport, seen = _answer(status, json={"access_token": "at", "error": "their words"},
                              headers={"location": "https://elsewhere.example.com"})
    failed = await _failure(transport)
    assert (failed.reason, failed.status, len(seen)) == (reason, status, 1)
    assert isinstance(failed, AegisError)


@pytest.mark.parametrize("content", [b"", b"<html>", b"[]", b'"at"', b"null", b"\xff",
                                     b'{"access_token": "at", "expires_in": ' + b"9" * 5000 + b"}"],
                         ids=str.split("empty html list text null bytes digits"))
async def test_a_body_that_does_not_read_is_refused(content):
    failed = await _failure(_answer(content=content)[0])
    is_json = content in (b"[]", b'"at"', b"null")            # it parses, and it is no object
    assert (failed.reason, failed.status) == ("unreadable", None if is_json else 200)
    assert "access_token" not in str(failed)


async def test_a_failed_exchange_carries_nothing_of_the_request_or_the_answer():
    def broken(request):
        raise httpx.ConnectError("cannot reach shh-secret", request=request)

    for transport in (httpx.MockTransport(broken),
                      _answer(403, json={"error_description": "their words"})[0]):
        failed = await _failure(transport)
        assert failed.reason in ("unreachable", "refused")
        assert failed.__cause__ is None and failed.__context__ is None
        said = f"{failed} {failed!r} {failed.args} {vars(failed)}"
        for hidden in ("shh-secret", "the-code", "their words", "id-1"):
            assert hidden not in said


@pytest.mark.parametrize("timeout", [0, -1, math.nan, math.inf, None, "5"])
async def test_an_exchange_always_has_a_time_limit(timeout):
    transport, seen = _answer(json={"access_token": "at"})
    with pytest.raises(ValueError):
        await _exchange(transport, timeout=timeout)
    assert seen == []
    assert (await _exchange(transport, timeout=0.5)).access_token == "at"


async def test_the_client_checks_who_answers_and_gives_up_in_time(monkeypatch):
    """The real client, with no transport of ours: nothing is sent, it is only looked at."""
    seen = []

    async def post(client, url, **_kw):
        seen.append((client, url))
        return httpx.Response(200, json={"access_token": "at"})
    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    assert (await _exchange(None, timeout=3.5)).access_token == "at"
    [(client, url)] = seen
    assert url == GOOGLE_TOKEN_URL and url.startswith("https://")
    tls = client._transport._pool._ssl_context
    assert tls.verify_mode == ssl.CERT_REQUIRED and tls.check_hostname is True
    assert client.timeout == httpx.Timeout(3.5) and client.follow_redirects is False


async def test_without_httpx_the_error_names_the_extra(monkeypatch):
    real = builtins.__import__

    def missing(name, *a, **kw):
        if name == "httpx":
            raise ImportError("no httpx here")
        return real(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", missing)
    with pytest.raises(MissingExtraError, match=r"cogno-aegis\[oauth\]") as err:
        await _exchange(None)
    assert (err.value.extra, err.value.package) == ("oauth", "httpx")
    assert isinstance(err.value, ImportError) and isinstance(err.value, AegisError)


@pytest.mark.parametrize("data, reason", [
    ({}, "no_access_token"), ({"access_token": ""}, "no_access_token"),
    ({"access_token": None}, "no_access_token"), ({"access_token": 5}, "no_access_token"),
    ({"access_token": "at", "scope": None}, "unreadable_scope"),
    ({"access_token": "at", "scope": " "}, "unreadable_scope"),
    ({"access_token": "at", "scope": [READ]}, "unreadable_scope"),
    (None, "unreadable"), ([("access_token", "at")], "unreadable"),
])
def test_an_answer_that_grants_nothing_readable_is_refused(data, reason):
    with pytest.raises(OAuthExchangeError) as err:
        read_token_response(data, requested_scopes=[READ], now=CLOCK)
    assert (err.value.reason, err.value.status) == (reason, None)


def test_an_answer_that_does_not_mention_scope_granted_what_was_asked():
    tokens = read_token_response({"access_token": "at"}, requested_scopes=[READ, SEND], now=CLOCK)
    assert tokens == OAuthTokens("at", "", CLOCK, f"{READ} {SEND}")
    assert read_token_response({"access_token": "at", "refresh_token": 5},
                               requested_scopes=[READ], now=CLOCK).refresh_token == ""


@pytest.mark.parametrize("lifetime, seconds", [
    (3600, 3600), (12.5, 12.5), ("3600", 3600), (None, 0), (0, 0), (-5, 0), (math.nan, 0),
    (math.inf, 0), (1e300, 0), (10 ** 400, 0), ("9" * 5000, 0), ("soon", 0), ("٣٦٠٠", 0), (True, 0),
    ([3600], 0), (366 * 86400 + 1, 0),
], ids=str.split("int float text none zero negative nan inf huge huge-int digits word "
                 "other-digits bool list over-a-year"))
def test_a_lifetime_nobody_can_read_reads_as_expired(lifetime, seconds):
    tokens = read_token_response({"access_token": "at", "expires_in": lifetime},
                                 requested_scopes=[READ], now=CLOCK)
    assert tokens.expires_at == CLOCK + seconds


def test_a_clock_nobody_can_read_dates_no_token():
    with pytest.raises(ValueError):
        read_token_response({"access_token": "at"}, requested_scopes=[READ], now=math.nan)


# ── scopes ───────────────────────────────────────────────────────────────────────────
WIDER = {READ: (WRITE, "files.legacy")}


def test_a_scope_is_held_by_itself_or_by_a_broader_one_that_was_written_down():
    assert holds_scope({READ}, READ)
    assert not holds_scope({WRITE}, READ)
    assert holds_scope({WRITE}, READ, supersets=WIDER)
    assert holds_scope(["files.legacy"], READ, supersets=WIDER)
    assert not holds_scope({READ}, WRITE, supersets=WIDER)       # it does not go back the other way
    assert not holds_scope({READ + ".more"}, READ, supersets=WIDER)
    assert not holds_scope((), READ, supersets=WIDER)


def test_a_grant_holds_what_was_recorded():
    assert granted_scopes(None) == frozenset()
    assert granted_scopes(OAuthTokens("", scopes=READ), unrecorded=[SEND]) == frozenset()
    assert granted_scopes(OAuthTokens(" ", scopes=READ)) == frozenset()
    assert granted_scopes(OAuthTokens("t", scopes=f" {READ}  {SEND} ")) == {READ, SEND}
    assert granted_scopes(OAuthTokens("t", scopes=READ), unrecorded=[SEND]) == {READ}


def test_a_grant_that_was_not_recorded_holds_nothing_unless_the_host_knows():
    assert granted_scopes(OAuthTokens("t")) == frozenset()
    assert granted_scopes(OAuthTokens("t"), unrecorded=[SEND]) == {SEND}
    assert granted_scopes(OAuthTokens("t", scopes=[READ]), unrecorded=[SEND]) == frozenset()


def test_the_missing_scopes_keep_the_order_they_were_asked_in():
    tokens = OAuthTokens("t", scopes=WRITE)
    assert missing_scopes(tokens, [SEND, READ]) == (SEND, READ)
    assert missing_scopes(tokens, [SEND, READ], supersets=WIDER) == (SEND,)
    assert missing_scopes(None, [SEND, READ], supersets=WIDER) == (SEND, READ)
    assert missing_scopes(OAuthTokens("t"), [SEND, READ], unrecorded=[SEND]) == (READ,)
    with pytest.raises(ValueError):
        missing_scopes(tokens, ())


def test_each_feature_answers_for_its_own_scopes():
    features = {"mail": (SEND,), "files": (READ,)}
    status = feature_status(OAuthTokens("t", scopes=WRITE), features, supersets=WIDER)
    assert status == {
        "mail": {"scopes": [SEND], "missing_scopes": [SEND], "needs_reconsent": True},
        "files": {"scopes": [READ], "missing_scopes": [], "needs_reconsent": False}}
    assert feature_status(OAuthTokens("t"), features, unrecorded=[SEND, READ]) == {
        "mail": {"scopes": [SEND], "missing_scopes": [], "needs_reconsent": False},
        "files": {"scopes": [READ], "missing_scopes": [], "needs_reconsent": False}}
    # no grant is "not connected", never "ask again"; a row with no token is no grant to renew
    assert feature_status(None, features)["mail"] == {
        "scopes": [SEND], "missing_scopes": [], "needs_reconsent": False}
    assert feature_status(OAuthTokens(""), features)["mail"] == {
        "scopes": [SEND], "missing_scopes": [SEND], "needs_reconsent": False}
    with pytest.raises(ValueError):
        feature_status(None, {"mail": ()})
