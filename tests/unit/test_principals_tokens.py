"""The signed token of a login: what cannot be checked is refused, and the refusal is an exception."""

import base64
import builtins
import json
import sys
import time
from types import SimpleNamespace

import jwt
import pytest

from cogno_aegis import AegisError, is_blank_secret
from cogno_aegis.principals import (
    AccessGuard,
    LoginClaims,
    LoginRoles,
    MissingPackageError,
    Principal,
    RouteTable,
    TokenRefused,
    TokenVerifier,
    token_claims,
)

SECRET = "invented-secret-for-the-tests-0123456789-and-long-enough-for-every-algorithm"


def mint(secret=SECRET, algorithm="HS256", **claims):
    said = {"sub": "login-1", "role": "OWNER", "tenant_id": "acorn", "is_global_admin": False,
            "pw": "mark-a", "aud": "desk", "exp": int(time.time()) + 600, **claims}
    return jwt.encode({k: v for k, v in said.items() if v is not ...}, secret, algorithm=algorithm)


def verifier(**options):
    return TokenVerifier(SECRET, **{"audience": "desk", **options})


def refused(token, **options):
    with pytest.raises(TokenRefused) as caught:
        verifier(**options).verify(token)
    assert isinstance(caught.value, AegisError) and str(caught.value) == f"token refused: {caught.value.reason}"
    return caught.value.reason


def test_a_good_token_is_the_login_it_says():
    who = verifier().verify(mint())
    assert who == Principal(actor="login-1", is_global_admin=False, tenant_id="acorn", role="OWNER",
                            credential="jwt", pw="mark-a")
    assert "mark-a" not in repr(who)


def test_the_three_reasons():
    assert refused(mint(exp=int(time.time()) - 5)) == "expired"
    assert refused(mint(secret="another-secret-of-a-good-length-0123456")) == "bad_signature"
    assert refused("not.a.token") == "malformed"


@pytest.mark.parametrize("token", [None, "", 7, b"x", ["a"]], ids=repr)
def test_what_is_not_a_token(token):
    assert refused(token) == "malformed"


def test_a_token_without_an_expiry_or_with_one_nobody_can_read():
    assert refused(mint(exp=...)) == "malformed"
    assert refused(mint(exp="soon")) == "malformed"
    head, _, sign = mint().split(".")
    for exp in ("Infinity", "NaN", "9" * 5000):
        body = base64.urlsafe_b64encode(b'{"sub":"login-1","aud":"desk","exp":' + exp.encode() + b"}")
        assert refused(f"{head}.{body.decode().rstrip('=')}.{sign}") in ("malformed", "bad_signature")


def test_an_unsigned_token_and_one_signed_another_way():
    assert refused(jwt.encode({"sub": "login-1", "aud": "desk", "exp": int(time.time()) + 60}, None,
                              algorithm="none")) == "malformed"
    assert refused(mint(algorithm="HS512")) == "malformed"
    assert verifier(algorithms=("HS256", "HS512")).verify(mint(algorithm="HS512")).actor == "login-1"


def test_a_token_for_somebody_else_does_not_open_this():
    assert refused(mint(aud="another")) == "malformed"
    assert refused(mint(aud=...)) == "malformed"


def test_a_grant_is_not_shown_and_is_not_who_somebody_is():
    who = Principal("link:1", False, credential="link", grant="held-by-the-server")
    assert "held-by-the-server" not in repr(who) and who == Principal("link:1", False, credential="link")


def test_no_audience_is_only_by_the_named_option():
    with pytest.raises(ValueError):
        TokenVerifier(SECRET, audience=None)
    for almost in (False, None, 1, "true"):
        with pytest.raises(ValueError):
            verifier(audience=None, accept_without_audience=almost)
    anyone = verifier(audience=None, accept_without_audience=True)
    assert anyone.verify(mint(aud=...)).actor == "login-1"
    with pytest.raises(TokenRefused):
        anyone.verify(mint(aud="desk"))
    for blank in ("", "  ", 3):
        with pytest.raises(ValueError):
            verifier(audience=blank)


@pytest.mark.parametrize("subject", [..., "", "   ", 7, None], ids=["absent", "empty", "blank", "number", "null"])
def test_a_token_that_names_nobody(subject):
    assert refused(mint(sub=subject)) == "malformed"


def test_a_missing_subject_has_an_actor_only_by_the_named_option():
    assert verifier(subject_when_missing="unknown").verify(mint(sub=...)).actor == "unknown"
    assert verifier(subject_when_missing="unknown").verify(mint()).actor == "login-1"


@pytest.mark.parametrize("flag", ["false", "true", 1, [True], {"a": 1}, None, ...], ids=repr)
def test_only_the_literal_true_is_a_global_administrator(flag):
    assert verifier().verify(mint(is_global_admin=flag)).is_global_admin is False
    assert verifier().verify(mint(is_global_admin=True)).is_global_admin is True


def test_claims_that_are_absent_are_none():
    who = verifier().verify(mint(role=..., tenant_id=..., pw=..., is_global_admin=...))
    assert (who.role, who.tenant_id, who.pw, who.is_global_admin) == (None, None, None, False)
    assert token_claims({"role": 3, "tenant_id": 4, "pw": 5}) == LoginClaims("3", "4", False, "5")


def test_the_host_may_read_its_own_claims_and_a_reader_that_fails_refuses():
    def short(claims):
        return LoginClaims(role=claims["r"], tenant_id=claims["t"], is_global_admin="yes")

    who = verifier(read_claims=short).verify(mint(r="CLERK", t="birch"))
    assert (who.role, who.tenant_id, who.is_global_admin) == ("CLERK", "birch", False)
    assert refused(mint(), read_claims=short) == "malformed"
    assert refused(mint(), read_claims=lambda claims: {"role": "OWNER"}) == "malformed"


def test_a_long_token_is_refused_unread():
    token = mint()
    assert verifier(max_chars=len(token)).verify(token)
    assert refused(token, max_chars=len(token) - 1) == "malformed"
    assert refused(mint(note="x" * 9000)) == "malformed"
    for wrong in (0, -1, True, 1.5, None):
        with pytest.raises(ValueError):
            verifier(max_chars=wrong)


@pytest.mark.parametrize("secret", ["", "   ", None, b"x" * 40, "\udcff" * 40], ids=ascii)
def test_a_secret_that_is_not_one(secret):
    with pytest.raises(ValueError) as caught:
        TokenVerifier(secret, audience="desk", unsafe_allow_short_secret=True)
    assert str(caught.value) == "the secret must be a text that is not blank"


#: Every character that is blank to `is_blank_secret`, and forms that mix them. Long enough for any
#: algorithm: it is what they are made of that refuses them, and not their length.
BLANK = [char * 64 for char in map(chr, range(sys.maxunicode + 1)) if is_blank_secret(char)]
BLANK += ["\0" * 32, "\0" * 65, " \0" * 32, "\0\u200b" * 32, "\ufeff" + "\0" * 64, " \0\u200b\t\u00a0" * 16]


def test_a_secret_of_blanks_is_no_secret_whichever_they_are(caplog):
    """To HMAC a key of NULs is the empty key, so anybody could sign for the platform with it."""
    assert "\0" * 64 in BLANK and "\u200b" * 64 in BLANK and " " * 64 in BLANK and len(BLANK) > 100
    built = []
    for secret in BLANK:
        for holder in (lambda **short: TokenVerifier(secret, audience="desk", algorithms=("HS512",), **short),
                       lambda **short: AccessGuard(roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})),
                                                   routes=RouteTable(), service_key=secret,
                                                   unsafe_allow_short_service_key=bool(short))):
            for short in ({}, {"unsafe_allow_short_secret": True}):
                try:
                    built.append((ascii(secret[:5]), holder(**short)))
                except ValueError as refusal:
                    assert str(refusal).endswith(" must be a text that is not blank")
    assert (len(built), built[:3]) == (0, []) and caplog.records == []
    assert TokenVerifier("\0" * 63 + "k", audience="desk", algorithms=("HS512",))   # poor, and a secret


def test_a_short_secret_is_only_by_the_named_option():
    for almost in (False, None, 1, "true"):
        with pytest.raises(ValueError) as caught:
            TokenVerifier("x" * 31, audience="desk", unsafe_allow_short_secret=almost)
        assert "xxx" not in str(caught.value)
    assert TokenVerifier("x" * 32, audience="desk")
    for length, algorithm in ((47, "HS384"), (63, "HS512")):
        with pytest.raises(ValueError):
            TokenVerifier("x" * length, audience="desk", algorithms=("HS256", algorithm))
        assert TokenVerifier("x" * (length + 1), audience="desk", algorithms=("HS256", algorithm))


@pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning")
def test_a_short_secret_that_was_allowed_works_and_is_logged_every_time(caplog):
    for secret in ("x" * 31, "x" * 31, SECRET):
        short = TokenVerifier(secret, audience="desk", unsafe_allow_short_secret=True)
        assert short.verify(mint(secret=secret)).actor == "login-1"
    assert [(r.levelname, r.getMessage()) for r in caplog.records] == [
        ("WARNING", "event=short_secret_allowed class=TokenVerifier")] * 3


@pytest.mark.parametrize("algorithms", [(), "HS256", None, ("none",), ("HS256", "none"), ("RS256",), ("HS256", "RS256"),
                                        ("hs256",)], ids=repr)
def test_only_shared_secret_algorithms(algorithms):
    with pytest.raises(ValueError):
        verifier(algorithms=algorithms)


def test_without_the_package_it_says_so_when_it_is_built(monkeypatch):
    real = builtins.__import__

    def missing(name, *args, **kwargs):
        if name == "jwt":
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    with pytest.raises(MissingPackageError) as caught:
        verifier()
    assert caught.value.extra == "jwt" and isinstance(caught.value, ImportError)
    assert "cogno-aegis[jwt]" in str(caught.value)


# ── the token against the login ──────────────────────────────────────────────────────
def row(**changes):
    return SimpleNamespace(**{**dict(role="OWNER", tenant_id="acorn", is_global_admin=False,
                                     password_hash="hash-1"), **changes})


def test_the_claims_of_a_login_and_of_its_token_agree_field_by_field():
    now = LoginClaims.of_login(row(), password_mark=lambda hashed: "mark:" + hashed)
    assert now == LoginClaims("OWNER", "acorn", False, "mark:hash-1") and "hash-1" not in repr(now)
    same = Principal("login-1", False, "acorn", "OWNER", pw="mark:hash-1")
    assert LoginClaims.of_principal(same).stale_fields(now) == ()
    for changed, field in ((dict(role="CLERK"), "role"), (dict(tenant_id="birch"), "tenant_id"),
                           (dict(is_global_admin=True), "is_global_admin"), (dict(password_hash="hash-2"), "pw")):
        current = LoginClaims.of_login(row(**changed), password_mark=lambda hashed: "mark:" + hashed)
        assert LoginClaims.of_principal(same).stale_fields(current) == (field,)
    assert LoginClaims(None, None, True).stale_fields(now) == LoginClaims.FIELDS


def test_what_a_login_does_not_say():
    bare = LoginClaims.of_login(row(role=None, tenant_id=None, is_global_admin=1, password_hash=None),
                                password_mark=lambda hashed: hashed)
    assert bare == LoginClaims(None, None, False, "")
    assert LoginClaims.of_principal(object()) == LoginClaims(None, None, False, None)
    assert LoginClaims.of_principal(SimpleNamespace(is_global_admin="false")).is_global_admin is False


def test_a_tampered_claim_does_not_verify():
    head, body, sign = mint().split(".")
    said = json.loads(base64.urlsafe_b64decode(body + "=="))
    said["is_global_admin"] = True
    forged = base64.urlsafe_b64encode(json.dumps(said).encode()).decode().rstrip("=")
    assert refused(f"{head}.{forged}.{sign}") == "bad_signature"
