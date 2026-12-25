"""Unit tests for cogno_aegis.hmac_auth — signing, constant-time verify, secrets."""

import hashlib
import hmac

import pytest

from cogno_aegis import (
    SHA256_PREFIX,
    compare_secret,
    generate_secret,
    hmac_sign,
    hmac_verify,
    is_blank_secret,
)


def test_sign_verify_round_trip():
    secret = "shh"
    body = b'{"event":"ping"}'
    sig = hmac_sign(secret, body)
    assert sig.startswith(SHA256_PREFIX)
    assert hmac_verify(secret, body, sig) is True


def test_verify_rejects_wrong_secret():
    body = b"payload"
    sig = hmac_sign("right", body)
    assert hmac_verify("wrong", body, sig) is False


def test_verify_rejects_tampered_body():
    secret = "k"
    sig = hmac_sign(secret, b"original")
    assert hmac_verify(secret, b"modified", sig) is False


def test_verify_empty_signature_is_false():
    assert hmac_verify("k", b"x", "") is False


def test_bytes_and_str_secret_equivalent():
    body = b"x"
    assert hmac_sign("k", body) == hmac_sign(b"k", body)


def test_bare_prefix():
    sig = hmac_sign("k", b"x", prefix="")
    assert not sig.startswith("sha256=")
    assert hmac_verify("k", b"x", sig, prefix="") is True


def test_verify_non_ascii_signature_is_false_not_typeerror():
    """A header is attacker-controlled: a non-ASCII signature must return False, not raise.

    ``hmac.compare_digest`` raises ``TypeError`` when a ``str`` operand holds a non-ASCII
    character; before the byte-wise comparison this turned a signed webhook route into a 500
    for any request whose signature header carried, say, a Cyrillic or accented character.
    """
    body = b'{"event":"ping"}'
    for bad_sig in ("sha256=Belmira", " †ampered", "sha256=çédille", "sha256=Ωmega"):
        assert hmac_verify("k", body, bad_sig) is False


def test_compare_secret():
    assert compare_secret("abc", "abc") is True
    assert compare_secret("abc", "abd") is False
    assert compare_secret(b"abc", "abc") is True   # mixed bytes/str
    assert compare_secret("açaí", "açaí") is True  # non-ascii


# ── a blank secret ───────────────────────────────────────────────────────────────────
BLANK = {
    "empty": "", "empty-bytes": b"", "space": " ", "spaces": "   ", "tab-and-line": "\t\n",
    "space-bytes": b" \r\n", "no-break-space": "\u00a0", "no-break-space-bytes": "\u00a0".encode(),
    "no-break-space-latin": b"\xa0\xa0", "ideographic-space": "\u3000", "line-separator": "\u2028",
    "zero-width-space": "\u200b", "zero-width-space-bytes": "\u200b".encode(), "joiner": "\u200d",
    "byte-order-mark": "\ufeff", "soft-hyphen": "\u00ad", "nul": "\0", "nul-bytes": b"\0" * 32,
    "nul-longer-than-a-block": b"\0" * 65, "mixture": " \0\u200b\t\u00a0"}
#: A character of any other kind is a secret, however poor. The last two of the first line are letters
#: that a font draws as a blank; the third line is what a random key of bytes may look like.
NOT_BLANK = ["k", "0", ".", "\x01", "\x7f", "\u2800", "\u3164",
             " k ", "k\0", "\0k", "\u200bk\u200b", "None", "é",
             b"\xff", b"\xa0k", b"\x01" * 32, bytes(range(32)), b"\0\xfe"]


def _reference(secret, body):
    """The signature as the standard library makes it: a forger does not ask this one."""
    key = secret.encode() if isinstance(secret, str) else secret
    return SHA256_PREFIX + hmac.new(key, body, hashlib.sha256).hexdigest()


@pytest.mark.parametrize("secret", BLANK.values(), ids=BLANK)
def test_a_blank_secret_signs_verifies_and_matches_nothing(secret):
    assert is_blank_secret(secret) is True
    with pytest.raises(ValueError) as err:
        hmac_sign(secret, b"x")
    assert str(err.value) == "a secret is required to sign: this one is empty or blank"
    for body in (b"", b"x"):
        for signature in (_reference(secret, body), _reference("", body), _reference("k", body), "", " ",
                          SHA256_PREFIX, "sha256=é"):
            assert hmac_verify(secret, body, signature) is False
        bare = _reference(secret, body).removeprefix(SHA256_PREFIX)
        assert hmac_verify(secret, body, bare, prefix="") is False
    for other in (secret, "", b"", " ", "\0", "k", *BLANK.values()):
        assert compare_secret(secret, other) is False
        assert compare_secret(other, secret) is False


def test_a_key_of_nuls_is_the_empty_key():
    """Why NUL counts: to HMAC these are one key, so whoever signs with none has signed with it."""
    assert _reference("", b"x") == _reference(b"\0" * 64, b"x")
    assert hmac_verify(b"\0" * 64, b"x", _reference("", b"x")) is False


@pytest.mark.parametrize("secret", NOT_BLANK, ids=ascii)
def test_any_other_secret_is_as_it_was(secret):
    assert is_blank_secret(secret) is False
    for body in (b"", b"x"):
        assert hmac_sign(secret, body) == _reference(secret, body)
        assert hmac_verify(secret, body, _reference(secret, body)) is True
        assert hmac_verify(secret, body, _reference("another", body)) is False
    assert compare_secret(secret, secret) is True
    for blank in BLANK.values():
        assert compare_secret(secret, blank) is False and compare_secret(blank, secret) is False


def test_a_secret_that_is_not_there_is_an_error_as_it_was():
    """``None`` is refused by raising: a caller that has no secret does not get as far as asking."""
    assert is_blank_secret(None) is True and is_blank_secret(0) is True
    for ask in (lambda: hmac_sign(None, b"x"), lambda: compare_secret(None, None),
                lambda: hmac_verify(None, b"x", _reference("", b"x")),
                lambda: compare_secret("k", None), lambda: compare_secret(None, "")):
        with pytest.raises(AttributeError):
            ask()
    assert hmac_verify(None, b"x", "") is False


def test_generate_secret_is_random_and_sized():
    a = generate_secret()
    b = generate_secret()
    assert a != b
    assert len(generate_secret(8)) >= 8
