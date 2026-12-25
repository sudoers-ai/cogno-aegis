"""
cogno_aegis.hmac_auth — generic, constant-time HMAC & secret primitives.

Channel-neutral building blocks for verifying signed payloads (webhooks, callbacks)
and comparing shared secrets / API keys without a timing side-channel. These are
the *primitives* the parent's ``core.auth`` and the per-channel verifiers in
cogno-gateway are built from — aegis owns the cryptography, the edge libs keep
their channel-specific glue and may call these.

Everything here is stdlib only (``hmac``/``hashlib``/``secrets``) and uses
``hmac.compare_digest`` for every comparison, so a wrong guess can't be timed.

**A blank secret is no secret** (:func:`is_blank_secret`): it signs nothing, verifies nothing and
matches nothing, not even another blank one. An empty secret never means "no check" here. A caller
that wants a door with no check says so itself, before it asks.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import unicodedata
from typing import Any, Union

_Secret = Union[str, bytes]

# Common signature prefix (GitHub/Meta/Evolution style: ``sha256=<hexdigest>``).
SHA256_PREFIX = "sha256="


def _as_bytes(value: _Secret) -> bytes:
    return value if isinstance(value, bytes) else value.encode("utf-8")


def is_blank_secret(value: Any) -> bool:
    """Is this no secret at all? Anybody can sign with an empty key, and with one that was meant to be
    set and holds only blanks, so a signature made with either says nothing about who made it.

    Blank is what is not ``str`` or ``bytes`` (``None`` above all), what is empty, and what holds nothing
    but, in any mixture:

    * whitespace, as ``str.isspace`` has it: spaces, tabs, line breaks, the no-break space;
    * characters that only format the text around them (Unicode category ``Cf``): the zero-width space
      and joiners, a byte order mark, the soft hyphen;
    * NUL, because HMAC pads its key with NULs: a key of them is the empty key.

    Bytes are read as the UTF-8 this module writes text in, or as Latin-1 where they are not UTF-8.
    One character of any other kind is a secret, however poor: a control character, and a letter that
    is only drawn as a blank (U+2800, U+3164)."""
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            value = value.decode("latin-1")
    return not isinstance(value, str) or all(
        char == "\0" or char.isspace() or unicodedata.category(char) == "Cf" for char in value)


def generate_secret(nbytes: int = 32) -> str:
    """Return a cryptographically strong URL-safe secret (CSPRNG).

    Suitable for a webhook shared secret or an API key. ``nbytes`` is the entropy
    in bytes (the string is longer after base64url encoding).
    """
    return secrets.token_urlsafe(nbytes)


def hmac_sign(secret: _Secret, body: bytes, *, prefix: str = SHA256_PREFIX) -> str:
    """Compute ``"<prefix><hex HMAC-SHA256>"`` of ``body`` under ``secret``.

    With the default ``prefix`` this matches the ``X-Hub-Signature-256`` /
    Evolution-API format. Pass ``prefix=""`` for a bare hexdigest. A blank secret
    (:func:`is_blank_secret`) raises ``ValueError``: anybody could write that signature.
    """
    key = _as_bytes(secret)
    if is_blank_secret(key):
        raise ValueError("a secret is required to sign: this one is empty or blank")
    digest = hmac.new(key, body, hashlib.sha256).hexdigest()
    return f"{prefix}{digest}"


def hmac_verify(secret: _Secret, body: bytes, signature: str, *, prefix: str = SHA256_PREFIX) -> bool:
    """Constant-time check that ``signature`` is a valid HMAC of ``body``.

    Returns ``False`` (never raises) on any mismatch, including a missing/empty
    signature — the caller decides what an invalid signature means. A blank ``secret``
    (:func:`is_blank_secret`) verifies nothing: ``False`` for every signature, one made with
    that same blank included.

    ``signature`` arrives from OUTSIDE (a request header), so it may carry any bytes a
    client chose. The comparison is done as bytes: ``hmac.compare_digest`` raises
    ``TypeError`` on a ``str`` that contains a non-ASCII character, and a valid HMAC is
    always ASCII hex, so a header with a non-ASCII byte is simply wrong — it must return
    ``False``, never crash the verifier (and hand an attacker a way to turn a signed route
    into a 500). Encoding both sides first keeps the check constant-time and total.
    """
    if not signature or is_blank_secret(_as_bytes(secret)):
        return False
    expected = hmac_sign(secret, body, prefix=prefix)
    return hmac.compare_digest(_as_bytes(signature), _as_bytes(expected))


def compare_secret(a: _Secret, b: _Secret) -> bool:
    """Constant-time equality of two secrets / tokens (e.g. an API-key header).

    Both sides are compared as bytes so non-ASCII secrets work (unlike a raw
    ``hmac.compare_digest`` on mixed str inputs). ``False`` where either is blank
    (:func:`is_blank_secret`): two secrets that nobody set do not match.
    """
    one = _as_bytes(a)
    # Asked of one side, and once they are the same: what somebody sends is not read any further.
    return hmac.compare_digest(one, _as_bytes(b)) and not is_blank_secret(one)
