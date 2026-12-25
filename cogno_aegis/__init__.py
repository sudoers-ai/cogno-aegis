"""
cogno-aegis — pure security primitives for the Cogno stack.

The infra-agnostic core of the security layer: authenticated encryption at rest,
constant-time HMAC/secret verification, and a neutral input-size + crisis screen.
Everything is host-injected (keys, secrets, limits, crisis data) — the library
reads no environment, holds no global state, and **fails loud** (a security
primitive must never fail open).

The groups:

* **crypto** — ``Cipher`` (AES-256-GCM, ``ENC:v1:`` envelope) + ``derive_key``.
  Requires the optional ``cryptography`` backend: ``pip install "cogno-aegis[crypto]"``.
* **hmac_auth** — ``hmac_sign``/``hmac_verify``/``compare_secret``/``generate_secret``
  (stdlib only, constant-time): channel-neutral webhook & secret verification. A blank
  secret (``is_blank_secret``) signs, verifies and matches nothing.
* **input_guard** — ``InputGuard`` returning a structured ``GuardResult`` (size +
  optional crisis screen). Opt-in defaults live in ``cogno_aegis.safety``.
* **recovery** — getting in without the usual key: a one-time code in a conversation, a
  password-reset link, the invite of a new company, the brake on guessing a password.
  Import it from ``cogno_aegis.recovery``.
* **oauth** — a tenant's OAuth grant, not a login (vault, signed state, code exchange, scopes).
  Import it from ``cogno_aegis.oauth``; the exchange needs the ``oauth`` extra.
* **asgi** — guards in front of a route: for whoever holds a key, or for the one gateway
  that holds a shared secret. Import it from ``cogno_aegis.asgi``; the second is also a
  FastAPI dependency, with the ``fastapi`` extra.
* **accounts** — login accounts (passwords, addresses nobody has proven yet, a store
  protocol, one-time codes kept apart by door). Import it from ``cogno_aegis.accounts``.
* **principals** — who is calling, and what they may do, by the tables of roles and routes the
  host passes in. Import it from ``cogno_aegis.principals``; signed tokens need the ``jwt``
  extra, and the FastAPI dependencies the ``fastapi`` one.

The first three are adapted from the parent cogno's ``core/{crypto,auth,input_guard}.py``.
Durable stores, budget guards and what each role may do stay with the host.
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _dist_version

try:
    __version__ = _dist_version("cogno-aegis")
except PackageNotFoundError:  # source tree without an installed dist (e.g. vendored checkout)
    __version__ = "0.0.0"


from cogno_aegis.crypto import ENC_PREFIX, Cipher, derive_key
from cogno_aegis.errors import (
    AccountConflictError,
    AegisError,
    CryptoUnavailableError,
    DecryptionError,
    MissingExtraError,
    OAuthExchangeError,
)
from cogno_aegis.hmac_auth import (
    SHA256_PREFIX,
    compare_secret,
    generate_secret,
    hmac_sign,
    hmac_verify,
    is_blank_secret,
)
from cogno_aegis.input_guard import (
    DEFAULT_MAX_AUDIO_SECONDS,
    DEFAULT_MAX_CHARS,
    InputGuard,
)
from cogno_aegis.types import GuardCategory, GuardResult

__all__ = [
    # crypto
    "Cipher",
    "derive_key",
    "ENC_PREFIX",
    # hmac_auth
    "hmac_sign",
    "hmac_verify",
    "compare_secret",
    "is_blank_secret",
    "generate_secret",
    "SHA256_PREFIX",
    # input_guard
    "InputGuard",
    "GuardResult",
    "GuardCategory",
    "DEFAULT_MAX_CHARS",
    "DEFAULT_MAX_AUDIO_SECONDS",
    # errors
    "AegisError",
    "CryptoUnavailableError",
    "DecryptionError",
    "AccountConflictError",
    "MissingExtraError",
    "OAuthExchangeError",
]
