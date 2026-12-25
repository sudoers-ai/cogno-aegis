"""
cogno_aegis.errors — the exception hierarchy for the security primitives.

All errors derive from ``AegisError`` so a host can ``except AegisError`` around
the whole library. They are deliberately loud: unlike the parent's crypto helper
(which silently returned plaintext when the cipher was unavailable or a decrypt
failed), aegis **raises** — a security primitive must never fail open.
"""

from __future__ import annotations

from typing import Optional


class AegisError(RuntimeError):
    """Base class for every error raised by cogno-aegis."""


class CryptoUnavailableError(AegisError):
    """The optional ``cryptography`` backend is required but not installed.

    Install it with ``pip install "cogno-aegis[crypto]"``. We raise instead of
    degrading to plaintext so a missing dependency can never silently disable
    encryption-at-rest.
    """


class DecryptionError(AegisError):
    """Decryption failed — wrong key, corrupted envelope, or tampered ciphertext.

    AES-GCM is authenticated, so this also fires when the auth tag does not
    verify (i.e. the data was modified after encryption).
    """


class MissingExtraError(AegisError, ImportError):
    """A function that needs an optional package was called without it.

    ``extra`` is the name to install (``pip install "cogno-aegis[<extra>]"``) and ``package`` the
    distribution that was not found. Still an ``ImportError`` for a caller that expects one.
    """

    def __init__(self, extra: str, package: str) -> None:
        super().__init__(f"this needs the '{package}' package: "
                         f'pip install "cogno-aegis[{extra}]"')
        self.extra = extra
        self.package = package


class OAuthExchangeError(AegisError):
    """An authorization code did not become a grant.

    ``reason`` is one of a closed set (``unreachable``, ``refused``, ``unreadable``,
    ``no_access_token``, ``unreadable_scope``) and ``status`` the HTTP status when there was an
    answer. Nothing the provider wrote and nothing of the request is in it.
    """

    def __init__(self, reason: str, status: Optional[int] = None) -> None:
        super().__init__(f"token exchange failed: {reason}"
                         + (f" (HTTP {status})" if status is not None else ""))
        self.reason = reason
        self.status = status


class AccountConflictError(AegisError, ValueError):
    """An account could not be written beside the ones there are.

    ``reason`` is one of a closed set: ``address_taken``, ``identity_linked`` (that person already
    has an account in the company) or ``address_unconfirmed`` (the write would have made proven an
    address nobody confirmed). Whose address it was is not in it. Still a ``ValueError``.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(f"account not written: {reason}")
        self.reason = reason
