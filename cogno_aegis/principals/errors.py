"""
cogno_aegis.principals.errors — how a caller is refused.

Every refusal is an exception with a closed ``reason``. What a request carried is never in the
message: a host may log ``str(exc)`` and an HTTP layer may answer with ``detail``.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from cogno_aegis.errors import AegisError


class MissingPackageError(AegisError, ImportError):
    """An optional package is needed and is not installed. ``extra`` is what to install
    (``pip install "cogno-aegis[<extra>]"``)."""

    def __init__(self, extra: str, package: str) -> None:
        super().__init__(f"this needs the '{package}' package: pip install \"cogno-aegis[{extra}]\"")
        self.extra = extra
        self.package = package


class NoCredentialError(AegisError, ValueError):
    """A guard was asked for with nothing a caller could prove who it is with, or a route with no
    guard. It is for the application to stop on: nothing here serves such a route open."""


class AccessRefused(AegisError):
    """This caller may not do this.

    * ``status`` — ``401`` (who are you), ``403`` (not yours), ``408`` or ``413`` (a body the guard has
      to read is too slow, or too long) or ``503`` (nobody could tell);
    * ``detail`` — the sentence an HTTP answer carries. It never quotes the request;
    * ``reason`` — a closed word, for a log or a counter;
    * ``scope`` — for a ``403``, a ``408`` or a ``413``, which question said no;
    * ``fields`` — for a token out of date, which claims differ (names, never values);
    * ``error`` — for a ``503`` or a check that broke, the class of the failure.

    ``principal``, ``actor`` and ``call`` say who and what it was about, for a host that writes its
    own audit line. They are not in the message and not in the ``repr``.
    """

    def __init__(self, status: int, detail: str, *, reason: str, scope: str = "",
                 fields: Tuple[str, ...] = (), error: str = "", principal: Any = None,
                 actor: Optional[str] = None, call: Any = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.reason = reason
        self.scope = scope
        self.fields = fields
        self.error = error
        self.principal = principal
        self.actor = actor if actor is not None else getattr(principal, "actor", None)
        self.call = call

    @property
    def headers(self) -> Optional[Dict[str, str]]:
        """What an HTTP answer adds: the challenge of a ``401``."""
        return {"WWW-Authenticate": "Bearer"} if self.status == 401 else None


class TokenRefused(AegisError):
    """A signed token proves nobody. ``reason``: ``expired``, ``bad_signature`` or ``malformed``."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"token refused: {reason}")
        self.reason = reason


class CallRefused(AegisError, LookupError):
    """No credential can be minted for this call. The message names the rule, never a value."""


class RequestRefused(AegisError, ValueError):
    """A request could not be turned into a caller or a company. ``reason``: ``unreadable_field``,
    ``unknown_key``, ``company_mismatch`` or ``reserved_id``."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"request refused: {reason}")
        self.reason = reason


class ReservedIdError(RequestRefused):
    """A request named an id that only the server's own code may use, without the server's mark."""

    def __init__(self) -> None:
        super().__init__("reserved_id")
