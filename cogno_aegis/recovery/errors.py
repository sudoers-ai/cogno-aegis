"""
cogno_aegis.recovery.errors — what the recovery flows raise.

A message names the rule that was broken, never the value that broke it: an address, a code, a
token or a password given by somebody is not repeated in an exception.
"""

from __future__ import annotations

from cogno_aegis.errors import AegisError


class CodesNotScopedError(AegisError):
    """The code service could not be narrowed to one purpose, so a code sent for another door
    would open this one. See ``CodeHoldRules.shared_codes``."""


class StoreFullError(AegisError):
    """A process-memory store holds its maximum of live keys. Nothing was written: dropping a live
    key instead could drop the count of somebody's wrong tries."""


class InviteRefused(AegisError, ValueError):
    """The terms make no invite. ``code`` is ``terms_problem``'s, or ``no_address``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code
