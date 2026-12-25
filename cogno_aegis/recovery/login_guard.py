"""
cogno_aegis.recovery.login_guard — failed passwords, counted per ACCOUNT.

A limit per address leaves a password guessable at its full rate from every new address, so the
account itself is counted. The count slows and does not lock: a lock would let any stranger who
knows an e-mail keep its owner out with a few tries every few minutes.

The first failures are free, for a person with the wrong password in mind. After them the
account's passwords are checked in a line, each further apart than the last, up to a longest
interval. That interval is the ceiling, and no number of addresses raises it. It slows a guesser
with many addresses and does not stop a patient one: a short common password still falls.
Whoever would wait longer than ``max_wait_s`` is refused. So to stand in the owner's way a guesser
has to keep the line full all the time, and even then the owner's next try may find a place in it.

**The refusal has to read like a wrong password**, and an account nobody has is counted alike:
otherwise the answer says who has a login.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Awaitable, Callable

from cogno_aegis.recovery._checks import positive_int, positive_number


class LoginFailureGuard:
    """Spaces out the password checks of an account with many recent failures.

    :meth:`admit` COUNTS the attempt before the password is checked, so attempts in flight together
    cannot all read a count none of them has raised yet. :meth:`succeeded` forgets the account, so
    only failures are left standing. A refused attempt counts nothing and takes no place. The count
    ends ``window_s`` after its FIRST failure however long the guessing goes on. Nothing has to be
    unlocked by hand.

    * ``free`` — the failures before the line begins.
    * ``first_interval_s`` — the first distance between two checks; it doubles up to
      ``max_interval_s``.
    * ``max_wait_s`` — the longest anybody waits in the line.
    * ``max_keys`` — accounts remembered at once. The account is the caller's to invent, so the
      memory it can take is bounded, and the oldest count goes first.

    Pass the account as a digest of the folded address, so no address is kept here. Per process, in
    memory: a restart forgets, and N workers allow N times the rate."""

    def __init__(self, *, free: int, window_s: float, first_interval_s: float,
                 max_interval_s: float, max_wait_s: float, max_keys: int,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: "Callable[[float], Awaitable[Any]]" = asyncio.sleep) -> None:
        self._free = positive_int(free, "free")
        self._window_s = positive_number(window_s, "window_s")
        self._first_s = positive_number(first_interval_s, "first_interval_s")
        self._max_s = positive_number(max_interval_s, "max_interval_s")
        self._max_wait_s = positive_number(max_wait_s, "max_wait_s")
        self._max_keys = positive_int(max_keys, "max_keys")
        self._clock, self._sleep = clock, sleep
        #: account -> (when its window ends, attempts in it, when the next check may run); oldest
        #: window first.
        self._counts: "dict[str, tuple[float, int, float]]" = {}

    def __repr__(self) -> str:
        return f"LoginFailureGuard(accounts={len(self._counts)})"

    async def admit(self, account: str) -> bool:
        """Wait for this attempt's turn to check a password; ``False`` when the line is full."""
        now = self._clock()
        ends, count, turn = self._counts.get(account, (now, 0, now))
        if not now < ends:
            self._counts.pop(account, None)         # a new window goes to the end of the order
            while len(self._counts) >= self._max_keys:
                del self._counts[next(iter(self._counts))]
            ends, count, turn = now + self._window_s, 0, now
        turn = max(now, turn)
        if not turn - now <= self._max_wait_s:
            return False
        over = count + 1 - self._free
        gap = min(self._max_s, self._first_s * 2.0 ** min(over, 64)) if over >= 0 else 0.0
        self._counts[account] = (ends, count + 1, turn + gap)
        if turn > now:
            await self._sleep(turn - now)
        return True

    def succeeded(self, account: str) -> None:
        self._counts.pop(account, None)


__all__ = ["LoginFailureGuard"]
