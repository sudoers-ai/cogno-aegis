"""
cogno_aegis.recovery.stores — the key/value store with a TTL that the flows keep their state in.

``KeyValueStore`` is the protocol: five calls a one-time-code service usually asks for already
(``set``/``get``/``delete``/``incr``/``exists``), ``add``, that writes only where nothing is,
``take``, that gives a value to one caller only, and ``decr``, that takes one back from a count. Two
implementations:

* ``RedisKeyValueStore`` — shared by every worker of a deployment. The client is the host's; this
  library has no dependency on a Redis package and never sees a connection string.
* ``ProcessMemoryStore`` — one process, gone with it. Nothing here falls back to it: a host that
  wants it builds it by name. With more than one worker, a code sent by one is unknown to the
  others, and wrong tries are counted per worker, which multiplies them.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Optional, Protocol, runtime_checkable

from cogno_aegis.recovery._checks import positive_int, positive_number
from cogno_aegis.recovery.errors import StoreFullError


@runtime_checkable
class KeyValueStore(Protocol):
    """Text under a key for a time. Every write carries its TTL: nothing is kept for ever."""

    async def set(self, key: str, value: str, ttl_seconds: int) -> None: ...

    async def add(self, key: str, value: str, ttl_seconds: int) -> bool:
        """Write only where there is no live value, in ONE step; was it written?"""
        ...

    async def get(self, key: str) -> Optional[str]: ...

    async def take(self, key: str) -> Optional[str]:
        """The live value, gone from the store in the SAME step: of many callers at once, one has
        it and the others have ``None``. What may be done once is done by whoever took it."""
        ...

    async def delete(self, key: str) -> None: ...

    async def incr(self, key: str, ttl_seconds: int) -> int:
        """Add one, in ONE step, and answer the new count. The first one sets the TTL and the
        next ones leave it: trying again does not extend the window."""
        ...

    async def decr(self, key: str) -> None:
        """Take one back from a live count, whose end stays where it was. A count that ended, or
        never began, is left as it is: none goes below zero."""
        ...

    async def exists(self, key: str) -> bool: ...


class ProcessMemoryStore:
    """A ``KeyValueStore`` in this process's memory: tests, development, a single process, whose
    threads may share it: each call is one step under a lock.

    ``max_keys`` bounds it. When it is full of live keys a write raises ``StoreFullError``."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = 10_000) -> None:
        self._clock = clock
        self._max_keys = positive_int(max_keys, "max_keys")
        self._kept: "dict[str, tuple[str, float]]" = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"ProcessMemoryStore(keys={len(self._kept)})"

    def _live(self, key: str) -> "Optional[tuple[str, float]]":
        item = self._kept.get(key)
        if item is not None and not self._clock() < item[1]:
            del self._kept[key]
            return None
        return item

    def _write(self, key: str, value: str, ends: float) -> None:
        if key not in self._kept and len(self._kept) >= self._max_keys:
            now = self._clock()
            self._kept = {k: item for k, item in self._kept.items() if now < item[1]}
            if len(self._kept) >= self._max_keys:
                raise StoreFullError("the store holds its maximum of live keys")
        self._kept[key] = (value, ends)

    def _ends(self, ttl_seconds: int) -> float:
        return self._clock() + positive_number(ttl_seconds, "ttl_seconds")

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        ends = self._ends(ttl_seconds)
        with self._lock:
            self._write(key, value, ends)

    async def add(self, key: str, value: str, ttl_seconds: int) -> bool:
        ends = self._ends(ttl_seconds)
        with self._lock:
            if self._live(key) is not None:
                return False
            self._write(key, value, ends)
            return True

    async def get(self, key: str) -> Optional[str]:
        with self._lock:
            item = self._live(key)
        return None if item is None else item[0]

    async def take(self, key: str) -> Optional[str]:
        with self._lock:
            item = self._live(key)
            self._kept.pop(key, None)
        return None if item is None else item[0]

    async def delete(self, key: str) -> None:
        with self._lock:
            self._kept.pop(key, None)

    async def incr(self, key: str, ttl_seconds: int) -> int:
        ends = self._ends(ttl_seconds)
        with self._lock:
            item = self._live(key)
            count = 1 if item is None else int(item[0]) + 1
            self._write(key, str(count), ends if item is None else item[1])
        return count

    async def decr(self, key: str) -> None:
        with self._lock:
            item = self._live(key)
            if item is not None and int(item[0]) > 0:
                self._write(key, str(int(item[0]) - 1), item[1])

    async def exists(self, key: str) -> bool:
        with self._lock:
            return self._live(key) is not None


class RedisKeyValueStore:
    """A ``KeyValueStore`` in Redis, shared across workers.

    ``client`` is a ``redis.asyncio`` client made with ``decode_responses=True``. ``prefix`` begins
    every key and is required: two stores with one prefix read each other's keys. ``take`` is
    ``GETDEL``, which Redis has from 6.2 on."""

    def __init__(self, client: Any, *, prefix: str) -> None:
        if client is None:
            raise ValueError("client is required")
        if not isinstance(prefix, str) or not prefix:
            raise ValueError("prefix is required")
        self._r, self._prefix = client, prefix

    def __repr__(self) -> str:
        return f"RedisKeyValueStore(prefix={self._prefix!r})"

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        await self._r.set(self._prefix + key, value, ex=positive_int(ttl_seconds, "ttl_seconds"))

    async def add(self, key: str, value: str, ttl_seconds: int) -> bool:
        return bool(await self._r.set(self._prefix + key, value, nx=True,
                                      ex=positive_int(ttl_seconds, "ttl_seconds")))

    async def get(self, key: str) -> Optional[str]:
        return await self._r.get(self._prefix + key)

    async def take(self, key: str) -> Optional[str]:
        return await self._r.getdel(self._prefix + key)

    async def delete(self, key: str) -> None:
        await self._r.delete(self._prefix + key)

    async def incr(self, key: str, ttl_seconds: int) -> int:
        # The key is born WITH its TTL, so a process that dies between the two calls leaves no
        # count that never ends. The last line is for a key that expired between them.
        await self.add(key, "0", ttl_seconds)
        count = int(await self._r.incr(self._prefix + key))
        if count == 1:
            await self._r.expire(self._prefix + key, ttl_seconds)
        return count

    async def decr(self, key: str) -> None:
        if await self._r.decr(self._prefix + key) < 0:      # it had ended, and this began another
            await self._r.delete(self._prefix + key)

    async def exists(self, key: str) -> bool:
        return bool(await self._r.exists(self._prefix + key))


__all__ = ["KeyValueStore", "ProcessMemoryStore", "RedisKeyValueStore"]
