"""Stand-ins for what a host injects into ``cogno_aegis.recovery``: a clock, a Redis client that
keeps TTLs by that clock, one-time-code services, and a mail carrier."""

import asyncio
import copy
import hmac
import itertools


class Clock:
    def __init__(self, now=5_000.0):
        self.now = now

    def __call__(self):
        return self.now


class FakeRedis:
    """The calls of a ``redis.asyncio`` client the stores use. Every call gives the loop back once,
    so two flows really interleave."""

    def __init__(self, clock):
        self._clock, self._kept, self.calls = clock, {}, []

    def _live(self, key):
        item = self._kept.get(key)
        if item is not None and item[1] is not None and self._clock() >= item[1]:
            del self._kept[key]
            return None
        return item

    def ttl(self, key):
        """Seconds left, or ``None`` for a key that never ends."""
        ends = self._live(key)[1]
        return None if ends is None else ends - self._clock()

    def keys(self):
        return sorted(k for k in list(self._kept) if self._live(k))

    async def set(self, key, value, ex=None, nx=False):
        await asyncio.sleep(0)
        self.calls.append("set")
        if nx and self._live(key):
            return None
        self._kept[key] = (str(value), None if ex is None else self._clock() + ex)
        return True

    async def get(self, key):
        await asyncio.sleep(0)
        item = self._live(key)
        return None if item is None else item[0]

    async def getdel(self, key):
        await asyncio.sleep(0)
        item = self._live(key)
        self._kept.pop(key, None)
        return None if item is None else item[0]

    async def delete(self, key):
        self._kept.pop(key, None)

    async def incr(self, key):
        await asyncio.sleep(0)
        self.calls.append("incr")
        item = self._live(key)
        count = 1 if item is None else int(item[0]) + 1
        self._kept[key] = (str(count), None if item is None else item[1])
        return count

    async def decr(self, key):
        await asyncio.sleep(0)
        self.calls.append("decr")
        item = self._live(key)
        count = -1 if item is None else int(item[0]) - 1
        self._kept[key] = (str(count), None if item is None else item[1])
        return count

    async def expire(self, key, ttl):
        self.calls.append("expire")
        self._kept[key] = (self._kept[key][0], self._clock() + ttl)

    async def exists(self, key):
        return int(self._live(key) is not None)


class Codes:
    """A code service: one code per address, spent when it is right. ``mails`` holds what left, as
    ``(address, code, sender)``; ``asked`` every comparison made."""

    def __init__(self, store):
        self.store, self.mails, self.asked = store, [], []
        self._numbers = itertools.count(111111)

    async def send(self, email, *, sender=None):
        code = f"{next(self._numbers):06d}"
        await self.store.set(f"code:{email}", code, 600)
        self.mails.append((email, code, sender))
        return True

    async def verify(self, email, code):
        self.asked.append((email, code))
        kept = await self.store.get(f"code:{email}")
        if kept is None or not hmac.compare_digest(kept, code):
            return False
        await self.store.delete(f"code:{email}")
        return True


class Carrier:
    """A mail server: it answers ``answer``, or raises it. ``seen`` holds the codes of the messages it
    was given, whatever it said of them."""

    def __init__(self, answer=True):
        self.answer, self.seen = answer, []

    async def __call__(self, to, subject, body):
        self.seen.append(body)
        await asyncio.sleep(0)
        if isinstance(self.answer, type):
            raise self.answer
        return self.answer


class StoredFirst(Codes):
    """A code service that stores the code and THEN mails it, and answers ``True`` whatever happened
    to the mail."""

    def __init__(self, store, sender=None):
        super().__init__(store)
        self.sender = sender

    async def send(self, email, *, sender=None):
        code = f"{next(self._numbers):06d}"
        await self.store.set(f"code:{email}", code, ttl_seconds=600)
        await self.store.delete(f"tries:{email}")
        carrier = sender or self.sender
        if carrier is not None:
            await carrier(email, "Your code", code)
        return True


class Prefixed:
    """One purpose's view of a store."""

    def __init__(self, store, purpose):
        self._store, self.purpose = store, purpose

    async def set(self, key, value, ttl_seconds):
        await self._store.set(f"{self.purpose}|{key}", value, ttl_seconds)

    async def get(self, key):
        return await self._store.get(f"{self.purpose}|{key}")

    async def delete(self, key):
        await self._store.delete(f"{self.purpose}|{key}")


def scoped(codes, purpose):
    view = copy.copy(codes)
    view.store = Prefixed(codes.store, purpose)
    return view
