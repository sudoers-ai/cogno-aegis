"""The key/value stores behind the recovery flows: TTL, single steps, bounded memory."""

import asyncio
import threading
import time

import pytest
from recovery_doubles import Clock, FakeRedis

from cogno_aegis.recovery import KeyValueStore, ProcessMemoryStore, RedisKeyValueStore, StoreFullError


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture(params=["memory", "redis"])
def store(request, clock):
    if request.param == "memory":
        return ProcessMemoryStore(clock=clock)
    return RedisKeyValueStore(FakeRedis(clock), prefix="p:")


async def test_a_value_lives_until_its_ttl_and_not_at_it(store, clock):
    assert isinstance(store, KeyValueStore)
    await store.set("k", "v", 30)
    clock.now += 29.9
    assert await store.get("k") == "v" and await store.exists("k") is True
    clock.now += 0.1
    assert await store.get("k") is None and await store.exists("k") is False


async def test_add_writes_only_where_nothing_lives(store, clock):
    assert await store.add("k", "first", 30) is True
    assert await store.add("k", "second", 30) is False and await store.get("k") == "first"
    clock.now += 30
    assert await store.add("k", "third", 30) is True and await store.get("k") == "third"


async def test_two_adds_together_write_once(store):
    assert sorted(await asyncio.gather(*(store.add("k", str(n), 30) for n in range(5)))) == [
        False, False, False, False, True]


async def test_a_value_is_taken_by_one_caller(store, clock):
    await store.set("k", "v", 30)
    got = await asyncio.gather(*(store.take("k") for _ in range(9)))
    assert sorted(got, key=str) == [None] * 8 + ["v"] and await store.exists("k") is False
    assert await store.add("k", "again", 30) is True and await store.take("other") is None
    clock.now += 30
    assert await store.take("k") is None


@pytest.mark.parametrize("call,args,once", [
    ("take", (), "1"), ("add", ("1", 30), True), ("incr", (30,), 2)], ids=["take", "add", "incr"])
def test_threads_that_share_the_memory_store_take_turns(call, args, once):
    """The clock is read inside each step, and lets the other threads run."""
    now = [5_000.0]

    def clock():
        time.sleep(0.002)
        return now[0]

    store, got = ProcessMemoryStore(clock=clock), []
    asyncio.run(store.set("k", "1", 30))
    if call == "add":
        now[0] += 30                                                # what was there has ended
    begin = threading.Barrier(6)

    def one():
        begin.wait()
        got.append(asyncio.run(getattr(store, call)("k", *args)))

    threads = [threading.Thread(target=one) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(got) == 6 and got.count(once) == 1


async def test_delete_forgets_and_an_absent_key_is_no_error(store):
    await store.set("k", "v", 30)
    await store.delete("k")
    await store.delete("k")
    assert await store.get("k") is None


async def test_a_count_keeps_the_window_of_its_first(store, clock):
    assert await store.incr("n", 30) == 1
    clock.now += 20
    assert await store.incr("n", 30) == 2
    clock.now += 10
    assert await store.incr("n", 30) == 1


async def test_counts_in_flight_together_are_all_different(store):
    assert sorted(await asyncio.gather(*(store.incr("n", 30) for _ in range(20)))) == list(
        range(1, 21))


async def test_one_is_taken_back_from_a_live_count_and_its_end_stays(store, clock):
    await store.incr("n", 30)
    await store.incr("n", 30)
    clock.now += 20
    await store.decr("n")
    assert await store.get("n") == "1" and await store.incr("n", 30) == 2
    clock.now += 10
    assert await store.get("n") is None


async def test_nothing_is_taken_back_from_a_count_that_is_over_or_at_zero(store, clock):
    await store.decr("n")                                           # it never began
    assert await store.get("n") is None and await store.incr("n", 30) == 1
    await store.decr("n")
    assert await store.get("n") == "0"                              # and goes no lower
    await store.decr("n")
    assert await store.incr("n", 30) == 1
    clock.now += 30
    await store.decr("n")
    assert await store.exists("n") is False and await store.incr("n", 30) == 1


@pytest.mark.parametrize("ttl", [0, -1, None, True, float("nan"), float("inf")], ids=str)
@pytest.mark.parametrize("call", ["set", "add", "incr"])
async def test_nothing_is_kept_without_an_end(store, call, ttl):
    args = ("k", ttl) if call == "incr" else ("k", "v", ttl)
    with pytest.raises(ValueError, match="^ttl_seconds "):
        await getattr(store, call)(*args)
    assert await store.get("k") is None


async def test_the_redis_count_is_born_with_its_ttl(clock):
    """A process that dies right after the count leaves a key that still ends."""
    redis = FakeRedis(clock)
    store = RedisKeyValueStore(redis, prefix="p:")

    async def dies(key, ttl):
        raise ConnectionError

    redis.expire = dies
    with pytest.raises(ConnectionError):
        await store.incr("n", 30)
    assert redis.ttl("p:n") == 30


async def test_a_redis_count_that_expired_between_the_two_calls_gets_a_ttl_too(clock):
    redis = FakeRedis(clock)
    store = RedisKeyValueStore(redis, prefix="p:")
    real = redis.incr

    async def late(key):
        redis._kept.clear()
        return await real(key)

    redis.incr = late
    assert await store.incr("n", 30) == 1 and redis.ttl("p:n") == 30


async def test_every_redis_key_begins_with_the_prefix(clock):
    redis = FakeRedis(clock)
    store = RedisKeyValueStore(redis, prefix="p:")
    await store.set("a", "1", 5)
    await store.add("b", "1", 5)
    await store.incr("c", 5)
    assert redis.keys() == ["p:a", "p:b", "p:c"]


@pytest.mark.parametrize("prefix", ["", None, 5], ids=str)
def test_a_redis_store_needs_a_client_and_a_prefix(prefix, clock):
    with pytest.raises(ValueError, match="^prefix "):
        RedisKeyValueStore(FakeRedis(clock), prefix=prefix)
    with pytest.raises(ValueError, match="^client "):
        RedisKeyValueStore(None, prefix="p:")


async def test_a_full_memory_store_refuses_and_drops_no_live_key(clock):
    store = ProcessMemoryStore(clock=clock, max_keys=2)
    await store.set("old", "v", 10)
    await store.incr("tries", 100)
    with pytest.raises(StoreFullError):
        await store.set("one more", "v", 10)
    assert await store.incr("tries", 100) == 2 and await store.get("old") == "v"
    clock.now += 10
    await store.set("one more", "v", 10)                        # the place of the one that ended
    assert await store.incr("tries", 100) == 3


@pytest.mark.parametrize("most", [0, -1, True, 1.5, None], ids=str)
def test_the_memory_store_is_bounded(most):
    with pytest.raises(ValueError, match="^max_keys "):
        ProcessMemoryStore(max_keys=most)


async def test_a_repr_shows_no_key_and_no_value(store):
    await store.set("code:ana@a.example", "424242", 30)
    assert "ana" not in repr(store) and "424242" not in repr(store)
