"""The brake on guessing one account's password."""

import asyncio

import pytest
from recovery_doubles import Clock

from cogno_aegis.recovery import LoginFailureGuard

NUMBERS = {"free": 3, "window_s": 100.0, "first_interval_s": 0.25, "max_interval_s": 2.0,
           "max_wait_s": 5.0, "max_keys": 50}


class Door:
    """A guard whose waits move the clock when ``moves`` is on, and are only noted when it is not."""

    def __init__(self, moves=False, **numbers):
        self.clock, self.waits, self.moves = Clock(), [], moves
        self.guard = LoginFailureGuard(**{**NUMBERS, **numbers}, clock=self.clock,
                                       sleep=self.sleep)

    async def sleep(self, seconds):
        self.waits.append(seconds)
        if self.moves:
            self.clock.now += seconds

    async def fail(self, times, account="ana"):
        return [await self.guard.admit(account) for _ in range(times)]


async def test_the_first_failures_are_free_and_then_the_checks_grow_apart():
    door = Door(moves=True)
    assert await door.fail(9) == [True] * 9
    assert door.waits == [0.25, 0.5, 1.0, 2.0, 2.0, 2.0]


async def test_attempts_together_stand_in_one_line_and_a_full_line_refuses():
    door = Door()
    got = await door.fail(12)
    assert door.waits == [0.25, 0.75, 1.75, 3.75] and got == [True] * 7 + [False] * 5
    door.clock.now += 1.0                                          # the line has moved
    assert await door.fail(2) == [True, False] and door.waits[-1] == 4.75


async def test_attempts_in_flight_together_each_take_their_own_place():
    """The place is taken before the wait: whoever arrives meanwhile stands behind it."""
    door, real = Door(), asyncio.sleep

    async def sleep(seconds):
        door.waits.append(seconds)
        await real(0)

    door.guard._sleep = sleep
    got = await asyncio.gather(*(door.guard.admit("ana") for _ in range(12)))
    assert door.waits == [0.25, 0.75, 1.75, 3.75] and got == [True] * 7 + [False] * 5


async def test_a_refused_attempt_takes_no_place():
    door = Door()
    await door.fail(100)
    before = dict(door.guard._counts)
    assert await door.guard.admit("ana") is False and door.guard._counts == before


async def test_the_longest_wait_is_still_a_place():
    door = Door(max_wait_s=3.75)
    assert await door.fail(8) == [True] * 7 + [False]


async def test_a_right_password_forgets_the_account_and_no_other():
    door = Door(moves=True)
    await door.fail(6)
    await door.fail(6, "bia")
    door.guard.succeeded("ana")
    door.guard.succeeded("nobody")
    door.waits.clear()
    assert await door.fail(3) == [True] * 3 and door.waits == []
    await door.fail(1, "bia")
    assert door.waits == [2.0]


async def test_the_count_ends_with_the_window_of_its_first_failure():
    door = Door()
    await door.fail(4)
    door.clock.now += 99.9
    await door.fail(1)
    assert door.guard._counts["ana"][1] == 5
    door.clock.now += 0.1
    await door.fail(1)
    assert door.guard._counts["ana"] == (door.clock.now + 100.0, 1, door.clock.now)


async def test_the_memory_is_bounded_and_the_oldest_window_goes_first():
    door = Door(max_keys=2)
    for account in ("one", "two", "one", "three"):
        await door.fail(1, account)
    assert list(door.guard._counts) == ["two", "three"]
    for n in range(500):
        await door.fail(1, f"made-up-{n}")
    assert len(door.guard._counts) == 2


async def test_a_new_window_is_the_newest_even_of_an_old_account():
    door = Door(max_keys=3)
    await door.fail(1, "one")
    door.clock.now += 50
    await door.fail(1, "two")
    door.clock.now += 50                                            # the window of "one" is over
    await door.fail(1, "one")
    await door.fail(1, "three")
    await door.fail(1, "four")
    assert list(door.guard._counts) == ["one", "three", "four"]


async def test_an_account_nobody_has_is_counted_alike():
    door = Door()
    assert await door.fail(12, "nobody") == await door.fail(12, "ana")


async def test_a_clock_that_reads_nothing_refuses():
    door = Door()
    door.clock.now = float("nan")
    assert await door.guard.admit("ana") is False


async def test_the_guard_waits_for_real():
    guard = LoginFailureGuard(**{**NUMBERS, "free": 1, "first_interval_s": 0.01})
    loop = asyncio.get_running_loop()
    began = loop.time()
    assert [await guard.admit("ana") for _ in range(2)] == [True, True]
    assert loop.time() - began >= 0.009


async def test_a_very_small_first_interval_still_reaches_the_longest():
    door = Door(moves=True, first_interval_s=1e-6, window_s=1e6)
    await door.fail(60)
    assert door.waits[-1] == 2.0


WRONG = [(name, value) for name in sorted(NUMBERS)
         for value in (0, -1, None, True, float("nan"), float("inf"), "3")]
WRONG += [(name, 10 ** 400) for name in sorted(NUMBERS) if name.endswith("_s")]


@pytest.mark.parametrize("name,value", WRONG, ids=[f"{n}-{str(v)[:6]}" for n, v in WRONG])
def test_every_number_is_real_and_above_zero(name, value):
    with pytest.raises(ValueError, match=f"^{name} must"):
        LoginFailureGuard(**{**NUMBERS, name: value})


async def test_a_repr_shows_no_account():
    door = Door()
    await door.fail(1, "ana@a.example")
    assert repr(door.guard) == "LoginFailureGuard(accounts=1)"
