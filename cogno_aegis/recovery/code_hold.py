"""
cogno_aegis.recovery.code_hold — a conversation that waits for a one-time code.

A visitor whose e-mail is in a domain the company declared is sent a code; until it arrives, what they
write is read as the code. The right one proves the mailbox, and a callback of the host gives them
what the proof is worth (usually a staff role: ``make_role_elevation``).

The code itself — made, sent, compared, spent — belongs to the host's code service
(``CodeService``). What is decided here:

* **One purpose, one person.** The service is narrowed (``CodeHoldRules.scope``) to a purpose made
  of the company and the person of the hold (``hold_purpose``), so a code sent for any other door,
  company or person is no code here. A service that cannot be narrowed is refused.
* **One hold at a time.** ``CodeHoldStore.open`` writes only where no live hold is, in one step:
  two messages that arrive together send one code.
* **A bounded number of tries and of codes in a time, wherever it begins.** A limit is so many
  places, and each is free again when ITS time is over: one number with one end would let the last
  seconds of an hour and the first of the next together hold almost twice as many. A person has so
  many tries and codes, a mailbox and a company so many codes, and a company and the whole deployment
  so many in a UTC day. No new hold, new code or new person gives one back. Each is counted BEFORE it
  is used, in one step, so tries in flight together cannot all read a count none of them has raised.
  The limits of a code are all asked first: a person whom the traffic of others leaves without one
  has lost none of theirs.
* **A code that did not leave costs nobody one.** The person, the mailbox, the company and the day
  have it back. What bounds a mail server that fails is how often it is asked, whatever it answers.
  One whose request was cancelled on its way counts, as its mail may leave all the same.
* **One right answer is granted once.** Whoever sent it takes the hold out of the store, in one
  step, BEFORE the host is asked to give anything: of right answers in flight together one is
  ``GRANTED``, however the code service compares them.
* **An answer is an outcome, not a sentence.** The host says it in its own words. ``LOCKED`` is
  answered without asking whether the code was right.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import (Any, Awaitable, Callable, Collection, Iterable, NamedTuple, Optional, Protocol,
                    runtime_checkable)
from urllib.parse import quote

from cogno_aegis.recovery._checks import is_finite, positive_int, required_text
from cogno_aegis.recovery.errors import CodesNotScopedError
from cogno_aegis.recovery.stores import KeyValueStore

logger = logging.getLogger(__name__)

#: ``on_verified(identity_id, tenant_id)``: give the person what the proof is worth. Only ``True``
#: means it was given.
OnVerified = Callable[[str, str], Awaitable[Any]]

#: The most places a limit may have, as each one costs a read of the store. A higher number is for a
#: limit of the day, which is one number.
MAX_PLACES = 100
#: How long the number of a day is kept: past the end of the day, whenever in it the number began.
_DAY_SECONDS = 26 * 3600


@dataclass(frozen=True)
class CodeHold:
    """A conversation waiting for a code. Who it is stays out of the ``repr``."""

    identity_id: str = field(repr=False)
    tenant_id: str
    email: str = field(repr=False)
    name: str = field(default="", repr=False)
    created_at: float = 0.0


class CodeOutcome(str, Enum):
    """What happened to a message, or to a request to begin."""

    #: A code went out.
    SENT = "sent"
    #: No code left: the service did not send it, or a mail server has been asked often enough for now
    #: (the log says which). It is nobody's code. A hold that was only beginning is not left open, and
    #: one that was open stands: the person may ask again.
    NOT_SENT = "not_sent"
    #: No hold was opened and nothing was sent: one is already open.
    NOT_STARTED = "not_started"
    #: No code goes out for now: the person, the mailbox or the company has had its codes (the log
    #: says which). Where a hold was open, the last code sent still works while there are tries; a
    #: hold that was only beginning is not left open.
    NO_MORE_CODES = "no_more_codes"
    #: The same, until the UTC day is over: the company, or the whole deployment, has had its codes of
    #: the day.
    NO_MORE_CODES_TODAY = "no_more_codes_today"
    #: The message is not a code. Nothing was counted.
    NEEDS_CODE = "needs_code"
    #: Not the code, or no longer: a code is spent when it is right, and a hold has an end.
    WRONG = "wrong"
    #: The person has had their tries. Until one of them is old enough no code opens a hold of theirs,
    #: none is sent and none is begun.
    LOCKED = "locked"
    #: The right code, and the host gave what it is worth.
    GRANTED = "granted"
    #: The right code, now spent, and the host gave nothing.
    NOT_GRANTED = "not_granted"


@runtime_checkable
class CodeService(Protocol):
    """The host's one-time codes. ``send`` makes a code, keeps it for a time and mails it;
    ``verify`` compares without a timing difference and spends the code it accepts in one step.
    Only ``True`` counts as a yes from either.

    From ``send``, ``True`` must mean that the mail transport ACCEPTED the message for this address.
    A service that answers ``True`` whatever its transport said makes a person wait for a code that
    never went: ``mail_new_code`` is for that one. A ``send`` that raises has sent nothing, as far as
    anybody counts: only ``max_sends_*`` bound a mail that left all the same."""

    async def send(self, email: str) -> bool: ...

    async def verify(self, email: str, code: str) -> bool: ...


def hold_purpose(hold: CodeHold) -> str:
    """The purpose of a hold's codes: its company and its person, neither of which can be written
    so that it reads as another pair."""
    return f"hold:{quote(hold.tenant_id, safe='')}:{quote(hold.identity_id, safe='')}"


def _number_of_places(value: Any, name: str) -> int:
    """``value`` when a limit may have so many places."""
    if positive_int(value, name) > MAX_PLACES:
        raise ValueError(f"{name} must be {MAX_PLACES} or less, as each place costs a read of the "
                         "store: a higher number is for a limit of the day, max_codes_per_company_day")
    return value


@dataclass(frozen=True)
class CodeHoldRules:
    """How holds behave in this deployment.

    * ``scope(service, purpose)`` — the code service as ONE purpose sees it: same mailbox, keys of
      its own. A result of ``None``, the very service it was given, or one over the very same
      ``store``, is refused.
    * ``max_tries`` / ``max_codes`` — of one person in one company, in any ``count_seconds``; the
      code that begins a hold is one.
    * ``max_codes_per_mailbox`` — sent to one mailbox in any ``count_seconds``, by whoever asks. The
      deployment has one count for a mailbox, its capitals and its ``+tag`` left out.
    * ``max_codes_per_company`` — sent for one company in any ``count_seconds``. As a person with no
      code has nothing to try, it also bounds the guesses that many people make together. The
      defaults are small on purpose: a host with more people than that passes its own.
    * ``max_codes_per_company_day`` / ``max_codes_per_deployment_day`` — sent in one UTC day, for one
      company and for all of them together. A crowd at one company closes that company; the second
      number closes every one of them, so keep it far above the first. It is there for a failure of
      the deployment's own, and reaching it is an ERROR in the log.
    * ``max_sends_per_person`` — how often the code service is asked for one person in one company, in
      any ``count_seconds``, whatever it answers and whatever addresses they give. With fewer than
      ``max_codes`` it is this number that decides.
    * ``max_sends_per_mailbox`` / ``max_sends_per_company`` — the same for one mailbox and for one
      company, in any ``sends_seconds``.
    * ``count_seconds`` — how long each thing counts, from when IT was made. A hold that lasts longer
      than that makes them count as long as itself.
    * ``sends_seconds`` — the same, for the two numbers above it.
    * ``resend_words`` — the messages that ask for another code, in lower case.
    * ``code_digits`` — how long a code is.
    * ``purpose(hold)`` — see ``hold_purpose``. A purpose shared by a whole company makes one
      person's wrong tries burn another's code for the same address.
    * ``shared_codes=True`` — UNSAFE: use the service as it is, with no purpose. A code sent for
      any other door of the deployment then opens this one.
    * ``unlimited_tries=True`` — UNSAFE: count neither tries nor codes, of anybody. Whoever may ask
      for a new code without end may guess without end, and fill a mailbox.

    The numbers of tries, of codes and of sends are counted by places, and ``MAX_PLACES`` is the most
    each may be. The two of the day have no such bound."""

    scope: Optional[Callable[[Any, str], Any]]
    max_tries: int
    max_codes: int
    max_codes_per_mailbox: int = 5
    max_codes_per_company: int = 20
    max_codes_per_company_day: int = 300
    max_codes_per_deployment_day: int = 3_000
    max_sends_per_person: int = 5
    max_sends_per_mailbox: int = 10
    max_sends_per_company: int = 40
    count_seconds: int = 3600
    sends_seconds: int = 900
    resend_words: Collection[str] = frozenset({"resend", "resend code"})
    code_digits: int = 6
    purpose: Callable[[CodeHold], str] = hold_purpose
    shared_codes: bool = False
    unlimited_tries: bool = False

    def __post_init__(self) -> None:
        for name in ("max_tries", "max_codes", "max_codes_per_mailbox", "max_codes_per_company",
                     "max_sends_per_person", "max_sends_per_mailbox", "max_sends_per_company"):
            _number_of_places(getattr(self, name), name)
        for name in ("max_codes_per_company_day", "max_codes_per_deployment_day", "count_seconds",
                     "sends_seconds", "code_digits"):
            positive_int(getattr(self, name), name)
        if self.scope is None and self.shared_codes is not True:
            raise ValueError("scope is required")
        if isinstance(self.resend_words, str):
            raise ValueError("resend_words must be a collection of texts")

    def codes_of(self, codes: Any, hold: CodeHold) -> Any:
        """``codes`` narrowed to the purpose of ``hold``. Raises ``CodesNotScopedError``."""
        if self.shared_codes is True:
            return codes
        purpose = required_text(self.purpose(hold), "purpose")
        view = None if self.scope is None else self.scope(codes, purpose)
        kept = getattr(codes, "store", None)
        if view is None or view is codes or (kept is not None
                                             and getattr(view, "store", None) is kept):
            raise CodesNotScopedError("the code service has no store to give one purpose its keys")
        return view


def _check_most(what: str, most: Any) -> None:
    if what == "day":
        positive_int(most, "most")
    else:
        _number_of_places(most, "most")


def _count_unreadable(got: Any) -> None:
    """Log a count nobody can read by the class of what came: the failure, or the answer."""
    logger.warning("event=code_hold_count_unreadable error=%s", type(got).__name__)


class CodeHoldStore:
    """The open holds, and what is counted for them, over a ``KeyValueStore``.

    * ``ttl_seconds`` — how long a hold lasts, by ``clock`` as well as by the store's own TTL.
    * ``shared_between_companies=True`` — UNSAFE: one hold per person in the whole deployment. A
      message to one company then answers the hold another company opened.
    * ``trust_store_ttl=True`` — UNSAFE where a key may outlive its TTL: do not check the date of
      a hold against ``clock``.
    """

    def __init__(self, store: KeyValueStore, *, ttl_seconds: int,
                 clock: Callable[[], float] = time.time, shared_between_companies: bool = False,
                 trust_store_ttl: bool = False) -> None:
        if store is None:
            raise ValueError("store is required")
        self._store, self._clock = store, clock
        self._ttl = positive_int(ttl_seconds, "ttl_seconds")
        self._shared = shared_between_companies is True
        self._trust_ttl = trust_store_ttl is True

    def _key(self, tenant_id: str, identity_id: str) -> str:
        required_text(identity_id, "identity_id")
        if self._shared:
            return identity_id
        return f"{quote(required_text(tenant_id, 'tenant_id'), safe='')}:{identity_id}"

    @property
    def ttl_seconds(self) -> int:
        """How long a hold lasts."""
        return self._ttl

    def now(self) -> float:
        """The time, by the clock holds begin and end by."""
        return self._clock()

    def is_live(self, hold: CodeHold) -> bool:
        """Is the time of ``hold`` not over?"""
        return self._trust_ttl or abs(self._clock() - hold.created_at) < self._ttl

    async def get(self, tenant_id: str, identity_id: str) -> Optional[CodeHold]:
        """The person's open hold in this company, or ``None``. A record that cannot be read is no
        hold: nobody is let in by it."""
        return self._read(await self._store.get(self._key(tenant_id, identity_id)),
                          tenant_id, identity_id)

    async def take(self, hold: CodeHold) -> bool:
        """End ``hold``, in one step; was it still the open one, and is this the caller that ended
        it? Of many callers one is told ``True``."""
        key = self._key(hold.tenant_id, hold.identity_id)
        return self._read(await self._store.take(key), hold.tenant_id, hold.identity_id) == hold

    def _read(self, raw: Any, tenant_id: str, identity_id: str) -> Optional[CodeHold]:
        if not raw:
            return None
        try:
            hold = _hold_of(json.loads(raw))
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            logger.warning("event=code_hold_unreadable error=%s", type(exc).__name__)
            return None
        if hold.identity_id != identity_id or not (self._shared or hold.tenant_id == tenant_id):
            logger.warning("event=code_hold_unreadable error=AnotherOwner")
            return None
        return hold if self.is_live(hold) else None

    async def open(self, hold: CodeHold, *, replace_live: bool = False) -> bool:
        """Open ``hold`` where the person has none; was it opened? ``replace_live=True`` writes over
        a live one."""
        key = self._key(hold.tenant_id, hold.identity_id)
        record = json.dumps({"identity_id": hold.identity_id, "tenant_id": hold.tenant_id,
                             "email": hold.email, "name": hold.name,
                             "created_at": hold.created_at})
        if replace_live is True:
            await self._store.set(key, record, self._ttl)
            return True
        return await self._store.add(key, record, self._ttl) is True

    async def clear(self, tenant_id: str, identity_id: str) -> None:
        await self._store.delete(self._key(tenant_id, identity_id))

    def _whose(self, hold: CodeHold, whose: str) -> str:
        """The key of what is counted for the ``person``, the ``mailbox`` or the ``company`` of a
        hold, or for the whole ``platform``. Nothing of the hold itself is in it, or a new hold would
        begin a new count."""
        if whose == "mailbox":
            local, at, domain = hold.email.strip().lower().rpartition("@")
            mailbox = local.partition("+")[0] + at + domain
            return hashlib.sha256(mailbox.encode("utf-8", "surrogatepass")).hexdigest()
        if whose == "company":
            return hold.tenant_id
        if whose == "platform":
            return ""
        if whose == "person":
            return self._key(hold.tenant_id, hold.identity_id)
        raise ValueError("whose must be person, mailbox, company or platform")

    def _count_key(self, what: str, hold: CodeHold, whose: str) -> str:
        if what == "day":                                   # the UTC day it is asked in
            what = f"day-{datetime.fromtimestamp(self._clock(), timezone.utc):%Y-%m-%d}"
        return f"#{what}:{whose}:{self._whose(hold, whose)}"

    async def take_place(self, what: str, hold: CodeHold, whose: str, most: int, *,
                         seconds: int) -> str:
        """Take one of the ``most`` places there are for ``what``, in one step: what was taken, for
        ``free_places``, or ``""`` when there is none left.

        A place is a key of its own and is free again ``seconds`` after IT was taken, so no stretch of
        so many seconds holds more than ``most``, wherever it begins. ``what="day"`` is the exception:
        one number, of the UTC day, whatever ``seconds`` says.

        A store that raises, or answers anything but what it should, has given no place."""
        key = self._count_key(what, hold, whose)
        _check_most(what, most)
        positive_int(seconds, "seconds")
        try:
            if what == "day":
                made = await self._store.incr(key, _DAY_SECONDS)
                if isinstance(made, bool) or not isinstance(made, int) or made < 1:
                    _count_unreadable(made)
                elif made <= most:
                    return key
                else:
                    await self._store.decr(key)
                return ""
            for n in range(most):
                place = f"#{n}{key}"
                added = await self._store.add(place, "1", seconds)
                if added is True:
                    return place
                if added is not False:
                    _count_unreadable(added)
                    break
        except Exception as exc:                            # a count nobody can read is a limit reached
            _count_unreadable(exc)
        return ""

    async def is_spent(self, what: str, hold: CodeHold, whose: str, most: int, *,
                       unread: bool = True) -> bool:
        """Is there no place left for ``what``? It takes none. ``unread`` is the answer for a count
        that cannot be read: none is left, except to a caller who would say that a limit WAS
        reached."""
        key = self._count_key(what, hold, whose)
        _check_most(what, most)
        places = [key] if what == "day" else [f"#{n}{key}" for n in range(most)]
        try:
            for place in places:
                kept = await self._store.get(place)
                if kept is None:
                    return False
                if not isinstance(kept, str):
                    _count_unreadable(kept)
                    return unread
                if what == "day":
                    return int(kept) >= most
        except Exception as exc:                            # as above
            _count_unreadable(exc)
            return unread
        return True

    async def free_places(self, taken: "Iterable[str]") -> None:
        """Give back what ``take_place`` gave, one place or several, for something that did not happen
        after all. What the store does not take back ends by itself: the limit only comes sooner."""
        for place in [taken] if isinstance(taken, str) else taken:
            try:
                if place.startswith("#day-"):
                    await self._store.decr(place)
                else:
                    await self._store.delete(place)
            except Exception as exc:
                _count_unreadable(exc)

    async def once(self, what: str, *, tenant_id: str, identity_id: str,
                   count_seconds: int = CodeHoldRules.count_seconds) -> bool:
        """Is this the first ``what`` of this person in this company, in any ``count_seconds``? For a
        question the host asks once: ``True`` says ask it, and ``False`` that it was asked, or that
        the store could not say. ``what`` is the host's name for it, and none the flow counts by."""
        if required_text(what, "what") in ("tries", "codes", "sends", "day"):
            raise ValueError("what is a name the flow counts by")
        who = CodeHold(identity_id=identity_id, tenant_id=tenant_id, email="")
        seconds = max(positive_int(count_seconds, "count_seconds"), self._ttl)
        return await self.take_place(what, who, "person", 1, seconds=seconds) != ""


def _hold_of(record: Any) -> CodeHold:
    hold = CodeHold(identity_id=record["identity_id"], tenant_id=record["tenant_id"],
                    email=record["email"], name=record.get("name", ""),
                    created_at=record.get("created_at", 0.0))
    if (not all(isinstance(value, str)
                for value in (hold.identity_id, hold.tenant_id, hold.email, hold.name))
            or not is_finite(hold.created_at)):
        raise ValueError("not a hold")
    return hold


class _Limit(NamedTuple):
    """One count a new code has to fit in. ``name`` is what the log calls it."""

    name: str
    what: str
    whose: str
    most: int
    seconds: int


#: What a person is told when a count of ``what`` has no place left for a code.
_REFUSED = {"codes": CodeOutcome.NO_MORE_CODES, "day": CodeOutcome.NO_MORE_CODES_TODAY,
            "sends": CodeOutcome.NOT_SENT}


def _count_seconds(store: CodeHoldStore, rules: CodeHoldRules) -> int:
    """How long a try or a code counts: never less than a hold lasts, or a hold would outlive them."""
    return max(rules.count_seconds, store.ttl_seconds)


async def _take_a_code(hold: CodeHold, store: CodeHoldStore, rules: CodeHoldRules,
                       taken: "list[tuple[str, float]]") -> Optional[_Limit]:
    """Count one more code for this hold, or answer the limit that refuses it. Every limit is asked
    before anything is counted, so a refusal by one costs nothing of the others, and the day's first:
    it is the longest wait. The deployment's comes after the company's, so what one company may not
    send is never counted there.

    ``taken`` receives what to give back if the code does not leave, each as it is taken and with when
    it ends. How often the code service was asked is not in it: that counts whatever the answer."""
    seconds = _count_seconds(store, rules)
    limits = (
        _Limit("person", "codes", "person", rules.max_codes, seconds),
        _Limit("mailbox", "codes", "mailbox", rules.max_codes_per_mailbox, seconds),
        _Limit("company", "codes", "company", rules.max_codes_per_company, seconds),
        _Limit("company_day", "day", "company", rules.max_codes_per_company_day, _DAY_SECONDS),
        _Limit("platform", "day", "platform", rules.max_codes_per_deployment_day, _DAY_SECONDS),
        _Limit("person_sends", "sends", "person", rules.max_sends_per_person, seconds),
        _Limit("mailbox_sends", "sends", "mailbox", rules.max_sends_per_mailbox, rules.sends_seconds),
        _Limit("company_sends", "sends", "company", rules.max_sends_per_company, rules.sends_seconds))
    for limit in sorted(limits, key=lambda limit: limit.what != "day"):
        if await store.is_spent(limit.what, hold, limit.whose, limit.most):
            return limit
    for limit in limits:
        ends = store.now() + limit.seconds
        place = await store.take_place(limit.what, hold, limit.whose, limit.most,
                                       seconds=limit.seconds)
        if not place:                                       # another had the last one just now
            return limit
        if limit.what != "sends":
            taken.append((place, ends))
    most = rules.max_codes_per_deployment_day
    if await store.is_spent("day", hold, "platform", most, unread=False):
        logger.error("event=code_hold_platform_ceiling tenant=%s limit=%d", hold.tenant_id, most)
    return None


async def _ask_for_code(codes: Any, hold: CodeHold, store: CodeHoldStore, rules: CodeHoldRules,
                        sender: Any) -> CodeOutcome:
    """One more code for this hold, where every limit has a place for it.

    One that did not leave is given back whole, to the person, the mailbox, the company and the day:
    also one refused in the middle, and one whose sending raised. One cancelled while the service was
    sending it counts, as nobody knows whether it left."""
    counted = rules.unlimited_tries is not True
    if counted and await store.is_spent("tries", hold, "person", rules.max_tries):
        return CodeOutcome.LOCKED
    taken: "list[tuple[str, float]]" = []
    sent = False
    try:
        refused = await _take_a_code(hold, store, rules, taken) if counted else None
        if refused is not None:
            logger.warning("event=code_hold_no_more_codes tenant=%s limit=%s",
                           hold.tenant_id, refused.name)
            return _REFUSED[refused.what]
        why = "refused"
        try:
            sent = await (codes.send(hold.email) if sender is None
                          else codes.send(hold.email, sender=sender)) is True
        except Exception as exc:                            # the conversation goes on without a code
            why = type(exc).__name__
        except BaseException:                               # cancelled: the mail may leave all the same,
            taken.clear()                                   # so its code counts
            raise
        if not sent:
            logger.warning("event=code_hold_not_sent tenant=%s error=%s", hold.tenant_id, why)
        return CodeOutcome.SENT if sent else CodeOutcome.NOT_SENT
    finally:
        if not sent:                    # one that has ended may be somebody else's by now
            await asyncio.shield(store.free_places(
                [place for place, ends in taken if store.now() < ends]))


async def start_code_hold(store: CodeHoldStore, codes: CodeService, rules: CodeHoldRules, *,
                          tenant_id: str, identity_id: str, email: str, name: str = "",
                          sender: Any = None, replace_live: bool = False) -> CodeOutcome:
    """Open a hold for this person in this company and send the first code. Only ``SENT`` leaves
    this hold open: after any other outcome, or a cancellation, nobody waits for a code that never
    went, and the person may begin again at once. A code cancelled on its way counts all the same.

    Whether the address gives the right to one is the caller's question, asked before
    (``company_domain_matches``). ``sender`` is handed to the code service as it is, for a company
    with a mailbox of its own."""
    hold = CodeHold(identity_id=required_text(identity_id, "identity_id"),
                    tenant_id=required_text(tenant_id, "tenant_id"),
                    email=required_text(email, "email"), name=name or "", created_at=store.now())
    view = rules.codes_of(codes, hold)
    if not await store.open(hold, replace_live=replace_live):
        return CodeOutcome.NOT_STARTED
    outcome = None
    try:
        outcome = await _ask_for_code(view, hold, store, rules, sender)
    finally:
        if outcome is not CodeOutcome.SENT:         # done whole, also under a second cancellation
            await asyncio.shield(store.clear(tenant_id, identity_id))
    return outcome


async def answer_code_hold(hold: CodeHold, text: Any, *, store: CodeHoldStore, codes: CodeService,
                           rules: CodeHoldRules, on_verified: OnVerified,
                           sender: Any = None) -> CodeOutcome:
    """Read one message of a person whose hold is open: ``hold`` is what ``store.get`` answered. One
    whose time ended since then is ``WRONG`` whatever the message says.

    The hold ends before ``on_verified`` is asked, so one that raises leaves no hold: the person
    begins again."""
    view = rules.codes_of(codes, hold)
    if not store.is_live(hold):
        return CodeOutcome.WRONG
    clean = text.strip().lower() if isinstance(text, str) else ""
    if clean in rules.resend_words:
        return await _ask_for_code(view, hold, store, rules, sender)

    digits = re.sub(r"\D", "", clean)
    if len(digits) != rules.code_digits:
        return CodeOutcome.NEEDS_CODE
    if rules.unlimited_tries is not True and not await store.take_place(
            "tries", hold, "person", rules.max_tries, seconds=_count_seconds(store, rules)):
        logger.warning("event=code_hold_locked tenant=%s", hold.tenant_id)
        return CodeOutcome.LOCKED
    # Digits of other scripts are counted like any wrong code and never reach a comparison.
    if not digits.isascii() or await view.verify(hold.email, digits) is not True:
        return CodeOutcome.WRONG
    if not await store.take(hold):
        return CodeOutcome.WRONG
    given = await on_verified(hold.identity_id, hold.tenant_id) is True
    return CodeOutcome.GRANTED if given else CodeOutcome.NOT_GRANTED


# ── a service that stores a code before it mails it ─────────────────────────────────────────


class _KeptBack:
    """A code store as ONE send sees it: what the send writes waits here until ``settle``."""

    def __init__(self, store: Any) -> None:
        self._store = store
        self._writes: "list[tuple[Callable[..., Awaitable[Any]], Any, Any]]" = []

    async def set(self, *given: Any, **named: Any) -> None:
        self._writes.append((self._store.set, given, named))

    async def delete(self, *given: Any, **named: Any) -> None:
        self._writes.append((self._store.delete, given, named))

    async def settle(self) -> None:
        for write, given, named in self._writes:
            await write(*given, **named)


async def mail_new_code(codes: Any, email: str,
                        sender: "Optional[Callable[..., Awaitable[Any]]]" = None) -> bool:
    """Send a new code with ``codes``; did it leave? For a service that stores a code and THEN mails
    it, and answers ``True`` whatever happened to the mail. A host calls this in the ``send`` of its
    own ``CodeService``.

    What is believed is the mail carrier's own answer, where only ``True`` is a yes, and what the
    service stored is written only after it: until then the code that did arrive is the good one, and
    one that did not leave is kept nowhere. An exception of either is raised, with nothing written.

    ``sender`` is the carrier of this mail, and without it the service's own ``sender`` is. With
    neither, as on a developer's machine, the code is only stored and the service is believed, as it
    is when it asked no carrier.

    The service is asked on a copy, by ``send(email, sender=...)``. Its ``send`` has to hand the mail
    to that ``sender``, and to write through the service's ``store``, with ``set`` and ``delete``
    alone. From a service that shows no ``store`` nothing can be kept back."""
    carrier = sender if sender is not None else getattr(codes, "sender", None)
    store = getattr(codes, "store", None)
    kept = _KeptBack(store)
    if store is not None:
        codes = copy.copy(codes)
        codes.store = kept
    if carrier is None:
        left = await codes.send(email) is True
    else:
        took: "list[bool]" = []                             # the carrier's answers, one for each time

        async def asked(*message: Any, **more: Any) -> bool:
            nth = len(took)
            took.append(False)                              # one that raises has not taken it
            took[nth] = await carrier(*message, **more) is True
            return took[nth]

        left = await codes.send(email, sender=asked) is True and (not took or took[-1])
    if left:
        await kept.settle()
    return left


# ── what the proof is worth ─────────────────────────────────────────────────────────────────


def elevated_role(current: Optional[str], *, to: str, guests: Collection[str],
                  blank_is_guest: bool = False) -> Optional[str]:
    """The role a proven address leaves its owner with: ``to`` for a guest, and the CURRENT one, in
    upper case, for anybody else. It never lowers a role, and a role it does not know is kept.

    A row with no role stays without one: nobody said that person is a guest.
    ``blank_is_guest=True`` reads it as a guest's. ``guests`` are in upper case."""
    role = (current or "").strip().upper()
    if role in guests or (not role and blank_is_guest is True):
        return to
    return role or current


class IdentityStore(Protocol):
    """The host's contacts: rows (dataclasses) with ``user_id`` and ``role``, per company."""

    async def list_identities(self, tenant_id: str) -> Any: ...

    async def upsert(self, tenant_id: str, identity: Any) -> Any: ...


def make_role_elevation(identities: IdentityStore, *, to: str, staff: Collection[str],
                        guests: Collection[str],
                        was_erased: Callable[[str, str], Awaitable[Any]],
                        row_to_write: Callable[[Any], Any] = lambda row: row,
                        after_check: "Optional[Callable[[Any, Any, str], Awaitable[None]]]" = None,
                        blank_is_guest: bool = False) -> OnVerified:
    """The ``on_verified`` that raises THIS person's role to ``elevated_role``.

    * ``was_erased(tenant_id, identity_id)`` — was the person erased while the message was being
      read? Writing the row would bring them back, so anything but ``False`` writes nothing.
    * ``row_to_write(row)`` — the row as a whole-row write may carry it, for a host whose rows hold
      fields another writer owns.
    * ``after_check(before, after, tenant_id)`` — runs once the row is settled, changed or not, for
      what ends with the old role.

    The callback answers ``True`` when the person ends with a role of ``staff``."""
    if to not in staff or to in guests:
        raise ValueError("to must be a staff role")

    async def on_verified(identity_id: str, tenant_id: str) -> bool:
        required_text(tenant_id, "tenant_id")
        for before in await identities.list_identities(tenant_id):
            if before.user_id != identity_id:
                continue
            if await was_erased(tenant_id, identity_id) is not False:
                return False
            after = replace(before, role=elevated_role(before.role, to=to, guests=guests,
                                                       blank_is_guest=blank_is_guest))
            if after.role != before.role:
                await identities.upsert(tenant_id, row_to_write(after))
            if after_check is not None:
                await after_check(before, after, tenant_id)
            return after.role in staff
        return False

    return on_verified


__all__ = ["CodeHold", "CodeHoldRules", "CodeHoldStore", "CodeOutcome", "CodeService",
           "IdentityStore", "MAX_PLACES", "OnVerified", "answer_code_hold", "elevated_role",
           "hold_purpose", "mail_new_code", "make_role_elevation", "start_code_hold"]
