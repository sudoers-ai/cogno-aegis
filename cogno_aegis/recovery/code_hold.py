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
* **A bounded number of tries and of codes per hold.** Each is counted BEFORE it is used, in one
  step, so tries in flight together cannot all read a count none of them has raised. A hold whose
  tries are over stays, closed to every code, until its time ends; asking for another code gives
  none back.
* **An answer is an outcome, not a sentence.** The host says it in its own words. ``LOCKED`` is
  answered without asking whether the code was right.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Awaitable, Callable, Collection, Optional, Protocol, runtime_checkable
from urllib.parse import quote

from cogno_aegis.recovery._checks import is_finite, positive_int, required_text
from cogno_aegis.recovery.errors import CodesNotScopedError
from cogno_aegis.recovery.stores import KeyValueStore

logger = logging.getLogger(__name__)

#: ``on_verified(identity_id, tenant_id)``: give the person what the proof is worth. Only ``True``
#: means it was given.
OnVerified = Callable[[str, str], Awaitable[Any]]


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
    #: The code service did not send it. The hold stands: the person may ask again.
    NOT_SENT = "not_sent"
    #: No hold was opened and nothing was sent: one is already open.
    NOT_STARTED = "not_started"
    #: The hold has had its codes. The last one sent still works while there are tries.
    NO_MORE_CODES = "no_more_codes"
    #: The message is not a code. Nothing was counted.
    NEEDS_CODE = "needs_code"
    #: Not the code, or no longer: a code is spent when it is right, and a hold has an end.
    WRONG = "wrong"
    #: The hold has had its tries. No code opens it.
    LOCKED = "locked"
    #: The right code, and the host gave what it is worth.
    GRANTED = "granted"
    #: The right code, now spent, and the host gave nothing.
    NOT_GRANTED = "not_granted"


@runtime_checkable
class CodeService(Protocol):
    """The host's one-time codes. ``send`` makes a code, keeps it for a time and mails it;
    ``verify`` compares without a timing difference and spends the code it accepts in one step.
    Only ``True`` counts as a yes from either."""

    async def send(self, email: str) -> bool: ...

    async def verify(self, email: str, code: str) -> bool: ...


def hold_purpose(hold: CodeHold) -> str:
    """The purpose of a hold's codes: its company and its person, neither of which can be written
    so that it reads as another pair."""
    return f"hold:{quote(hold.tenant_id, safe='')}:{quote(hold.identity_id, safe='')}"


@dataclass(frozen=True)
class CodeHoldRules:
    """How holds behave in this deployment.

    * ``scope(service, purpose)`` — the code service as ONE purpose sees it: same mailbox, keys of
      its own. A result of ``None``, the very service it was given, or one over the very same
      ``store``, is refused.
    * ``max_tries`` / ``max_codes`` — per hold; the code that begins it is the first.
    * ``resend_words`` — the messages that ask for another code, in lower case.
    * ``code_digits`` — how long a code is.
    * ``purpose(hold)`` — see ``hold_purpose``. A purpose shared by a whole company makes one
      person's wrong tries burn another's code for the same address.
    * ``shared_codes=True`` — UNSAFE: use the service as it is, with no purpose. A code sent for
      any other door of the deployment then opens this one.
    * ``unlimited_tries=True`` — UNSAFE: count neither tries nor codes. Whoever may ask for a new
      code without end may guess without end.
    """

    scope: Optional[Callable[[Any, str], Any]]
    max_tries: int
    max_codes: int
    resend_words: Collection[str] = frozenset({"resend", "resend code"})
    code_digits: int = 6
    purpose: Callable[[CodeHold], str] = hold_purpose
    shared_codes: bool = False
    unlimited_tries: bool = False

    def __post_init__(self) -> None:
        positive_int(self.max_tries, "max_tries")
        positive_int(self.max_codes, "max_codes")
        positive_int(self.code_digits, "code_digits")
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


class CodeHoldStore:
    """The open holds, over a ``KeyValueStore``.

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

    def now(self) -> float:
        """The time, by the clock holds begin and end by."""
        return self._clock()

    def is_live(self, hold: CodeHold) -> bool:
        """Is the time of ``hold`` not over?"""
        return self._trust_ttl or abs(self._clock() - hold.created_at) < self._ttl

    async def get(self, tenant_id: str, identity_id: str) -> Optional[CodeHold]:
        """The person's open hold in this company, or ``None``. A record that cannot be read is no
        hold: nobody is let in by it."""
        raw = await self._store.get(self._key(tenant_id, identity_id))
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
        a live one, whose counts end with it."""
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

    async def count(self, hold: CodeHold, what: str, most: int) -> bool:
        """Count one more ``what`` of this hold, in one step; is it within ``most``? A store that
        answers anything but a whole number from one up has counted nothing, and that is no."""
        key = self._key(hold.tenant_id, hold.identity_id)
        made = await self._store.incr(f"#{what}:{hold.created_at!r}:{key}", self._ttl)
        if isinstance(made, bool) or not isinstance(made, int) or made < 1:
            logger.warning("event=code_hold_count_unreadable error=%s", type(made).__name__)
            return False
        return made <= most


def _hold_of(record: Any) -> CodeHold:
    hold = CodeHold(identity_id=record["identity_id"], tenant_id=record["tenant_id"],
                    email=record["email"], name=record.get("name", ""),
                    created_at=record.get("created_at", 0.0))
    if (not all(isinstance(value, str)
                for value in (hold.identity_id, hold.tenant_id, hold.email, hold.name))
            or not is_finite(hold.created_at)):
        raise ValueError("not a hold")
    return hold


async def _within(store: CodeHoldStore, hold: CodeHold, what: str, most: int,
                  rules: CodeHoldRules) -> bool:
    return rules.unlimited_tries is True or await store.count(hold, what, most)


async def _send(codes: Any, hold: CodeHold, sender: Any) -> CodeOutcome:
    sent = await (codes.send(hold.email) if sender is None
                  else codes.send(hold.email, sender=sender))
    return CodeOutcome.SENT if sent is True else CodeOutcome.NOT_SENT


async def start_code_hold(store: CodeHoldStore, codes: CodeService, rules: CodeHoldRules, *,
                          tenant_id: str, identity_id: str, email: str, name: str = "",
                          sender: Any = None, replace_live: bool = False) -> CodeOutcome:
    """Open a hold for this person in this company and send the first code: ``SENT``,
    ``NOT_SENT`` or ``NOT_STARTED``.

    Whether the address gives the right to one is the caller's question, asked before
    (``company_domain_matches``). ``sender`` is handed to the code service as it is, for a company
    with a mailbox of its own."""
    hold = CodeHold(identity_id=required_text(identity_id, "identity_id"),
                    tenant_id=required_text(tenant_id, "tenant_id"),
                    email=required_text(email, "email"), name=name or "", created_at=store.now())
    view = rules.codes_of(codes, hold)
    if not await store.open(hold, replace_live=replace_live):
        return CodeOutcome.NOT_STARTED
    if not await _within(store, hold, "codes", rules.max_codes, rules):
        return CodeOutcome.NO_MORE_CODES
    return await _send(view, hold, sender)


async def answer_code_hold(hold: CodeHold, text: Any, *, store: CodeHoldStore, codes: CodeService,
                           rules: CodeHoldRules, on_verified: OnVerified,
                           sender: Any = None) -> CodeOutcome:
    """Read one message of a person whose hold is open: ``hold`` is what ``store.get`` answered. One
    whose time ended since then is ``WRONG`` whatever the message says."""
    view = rules.codes_of(codes, hold)
    if not store.is_live(hold):
        return CodeOutcome.WRONG
    clean = text.strip().lower() if isinstance(text, str) else ""
    if clean in rules.resend_words:
        if not await _within(store, hold, "codes", rules.max_codes, rules):
            return CodeOutcome.NO_MORE_CODES
        return await _send(view, hold, sender)

    digits = re.sub(r"\D", "", clean)
    if len(digits) != rules.code_digits:
        return CodeOutcome.NEEDS_CODE
    if not await _within(store, hold, "tries", rules.max_tries, rules):
        logger.warning("event=code_hold_locked tenant=%s", hold.tenant_id)
        return CodeOutcome.LOCKED
    # Digits of other scripts are counted like any wrong code and never reach a comparison.
    if not digits.isascii() or await view.verify(hold.email, digits) is not True:
        return CodeOutcome.WRONG
    given = await on_verified(hold.identity_id, hold.tenant_id) is True
    await store.clear(hold.tenant_id, hold.identity_id)
    return CodeOutcome.GRANTED if given else CodeOutcome.NOT_GRANTED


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
           "IdentityStore", "OnVerified", "answer_code_hold", "elevated_role", "hold_purpose",
           "make_role_elevation", "start_code_hold"]
