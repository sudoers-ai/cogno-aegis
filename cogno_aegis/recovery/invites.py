"""
cogno_aegis.recovery.invites — the invite a NEW company starts from.

An administrator writes the terms, hands the address of the invite to somebody, and whoever holds
the address starts one company with it. An invite names no existing company and opens none: the one
``tenant_id`` it ever holds is the id of the company it created.

* **The address is the secret**: a prefix and 256 random bits. The store keeps its SHA-256, so
  «send again» cannot repeat an address. It writes a new digest on the same row, and the previous
  address stops.
* **Good for a time and for one company.** Opening it spends nothing. Creating the company
  RESERVES it first (``take_invite``) and then spends it or gives it back, so two people with one
  invite make one company. A reservation whose process died ends after ``reservation``.
* **What costs money, or raises a ceiling, needs the client's e-mail**, and an invite with an
  e-mail serves that one only.

Every rule answers a CODE. The sentences are the host's.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Collection, Mapping, Optional, Protocol

from cogno_aegis.recovery._checks import is_finite, positive_int, required_text
from cogno_aegis.recovery.errors import InviteRefused

logger = logging.getLogger(__name__)

MODE_OFF, MODE_INVITE, MODE_OPEN = "off", "invite", "open"
STATE_NEW, STATE_HELD, STATE_USED, STATE_CANCELLED = "new", "held", "used", "cancelled"


def signup_mode(value: Any) -> str:
    """How a new company may start: ``off``, ``invite`` or ``open``. ``value`` is what the host
    read from its configuration, and anything that is not a mode is ``off``."""
    mode = value.strip().lower() if isinstance(value, str) else ""
    return mode if mode in (MODE_INVITE, MODE_OPEN) else MODE_OFF


def invite_digest(plaintext: str) -> str:
    """The only form an address is ever stored in."""
    return hashlib.sha256(str(plaintext).encode("utf-8", "replace")).hexdigest()


def mint_invite(prefix: str) -> "tuple[str, str]":
    """``(plaintext, digest)``."""
    plaintext = prefix + secrets.token_urlsafe(32)
    return plaintext, invite_digest(plaintext)


@dataclass(frozen=True)
class InvitePlan:
    """What the rules ask of a plan. ``paid`` is not the price: a plan sold on request may be
    listed at zero. ``ceiling_fixed`` — may an invite only LOWER the daily ceiling?"""

    paid: bool
    daily_ceiling: float
    ceiling_fixed: bool = True


@dataclass(frozen=True)
class InvitePolicy:
    """The numbers and the vocabulary of a deployment.

    * ``validity`` — how long an address is good for, from its creation or from «send again».
    * ``reservation`` — how long a creation may take before the invite is free again.
    * ``keep`` — how long a row is kept from its creation. ``InMemoryInviteStore`` drops the older
      ones when an invite is created.
    * ``plans`` — by id; ``max_plan_days`` is the longest term an invite may grant.
    * ``name_problem(name)`` — anything true when a company cannot have that name.
    * ``is_email(text)`` — ``True`` when the text is one address.
    """

    prefix: str
    validity: timedelta
    reservation: timedelta
    keep: timedelta
    plans: Mapping[str, InvitePlan]
    max_plan_days: int
    name_problem: Callable[[str], Any]
    is_email: Callable[[str], Any]

    def __post_init__(self) -> None:
        required_text(self.prefix, "prefix")
        positive_int(self.max_plan_days, "max_plan_days")
        for name in ("validity", "reservation", "keep"):
            if not getattr(self, name) > timedelta(0):
                raise ValueError(f"{name} must be above zero")


@dataclass(frozen=True)
class InviteTerms:
    """What the administrator wrote. Whoever uses the invite cannot change any of it."""

    name: str = field(default="", repr=False)
    email: str = field(default="", repr=False)
    plan_id: str = "free"
    plan_days: int = 0
    daily_ceiling: Optional[float] = None
    rehearsal: bool = False


@dataclass(frozen=True)
class Invite:
    """One row. The digest and who the client is stay out of the ``repr``. Times are aware."""

    digest: str = field(repr=False)
    created_by: str = field(repr=False)
    created_at: datetime
    expires_at: datetime
    number: int = 0
    state: str = STATE_NEW
    name: str = field(default="", repr=False)
    email: str = field(default="", repr=False)
    plan_id: str = "free"
    plan_until: Optional[datetime] = None
    daily_ceiling: Optional[float] = None
    rehearsal: bool = False
    #: The company this invite created; ``""`` until then.
    tenant_id: str = ""
    held_at: Optional[datetime] = None
    used_at: Optional[datetime] = None


def why_not(invite: Optional[Invite], *, now: datetime, reservation: timedelta) -> str:
    """Why this invite starts no company now — ``unknown``, ``cancelled``, ``used``, ``expired``,
    ``busy`` — or ``""``. A state nobody knows reads as an invite nobody issued, and a reservation
    with no time of its own never ends."""
    if invite is None:
        return "unknown"
    if invite.state in (STATE_CANCELLED, STATE_USED):
        return invite.state
    if invite.state not in (STATE_NEW, STATE_HELD):
        return "unknown"
    if now >= invite.expires_at:
        return "expired"
    if (invite.state == STATE_HELD
            and (invite.held_at is None or now - invite.held_at < reservation)):
        return "busy"
    return ""


def serves_email(invite: Invite, email: str) -> bool:
    """An invite with an e-mail serves that one only."""
    return not invite.email or invite.email == str(email or "").strip().lower()


def invite_problem(invite: Optional[Invite], email: Optional[str], *, now: datetime,
                   reservation: timedelta) -> str:
    """:func:`why_not`, or ``email`` when the invite is somebody else's, or ``""``. ``email`` is
    ``None`` while nobody has been asked for one yet; an empty one is an answer, and serves no
    invite that has an e-mail."""
    why = why_not(invite, now=now, reservation=reservation)
    if why or invite is None or email is None:
        return why
    return "" if serves_email(invite, email) else "email"


def terms_problem(terms: InviteTerms, policy: InvitePolicy) -> str:
    """Why these terms make no invite: ``name``, ``email``, ``plan``, ``days``, ``ceiling``,
    ``needs_email`` — or ``""``."""
    if terms.name and policy.name_problem(terms.name):
        return "name"
    if terms.email and (policy.is_email(terms.email) is not True
                        or terms.email != terms.email.strip().lower()):
        return "email"
    plan = policy.plans.get(terms.plan_id)
    if plan is None:
        return "plan"
    paid = plan.paid is not False
    days = terms.plan_days
    if (isinstance(days, bool) or not isinstance(days, int)
            or not (1 if paid else 0) <= days <= policy.max_plan_days):
        return "days"
    above = False
    if terms.daily_ceiling is not None:
        if not is_finite(terms.daily_ceiling) or not terms.daily_ceiling > 0:
            return "ceiling"
        above = not terms.daily_ceiling <= plan.daily_ceiling
        if above and plan.ceiling_fixed is not False:
            return "ceiling"
    return "needs_email" if (paid or above) and not terms.email else ""


class InviteStore(Protocol):
    """Where the rows are kept. Every change of state is ONE conditional write: ``reserve`` finds
    the invite free and holds it in the same step, so two callers with one address reserve it once.
    ``release`` and ``spend`` touch the caller's own reservation (``held_at``) and no later one."""

    async def create(self, invite: Invite) -> Invite: ...
    async def get(self, digest: str) -> Optional[Invite]: ...
    async def list(self, limit: int = 100) -> "list[Invite]": ...
    async def renew(self, number: int, digest: str, expires_at: datetime) -> bool: ...
    async def cancel(self, number: int) -> bool: ...
    async def reserve(self, digest: str, now: datetime) -> Optional[Invite]: ...
    async def release(self, invite: Invite) -> bool: ...
    async def spend(self, invite: Invite, tenant_id: str, now: datetime) -> bool: ...


class InMemoryInviteStore:
    """An ``InviteStore`` in this process's memory: tests, development. A restart forgets every
    invite, and a second worker knows none of them."""

    def __init__(self, policy: InvitePolicy) -> None:
        self._policy = policy
        self._rows: "dict[int, Invite]" = {}
        self._last = 0

    async def create(self, invite: Invite) -> Invite:
        cutoff = invite.created_at - self._policy.keep
        self._rows = {n: r for n, r in self._rows.items() if r.created_at >= cutoff}
        self._last += 1
        row = self._rows[self._last] = replace(invite, number=self._last)
        return row

    def _find(self, digest: str) -> Optional[Invite]:
        asked = str(digest).encode("utf-8", "replace")
        return next((r for r in self._rows.values()
                     if hmac.compare_digest(r.digest.encode(), asked)), None)

    async def get(self, digest: str) -> Optional[Invite]:
        return self._find(digest)

    async def list(self, limit: int = 100) -> "list[Invite]":
        return sorted(self._rows.values(), key=lambda r: -r.number)[:positive_int(limit, "limit")]

    async def renew(self, number: int, digest: str, expires_at: datetime) -> bool:
        return self._change(number, digest=digest, expires_at=expires_at)

    async def cancel(self, number: int) -> bool:
        return self._change(number, state=STATE_CANCELLED)

    def _change(self, number: int, **change: Any) -> bool:
        row = self._rows.get(number)
        if row is None or row.state != STATE_NEW:
            return False
        self._rows[number] = replace(row, **change)
        return True

    async def reserve(self, digest: str, now: datetime) -> Optional[Invite]:
        """The invite, held for the caller, or ``None`` when it starts no company now."""
        row = self._find(digest)
        if row is None or why_not(row, now=now, reservation=self._policy.reservation):
            return None
        held = self._rows[row.number] = replace(row, state=STATE_HELD, held_at=now)
        return held

    async def release(self, invite: Invite) -> bool:
        return self._end(invite, state=STATE_NEW, held_at=None)

    async def spend(self, invite: Invite, tenant_id: str, now: datetime) -> bool:
        return self._end(invite, state=STATE_USED, used_at=now, held_at=None,
                         tenant_id=required_text(tenant_id, "tenant_id"))

    def _end(self, invite: Invite, **change: Any) -> bool:
        row = self._rows.get(invite.number)
        if row is None or row.state != STATE_HELD or row.held_at != invite.held_at:
            return False
        self._rows[invite.number] = replace(row, **change)
        return True


async def take_invite(store: InviteStore, token: Any, email: str, *, now: datetime,
                      reservation: timedelta,
                      allow_missing_email: bool = False) -> "tuple[Optional[Invite], str]":
    """``(the invite, held for a creation, "")`` or ``(None, why)``, ``why`` being
    :func:`invite_problem`'s code.

    ``allow_missing_email=True`` — UNSAFE unless the caller checks it: an empty ``email`` takes an
    invite that is somebody's."""
    if not isinstance(token, str) or not token:
        return None, "unknown"
    digest = invite_digest(token)
    asked = None if allow_missing_email is True and not email else str(email or "")
    why = invite_problem(await store.get(digest), asked, now=now, reservation=reservation)
    if why:
        return None, why
    held = await store.reserve(digest, now)
    return (None, "busy") if held is None else (held, "")


#: ``audit(action, invite number, who, detail)``. The detail holds the terms, never the address,
#: the client's name or their e-mail.
InviteAudit = Callable[[str, int, str, "dict[str, Any]"], Awaitable[Any]]


class InviteDesk:
    """Issues invites, sends them again and cancels them. WHO may ask is the caller's to check.

    ``address(plaintext)`` builds the link of an invite, or answers ``""`` when the deployment has
    no public address now, and then there is no invite (``InviteRefused("no_address")``). ``now``
    answers an aware time."""

    def __init__(self, store: InviteStore, policy: InvitePolicy, *,
                 address: Callable[[str], str], audit: Optional[InviteAudit] = None,
                 now: "Callable[[], datetime]" = lambda: datetime.now(timezone.utc)) -> None:
        self.store = store
        self._policy, self._link, self._audit, self._now = policy, address, audit, now

    def _mint(self) -> "tuple[str, str]":
        """``(the address, the digest to store)``."""
        plaintext, digest = mint_invite(self._policy.prefix)
        url = self._link(plaintext)
        if not url:
            raise InviteRefused("no_address")
        return url, digest

    async def create(self, terms: InviteTerms, *, by: str) -> "tuple[Invite, str]":
        """``(the invite, its address)``. The address exists only in this answer."""
        code = terms_problem(terms, self._policy)
        if code:
            raise InviteRefused(code)
        (url, digest), now = self._mint(), self._now()
        invite = await self.store.create(Invite(
            digest=digest, created_by=by, created_at=now, expires_at=now + self._policy.validity,
            name=terms.name, email=terms.email, plan_id=terms.plan_id,
            plan_until=now + timedelta(days=terms.plan_days) if terms.plan_days else None,
            daily_ceiling=terms.daily_ceiling, rehearsal=terms.rehearsal))
        await self._trail("created", invite.number, by, {
            "plan_id": invite.plan_id, "plan_days": terms.plan_days,
            "daily_ceiling": terms.daily_ceiling, "rehearsal": invite.rehearsal,
            "has_email": bool(invite.email)})
        return invite, url

    async def send_again(self, number: int, *, by: str) -> "Optional[tuple[Invite, str]]":
        """A new address, good for the whole ``validity`` again, for an invite nobody used; the
        previous address stops. ``None`` when there is no such invite."""
        url, digest = self._mint()
        if await self.store.renew(number, digest, self._now() + self._policy.validity) is not True:
            return None
        invite = await self.store.get(digest)
        if invite is None:
            return None
        await self._trail("sent_again", number, by, {})
        return invite, url

    async def cancel(self, number: int, *, by: str) -> bool:
        done = await self.store.cancel(number) is True
        if done:
            await self._trail("cancelled", number, by, {})
        return done

    async def _trail(self, action: str, number: int, by: str, detail: "dict[str, Any]") -> None:
        logger.info("event=invite_changed action=%s invite=%s", action, number)
        if self._audit is None:
            return
        try:
            await self._audit(action, number, by, detail)
        except Exception as exc:  # noqa: BLE001 — a trail never costs the invite
            logger.warning("event=invite_audit_failed invite=%s error=%s", number,
                           type(exc).__name__)


# ── an administrator asking for one in writing ──────────────────────────────────────────────


def _any_of(words: Collection[str]) -> str:
    return "(?:" + "|".join(sorted(map(re.escape, words), key=len, reverse=True)) + ")"


@dataclass(frozen=True)
class InviteGrammar:
    """The words of the fixed request «<command>: <name>, <e-mail>, plan <plan> for <n> days,
    limit <amount> a day», in every language a deployment reads. All of them are FOLDED: what
    ``fold`` answers for them.

    * ``fold(text)`` — lower case and no accents.
    * ``commands`` / ``rehearsal_commands`` — the whole text before the colon.
    * ``plan_words`` — how people call a plan → its id; ``plan_marks`` — the word «plan».
    * ``free_plan_id`` — the plan that takes no term; any other with no term written gets
      ``default_plan_days``, so an invite never grants one without an end.
    """

    fold: Callable[[str], str]
    commands: Collection[str]
    plan_words: Mapping[str, str]
    default_plan_days: int
    rehearsal_commands: Collection[str] = ()
    free_plan_id: str = "free"
    plan_marks: Collection[str] = ("plan",)
    day_words: Collection[str] = ("day", "days")
    ceiling_words: Collection[str] = ("ceiling", "limit")
    currency_words: Collection[str] = ()
    per_day_words: Collection[str] = ("a day", "per day")
    _days: "re.Pattern[str]" = field(init=False, repr=False, compare=False)
    _ceiling: "re.Pattern[str]" = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        positive_int(self.default_plan_days, "default_plan_days")
        currency = _any_of(self.currency_words) + "?" if self.currency_words else ""
        object.__setattr__(self, "_days", re.compile(
            rf"\b(\d{{1,4}})\s*{_any_of(self.day_words)}\b"))
        object.__setattr__(self, "_ceiling", re.compile(
            rf"^{_any_of(self.ceiling_words)}\b\D*(\d+(?:[.,]\d{{1,2}})?)\s*{currency}\s*"
            rf"{_any_of(self.per_day_words)}?$"))

    def read(self, text: Any) -> Optional[InviteTerms]:
        """The terms, when ``text`` is the request and nothing else, or ``None``. What follows the
        colon is split at the commas. A plan nobody sells comes back as written, for
        :func:`terms_problem` to refuse."""
        if not isinstance(text, str):
            return None
        head, _, rest = text.partition(":")
        command = " ".join(self.fold(head).split()).rstrip(" .!?")
        rehearsal = command in self.rehearsal_commands
        if not rehearsal and command not in self.commands:
            return None
        terms: "dict[str, Any]" = {"rehearsal": rehearsal}
        names = []
        for raw in rest.split(", "):
            piece = raw.strip().rstrip(".,;")
            if not piece:
                continue
            flat = " ".join(self.fold(piece).split())
            ceiling = self._ceiling.match(flat)
            if "@" in piece and " " not in piece:
                terms["email"] = piece.lower()
            elif self._names_a_plan(flat):
                terms.update(self._plan(flat))
            elif ceiling:
                terms["daily_ceiling"] = float(ceiling.group(1).replace(",", "."))
            else:
                names.append(piece)
        return InviteTerms(name=", ".join(names), **terms)

    def _names_a_plan(self, flat: str) -> bool:
        return (flat.startswith(tuple(f"{mark} " for mark in self.plan_marks))
                or any(f" {mark}" in flat for mark in self.plan_marks)
                and flat.split()[0] in self.plan_words)

    def _plan(self, flat: str) -> "dict[str, Any]":
        word = next((w for w in flat.split() if w in self.plan_words), "")
        plan_id = self.plan_words.get(word, flat[:40])
        if plan_id == self.free_plan_id:
            return {"plan_id": plan_id}
        days = self._days.search(flat)
        return {"plan_id": plan_id,
                "plan_days": int(days.group(1)) if days else self.default_plan_days}


__all__ = ["Invite", "InviteAudit", "InviteDesk", "InviteGrammar", "InvitePlan", "InvitePolicy",
           "InviteStore", "InviteTerms", "InMemoryInviteStore", "MODE_INVITE", "MODE_OFF",
           "MODE_OPEN", "STATE_CANCELLED", "STATE_HELD", "STATE_NEW", "STATE_USED",
           "invite_digest", "invite_problem", "mint_invite", "serves_email", "signup_mode",
           "take_invite", "terms_problem", "why_not"]
