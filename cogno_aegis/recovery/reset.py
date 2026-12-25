"""
cogno_aegis.recovery.reset — the one-use link that gives a login a new password.

It serves the first password too: a login somebody ELSE created with an address is unproven until
the owner of that address opens the link, and the mail that carries it says which company the link
opens (``PasswordResets.mail``).

* **What is stored.** The link carries 256 random bits. The store keeps only their SHA-256, with
  the login's id, a mark of the password it has now (``password_mark``), a mark of the address the
  link goes to and the time it ends. Who reads the store can neither build a link from it nor test
  a guess of the address: that mark is keyed by the token.
* **One use, and every pending link dies with a change.** A link is good only while the login has
  the password AND the address it was asked under. ``confirm``, the one way to use a link, compares
  both and hands what it compared to ``change``, whose write says it again. So the second of two
  uses, of one link or of two, finds another password and is refused, whatever the order, and a
  mailbox the login has left sets no password. ``address_changed`` ends the links of an address the
  login may come back to.
* **Where the token never goes.** It is after the ``#`` of the link, so a browser keeps it off
  every request line, and it is in no log line and no exception. The page sends it in the BODY of
  its call.
* **No answer tells who has a login.** That is the caller's half: answer a request the same way
  before looking the address up, and call ``mail`` after the answer has gone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import urlsplit

from cogno_aegis.recovery._checks import is_finite, positive_int, required_text
from cogno_aegis.recovery.addresses import name_for_mail
from cogno_aegis.recovery.stores import KeyValueStore

logger = logging.getLogger(__name__)

#: ``send(email, subject, body)``. Only ``True`` means the message left: answer it when the mail
#: transport ACCEPTED the message for this address, and at no other time.
SendMail = Callable[[str, str, str], Awaitable[Any]]

_MARK_HEX = 16
_MAX_TOKEN = 512


def password_problem(password: Any, *, min_chars: int, max_chars: int = 1024) -> Optional[str]:
    """Why ``password`` cannot be GIVEN to a login (``too_short`` | ``too_long``), or ``None``. One
    that already exists is not asked. ``max_chars`` bounds the work of hashing it."""
    if not isinstance(password, str) or len(password) < positive_int(min_chars, "min_chars"):
        return "too_short"
    return "too_long" if len(password) > max_chars else None


def password_mark(password_hash: str, *, context: bytes) -> str:
    """A short mark that changes when the password does: 16 hex digits over the stored hash, which
    has to be salted, after ``context``, the name this deployment gives the mark. It may ride in a
    session token: it says nothing about the password."""
    if not isinstance(password_hash, str):
        raise ValueError("password_hash must be text")
    if not isinstance(context, bytes) or not context:
        raise ValueError("context is required")
    return hashlib.sha256(context + password_hash.encode()).hexdigest()[:_MARK_HEX]


def mark_matches(password_hash: str, mark: Any, *, context: bytes) -> bool:
    """Is ``mark`` the one of this password? Constant-time."""
    if not isinstance(mark, str):
        return False
    expected = password_mark(password_hash, context=context)
    return hmac.compare_digest(expected.encode(), mark.encode("utf-8", "replace"))


def _address_mark(token: str, address: str) -> str:
    """What ties a link to the address it goes to. Keyed by the token, which is stored nowhere."""
    return hmac.new(token.encode(), address.encode("utf-8", "surrogatepass"),
                    hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class ResetAccount:
    """The login a link is for, as it is stored. ``proven`` — has the owner of the address ever
    shown that the mailbox is theirs? A login one person made with another's address is not."""

    account_id: str
    email: str = field(repr=False)
    password_hash: str = field(repr=False)
    proven: bool = False


class PasswordResets:
    """Makes, mails and reads the links. It holds no logins: the caller looks one up, and changes
    its password.

    * ``store`` — where the digests are kept. Nothing is kept in the process's memory unless the
      host passes a ``ProcessMemoryStore``.
    * ``ttl_seconds`` — how long a link is good for, by ``clock`` as well as by the store's TTL.
    * ``mark_context`` — see ``password_mark``.
    * ``page()`` — the address of the page that reads the token out of the fragment, or ``""``
      when none is known. Asked on every call.
    * ``sender()`` — the ``SendMail`` of the moment, or ``None``. Asked on every call.
    * ``reset_mail(language, link)`` and ``invited_mail(language, link, company)`` — subject and
      body, in the host's words.
    * ``name_form`` — see ``name_for_mail``.
    * ``allow_http=True`` — UNSAFE outside a developer's machine: accept a page served without
      TLS, where whoever is on the path can change the page that reads the token.
    * ``trust_store_ttl=True`` — UNSAFE where a key may outlive its TTL: accept a record that says
      nothing of when it ends. One that says it is held to it all the same. A record that says
      nothing of an address opens nothing.
    """

    def __init__(self, store: KeyValueStore, *, ttl_seconds: int, mark_context: bytes,
                 page: Callable[[], str], sender: "Callable[[], Optional[SendMail]]",
                 reset_mail: "Callable[[str, str], tuple[str, str]]",
                 invited_mail: "Callable[[str, str, str], tuple[str, str]]",
                 name_form: Callable[[str], str], prefix: str = "password-reset:",
                 clock: Callable[[], float] = time.time, allow_http: bool = False,
                 trust_store_ttl: bool = False) -> None:
        if store is None:
            raise ValueError("store is required")
        password_mark("", context=mark_context)               # a wrong context fails here
        self._store, self._context = store, mark_context
        self._ttl = positive_int(ttl_seconds, "ttl_seconds")
        self._prefix = required_text(prefix, "prefix")
        self._page, self._sender, self._clock = page, sender, clock
        self._reset_mail, self._invited_mail = reset_mail, invited_mail
        self._name_form = name_form
        self._schemes = ("https", "http") if allow_http is True else ("https",)
        self._trust_ttl = trust_store_ttl is True

    def _key(self, token: str) -> str:
        return self._prefix + hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()

    def _since_key(self, account_id: str) -> str:
        login = required_text(account_id, "account_id").encode("utf-8", "surrogatepass")
        return f"{self._prefix}address:{hashlib.sha256(login).hexdigest()}"

    def _page_problem(self, page: Any) -> Optional[str]:
        if not page:
            return "no_page"
        try:
            parts = urlsplit(page)
            good = (parts.scheme in self._schemes and bool(parts.hostname) and "#" not in page
                    and not any(ch.isspace() for ch in page))
        except (ValueError, TypeError, AttributeError):
            good = False
        return None if good else "unsafe_page"

    def unavailable(self) -> Optional[str]:
        """Why no link can go out now (``no_sender`` | ``no_page`` | ``unsafe_page``), or ``None``.
        It is about the deployment and says nothing of any login."""
        return "no_sender" if self._sender() is None else self._page_problem(self._page())

    async def issue(self, account: ResetAccount) -> str:
        """A new token for ``account``, good for whoever reads ``account.email``: mail it there and
        nowhere else. It exists only in this answer."""
        token = secrets.token_urlsafe(32)
        since = await self._store.get(self._since_key(account.account_id)) or ""
        await self._store.set(self._key(token), json.dumps({
            "user_id": account.account_id,
            "mark": password_mark(account.password_hash, context=self._context),
            "address": _address_mark(token, required_text(account.email, "email")),
            "since": since, "until": self._clock() + self._ttl}), self._ttl)
        return token

    async def address_changed(self, account_id: str) -> None:
        """End every link this login was sent until now. Call it in the same act as a change of the
        login's address. A link never opens a login whose address is another one, called or not;
        without this call, one sent to an address the login comes BACK to would open it again."""
        # Kept for twice the life of a link, so it outlives any that was being issued meanwhile.
        await self._store.set(self._since_key(account_id), secrets.token_hex(16), 2 * self._ttl)

    async def _held(self, token: Any) -> "Optional[tuple[str, str, str]]":
        """``(account id, password mark, address mark)`` of a live token."""
        if not isinstance(token, str) or not token or len(token) > _MAX_TOKEN:
            return None
        raw = await self._store.get(self._key(token))
        if not raw:
            return None
        try:
            held = json.loads(raw)
            account_id, mark, address = held["user_id"], held["mark"], held["address"]
            since, until = held["since"], held.get("until")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            logger.warning("event=password_link_unreadable error=%s", type(exc).__name__)
            return None
        fields = (account_id, mark, address, since)
        if not account_id or not all(isinstance(value, str) for value in fields):
            logger.warning("event=password_link_unreadable error=WrongFields")
            return None
        if not (until is None and self._trust_ttl
                or is_finite(until) and self._clock() < until):
            return None
        changed = await self._store.get(self._since_key(account_id))
        return None if changed and changed != since else (account_id, mark, address)

    async def read(self, token: Any) -> Optional[str]:
        """The id of the login a live token is for, or ``None``. It spends nothing and proves
        nothing: the login may have another password or another address by now, which only
        ``confirm`` compares."""
        held = await self._held(token)
        return None if held is None else held[0]

    async def forget(self, token: str) -> None:
        await self._store.delete(self._key(token))

    async def confirm(self, token: Any, *,
                      current: "Callable[[str], Awaitable[Optional[ResetAccount]]]",
                      change: "Callable[[str, str, str], Awaitable[Any]]") -> Optional[str]:
        """Spend a link: the id of the login whose password changed, or ``None``. Every refusal is
        the same ``None``.

        ``current(account_id)`` answers an ACTIVE login as it is stored now, else ``None``.
        ``change(account_id, expected_hash, address)`` writes the new password only while the login
        still has that hash and that address, in ONE statement, and answers ``True`` when it wrote.
        ``address`` is the one the link was sent to, which this link has just proven."""
        held = await self._held(token)
        if held is None:
            return None
        account_id, mark, address = held
        login = await current(account_id)
        if (not isinstance(login, ResetAccount) or login.account_id != account_id
                or not mark_matches(login.password_hash, mark, context=self._context)
                or not isinstance(login.email, str)
                or not hmac.compare_digest(_address_mark(token, login.email).encode(),
                                           address.encode("utf-8", "replace"))):
            return None
        if await change(account_id, login.password_hash, login.email) is not True:
            return None
        try:
            await self.forget(token)
        except Exception as exc:  # noqa: BLE001 — the link is dead already: its mark is the old one
            logger.warning("event=password_link_kept error=%s", type(exc).__name__)
        return account_id

    async def mail(self, account: ResetAccount, language: str, company: str = "") -> bool:
        """Mail a new link to the address of the LOGIN; did it go? The mail of an unproven login
        names ``company``, and with no name to show there is no mail: nothing else may reach
        somebody who never asked for that login."""
        sender, page = self._sender(), self._page()
        proven = account.proven is True
        shown = "" if proven else name_for_mail(company, name_form=self._name_form)
        if sender is None or self._page_problem(page) or not (proven or shown):
            return False
        link = f"{page}#t={await self.issue(account)}"
        subject, body = (self._reset_mail(language, link) if proven
                         else self._invited_mail(language, link, shown))
        return await sender(account.email, subject, body) is True


__all__ = ["PasswordResets", "ResetAccount", "SendMail", "mark_matches", "password_mark",
           "password_problem"]
