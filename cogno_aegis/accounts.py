"""
cogno_aegis.accounts — login accounts: the password, the address, and who proved it is theirs.

The people who log in to an administration panel, each with an address, a password and a role in
one company. Four pieces:

* **passwords** — :func:`hash_password` / :func:`verify_password`: PBKDF2-HMAC-SHA256 from the
  standard library, and bcrypt hashes brought from another system (the ``bcrypt`` extra);
* **the account** — :class:`Account` and :func:`checked_login`, which costs the same whatever the
  answer, so the time of a refusal does not say whether an address has an account, nor how old its
  hash is;
* **the store** — :class:`AccountStore` (a protocol) and :class:`InMemoryAccountStore`;
* **one-time codes** — :class:`ScopedCodeStore`: a code opens the one door it was sent for, in the
  one company that sent it.

**An address somebody else typed is not proven** (:attr:`Account.proven`). An administrator who
invites a person writes that person's address, and nobody has shown yet that the mailbox is theirs.
Such an account cannot log in, no lookup by address finds it, and it does not hold the address: it
is stored under a form of its own (:func:`stored_address`), so the owner of the mailbox can still
sign up, and any number of companies may invite the same person. It becomes an account like the
others when a password is set through what was mailed to that address
(:meth:`AccountStore.change_password`), and only if the address has no proven account by then.

**What proves an address is the address itself**, as the link or the code that was mailed carries it,
and never a "yes": if the account has another address by the time the link is opened, that link says
nothing about the new one. The mail has to leave through the deployment's own server. What leaves
through a server that a company runs can be read by the company, so it confirms no address.

The roles are the host's: nothing here gives one a meaning. No ``repr`` and no exception carries an
address, a name or a hash.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import logging
import os
import re
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import (
    Any,
    Collection,
    Dict,
    Iterable,
    List,
    Optional,
    Protocol,
    Tuple,
    Type,
    Union,
    runtime_checkable,
)
from uuid import uuid4

from cogno_aegis.errors import AccountConflictError
from cogno_aegis.hmac_auth import compare_secret

logger = logging.getLogger(__name__)

# ── passwords ────────────────────────────────────────────────────────────────────────
_ALGORITHM = "pbkdf2_sha256"
#: PBKDF2 rounds of a new hash. A stored hash says how many it was made with.
DEFAULT_ITERATIONS = 600_000
#: Fewer rounds than this protect no password: no new hash is made with them.
MIN_ITERATIONS = 100_000
#: A stored hash that asks for more work than this is not one to start checking.
_MAX_ITERATIONS = 10_000_000
#: The usual cost of a bcrypt hash, and those ``bcrypt`` can work with that are checked here.
DEFAULT_BCRYPT_COST = 12
_MIN_BCRYPT_COST, _MAX_BCRYPT_COST = 4, 16
#: A longer password is refused, whoever sends it: hashing it is work that grows with it.
_MAX_PASSWORD_BYTES = 4096
#: bcrypt reads this much of a password and no more. Its older packages cut a longer one in silence, so
#: that whatever follows byte 72 is as good as the right thing; here it does not match.
_MAX_BCRYPT_BYTES = 72
_BCRYPT = re.compile(r"\$2[aby]\$([0-9]{2})\$[./A-Za-z0-9]{53}")


def hash_password(password: str, *, iterations: int = DEFAULT_ITERATIONS) -> str:
    """``pbkdf2_sha256$iterations$salt$hash``, with a random salt per call. An empty password is
    refused: it would be a password everybody knows. So is one of more than 4096 bytes (nothing is
    cut), one with a NUL in it, and a number of ``iterations`` below :data:`MIN_ITERATIONS`."""
    given = _bytes_of(password)
    if not given:
        raise ValueError(f"a password of 1 to {_MAX_PASSWORD_BYTES} bytes, with no NUL, is required")
    _check_iterations(iterations)
    salt = os.urandom(16)
    return _written(iterations, salt, hashlib.pbkdf2_hmac("sha256", given, salt, iterations))


def _bytes_of(password: Any) -> bytes:
    """The bytes of a password; none for what is not text, has none (a lone surrogate), is too long
    or has a NUL: HMAC and bcrypt pad a key with NULs, so ``word`` and ``word\\0`` would be one password
    to them. It never raises: the error of a failed encoding holds the whole password."""
    try:
        given = password.encode() if isinstance(password, str) else b""
    except UnicodeError:
        return b""
    return given if len(given) <= _MAX_PASSWORD_BYTES and b"\0" not in given else b""


def _check_iterations(iterations: Any) -> None:
    if isinstance(iterations, bool) or not isinstance(iterations, int) or not (
            MIN_ITERATIONS <= iterations <= _MAX_ITERATIONS):
        raise ValueError(f"iterations must be between {MIN_ITERATIONS} and {_MAX_ITERATIONS}")


def _check_bcrypt_cost(cost: Any) -> None:
    if cost is not None and (isinstance(cost, bool) or not isinstance(cost, int) or not (
            _MIN_BCRYPT_COST <= cost <= _MAX_BCRYPT_COST)):
        raise ValueError(f"bcrypt_cost must be between {_MIN_BCRYPT_COST} and {_MAX_BCRYPT_COST}, "
                         "or None")


def _written(iterations: int, salt: bytes, digest: bytes) -> str:
    return (f"{_ALGORITHM}${iterations}${base64.b64encode(salt).decode()}"
            f"${base64.b64encode(digest).decode()}")


def _read(stored: str) -> Optional[Tuple[int, bytes, bytes]]:
    """``(iterations, salt, digest)`` of a hash :func:`hash_password` wrote, else ``None``."""
    parts = stored.split("$", 4)
    if len(parts) != 4 or parts[0] != _ALGORITHM or not re.fullmatch(r"[0-9]{1,9}", parts[1]):
        return None
    try:
        salt, digest = (base64.b64decode(part, validate=True) for part in parts[2:])
    except (binascii.Error, ValueError):
        return None
    iterations = int(parts[1])
    if not 1 <= iterations <= _MAX_ITERATIONS or not salt or len(digest) != 32:
        return None
    return iterations, salt, digest


def _bcrypt_cost(stored: str) -> Optional[int]:
    """The cost of a bcrypt hash that can be checked, else ``None``."""
    old = _BCRYPT.fullmatch(stored)
    cost = int(old.group(1)) if old else 0
    return cost if _MIN_BCRYPT_COST <= cost <= _MAX_BCRYPT_COST else None


def is_password_hash(stored: Any) -> bool:
    """Is this a hash :func:`verify_password` can check? Text that is not one never matches."""
    return isinstance(stored, str) and (
        _bcrypt_cost(stored) is not None or _read(stored) is not None)


def needs_rehash(stored: Any, *, iterations: int = DEFAULT_ITERATIONS) -> bool:
    """Was ``stored`` made with less work than ``iterations`` of :func:`hash_password`, or in another
    scheme? The password is only known while its owner logs in, so that is when to ask::

        account = await store.authenticate(email, password)
        if account and needs_rehash(account.password_hash):
            await store.change_password(account.id, hash_password(password), account.password_hash,
                                        confirmed_address=None)
    """
    _check_iterations(iterations)
    held = _read(stored) if isinstance(stored, str) else None
    return held is None or held[0] < iterations


def verify_password(password: str, stored: str) -> bool:
    """Is ``password`` the one ``stored`` was made from? Constant-time comparison; ``False``, never
    an exception, for an empty password and for anything that is not a hash this module reads.

    A bcrypt hash (``$2a$``, ``$2b$``, ``$2y$``) is checked with the ``bcrypt`` package. Without it
    the password does not match, and a warning says why. bcrypt reads 72 bytes, so a longer password
    does not match either, even where the hash was made from the first 72 of it."""
    given = _bytes_of(password)
    if not given or not is_password_hash(stored):
        return False
    held = _read(stored)
    if held is not None:
        iterations, salt, digest = held
        return compare_secret(hashlib.pbkdf2_hmac("sha256", given, salt, iterations), digest) is True
    if len(given) > _MAX_BCRYPT_BYTES:
        return False
    try:
        import bcrypt
        return bcrypt.checkpw(given, stored.encode()) is True
    except ImportError:
        logger.warning("event=bcrypt_unavailable reason=not_installed — "
                       "install cogno-aegis[bcrypt] to check this hash")
    except Exception:  # noqa: BLE001 — whatever bcrypt refuses is no match
        pass
    return False


def _checked_at_full_cost(password: str, stored: str, iterations: int,
                          bcrypt_cost: Optional[int]) -> bool:
    """:func:`verify_password`, and then the work this hash did not ask for: the PBKDF2 rounds up to
    ``iterations`` and, with a ``bcrypt_cost``, the bcrypt ones up to it. ``""`` is no hash, and all
    of the work is left."""
    given = _bytes_of(password)
    if not given:
        return False                                         # at once, whoever is asked about
    right = verify_password(password, stored)
    held, old = _read(stored), _bcrypt_cost(stored)
    rounds = iterations - (held[0] if held is not None else 0)
    if rounds > 0:
        hashlib.pbkdf2_hmac("sha256", given, bytes(16), rounds)
    if bcrypt_cost is not None:
        # One more bcrypt at the cost of the hash doubles the work, which is the next cost.
        _spend_bcrypt(given, (bcrypt_cost,) if old is None else range(old, bcrypt_cost))
    return right


def _spend_bcrypt(given: bytes, costs: Iterable[int]) -> None:
    if len(given) > _MAX_BCRYPT_BYTES:
        return                                               # nobody's hash is checked with it either
    try:
        import bcrypt
        for cost in costs:
            bcrypt.hashpw(given, b"$2b$%02d$" % cost + b"." * 22)
    except Exception:  # noqa: BLE001 — not installed, or a password it refuses to check as well
        pass


# ── the account ──────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Account:
    """One login. What a person typed (the address, the name) and the hash stay out of ``repr``.

    ``tenant_id`` is the company, ``""`` for an account of the deployment itself. ``identity_id``
    is the host's own record of the same person, when there is one. ``active`` is whether it may
    still log in: an account is switched off, not deleted, so that its history stays."""

    id: str
    email: str = field(repr=False)
    tenant_id: str
    role: str = ""
    name: str = field(default="", repr=False)
    password_hash: str = field(default="", repr=False)
    identity_id: Optional[str] = None
    active: bool = True
    #: Whether the owner of ``email`` has shown the mailbox is theirs. Nobody has until they do.
    proven: bool = False

    @property
    def may_log_in(self) -> bool:
        """Active and proven, each the literal ``True``."""
        return self.active is True and self.proven is True

    def public(self) -> Dict[str, Any]:
        """What an API may show: no hash. ``proven`` is not in it either, because a company that
        invites somebody would read there whether that person took it up."""
        return {"id": self.id, "email": self.email, "name": self.name, "tenant_id": self.tenant_id,
                "role": self.role, "identity_id": self.identity_id, "active": self.active}


def has_role(account: Account, roles: Collection[str]) -> bool:
    """Is the account's role one of ``roles`` (written in capitals)? Upper and lower case are the
    same; a letter outside ASCII is never read as the ASCII one it capitalises to. It says nothing
    about whether the account may log in: that is :attr:`Account.may_log_in`."""
    if isinstance(roles, (str, bytes)):
        raise TypeError("roles must be a collection of roles, not one string")
    role = account.role
    return isinstance(role, str) and role.isascii() and bool(role) and role.upper() in roles


async def checked_login(account: Optional[Account], password: str, *,
                        iterations: int = DEFAULT_ITERATIONS,
                        bcrypt_cost: Optional[int] = DEFAULT_BCRYPT_COST) -> Optional[Account]:
    """``account`` when it may log in with ``password``, else ``None``.

    The same work is done in every case, so the time of the answer does not tell a stranger which
    addresses have an account: ``iterations`` rounds of PBKDF2 and, where the ``bcrypt`` package is
    installed, one bcrypt of ``bcrypt_cost``. A hash that asks for less is topped up; with no
    account, or one that may not log in, all of it is spent on nothing. A hash that asks for MORE
    still takes longer, so both are the highest the host has stored: ``iterations`` what its own
    hashes are made with, ``bcrypt_cost`` that of the ones it brought from elsewhere.

    ``bcrypt_cost=None`` is for a host that holds no bcrypt hash: nothing is spent on one, and one
    that turns up does not open its account (a warning says so). The check runs off the event
    loop."""
    _check_iterations(iterations)
    _check_bcrypt_cost(bcrypt_cost)
    held = account.password_hash if account is not None and account.may_log_in else ""
    if not is_password_hash(held):
        held = ""
    elif bcrypt_cost is None and _bcrypt_cost(held) is not None:
        logger.warning("event=bcrypt_unavailable reason=switched_off — "
                       "bcrypt_cost is None and an account has a bcrypt hash")
        held = ""
    right = await asyncio.to_thread(_checked_at_full_cost, password, held, iterations, bcrypt_cost)
    return account if held and right is True else None


# ── the address ──────────────────────────────────────────────────────────────────────
#: How the address of an account nobody has proven begins in the store.
UNPROVEN_PREFIX = "unproven:"
_MAX_EMAIL_CHARS = 320
_EMAIL = re.compile(r"""[^\s@:;,<>()\[\]"\\\x00-\x1f\x7f]+@[^\s@:;,<>()\[\]"\\\x00-\x1f\x7f]+""")


def normalize_email(value: Any) -> str:
    """The one form an address is stored and looked up in: no spaces around it, lower case.

    Raises ``ValueError`` for what is not ONE plain address: a list of them (a mail to it would
    reach somebody else too), a display name, a character that separates the parts of
    :func:`stored_address`, a letter that turns into another alphabet's when lowered. Mail goes to
    the form returned here, never to the text that was typed."""
    text = value.strip() if isinstance(value, str) else ""
    email = text.lower()
    if len(email) > _MAX_EMAIL_CHARS or not _EMAIL.fullmatch(email) or any(
            not a.isascii() and a.lower().isascii() for a in text):
        raise ValueError("one plain e-mail address is required")
    return email


def _address_asked(value: Any) -> Optional[str]:
    """:func:`normalize_email` for a lookup: what is no address belongs to nobody."""
    try:
        return normalize_email(value)
    except ValueError:
        return None


def _is_address_of(confirmed: Any, account: Account) -> bool:
    """Is the address somebody confirmed the one this account has now?"""
    asked = _address_asked(confirmed)
    return asked is not None and asked == _address_asked(account.email)


def stored_address(account: Account) -> str:
    """The address as a store keeps it, in the column that is UNIQUE.

    A proven account holds the address itself, so there is one in the whole deployment. An unproven
    one holds it inside its own company: one per company, and none of them stands in anybody's way.
    Raises ``ValueError`` for a ``tenant_id`` that is not text, and for an unproven account with
    no company: its invitation came from nowhere."""
    email = normalize_email(account.email)
    if not isinstance(account.tenant_id, str):
        raise ValueError("tenant_id must be a string")
    if account.proven is True:
        return email
    if not account.tenant_id.strip():
        raise ValueError("an account that is not proven belongs to a company")
    return f"{UNPROVEN_PREFIX}{account.tenant_id}:{email}"


def read_address(stored: str) -> Tuple[str, bool]:
    """``(address, proven)`` of :func:`stored_address`. An address holds no ``:``, so what follows
    the last one is the address, and whatever begins as unproven is, in any company."""
    if stored.startswith(UNPROVEN_PREFIX):
        return stored.rpartition(":")[2], False
    return stored, True


# ── the store ────────────────────────────────────────────────────────────────────────
class AnyTenant(Enum):
    """The type of :data:`ANY_TENANT`."""

    ANY = "any"


#: Every company, said out loud: for a deployment's own administrator, and for an id that came out
#: of a token this deployment signed. A company that is blank or missing is never read as this.
ANY_TENANT = AnyTenant.ANY
Tenant = Union[str, AnyTenant]


def _within(account: Account, tenant_id: Tenant) -> bool:
    if tenant_id is ANY_TENANT:
        return True
    return isinstance(tenant_id, str) and bool(tenant_id.strip()) and account.tenant_id == tenant_id


@runtime_checkable
class AccountStore(Protocol):
    """Where accounts live. Async: a durable one does I/O.

    A durable store keeps :func:`stored_address` in a unique column, ``(tenant_id, identity_id)``
    unique where there is an identity, and does what :meth:`change_password` compares and writes in
    ONE statement."""

    #: A new account; :class:`AccountConflictError` when the address (as stored) is taken or the
    #: identity already has an account in that company. ``confirmed_address`` is the address the
    #: caller has just seen proven (the one a code it checked was mailed to), or ``None`` when
    #: nobody has: an invitation. One that is not ``email`` is refused, and the account not made.
    async def create(self, *, email: str, password: str, tenant_id: str, role: str,
                     confirmed_address: Optional[str], name: str = "",
                     identity_id: Optional[str] = None) -> Account: ...
    #: Write an account as it is, hash included; one that was not there comes in as it was
    #: elsewhere. On one that was, it cannot prove an address: neither turn an unproven account
    #: into a proven one nor move a proven one to another address.
    async def put(self, account: Account) -> None: ...
    async def authenticate(self, email: str, password: str) -> Optional[Account]: ...
    async def get(self, account_id: str, *, tenant_id: Tenant) -> Optional[Account]: ...
    #: The PROVEN account of an address. What others wrote about it is :meth:`list_unproven`.
    async def get_by_email(self, email: str) -> Optional[Account]: ...
    async def list_unproven(self, email: str) -> List[Account]: ...
    #: The password alone, and only while the account is active and still has ``expected_hash``;
    #: ``False`` when nothing changed, so that of two at once one lands.
    #:
    #: ``confirmed_address`` is the address the caller's link or code was mailed to, as the link
    #: carries it: never one read back from the account, which may have changed since. It has to be
    #: the account's address, or nothing changes. It is what proves an unproven account, which
    #: nothing else does, and never one whose address has a proven account by then. ``None`` is for
    #: somebody already logged in, who sets another password and confirms nothing.
    async def change_password(self, account_id: str, new_hash: str, expected_hash: str, *,
                              confirmed_address: Optional[str]) -> bool: ...
    async def list_accounts(self, tenant_id: Tenant) -> List[Account]: ...
    async def delete(self, account_id: str, *, tenant_id: Tenant) -> bool: ...


class InMemoryAccountStore:
    """An :class:`AccountStore` in this process's memory, for development and tests.

    ``account_type`` is the :class:`Account` subclass to build, for a host with fields of its own;
    ``iterations`` the cost of the hashes it makes. That and ``bcrypt_cost`` are the cost of every
    login (:func:`checked_login`)."""

    def __init__(self, *, account_type: Type[Account] = Account,
                 iterations: int = DEFAULT_ITERATIONS,
                 bcrypt_cost: Optional[int] = DEFAULT_BCRYPT_COST) -> None:
        _check_iterations(iterations)
        _check_bcrypt_cost(bcrypt_cost)
        self._type = account_type
        self._iterations = iterations
        self._bcrypt_cost = bcrypt_cost
        self._by_id: Dict[str, Account] = {}

    async def create(self, *, email: str, password: str, tenant_id: str, role: str,
                     confirmed_address: Optional[str], name: str = "",
                     identity_id: Optional[str] = None) -> Account:
        account = self._type(id=uuid4().hex, email=normalize_email(email), tenant_id=tenant_id,
                             role=role, name=name, identity_id=identity_id,
                             proven=confirmed_address is not None)
        if account.proven and not _is_address_of(confirmed_address, account):
            raise AccountConflictError("address_unconfirmed")
        stored_address(account)                              # refused before the hash is paid for
        hashed = await asyncio.to_thread(hash_password, password, iterations=self._iterations)
        account = replace(account, password_hash=hashed)
        self._refuse_conflict(account)
        self._by_id[account.id] = account
        return account

    async def put(self, account: Account) -> None:
        account = replace(account, email=normalize_email(account.email))
        before = self._by_id.get(account.id)
        if before is not None and account.proven is True and (
                before.proven is not True or before.email != account.email):
            raise AccountConflictError("address_unconfirmed")
        self._refuse_conflict(account)
        self._by_id[account.id] = account

    def _refuse_conflict(self, account: Account) -> None:
        """The two unique indexes of a durable store."""
        address = stored_address(account)
        for other in self._by_id.values():
            if other.id == account.id:
                continue
            if stored_address(other) == address:
                raise AccountConflictError("address_taken")
            if account.identity_id and (other.tenant_id, other.identity_id) == (
                    account.tenant_id, account.identity_id):
                raise AccountConflictError("identity_linked")

    def _proven(self, email: Any) -> Optional[Account]:
        address = _address_asked(email)
        return next((a for a in self._by_id.values()
                     if a.proven is True and a.email == address), None)

    async def authenticate(self, email: str, password: str) -> Optional[Account]:
        return await checked_login(self._proven(email), password, iterations=self._iterations,
                                   bcrypt_cost=self._bcrypt_cost)

    async def get(self, account_id: str, *, tenant_id: Tenant) -> Optional[Account]:
        account = self._by_id.get(account_id)
        return account if account is not None and _within(account, tenant_id) else None

    async def get_by_email(self, email: str) -> Optional[Account]:
        return self._proven(email)

    async def list_unproven(self, email: str) -> List[Account]:
        address = _address_asked(email)
        return [a for a in self._by_id.values() if a.proven is not True and a.email == address]

    async def change_password(self, account_id: str, new_hash: str, expected_hash: str, *,
                              confirmed_address: Optional[str]) -> bool:
        account = self._by_id.get(account_id)
        if account is None or account.active is not True or not expected_hash or not compare_secret(
                account.password_hash, expected_hash):
            return False
        if confirmed_address is not None and not _is_address_of(confirmed_address, account):
            return False
        if account.proven is not True and (confirmed_address is None
                                           or self._proven(account.email) is not None):
            return False
        if not is_password_hash(new_hash):
            raise ValueError("new_hash is not a password hash")
        self._by_id[account_id] = replace(account, password_hash=new_hash, proven=True)
        return True

    async def list_accounts(self, tenant_id: Tenant) -> List[Account]:
        return sorted((a for a in self._by_id.values() if _within(a, tenant_id)),
                      key=lambda a: a.email)

    async def delete(self, account_id: str, *, tenant_id: Tenant) -> bool:
        account = await self.get(account_id, tenant_id=tenant_id)
        return account is not None and self._by_id.pop(account.id, None) is not None


# ── one-time codes ───────────────────────────────────────────────────────────────────
@runtime_checkable
class CodeStore(Protocol):
    """The key-value store with expiry a one-time-code service keeps its codes and counters in."""

    async def set(self, key: str, value: str, ttl_seconds: int) -> None: ...
    async def get(self, key: str) -> Optional[str]: ...
    async def delete(self, key: str) -> None: ...
    async def incr(self, key: str, ttl_seconds: int) -> int: ...
    async def exists(self, key: str) -> bool: ...


class ScopedCodeStore:
    """A :class:`CodeStore` as one door of one company sees it: the same store, under keys of its
    own, so that a code sent for another door, or by another company, is no code here. A service
    that sends and checks codes gets one of these per door instead of the bare store. How long a
    code lives and how many times it may be tried are that service's to set.

    **A code that leaves through a mail server a company runs does not confirm an address**: the
    company can read it. It opens that company's own door and proves nothing about the mailbox, so
    the address it went to is never a ``confirmed_address``. The code or the link that confirms one
    is mailed by the deployment itself. ``tenant_id`` is the company, or ``None`` for a code the
    deployment mails; it has no default, and a blank one is refused, because a company that went
    missing must not become the deployment."""

    def __init__(self, store: CodeStore, *, door: str, tenant_id: Optional[str]) -> None:
        if not isinstance(store, CodeStore):
            raise TypeError("store must be a key-value store of codes")
        if not isinstance(door, str) or not door.strip() or ":" in door:
            raise ValueError("door must be a non-empty string without ':'")
        if tenant_id is not None and (not isinstance(tenant_id, str) or not tenant_id.strip()):
            raise ValueError("tenant_id must be a non-empty string, or None for the deployment")
        self._store = store
        # The length is there so that no company's id can be read as another's id and a key.
        self._prefix = (f"{door}:-:" if tenant_id is None
                        else f"{door}:{len(tenant_id)}:{tenant_id}:")

    async def set(self, key: str, value: str, ttl_seconds: int) -> None:
        await self._store.set(self._prefix + key, value, ttl_seconds)

    async def get(self, key: str) -> Optional[str]:
        return await self._store.get(self._prefix + key)

    async def delete(self, key: str) -> None:
        await self._store.delete(self._prefix + key)

    async def incr(self, key: str, ttl_seconds: int) -> int:
        return await self._store.incr(self._prefix + key, ttl_seconds)

    async def exists(self, key: str) -> bool:
        return await self._store.exists(self._prefix + key)
