"""
cogno_aegis.principals.login — is the login behind a token still one, and still the one it says?

A signed token is good until it expires. The login can stop being one before that, or go on with
another role, another company or another password. :class:`ActiveLoginCheck` reads the login again
and refuses the token that no longer agrees with it.

The accounts are the host's: anything with ``async get(user_id)`` that returns a row with ``role``,
``tenant_id``, ``is_global_admin``, ``password_hash`` and ``active``.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, Optional, Protocol, Tuple

from cogno_aegis.principals.errors import AccessRefused
from cogno_aegis.principals.tokens import LoginClaims

logger = logging.getLogger(__name__)

#: How long the state of an active login is reused, unless the host says otherwise.
DEFAULT_LOGIN_TTL_S = 10.0
#: The most it can be, whatever the host says: a login that was switched off is felt within it.
MAX_LOGIN_TTL_S = 60.0
#: How many logins are remembered at once. The keys are subjects of verified tokens, so this bounds
#: memory and not an attack.
MAX_REMEMBERED_LOGINS = 4096

RefusalHook = Callable[[AccessRefused], None]


def tell(hook: Optional[RefusalHook], refusal: AccessRefused) -> AccessRefused:
    """Hand ``refusal`` to the host's hook and return it, to be raised. A hook that fails changes
    nothing: the refusal stands."""
    if hook is not None:
        try:
            hook(refusal)
        except Exception as exc:  # noqa: BLE001 — an audit line that failed is not a pass
            logger.warning("event=refusal_hook_failed error=%s", type(exc).__name__)
    return refusal


class LoginStore(Protocol):
    async def get(self, user_id: str) -> Optional[Any]: ...


class ActiveLoginCheck:
    """One read of the login per ``ttl_s``, and a refusal when it is not what the token says.

    * Only the state of an ACTIVE login is remembered, never a verdict about a token. One read as
      gone or switched off is not, so switching it on again is felt at once.
    * A refusal is never decided on what is remembered: a token that disagrees with it may be the
      newer of the two, so the row is read again first. What is remembered can only let a request
      through early, for at most ``ttl_s``, in each process.
    * A store that fails is not an answer: ``503``, never a pass.

    ``password_mark`` is the function the host marks a password hash with when it mints a token.
    ``ttl_s=0`` reads the store on every request. ``clock`` is a monotonic source of seconds."""

    def __init__(self, users: LoginStore, *, password_mark: Callable[[str], str],
                 ttl_s: float = DEFAULT_LOGIN_TTL_S, clock: Callable[[], float] = time.monotonic,
                 on_refused: Optional[RefusalHook] = None) -> None:
        if (isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float))
                or not 0 <= ttl_s <= MAX_LOGIN_TTL_S):          # NaN is within nothing
            raise ValueError(f"ttl_s must be within [0, {MAX_LOGIN_TTL_S:g}] seconds")
        if not callable(password_mark):
            raise TypeError("password_mark must be a function")
        self._users = users
        self._mark = password_mark
        self._ttl = float(ttl_s)
        self._clock = clock
        self._on_refused = on_refused
        self._cache: Dict[str, Tuple[float, LoginClaims]] = {}
        self._forgotten = 0

    @property
    def ttl_s(self) -> float:
        return self._ttl

    def _cached(self, user_id: str, now: float) -> Optional[LoginClaims]:
        hit = self._cache.get(user_id)
        return hit[1] if hit is not None and now < hit[0] else None

    def forget(self, user_id: str) -> None:
        """Drop what is remembered of a login that just changed, so that this process feels it on
        the next request. A read that was already under way is not remembered either."""
        self._forgotten += 1
        self._cache.pop(user_id, None)

    async def _read(self, user_id: str, now: float) -> Optional[LoginClaims]:
        self._cache.pop(user_id, None)
        if not isinstance(user_id, str) or not user_id.strip():
            return None                                         # nobody: there is no row to read
        before = self._forgotten
        login = await self._users.get(user_id)
        if login is None or getattr(login, "active", None) is not True:
            return None
        state = LoginClaims.of_login(login, password_mark=self._mark)
        if self._ttl > 0 and before == self._forgotten:
            if len(self._cache) >= MAX_REMEMBERED_LOGINS:
                self._cache = {k: v for k, v in self._cache.items() if now < v[0]}
                if len(self._cache) > MAX_REMEMBERED_LOGINS // 2:
                    self._cache = {}
            self._cache[user_id] = (now + self._ttl, state)
        return state

    async def current(self, user_id: str) -> Optional[LoginClaims]:
        """The login's current state, or ``None`` when it is no login or was switched off. An error
        of the store goes through."""
        now = self._clock()
        cached = self._cached(user_id, now)
        return cached if cached is not None else await self._read(user_id, now)

    async def is_active(self, user_id: str) -> bool:
        """Is ``user_id`` a login that is switched on? An error of the store goes through."""
        return await self.current(user_id) is not None

    async def require_active(self, user_id: str, claims: LoginClaims) -> None:
        """Return when the login is active and ``claims`` (what the TOKEN says) are its current ones.
        Otherwise :class:`AccessRefused`: ``401`` when it is gone, switched off or different, ``503``
        when the store cannot say.

        ``claims`` is required, so that nobody asks «is it active?» alone and lets the old rights of
        a login that lost them through. The row's values are never adopted: a caller runs with what
        its token says or not at all."""
        try:
            now = self._clock()
            cached = self._cached(user_id, now)
            state = cached if cached is not None else await self._read(user_id, now)
            if cached is not None and claims.stale_fields(cached):
                state = await self._read(user_id, now)
        except Exception as exc:  # noqa: BLE001 — a store nobody can read is a refusal
            logger.warning("event=access_unavailable reason=login_store_error error=%s",
                           type(exc).__name__)
            raise tell(self._on_refused, AccessRefused(
                503, "login check unavailable", reason="login_store_error", actor=user_id,
                error=type(exc).__name__)) from None
        if state is None:
            logger.warning("event=access_denied reason=inactive_login")
            raise tell(self._on_refused, AccessRefused(
                401, "login inactive", reason="inactive_login", actor=user_id))
        stale = claims.stale_fields(state)
        if stale:
            logger.warning("event=access_denied reason=claims_stale fields=%s", ",".join(stale))
            raise tell(self._on_refused, AccessRefused(
                401, "login claims stale", reason="claims_stale", actor=user_id, fields=stale))
