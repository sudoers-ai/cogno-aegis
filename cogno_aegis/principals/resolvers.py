"""
cogno_aegis.principals.resolvers — from a request to a caller and a company.

A request is an opaque mapping the host's transport fills (headers, claims, a channel's payload).
Two questions are asked of it: *who is calling* (an identity with a role) and *for which company*.

**What a request says about its own caller is not believed.** A header is written by whoever sent
it. A host whose gateway authenticated the request, and wrote those fields itself, says so by name
(``trust_request_identity``, ``trust_request_role``, ``trust_request_tenant``), and each one is
armed by the literal ``True`` and nothing else. Without them the caller is anonymous, with the
least role, in the company the resolver was built with.

**The caller and the company have to come from one proof.** An identity carries a role and not the
company it was given in, so pairing the caller of one credential with the company of another makes
somebody an administrator where nobody appointed them. A host that reads both from one request
refuses it when they name different companies, as :class:`ApiKeyTenantResolver` does.

The identity class is the host's: a resolver receives the function that builds one
(:class:`IdentityFactory`). The stores are protocols; :class:`InMemoryIdentityStore` is for tests
and development.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import replace
from typing import (Any, Callable, Collection, Dict, List, Mapping, Optional, Protocol, Tuple,
                    runtime_checkable)

from cogno_aegis.hmac_auth import is_blank_secret
from cogno_aegis.principals.errors import RequestRefused, ReservedIdError
from cogno_aegis.principals.roles import RoleSet

logger = logging.getLogger(__name__)

Request = Mapping[str, Any]


@runtime_checkable
class TenantResolver(Protocol):
    async def resolve(self, request: Request) -> str: ...


@runtime_checkable
class IdentityResolver(Protocol):
    async def resolve(self, request: Request) -> Any: ...


class IdentityFactory(Protocol):
    """Builds the host's identity. Called with every argument, always by name.

    ``allowed_personas`` is the restriction the request carried: an empty one means it carried
    none, and what that allows is the host's rule. ``server_marked`` is ``True`` only for a request
    the server's own code stamped (:class:`ServerMark`)."""

    def __call__(self, *, label: str, role: str, email: str, user_id: str,
                 allowed_personas: Tuple[str, ...], extra: Dict[str, Any],
                 server_marked: bool) -> Any: ...


# ── what only the server can say ─────────────────────────────────────────────────────
class ServerMark:
    """A mark on a request that nothing outside this process can write.

    The value under ``key`` is a private object, and the check is identity. A header, a JSON body or
    a channel's payload carries text, numbers, lists and maps, never this object, so a request that
    arrives with something under ``key`` is not marked, whatever it holds."""

    __slots__ = ("key", "_seal")

    def __init__(self, key: str) -> None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("a mark needs the name of the field it is written in")
        self.key = key
        self._seal = object()

    def __repr__(self) -> str:
        return f"ServerMark({self.key!r})"

    def stamp(self, request: Request) -> Dict[str, Any]:
        """A copy of ``request`` that carries the mark. For the server's own code only."""
        return {**request, self.key: self._seal}

    def on(self, request: Request) -> bool:
        """Does ``request`` carry the mark :meth:`stamp` writes?"""
        return request.get(self.key) is self._seal


def in_reserved_ids(user_id: Any, prefix: str) -> bool:
    """Is ``user_id`` the reserved ``prefix`` or something under it (``prefix:…``)? Case and the
    blanks around it are ignored. For REFUSING an id: being reserved grants nothing."""
    if not isinstance(prefix, str) or not prefix.strip():
        raise ValueError("a reserved prefix cannot be blank")
    base = prefix.strip().lower()
    uid = str(user_id or "").strip().lower()
    return uid == base or uid.startswith(base + ":")


def _text(request: Request, name: str) -> str:
    """The text under ``name``, ``""`` when there is none. A value that is not text is refused."""
    value = request.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise RequestRefused("unreadable_field")
    return value


# ── which company ────────────────────────────────────────────────────────────────────
class StaticTenantResolver:
    """Every request belongs to ``tenant_id``.

    ``trust_request_tenant=True`` lets a request that names a company (``tenant_id``) be served as
    that one. Unsafe unless the server wrote the field: it is how one company reads another."""

    def __init__(self, tenant_id: str, *, trust_request_tenant: bool = False) -> None:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("a company id is required")
        self._tenant_id = tenant_id
        self._trust = trust_request_tenant is True

    async def resolve(self, request: Request) -> str:
        return (_text(request, "tenant_id") if self._trust else "") or self._tenant_id


class ApiKeyTenantResolver:
    """The company an API key belongs to, from ``{key: tenant_id}``. Only the digests are kept.

    * An unknown or missing key raises :class:`RequestRefused` (``unknown_key``).
      ``serve_unknown_keys_as`` names a company that such a request is served as instead. Unsafe:
      whoever has no key, or a revoked one, is then a caller of that company;
    * a request that names, in ``tenant_field``, another company than the one it would be served as
      is refused (``company_mismatch``): whoever wrote the field was not speaking of this one."""

    def __init__(self, by_key: Mapping[str, str], *, key_field: str = "api_key",
                 tenant_field: str = "tenant_id", serve_unknown_keys_as: Optional[str] = None) -> None:
        companies = (*by_key.values(), *(() if serve_unknown_keys_as is None else (serve_unknown_keys_as,)))
        if (any(not isinstance(key, str) or is_blank_secret(key) for key in by_key)
                or any(not isinstance(one, str) or not one.strip() for one in companies)):
            raise ValueError("neither a key nor a company id can be blank")
        self._by_digest = {self._digest(key): tenant for key, tenant in by_key.items()}
        self._key_field = key_field
        self._tenant_field = tenant_field
        self._unknown = serve_unknown_keys_as

    @staticmethod
    def _digest(key: str) -> bytes:
        return hashlib.sha256(key.encode("utf-8", "surrogatepass")).digest()

    async def resolve(self, request: Request) -> str:
        tenant_id = self._by_digest.get(self._digest(_text(request, self._key_field)))
        if tenant_id is None:
            tenant_id = self._unknown
        if tenant_id is None:
            raise RequestRefused("unknown_key")
        if _text(request, self._tenant_field) not in ("", tenant_id):
            raise RequestRefused("company_mismatch")
        return tenant_id


# ── who is calling ───────────────────────────────────────────────────────────────────
class HeaderIdentityResolver:
    """The caller, from the fields of the request.

    Fields read: ``identity_label``, ``identity_role``, ``user_id``, ``email``, ``provider`` and
    ``allowed_personas`` (a list joined with commas).

    * ``trust_request_identity=True`` — a gateway authenticated the caller and wrote those fields.
      Without it the caller is anonymous: no id, no address, the default label.
    * ``trust_request_role=True`` — the same for ``identity_role``, which goes through
      :meth:`RoleSet.coerce`. Without it the role is ``roles.least``. It cannot be armed alone: a
      role belongs to somebody.
    * ``allowed_personas`` is kept in every case, because it is a restriction and dropping it would
      widen what the caller reaches. One that is not text is refused.
    * ``reserved_prefix`` — ids only the server's own code may use. A request that names one without
      ``mark`` raises :class:`ReservedIdError`, trusted or not.
    * ``mark`` — the :class:`ServerMark` of the server's own requests. The identity learns of it
      (``server_marked``); it changes neither the role nor the id.
    * ``extra_of`` — ``(request, server_marked) -> dict``: what else the host keeps in ``extra``.
    """

    def __init__(self, *, identity: IdentityFactory, roles: RoleSet, default_label: str,
                 trust_request_identity: bool = False, trust_request_role: bool = False,
                 mark: Optional[ServerMark] = None, reserved_prefix: Optional[str] = None,
                 extra_of: Optional[Callable[[Request, bool], Mapping[str, Any]]] = None) -> None:
        self._trust_identity = trust_request_identity is True
        self._trust_role = trust_request_role is True
        if self._trust_role and not self._trust_identity:
            raise ValueError("a role cannot be trusted when whose it is is not")
        if reserved_prefix is not None:
            in_reserved_ids("", reserved_prefix)          # a blank one is refused here, once
        self._identity = identity
        self._roles = roles
        self._default_label = default_label
        self._mark = mark
        self._reserved = reserved_prefix
        self._extra_of = extra_of

    async def resolve(self, request: Request) -> Any:
        marked = self._mark is not None and self._mark.on(request)
        user_id = _text(request, "user_id")
        if self._reserved is not None and not marked and in_reserved_ids(user_id, self._reserved):
            logger.warning("event=reserved_id_refused")
            raise ReservedIdError()
        restriction = request.get("allowed_personas", "")
        if not isinstance(restriction, str):
            raise RequestRefused("unreadable_field")
        trusted = self._trust_identity
        provider = _text(request, "provider") if trusted else ""
        extra: Dict[str, Any] = {"provider": provider} if provider else {}
        if self._extra_of is not None:
            extra.update(self._extra_of(request, marked))
        return self._identity(
            label=(_text(request, "identity_label") if trusted else "") or self._default_label,
            role=self._roles.coerce(_text(request, "identity_role") if self._trust_role else None),
            email=_text(request, "email") if trusted else "",
            user_id=user_id if trusted else "",
            allowed_personas=tuple(p for p in restriction.split(",") if p.strip()),
            extra=extra,
            server_marked=marked,
        )


@runtime_checkable
class IdentityStore(Protocol):
    """Who a token belongs to. The role in the row is the one that counts.

    The answer does not say of which company. A host that resolves a caller with it keeps the company
    of the token beside it, and refuses a request whose company came from anywhere else and is
    another one."""

    async def get_by_token(self, token: str) -> Optional[Any]: ...


# ── the people of a company ──────────────────────────────────────────────────────────
#: Why a patch of ``extra`` must not touch a row (:func:`patch_refusal`).
PATCH_NO_USER_ID = "no_user_id"
PATCH_NO_KEYS = "no_keys"


def patch_refusal(user_id: Any, patch: Optional[Mapping[str, Any]]) -> str:
    """Why this patch must not run, ``""`` when it may. Two different facts: ``no_keys`` is a caller
    with nothing to write, ``no_user_id`` one that lost whom it was writing to, and is a defect.
    Every implementation of :meth:`IdentityDirectory.patch_extra` asks this, so that a double does
    not accept what the real store refuses."""
    if not user_id or not str(user_id).strip():
        return PATCH_NO_USER_ID
    return "" if patch else PATCH_NO_KEYS


@runtime_checkable
class IdentityDirectory(Protocol):
    """The identities of a company, for whoever manages them. Apart from :class:`IdentityStore`, so
    that what authenticates depends on one lookup only."""

    async def get(self, tenant_id: str, user_id: str) -> Optional[Any]: ...
    async def list_identities(self, tenant_id: str) -> List[Any]: ...
    async def upsert(self, tenant_id: str, identity: Any, *, token: str = "") -> None: ...
    async def delete(self, tenant_id: str, user_id: str) -> bool: ...

    async def patch_extra(self, tenant_id: str, user_id: str, patch: Mapping[str, Any]) -> bool:
        """Merge ``patch`` into the row's ``extra``, key by key, and say whether a row existed. It
        never creates one. ``False`` is «nothing was written», and :func:`patch_refusal` says which
        of the reasons it was when no store was asked."""
        ...


class InMemoryIdentityStore:
    """An :class:`IdentityStore` and an :class:`IdentityDirectory` in memory, for tests and
    development. Identities are dataclasses with ``user_id``, ``role`` and ``extra``.

    * ``kept_keys`` — keys of ``extra`` that an ``upsert`` which does not bring them keeps;
    * a token opens one identity: a new one replaces the old, which stops opening anything, and one
      that another row holds is refused (``ValueError``). ``loose_tokens=True`` lets a replaced
      token go on working, with the identity it had, and a second row take a token over. Unsafe;
    * a blank company or user id is nobody's: it is never written (``ValueError``), found or
      deleted. ``allow_blank_ids=True`` accepts it as an id like any other. Unsafe: everybody
      without an id is then the same person."""

    def __init__(self, by_token: Optional[Mapping[str, Any]] = None, *,
                 kept_keys: Collection[str] = (), loose_tokens: bool = False,
                 allow_blank_ids: bool = False) -> None:
        self._by_token: Dict[str, Any] = {}
        self._rows: Dict[Tuple[str, str], Tuple[Any, str]] = {}
        self._holder: Dict[str, Tuple[str, str]] = {}      # which row holds a token
        self._kept = tuple(kept_keys)
        self._loose = loose_tokens is True
        self._allow_blank = allow_blank_ids is True
        for token, identity in (by_token or {}).items():
            self.add(token, identity)

    def _named(self, tenant_id: str, user_id: str) -> bool:
        return self._allow_blank or bool(str(tenant_id or "").strip() and str(user_id or "").strip())

    def add(self, token: str, identity: Any) -> None:
        """Make ``token`` open ``identity`` without writing a row."""
        if not isinstance(token, str) or is_blank_secret(token):
            raise ValueError("a token cannot be blank")
        self._by_token[token] = identity

    async def get_by_token(self, token: str) -> Optional[Any]:
        return self._by_token.get(token)

    async def get(self, tenant_id: str, user_id: str) -> Optional[Any]:
        row = self._rows.get((tenant_id, user_id)) if self._named(tenant_id, user_id) else None
        return row[0] if row is not None else None

    async def list_identities(self, tenant_id: str) -> List[Any]:
        return [identity for (tenant, _), (identity, _) in self._rows.items() if tenant == tenant_id]

    async def patch_extra(self, tenant_id: str, user_id: str, patch: Mapping[str, Any]) -> bool:
        reason = patch_refusal(user_id, patch)
        if reason:
            if reason == PATCH_NO_USER_ID:
                logger.warning("event=identity_patch_refused reason=%s", reason)
            return False
        row = self._rows.get((tenant_id, user_id))
        if row is None:
            return False
        identity, token = row
        updated = replace(identity, extra={**(identity.extra or {}), **patch})
        self._rows[(tenant_id, user_id)] = (updated, token)
        if token:
            self._by_token[token] = updated
        return True

    async def upsert(self, tenant_id: str, identity: Any, *, token: str = "") -> None:
        """Write the row. An empty ``token`` keeps the one there is: an edit that says nothing of the
        credential must not drop it. One that is only blanks (:func:`cogno_aegis.is_blank_secret`) is a
        ``ValueError``."""
        if not self._named(tenant_id, identity.user_id):
            raise ValueError("an identity needs its company and its id")
        if token and is_blank_secret(token):
            raise ValueError("a token cannot be blank")
        key = (tenant_id, identity.user_id)
        if token and not self._loose and self._holder.get(token, key) != key:
            raise ValueError("this token belongs to another identity")
        existing = self._rows.get(key)
        if existing is not None:
            before, held = existing
            if token and held and token != held and not self._loose:
                self._forget(held)
            token = token or held
            brought, stored = identity.extra or {}, before.extra or {}
            kept = {k: stored[k] for k in self._kept if k in stored and k not in brought}
            if kept:
                identity = replace(identity, extra={**brought, **kept})
        self._rows[key] = (identity, token)
        if token:
            self._by_token[token] = identity
            self._holder[token] = key

    async def delete(self, tenant_id: str, user_id: str) -> bool:
        row = self._rows.pop((tenant_id, user_id), None)
        if row is not None and row[1]:
            self._forget(row[1])
        return row is not None

    def _forget(self, token: str) -> None:
        self._by_token.pop(token, None)
        self._holder.pop(token, None)
