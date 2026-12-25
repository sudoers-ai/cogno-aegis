"""
cogno_aegis.principals.grants — who may reach a persona that administers.

Most personas of a deployment are open by default: a caller with no restriction may talk to any of
them, and a list nobody could read restricts nothing. For a persona that administers that is the
wrong way round. A persona of the catalogue marked ``admin_only`` is a class of its own, and a
caller reaches one only when ALL of this holds:

* the persona is written in the caller's own list. «No list» is not «every one»;
* the caller's role is the administrator, exactly. No alias counts;
* what the company has enabled could be READ. A failed read is a refusal.

A catalogue is a mapping ``{persona id: spec}`` with upper-case ids, where ``spec.admin_only`` says
the class. Who may WRITE the mark is :mod:`cogno_aegis.principals.marking`.
"""

from __future__ import annotations

from typing import Any, Callable, Collection, FrozenSet, Mapping, Optional

from cogno_aegis.principals.roles import RoleSet

Catalogue = Optional[Mapping[str, Any]]


def persona_ids(listed: Any) -> FrozenSet[str]:
    """The ids of a list, without the blanks around them, upper-cased. ``None`` is an empty list.
    One string is not a list, and raises ``TypeError``: read letter by letter it would hide what it
    names."""
    if listed is None:
        return frozenset()
    if isinstance(listed, (str, bytes)):
        raise TypeError("a list of persona ids is expected, not one string")
    return frozenset(pid for pid in (_id(one) for one in listed) if pid)


def _id(persona_id: Any) -> str:
    return str(persona_id or "").strip().upper()


def is_admin_class(persona_id: Any, catalogue: Catalogue) -> bool:
    """Is this a persona of the catalogue that administers? One that is not there is not."""
    spec = (catalogue or {}).get(_id(persona_id))
    return spec is not None and bool(getattr(spec, "admin_only", False))


def admin_class_ids(catalogue: Catalogue) -> FrozenSet[str]:
    """Every persona of the catalogue that administers."""
    return frozenset(_id(pid) for pid, spec in (catalogue or {}).items()
                     if getattr(spec, "admin_only", False))


def admin_reach(identity: Any, persona_id: Any, catalogue: Catalogue, *, roles: RoleSet,
                read_ok: bool) -> bool:
    """May THIS identity reach the administering persona ``persona_id``?

    ``read_ok`` is whether what the company has enabled could be read, and only the literal ``True``
    says it could. ``False`` for a persona that does not administer: this grants its own class and
    has no opinion on the others."""
    if read_ok is not True or not is_admin_class(persona_id, catalogue):
        return False
    if not roles.is_admin(getattr(identity, "role", None)):
        return False
    try:
        return _id(persona_id) in persona_ids(getattr(identity, "allowed_personas", None))
    except TypeError:                                 # a list nobody can read marks nothing
        return False


def admin_grants(identity: Any, catalogue: Catalogue, *, roles: RoleSet,
                 read_ok: bool) -> FrozenSet[str]:
    """The administering personas this identity may reach. Usually none."""
    return frozenset(pid for pid in admin_class_ids(catalogue)
                     if admin_reach(identity, pid, catalogue, roles=roles, read_ok=read_ok))


def admin_turn_grants(identity: Any, catalogue: Catalogue, *, roles: RoleSet, read_ok: bool,
                      in_own_scope: Callable[[Any], bool]) -> FrozenSet[str]:
    """The administering personas a TURN of this identity may run: :func:`admin_grants`, and only
    when ``in_own_scope(user_id)`` is ``True``.

    A turn of an ordinary contact is written where the company's administrator reads it, however
    the contact is marked. So a host keeps the turns of these personas in a scope of their own and
    tells it apart by the id. A check that fails, or answers anything but ``True``, grants nothing."""
    try:
        if in_own_scope(getattr(identity, "user_id", "")) is not True:
            return frozenset()
    except Exception:  # noqa: BLE001 — a scope nobody can tell is not theirs
        return frozenset()
    return admin_grants(identity, catalogue, roles=roles, read_ok=read_ok)


def adds_admin_mark(new: Any, current: Any, catalogue: Catalogue, *,
                    declared: Collection[str]) -> FrozenSet[str]:
    """The administering personas that ``new`` has and ``current`` does not. Swap the two for the
    ones an edit removes.

    ``declared`` is every such id the host knows of, and counts besides the catalogue: a caller with
    a narrower catalogue must not turn an administrator's mark into an ordinary one. With neither a
    catalogue nor a declared id nobody could tell, and that is a ``ValueError``."""
    known = persona_ids(declared)
    if catalogue is None and not known:
        raise ValueError("a catalogue or the declared ids are needed to tell what administers")
    return frozenset(pid for pid in persona_ids(new) - persona_ids(current)
                     if pid in known or is_admin_class(pid, catalogue))
