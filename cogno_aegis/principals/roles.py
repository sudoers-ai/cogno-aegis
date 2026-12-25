"""
cogno_aegis.principals.roles — what a role name means, in one place.

The names are the host's: a :class:`RoleSet` receives them, and every other module of this package
receives the :class:`RoleSet` (the ``roles`` argument). What the library fixes is the direction of
every doubt:

* a role that is missing, blank, unreadable or not in the set is the LEAST privileged one;
* there is one normalisation (:meth:`RoleSet.normalize`: blanks around the name are dropped and it
  is upper-cased) and after it the comparison is exact;
* an alias says how a role is read in content keyed by role. It never raises the least role and it
  never makes anybody an administrator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, FrozenSet, List, Mapping, Optional, Tuple


def fold_role(role: Any, *, fold_unicode_case: bool = False) -> str:
    """``role`` without the blanks around it, upper-cased; ``""`` when it is not a role name.

    Upper-casing can turn a letter into a different, plain one: the dotless ``ı`` becomes ``I`` and
    the long ``ſ`` becomes ``S``, so a name nobody declared would read as one that is. A name that
    does not survive the round trip is malformed and gives ``""``. ``fold_unicode_case=True`` lets
    it through; it is unsafe wherever the text may come from outside."""
    if not isinstance(role, str):
        return ""
    text = role.strip()
    name = text.upper()
    if fold_unicode_case is not True and name.lower() != text.lower():
        return ""
    return name


@dataclass(frozen=True, eq=False)
class RoleSet:
    """The closed set of roles of a deployment.

    * ``names`` — every role a caller can carry, already normalised;
    * ``least`` — the role of whoever could not be identified;
    * ``admin`` — the one role that administers;
    * ``aliases`` — ``{role: role}``: the first is read as the second in content keyed by role, and
      a role read as ``admin`` has oversight;
    * ``fold_unicode_case`` — see :func:`fold_role`. Unsafe, and armed by the literal ``True`` alone.

    A name that is not in the set is never somebody who works here (:meth:`is_staff`), and no option
    says otherwise. Where that is the lenient side, ask :meth:`is_declared_least`.
    """

    names: Tuple[str, ...]
    least: str
    admin: str
    aliases: Mapping[str, str] = field(default_factory=dict)
    fold_unicode_case: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.names, (str, bytes)):
            raise TypeError("names must be a list of roles, not one string")
        names = tuple(self.names)
        if any(not fold_role(n) or fold_role(n) != n for n in names) or len(set(names)) != len(names):
            raise ValueError("every role must be a distinct, non-blank, upper-case name")
        if self.least not in names or self.admin not in names or self.least == self.admin:
            raise ValueError("least and admin must be two different roles of names")
        aliases = dict(self.aliases)
        for alias, target in aliases.items():
            if alias not in names or target not in names or target in aliases:
                raise ValueError("an alias must lead from one role of names to another, in one step")
            if alias in (self.least, self.admin):
                raise ValueError("neither the least role nor the administrator can be an alias")
        object.__setattr__(self, "names", names)
        object.__setattr__(self, "aliases", MappingProxyType(aliases))

    # ── reading a name ───────────────────────────────────────────────────────────────
    def normalize(self, role: Optional[str]) -> str:
        """Any value → a role token. Missing, blank or malformed → ``least``.

        Normalisation ONLY: a name that is not in the set comes back upper-cased, not replaced.
        It is for looking something up by name; whoever grants something uses :meth:`coerce`."""
        return fold_role(role, fold_unicode_case=self.fold_unicode_case) or self.least

    def coerce(self, role: Optional[str]) -> str:
        """:meth:`normalize`, and a name that is not in the set is ``least``."""
        name = self.normalize(role)
        return name if name in self.names else self.least

    def canonical(self, role: Optional[str]) -> str:
        """:meth:`normalize`, then the alias: the key content keyed by role is found under. It
        grants nothing, and like :meth:`normalize` it does not replace an unknown name."""
        name = self.normalize(role)
        return self.aliases.get(name, name)

    @property
    def canonical_names(self) -> Tuple[str, ...]:
        """The names that are not an alias of another, in the order of ``names``."""
        return tuple(name for name in self.names if name not in self.aliases)

    # ── what a role is ───────────────────────────────────────────────────────────────
    @property
    def staff(self) -> Tuple[str, ...]:
        """Every role but the least one."""
        return tuple(name for name in self.names if name != self.least)

    @property
    def oversight(self) -> FrozenSet[str]:
        """``admin`` and every role that is read as it."""
        return frozenset({self.admin} | {a for a, to in self.aliases.items() if to == self.admin})

    def is_least(self, role: Optional[str]) -> bool:
        """Is this the least privileged role? So is whatever cannot be read, and a name that is not
        in the set."""
        return self.coerce(role) == self.least

    def is_declared_least(self, role: Optional[str]) -> bool:
        """Is this the least role by its own name, or no role at all (missing or blank)? A name that
        is not in the set, or that nobody can read, answers NO here.

        For the question where being the least OPENS something, or lifts a protection: a visitor may
        be moved, renamed or replaced where a colleague may not, and an unknown name could be either.
        To ask what somebody may do, use :meth:`is_least`."""
        if role is None or (isinstance(role, str) and not role.strip()):
            return True
        return fold_role(role, fold_unicode_case=self.fold_unicode_case) == self.least

    def is_staff(self, role: Optional[str]) -> bool:
        """The complement of :meth:`is_least`, so nobody has to spell the negation."""
        return not self.is_least(role)

    def has_oversight(self, role: Optional[str]) -> bool:
        """Is this ``admin`` or a role read as it? The question for whose work one may see."""
        return self.normalize(role) in self.oversight

    def is_admin(self, role: Optional[str]) -> bool:
        """Is this ``admin``, exactly? No alias answers yes: the question for what administers."""
        return self.normalize(role) == self.admin

    # ── content keyed by role ────────────────────────────────────────────────────────
    def key_candidates(self, role: Optional[str], *, default_key: str) -> Tuple[str, ...]:
        """The keys to try, in order, in a mapping somebody wrote by role: the name as written, the
        role it is an alias of, the name in lower case, then ``default_key`` (the entry for
        everybody).

        ``least`` comes last ONLY for a reader whose role is not in the set. For the others it is
        absent, so what was written for the least role is not read out to the staff. A
        ``default_key`` that is itself a role of the staff is refused: everybody would read it."""
        if not isinstance(default_key, str) or not default_key.strip() or default_key in self.staff:
            raise ValueError("default_key must be a name that is not a role of the staff")
        written = fold_role(role, fold_unicode_case=self.fold_unicode_case)
        ordered: List[str] = [written]
        if written and role is not None:
            ordered += [self.canonical(written), role.strip().lower()]
        ordered.append(default_key)
        if not written or self.canonical(written) not in self.canonical_names:
            ordered.append(self.least)
        return tuple(dict.fromkeys(ordered))


@dataclass(frozen=True, eq=False)
class LoginRoles:
    """The roles of the people who sign in to administer, which are a set of their own: ``admin``
    manages one company and the names of ``platform`` manage every one.

    A claim is written by the server that minted the token, never typed, so nothing is trimmed: a
    name with a blank around it is not the name."""

    admin: str
    platform: FrozenSet[str]
    fold_unicode_case: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.platform, (str, bytes)):
            raise TypeError("platform must be a set of roles, not one string")
        platform = frozenset(self.platform)
        if any(not fold_role(n) or fold_role(n) != n for n in (self.admin, *platform)):
            raise ValueError("every role must be a non-blank, upper-case name")
        if self.admin in platform:
            raise ValueError("the administrator of one company cannot be a platform role")
        object.__setattr__(self, "platform", platform)

    def _name(self, role: Any) -> str:
        if not isinstance(role, str) or role != role.strip():
            return ""
        return fold_role(role, fold_unicode_case=self.fold_unicode_case)

    def is_platform(self, role: Optional[str]) -> bool:
        """Does this role manage every company?"""
        return self._name(role) in self.platform

    def is_tenant_admin(self, principal: Any, tenant_id: Optional[str]) -> bool:
        """May ``principal`` manage ``tenant_id``? Yes for the platform (its flag, or its role), and
        for ``admin`` in its own company. No for every other role, for a principal that carries no
        role, and whenever no company is named."""
        role = self._name(getattr(principal, "role", None))
        if getattr(principal, "is_global_admin", False) is True or role in self.platform:
            return True
        return (role == self.admin and isinstance(tenant_id, str) and bool(tenant_id.strip())
                and getattr(principal, "tenant_id", None) == tenant_id)
