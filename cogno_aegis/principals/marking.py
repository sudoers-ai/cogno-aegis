"""
cogno_aegis.principals.marking — who may give or take a role or a persona.

The doors that write an identity (create it, edit it, switch it off, delete it) ask
:func:`check_marking_authority` FIRST, before anything that reads a store. It needs none: only the
principal and the two states of the identity. So a store that is down can never turn a refusal into
a write.

The rules are the host's, in its own words: a list of :class:`MarkingRule`. What they usually ask is
here (:class:`AdminMarks`). To add one:

* ``name`` — a short snake_case word. It is what the log and the refusal carry, so it is never a
  value of the request;
* ``applies(before, after)`` — is this write the rule's business? ``before`` is the stored identity
  (``None`` when it is created) and ``after`` the one to store. Ask about what CHANGES when the rule
  is about adding something: a rule about the whole stored list locks an identity out of every other
  edit. Only the literal ``False`` says no;
* ``allowed(principal, tenant_id)`` — may this principal? Only the literal ``True`` says yes. The
  principal may be ``None``, and that must be a no;
* ``refusal`` — the sentence the caller reads. It never quotes the request;
* ``on_removal`` — ``True`` for a rule about deleting or switching off ``before``. Such a rule sees
  only removals (``after`` is ``None``), and the others never see one.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Collection, Optional, Sequence

from cogno_aegis.principals.errors import AccessRefused
from cogno_aegis.principals.grants import adds_admin_mark, persona_ids
from cogno_aegis.principals.login import RefusalHook, tell
from cogno_aegis.principals.roles import RoleSet

logger = logging.getLogger(__name__)

_RULE_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")


@dataclass(frozen=True)
class MarkingRule:
    """One rule. See the module docstring for each field."""

    name: str
    applies: Callable[[Any, Any], bool]
    allowed: Callable[[Any, str], bool]
    refusal: str
    on_removal: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _RULE_NAME.fullmatch(self.name):
            raise ValueError("a rule's name must be a short snake_case word")
        if not isinstance(self.on_removal, bool):
            raise TypeError("on_removal must be True or False")


class MarkingRefused(AccessRefused):
    """A ``403`` from a rule. ``rule`` is its name, ``detail`` its sentence."""

    def __init__(self, rule: str, detail: str, *, principal: Any = None, error: str = "") -> None:
        super().__init__(403, detail, reason="marking_refused", scope="marking", error=error,
                         principal=principal)
        self.rule = rule


def is_global_admin(principal: Any, tenant_id: str = "") -> bool:
    """``allowed`` for what only the platform's administrator may do. Nobody (``None``) is not one."""
    return getattr(principal, "is_global_admin", False) is True


@dataclass(frozen=True, eq=False)
class AdminMarks:
    """What the rules about administrators ask, as the ``applies`` of a :class:`MarkingRule`.

    ``roles`` are the host's. ``admin_ids`` returns the ids of the personas that administer
    (:func:`~cogno_aegis.principals.grants.admin_class_ids` of the host's whole catalogue). It is
    called at each question, and an empty answer is refused: with no id nobody could tell what is
    being given."""

    roles: RoleSet
    admin_ids: Callable[[], Collection[str]]

    def _adds(self, new: Any, old: Any) -> bool:
        return bool(adds_admin_mark(new, old, None, declared=self.admin_ids()))

    def touches_admin_role(self, before: Any, after: Any) -> bool:
        """The write makes somebody an administrator, or edits somebody who is one."""
        return self.roles.is_admin(after.role) or (
            before is not None and self.roles.is_admin(before.role))

    def changes_admin_mark(self, before: Any, after: Any) -> bool:
        """The write adds or removes an administering persona. Sending back the stored list changes
        nothing, so the rest of the identity stays open to whoever may edit it."""
        old = before.allowed_personas if before is not None else ()
        return self._adds(after.allowed_personas, old) or self._adds(old, after.allowed_personas)

    def changes_marked_role(self, before: Any, after: Any) -> bool:
        """The write changes the ROLE of an identity that has, or will have, an administering
        persona. The role is half of what reaches it, so whoever could take it away and give it back
        would be switching the persona off and on."""
        if before is None or self.roles.normalize(before.role) == self.roles.normalize(after.role):
            return False
        return self._adds(before.allowed_personas, ()) or self._adds(after.allowed_personas, ())

    def changes_marked_personas(self, before: Any, after: Any) -> bool:
        """The write changes the LIST of an identity that has, or will have, an administering
        persona: where only an identity marked with it alone reaches it, adding another one switches
        it off. Another order of the same list is not a change."""
        if before is None or persona_ids(before.allowed_personas) == persona_ids(after.allowed_personas):
            return False
        return self._adds(before.allowed_personas, ()) or self._adds(after.allowed_personas, ())

    def is_platform_subject(self, subject: Any) -> bool:
        """Is this the platform's own: the login of a global administrator, or an identity marked
        with an administering persona? ``None`` is not. A flag that is there and is not the literal
        ``False`` counts as one: here the doubt protects."""
        if subject is None:
            return False
        flag = getattr(subject, "is_global_admin", None)
        if flag is not None and flag is not False:
            return True
        return self._adds(getattr(subject, "allowed_personas", None), ())

    def removes_platform_subject(self, before: Any, after: Any) -> bool:
        """The write deletes or switches off :meth:`is_platform_subject`. For an ``on_removal`` rule."""
        return after is None and self.is_platform_subject(before)


def check_marking_authority(principal: Any, before: Any, after: Any, *, tenant_id: str,
                            rules: Sequence[MarkingRule], allow_without_rules: bool = False,
                            on_refused: Optional[RefusalHook] = None) -> None:
    """Return when every rule that applies allows the write, and raise :class:`MarkingRefused` at the
    first that does not.

    ``after=None`` is a REMOVAL: ``before`` is the identity, or the login, being deleted or switched
    off, and only the ``on_removal`` rules are asked.

    * A rule that fails refuses: nobody could tell.
    * With no rule for this kind of write nobody would have been asked, so it is refused (rule
      ``no_rules``). ``allow_without_rules=True`` lets it through. Unsafe: a list that came out empty
      then authorises everything.
    """
    removal = after is None
    asked = [rule for rule in rules if rule.on_removal is removal]
    if not asked and allow_without_rules is not True:
        raise _refused("no_rules", "forbidden: no rule covers this change", principal, on_refused)
    for rule in asked:
        error = ""
        try:
            if rule.applies(before, after) is False or rule.allowed(principal, tenant_id) is True:
                continue
        except Exception as exc:  # noqa: BLE001 — a rule that cannot answer has not allowed it
            error = type(exc).__name__
        raise _refused(rule.name, rule.refusal, principal, on_refused, error)


def _refused(rule: str, detail: str, principal: Any, hook: Optional[RefusalHook],
             error: str = "") -> AccessRefused:
    logger.warning("event=marking_refused rule=%s error=%s", rule, error or "none")
    return tell(hook, MarkingRefused(rule, detail, principal=principal, error=error))
