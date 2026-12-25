"""
cogno_aegis.principals.company_status — may this company still be served?

One definition for every reader of the flag that switches a company off. It fails CLOSED: a company
that cannot be confirmed active may be one whose account was closed, and serving it spends somebody
else's money in a conversation nobody is watching. So a store that fails, a configuration nobody can
read and a flag that is not a boolean all mean «switched off».

What the person on the other side is told, if anything, is the host's decision.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any, Optional, Protocol

logger = logging.getLogger(__name__)


class CompanyStore(Protocol):
    """Returns the configuration of a company: an object with ``settings``, a mapping."""

    async def get(self, tenant_id: str) -> Any: ...


def disabled_from_settings(settings: Any, *, flag: str) -> bool:
    """Do these settings describe a company that is switched off? ``flag`` is the key that says so.

    * not a mapping: yes. What cannot be read confirms nothing;
    * no such key: no. It is the state of a company nobody ever switched off;
    * the literal ``False``: no. Any other value: yes."""
    if not isinstance(settings, Mapping):
        return True
    return flag in settings and settings[flag] is not False


async def company_disabled(store: Optional[CompanyStore], tenant_id: str, *, flag: str,
                           serve_without_store: bool = False,
                           serve_blank_id: bool = False) -> bool:
    """``True`` when ``tenant_id`` must not be served now.

    * ``store`` is ``None`` — nobody could tell, so it is switched off. ``serve_without_store=True``
      serves everybody then. Unsafe: a store somebody forgot to pass switches the check off. It is
      for a machine with one company and no configuration to read;
    * a blank ``tenant_id`` names no company, so it is switched off. ``serve_blank_id=True`` asks the
      store about it all the same. Unsafe when the store answers an id it does not know with its
      default configuration.

    A store that fails is logged here, with the class of the failure. A company that was switched
    off is not: it is an expected state, and the caller knows what it dropped."""
    if store is None:
        return serve_without_store is not True
    if serve_blank_id is not True and (not isinstance(tenant_id, str) or not tenant_id.strip()):
        return True
    try:
        config = await store.get(tenant_id)
        return disabled_from_settings(getattr(config, "settings", None), flag=flag)
    except Exception as exc:  # noqa: BLE001 — whatever failed, nothing confirmed it active
        logger.warning("event=company_status_unreadable error=%s", type(exc).__name__)
        return True
