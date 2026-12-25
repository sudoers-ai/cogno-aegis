"""
cogno_aegis.recovery — getting in without the usual key: a one-time code, a reset link.

* ``code_hold`` — a conversation that waits for a code sent to the person's e-mail, with a bounded
  number of tries, and the staff role the proof is worth.
* ``reset`` — the one-use link that gives a login a new password.
* ``stores`` — the key/value store with a TTL that the first two keep their state in.
* ``addresses`` — what an e-mail address proves, and how an address or a name may be shown.

The host injects the store, the mail, the clock, the numbers and every sentence a person reads.
Rules answer codes. Standard library only.
"""

from cogno_aegis.recovery.addresses import (
    PUBLIC_EMAIL_DOMAINS,
    company_domain_matches,
    email_domain,
    is_public_email_domain,
    mask_email,
    name_for_mail,
)
from cogno_aegis.recovery.code_hold import (
    CodeHold,
    CodeHoldRules,
    CodeHoldStore,
    CodeOutcome,
    CodeService,
    answer_code_hold,
    elevated_role,
    hold_purpose,
    make_role_elevation,
    start_code_hold,
)
from cogno_aegis.recovery.errors import CodesNotScopedError, StoreFullError
from cogno_aegis.recovery.reset import (
    PasswordResets,
    ResetAccount,
    mark_matches,
    password_mark,
    password_problem,
)
from cogno_aegis.recovery.stores import KeyValueStore, ProcessMemoryStore, RedisKeyValueStore

__all__ = [
    # code_hold
    "CodeHold", "CodeHoldRules", "CodeHoldStore", "CodeOutcome", "CodeService",
    "answer_code_hold", "elevated_role", "hold_purpose", "make_role_elevation", "start_code_hold",
    # reset
    "PasswordResets", "ResetAccount", "mark_matches", "password_mark", "password_problem",
    # stores
    "KeyValueStore", "ProcessMemoryStore", "RedisKeyValueStore",
    # addresses
    "PUBLIC_EMAIL_DOMAINS", "company_domain_matches", "email_domain", "is_public_email_domain",
    "mask_email", "name_for_mail",
    # errors
    "CodesNotScopedError", "StoreFullError",
]
