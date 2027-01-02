"""
cogno_aegis.recovery — getting in without the usual key: a one-time code, a reset link, an invite.

* ``code_hold`` — a conversation that waits for a code sent to the person's e-mail, with a bounded
  number of tries, and the staff role the proof is worth.
* ``reset`` — the one-use link that gives a login a new password.
* ``invites`` — the invite a new company starts from: its terms, its life, who issues it.
* ``login_guard`` — the brake on guessing one account's password.
* ``stores`` — the key/value store with a TTL that the first two keep their state in.
* ``addresses`` — what an e-mail address proves, and how an address or a name may be shown.

The host injects the store, the mail, the clock, the numbers and every sentence a person reads.
Rules answer codes. Standard library only, but for ``normalized_domain`` and ``checked_domains``,
which need the ``domains`` extra when they are called.
"""

from cogno_aegis.recovery.addresses import (
    PUBLIC_EMAIL_BRANDS,
    PUBLIC_EMAIL_DOMAINS,
    checked_domains,
    company_domain_matches,
    company_domain_problem,
    email_domain,
    is_public_email_domain,
    mask_email,
    name_for_mail,
    normalized_domain,
)
from cogno_aegis.recovery.code_hold import (
    MAX_PLACES,
    CodeHold,
    CodeHoldRules,
    CodeHoldStore,
    CodeOutcome,
    CodeService,
    answer_code_hold,
    elevated_role,
    hold_purpose,
    mail_new_code,
    make_role_elevation,
    start_code_hold,
)
from cogno_aegis.recovery.errors import (
    CodesNotScopedError,
    DomainRefused,
    InviteRefused,
    StoreFullError,
)
from cogno_aegis.recovery.invites import (
    MODE_INVITE,
    MODE_OFF,
    MODE_OPEN,
    STATE_CANCELLED,
    STATE_HELD,
    STATE_NEW,
    STATE_USED,
    InMemoryInviteStore,
    Invite,
    InviteDesk,
    InviteGrammar,
    InvitePlan,
    InvitePolicy,
    InviteStore,
    InviteTerms,
    invite_digest,
    invite_problem,
    mint_invite,
    serves_email,
    signup_mode,
    take_invite,
    terms_problem,
    why_not,
)
from cogno_aegis.recovery.login_guard import LoginFailureGuard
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
    "CodeHold", "CodeHoldRules", "CodeHoldStore", "CodeOutcome", "CodeService", "MAX_PLACES",
    "answer_code_hold", "elevated_role", "hold_purpose", "mail_new_code", "make_role_elevation",
    "start_code_hold",
    # reset
    "PasswordResets", "ResetAccount", "mark_matches", "password_mark", "password_problem",
    # invites
    "InMemoryInviteStore", "Invite", "InviteDesk", "InviteGrammar", "InvitePlan", "InvitePolicy",
    "InviteStore", "InviteTerms", "MODE_INVITE", "MODE_OFF", "MODE_OPEN", "STATE_CANCELLED",
    "STATE_HELD", "STATE_NEW", "STATE_USED", "invite_digest", "invite_problem", "mint_invite",
    "serves_email", "signup_mode", "take_invite", "terms_problem", "why_not",
    # login_guard
    "LoginFailureGuard",
    # stores
    "KeyValueStore", "ProcessMemoryStore", "RedisKeyValueStore",
    # addresses
    "PUBLIC_EMAIL_BRANDS", "PUBLIC_EMAIL_DOMAINS", "checked_domains", "company_domain_matches",
    "company_domain_problem", "email_domain", "is_public_email_domain", "mask_email",
    "name_for_mail", "normalized_domain",
    # errors
    "CodesNotScopedError", "DomainRefused", "InviteRefused", "StoreFullError",
]
