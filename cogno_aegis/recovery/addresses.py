"""
cogno_aegis.recovery.addresses — what an e-mail address and a name may prove, and how they may
be shown.

A matching domain says «this person works here» only when the domain is the company's own, so an
address of a consumer mail provider never matches, not even itself. And the domain read here has
to be the one the message will be delivered to: text that holds two addresses, or a domain two
programs may read in two ways, has no domain.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Collection

#: Consumer mail providers: a mailbox in one of them belongs to anybody. Pass your own collection
#: (``PUBLIC_EMAIL_DOMAINS | {...}``) to add the ones of your market.
PUBLIC_EMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "hotmail.com", "hotmail.com.br", "outlook.com", "outlook.com.br",
    "live.com", "msn.com", "yahoo.com", "yahoo.com.br", "ymail.com", "icloud.com", "me.com",
    "aol.com", "proton.me", "protonmail.com", "gmx.com", "zoho.com", "yandex.com", "mail.com",
    "bol.com.br", "uol.com.br", "terra.com.br", "ig.com.br", "globo.com",
})

_LOCAL = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                   ".!#$%&'*+-/=?^_`{|}~")
_LABEL = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_MAX_ADDRESS = 254

#: What a mail program turns into a link: the marks of an address, and a full stop with a letter
#: glued to it (the full-width and ideographic ones a browser reads as the same).
_LINK_MARKS = re.compile(r"[/\\@:]|[.\u3002\uff0e\uff61](?=\S)")


def email_domain(address: Any) -> str:
    """The domain of ``address`` in lower case, or ``""`` when it is not ONE plain address: a
    second ``@``, a comma, white space, brackets, an empty label or a character outside ASCII (an
    international domain is accepted in its ``xn--`` form)."""
    # ASCII first: lower case turns a few letters of other scripts into ASCII ones.
    if not isinstance(address, str) or len(address) > _MAX_ADDRESS or not address.isascii():
        return ""
    local, _, domain = address.partition("@")
    domain = domain.lower()
    labels = domain.split(".")
    if not local or not _LOCAL.issuperset(local) or len(labels) < 2:
        return ""
    for label in labels:
        if not label or not _LABEL.issuperset(label) or label[0] == "-" or label[-1] == "-":
            return ""
    return domain


def is_public_email_domain(domain: str,
                           public_domains: Collection[str] = PUBLIC_EMAIL_DOMAINS) -> bool:
    """Is ``domain`` a consumer mail provider's?"""
    return domain.strip().lower() in public_domains


def company_domain_matches(email: str, company_email: str, *,
                           domain_of: Callable[[str], str] = email_domain,
                           public_domains: Collection[str] = PUBLIC_EMAIL_DOMAINS) -> bool:
    """Is ``email`` in the domain of ``company_email``, and is that domain the company's own?

    ``domain_of`` reads the domain. The default reads one plain address and nothing else; a looser
    reader is unsafe when the text can hold two addresses, because the domain compared may not be
    the mailbox the code is delivered to."""
    domain = domain_of(email)
    if not domain or is_public_email_domain(domain, public_domains):
        return False
    return domain == domain_of(company_email)


def mask_email(email: str) -> str:
    """``j***@example.com``: enough for its owner to recognise it."""
    name, _, domain = str(email).partition("@")
    return f"{name[:1]}***@{domain}"


def name_for_mail(name: str, *, name_form: Callable[[str], str]) -> str:
    """A name typed by one person as a mail to ANOTHER may carry it: no mail program can turn a
    part of it into a link («acme.example/x» reads «acme example x»). ``""`` when nothing of it is
    left to show, and then the mail has no name to give.

    ``name_form`` is the host's rule for a name inside a sentence: one line, a maximum length, no
    second sentence after it."""
    shown = " ".join(_LINK_MARKS.sub(" ", name_form(name)).split())
    return shown if any(ch.isalnum() for ch in shown) else ""


__all__ = ["PUBLIC_EMAIL_DOMAINS", "company_domain_matches", "email_domain",
           "is_public_email_domain", "mask_email", "name_for_mail"]
