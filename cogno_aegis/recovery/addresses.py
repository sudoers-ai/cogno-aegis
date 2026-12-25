"""
cogno_aegis.recovery.addresses — what an e-mail address and a name may prove, and how they may
be shown.

A matching domain says «this person works here» only when the domain is the company's own, and
only the company knows that: it DECLARES its domains, and nothing here works one out from the
company's address, which may be a mailbox anybody can have. A known consumer mail provider cannot
be declared. And the domain read here has to be the one the message will be delivered to: text that
holds two addresses, or a domain two programs may read in two ways, has no domain.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Collection, Optional

#: Consumer mail providers, where a mailbox belongs to anybody: domains no company may declare. It
#: refuses and never approves: a domain missing here is not thereby a company's. Pass your own
#: collection (``PUBLIC_EMAIL_DOMAINS | {...}``) to refuse the ones of your market too.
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


def company_domain_problem(domain: Any,
                           public_domains: Collection[str] = PUBLIC_EMAIL_DOMAINS
                           ) -> Optional[str]:
    """Why a company cannot declare ``domain`` as its own (``not_a_domain`` | ``public_provider``),
    or ``None``. Ask it when the company declares one. ``None`` does not prove that the domain
    is the company's: who may declare one, and on what proof, is the host's to decide."""
    if not isinstance(domain, str) or not (plain := email_domain(f"x@{domain}")):
        return "not_a_domain"
    return "public_provider" if is_public_email_domain(plain, public_domains) else None


def company_domain_matches(email: str, company_domains: Optional[Collection[str]], *,
                           domain_of: Callable[[str], str] = email_domain,
                           public_domains: Collection[str] = PUBLIC_EMAIL_DOMAINS) -> bool:
    """Is ``email`` in one of the domains the company declared as its own? With none declared the
    answer is no, whoever asks, and a declared one with a ``company_domain_problem`` counts for
    nothing. A domain says nothing of the ones under it.

    ``domain_of`` reads the domain of ``email``. The default reads one plain address and nothing
    else; a looser reader is unsafe when the text can hold two addresses, because the domain
    compared may not be the mailbox the code is delivered to."""
    if isinstance(company_domains, str):
        raise ValueError("company_domains must be a collection of texts")
    domain = domain_of(email)
    return any(domain == own.lower() for own in company_domains or ()
               if company_domain_problem(own, public_domains) is None)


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


__all__ = ["PUBLIC_EMAIL_DOMAINS", "company_domain_matches", "company_domain_problem",
           "email_domain", "is_public_email_domain", "mask_email", "name_for_mail"]
