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
from typing import Any, Callable, Collection, Iterable, Optional

from cogno_aegis.errors import MissingExtraError
from cogno_aegis.recovery.errors import DomainRefused

#: Consumer mail providers, where a mailbox belongs to anybody: domains no company may declare. It
#: refuses and never approves: a domain missing here is not thereby a company's. Pass your own
#: collection (``PUBLIC_EMAIL_DOMAINS | {...}``) to refuse the ones of your market too. Ask
#: :func:`is_public_email_domain` and not this set, which does not repeat every country of
#: :data:`PUBLIC_EMAIL_BRANDS`.
PUBLIC_EMAIL_DOMAINS = frozenset({
    # the largest, at their first address
    "gmail.com", "googlemail.com", "hotmail.com", "hotmail.com.br", "outlook.com", "outlook.com.br",
    "live.com", "yahoo.com", "yahoo.com.br", "ymail.com", "icloud.com", "aol.com", "proton.me",
    "protonmail.com", "gmx.com", "zoho.com", "yandex.com",
    # Brazil and Portugal
    "bol.com.br", "uol.com.br", "terra.com.br", "ig.com.br", "globo.com", "globomail.com",
    "r7.com", "oi.com.br", "zipmail.com.br", "superig.com.br", "ibest.com.br", "pop.com.br",
    "click21.com.br", "brturbo.com.br", "veloxmail.com.br", "sapo.pt", "clix.pt", "netcabo.pt",
    "iol.pt", "portugalmail.pt", "mail.telepac.pt",
    # everywhere
    "me.com", "mac.com", "mail.com", "email.com", "msn.com", "pm.me", "tuta.io", "tuta.com",
    "tutamail.com", "hey.com", "duck.com", "privaterelay.appleid.com", "inbox.com", "usa.com",
    "myyahoo.com", "passport.com", "hushmail.com", "mailfence.com", "runbox.com", "riseup.net",
    "disroot.org", "startmail.com", "posteo.de", "mailbox.org", "zohomail.com", "simplelogin.com",
    # the Americas
    "comcast.net", "verizon.net", "att.net", "sbcglobal.net", "bellsouth.net", "cox.net",
    "charter.net", "earthlink.net", "juno.com", "netzero.net", "shaw.ca", "rogers.com",
    "sympatico.ca", "videotron.ca", "telmex.net.mx", "prodigy.net.mx", "fibertel.com.ar",
    "arnet.com.ar", "ciudad.com.ar", "vtr.net",
    # Europe
    "web.de", "t-online.de", "freenet.de", "arcor.de", "orange.fr", "wanadoo.fr", "free.fr",
    "laposte.net", "sfr.fr", "neuf.fr", "bbox.fr", "numericable.fr", "libero.it", "virgilio.it",
    "tiscali.it", "alice.it", "tin.it", "telefonica.net", "terra.es", "ono.com", "btinternet.com",
    "ntlworld.com", "sky.com", "talktalk.net", "virginmedia.com", "blueyonder.co.uk", "bluewin.ch",
    "telenet.be", "skynet.be", "ziggo.nl", "kpnmail.nl", "home.nl", "seznam.cz", "centrum.cz",
    "wp.pl", "o2.pl", "interia.pl", "onet.pl", "op.pl", "abv.bg", "ukr.net", "mail.ru", "bk.ru",
    "list.ru", "inbox.ru", "internet.ru", "rambler.ru", "ya.ru", "inbox.lv",
    # Asia and Oceania
    "qq.com", "foxmail.com", "163.com", "126.com", "yeah.net", "sina.com", "sina.cn", "sohu.com",
    "naver.com", "hanmail.net", "daum.net", "nate.com", "rediffmail.com", "sify.com",
    "docomo.ne.jp", "ezweb.ne.jp", "softbank.ne.jp", "bigpond.com", "optusnet.com.au", "xtra.co.nz",
    # made to be thrown away
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "yopmail.com", "temp-mail.org",
    "trashmail.com", "sharklasers.com",
})

#: The providers that open one domain per country: under any ending of one part (``hotmail.es``) or
#: of two (``yahoo.co.uk``, ``live.com.pt``) a mailbox there is anybody's.
PUBLIC_EMAIL_BRANDS = frozenset({
    "gmail", "googlemail", "hotmail", "outlook", "live", "windowslive", "yahoo", "ymail",
    "rocketmail", "aol", "aim", "icloud", "gmx", "yandex", "zoho", "proton", "protonmail",
    "tutanota", "fastmail",
})
#: The first half of an ending of two (``co.uk``, ``com.br``); the second is a country's two letters.
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "edu", "ne", "or", "ac"})

_LOCAL = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                   ".!#$%&'*+-/=?^_`{|}~")
_LABEL = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_MAX_ADDRESS = 254
#: The longest name the DNS holds, and the longest part of one between two dots.
_MAX_DOMAIN, _MAX_LABEL = 253, 63

#: What a mail program turns into a link: the marks of an address, and a full stop with a letter
#: glued to it (the full-width and ideographic ones a browser reads as the same).
_LINK_MARKS = re.compile(r"[/\\@:]|[.\u3002\uff0e\uff61](?=\S)")


def email_domain(address: Any) -> str:
    """The domain of ``address`` in lower case, or ``""`` when it is not ONE plain address: a
    second ``@``, a comma, white space, brackets, a label that is empty or longer than 63 characters,
    or a character outside ASCII (an international domain is accepted in its ``xn--`` form)."""
    # ASCII first: lower case turns a few letters of other scripts into ASCII ones.
    if not isinstance(address, str) or len(address) > _MAX_ADDRESS or not address.isascii():
        return ""
    local, _, domain = address.partition("@")
    domain = domain.lower()
    labels = domain.split(".")
    if not local or not _LOCAL.issuperset(local) or len(labels) < 2:
        return ""
    for label in labels:
        if (not label or len(label) > _MAX_LABEL or not _LABEL.issuperset(label)
                or label[0] == "-" or label[-1] == "-"):
            return ""
    return domain


def is_public_email_domain(domain: str,
                           public_domains: Collection[str] = PUBLIC_EMAIL_DOMAINS) -> bool:
    """Is ``domain`` a consumer mail provider's: one of ``public_domains``, or a name of
    :data:`PUBLIC_EMAIL_BRANDS` under an ending of one part or of two? A collection of your own takes
    the place of the domains; the brands are read whatever it holds. Give it a domain as
    :func:`email_domain` or :func:`normalized_domain` answers it. A no says nothing of whose it is."""
    plain = domain.strip().lower().rstrip(".")
    if plain in public_domains:
        return True
    brand, _, ending = plain.partition(".")
    parts = ending.split(".")
    return brand in PUBLIC_EMAIL_BRANDS and (
        len(parts) == 1 or len(parts) == 2 and parts[0] in _SECOND_LEVEL and len(parts[1]) == 2)


def company_domain_problem(domain: Any,
                           public_domains: Collection[str] = PUBLIC_EMAIL_DOMAINS
                           ) -> Optional[str]:
    """Why a company cannot declare ``domain`` as its own (``not_a_domain`` | ``public_provider``),
    or ``None``. Ask it when the company declares one. ``None`` does not prove that the domain
    is the company's: who may declare one, and on what proof, is the host's to decide."""
    if not isinstance(domain, str) or not (plain := email_domain(f"x@{domain}")):
        return "not_a_domain"
    return "public_provider" if is_public_email_domain(plain, public_domains) else None


def normalized_domain(text: Any) -> str:
    """``text`` as a domain is stored and compared: in lower case, in its ``xn--`` form, without the
    ``@`` somebody wrote before it. ``""`` when it is not one: an address, a site, a number of the
    network, or anything :func:`email_domain` would never answer.

    It needs the ``domains`` extra (the ``idna`` package) and raises ``MissingExtraError`` without it."""
    if not isinstance(text, str) or len(text) > _MAX_DOMAIN:
        return ""
    try:
        import idna
    except ImportError as exc:
        raise MissingExtraError("domains", "idna") from exc
    try:
        plain = idna.encode(text.strip().removeprefix("@"), uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return ""
    if email_domain("a@" + plain) != plain or plain.rpartition(".")[2].isdigit():
        return ""
    return plain


def checked_domains(texts: Iterable[Any], *, of_others: Iterable[str], most: int,
                    public_domains: Collection[str] = PUBLIC_EMAIL_DOMAINS) -> list[str]:
    """The domains a company declares, as they are to be stored: each once, in the order they were
    written. One that is refused refuses them all, with ``DomainRefused``.

    ``of_others`` are the domains the OTHER companies declared, as this function answered them, and
    ``most`` is how many a company may have. It does not prove that a domain is the company's: who
    may declare one, and on what proof, is the host's to decide. Two companies that declare at the
    same moment are the host's store to settle.

    It needs the ``domains`` extra, as :func:`normalized_domain` does."""
    if isinstance(of_others, str):
        raise ValueError("of_others must be a collection of texts")
    if not isinstance(most, int) or isinstance(most, bool) or most < 1:
        raise ValueError("most must be a whole number, 1 or more")
    # Read as `company_domain_matches` reads them: one that is stored in capitals is taken too.
    taken = frozenset(email_domain(f"x@{own}") for own in of_others)
    out: list[str] = []
    for text in texts:
        domain = normalized_domain(text)
        if not domain:
            raise DomainRefused("not_a_domain", str(text))
        if is_public_email_domain(domain, public_domains):
            raise DomainRefused("public_provider", domain)
        if domain in taken:
            raise DomainRefused("taken", domain)
        if domain not in out:
            out.append(domain)
        if len(out) > most:
            raise DomainRefused("too_many")
    return out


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


__all__ = ["PUBLIC_EMAIL_BRANDS", "PUBLIC_EMAIL_DOMAINS", "checked_domains",
           "company_domain_matches", "company_domain_problem", "email_domain",
           "is_public_email_domain", "mask_email", "name_for_mail", "normalized_domain"]
