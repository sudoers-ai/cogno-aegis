"""What an address proves, and how an address or a name may be shown."""

import copy
import pickle
import sys
from pathlib import PurePosixPath

import pytest

from cogno_aegis.errors import AegisError, MissingExtraError
from cogno_aegis.recovery import (
    PUBLIC_EMAIL_BRANDS,
    PUBLIC_EMAIL_DOMAINS,
    DomainRefused,
    checked_domains,
    company_domain_matches,
    company_domain_problem,
    email_domain,
    is_public_email_domain,
    mask_email,
    name_for_mail,
    normalized_domain,
)


@pytest.mark.parametrize("address,domain", [
    ("ana@a.example", "a.example"),
    ("Ana.B+x@A.Example", "a.example"),
    ("o'neil@a.xn--caf-dma.example", "a.xn--caf-dma.example"),
    ("a@b.c-d.example", "b.c-d.example"),
])
def test_one_plain_address_has_a_domain(address, domain):
    assert email_domain(address) == domain


@pytest.mark.parametrize("address", [
    "", "ana", "@a.example", "ana@", "ana@example", "ana@a.example.", "ana@.a.example",
    "ana@a..example", "ana@-a.example", "ana@a-.example", "ana@a.example ", " ana@a.example",
    "ana b@a.example", "ana@a.example\n", "ana@b.example,bia@a.example", "x@b.example;y@a.example",
    "x@b.example@a.example", "Ana <ana@a.example>", '"x@b.example"@a.example', "ana@a_b.example",
    "aná@a.example", "ana@á.example", "ana@ban\u212a.example", None, 5, b"ana@a.example",
], ids=ascii)
def test_what_is_not_one_plain_address_has_no_domain(address):
    assert email_domain(address) == ""


def test_an_address_is_read_up_to_its_maximum_length():
    assert email_domain("a" * 244 + "@b.example") == "b.example"
    assert email_domain("a" * 245 + "@b.example") == ""


def test_only_a_domain_the_company_declared_matches():
    assert company_domain_matches("ana@a.example", ["b.example", "A.example"]) is True
    assert company_domain_matches("ana@b.example", ["c.example", "a.example"]) is False
    assert company_domain_matches("ana@x.a.example", {"a.example"}) is False
    assert company_domain_matches("ana@a.example", {"x.a.example"}) is False
    for email in ("", "ana", "ana@", None):
        assert company_domain_matches(email, {"a.example", ""}) is False


@pytest.mark.parametrize("domain", [
    "a.example.zz", "a.example.b.example", "b-a.example", "ba.example", "a.examples", "a-example.zz"])
def test_a_domain_that_only_holds_the_company_s_is_somebody_else_s(domain):
    """Before it, after it or in the middle: anybody may open one like these."""
    assert email_domain(f"ana@{domain}") == domain
    assert company_domain_matches(f"ana@{domain}", {"a.example"}) is False


@pytest.mark.parametrize("domain", ["a.example", "mail.zz", "correo.example"])
def test_with_no_domain_declared_nobody_is_from_the_company(domain):
    """No name of a domain says whose it is: not a word in it, and not the company's own mailbox."""
    for none in ((), [], frozenset(), {}, None, [""], [None], ["help@" + domain]):
        assert company_domain_matches(f"ana@{domain}", none) is False


def test_the_address_of_a_company_is_not_a_list_of_domains():
    with pytest.raises(ValueError, match="^company_domains must be a collection of texts"):
        company_domain_matches("ana@a.example", "help@a.example")


def test_a_consumer_provider_cannot_be_declared():
    for domain in PUBLIC_EMAIL_DOMAINS:
        assert company_domain_problem(domain.upper()) == "public_provider"
        assert company_domain_matches(f"ana@{domain}", [domain.upper(), domain]) is False
    assert is_public_email_domain(" GMAIL.com ") and not is_public_email_domain("a.example")


@pytest.mark.parametrize("domain", [
    "", " ", "example", "a..example", ".a.example", "a.example.", " a.example", "@a.example",
    "help@a.example", "a.example,b.example", "*.example", "\u00e1.example", None, 5, b"a.example",
    PurePosixPath("a.example"),
], ids=ascii)
def test_what_is_no_domain_cannot_be_declared(domain):
    assert company_domain_problem(domain) == "not_a_domain"


def test_a_domain_of_its_own_can_be_declared():
    assert company_domain_problem("A.example") is None
    assert company_domain_problem("a.xn--caf-dma.example") is None


def test_a_part_of_a_domain_has_63_characters_at_most():
    longest, longer = "a" * 63, "a" * 64
    assert email_domain(f"ana@{longest}.example") == f"{longest}.example"
    assert email_domain(f"ana@b.{longest}") == f"b.{longest}"
    for domain in (f"{longer}.example", f"b.{longer}.example", f"b.{longer}"):
        assert email_domain(f"ana@{domain}") == ""
        assert company_domain_problem(domain) == "not_a_domain"
        assert company_domain_matches(f"ana@{domain}", [domain]) is False


def test_the_providers_known_from_the_start():
    assert PUBLIC_EMAIL_DOMAINS >= set(
        "gmail.com googlemail.com hotmail.com hotmail.com.br outlook.com outlook.com.br live.com "
        "msn.com yahoo.com yahoo.com.br ymail.com icloud.com me.com aol.com proton.me "
        "protonmail.com gmx.com zoho.com yandex.com mail.com bol.com.br uol.com.br terra.com.br "
        "ig.com.br globo.com".split())


#: Every domain and every brand, written a second time on purpose: whoever takes one out lets a
#: stranger with a mailbox there be taken for somebody of the company, and has to do it in two places.
PROVIDERS = """
gmail.com googlemail.com hotmail.com hotmail.com.br outlook.com outlook.com.br live.com yahoo.com
yahoo.com.br ymail.com icloud.com aol.com proton.me protonmail.com gmx.com zoho.com yandex.com
bol.com.br uol.com.br terra.com.br ig.com.br globo.com globomail.com r7.com oi.com.br zipmail.com.br
superig.com.br ibest.com.br pop.com.br click21.com.br brturbo.com.br veloxmail.com.br sapo.pt clix.pt
netcabo.pt iol.pt portugalmail.pt mail.telepac.pt me.com mac.com mail.com email.com msn.com pm.me
tuta.io tuta.com tutamail.com hey.com duck.com privaterelay.appleid.com inbox.com usa.com myyahoo.com
passport.com hushmail.com mailfence.com runbox.com riseup.net disroot.org startmail.com posteo.de
mailbox.org zohomail.com simplelogin.com comcast.net verizon.net att.net sbcglobal.net bellsouth.net
cox.net charter.net earthlink.net juno.com netzero.net shaw.ca rogers.com sympatico.ca videotron.ca
telmex.net.mx prodigy.net.mx fibertel.com.ar arnet.com.ar ciudad.com.ar vtr.net web.de t-online.de
freenet.de arcor.de orange.fr wanadoo.fr free.fr laposte.net sfr.fr neuf.fr bbox.fr numericable.fr
libero.it virgilio.it tiscali.it alice.it tin.it telefonica.net terra.es ono.com btinternet.com
ntlworld.com sky.com talktalk.net virginmedia.com blueyonder.co.uk bluewin.ch telenet.be skynet.be
ziggo.nl kpnmail.nl home.nl seznam.cz centrum.cz wp.pl o2.pl interia.pl onet.pl op.pl abv.bg ukr.net
mail.ru bk.ru list.ru inbox.ru internet.ru rambler.ru ya.ru inbox.lv qq.com foxmail.com 163.com 126.com
yeah.net sina.com sina.cn sohu.com naver.com hanmail.net daum.net nate.com rediffmail.com sify.com
docomo.ne.jp ezweb.ne.jp softbank.ne.jp bigpond.com optusnet.com.au xtra.co.nz mailinator.com
guerrillamail.com 10minutemail.com yopmail.com temp-mail.org trashmail.com sharklasers.com""".split()
BRANDS = """gmail googlemail hotmail outlook live windowslive yahoo ymail rocketmail aol aim icloud gmx
yandex zoho proton protonmail tutanota fastmail""".split()


def test_every_provider_and_every_brand_is_known():
    assert PUBLIC_EMAIL_DOMAINS == set(PROVIDERS) and len(PROVIDERS) == len(set(PROVIDERS))
    assert PUBLIC_EMAIL_BRANDS == set(BRANDS) and len(BRANDS) == len(set(BRANDS))


@pytest.mark.parametrize("brand", BRANDS)
def test_a_brand_is_public_under_the_ending_of_any_country(brand):
    for ending in ("com", "es", "zz", "co.uk", "com.br", "ne.jp", "net.zz", "org.zz", "gov.zz", "edu.zz",
                   "or.jp", "ac.zz"):
        domain = f"{brand}.{ending}"
        assert is_public_email_domain(domain) and is_public_email_domain(f" {domain.upper()}. ")
        assert company_domain_problem(domain) == "public_provider"
        assert company_domain_matches(f"ana@{domain}", [domain]) is False


@pytest.mark.parametrize("domain", [
    "live.kite.example", "yahoo.kite.example", "gmx-kite.example", "myhotmail.com.zz", "outlook.kite.zz",
    "globo.com.kite.zz", "kite.gmail.com", "live.com.example", "live.co.uk.zz", "mail.kite.example",
])
def test_a_company_whose_domain_only_looks_like_a_provider_s_keeps_it(domain):
    assert not is_public_email_domain(domain)
    assert company_domain_problem(domain) is None
    assert company_domain_matches(f"ana@{domain}", [domain]) is True


def test_a_host_s_own_list_takes_the_place_of_the_domains_and_never_of_the_brands():
    own = {"b.example"}
    assert is_public_email_domain("b.example", own) and not is_public_email_domain("uol.com.br", own)
    for none in (frozenset(), own):
        assert is_public_email_domain("gmail.com", none) and is_public_email_domain("yahoo.co.uk", none)


def test_a_host_adds_the_providers_of_its_market():
    more = PUBLIC_EMAIL_DOMAINS | {"b.example"}
    assert company_domain_matches("ana@b.example", {"b.example"}) is True
    assert company_domain_matches("ana@b.example", {"b.example"}, public_domains=more) is False
    assert company_domain_problem("b.example", more) == "public_provider"
    assert is_public_email_domain("b.example", more)


def test_two_addresses_in_one_text_prove_nothing_unless_the_host_reads_them_so():
    two = "guest@b.example,somebody@a.example"
    assert company_domain_matches(two, {"a.example"}) is False
    assert company_domain_matches(two, {"a.example"},
                                  domain_of=lambda text: text.rsplit("@", 1)[-1]) is True


# ── what a company declares ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize("text,domain", [
    ("kite.example", "kite.example"), (" @Kite.Example\n", "kite.example"),
    ("caf\u00e9.example", "xn--caf-dma.example"), ("CAF\u00c9.example", "xn--caf-dma.example"),
    ("xn--caf-dma.example", "xn--caf-dma.example"),
    ("stra\u00dfe.example", "xn--strae-oqa.example"),     # not strasse.example: that is another domain
    ("\uff4bite\u3002example", "kite.example"),           # a full-width letter, an ideographic stop
    ("a" * 63 + ".example", "a" * 63 + ".example"), ("7.kite.example", "7.kite.example"),
    ("www.kite.example", "www.kite.example"),
], ids=ascii)
def test_a_domain_is_stored_in_one_spelling(text, domain):
    assert normalized_domain(text) == domain
    assert normalized_domain(domain) == domain == email_domain(f"ana@{domain}")


NO_DOMAIN = [
    "", " ", "@", "@@kite.example", "kite", "ana@example.com", "https://kite.example", "kite.example/x",
    "kite .example", "a_b.example", "-a.example", "a-.example", "a..example", ".a.example", "kite.example.",
    "192.0.2.1", "kite.1", "a.example,b.example", "a.example b.example", "a.example\nb.example",
    "ana@example.com,bia@example.org", "*.example", "<kite.example>", "a" * 64 + ".example",
    "a." * 130 + "example", "kite.example" + " " * 242, "\u0301a.example", "xn--a.example", "\ud800.example", None, 5, True,
    b"kite.example", ["kite.example"],
]


@pytest.mark.parametrize("text", NO_DOMAIN, ids=lambda value: ascii(value)[:30])
def test_what_is_no_domain_is_refused_with_what_was_written(text):
    assert normalized_domain(text) == ""
    with pytest.raises(DomainRefused) as refused:
        checked_domains(["kite.example", text], of_others=(), most=3)
    assert (refused.value.code, refused.value.domain) == ("not_a_domain", str(text))


def test_the_longest_domain_an_address_can_have():
    parts = ".".join(["a" * 61] * 4)
    assert normalized_domain(parts + ".aaaa") == parts + ".aaaa"            # 252, and "a@" before it
    assert normalized_domain(parts + ".aaaaa") == ""


def test_a_declaration_is_stored_once_each_in_the_order_it_was_written():
    typed = (text for text in [" @Kite.example", "b.example", "KITE.example", "a.example"])
    assert checked_domains(typed, of_others=["c.example"], most=3) == [
        "kite.example", "b.example", "a.example"]
    assert checked_domains([], of_others=(), most=1) == []


@pytest.mark.parametrize("text,code,domain", [
    ("@GMAIL.com", "public_provider", "gmail.com"), ("gmail\u3002com", "public_provider", "gmail.com"),
    ("\uff47mail.com", "public_provider", "gmail.com"), ("yahoo.co.uk", "public_provider", "yahoo.co.uk"),
    ("mailinator.com", "public_provider", "mailinator.com"),
    ("Kite.example", "taken", "kite.example"), ("caf\u00e9.example", "taken", "xn--caf-dma.example"),
], ids=ascii)
def test_a_domain_that_is_not_the_company_s_refuses_the_whole_declaration(text, code, domain):
    others = iter(["kite.example", "xn--caf-dma.example", "gmail.com"])
    with pytest.raises(DomainRefused) as refused:
        checked_domains(["a.example", text], of_others=others, most=3)
    assert (refused.value.code, refused.value.domain) == (code, domain)


@pytest.mark.parametrize("theirs", ["A.EXAMPLE", "A.example", "a.example"])
def test_a_domain_another_company_has_in_capitals_is_taken_too(theirs):
    """Else one mailbox would be of two companies: ``company_domain_matches`` reads it in capitals."""
    others = ["", None, theirs]
    assert company_domain_matches("ana@a.example", others) is True
    with pytest.raises(DomainRefused, match="^taken$"):
        checked_domains(["a.example"], of_others=others, most=3)
    assert checked_domains(["b.example"], of_others=others, most=3) == ["b.example"]


@pytest.mark.parametrize("most", [1, 2, 7])
def test_a_company_has_as_many_as_the_host_says(most):
    names = [f"a{n}.example" for n in range(most)]
    assert checked_domains([*names, names[0].upper()], of_others=(), most=most) == names
    with pytest.raises(DomainRefused) as refused:
        checked_domains([*names, "b.example"], of_others=(), most=most)
    assert (refused.value.code, refused.value.domain) == ("too_many", "")


@pytest.mark.parametrize("most", [0, -1, True, None, 2.0, float("nan"), float("inf"), "3"], ids=repr)
def test_how_many_is_a_whole_number(most):
    with pytest.raises(ValueError, match="^most must be a whole number") as refused:
        checked_domains([], of_others=(), most=most)
    assert not isinstance(refused.value, DomainRefused)


def test_the_host_says_who_the_others_are_and_how_many_a_company_has():
    with pytest.raises(ValueError, match="^of_others must be a collection of texts"):
        checked_domains(["a.example"], of_others="a.example", most=3)
    with pytest.raises(TypeError):
        checked_domains(["a.example"], most=3)
    with pytest.raises(TypeError):
        checked_domains(["a.example"], of_others=())


def test_a_provider_the_host_added_cannot_be_declared_either():
    more = PUBLIC_EMAIL_DOMAINS | {"b.example"}
    assert checked_domains(["b.example"], of_others=(), most=3) == ["b.example"]
    with pytest.raises(DomainRefused, match="^public_provider$"):
        checked_domains(["b.example"], of_others=(), most=3, public_domains=more)


def test_a_refusal_does_not_repeat_the_text_in_its_message():
    with pytest.raises(DomainRefused) as refused:
        checked_domains(["ana@example.com"], of_others=(), most=3)
    assert str(refused.value) == "not_a_domain" and "example" not in repr(refused.value)
    assert isinstance(refused.value, AegisError) and isinstance(refused.value, ValueError)
    for again in (copy.copy(refused.value), pickle.loads(pickle.dumps(refused.value))):
        assert (again.code, again.domain) == ("not_a_domain", "ana@example.com")


def test_a_declared_domain_is_read_only_with_its_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "idna", None)
    for read in (lambda: normalized_domain("kite.example"),
                 lambda: checked_domains(["kite.example"], of_others=(), most=3)):
        with pytest.raises(MissingExtraError) as missing:
            read()
        assert (missing.value.extra, missing.value.package) == ("domains", "idna")
    assert company_domain_matches("ana@example.com", ["example.com"]) is True


@pytest.mark.parametrize("email,shown", [
    ("joana@a.example", "j***@a.example"), ("j@a.example", "j***@a.example"),
    ("", "***@"), ("joana", "j***@")])
def test_a_masked_address_keeps_one_letter_and_the_domain(email, shown):
    assert mask_email(email) == shown


@pytest.mark.parametrize("name,shown", [
    ("Blue Kite", "Blue Kite"),
    ("  Blue \n Kite ", "Blue Kite"),
    ("kite.example/win", "kite example win"),
    ("https://kite.example", "https kite example"),
    ("me@a.example", "me a example"),
    ("a\\b:c", "a b c"),
    ("kite\u3002example \uff0eexample \uff61x", "kite example example x"),
    ("Kite Ltd.", "Kite Ltd."),
    ("", ""), ("://", ""), ("...", ""), ("«»", ""),
], ids=ascii)
def test_no_part_of_a_name_can_become_a_link(name, shown):
    assert name_for_mail(name, name_form=lambda text: text) == shown


def test_the_name_goes_through_the_host_s_form_first():
    assert name_for_mail("Kite. Click here now", name_form=lambda text: text.split(".")[0]) == "Kite"
