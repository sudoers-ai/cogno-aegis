"""What an address proves, and how an address or a name may be shown."""

from pathlib import PurePosixPath

import pytest

from cogno_aegis.recovery import (
    PUBLIC_EMAIL_DOMAINS,
    company_domain_matches,
    company_domain_problem,
    email_domain,
    is_public_email_domain,
    mask_email,
    name_for_mail,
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
    assert company_domain_matches("ana@c.example", ["b.example", "a.example"]) is False
    assert company_domain_matches("ana@x.a.example", {"a.example"}) is False
    assert company_domain_matches("ana@a.example", {"x.a.example"}) is False
    for email in ("", "ana", "ana@", None):
        assert company_domain_matches(email, {"a.example", ""}) is False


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


def test_the_providers_known_from_the_start():
    assert PUBLIC_EMAIL_DOMAINS == set(
        "gmail.com googlemail.com hotmail.com hotmail.com.br outlook.com outlook.com.br live.com "
        "msn.com yahoo.com yahoo.com.br ymail.com icloud.com me.com aol.com proton.me "
        "protonmail.com gmx.com zoho.com yandex.com mail.com bol.com.br uol.com.br terra.com.br "
        "ig.com.br globo.com".split())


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
