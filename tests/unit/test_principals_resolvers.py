"""From a request to a caller and a company: what a request says of itself is not believed."""

import copy
import json
import logging
from dataclasses import dataclass, field

import pytest

import cogno_aegis.principals as principals
import cogno_aegis.principals.resolvers as resolvers
from cogno_aegis.principals import (
    ApiKeyTenantResolver,
    HeaderIdentityResolver,
    IdentityDirectory,
    IdentityResolver,
    IdentityStore,
    InMemoryIdentityStore,
    RequestRefused,
    ReservedIdError,
    RoleSet,
    ServerMark,
    StaticTenantResolver,
    TenantResolver,
    in_reserved_ids,
    patch_refusal,
)

ROLES = RoleSet(names=("VISITOR", "CLERK", "OWNER"), least="VISITOR", admin="OWNER")


@dataclass
class Caller:
    label: str
    role: str
    email: str = ""
    user_id: str = ""
    allowed_personas: tuple = ()
    extra: dict = field(default_factory=dict)
    server_marked: bool = False


FULL = {"identity_label": "Nara", "identity_role": "owner", "user_id": "u-9", "email": "nara@example.com",
        "provider": "MAIL", "allowed_personas": "FRONTDESK, ,STOCK"}


def header(**options):
    return HeaderIdentityResolver(identity=Caller, roles=ROLES, default_label="Guest", **options)


TRUSTED = dict(trust_request_identity=True, trust_request_role=True)


# ── the caller, from the request ─────────────────────────────────────────────────────
async def test_by_default_a_request_that_calls_itself_the_owner_is_a_stranger():
    who = await header().resolve(FULL)
    assert who == Caller(label="Guest", role="VISITOR", allowed_personas=("FRONTDESK", "STOCK"))


async def test_a_gateway_that_wrote_the_fields_is_believed_by_name():
    who = await header(**TRUSTED).resolve(FULL)
    assert who == Caller(label="Nara", role="OWNER", email="nara@example.com", user_id="u-9",
                         allowed_personas=("FRONTDESK", "STOCK"), extra={"provider": "MAIL"})


async def test_trusting_who_it_is_is_not_trusting_the_role():
    who = await header(trust_request_identity=True).resolve(FULL)
    assert (who.user_id, who.role) == ("u-9", "VISITOR")


@pytest.mark.parametrize("almost", [1, "true", "false", None, [1]], ids=repr)
async def test_only_the_literal_true_trusts(almost):
    who = await header(trust_request_identity=almost).resolve(FULL)
    assert who.user_id == "" and who.email == ""
    who = await header(trust_request_identity=True, trust_request_role=almost).resolve(FULL)
    assert who.role == "VISITOR"


def test_a_role_is_not_trusted_when_whose_it_is_is_not():
    with pytest.raises(ValueError):
        header(trust_request_role=True)


@pytest.mark.parametrize("role", [None, "", "  ", "CHIEF", "OWNERS"], ids=repr)
async def test_a_trusted_role_that_is_not_one_is_the_least(role):
    assert (await header(**TRUSTED).resolve({"user_id": "u-9", "identity_role": role})).role == "VISITOR"


async def test_an_empty_request_is_a_stranger():
    assert await header(**TRUSTED).resolve({}) == Caller(label="Guest", role="VISITOR")


@pytest.mark.parametrize("name", ["identity_label", "identity_role", "user_id", "email", "provider",
                                  "allowed_personas"])
@pytest.mark.parametrize("value", [7, ["u-9"], {"a": 1}, True], ids=repr)
async def test_a_field_that_is_not_text_is_refused_and_not_quoted(name, value):
    with pytest.raises(RequestRefused) as refused:
        await header(**TRUSTED).resolve({**FULL, name: value})
    assert refused.value.reason == "unreadable_field" and "u-9" not in str(refused.value)


async def test_a_restriction_that_cannot_be_read_is_not_dropped():
    for value in (None, ["STOCK"]):
        with pytest.raises(RequestRefused):
            await header().resolve({"allowed_personas": value})


# ── ids and marks that are the server's ──────────────────────────────────────────────
MARK = ServerMark("console_turn")


@pytest.mark.parametrize("user_id", ["console", "Console:nara", " console ", "CONSOLE:"])
@pytest.mark.parametrize("trust", [{}, TRUSTED], ids=["untrusted", "trusted"])
async def test_a_reserved_id_without_the_mark_is_refused_and_not_logged(user_id, trust, caplog):
    guarded = header(mark=MARK, reserved_prefix="console", **trust)
    with caplog.at_level(logging.WARNING), pytest.raises(ReservedIdError) as refused:
        await guarded.resolve({"user_id": user_id, MARK.key: "yes", "channel": "injected"})
    assert refused.value.reason == "reserved_id"
    assert [r.getMessage() for r in caplog.records] == ["event=reserved_id_refused"]


async def test_the_servers_own_request_passes_and_is_told_apart():
    guarded = header(mark=MARK, reserved_prefix="console", **TRUSTED)
    who = await guarded.resolve(MARK.stamp({"user_id": "console:nara", "identity_role": "OWNER"}))
    assert who.server_marked is True and who.user_id == "console:nara" and who.role == "OWNER"
    assert (await guarded.resolve({"user_id": "u-9"})).server_marked is False


async def test_the_mark_raises_neither_the_role_nor_the_trust():
    who = await header(mark=MARK).resolve(MARK.stamp(FULL))
    assert who.server_marked is True and who.role == "VISITOR" and who.user_id == ""


async def test_a_reserved_prefix_with_no_mark_is_refused_to_everybody():
    with pytest.raises(ReservedIdError):
        await header(reserved_prefix="console").resolve(MARK.stamp({"user_id": "console"}))


@pytest.mark.parametrize("forged", [True, "console_turn", 1, {}, None, object()], ids=[
    "true", "its name", "one", "a map", "null", "another object"])
def test_nothing_a_client_can_send_is_the_mark(forged):
    assert not MARK.on({MARK.key: forged})


def test_the_mark_does_not_travel():
    stamped = MARK.stamp({"user_id": "u-9"})
    assert MARK.on(stamped) and stamped["user_id"] == "u-9"
    assert not MARK.on(copy.deepcopy(stamped)) and not ServerMark("console_turn").on(stamped)
    with pytest.raises(TypeError):
        json.dumps(stamped)
    assert repr(MARK) == "ServerMark('console_turn')"
    original = {"a": 1}
    MARK.stamp(original)
    assert original == {"a": 1}


@pytest.mark.parametrize("key", ["", " ", None, 3], ids=repr)
def test_a_mark_needs_a_name(key):
    with pytest.raises(ValueError):
        ServerMark(key)


def test_what_is_reserved():
    assert in_reserved_ids("console", "console") and in_reserved_ids(" CONSOLE:x ", "Console ")
    for free in ("consoles", "my:console", "", None, "con", "console-x"):
        assert not in_reserved_ids(free, "console")
    for blank in ("", "  ", None):
        with pytest.raises(ValueError):
            in_reserved_ids("console", blank)
    with pytest.raises(ValueError):
        header(reserved_prefix=" ")


async def test_what_else_the_host_keeps():
    seen = []

    def extra_of(request, marked):
        seen.append(marked)
        return {"desk": request["desk"]}

    who = await header(extra_of=extra_of, mark=MARK, **TRUSTED).resolve(
        MARK.stamp({"provider": "MAIL", "desk": "north"}))
    assert who.extra == {"provider": "MAIL", "desk": "north"} and seen == [True]


# ── the company ──────────────────────────────────────────────────────────────────────
async def test_a_request_cannot_choose_its_company():
    assert await StaticTenantResolver("acorn").resolve({"tenant_id": "birch"}) == "acorn"
    for almost in (1, "true", None):
        fixed = StaticTenantResolver("acorn", trust_request_tenant=almost)
        assert await fixed.resolve({"tenant_id": "birch"}) == "acorn"


async def test_a_company_the_server_wrote_is_believed_by_name():
    trusting = StaticTenantResolver("acorn", trust_request_tenant=True)
    assert await trusting.resolve({"tenant_id": "birch"}) == "birch"
    assert await trusting.resolve({}) == await trusting.resolve({"tenant_id": ""}) == "acorn"
    with pytest.raises(RequestRefused):
        await trusting.resolve({"tenant_id": 7})


@pytest.mark.parametrize("blank", ["", "  ", None])
def test_a_company_id_is_required(blank):
    with pytest.raises(ValueError):
        StaticTenantResolver(blank)
    for wrong in ({"key-a": blank}, {blank: "acorn"}):
        with pytest.raises(ValueError):
            ApiKeyTenantResolver(wrong)


async def test_a_key_opens_its_company_and_an_unknown_one_opens_none():
    keys = ApiKeyTenantResolver({"key-a": "acorn", "key-b": "birch"})
    assert await keys.resolve({"api_key": "key-a"}) == "acorn"
    assert await keys.resolve({"api_key": "key-b"}) == "birch"
    for request in ({}, {"api_key": ""}, {"api_key": "key-c"}, {"api_key": "KEY-A"}, {"api_key": " key-a"}):
        with pytest.raises(RequestRefused) as refused:
            await keys.resolve(request)
        assert refused.value.reason == "unknown_key" and "key-c" not in str(refused.value)
    with pytest.raises(RequestRefused):
        await keys.resolve({"api_key": 5})
    assert "key-a" not in repr(vars(keys))


async def test_an_unknown_key_is_served_only_by_the_named_option():
    open_to_all = ApiKeyTenantResolver({"key-a": "acorn"}, serve_unknown_keys_as="birch", key_field="k")
    assert await open_to_all.resolve({}) == await open_to_all.resolve({"k": "zzz"}) == "birch"
    assert await open_to_all.resolve({"k": "key-a"}) == "acorn"
    with pytest.raises(ValueError):
        ApiKeyTenantResolver({"key-a": "acorn"}, serve_unknown_keys_as=" ")


async def test_a_key_of_one_company_and_a_claim_of_another_are_refused():
    keys = ApiKeyTenantResolver({"key-a": "acorn", "key-b": "birch"})
    for key, own, others in (("key-a", "acorn", ("birch", "Acorn", "acorn ", " ", "acorn-2", "acor")),
                             ("key-b", "birch", ("acorn",))):
        assert await keys.resolve({"api_key": key, "tenant_id": own}) == own
        assert await keys.resolve({"api_key": key, "tenant_id": ""}) == own
        for other in others:
            with pytest.raises(RequestRefused) as refused:
                await keys.resolve({"api_key": key, "tenant_id": other})
            assert refused.value.reason == "company_mismatch" and str(refused.value) == "request refused: company_mismatch"
    with pytest.raises(RequestRefused):
        await keys.resolve({"api_key": "key-a", "tenant_id": 7})
    named = ApiKeyTenantResolver({"key-a": "acorn"}, tenant_field="firm", serve_unknown_keys_as="acorn")
    assert await named.resolve({"api_key": "key-a", "tenant_id": "birch"}) == "acorn"
    for key in ("key-a", "key-z"):
        with pytest.raises(RequestRefused):
            await named.resolve({"api_key": key, "firm": "birch"})


def test_no_resolver_makes_a_caller_of_a_token_alone():
    """A caller carries no company, so one read from a token could be paired with any."""
    known = {"ApiKeyTenantResolver", "HeaderIdentityResolver", "IdentityResolver", "StaticTenantResolver",
             "TenantResolver"}
    for module in (principals, resolvers):
        assert {name for name in vars(module) if name.endswith("Resolver")} == known


# ── the people of a company ──────────────────────────────────────────────────────────
async def test_a_row_is_found_in_its_company_only():
    store = InMemoryIdentityStore()
    await store.upsert("acorn", Caller("Nara", "CLERK", user_id="u-9"), token="tok-1")
    assert (await store.get("acorn", "u-9")).label == "Nara"
    assert await store.get("birch", "u-9") is None and await store.list_identities("birch") == []
    assert [i.label for i in await store.list_identities("acorn")] == ["Nara"]
    assert (await store.get_by_token("tok-1")).user_id == "u-9"


async def test_an_edit_without_a_token_keeps_the_credential_and_a_new_one_replaces_it():
    store = InMemoryIdentityStore()
    await store.upsert("acorn", Caller("Nara", "OWNER", user_id="u-9"), token="tok-1")
    await store.upsert("acorn", Caller("Nara", "CLERK", user_id="u-9"))
    assert (await store.get_by_token("tok-1")).role == "CLERK"
    await store.upsert("acorn", Caller("Ivo", "OWNER", user_id="u-8"))
    assert await store.get_by_token("") is None
    await store.upsert("acorn", Caller("Nara", "VISITOR", user_id="u-9"), token="tok-2")
    assert await store.get_by_token("tok-1") is None
    assert (await store.get_by_token("tok-2")).role == "VISITOR"


async def test_a_token_that_belongs_to_somebody_is_not_given_to_another():
    store = InMemoryIdentityStore()
    await store.upsert("acorn", Caller("Nara", "OWNER", user_id="u-9"), token="tok-1")
    with pytest.raises(ValueError):
        await store.upsert("birch", Caller("Ivo", "CLERK", user_id="u-9"), token="tok-1")
    assert await store.get("birch", "u-9") is None
    await store.delete("acorn", "u-9")
    await store.upsert("birch", Caller("Ivo", "CLERK", user_id="u-9"), token="tok-1")
    assert (await store.get_by_token("tok-1")).label == "Ivo"


async def test_loose_tokens_are_a_named_option():
    store = InMemoryIdentityStore(loose_tokens=True)
    await store.upsert("acorn", Caller("Nara", "OWNER", user_id="u-9"), token="tok-1")
    await store.upsert("acorn", Caller("Nara", "CLERK", user_id="u-9"), token="tok-2")
    assert (await store.get_by_token("tok-1")).role == "OWNER"
    await store.upsert("birch", Caller("Ivo", "CLERK", user_id="u-1"), token="tok-2")
    assert (await store.get_by_token("tok-2")).label == "Ivo"


async def test_deleting_a_row_ends_its_token():
    store = InMemoryIdentityStore()
    await store.upsert("acorn", Caller("Nara", "OWNER", user_id="u-9"), token="tok-1")
    assert await store.delete("birch", "u-9") is False
    assert await store.delete("acorn", "u-9") is True and await store.delete("acorn", "u-9") is False
    assert await store.get_by_token("tok-1") is None and await store.get("acorn", "u-9") is None


async def test_the_kept_keys_survive_an_edit_that_does_not_bring_them():
    store = InMemoryIdentityStore(kept_keys=("tie",))
    await store.upsert("acorn", Caller("Nara", "CLERK", user_id="u-9", extra={"tie": "a", "note": "x"}))
    await store.upsert("acorn", Caller("Nara", "CLERK", user_id="u-9", extra={"note": "y"}))
    assert (await store.get("acorn", "u-9")).extra == {"note": "y", "tie": "a"}
    await store.upsert("acorn", Caller("Nara", "CLERK", user_id="u-9", extra={"tie": "b"}))
    assert (await store.get("acorn", "u-9")).extra == {"tie": "b"}


async def test_a_patch_merges_and_never_creates_a_row(caplog):
    store = InMemoryIdentityStore()
    await store.upsert("acorn", Caller("Nara", "CLERK", user_id="u-9", extra={"a": 1}), token="tok-1")
    assert await store.patch_extra("acorn", "u-9", {"b": 2}) is True
    assert (await store.get("acorn", "u-9")).extra == {"a": 1, "b": 2}
    assert (await store.get_by_token("tok-1")).extra == {"a": 1, "b": 2}
    await store.upsert("acorn", Caller("Ivo", "CLERK", user_id="u-8"))
    assert await store.patch_extra("acorn", "u-8", {"b": 2}) is True
    assert await store.get_by_token("") is None
    assert await store.patch_extra("birch", "u-9", {"b": 3}) is False
    assert await store.patch_extra("acorn", "u-9", {}) is False
    assert caplog.records == []
    assert await store.patch_extra("acorn", "", {"private note": 1}) is False
    assert [r.getMessage() for r in caplog.records] == ["event=identity_patch_refused reason=no_user_id"]


def test_the_two_reasons_a_patch_does_not_run():
    assert patch_refusal("u-9", {"a": 1}) == ""
    assert patch_refusal("u-9", {}) == patch_refusal("u-9", None) == "no_keys"
    assert patch_refusal("", {"a": 1}) == patch_refusal("  ", {}) == patch_refusal(None, None) == "no_user_id"


async def test_a_blank_id_is_nobodys():
    store = InMemoryIdentityStore()
    for tenant, user in (("acorn", ""), ("", "u-9"), ("acorn", "  "), (" ", "u-9")):
        with pytest.raises(ValueError):
            await store.upsert(tenant, Caller("Nara", "OWNER", user_id=user))
        assert await store.get(tenant, user) is None and await store.delete(tenant, user) is False
    loose = InMemoryIdentityStore(allow_blank_ids=True)
    await loose.upsert("acorn", Caller("Nara", "CLERK", user_id=""))
    assert (await loose.get("acorn", "")).label == "Nara"


#: No key and no token, to `cogno_aegis.is_blank_secret`: whoever sends one shows nothing.
NO_SECRET = ["\0", "\0" * 32, "\u200b", "\ufeff\0", " \0\u00ad\t"]


@pytest.mark.parametrize("blank", NO_SECRET, ids=ascii)
async def test_a_key_or_a_token_of_blanks_is_none(blank):
    with pytest.raises(ValueError):
        ApiKeyTenantResolver({"key-a": "acorn", blank: "birch"})
    store = InMemoryIdentityStore()
    with pytest.raises(ValueError):
        await store.upsert("acorn", Caller("Nara", "OWNER", user_id="u-9"), token=blank)
    assert await store.get("acorn", "u-9") is None and await store.get_by_token(blank) is None


@pytest.mark.parametrize("token", ["", "  ", None, *NO_SECRET], ids=ascii)
def test_a_blank_token_opens_nobody(token):
    with pytest.raises(ValueError):
        InMemoryIdentityStore().add(token, Caller("Nara", "OWNER"))
    with pytest.raises(ValueError):
        InMemoryIdentityStore({token: Caller("Nara", "OWNER")})


def test_the_protocols_are_what_the_classes_are():
    assert isinstance(InMemoryIdentityStore(), IdentityStore)
    assert isinstance(InMemoryIdentityStore(), IdentityDirectory)
    assert isinstance(header(), IdentityResolver) and isinstance(StaticTenantResolver("acorn"), TenantResolver)
