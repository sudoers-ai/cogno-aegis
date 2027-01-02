# cogno-aegis

**Pure security primitives for the Cogno stack** — authenticated encryption at
rest, constant-time HMAC/secret verification, a neutral input-size + crisis
screen, OAuth grants, guards in front of a route, login accounts, and the flows
that let somebody in without the usual key.
Infra-agnostic, host-injected, **fail-loud**, deps-minimal.

> _aegis_ (αἰγίς) — the shield. The pure, reusable security core extracted from the
> parent Cogno SaaS (`core/{crypto,auth,input_guard}.py`). Durable stores, budget
> guards and what each role may do stay **with the host**: a role is a name the host passes in. What
> `cogno_aegis.recovery` keeps, in the store the host gives it, ends by itself: digests, counts, and
> an open hold, which has in it the e-mail address its code goes to and the name of the person.

## Why

A security helper must never **fail open**. The parent's crypto module silently
returned *plaintext* when the cipher backend was missing or a decrypt failed, and
read its key straight from environment variables. cogno-aegis inverts both:

- **Host injects everything** — keys, secrets, limits, crisis data. The library
  reads no environment and holds no global state.
- **Fail loud** — a missing backend or a bad key/ciphertext **raises**
  (`CryptoUnavailableError` / `DecryptionError`); it never degrades to plaintext.
- **Refuse by default** — in every check that lets somebody in, an exception, an empty
  answer or a value that cannot be read is a refusal, and a switch that opens something
  is armed only by the literal `True`.
- **Core signals, host decides** — the input guard returns a structured
  `GuardResult`, never user-facing text. The host renders the message.

## Install

```bash
pip install cogno-aegis            # hmac + input-guard + recovery (stdlib only, zero deps)
pip install "cogno-aegis[crypto]"  # + AES-256-GCM (pulls `cryptography`)
pip install "cogno-aegis[oauth]"   # + the OAuth code exchange (pulls `httpx`)
pip install "cogno-aegis[fastapi]" # + the gateway guard as a FastAPI dependency
pip install "cogno-aegis[bcrypt]"  # + bcrypt password hashes brought from elsewhere
pip install "cogno-aegis[jwt]"     # + the signed tokens of a login (pulls `PyJWT`)
pip install "cogno-aegis[domains]" # + the e-mail domains a company declares (pulls `idna`)
```

## The primitives

### 1. `crypto` — encryption at rest (AES-256-GCM)

```python
from cogno_aegis import Cipher

cipher = Cipher.from_passphrase("…high-entropy…", salt=b"my-deployment-salt")
# or: Cipher(key=os.urandom(32))

token = cipher.encrypt("oauth-refresh-token")   # "ENC:v1:…"
cipher.decrypt(token)                            # "oauth-refresh-token"
cipher.decrypt("not-encrypted")                  # pass-through (pre-encryption data)
```

Envelope: `ENC:v1: base64url(nonce:12 ‖ ciphertext ‖ tag:16)` — a fresh random
nonce per call, authenticated (tamper → `DecryptionError`). Wire-compatible with
the parent's format.

### 2. `hmac_auth` — channel-neutral signature & secret verification

```python
from cogno_aegis import hmac_sign, hmac_verify, compare_secret, generate_secret

secret = generate_secret()                       # CSPRNG, URL-safe
sig = hmac_sign(secret, request_body)            # "sha256=…" (X-Hub-Signature-256 style)
hmac_verify(secret, request_body, header_sig)    # constant-time bool
compare_secret(header_api_key, expected_key)     # constant-time, bytes-safe
```

**A blank secret is no secret**: `hmac_sign` raises `ValueError` for one, `hmac_verify` and
`compare_secret` answer `False`, even to a signature made with that same blank and to two that are
equal. An empty one is blank, and so is one of nothing but whitespace, zero-width characters or NULs
(`is_blank_secret`). What a caller must not assume: that an empty secret means "no check".

These are the primitives the per-channel webhook verifiers (cogno-gateway) build
on — aegis owns the cryptography, the edge libs keep their channel glue.

### 3. `input_guard` — size cap + optional crisis screen

```python
from cogno_aegis import InputGuard, GuardCategory
from cogno_aegis.safety import DEFAULT_CRISIS_RULES, DEFAULT_CRISIS_MESSAGES

guard = InputGuard(max_chars=1000, crisis_rules=DEFAULT_CRISIS_RULES)

verdict = guard.check_text(user_text)
if not verdict:
    if verdict.category is GuardCategory.CRISIS:
        reply = DEFAULT_CRISIS_MESSAGES[verdict.meta["locale"]]   # host renders
    else:  # TOO_LONG
        reply = f"Limit is {verdict.meta['limit']} chars."
```

The engine is neutral — crisis patterns and messages are **opt-in data** in
`cogno_aegis.safety` (a heuristic Layer-1 screen, **not** a clinical tool; localize
before production). Bring your own `CrisisRule`s to extend or replace them.

### 4. `recovery` — getting in without the usual key

`cogno_aegis.recovery` holds four flows that let somebody in on the strength of a mailbox or an
address: a one-time code, a password-reset link, the invite of a new company, and the brake on
guessing a password. Import it by its path. Standard library only, but for the two functions that read
a declared domain (`normalized_domain`, `checked_domains`), which need the `domains` extra.

| Module | What it owns |
|---|---|
| `code_hold` | a conversation that waits for a code: one hold per person and company; tries limited per person, and codes per person, mailbox and company, in any stretch of so many seconds; codes limited per company and for the whole deployment in a UTC day; a code that did not leave costs nobody one; and the staff role the proof is worth. An open hold keeps the address and the name until it ends |
| `reset` | the one-use link that gives a login a new password; only digests are stored, and a link opens nothing once the login has another password or another address |
| `invites` | the invite a new company starts from: its terms, reserve / spend / give back, the desk that issues it |
| `login_guard` | failed passwords per account, spaced out instead of locked |
| `stores` | the key/value store with a TTL behind the first two: Redis (your client) or, built by name, process memory |
| `addresses` | what an e-mail domain proves (only one the company declared), which domains a company may declare and how they are stored, and how an address or a name may be shown |

```python
import asyncio
from dataclasses import replace
from cogno_aegis.recovery import PasswordResets, ProcessMemoryStore, ResetAccount

logins = {"login-1": ResetAccount("login-1", "ana@example.com", "salt$old", proven=True)}   # yours
outbox = []

async def send(email, subject, body):        # yours; True: the transport accepted the message
    outbox.append(body)
    return True

links = PasswordResets(
    ProcessMemoryStore(),                    # RedisKeyValueStore(client, prefix="...") in production
    ttl_seconds=1200, mark_context=b"my-panel:",
    page=lambda: "https://panel.example.com/new-password", sender=lambda: send,
    reset_mail=lambda language, link: ("New password", link),
    invited_mail=lambda language, link, company: (f"{company} invited you", link),
    name_form=lambda name: name[:80])

async def current(account_id):               # None for a login that is gone or disabled
    return logins.get(account_id)

async def change(account_id, expected_hash, address):    # one UPDATE ... WHERE hash = and email =
    login = logins[account_id]
    if (login.password_hash, login.email) != (expected_hash, address):
        return False
    logins[account_id] = replace(login, password_hash="salt$new")
    return True

async def main():
    await links.mail(logins["login-1"], "en")
    token = outbox[0].split("#t=")[1]
    print(await links.confirm(token, current=current, change=change))   # login-1
    print(await links.confirm(token, current=current, change=change))   # None

asyncio.run(main())
```

Rules answer codes, never sentences: the words are yours. What is unsafe is off, and is armed only by
a named option set to `True` (`shared_codes`, `unlimited_tries`, `shared_between_companies`,
`trust_store_ttl`, `allow_http`, `allow_missing_email`, `blank_is_guest`).

Three things a host has to know before it uses this, all in
[docs/HOST_INTEGRATION.md](docs/HOST_INTEGRATION.md#4-recovery-codes-reset-links-invites-and-the-login-brake):
call `address_changed` whenever the address of a login changes, watch the count of codes of a company,
and have Redis 6.2 or later.

### 5. `oauth` — a tenant's OAuth grant

```python
from cogno_aegis.oauth import (
    InMemoryOAuthVault, InMemoryUsedStates, build_google_auth_url, exchange_google_code,
    feature_status, sign_oauth_state, verify_oauth_state,
)

vault = InMemoryOAuthVault(cipher=cipher)            # tokens encrypted, one set per tenant+provider
used = InMemoryUsedStates()                          # or your own UsedStates, shared by every process

# `browser` is a random value in a cookie of this browser
state = sign_oauth_state("google", tenant_id, state_secret, browser=browser)
url = build_google_auth_url(client_id, redirect_uri=callback, state=state, scopes=MY_SCOPES)

# in the callback
who = await verify_oauth_state(request_state, state_secret, provider="google",
                               browser=cookie, used=used, max_age=300)  # (provider, tenant) or None
tokens = await exchange_google_code(creds, code=code, redirect_uri=callback,
                                    requested_scopes=MY_SCOPES)         # or OAuthExchangeError
await vault.set_tokens(who[1], who[0], tokens)

feature_status(tokens, {"calendar": CALENDAR_SCOPES}, supersets=MY_BROADER_SCOPES)
```

This is a **grant** of access to a provider's account, not a login: it does not say who the person
at the browser is. A `state` is good once, and only in the browser it was minted for.

The scopes, the features and the table of broader scopes are the host's, always arguments. A
durable vault implements the `OAuthVault` protocol. Tokens and secrets are left out of every
`repr`, and a failed exchange raises with a closed reason and the HTTP status, nothing else.

### 6. `asgi` — a guard in front of a route

```python
from cogno_aegis.asgi import InternalOnlyMiddleware, added_paths

before = list(app.router.routes)
instrument(app)                                      # a plugin mounts /metrics
app.add_middleware(InternalOnlyMiddleware, paths=added_paths(app, before), key=read_operator_key)
```

The guarded paths answer whoever sends `Authorization: Bearer <key>`; everybody else reads the 404 of
a path that is not there, however the path was written. A caller on the same machine needs the key
too: behind a reverse proxy or a tunnel every visitor looks local. `local_without_key=True` opens a
door with no key to what looks local, for a machine where nothing relays requests. A path with a `..`,
a backslash or a NUL in it is refused whatever it is for.

```python
from cogno_aegis.asgi import GatewayOnlyMiddleware

app.add_middleware(GatewayOnlyMiddleware, paths=["/turn"], secret=edge_secret, header="X-Edge-Key")
```

`GatewayOnlyMiddleware` is for a route that believes what the request says about its caller: 401
without the secret. With no secret configured it answers the 404 of a path that is not there, to every
method and body; only `open_without_secret=True`, the literal, opens it. `make_gateway_guard` is the
same rule as a FastAPI dependency of one route.

### 7. `accounts` — login accounts, and who proved the address

```python
from cogno_aegis.accounts import ANY_TENANT, InMemoryAccountStore, ScopedCodeStore, has_role

store = InMemoryAccountStore()                       # or your own AccountStore

# somebody signs up and types the code mailed to them: `mailed_to` is where that code went
await store.create(email=e, password=p, tenant_id=t, role="OWNER", confirmed_address=mailed_to)
# an administrator invites a person: nobody has shown the mailbox is theirs
await store.create(email=e, password=random, tenant_id=t, role="EDITOR", confirmed_address=None)

account = await store.authenticate(e, p)             # None, at the same cost, whatever the reason
has_role(account, {"KEEPER"})                        # the roles are yours

codes = ScopedCodeStore(kv, door="sign-up", tenant_id=None)   # one door's codes, for your OTP service
```

An invited account cannot log in, is found by no address lookup, and does not hold the address: the
owner of the mailbox can still sign up. It becomes an account like the others when a password is set
through what was mailed to that address (`change_password(..., confirmed_address=mailed_to)`): the
proof is the address itself, so a link mailed to one never proves another. A code opens only the
door, and the company, it was sent for.

### 8. `principals` — who is calling, and what they may do

```bash
pip install "cogno-aegis[jwt]"          # signed tokens
pip install "cogno-aegis[jwt,fastapi]"  # + the guard as FastAPI dependencies
```

The library knows no role, route or company: the tables of roles, routes and rules stay with the host and
come in as arguments. What it fixes is the direction of every doubt, which is a refusal.

```python
from cogno_aegis import generate_secret
from cogno_aegis.principals import (AccessGuard, AccessRefused, LoginRoles, RoleSet, RouteCall,
                                    RouteTable)

roles = RoleSet(names=("VISITOR", "CLERK", "OWNER"), least="VISITOR", admin="OWNER")
roles.coerce(" clerk ")      # "CLERK": blanks and case are the one normalisation
roles.coerce("chief")        # "VISITOR": a role nobody declared is the least privileged
roles.is_staff(None)         # False

key = generate_secret()      # at least 32 bytes, or there is no guard
guard = AccessGuard(
    roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})),
    routes=RouteTable(tenant_fragments=("/company/{tenant_id}",)),
    service_key=key,         # and/or tokens=TokenVerifier(secret, audience=…)
)
caller = guard.authenticate(key)
guard.authorize(caller, RouteCall("GET", "/company/{tenant_id}/people", path_tenant="acorn"))
try:
    guard.authenticate("something else")
except AccessRefused as refused:
    print(refused.status, refused.detail)     # 401 invalid credential
```

| Module | What it answers |
|---|---|
| `roles` | what a role name means; unknown, blank or malformed is the least privileged |
| `resolvers` | which caller and which company a request is; it believes the request only by a named option |
| `tokens`, `login` | who a signed token names, and whether that login still is what the token says |
| `guard`, `fastapi_auth` | may this caller make this call; every company it names is the caller's own, and a route in no list is the platform's |
| `request_path`, `request_body` | the full path of a route, with its mounts and prefixes; the companies a JSON body names |
| `internal_calls` | a credential that lives for one call: one company, one method, one route |
| `marking` | who may give or take a role or a persona; no rule means no |
| `grants` | who may reach a persona that administers |
| `company_status` | may this company still be served; what cannot be read is switched off |

[docs/GUARD.md](docs/GUARD.md) says what a host declares for the guard to look in the right place.

Every way of loosening one of these is an option with a name, armed by the literal `True`, and its
docstring says why it is unsafe.

## Design

| Principle | How |
|---|---|
| Infra-agnostic | no env reading, no globals; host injects keys/secrets/limits |
| Fail-loud | raises on missing backend / bad key / tamper — never fails open |
| Deps-minimal | every module imports with the stdlib alone; each package it can use is an extra |
| Core signals, host decides | `GuardResult` verdict, not rendered text |
| Constant-time | every secret comparison via `hmac.compare_digest` |

See [docs/HOST_INTEGRATION.md](docs/HOST_INTEGRATION.md) and [LOGGING.md](LOGGING.md).

## The Cogno ecosystem

`cogno-aegis` is one organ of **[Cogno](https://github.com/sudoers-ai)** — a family of
small, composable, Apache-2.0 libraries that together form a complete
conversational-agent platform. Each library owns a single concern and stays
infra-agnostic; a **host** assembles them into a running agent:

![The Cogno ecosystem](docs/assets/cogno-ecosystem.svg)

The open-source libraries are the organs; the **host is the body** that joins
them. Our reference host — `cogno-host`, with its `cogno-ui` dashboard — is the
private product layer, but it holds no special powers: everything it does rides
on the public seams documented in each library's `docs/HOST_INTEGRATION.md`, so
you can assemble a body of your own.

## Development

```bash
pip install -e ".[dev]"
ruff check cogno_aegis tests examples
mypy cogno_aegis
pytest tests/unit -q --cov=cogno_aegis
```

## License

Apache-2.0
