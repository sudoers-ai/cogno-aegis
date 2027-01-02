# Host integration — cogno-aegis

cogno-aegis is the **pure security core**: it gives you primitives, you wire them
into your app. The library reads no environment, owns no keys, and makes no policy
decisions — all of that is the host's job. This guide shows the seams.

## 1. Encryption at rest

The host owns the key material and where it comes from (env, KMS, vault). aegis
just transforms plaintext ↔ ciphertext.

```python
import os
from cogno_aegis import Cipher

# Option A — raw 32-byte key (e.g. from a KMS data key)
cipher = Cipher(key=os.environ["APP_DATA_KEY"].encode()[:32])

# Option B — derive from a passphrase (PBKDF2-HMAC-SHA256, host supplies the salt)
cipher = Cipher.from_passphrase(
    os.environ["COGNO_ENCRYPTION_KEY"],
    salt=b"my-stable-deployment-salt",   # stable per deployment → stable key
)

# Store encrypted, decrypt on read:
row.oauth_token = cipher.encrypt(token)        # "ENC:v1:…"
token = cipher.decrypt(row.oauth_token)        # pass-through if not "ENC:v1:"
```

Notes:
- Build the `Cipher` **once** at startup and reuse it (it is stateless & thread-safe;
  each `encrypt` generates a fresh nonce).
- `decrypt` raises `DecryptionError` on a wrong key or tampered data. Decide your
  policy (fail the request, alert, re-key) — aegis will not swallow it.
- Install the extra: `pip install "cogno-aegis[crypto]"`. Constructing a `Cipher`
  without `cryptography` raises `CryptoUnavailableError` (it will not silently store
  plaintext).
- The `ENC:v1:` envelope matches the parent cogno format, so previously-encrypted
  values decrypt unchanged after migration.

## 2. Webhook / signature verification

aegis provides the constant-time primitives; the host (or an edge lib like
cogno-gateway) maps them onto its transport headers.

```python
from cogno_aegis import hmac_verify, compare_secret

def verify_webhook(headers, body, *, secret, api_key):
    # Mode 1: HMAC-SHA256 body signature (preferred)
    sig = headers.get("x-hub-signature-256", "")
    if secret and sig:
        return hmac_verify(secret, body, sig)          # "sha256=…" style; a header
        #                                                # with non-ASCII bytes returns
        #                                                # False, it never raises
    # Mode 2: shared API key header (fallback)
    got = headers.get("apikey", "")
    if api_key and got:
        return compare_secret(got, api_key)
    # No secret configured: that is a host policy call (fail-open in dev,
    # fail-closed in prod) — aegis does not decide it for you.
    return not is_production
```

**What a caller must not assume: that an empty secret means "no check".** A blank secret verifies
nothing, whatever the signature, and matches nothing, another blank one included; `hmac_sign` raises
`ValueError` for it, and so may code of yours that signs with a variable nobody set. If a deployment
has no secret on purpose, decide that before you ask, as the last line of the example does. An
environment variable that holds only spaces is not that case: `if secret` is true for it, and the
delivery is then refused. `is_blank_secret(value)` says it at start-up, where it is easier to notice.

Blank is empty, or nothing but whitespace (as `str.isspace` has it), characters that only format text
(the zero-width space, a byte order mark, the soft hyphen) and NULs, in any mixture. `None` is blank to
`is_blank_secret`, and to the other three an `AttributeError`, as any other thing that is not a string.

> cogno-gateway already implements this per channel; aegis is the shared
> cryptographic floor those verifiers can sit on (de-dup at your discretion).

## 3. Input guard

Inject your limits and (optionally) the crisis data; render the message yourself.

```python
from cogno_aegis import InputGuard, GuardCategory
from cogno_aegis.safety import DEFAULT_CRISIS_RULES, DEFAULT_CRISIS_MESSAGES

guard = InputGuard(
    max_chars=int(os.getenv("MAX_INPUT_CHARS", "1000")),
    max_audio_seconds=float(os.getenv("MAX_AUDIO_SECONDS", "30")),
    crisis_rules=DEFAULT_CRISIS_RULES,          # opt-in; or your own CrisisRule list
)

def screen(text: str) -> str | None:
    v = guard.check_text(text)
    if v:                                       # truthy GuardResult == passed
        return None
    if v.category is GuardCategory.CRISIS:
        return DEFAULT_CRISIS_MESSAGES.get(v.meta["locale"], DEFAULT_CRISIS_MESSAGES["en"])
    if v.category is GuardCategory.TOO_LONG:
        return f"Message is {v.meta['length']} chars; limit is {v.meta['limit']}."
    return "Input rejected."
```

Before downloading/transcribing audio, gate on duration:

```python
v = guard.check_audio_duration(reported_seconds)
if not v:
    reject(f"Audio over {v.meta['limit']}s limit.")
```

### Crisis data is heuristic, not clinical

`DEFAULT_CRISIS_RULES` only catches **unambiguous** self-harm phrasing (it ignores
subtle/indirect language by design) and `DEFAULT_CRISIS_MESSAGES` are Brazil/US
samples. **Review, localize, and pair them with a real human-escalation path**
before production. Subtle cases should be caught by a downstream NER/LLM layer.

## 4. Recovery: codes, reset links, invites and the login brake

`cogno_aegis.recovery` decides; the host keeps the logins, sends the mail and writes the words.

### The store

`RedisKeyValueStore(client, prefix="...")` takes a `redis.asyncio` client made with
`decode_responses=True`. Give each use its own prefix. `ProcessMemoryStore()` is for tests and for a
single process: with two workers a code sent by one is unknown to the other, and wrong tries are
counted per worker.

**Redis 6.2 or later is required**, with a client that has `getdel`: a hold is taken with `GETDEL`, so
that of right answers in flight together one is granted. On an older server the right code is compared
and spent, and then taking the hold raises: the person is given nothing, and so is everybody after
them. It fails closed, and to the people it looks like a code that is never right. Ask once when the
process starts, and do not start without it:

```python
await RedisKeyValueStore(redis, prefix="hold:").take("start-check")     # raises where GETDEL is missing
```

A store of your own implements the eight calls of `KeyValueStore`, `add`, `take`, `incr` and `decr` in
one step each.

### The domains a company declares

```python
from cogno_aegis.recovery import DomainRefused, checked_domains

try:
    own_domains = checked_domains(typed, of_others=declared_by_the_others, most=3)
except DomainRefused as refused:
    return my_words[refused.code].format(domain=refused.domain[:60])   # nothing was stored
```

- Needs the `domains` extra (`idna`); without it the call raises `MissingExtraError`.
- What comes back is what you store: lower case, the `xn--` form, each once. One refused domain refuses
  the whole list. The codes are `not_a_domain`, `public_provider`, `taken` and `too_many`.
- `of_others` has no default: leave the company's own domains out of it, and say `()` when there is no
  other company. Two companies that declare the same domain at the same moment are for your store to
  settle, with a unique index or a lock.
- `refused.domain` of a `not_a_domain` is what the person typed, whole: cut it and escape it before you
  show it, and do not log it.
- `is_public_email_domain` is the question behind `public_provider`. It reads `PUBLIC_EMAIL_DOMAINS` and
  every country of `PUBLIC_EMAIL_BRANDS`. To refuse more, pass
  `public_domains=PUBLIC_EMAIL_DOMAINS | {"mail.example"}`, here and to `company_domain_matches`.

### A code in a conversation

```python
rules = CodeHoldRules(scope=my_scope, max_tries=5, max_codes=3, resend_words={"resend"})
holds = CodeHoldStore(RedisKeyValueStore(redis, prefix="hold:"), ttl_seconds=900)

hold = await holds.get(tenant_id, person_id)           # for every message, before anything else
if hold is not None:
    outcome = await answer_code_hold(hold, text, store=holds, codes=codes, rules=rules,
                                     on_verified=raise_role)
    if outcome is CodeOutcome.LOCKED:
        await holds.clear(tenant_id, person_id)        # their next message is an ordinary one
    return my_words[outcome]
if role == "VISITOR" and asks_for_access(text) and company_domain_matches(person_email, own_domains):
    outcome = await start_code_hold(holds, codes, rules, tenant_id=tenant_id,
                                    identity_id=person_id, email=person_email)
    if outcome in (CodeOutcome.SENT, CodeOutcome.NOT_SENT):
        return my_words[outcome]                       # only SENT waits for a code
    # any other: no hold was opened, and this is an ordinary message
```

- **A code is offered to a visitor who asks for it.** Whoever already has the role is asked for
  nothing: without the first condition every message of an employee with no open hold sends a code.
- `own_domains` are the domains the company DECLARED. With none declared nobody is from the company
  by domain. Read a declaration with `checked_domains` (below), and make the company prove it: the
  list of consumer providers only refuses. Never take the domain of the company's own mailbox for one.
- `codes` is your one-time-code service (`send(email)`, `verify(email, code)`). It compares in
  constant time and spends the code it accepts.
- **`send` answers `True` only when the mail transport ACCEPTED the message for that address.** Look at
  what your transport says of the recipient and return that: a service that answers `True` because
  nothing was raised tells the person «sent» about a code that never went. Anything but `True` is
  `NOT_SENT`, and so is an exception: `send` may raise without harm, and `event=code_hold_not_sent` has
  its class. The hold that was beginning is closed, one that was open stays open, and the code costs
  nobody anything: the person, the mailbox, the company and the day have it back. What stays counted is
  how often your service was asked, whatever it answered. That is what bounds a mail server that fails:
  `max_sends_per_person`, `max_sends_per_mailbox` and `max_sends_per_company`, and past them the answer
  is `NOT_SENT` too.
- **A mail nobody answered for may have left.** A cancellation is raised, and closes the hold that was
  beginning; if your service had been asked for the code, that code counts. A `send` that gives up
  waiting for the mail server and raises, or answers `False`, costs nobody a code, also when the server
  had the message already: what one mailbox may then get is `max_sends_per_mailbox`, ten in fifteen
  minutes and not five in an hour, and one company `max_sends_per_company`, forty and not twenty, with
  no limit of the day. So answer `True` when your transport had handed the message over and only the
  answer did not come: that code counts, and it works if it arrives. And give the transport a time limit
  well under `sends_seconds`.
- **A service that stores the code and THEN mails it, and answers `True` whatever happened to the mail**,
  goes through `mail_new_code` in the `send` you write. It believes the mail carrier, and it lets what
  the service stored be written only after the mail left, so the code that did arrive stays good when
  the next one does not leave:

  ```python
  class MyCodes:                                       # a CodeService over a service like that
      def __init__(self, service):
          self.service, self.store = service, service.store

      async def send(self, email, *, sender=None):
          return await mail_new_code(self.service, email, sender)

      async def verify(self, email, code):
          return await self.service.verify(email, code)
  ```

  It needs three things of that service: `send(email, sender=...)` hands the mail to that `sender`,
  `sender` is the carrier it has by itself, and `store` is where `send` writes, with `set` and `delete`
  alone. `my_scope` then answers another `MyCodes`, over the narrowed service. Show its `store`, as
  here: a purpose that got no keys of its own is refused by it.
- `my_scope(codes, purpose)` answers the same service over keys of its own for `purpose`. A service
  that cannot be narrowed raises `CodesNotScopedError`: a code sent for another door would open this
  one.
- `on_verified` answers `True` only when the person now has the access. `make_role_elevation` builds
  one. The hold is over before it is called, so of right answers in flight together one is granted, and
  when it raises the person begins again.
- **`LOCKED` is a state, and the sentence is yours.** The person has had their tries. Until one of them
  is old enough no code opens a hold of theirs, the right one included, none is sent and no hold is
  begun: say that they may try again later, and not whether the code was right. The hold is yours to
  end, with that sentence: until then what they write is still read as a code.
- **`NO_MORE_CODES` says that no code goes out for now, and `NO_MORE_CODES_TODAY` that none does until
  the UTC day is over.** Where a hold is open, the last one that arrived still works. A person refused by
  a count that others filled has lost none of their own. The log names the count that refused.
- **A limit is so many places.** Each try, each code and each time the mail is asked for takes one, a key
  of its own in the store, and that one is free again when ITS time is over: `count_seconds`, or
  `sends_seconds` for the mails of a mailbox and of a company. So no hour holds more than the limit,
  whenever it begins. A place costs one read, and `MAX_PLACES`, a hundred, is the most a limit may have.
  The two limits of the day are one number each, of the UTC day, and may be higher. A store that raises
  in one of these calls, or answers anything but what `KeyValueStore` says, is a limit reached:
  `event=code_hold_count_unreadable`.
- `await holds.once("which_address", tenant_id=..., identity_id=...)` is `True` one time an hour, or in
  the `count_seconds` you pass, for that person in that company: for a question you would otherwise put
  at their every message.
- An open hold has the e-mail address and the name in it until it ends. Counts keep digests and ids.

#### How likely a guess is

A six-digit code is one in a million at each try. With `max_tries=5`,
`max_codes=3` and a hold of 900 seconds, for somebody who writes without a pause:

| Who tries | `count_seconds` | in an hour | in a day | chance in a day |
|---|---|---|---|---|
| one person | 3600, the default | 5 | 120 | 0.012% |
| one person | 900 | 20 | 480 | 0.048% |
| many people, one mailbox | 3600 | 25 | 600 | 0.06% |
| many people, one company | 3600 | 100 | 1,500 | 0.15% |

The last two lines come from `max_codes_per_mailbox=5`, and from `max_codes_per_company=20` with
`max_codes_per_company_day=300`: who has no code has nothing to try, so the codes of an hour, or of a
day, times five are their guesses. A higher number raises that line in proportion: keep that number near
what the company really needs, or put a limit of your own before `answer_code_hold`. The day of a
company is the UTC day, and the twenty-four hours around a midnight may hold what the hours allow,
2,400. All the companies together have `max_codes_per_deployment_day=3_000`: 15,000 guesses, 1.5%. Every
count is of one deployment and needs one store: with `ProcessMemoryStore` in two workers each number
doubles.

#### What a stranger can use up

The same ceilings that keep a guess unlikely can be filled by people who guess nothing. Whoever can
name a mailbox can use up its codes for an hour. And whoever can write an address in a domain of the
company can use up the company's: with `max_codes=3` and the default of 20, **seven strangers take
every code of the hour, and whoever of the company's people comes after them receives none until it
ends**. The same seven, coming back every hour, take the 300 of the day in fifteen, and then the company
sends none until midnight UTC. With `max_codes=3` and the defaults:

| `limit=` in the log | how many | who can use them up | who goes without | answered |
|---|---|---|---|---|
| `mailbox` | 5 codes in an hour | two people who name it | that mailbox | `NO_MORE_CODES` |
| `company` | 20 codes in an hour | seven people | that company | `NO_MORE_CODES` |
| `company_day` | 300 codes in a UTC day | the same seven, in fifteen hours | that company | `NO_MORE_CODES_TODAY` |
| `platform` | 3,000 codes in a UTC day | the same at ten companies | every company | `NO_MORE_CODES_TODAY` |
| `mailbox_sends` | 10 mails asked for in 15 minutes | two people, while its mails fail | that mailbox | `NOT_SENT` |
| `company_sends` | 40 mails asked for in 15 minutes | eight people, while the mails fail | that company | `NOT_SENT` |

`person` and `person_sends` (three codes, and five mails asked for, in an hour) are used up only by the
person who goes without. With these defaults the three with `_sends` are reached only by mails that do
not leave, or that nobody knows to have left. Whoever is refused by a count that others filled loses
none of their own codes, and nobody gets in: it is a lock-out, not an opening. The defaults stay on that
side on purpose. What to do about it:

- **Alarm on `event=code_hold_no_more_codes` with `limit=company` or `limit=company_day`.** Either the
  company is bringing in many people today, or somebody is using up its codes; `tenant` says which
  company.
- **Wake somebody up for `event=code_hold_platform_ceiling`**, an ERROR: the last code the deployment has
  for its day was just taken, and no company gets another until midnight UTC. That number is there for a
  failure of the deployment itself. Keep it far above what the companies send together, and raise it as
  they grow.
- **`limit=company_sends`, or many `event=code_hold_not_sent`, is a mail server that fails**, or somebody
  who gives addresses it refuses. Nobody loses a code by it. Where the codes of a company were raised and
  its sends were not, it is the crowd of a good day.
- **An administrator raises the number by hand**, once they know what it is, by building the rules of
  that company with a larger `max_codes_per_company` or `max_codes_per_company_day`, and puts it back
  afterwards. `max_sends_per_company` goes up with them: 40 mails in fifteen minutes are all it gets,
  whatever its codes, and with `max_codes_per_company=100` alone sixty of a hundred people who ask
  together are told `NOT_SENT`. Nothing here raises a number by itself, and the guesses of the table grow
  with it.
- **Do not make a code the only way in.** Let an administrator give the role directly.

### A reset link

Answer a request the same way for every address, before looking it up, and call
`PasswordResets.mail` after the answer has gone; otherwise the answer, or its time, says who has a
login. In the page, read the token from the fragment and send it in the body. `confirm` is the one way
to use a link and needs two calls of yours: `current(account_id)`, the `ResetAccount` as it is stored
now, `None` for a login that is not active, and `change(account_id, expected_hash, address)`, ONE
statement that writes only while the login still has that hash AND that address
(`UPDATE ... WHERE id = ... AND password_hash = ... AND email = ...`). `address` is where the link was
sent: it has just been proven, and nothing else has.

**You MUST call `address_changed(account_id)` on every change of a login's address**, in the same act as
the write and whoever makes it: the person, an administrator, an import, a script. A link is tied to
the address it was sent to, so it opens nothing while the login has another one, called or not. But
without the call a link sent to the old address **comes alive again when the address is changed back**
before the link ends, for whoever reads that mailbox or kept that mail. The library does not see your
table and cannot notice by itself. The call ends every link the login was sent until then.

`read(token)` answers only the id of the login a live link is for, to show a page with. It proves
nothing: never change a password on the strength of it.

### An invite

`take_invite` reserves, then create the company, then `store.spend(invite, tenant_id,
now)`; on any failure `store.release(invite)`. A persistent `InviteStore` makes each change of state
one conditional write (`UPDATE ... WHERE state = ... RETURNING ...`): that write is what makes one
invite open one company. Check who may issue one before calling `InviteDesk`.

### The login brake

Key `LoginFailureGuard` by a digest of the folded address, ask `admit` before
looking the login up, and answer its `False` exactly like a wrong password. It counts per process.

### What is logged

The events are in `LOGGING.md`; none carries a code, a token, an address
or a person. Keep it so in the callbacks: an exception text of yours is never logged, only its class.

## 5. OAuth grants

`cogno_aegis.oauth` holds the whole of a consent except the two routes, which are yours.

**It is a grant of access to a provider's account, not a login**: it never says who the person at the
browser is, so do not open a session from it. No ID token is read, so there is no `nonce`, no
verified e-mail and no hosted-domain (`hd`) check; and there is no PKCE, because the code is
exchanged by a server that holds the client's secret.

**One OAuth client for several companies is weaker than one for each.** A code is good only with the
client it was issued to, so with a client per company a stolen one opens nothing elsewhere. When the
companies share a client, whoever gets hold of a code before it is exchanged (from a log, a browser's
history, an analytics script on the callback page) can show it in the callback of *another* company,
with a `state` of their own, and that company receives the grant. The `state` proves who began the flow
that comes back, not whose code comes with it; PKCE would tie the two together, and it is not here. If
you share one all the same: exchange the code as soon as it arrives, since it is good once; keep the
query string of the callback out of logs, analytics and `Referer`; and let the callback redirect at once
to a page without it.

```python
from cogno_aegis import generate_secret
from cogno_aegis.oauth import (
    build_google_auth_url, exchange_google_code, google_client_credentials,
    sign_oauth_state, verify_oauth_state,
)
from cogno_aegis.errors import OAuthExchangeError

async def connect(tenant_id):                         # behind your own admin guard
    creds = await vault.get_credentials(tenant_id, "google")
    browser = generate_secret()
    set_cookie("oauth_browser", browser, httponly=True, secure=True, samesite="lax", max_age=300)
    return build_google_auth_url(
        creds.client_id, redirect_uri=CALLBACK, scopes=SCOPES,
        state=sign_oauth_state("google", tenant_id, STATE_SECRET, browser=browser))

async def callback(code, state):                      # public: the browser comes back here
    who = await verify_oauth_state(
        state, STATE_SECRET, provider="google", browser=read_cookie("oauth_browser"),
        used=used_states, max_age=300)
    if who is None or not code:
        return reject()
    provider, tenant_id = who
    creds = await vault.get_credentials(tenant_id, provider)
    try:
        tokens = await exchange_google_code(
            creds, code=code, redirect_uri=CALLBACK, requested_scopes=SCOPES)
    except OAuthExchangeError as exc:                 # exc.reason, exc.status: safe to log
        return reject()
    await vault.set_tokens(tenant_id, provider, tokens)
```

- **The state belongs to one browser.** `browser` is a random value in a cookie, or the id of the
  session the admin is logged in with; a state shown by any other browser is refused. The cookie is
  `SameSite=Lax`: the provider sends the browser back from another site, and a `Strict` cookie would
  not come with it.
- **The state is good once, and you keep the list.** `used_states` implements `UsedStates`, one
  method: `claim(key, ttl_seconds)` answers `True` the first time and `False` afterwards, atomically,
  for every process that may answer the callback. In Redis it is
  `bool(await redis.set(key, "1", nx=True, ex=ttl_seconds))`; in SQL, an `INSERT` into a table whose
  key is unique, with the rows deleted once `ttl_seconds` have passed. Anything but `True`, a failure
  included, refuses the callback. `InMemoryUsedStates` is for one process.
- **The callback says whose it is.** A state minted for another `provider` is refused.
- **Your scopes are arguments.** `requested_scopes` is what the consent URL asked for: a provider
  that does not mention `scope` in its answer granted exactly that.
- **The vault takes a cipher or an explicit `None`.** `InMemoryOAuthVault` is for development and
  tests; a durable one implements `OAuthVault` and encrypts the same four fields (client secret,
  access token, refresh token, scopes).
- **Consent is granular.** `feature_status(tokens, features)` says, per feature, which scope is
  missing. If a scope can also be held through a broader one, write the pair in `supersets`; if
  your older grants never recorded their scopes, pass the list they were asked for as
  `unrecorded`. Without either, only what was recorded counts.
- `google_client_credentials(body)` reads the file Google lets an admin download and refuses with
  one of two reasons (`CLIENT_JSON_MISSING`, `CLIENT_JSON_SERVICE_ACCOUNT`), for you to word.

## 6. Routes only the operator should reach

`InternalOnlyMiddleware` (any ASGI application; no dependency) keeps some paths for whoever holds a
key, and answers the 404 of a path that is not there to everybody else.

```python
from cogno_aegis.asgi import InternalOnlyMiddleware, added_paths

before = list(app.router.routes)
instrument(app)                                       # your observability plugin
app.add_middleware(
    InternalOnlyMiddleware,
    paths=added_paths(app, before),                   # or ["/metrics", "/debug/{name}"]
    key=lambda: os.environ.get("OPERATOR_KEY"),       # read at each request; None = nobody gets in
)
```

- A path is guarded with everything under it, for every method and for WebSockets, and however it was
  written: the guard compares what the router and a file server under it would read. Route templates
  are understood; `"/"` is everything.
- **A path that may lead somewhere else is refused, whatever it is for**: one with a `..`, a backslash
  or a NUL in it, or with an escape left after the server's decoding that hides one of them or an
  absolute path (`%252e%252e`, `/%252Fetc`). When `/files` serves the folder `site`,
  `/files/../site/report.txt` is `/files/report.txt`, and only the file server knows that name. Whoever
  holds the key may still send one; a browser resolves the `..` itself and never does.
- **A long path costs a bounded amount of work.** The first 64 segments of a path are compared, of its
  first 8192 characters. When these say that it is no guarded path, it passes, however long it is; when
  they do not (`/./././` and so on), it is refused like a guarded one. A `root_path` longer than that
  closes the whole application.
- **It compares names, not files.** A file server may give a guarded file another name: a link inside
  the folder, `index.html` under the name of its folder, another case on a file system that ignores it.
  You MUST guard the whole folder, or keep the file out of a folder that is served. And you MUST let
  nobody write in a served folder who may not publish: **whoever can write there can publish**. A link
  they put in it is an open name for a guarded file of the folder, and for any file the process can read
  where the file server follows links out of it. The guard cannot see that.
- **`root_path`**: list a path with the prefix or without it. The guard knows the prefix the server
  gives and the application's own, so add it with `app.add_middleware`, or around the application
  itself; a wrapper that does not show what it wraps (as `.app`) would hide the application's own. A
  guard inside a mount takes the paths with the prefix of the mount (`/t/{tenant}/metrics`) or without
  it. A parameter stands for any one segment, one of the prefix too, so under a `root_path` a list
  that begins with one guards more: `/{tenant}/debug` is then `/debug` as well.
- **A sub-application mounted with a `root_path` of its own is not covered by the parent's list**: with
  `FastAPI(root_path="/sub/v2")` mounted at `/sub`, `/sub/v2/metrics` is its `/metrics`, and it passes
  a parent that lists `/sub/metrics`, so you MUST guard the sub-application itself
  (`sub.add_middleware`) or list its paths whole, as they are asked for (`/sub/v2/metrics`).
- **A proxy that cuts the prefix** (`/served/open` leaves it as `/open`) needs a server that puts it
  back. With `FastAPI(root_path="/served")` alone, the application says it is under a prefix that its
  requests do not have, and an application mounted in it may then read a path from its beginning; the
  guard covers that reading too, and refuses a few open paths. Where `/rooms/{room}/turn` is guarded,
  the room `/rooms/turn` reads 404. Nothing guarded opens. Give the prefix to the server instead
  (`uvicorn --root-path /served`, which writes it in the path as well), or let the proxy pass the path
  on whole. Write it with no slash at the end.
- A path that could not be guarded raises `ValueError` when it is given, and so do an empty list and,
  in `added_paths`, a plugin that added nothing, a list that is not a copy, and a new route with no
  path of its own (a router included whole, a host): list its paths yourself. Call it only when the
  plugin is on.
- If other middleware writes a header on every answer, add the guard before it, so that it runs
  inside it and its 404 carries the same headers as any other.
- `has_bearer_key(scope, key)` is the check on its own.
- What is configured is logged as a warning when the guard is built: `internal_no_key` when the key is
  missing or blank and so nobody gets in with it, `internal_open_to_local` when `local_without_key` is
  on. A function that returns the key is asked at each request, so look at what it reads yourself.

**Behind a reverse proxy or a tunnel** every request comes from this machine, and nothing in it has to
say otherwise: a proxy adds `X-Forwarded-For` and passes on the visitor's `Host` only if it is
configured to. So the guard takes nobody's address for a key. What such a deployment sets:

- `key`, and the scraper sends it, from this machine as from any other;
- `local_without_key` stays off. `local_without_key=True` lets in, with no key, a request with a
  loopback peer, no header of a relay and a `Host` that names this machine
  (`is_internal_request(scope)`). It is for a machine where nothing relays requests to the
  application, a developer's for instance; behind a proxy or a tunnel it can open the paths to
  everybody;
- in the proxy, no route to these paths at all, when nobody outside should call them.

## 7. Routes only your gateway should call

A route that reads the caller's tenant or role from request headers is safe only while nobody but
the gateway that authenticated the caller can reach it. `GatewayOnlyMiddleware` is that boundary: a
secret the two of them share.

```python
from cogno_aegis.asgi import GatewayOnlyMiddleware

app.add_middleware(
    GatewayOnlyMiddleware,
    paths=["/turn"],                                  # as in section 6
    secret=os.environ.get("EDGE_SECRET"),
    header="X-Edge-Key",                              # yours to name
    open_without_secret=os.environ.get("DEV_OPEN") == "1",   # a real bool; anything else is closed
)
```

| secret | `open_without_secret` | answer |
|---|---|---|
| set | (ignored) | 401 unless the header carries it |
| only blanks | (ignored) | 401 to everybody, and a warning when the guard is built |
| missing (`None` or empty) | anything but `True` | 404, and the route runs nothing |
| missing | `True` | open: whoever reaches it is believed |

The table is the state at the time the guard is built, and one log line says when it is closed, open
or given a blank secret. Do not turn a blank secret into `None` before you pass it: with the switch
on, that opens the route to everybody. The answer comes before the router: the same for every method
and whatever was sent, so a closed route is a path that is not there. An OpenAPI schema would still
name it: declare the route with `include_in_schema=False`.

`make_gateway_guard(secret, header=…)` (extra: `fastapi`) is the same table as a dependency of one
route, `dependencies=[Depends(guard)]`. A dependency runs after the router and after the body is
parsed: the route does not run, but another method still reads 405 and a broken body 422. Use the
middleware for a route that may be closed.

### What a host MUST do when it adopts the guards

- **The metrics and the conversation go through a middleware, in every process that serves them.** Where
  the application has a `/metrics`, you MUST list it in `InternalOnlyMiddleware`; where it has a `/chat`
  that believes the tenant or the role it is sent, you MUST list it in `GatewayOnlyMiddleware`. A path
  that is in no list is open, and nothing says so: ask for each one without the key, in a test of yours.
- **The local collector gets a key.** A scraper on the same machine is a caller like any other: you MUST
  give it the key (`Authorization: Bearer <key>`) before the guard goes live, or it reads 404 from then
  on. Do not turn `local_without_key` on for it.
- **The gateway gets the secret first.** You MUST have it send the header before the guard goes live, or
  every conversation reads 401.

## 8. Login accounts

`cogno_aegis.accounts` keeps who may log in. `InMemoryAccountStore` is for development and tests; a
durable store implements `AccountStore`:

- `stored_address(account)` goes in a **unique** column, and `read_address` reads it back. A proven
  account holds the address itself (one in the whole deployment); an unproven one holds
  `unproven:<company>:<address>` (one per company, in nobody's way).
- `(tenant_id, identity_id)` is unique where there is an `identity_id`.
- `change_password` compares and writes in one statement, so of two at once one lands: the account's
  id, that it is active, its hash and, where there is a `confirmed_address`, its address. It is the
  only write that proves an address.
- `authenticate` is `checked_login(await self.get_by_email(email), password, iterations=…,
  bcrypt_cost=…)`: a refusal then costs the same whether or not the address has an account, and
  whatever its hash was made with. Both numbers are the highest you have stored: `iterations` what
  your own hashes are made with (at least `MIN_ITERATIONS`), `bcrypt_cost` that of the hashes you
  brought from elsewhere, or `None` when you hold none. While the `bcrypt` package is installed every
  login pays for one, so take it to `None` when the last one is gone.
- A password has 1 to 4096 bytes and no NUL, and none is ever cut: `hash_password` raises
  `ValueError` for any other, so say so in the form. bcrypt reads 72 bytes: a longer password does not
  match a bcrypt hash you brought, even if the other system made it from the first 72. Its owner sets
  a new one.
- After a login, `needs_rehash(account.password_hash, iterations=…)` says that a hash is an old one;
  the password is at hand, so write a new one with `change_password(..., confirmed_address=None)`.

**What proves an address is the address.** `create(..., confirmed_address=…)` takes the one a code
you have just checked was mailed to, and refuses an account for any other. An administrator who types
somebody else's address passes `None`. The invitation mail carries a link or a code, and the page
behind it calls:

```python
await store.change_password(
    link.account_id, hash_password(new_password), link.password_hash,
    confirmed_address=link.address,      # where THIS link was mailed, read from the link
)
```

Put the address in what you sign, or in the row of the code, when you mail it. Do not read it back
from the account: an administrator may have written another one since, and the link says nothing about
that one. `False` means nothing changed: the account is off, its password or its address is another
one by now, or its address has a proven account. Mail to `account.email` as it is stored, never to
the text somebody typed.

**A code that leaves through a server a company runs does not confirm an address.** The company can
read it, so it could "prove" the address of anybody. Mail the invitation and the sign-up code through
the deployment's own server; what goes out through a company's own is never a `confirmed_address`.

**A code opens one door.** Give each flow that sends one-time codes a view of its own, and each
company its own view of a flow whose mail leaves through that company's server:

```python
sign_up = CodeService(ScopedCodeStore(kv, door="sign-up", tenant_id=None))     # may confirm
notices = CodeService(ScopedCodeStore(kv, door="notices", tenant_id=company_id))   # never does
```

How long a code lives and how many times it may be tried are your code service's to set; the store
keeps the counters apart as well.

**Companies.** `get`, `list_accounts` and `delete` take the company and find nothing outside it, and
a blank one finds nothing at all. `ANY_TENANT` is every company, written out: for the deployment's
own administrator, or for an id that came out of a token you signed.

**Your fields and roles.** Subclass `Account` for fields of your own and pass it as
`InMemoryAccountStore(account_type=…)`. The library gives no role a meaning: `has_role(account,
{"KEEPER"})` takes the set.

## 9. Who is calling: `cogno_aegis.principals`

Build the tables once, at startup. They are yours: the library ships none.

```python
from cogno_aegis.principals import (AccessGuard, ActiveLoginCheck, LoginRoles, RouteTable,
                                    TokenVerifier)
from cogno_aegis.principals.fastapi_auth import make_access_dependency, require_active_login

guard = AccessGuard(
    roles=LoginRoles(admin="OWNER", platform=frozenset({"OPERATOR"})),
    routes=RouteTable(tenant_fragments=("/company/{tenant_id}",),
                      open_reads=frozenset({"/v1/company/{tenant_id}/usage"})),
    tokens=TokenVerifier(settings.token_secret, audience="desk"),
    on_refused=write_audit_line)
logins = ActiveLoginCheck(login_rows, password_mark=mark_of_a_hash)
auth = require_active_login(make_access_dependency(guard), logins, guard)
app.include_router(admin_routes, dependencies=[Depends(auth)])
```

Notes:

- **No secret, no guard.** With nothing to check, `AccessGuard` raises `NoCredentialError`. Do not
  catch it to mount the routes without a guard.
- **A new route is born closed.** One that is in no list of the `RouteTable` needs a global
  administrator, and every read of a company needs its administrator unless its whole template is in
  `open_reads`, the routes of `query_scoped` and `body_scoped` included.
- **A route is its full path.** Write the templates of the tables as the application serves them, with
  the prefix of the router and the path of the mount, and without a proxy's `root_path`. A request
  whose full path cannot be told is a `403` for everybody. [GUARD.md](GUARD.md) has the whole contract.
- **A call names one company, the caller's.** Another one anywhere in it (path, query, body, a name
  that is repeated) is a `403`, and so is a route about a company with none named. For the routes of
  `body_scoped` the dependency reads the body, which has to be `application/json`, up to
  `max_body_size` (a `413`) and for `body_deadline_s` (a `408`); whoever calls `guard.authorize`
  directly passes `RouteCall.body_tenants`. An endpoint that declares its body as a parameter has it
  read by FastAPI first: put the limit of those in front of the application.
- **The endpoint keeps its own check** of the company, as a second lock.
- **What the guard does not see**: a company a route reads in a header or under another parameter
  name, and the rows of a `self_*` route. The endpoint compares them with `principal.tenant_id`.
- **The service key and the token's secret have at least 32 bytes** (`cogno_aegis.generate_secret()`).
  The options that accept a shorter one are for the days it takes to change it, and each start logs
  `event=short_secret_allowed` until they are gone, and never how long the secret is.
- **The token must carry what the login check compares**: `role`, `tenant_id`, `is_global_admin`
  (a boolean) and `pw`, the mark of the password (the same `password_mark` function on both sides).
  Call `logins.forget(user_id)` where a login changes, and this process feels it at once.
- **`login_rows` is yours**: `await login_rows.get(user_id)` is the row of a login (`role`, `tenant_id`,
  `is_global_admin`, `password_hash`, `active`) or `None`. The store of section 8 is not that as it is,
  and handed over it is a `503` for everybody. Wrap it: ask `get(user_id, tenant_id=ANY_TENANT)`, answer
  `None` where `may_log_in` is not `True`, and say `is_global_admin` yourself.
- **A request does not say who it is.** `HeaderIdentityResolver` believes the fields of a request
  only with `trust_request_identity=True` (and `trust_request_role=True`), for a route that only a
  gateway which authenticated the caller can reach.
- **Refusals carry a closed reason and no data.** `on_refused` receives the exception with the
  principal, the actor and the call, for your own audit line. The library logs none of those.
- **Ask `check_marking_authority` first**, before anything that reads a store, in every door that
  creates, edits, switches off or deletes an identity or a login.
- **The caller and the company come from one proof.** An identity does not say of which company it is.
  If you resolve the caller from a token, keep the token's company beside it, and refuse a request
  whose other credential names another.
- **`company_disabled` needs its store.** With no store nobody is served, and
  `serve_without_store=True` is for a command-line entry point. `get` answers `None` for a company it
  does not know, never a default configuration: every company needs its row, the one of a public page
  included.

## 10. Logging

The library emits `key=value` lines: an input rejected, a crisis pattern matched (locale
only, never the text), a limit of `recovery` reached or a record of it that cannot be read, what was
done with an invite, a store of used OAuth states or a function that returns a key
that failed, a gateway refused, a guard built closed, open or with a key that nobody holds, a
password hash that cannot be checked, a caller refused, a check on one that could not be made. It
logs no keys, codes, passwords, secrets, tokens, signatures or plaintext, and nothing a request
carried. Configure level per package:
`logging.getLogger("cogno_aegis").setLevel("INFO")`. See [../LOGGING.md](../LOGGING.md).

## 11. What aegis does NOT do (host / other libs)

- **The tables of roles, routes and rules** — the host's: aegis ships none, and `principals` applies the
  ones you pass. Elsewhere it answers whether an account's role is in a set you pass (`has_role`), and it
  raises a person you count as a guest to the staff role you name, once a code proved the address
  (`make_role_elevation`).
- **Durable stores** — aegis gives the protocols, and stores in memory for development and tests.
  Only the short-lived records of `recovery` have one for production, `RedisKeyValueStore`, over your
  client.
- **Budget/cost guards** and **HTTP routes** — the host's. `cogno_aegis.asgi` decides who reaches a
  route, and has none.
- **Key management / rotation / KMS** — the host owns key lifecycle; aegis only
  uses the key you hand it.
- **Policy** — fail-open vs fail-closed on a missing webhook secret, what to do on
  a `DecryptionError`, the user-facing copy — all host decisions.
