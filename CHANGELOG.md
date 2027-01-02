# Changelog

## Unreleased

### Added

- `cogno_aegis.recovery`, imported by its path: getting in without the usual key.
  - `code_hold` — a conversation that waits for a one-time code (`start_code_hold`,
    `answer_code_hold`, `CodeHoldRules`, `CodeHoldStore`). The code service is narrowed to one
    company and one person, or refused. Tries and codes are counted before they are used, per person,
    and codes per mailbox and per company too (`max_tries`, `max_codes`, `max_codes_per_mailbox`,
    `max_codes_per_company`). A limit is so many places, each free again `count_seconds` after it was
    taken, so no stretch of time holds more than the limit, wherever it begins; `MAX_PLACES` is the
    most. A company and the whole deployment have so many codes in a UTC day as well
    (`max_codes_per_company_day`, `max_codes_per_deployment_day`): past them the outcome is
    `NO_MORE_CODES_TODAY`. A new hold gives none back, a count that cannot be read is a limit reached,
    and a person refused by a count that others filled loses none of their own. A code that did not
    leave is nobody's: a send that raises or does not answer `True` is `NOT_SENT`, leaves nobody
    waiting, and gives the code back to the person, the mailbox, the company and the day; one whose
    request is cancelled on its way counts, as its mail may leave all the same. How often the service is
    asked is counted whatever it answers (`max_sends_per_person`, `max_sends_per_mailbox`,
    `max_sends_per_company`, `sends_seconds`). `mail_new_code` is for a service that stores a code
    before it mails it: the code that arrived stays good until another one leaves.
    `CodeHoldStore.once` is for a question a host asks once. A hold is opened in one step and taken in
    one step before anything is granted. `make_role_elevation` gives a guest a staff role and never
    lowers one.
  - `reset` — `PasswordResets`, the one-use link that gives a login a new password while the login has
    the password and the address the link was asked under. `confirm(token, current=, change=)` is the
    one way to use a link, and `read` answers only the id of its login. A host MUST call
    `address_changed` on every change of a login's address. The store keeps a digest of the token, a
    mark of the password, a mark of the address that only the token can test, and the time the link
    ends.
  - `invites` — the invite a new company starts from: `InvitePolicy`, `InviteTerms`, `take_invite`,
    `InviteStore` / `InMemoryInviteStore`, `InviteDesk`, `InviteGrammar`.
  - `login_guard` — `LoginFailureGuard`, which spaces out the password checks of one account.
  - `stores` — `KeyValueStore`, `RedisKeyValueStore` (the host's client, Redis 6.2 or later) and
    `ProcessMemoryStore`, which nothing falls back to. `take` gives a value to one caller only, and
    `decr` takes one back from a live count.
  - `addresses` — `company_domain_matches` against the domains a company declared,
    `company_domain_problem` (`not_a_domain`, `public_provider`), `email_domain`, `mask_email`,
    `name_for_mail`. `checked_domains` reads the domains a company declares, or raises `DomainRefused`
    with one of four codes, and `normalized_domain` reads one; both need the new `domains` extra
    (`idna`). `is_public_email_domain` reads `PUBLIC_EMAIL_DOMAINS`, which knows more providers, and
    `PUBLIC_EMAIL_BRANDS`, those that open a domain in each country.
- `LOGGING.md` lists the events of `recovery`, and a test keeps the list equal to the code.
- `cogno_aegis.oauth`: a tenant's OAuth grant. `OAuthVault` (protocol) and `InMemoryOAuthVault`
  keep the app credentials and the tokens, encrypted by the cipher they are given;
  `sign_oauth_state` / `verify_oauth_state` are a signed, time-bound `state` that is good once and
  only in the browser it was minted for (`UsedStates`, the protocol of the store a host keeps for
  it, and `InMemoryUsedStates`);
  `google_client_credentials`, `build_google_auth_url` and `exchange_google_code` are Google's
  side of the flow (`httpx`, from the new `oauth` extra); `holds_scope`, `granted_scopes`,
  `missing_scopes` and `feature_status` read a grant against scopes the host passes.
- `cogno_aegis.asgi`: `InternalOnlyMiddleware` answers a set of paths, in whatever way they are
  written, to the holder of a key, and the 404 of a path that is not there to everybody else;
  `added_paths` are the paths a plugin mounted. A request that only looks local
  (`is_internal_request`) needs the key too, unless `local_without_key` is the literal `True`. A path
  that may lead somewhere else than it says (a `..`, a backslash, a NUL, or an escape that hides one)
  is refused whatever it is for. The first 64 segments and 8192 characters of a path are compared, and
  one that they do not tell from a guarded path is refused. No dependency.
- `cogno_aegis.asgi.GatewayOnlyMiddleware` lets in only the gateway holding a shared secret. With no
  secret the paths are not there (one 404 for every method and body), unless `open_without_secret`
  is the literal `True`. `make_gateway_guard` is the same rule as a FastAPI dependency (new
  `fastapi` extra).
- `cogno_aegis.accounts`: login accounts. `hash_password` / `verify_password` (PBKDF2, and bcrypt
  hashes from elsewhere with the new `bcrypt` extra) and `needs_rehash`, `Account`, `checked_login`
  (the same work for every answer), the `AccountStore` protocol and `InMemoryAccountStore`. An
  address somebody else typed is not proven until a password is set through what was mailed to it,
  and the proof is that address (`confirmed_address`): until then the account opens nothing and does
  not hold the address (`stored_address`, `read_address`). `ScopedCodeStore` keeps the one-time codes
  of one door, and of one company, apart from every other's. No password is cut: one with a NUL in it
  or longer than 4096 bytes is refused, and one longer than the 72 bytes bcrypt reads matches no
  bcrypt hash.
- `AccountConflictError` (a closed reason, never the address; also a `ValueError`).
- `OAuthExchangeError` (a closed reason and the HTTP status, nothing of the request or the
  answer) and `MissingExtraError` (which extra to install; also an `ImportError`).
- `is_blank_secret`: is this no secret at all? Absent, empty, or nothing but whitespace, zero-width
  characters and NULs. The route guards warn when they are built with one, and
  `InternalOnlyMiddleware` also when `local_without_key` is on.
- `cogno_aegis.principals`: who is calling, and what they may do. The host's tables (roles, routes,
  rules) are arguments; what the library fixes is that every doubt is a refusal.
  - `RoleSet` and `LoginRoles`: one normalisation of a role name and an exact comparison after it.
    A role that is missing, malformed or not in the set is the least privileged, and
    `is_declared_least` tells the least role by its own name from a name nobody declared.
  - `HeaderIdentityResolver`, `StaticTenantResolver` and `ApiKeyTenantResolver`: from a request to a
    caller and a company. What a request says of its own caller, role or company is believed only by
    a named option, and a key of one company with the name of another is refused. `ServerMark` marks
    the server's own requests, `in_reserved_ids` keeps an id for them, and `InMemoryIdentityStore` is
    the directory for tests.
  - `TokenVerifier` checks the signed token of a login (new `jwt` extra) and `ActiveLoginCheck`
    reads the login again: gone, switched off or changed is a 401, and a store that fails a 503.
  - `AccessGuard`: may this caller make this call. Every company the call names, in the path, in the
    query and in the body, is the caller's own, or the call is refused. A route in no list of the
    `RouteTable` is the platform's, a read of a company is its administrator's unless it is in
    `open_reads`, and a guard with no credential to check does not start (`NoCredentialError`). A
    service key has at least 32 bytes, and one of nothing but blanks (`is_blank_secret`) is refused
    whatever its length, as the secret of the tokens is. A route is decided by its full path, with
    every mount and every prefix, and one whose full path cannot be told is refused. A company in a
    body is read from `application/json` alone, up to 64 KiB (`413`) and for 5 seconds (`408`).
    `principals.fastapi_auth` turns it into FastAPI dependencies (the `fastapi` extra).
  - `CallCredentials`, `CallPolicy` and `LinkCallCredentials`: a credential that lives for one call
    and names its company, its method and its route.
  - `check_marking_authority` with `MarkingRule` and `AdminMarks`: who may give or take a role or a
    persona. With no rule for a write, or with one that fails, the answer is no.
  - `admin_reach` and its family: who may reach a persona that administers.
  - `company_disabled`: a company that cannot be confirmed active is switched off, and so is one the
    store does not know.
- `LOGGING.md` lists the events of `principals`, and a test keeps the document and the code the same.
- `docs/GUARD.md`: what a host declares for the guard to look in the right place.

### Breaking

- **A blank secret signs nothing, verifies nothing and matches nothing.** Blank is empty, or nothing but
  whitespace, zero-width characters and NULs (`is_blank_secret`).
  - Accepted before, refused now: `hmac_verify` answered `True` to a signature made with the blank it was
    given, and anybody can make one with the empty key (which a key of NULs is too, to HMAC);
    `compare_secret` answered `True` to two equal blanks, `compare_secret("", "")` among them. Both
    answer `False`. `hmac_sign` signed with a blank and now raises `ValueError`.
  - Who is affected: only a deployment whose secret was left blank, or holds only whitespace or the
    like. Every other secret signs, verifies and matches byte for byte as before.
  - What to do: set the secret. An application that relied on an empty secret meaning "no check" now
    gets a refusal, and has to make that decision itself, before it asks.

## 0.1.1 — 2026-11-11

### Fixed

- `hmac_verify` no longer raises `TypeError` when the signature header carries a non-ASCII
  byte. The signature arrives from outside, so an attacker could turn a signed route into a
  500 by sending a header with a non-ASCII character (`hmac.compare_digest` rejects a `str`
  with non-ASCII code points). The comparison is now done as bytes — a non-ASCII signature
  is simply invalid and returns `False`, keeping the check constant-time and total.

## 0.1.0 — 2026-07-25

First public release on PyPI.

Pure security primitives for the Cogno stack — AES-256-GCM encryption at rest, constant-time HMAC/secret verification, and a neutral input-size + crisis screen. Host-injected, fail-loud, deps-minimal.
