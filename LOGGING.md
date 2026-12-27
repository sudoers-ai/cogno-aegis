# Logging in cogno-aegis

This library follows the Cogno house rule: **libraries emit, the host configures.**

- Each module does `logger = logging.getLogger(__name__)` and emits lazy
  `key=value` messages. The library installs **no** handlers/formatters and never
  calls `basicConfig`.
- The host attaches its handler (tenant/timestamp filter + formatter) to the real
  root logger and sets the level per package, e.g.
  `logging.getLogger("cogno_aegis").setLevel(logging.INFO)`.

## Level policy
- **ERROR** — one line: the last one-time code the whole deployment has for the day was
  just taken (`recovery.code_hold`), and no company gets another until the day ends.
  Nothing else is one: a security primitive **fails loud by raising**
  (`CryptoUnavailableError`, `DecryptionError`), not by logging an error and continuing.
- **WARNING** — a guard tripped (input rejected for length/audio duration, a crisis
  pattern matched, a one-time code asked for after the last try, a gateway refused); or
  a one-time code did not leave; or
  a recovery flow met a record or a callback that failed; or the store of used OAuth
  states failed, or a guard could not read its own key, or was built with a key that
  nobody holds or open on purpose; or a password hash could not be checked; or a caller
  was refused, or a check on one could not be made.
- **INFO** — `recovery.invites`: an invite was issued, sent again or cancelled; `asgi`: one
  line when a gateway guard is built closed.
- **DEBUG** — none.

The crypto and hmac primitives are deliberately silent: they never log keys, secrets,
signatures, plaintext, or the user input they screen.

## What gets logged
- `cogno_aegis.input_guard` — WARNING `event=text_rejected` (with `length`/`limit`),
  `event=audio_rejected` (with `duration`/`limit`), `event=crisis_detected` (with
  `locale` only — **never the matched text**).
- `cogno_aegis.oauth` — WARNING `event=oauth_state_unclaimed` (with `error`, the class of the
  failure: the store of used states raised, and the callback was refused). Never a state, a token
  or what a browser holds.
- `cogno_aegis.asgi` — WARNING `event=internal_key_unreadable` (with `error`, the class of the
  failure: the function that returns the key raised, and the request was refused);
  `event=internal_no_key` (with `reason`: `missing` or `blank`; once, when the guard is built);
  `event=internal_open_to_local` (once, when the guard is built with `local_without_key`);
  `event=gateway_denied` (with `header`, the name the host gave it, and `reason`: `missing`,
  `mismatch` or `closed`); `event=gateway_open` and `event=gateway_blank_secret` (with `header`;
  once, when the guard is built). INFO `event=gateway_closed` (with `header`; once, when the guard
  is built). Never what a header held, a path or an address, nor a key or how long it is.
- `cogno_aegis.accounts` — WARNING `event=bcrypt_unavailable` (with `reason`: `not_installed`, the
  `bcrypt` extra is missing, or `switched_off`, the host said it holds no such hash; the login was
  refused). Never an address, a name, a password or a hash.
- `cogno_aegis.principals` — WARNING only, and only closed words, the class of a failure and the
  template of a route. A token, a role as it was sent, an id, an address, a company or a path never.
  A host that wants them in its audit reads them from the exception its `on_refused` receives.
  - `.guard` — `event=access_denied` (a 401; `reason`: `missing_credential`, `invalid_credential`,
    `call_invalid`, `expired`, `bad_signature` or `malformed`; `error`: a class, or `none`);
    `event=access_forbidden` (a 403; `scope`: `tenant`, `global`, `role`, `call`, `credential`, or
    `route` when the full path of the route cannot be told; a 413 is `body_size` and a 408
    `body_time`; `method`: a known one, or `other`;
    `route`: the full template); `event=call_check_failed` (with
    `error`: the door of a per-call credential could not answer, and the call was refused).
  - `.tokens` — `event=short_secret_allowed` (each time a guard or a verifier is built with the option
    that accepts a short secret; `class`: which of the two, and never how long the secret is).
  - `.login` — `event=access_denied` (`reason`: `inactive_login`, or `claims_stale` with `fields`,
    the names of the claims that differ); `event=access_unavailable` (a 503; `reason`:
    `login_store_error`, with `error`); `event=refusal_hook_failed` (with `error`: the host's
    `on_refused` raised, and the refusal stood).
  - `.marking` — `event=marking_refused` (with `rule`, the name the host gave it or `no_rules`, and
    `error`: a class when the rule itself failed, or `none`).
  - `.resolvers` — `event=reserved_id_refused` (a request named an id that is the server's);
    `event=identity_patch_refused` (with `reason`: `no_user_id`).
  - `.company_status` — `event=company_status_unreadable` (with `error`: the company was taken for
    switched off).
- `cogno_aegis.crypto` / `cogno_aegis.hmac_auth` — nothing.
- `cogno_aegis.recovery.code_hold` — WARNING `event=code_hold_locked` (with `tenant`),
  `event=code_hold_no_more_codes` (with `tenant` and, in `limit`, whose count refused the code:
  `person`, `mailbox` or `company`; `company_day` or `platform`, the codes of one UTC day, of the
  company or of the whole deployment; `person_sends`, `mailbox_sends` or `company_sends`, how often
  the code service was asked to send, whatever it answered),
  `event=code_hold_not_sent` (with `tenant` and, in `error`, the exception class of the code service,
  or `refused` when it answered anything but `True`),
  `event=code_hold_unreadable` (with the exception class in `error`),
  `event=code_hold_count_unreadable` (with `error`, the class of the failure of the store, or of what
  it answered: the limit was taken for reached, or what was counted was not given back).
  ERROR `event=code_hold_platform_ceiling` (with `tenant`, the company of that code, and the number
  in `limit`: the last code the deployment has for the UTC day was just taken).
- `cogno_aegis.recovery.reset` — WARNING `event=password_link_unreadable`,
  `event=password_link_kept` (both with the exception class in `error`).
- `cogno_aegis.recovery.invites` — INFO `event=invite_changed` (with `action` and the
  number in `invite`); WARNING `event=invite_audit_failed` (with `invite` and the
  exception class in `error`).
- `cogno_aegis.recovery.login_guard` — nothing: its refusal is the caller's to log.

Keys, passwords, their hashes and marks, passphrases, salts, plaintext, ciphertext, signatures,
tokens, claims, authorization codes, addresses and screened user text are **never** logged at any level.
Neither are one-time codes, reset tokens, invite addresses, e-mail addresses, or who a person is.
