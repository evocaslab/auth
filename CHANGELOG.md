# Changelog

All notable changes to this library. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions: [SemVer](https://semver.org/) (breaking = major, minor while `0.x`).
Every major version carries a __Migration__ line: what a consumer changes to upgrade.

## [Unreleased]

### Fixed: fullwidth characters in an e-mail domain

- `email::normalize` refuses a domain that the IDNA mapping turns into `@`, whitespace, a control character or one of
  `<>,;"` (for example a fullwidth `@`). Before, it returned an address that broke its own rules.

### Fixed: the sliding session cookie of `require_auth`

- The refreshed cookie is percent-encoded, as `CookieJar` reads it, so a token with `%`, `;`, spaces or non-ASCII text
  no longer changes on refresh.
- A handler's own `Set-Cookie` is recognised by its parsed name, so the refresh no longer overwrites a logout written
  in another spelling.
- Docs corrected: device cookie attributes, `has_passkey` on the legacy RP ID, what `raise` and the throttle do, where
  the system clock is read.

### Added: risk-based step-up

- `risk::assess(Observed, hints, Limits, now)` answers how much proof a request asks for, and `risk::methods` which
  step-up methods to offer. Signals only raise the demand; only a fresh `step_up::Grant` satisfies it.

### Changed: device cookie rotation and more alerts

- `device::rotate` gives a known device a new cookie, so a stolen copy of the old one stops being `Known`.
- `device::Attempt::SecondFactorFailed`: a right password with a failed second factor from a new browser alerts.
- New alert mails: `MailKind::{SecondFactorFailed, PasswordChanged, EmailChanged, ProviderLinksChanged}`, each with a
  `RevokeAll` link. The `device` docs now ask for a per-account cookie name, a row cap, and deleting the device rows
  on `AllSessionsRevoked`.
- __Migration__: `device::Attempt` is now `non_exhaustive` (add a `_` arm to a `match`); `MailKind::ALL` has ten
  entries.

### Changed: `prompt=login` in the provider step-up

- `oidc::Provider::begin_step_up` sends `prompt=login` next to `max_age=0`, so a broker asks the provider behind it
  again (Keycloak's SAML broker sends `ForceAuthn` for `prompt=login` only). The docs say what `auth_time` means
  behind a broker.
- __Migration__: nothing for most issuers. If yours refuses `prompt=login`, build the provider with
  `.step_up_prompt_login(false)`.

### Added: logo

- A logo (a letter mark in the family colours), favicon and icon files, built from `brand/brand.yaml`.

Breaking: the next release is 0.13.0 (a minor while `0.x`).

### Fixed

- `secret::Key::from_hex` (and so `Key::from_file`) refuses a `+` sign in a pair; `+f` was read as `0f`, so a damaged
  key file loaded instead of being refused. Valid keys are unchanged.
- `throttle::Throttle`: a full table could drop a key with more attempts and keep one with fewer.
- `mail::LinkUrl::new` validates the host part of the public URL more strictly.
- `second_factor::may_remove`: with passwordless on, a passkey row without an RP ID (it works nowhere) can be removed;
  a blank RP ID written as a space or a dot is no longer counted as a usable key.
- `readiness::check_set` reports an entry whose RP id is an IP address; `readiness::check` accepts an RP id with a
  trailing dot.
- `access::Directory::may_grant_role`, `may_grant_assignment` and `may_change_group` refuse a session cap without
  `Class::Manage`, as `may_manage_user` does. Before, a read-only session could pass them for roles that only read.
- `sign_in`: refused attempts no longer use up the login ceiling.
- `admin_reset::reset` requires enrolment before it deletes the factors, so a store failure between the two never
  leaves a user with no factors and no duty to enrol.

### Added

- `webauthn`: what a key is, for the app's key list. `Credential::aaguid` (`Aaguid`, captured at registration),
  `Credential::model_name()` from a bundled list (two YubiKey entries, MPL-2.0 data from `kanidm/webauthn-rs`; other
  models have no name), `Credential::attachment()` (`Attachment`) and `Credential::transport_hints()` (`Transport`)
  with plain-words `Display`. No accept or reject rule changes. See decision 0005.
  Breaking: `Credential` has the new field `aaguid`. __Migration__: add a nullable 16-byte column once
  (`ALTER TABLE credential ADD COLUMN aaguid BYTEA;`, `SQLite` `BLOB`; no backfill), write it in `insert`, read it
  with `Aaguid::from_bytes`.
- `testkit::replace`: atomic TOTP replacement suite (`replace::App`, `replace::run`, `replace::Rule`, `replace::Report`)
  driving an app's own routes to prove `begin` keeps the old authenticator working, a wrong code at `finish` or
  `cancel` leaves the old one working and refuses the new one, a right code swaps them atomically, and a second
  `begin` supersedes the first.
- `access`: role templates. `Template { name, actions }` and `Directory::copy_template(&template, role)` copy a
  template's action names into a tenant's role; the copy does not follow later changes of the template.
- `secret::SecretRing` (one active master key, old read-only keys chosen by the stored key id, `encrypt`, `decrypt`,
  `reencrypt` -> `Option<Stored>`), `secret::Stored` and `Error::UnknownKey`; a key-backup rule in the `SecretRing`
  docs. New module `admin_reset`: the "admin reset 2FA" contract (`Factors`, `Audit`, `Notifier`, `reset`), which needs a
  fresh step-up, deletes all factors, forces enrolment, audits and requests an alert mail.
- `access`: time-bound assignments. `Assignment::until(unix_seconds)` and `Assignment::is_active(now)`;
  `Directory::rights(membership, now)` ignores an assignment (direct or through a group) at or after its `until`
  (`[start, until)`; the crate reads no clock). New law `expiry_never_adds_a_right_as_time_moves` in
  `access::laws::run_all` (boundary at exactly `until`; rights only shrink as `now` grows).
- Feature `access` (no dependencies): generic pure access evaluator (`access`: `Action` trait with `name`, `parse`,
  `has_place`, `class`; `Directory`, `Membership`, `Assignment`, `Scope`, `Place`, `Rights`, and delegation checks
  `may_grant_role`, `may_grant_assignment`, `may_change_group`, `may_manage_user`) and `access::laws` test kit
  (default deny, unknown names grant nothing, order-free union, more roles never remove a right, subtree scope
  inheritance, delegation never exceeds the caller).
- `access::Path`, `Rights::explain(action, place)` (every role, group and scope, or admin, by which a right is held;
  non-empty exactly when `allows`), `Rights::allows_anywhere`, `Directory::holders(action, members, now)` (the users
  who hold an action somewhere at `now`, administrators included) and the law `explain_is_non_empty_exactly_when_allowed`.
- `webauthn::RelyingPartySet` and `KeyCounts`: passkeys for one app reached at several hosts, one relying
  party per RP ID, picked by the request's host (`Error::UnknownHost`, `Error::NoCredentialForHost`,
  `PasswordlessError::OtherRelyingParty`). `RelyingParty::rp_id()`. `readiness::check_set` checks a set and
  reports the key rows per `rp_id`. See decision 0003.
- `second_factor::{KeyRemoval, RpIdKeys}`, `Decision::UseOtherAddress`, `sign_in::Next::UseOtherAddress`: a
  user whose only factor is a key of another RP ID gets no session and no empty challenge.
- `sign_in::Client`: who sent a request, as the engine's per-client limits see it. `Client::from_ip` masks IPv6 to its
  `/64` (and reads an IPv4-mapped address as IPv4); `Client::from_trusted_header` takes the address text the trusted
  proxy appended and refuses empty, whitespace-only, over-long and non-IP text with the new `Error::Client`. There is no
  constant fallback: an app that cannot name the client refuses the request.
- Account-wide failure ceiling at the password step: `Config::login_failures` (default 100) failed password steps per
  normalized login within `Config::login_window` (default 24 h), counted over all clients. Past it only a request with
  `Typed::known_device` may try the password; everyone else gets `Refused::Wrong` after the same Argon2 verification as
  any wrong password (an unknown login is counted the same way). A successful sign-in from a known device clears the
  login's count, and known-device requests are never counted, so a stranger cannot lock the owner's device out. The
  price: past the ceiling an owner on a browser without a known device waits for the window.
- `testkit`: `Rule::LoginCeiling`, `Limits::login_failures` (default 100) and `App::many_clients` guess one login from
  many distinct clients and require that a new client no longer gets in. An adapter that returns `false` (the default)
  or a `login_failures` of 0 gets the check listed in `Report::skipped`, never passed.

### Changed

- Breaking: `access`: the session `Cap` is the last AND of every check, structurally. `Rights::allows` and
  `Rights::allows_anywhere` are no longer public; use `Rights::permits(cap, action, place)` and the new
  `Rights::permits_anywhere(cap, action)`. `Rights::explain`, `Directory::holders`, `may_grant_role`,
  `may_grant_assignment`, `may_change_group` and `may_manage_user` take a `Cap` (after the rights / before the action;
  `may_manage_user` also refuses when the cap refuses `Class::Manage`), administrators included. New law
  `access::laws::cap_is_the_last_and` in `run_all`. __Migration__: pass the session's cap to each call; `Cap::full()`
  keeps the old uncapped answer where an app means "whatever the session".
- Breaking: raise MSRV to Rust 1.99.1 (matches `rust-toolchain.toml`). __Migration__: Rust 1.99.1 or newer (was 1.89).
- Breaking: `oidc::Provider::new` takes `oidc::Metadata`, and refuses a callback without `iss` (RFC 9207) when the
  provider's metadata says it sends it. __Migration__: use `oidc::Metadata::discover` in place of
  `CoreProviderMetadata::discover`; metadata built by hand passes `oidc::IssMetadata::default()`.
- Breaking: `webauthn::Credential` has the new field `rp_id`, and a key is offered, excluded and accepted
  only under that RP ID; `second_factor::Enrolled` has the new fields `webauthn_elsewhere` and
  `webauthn_without_rp_id` (copy it from `KeyCounts::without_rp_id`, else `may_remove` takes a row without an RP
  ID for a usable key); `may_remove` takes
  a fourth argument `Option<&KeyRemoval>`; an exhaustive match on `sign_in::Next` needs `UseOtherAddress`.
  __Migration__: __before deploying__, once, as a schema migration, add a nullable `rp_id` column and run
  `UPDATE .. SET rp_id = '<the RP id used so far>' WHERE rp_id IS NULL`; until then every existing key is
  refused, in an app with a single `RelyingParty` too. Read a remaining NULL as `""` (such a key works nowhere,
  but still counts as a factor in `key_counts`), run the `UPDATE` again after the rollout, and make the column
  `NOT NULL` after the rollback window. A rollback is safe only while every row's `rp_id` is NULL or the RP ID
  the previous release used: deploy with that entry only, add new RP IDs once you will not roll back, and fix
  forward after a key exists under one. Call `readiness::check_set` at startup, with one entry for one relying
  party: `check` sees no stored rows. `RelyingParty::new` now drops a trailing dot from the RP ID, also in the
  ceremony options and the default origin; a key registered under the dotted form (only from a page served at a
  dotted host) no longer matches. Removing an RP ID from a set makes its keys dead and uncounted: an
  account whose only factor was one of them signs in with the password alone (`Off`, `Optional`) or is asked to
  enrol (`Required`), so move those users first; `check_set` reports leftover rows
  (`ProblemKind::KeysOfUnknownRpId`). An app with one relying
  party passes `None` to `may_remove` and `webauthn_elsewhere: 0` (or `..Default::default()`).
- Breaking: `Typed::client` is `&Client` (was `&str`), `Typed` has the new field `known_device`, `Engine::begin` takes
  `&Client`, and `Config` has the new fields `login_failures` and `login_window`. In `testkit`, `App::sign_in`,
  `second_step`, `enrol_factor` and `change_factors` take `&Client`; `Rule` has the new variant `LoginCeiling`.
  __Migration__: build the client once per request, from the peer address (`Client::from_ip`) or from the proxy's
  appended address (`Client::from_trusted_header(..)?`, answering an error when it fails), and pass `&client`; set
  `known_device` from `device::classify(..) == Seen::Known` for the account you found (`false` for an unknown login);
  in a testkit adapter use `client.as_str()` where the text was used, and return `true` from `App::many_clients` when
  each request can come from its own client. Behind a shared NAT or one egress address, raise `client_attempts`.
- The per-client count (`Config::client_attempts`) and the login ceiling now count failed password steps only: a right
  password is given back its count, so a busy shared address is not throttled by its own successful sign-ins. Second
  steps still count per client.
- The module claim in `sign_in` now states what holds with a shared client address: the lock is per (login, client), so
  two people behind one address share it, and every bound is per engine, so per process (N instances multiply it by N).
- Breaking: `axum::resolve_session` no longer reads or writes the bare `SessionAuthority::Session` in the request
  extensions; its cache is private and keyed by the authority type. `require_auth` still puts the session there.
  __Migration__: a handler that takes `Extension<Session>` sits behind `require_auth` (or calls `resolve_session`), and
  code that inserted a `Session` to have `resolve_session` accept it goes through `authenticate` instead. Two instances
  of one authority type share the cache: give separate session stores separate types.

### Security

- `axum::resolve_session` gave one authority the session another had cached when both used one `Session` type, without
  checking its own cookie.
- `secret::Key::from_file` and `key_ring::KeyRing::load` checked the file mode by path and read by path again; they now
  open once and check and read that handle.
- The XChaCha20-Poly1305 cipher now wipes its own copy of the key when dropped (the `zeroize` feature).
- `key_ring::create_file` gives each call its own staged file: two threads creating one path could make one fail or
  remove the other's staged file.
- `throttle::PendingStore::insert` carried no failure count over: repeating the password step refilled the wrong-code
  budget. The owner's live earlier entry now hands its count on.
- `throttle::Throttle::check` recorded refused attempts, so `Retry-After` was too early and a client that waited as
  told was refused again. Only allowed attempts are recorded; the answer is exact. `Throttle::clear` documents the key
  rule (clear the client-plus-identity key, never a client-only key).
- `throttle::PendingStore::reserve` counts an attempt in one step before the code is checked. `peek`, verify, `fail`
  let parallel requests guess past the budget: use `reserve`, then `take` on a right code. `peek` now answers `None`
  once the attempts are used up.
- `throttle::Throttle` holds at most 100 000 keys (`Throttle::with_max_keys`); when full it drops the keys with the
  fewest attempts first.
- `webauthn::MemoryStore` drops expired ceremonies and holds at most 10 000; `CeremonyStore` says an implementation
  must bound its size.
- `webauthn`: a signature counter that did not grow is `Error::CounterRegression` from `finish_authentication` too.
  __Migration__: code that matched `Error::WebAuthn` for every refused assertion also handles the new variant.
- `webauthn::RelyingParty::with_origins` refuses an `http` origin unless its host is loopback (`localhost`,
  `*.localhost`, `127.0.0.0/8`, `[::1]`). __Migration__: serve any other origin over `https`.
- `password::Hasher` neither hashes nor verifies a password over `MAX_PASSWORD_LEN` (256) characters.
  __Migration__: an app that stored hashes of longer passwords without `Policy::check` has those users reset.
- `password::Policy::check` no longer says "at least 12 characters" for another minimum, and calls a listed password
  "too common" instead of "on the list of leaked passwords".
- `totp::Secret::check` refuses a code mixed with other characters; only whitespace and dashes are ignored.
- Documented on the calls that need it: adding or removing a factor needs a fresh step-up, and
  `finish_passwordless` returns before the app's lock and active checks.

## [0.12.0] - 2026-12-14

### Added

- `webauthn::CredentialStaging` and `webauthn::CeremonyStaging` (with `StateUpdate` and `NewCeremony`): the two store
  traits over an in-memory copy that records every write, for an app whose database calls are `async`. It loads the
  user's rows, runs the ceremony, and applies the recorded writes in the same transaction. No new dependency or
  feature.

## [0.11.0] - 2026-12-14

### Added

- Module `key_ring`: envelope encryption for an app's own record layout. `KeyRing` holds rotatable key-encryption keys
  and reads their file (hex keys, newest first; refused when group or others can access it), `RingKey::wrap` /
  `unwrap_data_key` handle a per-record data key, `encrypt` / `decrypt` and `associated_data` the values, and
  `create_file` writes a new `0600` ring without replacing one. Keys are zeroized on drop and `Debug` shows ids only.
  No new dependency or feature.

## [0.10.1] - 2026-12-14

### Changed

- The changelog names no particular consuming app; the migration notes use placeholders (`<app>`, `<APP>`). No code
  change.

### Security

- `Debug` no longer prints secrets in `step_up::Proof` (the typed password or TOTP code), `step_up::Credentials` (the
  stored password hash), `email_link::Received` (token, sign-in code, binding cookie) and `oidc::Callback` (the
  authorization code). Up to 0.10.0 an app that logged one of these with `{:?}` wrote the secret to its log: search
  the logs, or upgrade before adding such a line.

## [0.10.0] - 2026-12-14

### Added

- `session_cap`: a session that holds less than its user. `Cap` over permission `Class`es (`Read`, `SensitiveRead`,
  `Write`, `Manage`); access is the user's rights intersected with the cap (`permits`, `limit`), administrators
  included; `narrow` never widens; `to_column` / `from_column` give a versioned column text that refuses unknown
  values. New variant `Error::Cap` (the enum is non-exhaustive).

### Changed

- The crate can be published to crates.io as `evocaslab-auth` (the import stays `auth`): the release workflow has a
  `publish` job that stays off until the repo variable `PUBLISH_CRATES` is `true`. The package holds the sources, the
  README, the changelog, the security policy and the licenses only.

### Security

- `serde_with` 3.17.0 to 3.25.0 in `Cargo.lock`: serializing an empty sequence or map entry with `KeyValueMap` panicked.

## [0.9.0] - 2026-12-10

### Added

- `sealed`: files at rest. `seal` encrypts the content with XChaCha20-Poly1305 under a random data key per item, wraps
  that key under the subkey for the app's label, and binds both to a `Context` of the app's ids; `open` gives one
  `Error::Decrypt` for a wrong key, label or context, tampering or truncation. New variant `Error::Context` (the enum
  is non-exhaustive). The stored layout of `secret` is unchanged.
- Feature `oidc` (off by default): `oidc::Provider` is an OpenID Connect relying party over `openidconnect` 4. It
  builds the authorize URL (PKCE `S256`, random `state` and `nonce`), keeps them in a single-use `Pending` value the app
  stores, and on the callback checks `state`, the pending issuer, the RFC 9207 `iss` parameter, `iss`, `aud`, `nonce`,
  `exp` and the signature against the JWKS (`RS256` and `ES256` only). The result is a `federation::Identity` and
  `federation::Claims` (`iss`, `amr`, `acr`, `auth_time`). `begin_step_up` sends `max_age=0` and accepts only the same
  identity with an `auth_time` under ten minutes old. See `docs/decisions/0004-oidc-openidconnect.md`.

### Security

- Lockfile: `p521` 0.14.0 -> 0.14.1 and `ecdsa` 0.17.0 -> 0.17.1 (RUSTSEC-2026-0662, key recovery when signing long
  prehashes). The library only verifies P-521 signatures, so no key here needs rotation. A consumer's own lockfile
  needs the same update; a consumer that signs with P-521 reads the advisory first.

## [0.8.1] - 2026-12-10

### Fixed

- `testkit`: the timing check no longer fails on a loaded machine without a difference in cost. It compares the
  fastest sample of each case instead of the median, and times cases that look different for up to three further
  batches. A cost that only some requests of a case pay is no longer reported.

## [0.8.0] - 2026-12-09

### Added

- `session`: `Policy` (idle timeout and absolute lifetime, no default), `Policy::check` -> `Status` over the app's
  `Times { created_at, last_seen }`, and `Policy::cutoffs` for deleting expired rows. Pure; practice tests in
  `tests/practices.rs`.
- Feature `testkit`: `testkit::run` attacks an app's own sign-in routes through the `testkit::App` adapter and
  reports each broken rule. The app does not need `sign_in::Engine`.

## [0.7.0] - 2026-12-08

### Added

- `webauthn::upgrade_public_key`: rewrite a stored public key in the current encoding (optional).
- `Error::UnsupportedCredential` and `webauthn::PasswordlessError::UnsupportedCredential`: a stored Ed25519 key, or
  an RSA key over 8192 bits.
- `sign_in::Engine`: the flow from the password to a full session, so an app keeps no state machine of its own. One
  answer and one hash for unknown, wrong, over-long and locked; the lock is per (login, client); pending sign-ins by
  random token; second steps counted before the check, per pending sign-in and per account; `may_change_factors`.
  In memory, so one server process.

### Fixed

- The `webauthn` feature requires `serde_json` 1.0.157 or later (RUSTSEC-2026-0649, -0650, -0659); the gate's
  `cargo deny` now checks all features, so it sees optional dependencies.
- `throttle::Throttle` keeps at most `max_attempts` times per key: a client that keeps sending after the refusal no
  longer grows memory.

### Changed

- __Breaking:__ the `webauthn` feature runs on `webauthn-rs-core` 0.6.2 instead of `webauthn_rp`
  ([decision 0002](docs/decisions/0002-webauthn-webauthn-rs-core.md)); `rsa` 0.9 and `crypto-bigint` 0.5 leave the
  tree and the three advisory exceptions with them. The traits, `Credential` and the ceremony methods are unchanged.
  __Migration__:
  - Rust 1.89 or newer (was 1.87).
  - MPL-2.0 crates are in the tree (`webauthn-rs-core`, `webauthn-rs-proto`, `webauthn-attestation-ca`,
    `crypto-glue`): an app with a licence gate adds a per-crate exception for each.
  - Stored ES256, ES384 and RS256 credentials sign in unchanged. Stored Ed25519 ones are refused with
    `Error::UnsupportedCredential`: that user signs in another way and enrols again. Count them first, by the first
    byte of `public_key` (`0` = Ed25519; the queries are in the `webauthn` module doc).
  - New and upgraded rows use an encoding that older versions cannot read: after a rollback they do not sign in.
  - Ceremonies started before the upgrade fail; the user starts again (at most five minutes of them).
  - A passkey used as a second factor must now verify the user: `start_authentication` asks for `required` when only
    passkeys are allowed and `preferred` for passkeys next to security keys (else `discouraged`, as before). It no
    longer lists unsupported rows in `allowCredentials`.
  - `RelyingParty::with_origins` takes origins only (`https://host[:port]`), no path, query or missing scheme.
  - User and display names are refused when empty or with control characters; no other normalization is applied.
  - A new RS256 enrolment needs a 2048-bit key. Stored longer ones sign in up to 8192 bits; over that they are
    refused with `Error::UnsupportedCredential` (first byte `3`, modulus length over 1024 in the next two bytes,
    little-endian).
  - Extension outputs the client sends unasked are ignored, no longer refused.
- New enrolments (security keys and passkeys) no longer offer EdDSA (Ed25519); ES256 is offered first, then ES384 and
  RS256. First step of the move to `webauthn-rs`, which cannot take over a stored Ed25519 key. __Migration__: nothing
  to change in code; an authenticator that only does Ed25519 can no longer be enrolled, and a user with an Ed25519 key
  enrols a new one before the switch.

## [0.6.0] - 2026-12-06

### Changed

- The package is renamed `auth` → `evocaslab-auth` (the umbrella prefix); the library name stays `auth`, so
  `use auth::...` is unchanged. __Migration__: keep the dependency key and add the package, `auth = { git = "https://github.com/evocaslab/auth", tag = "...", package = "evocaslab-auth" }`, then
  `cargo update -p evocaslab-auth`.
- The check and scan workflows run only on GitHub-hosted runners (a public repo never uses a self-hosted one; the
  `RUNNER` repo variable is no longer read); the scan skips with a notice until the scanner ships as a public action.
  A Pages deploy draft (`.github/workflow-drafts/pages.yml`, the API docs at docs.evocaslab.com/auth/) waits for the
  repo to go public.

### Security

- RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3 through `webauthn_rp` → `ed25519-dalek`) is accepted with a reason in
  `deny.toml` and SECURITY.md: the fix is 5.1.0, which `ed25519-dalek` 2 cannot take.

### Added

- Feature `axum` (off by default; pulls in `axum` 0.8 and `axum-extra` with `cookie`): `auth::axum`, the generic
  part of a cookie-session login. The app implements `SessionAuthority` (cookie name and path, idle timeout,
  `authenticate`, `stepped_up`); the module gives `resolve_session`, `ensure_stepped_up`, the
  `require_auth::<A>` middleware (401 without a live session, sliding `Max-Age` refresh that leaves a handler's own
  `Set-Cookie` alone), `session_cookie::<A>` / `clear_session_cookie::<A>` (`HttpOnly; Secure; SameSite=Strict`) and
  `AuthRejection` (401 / 403 / 500 with stable codes). The app keeps its own `CurrentUser` / `StepUp` extractor types
  (orphan rule), each a few lines around `resolve_session`.
- `mail`: the content of the library's mails, no sending. `MailKind` (`VerifyEmail`, `Reset`, `SignIn`, `Invite`,
  `FactorChanged`, `NewDevice`); `render(kind, &Context)` gives `Rendered { subject, text, html }`: plain text, the
  same text escaped as HTML with one button, a subject of at most 78 characters with no secret, a footer naming the
  address; a `SignIn` mail carries the code and "type it on the device where you asked". `LinkUrl::new(public_base,
  route, &token)` (https only, `http` for `localhost`) puts the token in the fragment; `Debug` and `Display` of a
  `LinkUrl` or `Rendered` never show it. New error variant `Error::Mail`. New practice test: no token in either.
- `device`: known devices for the new-device sign-in alert. `issue(now)` gives a 256-bit device cookie and the
  `KnownDevice` row (digest, first and last seen); `classify(known, cookie, now)` gives `Seen::Known`, `New` (not
  this user's, or unseen for 400 days) or `Missing` (none or malformed); `alert(Attempt, Seen)` is true only after
  a successful sign-in from a new or cookie-less browser. New practice tests: a failed sign-in never alerts; the
  row holds no cookie.
- `email_link::Purpose::RevokeAll` (24 h, not browser-bound) and `Next::AllSessionsRevoked`: the alert mail's
  "this was not me" link ends every session and asks for a new password. `Purpose::ALL` is now `[Purpose; 5]`;
  both enums are `#[non_exhaustive]`, so only code that names the array's length changes. __Migration__: write
  `[Purpose; 5]` (or iterate the array) where `[Purpose; 4]` was named.
- `federation`: pure rules for signing in through Google or another OIDC provider (no protocol yet).
  `Identity::new(iss, sub)` is the only key; `decide_sign_in` gives `SignIn`, `CreateAccount`, `RefuseEmailTaken`
  or `RefuseNoAccount` and never links by e-mail; `may_link` needs an uncapped session with a fresh step-up;
  `may_unlink` keeps a way in; `assurance` is `MultiFactor` only from a trusted issuer with `amr`/`acr` and a fresh
  `auth_time`. `second_factor::Login::Provider(Assurance)` decides the second factor after it. New practice tests.
- `email_link`: one-time e-mail links for verify, reset, sign-in and invite. `issue(purpose, now)` gives the token,
  for a sign-in also a binding cookie value and an 8-digit code, and the `Stored` row (digests only);
  `check(&stored, &Received, now)` gives `Outcome::Accepted(Next)` or a typed `Refusal` (wrong purpose, token or
  binding, spent, expired, wrong code, five wrong codes). A sign-in link is bound to the asking browser and is a
  first factor only. New practice tests: a link never satisfies a second factor or a step-up, serves one purpose,
  and a sign-in link needs its binding.
- `second_factor::Login::EmailLink`: `decide_login` decides the second factor exactly as after a password;
  `second_factor::may_offer_email_sign_in(policy)` is true only under `Required` (a practice test).
- `password::pwned`: helpers for the Pwned Passwords range API (k-anonymity): `Query::new(password)` with
  `prefix()` (5 upper-case hex characters to send) and a private, zeroized suffix; `count(&query, body)` parses
  `SUFFIX:COUNT` lines (any case, CRLF), treats padding rows as absent and compares in constant time. No HTTP
  and no new dependency; the app makes the call and fails open to the built-in list.

## [0.5.1] - 2026-11-26

Nothing breaks for 0.5.0 users.

### Changed

- Fresh public history: the repo starts again from one commit of this tree under the org identity; the old
  history and tags up to v0.5.0 stay in a private archive. __Migration__: move the
  git tag pin to `v0.5.1` (older tags are not in this repo) and run `cargo update -p auth`.
- License: `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`) instead of `LicenseRef-Proprietary`.
- The TOTP rendering test builds its `secret=` expectation from the RFC 6238 base32 constant, so a secret scan of
  the history finds no `secret=` literal.

### Added

- Brand kit: `brand/brand.yaml` (name, EvoCASLab umbrella colours, no own mark) and the brand book `docs/brand.md`.

### Security

- `url` 2.5.8 -> 2.5.9 in `Cargo.lock` (RUSTSEC-2026-0592, stack overflow in `Url::origin()` on nested `blob:` URLs;
  pulled in by `webauthn_rp`, feature `webauthn`). The two advisories without a fix are listed in `SECURITY.md`.

## [0.5.0] - 2026-11-22

Nothing breaks for 0.4.0 users.

### Added

- `totp::Secret::seal` and `Secret::open`: the seed encrypted at rest under a labelled subkey and bound to its owner
  (user id), so apps stop writing the same `Key::encrypt` wrapper.
- `totp::looks_like_code`: one "code" field for authenticator and recovery codes (exactly six digits, spaces and
  dashes dropped, is an authenticator code).
- `recovery::digest_under`: the recovery-code digest under the master key's labelled subkey.

### Fixed

- `webauthn`: `finish_authentication` and `finish_passwordless` now store the login state (and `last_used_at`) on every
  successful login. Before, an authenticator without a signature counter (a synced passkey) left the state unchanged,
  so the update was skipped and `last_used_at` stayed empty.
- `throttle`: `Throttle::check` prunes the checked key on every call but sweeps all other keys at most once per window,
  not on every attempt. Throttle answers are unchanged.

## [0.4.0] - 2026-11-04

### Added

- `readiness` (always compiled): `check(&Input) -> Report` for the startup self-check. Names every problem with a
  reason: RP id not the public URL host or a parent domain, RP id `localhost` for a real host, IP-address host,
  public URL missing or unparsable, no or insecure origins (only `https://` and `localhost`), origin outside the RP id,
  secrets key missing. `Report::summary` is one log line; `Report::reasons` / `problems` feed `/auth/me`.
- `step_up` (always compiled): `StepUp`, `Proof` (`Password`, `Totp`, `Passkey { asserted_at }`), `Credentials`,
  `Outcome` (`Granted(Grant)` / `Refused(Refusal)`), `Method`. One check for password, TOTP code (accepted once, step
  returned for the replay guard) or a fresh passkey assertion (default max age 60 s). Storage-free: the app loads the
  credentials, runs the passkey ceremony with `webauthn`, stores `Grant::expires_at`.
- `webauthn`: passwordless passkey sign-in, opt-in. `RelyingParty::start_passkey_registration` /
  `finish_passkey_registration` (discoverable credential, user verification required; `Credential::discoverable`),
  `start_passwordless` / `finish_passwordless` -> `Passwordless { user, .. }` (the user handle resolves the account).
  Typed `PasswordlessError`: `UnknownCredential`, `UserHandleMismatch`, `NotAPasskey`, `UserVerificationMissing`,
  `CounterRegression`, `Refused(Error)`. Second-factor keys and passkeys coexist and have separate ceremonies.
- `second_factor`: `Enrolled::{passkeys, passwordless}`, `Enrolled::may_enable_passwordless` (two passkeys,
  `MIN_PASSKEYS_FOR_PASSWORDLESS`), `Factor::Passkey` (`may_remove` keeps the last passkey while passwordless is on),
  `Login::{Password, Passkey}` and `decide_login` (a passkey login proceeds with no second factor, or is
  `Decision::PasswordlessOff` when the account did not opt in).

### Changed (breaking)

- `webauthn::CredentialStore` has a new required method `find(id) -> Option<Credential>` (one `SELECT` by id).
- `webauthn::Credential` has a new field `discoverable: bool`; `second_factor::Enrolled` has new fields `passkeys`
  and `passwordless`. Struct literals of these types stop compiling.
- __Migration__: store a `discoverable` column (default `false` for existing rows), implement `find`, fill
  `Enrolled::passkeys` from the discoverable rows (`passwordless` from a user flag, default `false`), or build
  `Enrolled` with `..Enrolled::default()`. Nothing else changes for 0.3.0 users; the version bump is for the release.

## [0.3.0] - 2026-11-02

### Added

- `second_factor` (always compiled): `Factor`, `Enrolled`, `Policy` (`Off`, `Optional`, `Required { since, grace }`),
  `Account`, `Decision` (`Proceed`, `Challenge`, `EnrolSoon { deadline }`, `EnrolNow`; non-exhaustive), `decide`,
  `may_remove`. One model for TOTP, security keys and recovery codes; recovery codes never satisfy `Required`; the
  grace period counts from the later of the policy start and the account creation.
- `webauthn` (feature `webauthn`, default off): passkeys and security keys as a second factor. `RelyingParty`
  (`new`, `with_origins`, `start_registration`, `finish_registration`, `start_authentication`,
  `finish_authentication`), `UserHandle`, `UserInfo`, `Credential`, `Authenticated`, the storage traits
  `CredentialStore` and `CeremonyStore`, and `MemoryStore` for tests. Several credentials per user, existing ones
  excluded at registration, single-use ceremonies, a signature counter that must grow, compare-and-set of the
  stored state, origin and RP ID checked. Standard W3C JSON in and out. Choice and reasons:
  [docs/decisions/0001](docs/decisions/0001-webauthn-webauthn-rp.md).
- `Error::WebAuthn`, `Error::Store`.
- New dependencies, only with the feature `webauthn`: `webauthn_rp` (pure Rust, MIT or Apache-2.0), `serde_json`.
  `deny.toml` ignores RUSTSEC-2023-0071 and RUSTSEC-2026-0387 with reasons (public-key verification only).
- Example `second_factor`; ceremony tests with a software authenticator in `tests/webauthn.rs`.

MSRV: building with `webauthn` needs Rust 1.86 (the crate's 1.87 covers it). Nothing breaks for 0.2.0 users.

## [0.2.0] - 2026-11-02

### Added

- `secret`: `Key` (`from_bytes`, `from_hex`, `from_file` requiring mode `0600` on unix, `create_file`, `generate`,
  `id`, `subkey`, `encrypt`, `decrypt`), `Subkey`; XChaCha20-Poly1305 under `HMAC-SHA-256(master, label)`, AAD-bound,
  sealed layout `nonce || ciphertext || tag`, zeroized on drop. The crate reads no environment variable.
- `email`: `normalize` (trim, lower-case, punycode the domain with `idna`, shape check).
- `Error::Key`, `Error::Decrypt`, `Error::Email` (the enum is `non_exhaustive`).
- New dependencies: `chacha20poly1305`, `idna`.

__Migration__ (nothing breaks for 0.1.0 users; this is for adopting the modules):

- An app's own key type (`SecretKey`, `AuthKey`) -> `secret::Key`: `encrypt` and `decrypt` take the subkey label as
  first argument (pass the old label, for example `"<app>-web:totp-secret:v1"` or `"<app>:totp-secret:v1"`, and stored
  ciphertexts keep decrypting; layout and `id` are unchanged). `encrypt` returns `Vec<u8>` (no `Result`).
  `load_or_create` becomes `from_file` (refuses an open file) plus `create_file` (parent directory must exist, caller
  creates it). `recovery_digest` is `recovery::digest(key.subkey(old_label).as_bytes(), code)`; `setup_code` stays in
  the app. `default_key_path` and an env var such as `<APP>__AUTH__KEY` are the app's to read.
- An app's own `email::normalize` / `normalize_email` -> one `email::normalize` returning `Error::Email(reason)`.
  Stricter than some earlier copies: the local part must be ASCII, none of `<>,;"` anywhere, domain labels 1 to 63
  octets without leading or trailing `-`, domain <= 253. A non-ASCII domain is punycoded (earlier copies refused it).
  Existing stored addresses that break these rules need a look.

## [0.1.0] - 2026-11-01

First release: the best piece of each of four diverged copies in separate apps, as one crate.

### Added

- `password`: Argon2id `Hasher` (`hash`, `verify`, `needs_rehash`, `burn`), `Params` (default = OWASP floor), `Policy`.
- `totp`: RFC 6238 `Secret` (`check`, `check_after`, `code_at`, `otpauth_url`, base32), QR rendering behind the `qr` feature.
- `token`: 256-bit `Token`, `digest`, `digest_of_received`.
- `recovery`: `Codes` (ten codes, rejection-sampled symbols), keyed `digest` and `matches`.
- `throttle`: `Throttle`, `LockoutPolicy`, `PendingStore`.
- `constant_time_eq`: constant-time byte comparison (now over `subtle`).
- Practice tests in `tests/practices.rs`.

[Unreleased]: https://github.com/evocaslab/auth/compare/v0.10.1...HEAD
[0.10.1]: https://github.com/evocaslab/auth/compare/v0.10.0...v0.10.1
[0.5.0]: https://github.com/evocaslab/auth/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/evocaslab/auth/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/evocaslab/auth/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/evocaslab/auth/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/evocaslab/auth/releases/tag/v0.1.0
