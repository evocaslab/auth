# Changelog 2026-11

## 2026-11-01: ARCHITECTURE.md stub and its check

HQ backlog item B-261028-template-architecture-stub; also the gate-guards landing (merged `feat/gate-guards`).

### Changed

- `ARCHITECTURE.md`: review date, empty context and container diagrams in the HQ palette, codemap and invariants.
- `scripts/docs/check_architecture.py` and the `architecture` gate stage (`just q-architecture`): review date,
  `accTitle`/`accDescr`, palette `classDef`s only, every flowchart box classed. A repo without the page passes.
- AGENTS.md: binding line to keep the page current, link to the HQ page.
- `q-integrity` skips the type-hatch checker and its test fixtures (they contain the marker text as data).

## 2026-11-01: Library variants (rust-crate, vue-package)

HQ backlog item B-261101-library-repo-template; rules in HQ practices/shared-libraries.md.

### Added

- `variants/rust-crate/` and `variants/vue-package/` with `scripts/setup/apply-variant.sh <variant> <name>`: a new
  library repo gets its manifest, toolchain/deny or pnpm settings, example code with practice tests, CHANGELOG.md,
  README (install line by tag, Upgrading), hooks and gate stages.
- `scripts/release/release.sh` (`just release <version> [push]` in library repos): release-check, a recorded gate
  pass, a CHANGELOG section, the optional `scripts/release/pre-tag.sh` (cargo-semver-checks), annotated tag; the
  tag is pushed only with `push`.
- `scripts/quality/gate.sh` sources an optional `scripts/quality/gate-extra.sh` (extra stages, hook ids to skip).
- `scripts/release/check.sh` reads `Cargo.toml` and `package.json` too; `just q-test` in the template.

## 2026-11-02: chore/backlog-numeric-priority

`scripts/docs/backlog.py` now follows HQ's rule: `priority` is a signed integer (default 0) with derived bands,
optional `due:` and `depends_on:` (unknown ids and cycles fail the check), items list highest priority first, the old
words `high`, `normal`, `low` are rejected (`--migrate-priority` rewrites them). The shared case table
`scripts/docs/backlog-priority-cases.json` is tested in `tests/test_backlog.py`. No item used a priority word.

## 2026-11-02: feat/webauthn-second-factor

Part 1 of HQ item B-261102-auth-2fa-fido2-everywhere: WebAuthn/FIDO2 and a shared second-factor model, released as v0.3.0.

- `second_factor`: factors, policy (off / optional / required with grace), `decide`, `may_remove`.
- `webauthn` (feature): ceremonies over `CredentialStore` and `CeremonyStore`; library choice in
  `docs/decisions/0001-webauthn-webauthn-rp.md`.
- Tests: policy decision table in `tests/practices.rs`; a software authenticator (ES256, attestation `none`) in
  `tests/webauthn.rs` covering replay, counter lockout, origin, wrong user, duplicates and compare-and-set.
- Skipped: consumers' rollout (the supervisor files those items); attestation verification (not needed for a second
  factor, `none` by decision).

## 2026-11-22: feat/totp-seal

Moves the TOTP glue an app wrote on top of the primitives into the library (asked from a consumer review, HQ request
R-2611220116-c824).

- `totp::Secret::seal` / `Secret::open`: the seed at rest under a labelled subkey, bound to the owner id.
- `totp::looks_like_code`: authenticator code or recovery code, for one "code" field.
- `recovery::digest_under`: the recovery-code digest under the master key's labelled subkey.
- Tests: owner, label and key binding of a sealed seed; the code-shape table; `digest_under` equals the subkey digest.
- Skipped: a storage-trait enrolment flow (enrol, confirm, verify, recovery spend) shared by the apps; it needs the
  consumers' stores compared first.

## 2026-11-22: chore/release-0.5.0

- Version 0.5.0: `totp::Secret::seal` / `open`, `totp::looks_like_code`, `recovery::digest_under`, and the webauthn
  and throttle fixes since 0.4.0. Nothing breaks for 0.4.0 users.
- Backlog: `B-261122-totp-enrolment-flow`, the shared enrolment flow left out of the 0.5.0 helpers.

## 2026-11-26: chore/public-ready

Closes the in-repo gaps of `just repos-public-ready` (HQ backlog `B-261125-public-ready-gaps-auth`). Going public is
the maintainer's step; nothing here changes visibility or GitHub settings.

### What changed

- License `MIT OR Apache-2.0`: `LICENSE`, `LICENSE-MIT`, `LICENSE-APACHE`, README section, `Cargo.toml`, a note in
  `pyproject.toml` (the workspace root has no `[project]` table).
- `docs/use-cases.md`: what the library is for, one row per step, and what is out of scope.
- `.github/workflows/check.yml` (the gate on push, pull request and merge queue) and `release.yml` (a GitHub release on
  a `v*` tag); Actions pinned by SHA, read-only default token, GitHub-hosted runner. The draft in
  `.github/workflow-drafts/` is gone; `needs.yaml` names the `ci` context.
- `skills/auth/SKILL.md` and a README "Use with AI agents" section.
- `just q-bulwark`: the bulwark static scan with the public preset; `SECURITY.md` lists the two advisories without a
  fix (RUSTSEC-2023-0071 `rsa`, RUSTSEC-2026-0387 `crypto-bigint`) and why they stay.
- `url` 2.5.9 (RUSTSEC-2026-0592).
- `needs.yaml`: the uv fix is a link to its install page instead of a piped install script.
- E-mail test fixtures use `example.com` instead of `x.com`.

### Tests

`just q-check` (full gate).

### Skipped

- History secrets (the RFC 6238 TOTP test vector in an old commit of `tests/policy_tables.rs`) and commit identity
  e-mails: a fresh repository drops the history.
- Brand kit: needs a naming decision.
- Registry description: lives in HQ's registry.

## 2026-11-28: ci/self-hosted-runner: the check job runs on the org's self-hosted runners

Request: R-2611281418-978d.

- `check.yml` takes `runs-on` from the repo variable `RUNNER` (set to `["self-hosted","hq-ci"]`: evocaslab's ephemeral
  containerized runners, HQ `infra/ci-runners.yaml`), with `ubuntu-latest` as the fallback when it is unset. The repo
  is private and the org's hosted minutes ran out, so the check had stopped running. `release.yml` stays hosted.
- Tests: the `check` run of this branch's pull request, on a self-hosted runner.

## 2026-11-29: feat/auth-mail-content

Closes `B-261129-auth-mail-content` (from
[docs/design/email-sending.md](../design/email-sending.md#authmail-in-this-crate)).

### What changed

- New module `mail` (pure, no new dependency; the app sends through the shared mail crate):
  - `MailKind`: `VerifyEmail`, `Reset`, `SignIn`, `Invite`, `FactorChanged`, `NewDevice`; `MailKind::purpose()` names
    the link it carries (the two alerts carry a `RevokeAll` "this was not me" link).
  - `render(kind, &Context) -> Result<Rendered>`: plain text first; HTML is the same blocks, escaped, with the link
    as one button; the subject is clipped to 78 characters and holds neither token nor code; names lose control
    characters (no header injection); a footer names the address. `Locale::En` is the only locale so far. A `SignIn`
    mail without its code is `Error::Mail`.
  - `LinkUrl::new(public_base, route, &token)`: https only (`http` for `localhost` and `127.0.0.1`), no query,
    fragment, white space, quote or angle bracket; the token goes in `#token=`. Zeroized on drop; `Debug` and
    `Display` print `#token=<redacted>`; `expose()` gives the text.
  - `Debug` of `Rendered` shows the subject and the body sizes; `Display` the subject.
- `Error::Mail(&'static str)` (the enum is `#[non_exhaustive]`).
- README module table, `src/lib.rs` table, ARCHITECTURE (codemap, context map, Vocabulary "mail"), CHANGELOG.

### Tests

- `tests/policy_tables.rs`: every kind renders a subject of at most 78 characters, both parts, one link and one
  button, the token once and only in the fragment, the footer; the `SignIn` mail has the code and the sentence;
  hostile names are escaped and kept on one line; long names are clipped; the `LinkUrl` acceptance table.
- `tests/practices.rs`: `{:?}` and `{}` of a `LinkUrl`, a `Rendered` and a `Context` never hold the token or the code
  (200 random tokens per kind).
- `tests/properties.rs`: `LinkUrl::new` never panics on random text and keeps the token in the fragment only.

## 2026-11-29: feat/email-link

Closes `B-261129-email-link-module` (rank 2 of [docs/design/login-methods.md](../design/login-methods.md)).

### What changed

- New module `email_link` (pure; the app passes `now`, stores the row, sends the mail, serves the routes):
  - `Purpose` (`VerifyEmail`, `Reset`, `SignIn`, `Invite`) with the design note's lifetimes (24 h, 30 min, 15 min,
    24 h; the backlog item listed them in another order) and stable column names (`as_str`, `parse`).
  - `issue(purpose, now) -> Issued { token, binding, code, stored }`: a 256-bit token; for `SignIn` also a binding
    cookie value and an 8-digit `Code` (rejection sampling, no modulo bias). `stored: Stored` holds the digests,
    `expires_at`, `spent`, `wrong_codes`. The item's flat field list is nested as `Issued::stored`, the row to keep.
  - `check(&Stored, &Received::{Link, Code}, now) -> Outcome::{Accepted(Next), Refused(Refusal)}`; refusals:
    `WrongPurpose`, `WrongToken`, `Spent`, `Expired`, `WrongBinding`, `WrongCode { remaining }`, `TooManyCodes`,
    `NoCode`. The code is salted with the token digest (bound to its link).
  - Module docs give the app's part: `GET` shows one button, `POST` spends with a conditional `UPDATE`, token in the
    fragment, `Referrer-Policy: no-referrer`, one answer for known and unknown addresses, host from the configured
    public URL.
- `second_factor::Login::EmailLink`: `decide_login` treats it as the password step (the enum is `#[non_exhaustive]`,
  so not breaking). `second_factor::may_offer_email_sign_in(policy)`: only under `Required` (design note verdict).
- Review fixes (an Opus review): the module docs make the app reserve a code attempt with a conditional `UPDATE`
  before `check` (a read-check-write would let parallel guesses pass the limit of five); `issue` fails closed
  (born expired) instead of panicking past the last date; tests for the right code without the binding.
- README module table, `src/lib.rs` table, ARCHITECTURE (codemap, context map: `sessions`, invariant, Vocabulary
  "e-mail link"), `docs/use-cases.md` row 16, CHANGELOG.

### Tests

- `tests/policy_tables.rs`: purpose x state table (fresh, expired, spent, wrong purpose, other device, right code,
  five wrong codes) and the lifetime / expiry edge.
- `tests/practices.rs`: a sign-in link is a first factor (`decide_login(EmailLink)` equals `decide`, also with
  passwordless on); no step-up from a link; a link is refused for every other purpose; the binding is required;
  the row and `Debug` hold no secret.
- `tests/properties.rs`: `check` never panics on random received text and accepts its own code with separators.
- Unit: the accept limit is the largest multiple of 10^8 below 2^32, every code has 42 preimages; a
  `compile_fail` doctest pins that `Next` does not convert into a step-up `Grant`.

## 2026-11-29: feat/federation-rules

Closes `B-261129-federation-rules` (rank 3 of [docs/design/login-methods.md](../design/login-methods.md)).

### What changed

- New pure module `federation`: the rules for a provider sign-in after the app verified the ID token (no HTTP, no
  token parsing; the protocol waits for the planned `oidc` feature).
  - `Identity::new(iss, sub)`: the only key; empty parts or a `sub` over 255 octets are refused; no e-mail field.
  - `decide_sign_in(&identity, existing_link, email_taken, NewAccounts) -> Decision::{SignIn(user), CreateAccount,
    RefuseEmailTaken, RefuseNoAccount}`. A link for another identity is ignored. The item's
    `account_with_same_email` became `email_taken: bool`: the address only ever refuses, it never selects an account.
  - `may_link(&LinkSession { capped, step_up }, now)`: uncapped and a step-up `Grant` still fresh.
  - `may_unlink(&WaysIn { password, passwordless, email_sign_in, links })`: refused when no other way in remains;
    `WaysIn::provider_only()` tells the app to ask for a passkey or a password.
  - `assurance(&Claims, &[TrustedIssuer], now) -> Assurance`: `MultiFactor` only from a trusted issuer, with `amr`
    containing `mfa` or an `acr` the app listed for that issuer, and an `auth_time` within the issuer's `max_age`
    (60 s of future skew allowed); anything missing is `SingleFactor`.
- `second_factor::Login::Provider(Assurance)`: `SingleFactor` is decided as after a password, `MultiFactor` proceeds
  (the enum is `#[non_exhaustive]`, so not breaking).
- README module table, `src/lib.rs` table, ARCHITECTURE (codemap, context map: `factors`, invariant, Vocabulary
  "provider identity" and "claim"), `docs/use-cases.md` row 17, CHANGELOG.

### Tests

- Unit tables in `src/federation.rs`: sign-in (link, e-mail taken, policy), link (capped, stale, no step-up), unlink
  (each other way in), assurance (trusted or not, `amr`, `acr`, `auth_time` age and skew edges, missing data).
- `tests/practices.rs`: no `pub fn` takes an e-mail as anything but a flag; an unknown identity with a taken address is
  refused under both policies; the last way in is not unlinked; MFA only when trusted and fresh; a single-factor
  provider sign-in equals `decide`.

## 2026-11-29: docs/login-methods

Design note and backlog for new login methods (request R-2611291501-efba). No code changes.

### What changed

- `docs/design/login-methods.md`: guest session on the session cap, e-mail one-time links (verdict per use), sign-in
  through Google and other OIDC providers (rules and verdict), other improvements ranked by value per effort, risks,
  studied and not taken, sources (NIST SP 800-63B-4, OWASP ASVS 5, RFC 9700, OIDC Core, RFC 8252, vendor docs).
- Four backlog items, ranked: `B-261129-pwned-range-helper` (small, first), `B-261129-email-link-module`,
  `B-261129-federation-rules`, `B-261129-new-device-alert`.
- `docs/README.md` lists the design folder.

### Tests

`just q-check` (full gate).

## 2026-11-29: feat/new-device-alert

Closes `B-261129-new-device-alert` (rank 2 of the table in
[docs/design/login-methods.md](../design/login-methods.md#4-other-improvements-ranked-by-value-per-effort)).

### What changed

- New module `device` (pure; the app sets the cookie, stores the rows and sends the mail):
  - `issue(now) -> Issued { cookie, known }`: a 256-bit device cookie (`token::Token`) and the `KnownDevice` row
    (digest, `first_seen`, `last_seen`).
  - `classify(known, received, now) -> Seen::{Known, New, Missing}`: a malformed or absent cookie is `Missing`; a
    well-formed one that is not this user's, or one last seen `FORGET_AFTER` (400 days, the browsers' cookie cap)
    ago, is `New`. Every row is compared in constant time. The item named `known_digests`; the rows are passed
    instead so `now` can forget old devices.
  - `alert(Attempt, Seen) -> bool`: true only for `Attempt::Succeeded` with `New` or `Missing`.
- `email_link::Purpose::RevokeAll` (`revoke_all`, 24 h, not bound to a browser, no code) and
  `Next::AllSessionsRevoked`. `Purpose::ALL` grows to five (CHANGELOG __Migration__ line).
- README module table, `src/lib.rs` table, ARCHITECTURE (codemap, invariant, context map `sessions`, Vocabulary
  "known device"), `docs/use-cases.md` row 18 (and row 17 rejoined to the table), CHANGELOG.

### Tests

- `tests/policy_tables.rs`: `classify` table (own, forgotten, one second short of forgotten, stranger, absent,
  malformed; no known device) and the `alert` table over every attempt and `Seen`; `RevokeAll` joins the
  purpose x state table (fresh, expired, spent, wrong purpose, codes refused) and the lifetime edge.
- `tests/practices.rs`: a failed sign-in never alerts; a successful one from a new or cookie-less browser does; the
  row and `Debug` hold no cookie; "this was not me" is single use, expires after 24 h and ends every session.
- `tests/properties.rs`: `classify` never panics on random cookie text and knows its own cookie.

## 2026-11-29: feat/pwned-range-helper

Closes `B-261129-pwned-range-helper` (rank 1 of [docs/design/login-methods.md](../design/login-methods.md)).

### What changed

- `password::pwned` (inline in `src/password.rs`): `Query::new(password)`, `Query::prefix()` (5 upper-case hex
  characters for `GET https://api.pwnedpasswords.com/range/{prefix}`), a private suffix zeroized on drop and redacted
  in `Debug`; `count(&query, body) -> Option<u64>` parses `SUFFIX:COUNT` lines, skips malformed and padded
  (count 0) rows, compares in constant time. No HTTP, no new dependency (`sha1` was already used by TOTP).
- Module docs give the app's part: `Add-Padding: true`, a user agent, fail open to the built-in list, log once.
- README module table, `src/lib.rs` table, ARCHITECTURE codemap and Vocabulary ("breached password"), CHANGELOG.

### Tests

- Unit: SHA-1 vector of "password", found, absent, padded zero, malformed lines, lower case and CRLF, `Debug`.
- `tests/properties.rs`: `count` never panics on random bodies and finds its own line among noise.
- `tests/practices.rs`: only the 5-character prefix leaves a query; `Debug` hides the suffix.
- `just q-check` (full gate).
