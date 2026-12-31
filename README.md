# auth

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/generated/wordmark-dark.svg">
  <img alt="auth logo" src="brand/generated/wordmark.svg" height="56">
</picture>

<!-- dossier:readme-badges:start -->

[![CI](https://github.com/evocaslab/auth/actions/workflows/check.yml/badge.svg)](https://github.com/evocaslab/auth/actions/workflows/check.yml) [![Release](https://img.shields.io/github/v/tag/evocaslab/auth?sort=semver&label=release)](https://github.com/evocaslab/auth/tags) [![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](https://github.com/evocaslab/auth/blob/HEAD/LICENSE) ![MSRV 1.99.1](https://img.shields.io/badge/MSRV-1.99.1-blue)

<!-- dossier:readme-badges:end -->

auth is a Rust library with the building blocks for a web login with a mandatory second factor, for apps that bring
their own framework and storage. It is part of [evocaslab](https://github.com/evocaslab) and published as
[`evocaslab-auth`](https://crates.io/crates/evocaslab-auth).

Status: beta. Releases are `0.x`, so a minor version may break the API;
[CHANGELOG.md](CHANGELOG.md) marks such a change with a **Migration** line.

- **What.** Argon2id passwords, TOTP, opaque tokens, recovery codes, throttling, WebAuthn (passkeys and security keys)
  and the policy for adding and removing factors.
- **Why.** No framework, no storage, no clock (functions take `now`): your app supplies them, so the library fits any
  web stack. Each security rule the library promises is asserted by a test in
  [`tests/practices.rs`](tests/practices.rs). The reasons behind design
  choices are in the [decision records](docs/decisions).
- **How.** Add `evocaslab-auth` under the key `auth` (see [Install](#install)), then start from
  `password::Hasher` and `second_factor::decide`.

## In plain words

Every web app needs a login screen, and it is easy to get the security details wrong—like storing passwords safely,
slowing down guessers, or checking a second step. `auth` gives Rust apps tested building blocks for logins: password
hashing, authenticator codes, recovery codes, passkeys and security keys, session timeouts, and rate limits. It does
not take over your web framework or database; it handles the security math and rules while your app stores the data.
Use it when you are building a Rust web app and want reliable login and second-factor rules without rebuilding them from
scratch.

For example, when someone signs in, your app passes the password attempt to `auth`, which checks it and tells your app
whether to open a session, ask for a second factor like an authenticator code or security key, or block repeated wrong
tries.

## Install

From [crates.io](https://crates.io/crates/evocaslab-auth), for versions published there (the first is 0.10.0):

```toml
[dependencies]
# The package is `evocaslab-auth`; the key `auth` keeps `use auth::...`.
auth = { version = "0.12.0", package = "evocaslab-auth" }
```

Or a git dependency pinned to a tag, never a branch (`Cargo.lock` records the commit):

```toml
[dependencies]
auth = { git = "https://github.com/evocaslab/auth", tag = "v0.12.0", package = "evocaslab-auth" }
```

## Use

Other libraries and when to pick one instead: [WHY.md](WHY.md).
What it is for, step by step: [docs/use-cases.md](docs/use-cases.md). Who needs what, with the test of each story:
[docs/user-stories.md](docs/user-stories.md). How it is built: [ARCHITECTURE.md](ARCHITECTURE.md). Name and colours:
[docs/brand.md](docs/brand.md), defined in [brand/brand.yaml](brand/brand.yaml).

| Module | What |
| --- | --- |
| `password` | Argon2id (OWASP floor 19 MiB / 2 / 1), `needs_rehash`, `burn` for unknown users, `Policy` (12+, 64+ allowed); `password::pwned`: Pwned Passwords range-API helpers (`Query::prefix` to send, `count` on the response; no HTTP) |
| `totp` | RFC 6238, 6 digits, 30 s, one step of skew, `check_after` replay guard, `otpauth` URL; QR with feature `qr` |
| `token` | 256-bit opaque tokens, SHA-256 digests, `digest_of_received` shape check |
| `recovery` | ten single-use codes, unbiased symbols, HMAC-SHA-256 digests under a key outside the database |
| `throttle` | sliding-window `Throttle`, `LockoutPolicy`, `PendingStore` (5 min, 5 wrong codes counted by `reserve`, single use) |
| `secret` | XChaCha20-Poly1305 for small secrets (TOTP seeds) under labelled HMAC subkeys of one master `Key`; AAD-bound; key from bytes, hex or a `0600` file |
| `sealed` | files at rest: `seal` / `open` with a random data key per item, wrapped under a labelled subkey of the master `Key`; XChaCha20-Poly1305; both bound to a `Context` of the app's ids, so a moved row does not open; the app stores `Sealed { key_id, wrapped_key, content }` and limits the size (one piece, in memory) |
| `key_ring` | envelope encryption for an app's own record layout: a ring of key-encryption keys (rotation) in a `0600` file that is never replaced, data-key wrap, value `encrypt` / `decrypt`, length-prefixed associated data; XChaCha20-Poly1305 |
| `second_factor` | one model for TOTP, security keys and recovery codes: `Enrolled`, `Policy` (`Off` / `Optional` / `Required { since, grace }`), `decide` -> `Decision` (`Proceed`, `Challenge`, `EnrolSoon`, `EnrolNow`, `UseOtherAddress`), `may_remove` |
| `federation` | provider sign-in rules (no protocol): `Identity::new(iss, sub)` (never the e-mail), `decide_sign_in` -> `Decision::{SignIn, CreateAccount, RefuseEmailTaken, RefuseNoAccount}` (never a link by e-mail), `may_link` (uncapped session, fresh step-up), `may_unlink` (keeps a way in), `assurance(claims, trusted, now)` -> `Assurance` (`MultiFactor` only from a trusted issuer with `amr`/`acr` and a fresh `auth_time`), then `decide_login(Login::Provider(..))` |
| `webauthn` | feature `webauthn`: `RelyingParty` (registration and authentication ceremonies), `CredentialStore` / `CeremonyStore` traits, `MemoryStore`, `CredentialStaging` / `CeremonyStaging` (recorded writes for an `async` database), `Credential`, `UserHandle`; opt-in passwordless passkeys (`start_passkey_registration`, `start_passwordless` / `finish_passwordless`, `PasswordlessError`); several hosts: `RelyingPartySet` (one relying party per RP ID, `Credential::rp_id`); for a key list: `Credential::model_name` (AAGUID, short bundled list, data MPL-2.0), `attachment`, `transport_hints` ([decision 0005](docs/decisions/0005-credential-metadata.md)) |
| `oidc` | feature `oidc`: OpenID Connect relying party over `openidconnect` 4: `Provider::begin` -> authorize URL (PKCE `S256`, `state`, `nonce`) and `Pending`, `finish(Pending, Callback, now, http)` -> `Verified { identity, claims, email }`, `begin_step_up` (`max_age=0` and `prompt=login`, `step_up_prompt_login(false)` for an issuer that refuses it; `auth_time` under 10 min, same identity; weak behind a broker), `PendingLogins` single-use store; the app supplies the HTTP client |
| `readiness` | `check` (one relying party) and `check_set` (a set, with key rows per RP ID) -> `Report`: RP id vs public URL host, origins (HTTPS or localhost), secrets key; `summary()` for the startup log, `reasons()` for `/auth/me` |
| `sign_in` | the flow from the password to a full session: `Engine::password_step(Typed, Option<Found>, now)` -> `Next::{SignedIn, SecondFactor, Enrol, UseOtherAddress}`, `begin` (counts) then `finish` / `finish_enrolment`, `revoke`, `may_change_factors(SessionState, Enrolled)`; `Client` (`from_ip`, `from_trusted_header`) names the requester, `Typed::known_device` passes the account-wide failure ceiling. In memory, one server process |
| `session` | when a signed-in session ends: `Policy::new(idle_timeout, lifetime)` (no default), `check(&Times { created_at, last_seen }, now)` -> `Status::{Live { expires_at }, Expired(Expiry::{Idle, Lifetime})}`, `cutoffs(now)` -> bounds to delete expired rows. Stores nothing |
| `session_cap` | a session that holds less than its user: `Cap::{full, read_only, of}` over `Class::{Read, SensitiveRead, Write, Manage}`, `narrow` (never widens), `permits(granted, class)` and `limit(rights, class_of)` (rights ∩ cap, administrators included), `to_column` / `from_column` (`v1:class:read`; full is `NULL`; unknown text refused). Stores nothing |
| `access` | feature `access`: pure access evaluator generic over `Action` (`Directory`, `Membership`, `Assignment`, `Scope`, `Place`, `Rights`), delegation checks (`may_grant_role`, `may_grant_assignment`, `may_change_group`, `may_manage_user`), every check takes the session `Cap` as its last AND (`Rights::permits`, `permits_anywhere`), explain-why (`Rights::explain`, `Directory::holders`), and `access::laws` test kit |
| `risk` | risk-based step-up: `assess(Observed { class, times, grant, device, failed_second_steps }, hints, Limits, now)` -> `Demand::{None, StepUp, StrongStepUp, SignInAgain}` with reasons; spoofable signals (address, country, `User-Agent`) only raise it; `methods(demand, available)` (strong: passkey, else TOTP) |
| `step_up` | `StepUp::check(Proof::{Password, Totp, Passkey}, Credentials, now)` -> `Outcome::{Granted(Grant), Refused(Refusal)}`; TOTP once, passkey assertion at most 60 s old |
| `email` | `normalize`: trim, lower-case, punycode the domain, shape check (ASCII local part <= 64, total <= 254, one `@`, no whitespace or `<>,;"`) |
| `device` | known devices for the new-device sign-in alert: `issue(now)` -> device cookie and `KnownDevice` row (digest, first and last seen), `classify(known, cookie, now)` -> `Seen::{Known, New, Missing}` (forgotten after 400 days), `rotate(known, cookie, now)` -> a new cookie for a known device, `alert(Attempt, Seen)` (true after a successful sign-in, or a right password with a failed second factor, from a new or cookie-less browser; never after a wrong password) |
| `email_link` | one-time e-mail links: `Purpose` (`VerifyEmail` 24 h, `Reset` 30 min, `SignIn` 15 min, `Invite` 24 h, `RevokeAll` 24 h: "this was not me"), `issue` -> `Issued` (token, binding cookie and 8-digit code for sign-in, `Stored` row of digests), `check(stored, Received::{Link, Code}, now)` -> `Outcome::{Accepted(Next), Refused(Refusal)}`; 5 wrong codes kill a link; a sign-in link is a first factor only (`Login::EmailLink`). No storage, mail or routes |
| `mail` | the content of the library's mails (`MailKind`: `VerifyEmail`, `Reset`, `SignIn`, `Invite`, and the alerts `FactorChanged`, `NewDevice`, `SecondFactorFailed`, `PasswordChanged`, `EmailChanged`, `ProviderLinksChanged`): `render(kind, &Context)` -> `Rendered { subject, text, html }` (plain text first, HTML the same text escaped with one button, subject <= 78 characters, a footer naming the address); `LinkUrl::new(public_base, route, &token)` puts the token in the fragment and redacts it in `Debug` and `Display`. Sends nothing: the app hands `Rendered` to its mail sender |
| root | `constant_time_eq` |

```rust
use auth::password::{Hasher, Params, Policy};

Policy::default().check("correct horse battery", "ali")?;
let hasher = Hasher::new(Params::default())?;
let phc = hasher.hash("correct horse battery")?;
assert!(hasher.verify("correct horse battery", &phc));
# Ok::<(), auth::Error>(())
```

Features (all default off): `qr` adds `totp::qr_svg` and `totp::qr_text` (pulls in `qrcodegen`); `webauthn` adds the
`webauthn` module (pulls in `webauthn-rs-core`, MPL-2.0, with `p256`, `p384`, `url`, `serde`, `serde_json`; needs
Rust 1.99.1, the crate's minimum); `oidc` adds the `oidc` module (pulls in `openidconnect` 4, MIT, without an HTTP client, with `chrono`, `serde`,
`serde_json`; see [docs/decisions/0004](docs/decisions/0004-oidc-openidconnect.md)); `axum` adds the `axum` module, the generic cookie-session glue
for axum 0.8 (`SessionAuthority`, `resolve_session`, `require_auth`, cookie helpers; pulls in `axum`, `axum-extra`);
`testkit` (no dependencies, for `[dev-dependencies]`) adds attack checks an app runs against its own sign-in routes:
implement `testkit::App`, then `testkit::run(fresh_app, &Limits::default()).assert_passed()`. It probes equal answers
and timing, password and code guessing, third-party lock-out, wrong codes and made-up pending sign-ins, pending sign-in
survival and single use, enrolment while pending. A pass is not proof: it cannot see what the app stores.
`access` (no dependencies) adds the `access` module: a pure role, group, and subtree-scope evaluator generic over the
app's `Action` catalogue, with delegation checks and the `access::laws` test kit.
More in `examples/` (`cargo run --example login`, `cargo run --example second_factor --features webauthn`) and
`cargo doc --open`.

With `email_link`, one rule is the app's to keep, because the app stores the rows: when a password is changed or reset,
end the account's unspent `Reset` and `SignIn` links and any pending change of its e-mail address in the same
transaction. When a new address is confirmed, end the links mailed to the old one.

With `oidc`, two rules are the app's to keep:

- The HTTP client it passes must not follow redirects.
- An app with several processes stores each pending login in shared storage and consumes the row atomically (one
  `DELETE .. RETURNING`): `oidc::PendingLogins` is memory in one process.

### Second factor: policy and security keys

The app implements two small traits over its own tables and acts on the data `decide` returns:

```rust,ignore
use auth::second_factor::{Account, Decision, Enrolled, Policy, decide};
use auth::webauthn::{RelyingParty, UserHandle, UserInfo};

let relying_party = RelyingParty::new("example.com")?; // once; the registrable domain, never change it
let policy = Policy::Required { since: rollout_date, grace: Duration::days(14) };

// After the password step:
match decide(policy, &Account { created_at, enrolled }, now) {
    Decision::Challenge(factors) => { /* ask for the first of `factors` */ }
    Decision::EnrolSoon { deadline } => { /* log in, offer enrolment, show the deadline */ }
    Decision::EnrolNow => { /* enrolment page only */ }
    Decision::Proceed => { /* in */ }
    _ => { /* unknown: refuse */ }
}

// Enrolment and login, each a start (JSON for the page) and a finish (the page's reply):
let json = relying_party.start_registration(&credentials, &mut ceremonies, &UserInfo { handle: &user, name, display_name })?;
relying_party.finish_registration(&mut credentials, &mut ceremonies, &user, body, "YubiKey", now)?;
let json = relying_party.start_authentication(&credentials, &mut ceremonies, &user)?;
relying_party.finish_authentication(&mut credentials, &mut ceremonies, &user, body, now)?;
```

The page uses the standard browser API, no library:

```js
const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options); // or parseRequestOptionsFromJSON
const credential = await navigator.credentials.create({ publicKey });          // or .get({ publicKey })
await fetch(url, { method: "POST", body: JSON.stringify(credential.toJSON()) });
```

Why `webauthn-rs-core` and what the wrapper checks itself:
[docs/decisions/0002](docs/decisions/0002-webauthn-webauthn-rs-core.md). Credentials stored by 0.6.0 and older sign in
unchanged, except Ed25519 ones and RSA keys over 8192 bits (`Error::UnsupportedCredential`: the user enrols again);
the `webauthn` module doc says how to count and, if wanted, convert stored rows.
Before a code or assertion is checked, count the attempt with `throttle::PendingStore::reserve`; after a right one,
`take` the token. Show recovery codes when the first factor is enrolled. Adding or removing a factor on a signed-in
session needs a fresh `step_up::Grant` (the registration calls do not ask for one), and call `may_remove` in the
"remove a factor" handler.

An app reached at several hosts builds a `RelyingPartySet` (one `RelyingParty` per RP ID, never shared by
separate apps), takes `set.for_host(host)?` for each request, stores `Credential::rp_id`, and fills
`Enrolled` from all of `set.key_counts(..)`. An app that stores credentials runs `readiness::check_set` at
startup, also with one relying party (`check` sees no stored rows). The `webauthn` module doc ("Several relying
parties") has the one-time column migration and when a rollback is safe; [decision 0003](docs/decisions/0003-passkeys-on-several-hosts.md) the reasons.

## Upgrading

1. Change `version` (crates.io) or `tag = "vX.Y.Z"` (git) in your `Cargo.toml`, then run
   `cargo update -p evocaslab-auth`.
2. Read [CHANGELOG.md](CHANGELOG.md) between the two versions, the **Migration** lines first.
3. Run your app's tests; if they fail, stay on the old version and open an issue.

A fix needed in the library is a pull request here and a new patch release, rather than a `[patch]` in your app.

## Use with AI agents

The repo ships one agent skill, [skills/auth/SKILL.md](skills/auth/SKILL.md): which module serves which login step,
how to add the dependency, and the rules an app must keep around the library. It runs no scripts and fetches nothing.
Copy the `skills/auth` folder into your agent's skills directory (for Claude Code, `.claude/skills/`) to use it; it
targets auth 0.5 or later. The library has no CLI, so there is no `--json` contract; the API reference is
`cargo doc --open --all-features`. This repo's own rules for agents that develop it are in [AGENTS.md](AGENTS.md).

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says; it also lists the known advisories in the
dependency tree and why they stay. The gate runs `cargo deny` over the dependencies, and GitHub code scanning and
Dependabot watch the repo.

## Develop

```bash
just setup-all   # tools, hooks (needs rustup; cargo-deny, cargo-nextest, cargo-shear, cargo-semver-checks via `cargo install --locked`)
just q-fast      # edit loop
just q-check     # full gate: fmt, clippy -D warnings, doc, tests, cargo-deny, cargo-shear, script checks
just release X.Y.Z        # maintainers: on a clean main with a green gate, tag vX.Y.Z (add `push` to push it)
```

`.github/workflows/release.yml` calls the org's reusable
[rust-lib-release](https://github.com/evocaslab/.github#release-kit) workflow: for a `v*` tag it runs fmt, clippy and
the tests, publishes the crate to crates.io from the environment `crates-io` while the repo variable
`PUBLISH_CRATES` is `true` (the secret `CARGO_REGISTRY_TOKEN` while it exists, trusted publishing otherwise), then
creates the GitHub release. Its notes are the version's `CHANGELOG.md` section, and a tag with none is refused before
publishing. For an existing tag:
`gh workflow run release.yml --ref vX.Y.Z`.

`.github/workflows/nightly.yml` runs `just q-check` and a whole-history secret scan on `main` once a day, so a new
advisory shows up without a commit.

`.github/workflows/msrv.yml` builds the library on its `rust-version` when a manifest or the lockfile changes, and weekly.

crates.io shows the short [docs/crates-io.md](docs/crates-io.md), not this file: its links must be absolute. The
`dossier` hook checks that, and the documents listed in `dossier.yaml`.

The public API is the exported items, the cargo features and the config keys. `just q-semver` checks it against the
last tag with `cargo-semver-checks`; `just release` runs it too. Tags are never moved or deleted.

## Needs

Generated from `needs.yaml` (`needs render`).

<!-- needs:begin (generated by scripts/needs.py render; do not edit) -->
| Need | Contexts | Level | Why |
| --- | --- | --- | --- |
| `git` (tool) | develop, ci, release | required | version control and worktrees |
| `uv` (tool) | develop, test, ci | required | runs the Python tools, helper scripts and the hooks |
| `python` (tool) | develop, test, ci | required | the interpreter uv installs for the gate scripts |
| `just` (tool) | develop, test, ci, release | required | every command is a recipe |
| `prek` (tool) | develop, ci | required | runs the gate hooks (.pre-commit-config.yaml) |
| `cargo` (tool) | develop, test, ci, release | required | builds, lints and tests the crate |
| `cargo-deny` (tool) | develop, ci | required | the gate checks advisories, licenses and sources (cargo deny check) |
| `cargo-shear` (tool) | develop, ci | required | the gate fails on an unused dependency (cargo shear) |
| `cargo-nextest` (tool) | develop, test, ci | required | runs the Rust tests and prints the slowest (.config/nextest.toml) |
| `cargo-semver-checks` (tool) | develop, release | optional | catches an accidental API break against the last tag |
| `node` (tool) | develop, ci | optional | the markdownlint hook runs on Node |
| `gh` (tool) | develop, release | required | pull requests and issues and registry clones |
| `tmux` (tool) | develop | optional | hosts the Claude Code sessions (just cc-1) |
| `claude` (tool) | develop | optional | Claude Code is the agent that works in this repo |
| `crates.io,static.crates.io,github.com` (network) | develop, test, ci, release | required | the first build fetches crates and the advisory db; releases push a tag |
<!-- needs:end -->

## How this is built

Most of this code and documentation is written by AI coding agents (Claude Code and others) under the maintainer's
direction. Changes pass the repository's automated checks before they land: tests, lints, secret and dependency scans.
Not every line is reviewed by a person. The working rules are in [AGENTS.md](AGENTS.md).

## License

Code, schemas and examples: licensed under either of the Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
or the MIT license ([LICENSE-MIT](LICENSE-MIT)), at your option (SPDX: `MIT OR Apache-2.0`). Documentation:
CC BY 4.0. The name and logo are not licensed; see [TRADEMARKS.md](TRADEMARKS.md).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
