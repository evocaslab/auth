# Using auth

- **What.** Argon2id passwords, TOTP, opaque tokens, recovery codes, throttling, WebAuthn (passkeys and security keys)
  and the policy for adding and removing factors.
- **Why.** No framework, no storage, no clock (functions take `now`): your app supplies them, so the library fits any
  web stack. Each security rule the library promises is asserted by a test in
  [`tests/practices.rs`](../tests/practices.rs). The reasons behind design
  choices are in the [decision records](decisions/README.md).
- **How.** Add `evocaslab-auth` under the key `auth` (see [Install](../README.md)), then start from
  `password::Hasher` and `second_factor::decide`.

Other libraries and when to pick one instead: [WHY.md](../WHY.md).

## Modules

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
| `admin_reset` | "admin reset 2FA" contract over the app's `Factors`, `Audit` and `Notifier`: `reset` needs the administrator's fresh step-up, then forces enrolment, deletes all the user's factors, audits and asks for an alert mail |
| `random` | random bytes from the OS (`bytes::<N>`) and lower-case `hex` |
| `federation` | provider sign-in rules (no protocol): `Identity::new(iss, sub)` (never the e-mail), `decide_sign_in` -> `Decision::{SignIn, CreateAccount, RefuseEmailTaken, RefuseNoAccount}` (never a link by e-mail), `may_link` (uncapped session, fresh step-up), `may_unlink` (keeps a way in), `assurance(claims, trusted, now)` -> `Assurance` (`MultiFactor` only from a trusted issuer with `amr`/`acr` and a fresh `auth_time`), then `decide_login(Login::Provider(..))` |
| `webauthn` | feature `webauthn`: `RelyingParty` (registration and authentication ceremonies), `CredentialStore` / `CeremonyStore` traits, `MemoryStore`, `CredentialStaging` / `CeremonyStaging` (recorded writes for an `async` database), `Credential`, `UserHandle`; opt-in passwordless passkeys (`start_passkey_registration`, `start_passwordless` / `finish_passwordless`, `PasswordlessError`); several hosts: `RelyingPartySet` (one relying party per RP ID, `Credential::rp_id`); for a key list: `Credential::model_name` (AAGUID, short bundled list, data MPL-2.0), `attachment`, `transport_hints` ([decision 0005](decisions/0005-credential-metadata.md)) |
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

## Features, examples and the rules your app keeps

Features (all default off): `qr` adds `totp::qr_svg` and `totp::qr_text` (pulls in `qrcodegen`); `webauthn` adds the
`webauthn` module (pulls in `webauthn-rs-core`, MPL-2.0, with `serde_cbor_2`, `p256`, `p384`, `url`, `serde`, `serde_json`; needs
Rust 1.99.1, the crate's minimum); `oidc` adds the `oidc` module (pulls in `openidconnect` 4, MIT, without an HTTP client, with `chrono`, `serde`,
`serde_json`; see [decisions/0004](decisions/0004-oidc-openidconnect.md)); `axum` adds the `axum` module, the generic cookie-session glue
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

## Second factor: policy and security keys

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
[decisions/0002](decisions/0002-webauthn-webauthn-rs-core.md). Credentials stored by 0.6.0 and older sign in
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
parties") has the one-time column migration and when a rollback is safe; [decision 0003](decisions/0003-passkeys-on-several-hosts.md) the reasons.

## Upgrading

1. Change `version` (crates.io) or `tag = "vX.Y.Z"` (git) in your `Cargo.toml`, then run
   `cargo update -p evocaslab-auth`.
2. Read [CHANGELOG.md](../CHANGELOG.md) between the two versions, the **Migration** lines first.
3. Run your app's tests; if they fail, stay on the old version and open an issue.

A fix needed in the library is a pull request here and a new patch release, rather than a `[patch]` in your app.

## AI agents and this repo

The library has no CLI, so there is no `--json` contract; the API reference is
`cargo doc --open --all-features`. This repo's own rules for agents that develop it are in
[AGENTS.md](../AGENTS.md). The skill itself runs no scripts and fetches nothing.
