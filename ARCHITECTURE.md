# Architecture

Reviewed against the code on 2026-12-27.

`auth` is a shared Rust library: the building blocks of a web login with a mandatory second factor, used by the
evocaslab apps. It runs inside the app's process, stores nothing durable
(counters and pending sign-ins live in memory) and reads no clock; the app supplies storage (two small traits for WebAuthn) and the time.
It is delivered as a git tag and, once the release workflow's publish job is switched on, as `evocaslab-auth` on
crates.io.

Colours repeat what the shapes already say (person: stadium, service: box, store: cylinder, external: dashed outline),
see the [palette](https://github.com/evocaslab/hq/blob/main/practices/architecture-diagrams.md#colour).

## Context

```mermaid
flowchart LR
    accTitle: Context
    accDescr: A user logs in through a browser to an app that embeds the auth library. The app keeps users, credentials and pending ceremonies in its own database. The browser's authenticator signs WebAuthn challenges.
    user(["User [person]"]) -->|"password, code, key tap [HTTPS]"| app["App [Rust service, embeds auth]"]
    app -->|"reads, writes [SQL]"| db[("App database [store]")]
    app -.->|"challenge, assertion [WebAuthn]"| authn["Authenticator [external]"]
    classDef person fill:#F2E6ED,stroke:#A8558A,stroke-width:2px,color:#1B1F24
    classDef service fill:#D9EAF3,stroke:#0072B2,stroke-width:2px,color:#1B1F24
    classDef store fill:#E0ECE0,stroke:#2E7D32,stroke-width:2px,color:#1B1F24
    classDef external fill:#E9E9E9,stroke:#6E6E6E,stroke-width:2px,color:#1B1F24,stroke-dasharray:5 3
    class user person
    class app service
    class db store
    class authn external
```

## Containers

```mermaid
flowchart TB
    accTitle: Containers
    accDescr: The only runnable unit is the app, which links the auth library into its process and keeps all state in its own database. The app calls the library; with the webauthn feature the library calls back into the app's store implementations.
    subgraph proc["App process"]
        app["App [Rust service]"]
        lib["auth [Rust library, linked in]"]
        app -->|"calls: policy, hashing, codes, tokens [Rust]"| lib
        lib -.->|"optional: store trait calls [feature webauthn]"| app
    end
    db[("App database [store]")]
    app -->|"reads, writes [SQL]"| db
    classDef service fill:#D9EAF3,stroke:#0072B2,stroke-width:2px,color:#1B1F24
    classDef store fill:#E0ECE0,stroke:#2E7D32,stroke-width:2px,color:#1B1F24
    class app,lib service
    class db store
```

The library is not a runnable unit: it owns no storage and no clock. The two storage traits (`CredentialStore`,
`CeremonyStore`) are in the codemap below. Cargo features (`Cargo.toml`, `[features]`; none is on by default):

| Feature | Adds | Pulls in |
| --- | --- | --- |
| `qr` | `totp::qr_svg`, `totp::qr_text` (QR codes for TOTP enrolment) | `qrcodegen` |
| `webauthn` | the `webauthn` module: ceremonies for security keys and passkeys | `webauthn-rs-core`, `p256`, `p384`, `url`, `serde`, `serde_json` |
| `oidc` | the `oidc` module: OpenID Connect relying party (PKCE, `state`, `nonce`, ID token checks, step-up by `max_age`) | `openidconnect`, `chrono`, `serde`, `serde_json` |
| `axum` | the `axum` module: generic cookie-session glue for axum 0.8 (extractor helpers, middleware, cookies) | `axum`, `axum-extra` |
| `testkit` | the `testkit` module: attack checks an app runs against its own sign-in routes | nothing |
| `access` | the `access` module: generic pure access evaluator (`Directory`, `Membership`, `Rights`, `Place`, `Scope`, delegation) and `laws` test kit | nothing |

Flows and states: [sign-in](docs/architecture/flows/sign-in.md), [passkey ceremonies](docs/architecture/flows/passkey.md),
[step-up](docs/architecture/flows/step-up.md), [second-factor states](docs/architecture/second-factor.md). No generated
view: the module list is the one `src/lib.rs` declares, and `tests/architecture_pins.rs` fails when the codemap or the
feature table drifts from `src/`, `tests/` and `Cargo.toml`, so a generator would only repeat that check.

## Codemap

One row per file; `tests/architecture_pins.rs` fails when a `src/*.rs` or `tests/*.rs` file has no row.

| File | Role |
| --- | --- |
| `src/lib.rs` | crate root: module list, `Error` re-export, `constant_time_eq` |
| `src/error.rs` | the crate's `Error` type; no variant carries a secret |
| `src/random.rs` | OS random bytes (`getrandom`), the one source for every secret |
| `src/hmac.rs` | HMAC over SHA-1 and SHA-256, private (used by `totp`, `recovery`, `secret`) |
| `src/password.rs` | Argon2id `Hasher`: hash, verify, burn; `Policy`; `pwned` (range-API `Query` and `count`, no HTTP) |
| `src/email.rs` | e-mail address normalisation |
| `src/email_link.rs` | one-time e-mail links: `Purpose`, `issue` -> `Issued` (token, binding, code, `Stored` row), `check` -> `Outcome`; pure |
| `src/device.rs` | known devices for the new-device alert: `issue` (cookie, `KnownDevice` row), `classify` -> `Seen`, `rotate`, `alert`; pure |
| `src/mail.rs` | the content of the library's mails: `MailKind`, `render` -> `Rendered` (subject, text, HTML), redacting `LinkUrl`; pure, sends nothing |
| `src/secret.rs` | secrets at rest: `Key` and subkeys; `SecretRing` (one active key, old read-only keys, `reencrypt`) |
| `src/sealed.rs` | files at rest: `seal` / `open` under a data key per item, wrapped by `Key`; `Context` of ids; pure, the app stores `Sealed` |
| `src/key_ring.rs` | envelope encryption for an app's own record layout: `KeyRing` of key-encryption keys, its `0600` file, data-key wrap, value `encrypt` / `decrypt`, `associated_data` framing |
| `src/token.rs` | opaque 256-bit tokens; only the digest is stored |
| `src/session.rs` | session expiry: `Policy` (idle timeout, absolute lifetime), `check` -> `Status`, `cutoffs` for cleanup; keeps no session, pure |
| `src/session_cap.rs` | a session's limit: `Class`, `Cap` (`narrow`, `allows`, `permits`, `limit`), the column text; no storage, no clock, pure |
| `src/risk.rs` | risk-based step-up: `assess(Observed, hints, Limits, now)` -> `Demand` and reasons, `methods`; the strictest rule wins, pure |
| `src/access.rs` | feature `access`: generic pure access evaluator over `Action` (`Directory`, `Membership`, `Assignment`, `Scope`, `Place`, `Rights`, `may_manage_user`) and `laws` test kit |
| `src/throttle.rs` | `Throttle`, `LockoutPolicy`, `PendingStore` (password passed, code not yet) |
| `src/totp.rs` | TOTP seed and code check with replay guard; QR output under feature `qr` |
| `src/recovery.rs` | single-use recovery codes and their keyed digests |
| `src/federation.rs` | provider sign-in rules: `Identity` (`iss`, `sub`), `decide_sign_in` -> `Decision`, `may_link`, `may_unlink`, `assurance` -> `Assurance`; no protocol, pure |
| `src/oidc.rs` | feature `oidc`: `Provider` (authorize URL, callback checks, step-up) over `openidconnect`; returns `federation::Identity` and `Claims`; stores nothing, the app keeps the `Pending` value; the clock is an argument |
| `src/admin_reset.rs` | "admin reset 2FA" contract: `Factors`, `Audit`, `Notifier` traits, `reset` (step-up required); no storage, pure |
| `src/second_factor.rs` | `Factor`, `Policy`, `Login`, `Decision`, `decide`, `decide_login`, `may_remove`; no I/O |
| `src/sign_in.rs` | `Engine`: password step, pending sign-ins by random token, counted second steps, `may_change_factors`; in memory, the app loads accounts and checks factors |
| `src/testkit.rs` | feature `testkit`: `App` (the app drives its own routes), `run` -> `Report` of broken sign-in rules; uses no other module |
| `src/step_up.rs` | `StepUp`: password, TOTP or fresh passkey assertion to `Outcome`; takes the passkey result as data, so needs no feature |
| `src/webauthn.rs` | feature `webauthn`: `RelyingParty` over `webauthn-rs-core` and the storage traits `CredentialStore`, `CeremonyStore`; owns no storage, its only clock use is the ceremony expiry; the encodings of a stored row are in its private submodule `webauthn/stored.rs`; `webauthn/staging.rs` holds `CredentialStaging` and `CeremonyStaging`, the two traits over an in-memory copy that records the writes; `webauthn/set.rs` holds `RelyingPartySet`, one relying party per RP ID for an app reached at several hosts; `webauthn/model.rs` holds `Aaguid`, `Attachment` and `Transport` (display only), with the model names in `webauthn/aaguid.txt` |
| `src/axum.rs` | feature `axum`: `SessionAuthority` trait, `resolve_session`, `require_auth` middleware with sliding cookie, `session_cookie`, `AuthRejection`; no storage, the app implements the trait |
| `src/readiness.rs` | startup self-check of RP id, origins, public URL and secrets key, for one relying party (`check`) or a set of them (`check_set`, with key rows per RP ID); pure |
| `tests/practices.rs` | the promises every consumer gets by upgrading |
| `tests/sign_in.rs` | the sign-in engine's rules, each as an attack that must fail |
| `tests/sign_in_properties.rs` | random operation sequences against the engine's pending-sign-in rules |
| `tests/session_cap.rs` | the cap's laws, one test each, over every cap and class |
| `tests/risk.rs` | the risk rule table and its properties over every case: signals never lower the demand |
| `tests/access.rs` | feature `access`: the six `access::laws` over a sample `Action` catalogue, plus admin/cap and cycle checks |
| `tests/sealed.rs` | sealed files: round trip, tampering, wrong key, label or context, and the stored layout (a vector made with libsodium) |
| `tests/secret_ring.rs` | master-key ring: unknown id, old key decrypts, rotation round trip, redacted `Debug` |
| `tests/admin_reset.rs` | admin reset 2FA: step-up required, factors deleted, enrolment forced, audit and alert |
| `tests/key_ring.rs` | key ring: file format and mode, never replaced, redacted `Debug`, wrap and value round trip, and a stored value made before the move |
| `tests/testkit.rs` | feature `testkit`: an app on the engine passes, the same app with one hole at a time does not |
| `tests/testkit_replace.rs` | feature `testkit`: the TOTP replacement suite (`testkit::replace`) passes a correct app and catches each broken one |
| `tests/login_flow.rs` | password, policy decision, TOTP or recovery code, end to end |
| `tests/properties.rs` | parsers of client text never panic and round-trip |
| `tests/second_factor_model.rs` | operation-sequence model of the policy; pins the state diagram |
| `tests/policy_tables.rs` | exhaustive factor-removal enumeration; step-up, TOTP, token and pending-login tables |
| `tests/webauthn.rs` | ceremonies against a software authenticator |
| `tests/relying_party_set.rs` | several relying parties: the decision, the removal guard and the set's readiness |
| `tests/webauthn_staging.rs` | feature `webauthn`: the staging stores record each write once and nothing else |
| `tests/webauthn_stored.rs` | credential rows stored by 0.6.0 (`tests/fixtures/`) keep signing in; also the AAGUID captured at registration and attachment and transports in words; authenticator in `tests/support/` |
| `tests/oidc.rs` | feature `oidc`: a fake in-process issuer (own RSA or EC key, no network); one test per refused check |
| `tests/axum.rs` | feature `axum`: a real router with a fake authority: 401, 403, cookie attributes, refresh |
| `tests/context_map.rs` | the context map below against `src/` |
| `tests/architecture_pins.rs` | codemap, feature table and flow participants against the code |

## Invariants

- In `sign_in`, every wrong password costs one Argon2 verification and gets one answer, nobody can lock another
  person's account, and a pending sign-in never changes factors once one is confirmed (`tests/sign_in.rs`).
- No module reads the clock, the environment or a database: the app passes `now` and implements the traits. One
  exception: a WebAuthn ceremony expires after five minutes of the system clock (`src/webauthn.rs`). The `testkit` feature also times sign-in calls for its
  same-cost check (`src/testkit.rs`), and its replacement checks default `App::now_unix` to the system clock for
  apps without a fake one (`src/testkit/replace.rs`). `scripts/docs/boundaries.sh` allows exactly these lines.
- A stored credential signs in only for the user it belongs to: the WebAuthn library checks neither the owner nor the
  user handle, `src/webauthn.rs` does (`tests/webauthn.rs`, `tests/webauthn_stored.rs`).
- A row stored by an older version keeps signing in, or fails with `Error::UnsupportedCredential` (Ed25519, RSA over
  8192 bits); reading stored bytes never panics (`tests/webauthn_stored.rs`, `tests/properties.rs`).
- A passwordless passkey sign-in requires user verification and counts as both factors; an account may turn it on
  only with two passkeys (`tests/webauthn.rs`, `tests/practices.rs`).
- A key is offered, excluded and accepted only under the RP ID it was registered under (`Credential::rp_id`); a
  forged RP ID in a row is refused by the signature check, and a row without one is usable nowhere
  (`tests/webauthn.rs`, `tests/webauthn_stored.rs`).
- A ceremony is single use and a security key's signature counter, when non-zero, must grow (`tests/webauthn.rs`).
- An e-mail link serves one purpose; a sign-in link needs the asking browser's binding and only replaces the password
  step: `decide_login(Login::EmailLink, ..)` is `decide`, and no link outcome becomes a step-up `Grant`
  (`tests/practices.rs`, `tests/policy_tables.rs`).
- A new-device alert follows only a successful sign-in, or a right password with a failed second factor, from a
  browser without a known, recent device cookie; a wrong password never alerts, and a rotated cookie's old value is no
  longer known (`tests/practices.rs`, `tests/policy_tables.rs`).
- A provider sign-in is keyed by (`iss`, `sub`) and never links by e-mail; a provider's MFA counts only from an issuer
  the app trusts, with `amr`/`acr` and a fresh `auth_time`; otherwise the second factor is decided as after a password
  (`src/federation.rs` tests, `tests/practices.rs`).
- A session ends at its idle timeout or its absolute lifetime, whichever comes first; activity never extends the
  lifetime, and the cleanup bounds select exactly the expired sessions (`src/session.rs` tests, `tests/practices.rs`).
- A capped session holds the user's rights ∩ its cap, administrators included; no operation widens a cap, and an
  unknown column text is refused (`tests/session_cap.rs`, `tests/practices.rs`).
- A sealed file opens only under the master key, label and context ids that sealed it; every item has its own data
  key, and the stored layout does not change (`tests/sealed.rs`, `tests/practices.rs`).
- A key ring's file and what its keys wrapped or sealed stay readable; a ring file open to group or others is refused,
  an existing one is never replaced, and no error or `Debug` output carries a key (`tests/key_ring.rs`).
- A master-key ring encrypts only with its active key and opens by the stored key id; an unknown id is `Error::UnknownKey`,
  never a panic (`tests/secret_ring.rs`). An admin reset runs only with a fresh step-up and always audits and alerts
  (`tests/admin_reset.rs`).
- A recovery code never satisfies a `Required` policy; the last primary factor cannot be removed under it
  (`src/second_factor.rs` tests, `tests/practices.rs`).

## Context map

Four contexts inside one crate; each owns the modules below, and `tests/context_map.rs` fails when a `src/` module
is in none of them or a listed module is gone. Dependency direction: `factors` and `sessions` may use `identity`, `sessions` never `factors`;
`identity` uses neither, and `flow` sits on top of all three. Their words are in the Vocabulary table below.

<!-- context-map:start -->
| Context | Owns (`src/`) | Glossary terms |
| --- | --- | --- |
| identity | `password`, `email`, `secret`, `sealed`, `key_ring`, `random`, `hmac`, `error` | user, password, secret, sealed item, key ring |
| factors | `second_factor`, `admin_reset`, `totp`, `recovery`, `webauthn`, `step_up`, `federation`, `oidc` | factor, code, claim, provider identity |
| sessions | `token`, `throttle`, `readiness`, `email_link`, `device`, `mail`, `session`, `session_cap`, `access`, `axum` | token, session, session cap, access, e-mail link, known device, mail |
| flow | `sign_in`, `risk`, `testkit` | pending sign-in, second step, demand |
<!-- context-map:end -->

## Vocabulary

One bounded context: the library's words are fixed here, and a caller keeps its own meaning for the same word
([HQ service-boundaries](https://github.com/evocaslab/hq/blob/main/practices/service-boundaries.md)). Nothing is split.

| Word | Inside `auth` | In the calling app |
| --- | --- | --- |
| token | 256-bit opaque value (`token::Token`) of 64 lower-case hex characters; only its digest is stored | the session cookie, a one-time link or a pending login: the app decides which and how long it lives |
| session | not a type: the library never keeps one; `session` only judges the two times of one (`session::Times`) | the app's signed-in state, its store, its limits and the cleanup job |
| session cap | `session_cap::Cap`: the permission classes one session may use; access is the user's rights ∩ cap, it only narrows | the nullable session column, the class of each permission, the chooser and the banner |
| access | `access` (`Action`, `Directory`, `Membership`, `Assignment`, `Scope`, `Place`, `Rights`): pure role/group/subtree evaluator and delegation checks ("grant only what you hold"); `access::laws` is its law test kit | the app's `Action` enum, the tenant's stored roles/groups/place tree, and the per-tenant lock |
| idle timeout, lifetime | `session::Policy`: the longest pause between two requests, and the longest time from sign-in (absolute, activity does not extend it) | the numbers, chosen per app; the cookie's `Max-Age` |
| sealed item | `sealed::Sealed`: content under its own data key, the data key wrapped under the master key, bound to a `sealed::Context` of ids | an uploaded file or other large private value and its row |
| secret ring | `secret::SecretRing`: the app's master keys, one active and old read-only ones, picked by the key id stored beside each value; `reencrypt` moves a value to the active key | the key files, the backup of the keys, and the background job that re-encrypts rows |
| admin reset | `admin_reset::reset`: a fresh step-up, then all factors deleted, enrolment forced, an audit record, an alert request | who may reset whom, the factor tables, the audit log and the mail queue |
| key ring | `key_ring::KeyRing`: the key-encryption keys, newest first; the newest wraps data keys, the older ones open what a rotation has not reached | the key file's path, the record layout, the labels and the rotation job |
| relying party set | `webauthn::RelyingPartySet`: one relying party per RP ID, picked by the request's host; a key belongs to one RP ID | the list of addresses the app is served at, and the `rp_id` column |
| AAGUID | `webauthn::Aaguid`: the model an authenticator names at registration; shown in the key list, never a rule | the nullable `aaguid` column and the text for an unknown model |
| factor | a way to prove identity (`second_factor`): TOTP, security key, recovery code | what the sign-in screen offers and the account settings list |
| user | an opaque id passed in (the `webauthn` user handle) | the account row |
| code | a TOTP code (6 digits) or a recovery code (ten symbols), told apart by module | what the user types into one box |
| known device | `device::KnownDevice`: the digest of a long-lived device cookie with first and last seen; `device::classify` gives `Known`, `New` or `Missing`, and a successful sign-in or a failed second factor from a new or cookie-less browser alerts | the per-account `__Host-device-…` cookie, the per-user device table, the alert mail and its "this was not me" link |
| demand | `risk::Demand`: none, step-up, strong step-up, sign in again; signals only raise it | the class of each action, the hint sources, the prompt and the log of reasons |
| e-mail link | a one-time link with one `email_link::Purpose` (verify, reset, sign-in, invite, revoke-all); proves "reads this mailbox now"; a sign-in link is a first factor only and bound to the asking browser | the mail, the confirm page and its `POST`, the stored row and the conditional `UPDATE` that spends it |
| mail | content only: `mail::render(MailKind, &Context)` gives `Rendered` (subject, text, HTML); `mail::LinkUrl` holds the token in the fragment and redacts it in `Debug` and `Display` | the message, its sender, outbox, provider and retries (the shared mail crate) |
| breached password | a password whose SHA-1 is in the Pwned Passwords corpus (`password::pwned::count` is `Some`) | the app's HTTP call to the range API and its fail-open rule |
| claim | not parsed by default: only with feature `oidc` does `oidc::Provider::finish` verify an ID token; `federation::Claims` holds the assurance claims (`iss`, `amr`, `acr`, `auth_time`) of a verified ID token | the app's cookie or JWT claims, if any |
| provider identity | `federation::Identity`: the pair (`iss`, `sub`) of an `OpenID` Connect issuer, the only key of a provider user; a `federation::Link` ties it to a user; the e-mail is never part of it | the "Sign in with Google" button, the link table and the provider's profile |
