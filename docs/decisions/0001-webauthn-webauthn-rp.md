---
id: 0001-webauthn-webauthn-rp
status: superseded
superseded_by: 0002-webauthn-webauthn-rs-core
date: 2026-11-02
reopen_when: webauthn_rp stops being maintained, a consumer needs device attestation, or webauthn-rs builds without OpenSSL under a licence deny.toml allows
---

# 0001: WebAuthn: `webauthn_rp`, verify-only, behind a feature

## Context

Every consuming app wants passkeys and security keys as a second factor next to TOTP
(backlog item B-261102-auth-2fa-fido2-everywhere in HQ). The crate needs a maintained Rust implementation of the
relying-party side; nothing else in this crate talks to a browser.

Guidance read first: [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) (registration and authentication
ceremonies, section 7; single-use challenge; origin, RP ID hash, flags and signature-counter checks; attestation
`none` is enough unless the app needs device provenance) and the OWASP
[Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
and [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) cheat sheets
(offer more than one factor and recovery, rate-limit the second step, never let a recovery path be weaker than the
factor it replaces).

## Considered options

| Crate | Licence | Notes |
| --- | --- | --- |
| `webauthn-rs` | MPL-2.0 | most used; needs OpenSSL (`openssl-sys`), which fails to build on a bare machine; MPL-2.0 is not in `deny.toml` |
| `webauthn_rp` 0.3 | MIT or Apache-2.0 | pure Rust (RustCrypto), strict spec conformance, ceremony state serialisable, no I/O or storage, `second_factor` constructors |

## Decision

Use `webauthn_rp`, optional (`webauthn` feature), wrapped by `auth::webauthn`: owned structs for credentials,
two small traits for the app's storage, ceremony state kept as bytes, standard W3C JSON in and out. The policy and
the factor model (`auth::second_factor`) have no dependency and are always compiled.

Choices inside the wrapper: attestation `none`, user verification `discouraged` (a password came first; the key is
the second factor), non-discoverable credential requests (the password step names the user), the signature counter
must grow when it is non-zero, the stored state is saved with a compare-and-set.

## Consequences

- MSRV of the feature is Rust 1.86 (the crate has 1.87). A new dependency tree of about 60 crates, only with the feature.
- `cargo deny` needed two advisory ignores (`deny.toml`, each with a reason): both are timing issues in private-key
  or secret-integer arithmetic of `rsa` / `crypto-bigint`, which only verification of public data reaches here.
- The ceremony timeout is checked by `webauthn_rp` against the system clock, not the `now` the app passes.
- Switching library later changes only `src/webauthn.rs`; the stored blobs are the library's `bin` encoding, so a
  switch needs a migration of `public_key` and `state`.
