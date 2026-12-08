# 2026-12-08: `feat/webauthn-rs-core`

- The `webauthn` feature runs on `webauthn-rs-core` 0.6.2; `webauthn_rp`, `rsa` 0.9 and `crypto-bigint` 0.5 are gone.
- Rows stored by 0.6.0 and older sign in through our own decoder; old Ed25519 rows and RSA keys over 8192 bits are
  refused. Second-factor options ask for user verification when a passkey is allowed.
- MSRV 1.89; MPL-2.0 exceptions by crate name; no advisory ignores. Breaking changes: `CHANGELOG.md`.
- Tests: `tests/webauthn_stored.rs` (fixtures written by the old code), `tests/webauthn.rs`, `tests/properties.rs`.
- Skipped: the consumers, a release tag, a sign-in with a real security key.
- HQ item: `B-261207-auth-webauthn-library` (step 3 of its plan; the item stays open).
