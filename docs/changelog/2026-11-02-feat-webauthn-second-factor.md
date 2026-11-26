# feat/webauthn-second-factor

Part 1 of HQ item B-261102-auth-2fa-fido2-everywhere: WebAuthn/FIDO2 and a shared second-factor model, released as v0.3.0.

- `second_factor`: factors, policy (off / optional / required with grace), `decide`, `may_remove`.
- `webauthn` (feature): ceremonies over `CredentialStore` and `CeremonyStore`; library choice in
  `docs/decisions/0001-webauthn-webauthn-rp.md`.
- Tests: policy decision table in `tests/practices.rs`; a software authenticator (ES256, attestation `none`) in
  `tests/webauthn.rs` covering replay, counter lockout, origin, wrong user, duplicates and compare-and-set.
- Skipped: consumers' rollout (the supervisor files those items); attestation verification (not needed for a second
  factor, `none` by decision).
