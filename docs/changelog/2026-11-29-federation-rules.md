# feat/federation-rules

Closes `B-261129-federation-rules` (rank 3 of [docs/design/login-methods.md](../design/login-methods.md)).

## What changed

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

## Tests

- Unit tables in `src/federation.rs`: sign-in (link, e-mail taken, policy), link (capped, stale, no step-up), unlink
  (each other way in), assurance (trusted or not, `amr`, `acr`, `auth_time` age and skew edges, missing data).
- `tests/practices.rs`: no `pub fn` takes an e-mail as anything but a flag; an unknown identity with a taken address is
  refused under both policies; the last way in is not unlinked; MFA only when trusted and fresh; a single-factor
  provider sign-in equals `decide`.
