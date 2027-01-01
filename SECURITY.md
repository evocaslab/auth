# Security

## Reporting a vulnerability

Report it privately through GitHub's "Report a vulnerability" button on the repository's Security tab (a private
security advisory), not in a public issue. Say which version or commit you used and how to reproduce it.

## What watches the repo

The gate runs `cargo deny` over the dependencies, and GitHub code scanning and Dependabot watch the repo.

## Known advisories in the dependency tree

`cargo deny --all-features check` (part of `just q-check`) scans `Cargo.lock`. An advisory is ignored in `deny.toml`
only with its reason and a row here. Both rows below come in with the optional `oidc` feature alone, through
`openidconnect` 4, and neither has a release to upgrade to.

| Advisory | Crate | Why it stays |
| --- | --- | --- |
| RUSTSEC-2023-0071 (GHSA-c38w-74pg-36hr): Marvin timing attack, medium | `rsa` 0.9 | The attack targets private-key operations. This library only verifies RS256 ID-token signatures with the provider's public key; it holds and uses no RSA private key. If your app uses `openidconnect` itself to sign with an RSA key, the advisory applies to that use. |
| RUSTSEC-2026-0543: unmaintained, no vulnerability | `chrono` | `openidconnect`'s public API takes `chrono` times; the library makes two timestamp conversions. |

The `webauthn` feature requires `serde_json` 1.0.157 or later (RUSTSEC-2026-0649, -0650, -0659). It was taken inside
the 7-day cooldown on 2026-12-08, as an urgent fix.

## Accepted static-scan findings

`src/password.rs` hashes a password with SHA-1 for the Pwned Passwords range query: the API defines SHA-1, only the
first five hex characters leave the process, and the digest is never stored (passwords are stored with Argon2id). The
line above it carries `omma:ignore` for `rust-weak-hash` and `rust-password-digest` with that reason.

The two advisories above are also ignored in `ommascan.toml`, until the expiry date written there.
