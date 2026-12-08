# Security

## Reporting a vulnerability

Report it privately through GitHub's "Report a vulnerability" button on the repository's Security tab (a private
security advisory), not in a public issue. Say which version or commit you used and how to reproduce it.

## Known advisories in the dependency tree

`cargo deny check` (part of `just q-check`) and `just q-bulwark` scan `Cargo.lock`. No advisory is ignored:
`deny.toml` has an empty `ignore` list, and a new one is added only with its reason and a row here.

Open on 2026-12-08, not ignored: `serde_json` 1.0.154 (feature `webauthn`) has RUSTSEC-2026-0649, RUSTSEC-2026-0650 and
RUSTSEC-2026-0659, fixed in 1.0.157. The first two need serde_json's `raw_value` feature, which axum's `json` feature
turns on, so an app should lock 1.0.157 or later. The gate runs `cargo deny check` on the default features only and
does not see them; `cargo deny --all-features check` does.

## Accepted static-scan findings

`src/password.rs` hashes a password with SHA-1 for the Pwned Passwords range query: the API defines SHA-1, only the
first five hex characters leave the process, and the digest is never stored (passwords are stored with Argon2id). The
line carries `scan:ignore RS007` and `scan:ignore RS026` with that reason.
