# Security

## Reporting a vulnerability

Report it privately through GitHub's "Report a vulnerability" button on the repository's Security tab (a private
security advisory), not in a public issue. Say which version or commit you used and how to reproduce it.

## Known advisories in the dependency tree

`cargo deny check` (part of `just q-check`) and `just q-bulwark` scan `Cargo.lock`. Three advisories have no fixed
version that the current dependencies accept; `deny.toml` ignores them with the same reasons, and `just q-bulwark`
still reports them so they stay visible (HQ's go-public check accepts them in its `security-allow.yaml`, with an
expiry):

| Advisory | Crate | Where from | Why it does not apply here | Re-check when |
| --- | --- | --- | --- | --- |
| RUSTSEC-2023-0071 (Marvin timing attack) | `rsa` 0.9 | `webauthn_rp`, feature `webauthn` only | it hits RSA private-key operations (decrypt, sign); this crate only verifies RS256 assertion signatures, a public-key operation, and never holds an RSA private key | `rsa` ships a fixed release or `webauthn_rp` drops it |
| RUSTSEC-2026-0387 (timing variability) | `crypto-bigint` 0.5 | `elliptic-curve` 0.13 (`p256`, `p384`) via `webauthn_rp`, and the dev-only `p256` | the library uses it to verify signatures over public data; no secret integer goes through it; the tests sign with throw-away keys | `webauthn_rp` moves to `elliptic-curve` 0.14 (`crypto-bigint` 0.7.6 or later) |
| RUSTSEC-2026-0620 (AVX-512 scalar multiplication bug) | `curve25519-dalek` 4.1 | `ed25519-dalek` 2 via `webauthn_rp` | in 4.1.x the AVX-512 backend is picked only in a nightly build on an AVX-512 IFMA CPU, and the crate builds on a pinned stable toolchain; the worst case is a valid Ed25519 signature read as invalid (a refused login), never a forged one | `webauthn_rp` moves to `ed25519-dalek` with `curve25519-dalek` 5.1.0 or later |

Without the `webauthn` feature none of these crates is compiled into a consumer's build.

## Accepted static-scan findings

`src/password.rs` hashes a password with SHA-1 for the Pwned Passwords range query: the API defines SHA-1, only the
first five hex characters leave the process, and the digest is never stored (passwords are stored with Argon2id). The
line carries `scan:ignore RS007` and `scan:ignore RS026` with that reason.
