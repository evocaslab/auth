# Security

## Reporting a vulnerability

Report it privately through GitHub's "Report a vulnerability" button on the repository's Security tab (a private
security advisory), not in a public issue. Say which version or commit you used and how to reproduce it.

## Known advisories in the dependency tree

`cargo deny check` (part of `just q-check`) and `just q-bulwark` scan `Cargo.lock`. Two advisories have no fixed
version that the current dependencies accept; `deny.toml` ignores them with the same reasons, and `just q-bulwark`
still reports them so they stay visible:

| Advisory | Crate | Where from | Why it does not apply here | Re-check when |
| --- | --- | --- | --- | --- |
| RUSTSEC-2023-0071 (Marvin timing attack) | `rsa` 0.9 | `webauthn_rp`, feature `webauthn` only | it hits RSA private-key operations (decrypt, sign); this crate only verifies RS256 assertion signatures, a public-key operation, and never holds an RSA private key | `rsa` ships a fixed release or `webauthn_rp` drops it |
| RUSTSEC-2026-0387 (timing variability) | `crypto-bigint` 0.5 | `elliptic-curve` 0.13 (`p256`, `p384`) via `webauthn_rp`, and the dev-only `p256` | the library uses it to verify signatures over public data; no secret integer goes through it; the tests sign with throw-away keys | `webauthn_rp` moves to `elliptic-curve` 0.14 (`crypto-bigint` 0.7.6 or later) |

Without the `webauthn` feature neither crate is compiled into a consumer's build.
