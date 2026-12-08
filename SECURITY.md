# Security

## Reporting a vulnerability

Report it privately through GitHub's "Report a vulnerability" button on the repository's Security tab (a private
security advisory), not in a public issue. Say which version or commit you used and how to reproduce it.

## Known advisories in the dependency tree

`cargo deny check` (part of `just q-check`) and `just q-bulwark` scan `Cargo.lock`. No advisory is ignored:
`deny.toml` has an empty `ignore` list, and a new one is added only with its reason and a row here.

## Accepted static-scan findings

`src/password.rs` hashes a password with SHA-1 for the Pwned Passwords range query: the API defines SHA-1, only the
first five hex characters leave the process, and the digest is never stored (passwords are stored with Argon2id). The
line carries `scan:ignore RS007` and `scan:ignore RS026` with that reason.
