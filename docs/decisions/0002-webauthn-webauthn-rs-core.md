---
id: 0002-webauthn-webauthn-rs-core
status: accepted
date: 2026-12-08
reopen_when: webauthn-rs-core stops being maintained or drops its low-level API, a consumer needs device attestation, MPL-2.0 becomes unacceptable for a consumer, or stored pre-0002 rows are gone and the old decoder can be removed
---

# 0002: WebAuthn: `webauthn-rs-core`, pinned, with our own decoder for stored rows

Supersedes [0001](0001-webauthn-webauthn-rp.md).

## Context

`webauthn_rp` kept `rsa` 0.9, `crypto-bigint` 0.5 and `curve25519-dalek` 4.1 in the tree, three accepted advisories
with no fix it could take. Since 0.6 `webauthn-rs` builds on RustCrypto without OpenSSL, which removes the main
reason 0001 rejected it. Its licence is MPL-2.0 (file-level copyleft).

Guidance unchanged from 0001: [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/), section 7, and the OWASP
Multifactor Authentication and Authentication cheat sheets.

## Considered options

| Option | Licence | Notes |
| --- | --- | --- |
| Stay on `webauthn_rp` | MIT or Apache-2.0 | the three advisory ignores stay |
| `webauthn-rs` (safe API) | MPL-2.0 | its own credential types and policy; cannot express a second-factor key and a stored row in our shape |
| `webauthn-rs-core` 0.6.2 | MPL-2.0 | the protocol checks only; ES256, ES384, RS256; no Ed25519; the API is "experts only" |
| Keep `webauthn_rp` to read old rows | MIT or Apache-2.0 | keeps the whole old tree, so it removes nothing |

## Decision

Use `webauthn-rs-core`, pinned to `=0.6.2`, behind the `webauthn` feature. `auth::webauthn` keeps its API; what the
low-level library leaves to the caller is ours and tested:

- the ceremony: single use, bound to its kind and user, expiring after five minutes of the system clock;
- the credential asked for, its owner and the user handle (the library checks none of them);
- no framed ceremony (`crossOrigin`, `topOrigin`);
- duplicate credential ids, the compare-and-set of the counter.

Rows stored by 0.6.0 and older are read by our decoder (`src/webauthn/stored.rs`), only the fields needed to verify,
with `p256` / `p384` to decompress a point. They are not rewritten at login; `upgrade_public_key` rewrites one on
request. The current encoding sets the high bit of the first byte, so the two never overlap. Old Ed25519 rows and RSA
keys over 8192 bits (the `rsa` crate cannot verify them) are refused (`Error::UnsupportedCredential`).

MPL-2.0 is allowed by crate name in `deny.toml`, for `webauthn-rs-core`, `webauthn-rs-proto`,
`webauthn-attestation-ca` and `crypto-glue` only.

## Consequences

- MSRV 1.89.
- A patch release of the library is taken on purpose, with the tests run, never by `cargo update`.
- New and upgraded rows cannot be read by 0.6.0 and older: no rollback for them.
- A user whose only factor is Ed25519 needs another way in before the upgrade; count such rows first.
- A new RS256 enrolment needs a 2048-bit key.
- Test rows of the old encoding are fixtures (`tests/fixtures/webauthn-0.6.0-rows.txt`) that cannot be regenerated.
