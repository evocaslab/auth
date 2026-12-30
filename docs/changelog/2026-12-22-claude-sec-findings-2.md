# claude/sec-findings-2

Second pass over a security review.

## What changed

See the `Security` section of `CHANGELOG.md`: atomic `PendingStore::reserve`, bounded `Throttle` and `MemoryStore`,
`Error::CounterRegression`, loopback-only `http` origins, password length bound and messages, strict TOTP input.

## Tests

`tests/practices.rs`, `tests/webauthn.rs`, `tests/webauthn_stored.rs` and unit tests in `src/throttle.rs`,
`src/webauthn.rs`, `src/password.rs`, `src/totp.rs`.

## Skipped

Requiring a `Grant` on the registration calls, and binding `Proof::Passkey` to a verified ceremony: both change the
public API.
