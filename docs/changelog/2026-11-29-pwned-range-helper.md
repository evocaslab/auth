# feat/pwned-range-helper

Closes `B-261129-pwned-range-helper` (rank 1 of [docs/design/login-methods.md](../design/login-methods.md)).

## What changed

- `password::pwned` (inline in `src/password.rs`): `Query::new(password)`, `Query::prefix()` (5 upper-case hex
  characters for `GET https://api.pwnedpasswords.com/range/{prefix}`), a private suffix zeroized on drop and redacted
  in `Debug`; `count(&query, body) -> Option<u64>` parses `SUFFIX:COUNT` lines, skips malformed and padded
  (count 0) rows, compares in constant time. No HTTP, no new dependency (`sha1` was already used by TOTP).
- Module docs give the app's part: `Add-Padding: true`, a user agent, fail open to the built-in list, log once.
- README module table, `src/lib.rs` table, ARCHITECTURE codemap and Vocabulary ("breached password"), CHANGELOG.

## Tests

- Unit: SHA-1 vector of "password", found, absent, padded zero, malformed lines, lower case and CRLF, `Debug`.
- `tests/properties.rs`: `count` never panics on random bodies and finds its own line among noise.
- `tests/practices.rs`: only the 5-character prefix leaves a query; `Debug` hides the suffix.
- `just q-check` (full gate).
