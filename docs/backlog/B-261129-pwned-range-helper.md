---
id: B-261129-pwned-range-helper
status: todo
requested: 2026-11-29
request: R-2611291501-efba
area: product
priority: 8
---

# `password::pwned`: breached-password check helpers for the Pwned Passwords range API

Rank 1 of [docs/design/login-methods.md](../design/login-methods.md#4-other-improvements-ranked-by-value-per-effort).
NIST SP 800-63B-4 §3.1.1.2 and ASVS 5 6.2.12 want new passwords checked against breached ones; today the crate has a
short built-in list and says "a breached-password list is the application's job". The range API (k-anonymity) needs no
key: the client sends the first 5 hex characters of the password's SHA-1 and compares the suffixes locally.

Scope (pure, no HTTP, no new dependency: `sha1` is already used by TOTP):

- `pwned::Query::new(password) -> Query` with `prefix()` (5 upper-case hex) and the private suffix; `Debug` redacts.
- `pwned::count(&query, body: &str) -> Option<u64>`: parse the `SUFFIX:COUNT` lines, skip padded rows (count 0),
  compare in constant time; `None` when the suffix is absent.
- Docs: the app sends `GET https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true` and a user agent,
  and fails open to the built-in list when the call fails (log once).

## Done when

- Unit tests: a known password's prefix and suffix match a fixed vector; a body with the suffix gives its count; a
  padded row (count 0) is "not found"; lower-case and CRLF bodies parse.
- A property test in `tests/properties.rs`: `count` never panics on any input.
- `tests/practices.rs` asserts that only the 5-character prefix leaves the query (no method returns the full hash).
- README module table, codemap and Vocabulary name the module; a changelog fragment.

## Test list

prefix vector, found, not found, padded zero, malformed lines ignored, CRLF, property never-panics.
