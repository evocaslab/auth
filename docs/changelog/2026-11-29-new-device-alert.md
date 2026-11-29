# feat/new-device-alert

Closes `B-261129-new-device-alert` (rank 2 of the table in
[docs/design/login-methods.md](../design/login-methods.md#4-other-improvements-ranked-by-value-per-effort)).

## What changed

- New module `device` (pure; the app sets the cookie, stores the rows and sends the mail):
  - `issue(now) -> Issued { cookie, known }`: a 256-bit device cookie (`token::Token`) and the `KnownDevice` row
    (digest, `first_seen`, `last_seen`).
  - `classify(known, received, now) -> Seen::{Known, New, Missing}`: a malformed or absent cookie is `Missing`; a
    well-formed one that is not this user's, or one last seen `FORGET_AFTER` (400 days, the browsers' cookie cap)
    ago, is `New`. Every row is compared in constant time. The item named `known_digests`; the rows are passed
    instead so `now` can forget old devices.
  - `alert(Attempt, Seen) -> bool`: true only for `Attempt::Succeeded` with `New` or `Missing`.
- `email_link::Purpose::RevokeAll` (`revoke_all`, 24 h, not bound to a browser, no code) and
  `Next::AllSessionsRevoked`. `Purpose::ALL` grows to five (CHANGELOG __Migration__ line).
- README module table, `src/lib.rs` table, ARCHITECTURE (codemap, invariant, context map `sessions`, Vocabulary
  "known device"), `docs/use-cases.md` row 18 (and row 17 rejoined to the table), CHANGELOG.

## Tests

- `tests/policy_tables.rs`: `classify` table (own, forgotten, one second short of forgotten, stranger, absent,
  malformed; no known device) and the `alert` table over every attempt and `Seen`; `RevokeAll` joins the
  purpose x state table (fresh, expired, spent, wrong purpose, codes refused) and the lifetime edge.
- `tests/practices.rs`: a failed sign-in never alerts; a successful one from a new or cookie-less browser does; the
  row and `Debug` hold no cookie; "this was not me" is single use, expires after 24 h and ends every session.
- `tests/properties.rs`: `classify` never panics on random cookie text and knows its own cookie.
