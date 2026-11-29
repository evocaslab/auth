# feat/email-link

Closes `B-261129-email-link-module` (rank 2 of [docs/design/login-methods.md](../design/login-methods.md)).

## What changed

- New module `email_link` (pure; the app passes `now`, stores the row, sends the mail, serves the routes):
  - `Purpose` (`VerifyEmail`, `Reset`, `SignIn`, `Invite`) with the design note's lifetimes (24 h, 30 min, 15 min,
    24 h; the backlog item listed them in another order) and stable column names (`as_str`, `parse`).
  - `issue(purpose, now) -> Issued { token, binding, code, stored }`: a 256-bit token; for `SignIn` also a binding
    cookie value and an 8-digit `Code` (rejection sampling, no modulo bias). `stored: Stored` holds the digests,
    `expires_at`, `spent`, `wrong_codes`. The item's flat field list is nested as `Issued::stored`, the row to keep.
  - `check(&Stored, &Received::{Link, Code}, now) -> Outcome::{Accepted(Next), Refused(Refusal)}`; refusals:
    `WrongPurpose`, `WrongToken`, `Spent`, `Expired`, `WrongBinding`, `WrongCode { remaining }`, `TooManyCodes`,
    `NoCode`. The code is salted with the token digest (bound to its link).
  - Module docs give the app's part: `GET` shows one button, `POST` spends with a conditional `UPDATE`, token in the
    fragment, `Referrer-Policy: no-referrer`, one answer for known and unknown addresses, host from the configured
    public URL.
- `second_factor::Login::EmailLink`: `decide_login` treats it as the password step (the enum is `#[non_exhaustive]`,
  so not breaking). `second_factor::may_offer_email_sign_in(policy)`: only under `Required` (design note verdict).
- Review fixes (an Opus review): the module docs make the app reserve a code attempt with a conditional `UPDATE`
  before `check` (a read-check-write would let parallel guesses pass the limit of five); `issue` fails closed
  (born expired) instead of panicking past the last date; tests for the right code without the binding.
- README module table, `src/lib.rs` table, ARCHITECTURE (codemap, context map: `sessions`, invariant, Vocabulary
  "e-mail link"), `docs/use-cases.md` row 16, CHANGELOG.

## Tests

- `tests/policy_tables.rs`: purpose x state table (fresh, expired, spent, wrong purpose, other device, right code,
  five wrong codes) and the lifetime / expiry edge.
- `tests/practices.rs`: a sign-in link is a first factor (`decide_login(EmailLink)` equals `decide`, also with
  passwordless on); no step-up from a link; a link is refused for every other purpose; the binding is required;
  the row and `Debug` hold no secret.
- `tests/properties.rs`: `check` never panics on random received text and accepts its own code with separators.
- Unit: the accept limit is the largest multiple of 10^8 below 2^32, every code has 42 preimages; a
  `compile_fail` doctest pins that `Next` does not convert into a step-up `Grant`.
