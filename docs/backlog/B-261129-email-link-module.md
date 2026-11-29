---
id: B-261129-email-link-module
status: todo
requested: 2026-11-29
request: R-2611291501-efba
area: product
priority: 6
---

# `email_link`: one-time e-mail links with a purpose, POST to spend, and same-browser binding

Rank 2 of [docs/design/login-methods.md](../design/login-methods.md#2-e-mail-one-time-link-magic-link). Every consumer
app writes invite, confirm-e-mail and reset links on top of `token`; a sign-in link is asked for as an extra option.
The module holds the rules once; the app stores rows and sends mail.

Scope (pure, the app passes `now`):

- `Purpose` (`VerifyEmail`, `Reset`, `SignIn`, `Invite`) with default lifetimes (15 min, 30 min, 24 h, 24 h).
- `Issued { token, digest, binding_digest, code, expires_at }` from `issue(purpose, now)`: a 256-bit token, an
  8-digit code, a random binding cookie value for `SignIn`.
- `check(stored, received, now) -> Outcome` with typed refusals: expired, spent, wrong purpose, wrong binding, wrong
  code, too many codes (5 kill the link).
- The rule as code: an `Outcome::Accepted` for `SignIn` yields "first factor passed" only; a test shows that
  `second_factor::decide` still runs and that the outcome cannot be turned into a step-up `Grant`.
- Docs for the app: `GET` shows a page with one button, the `POST` spends; token in the fragment; one answer for known
  and unknown addresses; the host from the configured public URL.

## Done when

- A table test over purpose x state (fresh, expired, spent, wrong purpose, wrong binding, other device + right code,
  other device + 5 wrong codes) gives the outcomes of the design note.
- `tests/practices.rs` asserts: a sign-in link never satisfies a second factor or a step-up; a link for one purpose is
  refused for another; the binding is required for `SignIn`.
- Property tests: `check` never panics on any received text; the code has no modulo bias (rejection sampling).
- README, codemap, Vocabulary and `docs/use-cases.md` name it; a changelog fragment.

## Not in scope

Storage, mail sending, HTTP routes, a scanner detector.
