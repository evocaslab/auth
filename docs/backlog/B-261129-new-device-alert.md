---
id: B-261129-new-device-alert
status: todo
requested: 2026-11-29
request: R-2611291501-efba
area: product
priority: 2
---

# `device`: known-device decision for the new-device sign-in alert and a "this was not me" link

Rank 4 of [docs/design/login-methods.md](../design/login-methods.md#4-other-improvements-ranked-by-value-per-effort).
NIST SP 800-63B-4 §4.6 wants notifications on security events and ASVS 5 6.3.5 asks to notify users of suspicious
sign-ins; each consumer app sends some alerts today, with its own idea of "new device".

Scope (pure):

- A long-lived device cookie value (`token::Token`), stored as a digest per user with first and last seen.
- `classify(known_digests, received, now) -> Seen` (`Known`, `New`, `Missing`), so the app alerts on `New` and
  `Missing` after a successful sign-in, never on a failed one (no alert flood from guessing).
- An `email_link` purpose `RevokeAll` (depends on `B-261129-email-link-module`): the alert mail's "this was not me"
  link ends every session and asks for a password change; spent by `POST`.

## Done when

- Table tests for `classify`; a test that a failed sign-in never yields an alert decision.
- The `RevokeAll` purpose has the same single-use, `POST`-only and lifetime tests as the other purposes.
- README, codemap and Vocabulary name it; a changelog fragment.
