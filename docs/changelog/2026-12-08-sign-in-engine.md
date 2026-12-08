# feat/sign-in-engine

First slice of HQ `B-261129-auth-login-flow-engine`.

## What changed

- New module `sign_in`: `Engine`, `Typed`, `Found`, `Next`, `Refused`, `Attempt`, `SessionState`,
  `may_change_factors`. The app loads the account and checks the factor; the engine owns the order, the answers and
  the limits.
- The password lock is per (login, client), not per account, so a stranger cannot lock a user out. The cost:
  guessing spread over many clients is bounded only by the per-client limit, the password policy and the second
  factor. An account without a second factor has no account-wide ceiling.
- Second steps have an account-wide budget (10 per 15 minutes): only someone who knows the password can reach it.
- Design choice against the plan's storage trait: accounts are passed in as data (as `second_factor` and `step_up`
  do), so an async database needs no adapter; pending sign-ins stay in memory like `throttle`.
- No Fable advisor and no separate Opus design pass ran on the lock rule yet; it is asked as a maintainer question.

## Review (one Sonnet security review, all findings fixed)

- `Throttle::check` kept every refused attempt, so one client could grow memory without limit. It now keeps the newest
  `max_attempts`.
- A later password step could push the user's pending sign-in out: there is no per-account cap now; the password lock
  per (login, client) and the per-client limit bound how many can exist.
- Two forced enrolments could both win: the first one now drops the account's other pending sign-ins.
- A stored value that is no Argon2 hash answered without the Argon2 work.
- `revoke` missed a password step already running; `finish` ignored expiry; a success refilled the account's
  second-step budget.

## Not in this slice

Test kit (`testkit` feature), release, adoption in the apps, the HQ conformance check, a pending store for several
server processes, the passwordless and e-mail-link entry into the engine.
