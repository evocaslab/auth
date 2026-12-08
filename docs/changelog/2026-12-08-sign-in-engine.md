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

## Not in this slice

Test kit (`testkit` feature), release, adoption in the apps, the HQ conformance check, a pending store for several
server processes, the passwordless and e-mail-link entry into the engine.
