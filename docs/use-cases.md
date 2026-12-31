# Use cases

Who uses `auth` and for what. The actor is always the developer of a Rust web app that embeds the library; the app
owns storage, HTTP and the clock (see [ARCHITECTURE.md](../ARCHITECTURE.md)). Each line names the module that serves
it; `tests/practices.rs` asserts the rule behind it. [user-stories.md](user-stories.md) gives each row (same
number) its Given/When/Then lines and the test that proves them.

| # | As an app developer, I want to | So that | Module |
| --- | --- | --- | --- |
| 1 | hash a new password and verify it at login, rehashing an old hash on success | a stolen database does not give passwords, and parameters can rise later | `password` |
| 2 | run a dummy verify for an unknown user | the login answer takes the same time whether the account exists or not | `password` |
| 3 | refuse a password shorter than 12 characters and accept a long one | the policy matches OWASP without a cap that breaks passphrases | `password` |
| 4 | enrol a user in TOTP (secret, `otpauth` URL, QR code) and check a 6-digit code once | an authenticator app works as a second factor and a seen code cannot be replayed | `totp` (QR with feature `qr`) |
| 5 | register and use a security key or passkey | the user can sign in with WebAuthn, with origin, RP id and counter checked | `webauthn` (feature `webauthn`) |
| 6 | decide after the password step whether to challenge, ask to enrol, or let the user in | one policy (off, optional, required with a grace period) covers TOTP, keys and recovery codes | `second_factor` |
| 7 | refuse to remove a user's last primary factor | a required second factor cannot be switched off by accident | `second_factor` |
| 8 | give the user ten recovery codes and spend one once | a locked-out user gets back in, and a stolen database does not give the codes | `recovery` |
| 9 | issue session cookies and one-time links as opaque tokens and store only their digest | a leaked database or memory dump holds no usable token | `token` |
| 10 | limit login attempts per client and identity and lock an account after repeated failures | guessing is slow, and the client gets a `Retry-After` | `throttle` |
| 11 | keep "password passed, code not yet" logins for five minutes and five wrong codes | the second step is single use and short lived | `throttle::PendingStore` |
| 12 | encrypt a TOTP seed in the database under a key kept outside it | a leaked database alone gives no secret, and a ciphertext moved to another row fails | `secret` |
| 13 | ask a signed-in user to prove it again before a sensitive action | changing a password or a factor needs a fresh password, code or passkey | `step_up` |
| 14 | check the WebAuthn and secrets settings at startup | a wrong RP id or a missing key shows in one log line, not when a user first enrols | `readiness` |
| 15 | normalise an e-mail address once at the edge | `Anna@Пример.рф` and its punycode form are one account, and a malformed address is refused | `email` |
| 16 | send a one-time link to verify an address, start a reset, accept an invite or sign in without the password | a mail scanner cannot spend it, a link for one purpose fails for another, a sign-in link works only in the browser that asked (or by its code there), and the second factor is still asked | `email_link` |
| 17 | sign a user in through Google or another OIDC provider once the app verified the ID token | the provider user is (`iss`, `sub`), an address that already has an account is refused instead of linked, a link needs a fresh step-up, the last way in cannot be unlinked, and the provider's MFA counts only from an issuer the app trusts | `federation` |
| 18 | tell the user about a sign-in from a browser they never used, with a "this was not me" link | a successful sign-in from a new or cookie-less browser alerts, a failed one never does (no flood from guessing), and the link ends every session once | `device`, `email_link` |
| 19 | take a user from the typed password to a full session without writing the state machine | wrong, unknown, over-long and locked answer alike; a stranger cannot lock the account; a half signed-in session cannot add a factor | `sign_in` |
| 20 | end a signed-in session after a pause and after an absolute time, and delete the expired rows | a forgotten or stolen session stops working, however busy it is kept | `session` |
| 21 | keep an uploaded file encrypted in the database | a dump alone shows nothing, a row moved elsewhere does not open, and a key rotation need not re-encrypt the content | `sealed` |

Out of scope: storage, HTTP routes, sending mail, and SAML (sessions middleware is in the optional `axum` feature, and the OIDC flow and ID token checks are in the optional `oidc` feature). The app builds those on top; [examples/](../examples) shows a login and a second-factor flow.
