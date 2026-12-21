# Flow: passkey ceremony (passwordless sign-in)

Reviewed against the code on 2026-12-20.

An app reached at several hosts holds a `RelyingPartySet` and first takes `for_host(host)`: the flow below then runs on
that relying party, and a key of another RP ID answers `PasswordlessError::OtherRelyingParty`
([decision 0003](../../decisions/0003-passkeys-on-several-hosts.md)).

Question: how does a passwordless passkey sign-in cross the app, the library and the browser? Code:
`RelyingParty::start_passwordless` and `finish_passwordless` in `src/webauthn.rs` (feature `webauthn`), then
`second_factor::decide_login`; ceremonies tested in `tests/webauthn.rs`. A ceremony is stored once and taken once.

```mermaid
sequenceDiagram
    accTitle: Passwordless passkey sign-in
    accDescr: The app starts a ceremony in the webauthn module, which stores it through the app's ceremony store. The browser's authenticator signs the challenge. The module finishes the ceremony using both stores, then the second-factor module decides whether to proceed.
    participant B as Browser [browser]
    participant A as App [app]
    participant W as webauthn [module]
    participant S as second_factor [module]
    B->>A: sign in with a passkey
    A->>W: start_passwordless(ceremonies)
    W-->>A: options JSON (ceremony put in CeremonyStore)
    A->>B: options
    B->>B: authenticator signs the challenge
    B->>A: assertion
    A->>W: finish_passwordless(credentials, ceremonies, response, now)
    W-->>A: Passwordless or PasswordlessError
    A->>S: decide_login(Login::Passkey, policy, account, now)
    S-->>A: Proceed or PasswordlessOff
```
