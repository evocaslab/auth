# Flow: password and second factor

Reviewed against the code on 2026-11-12.

Question: what does an app call, in which order, to sign a user in with a password and a second factor? Pinned by
`tests/login_flow.rs` (`password_then_totp_then_recovery_code`). Participants tagged `[module]` name a `src/` module;
`tests/architecture_pins.rs` checks them. The library keeps no session: the app holds the pending login
(`throttle::PendingStore`).

```mermaid
sequenceDiagram
    accTitle: Sign-in with password and second factor
    accDescr: The app verifies the password, asks the second-factor module what to do, then verifies a TOTP code or a recovery code.
    participant U as User [person]
    participant A as App [app]
    participant P as password [module]
    participant S as second_factor [module]
    participant T as totp [module]
    participant R as recovery [module]
    U->>A: password
    A->>P: Hasher::verify
    P-->>A: true or false
    A->>S: decide(policy, account, now)
    S-->>A: Decision
    alt Decision::Challenge
        A->>U: ask for one of the factors
        U->>A: TOTP code
        A->>T: Secret::check_after (replay guard)
        T-->>A: accepted step or none
    else fallback
        U->>A: recovery code
        A->>R: matches(key, code, stored)
        R-->>A: true or false
    end
    A->>U: session (the app's own)
```
