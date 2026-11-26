# Flow: step-up

Reviewed against the code on 2026-11-12.

Question: how does an app re-check a signed-in user before a sensitive action? Code: `StepUp::available` and
`StepUp::check` in `src/step_up.rs`. `check` returns `Outcome::Granted(Grant)` or `Outcome::Refused(Refusal)`; a passkey
proof is an assertion the app already verified with `webauthn`, passed in as data (`Proof::Passkey { asserted_at }`).

```mermaid
sequenceDiagram
    accTitle: Step-up before a sensitive action
    accDescr: The app asks which methods are available, the user supplies a proof, and the step-up module checks it with the password or totp module and returns a grant or a refusal.
    participant U as User [person]
    participant A as App [app]
    participant X as step_up [module]
    participant P as password [module]
    participant T as totp [module]
    A->>X: available(credentials, has_passkey)
    X-->>A: methods
    U->>A: password, TOTP code or passkey tap
    A->>X: check(proof, credentials, now)
    alt Proof::Password
        X->>P: Hasher::verify
    else Proof::Totp
        X->>T: Secret::check_after
    else Proof::Passkey
        X->>X: asserted_at within passkey_max_age
    end
    X-->>A: Granted(Grant) or Refused(Refusal)
```
