# Second-factor states

Reviewed against the code on 2026-12-19.

Question: what can the first login step lead to? `second_factor::decide` and `decide_login` map a `Login`
(how the first step was proved) to a `Decision`. The diagram's states are the variants of `Login` and `Decision`;
`diagram_states_match_the_enums` in `tests/second_factor_model.rs` compares them with `src/second_factor.rs`, and
`tests/second_factor_model.rs` holds the full transition matrix.

```mermaid
stateDiagram-v2
    accTitle: First login step and its decision
    accDescr: A password login ends in Challenge when a primary factor can answer here, and in UseOtherAddress when the only factor is a key of another relying party. Without one, policy Off or Optional proceeds, and policy Required gives EnrolSoon before the deadline and EnrolNow after it. A passkey login proceeds when passwordless is on, else PasswordlessOff. An e-mail sign-in link is decided exactly as a password login. A provider sign-in with single-factor assurance is decided as a password login; with multi-factor assurance from a trusted issuer it proceeds.
    [*] --> Password: Login::Password
    [*] --> Passkey: Login::Passkey
    [*] --> EmailLink: Login::EmailLink
    [*] --> Provider: Login::Provider
    EmailLink --> Password: decided exactly as a password
    Provider --> Password: Assurance SingleFactor
    Provider --> Proceed: Assurance MultiFactor
    Password --> Challenge: a primary factor can answer here
    Password --> UseOtherAddress: only keys of another relying party
    Password --> Proceed: none enrolled, policy Off or Optional
    Password --> EnrolSoon: none enrolled, policy Required, now before deadline
    Password --> EnrolNow: none enrolled, policy Required, deadline passed
    Passkey --> Proceed: passwordless is on
    Passkey --> PasswordlessOff: passwordless is off
    Challenge --> [*]
    UseOtherAddress --> [*]
    Proceed --> [*]
    EnrolSoon --> [*]
    EnrolNow --> [*]
    PasswordlessOff --> [*]
```

`Policy` (`Off`, `Optional`, `Required`) is configuration the app passes in, not a state the login moves through, so it
is not drawn; the edge labels name it. The test also checks that the labels mention every `Policy` variant.
`may_remove` (the last primary factor stays under `Required`) is a guard on enrolment, covered by the model test's
operation sequences.
