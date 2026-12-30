# claude/device-rotation-alerts

- `device::rotate`, `Attempt::SecondFactorFailed`, four new alert `MailKind`s; the docs name the cookie per account,
  cap the rows and delete them on "this was not me" (HQ B-261227-auth-device-rotation-and-alert-cases).
- Tests in `tests/policy_tables.rs`; `tests/practices.rs` already renders every `MailKind`.
