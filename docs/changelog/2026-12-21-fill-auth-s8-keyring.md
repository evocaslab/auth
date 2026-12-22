# claude/fill-261221-auth-s8-keyring

Closes `B-261104-auth-s8-key-rotation-reset`.

## What changed

- `secret::SecretRing` and `secret::Stored`: one active master key plus old read-only keys, picked by the key id stored
  beside each value. `encrypt` always uses the active key; `decrypt` of an id the ring lacks is the new
  `Error::UnknownKey(id)`; `reencrypt` moves a value to the active key and returns `Ok(None)` when it already is
  there. `Debug` shows key ids only. The module docs carry the key-backup rule: keep the keys apart from database
  backups, in a password manager or the encrypted HQ backup.
- `admin_reset`: the contract for "admin reset 2FA" over the app's `Factors`, `Audit` and `Notifier` traits. `reset`
  refuses without a fresh `step_up::Grant`, then deletes every factor, forces enrolment, writes an `AuditRecord` and
  requests a `MailKind::FactorChanged` alert; a mail failure is reported in `Done::alerted` and does not undo it.

## Tests

`tests/secret_ring.rs` (unknown id, old key decrypts, rotation round trip, tamper, duplicate key, redacted `Debug`),
`tests/admin_reset.rs` (step-up required, order of effects, audit and alert, store, audit and mail failures).

## Skipped

No re-encryption job: the app walks its rows. `sealed` and `key_ring` keep their one-key and ring APIs.
