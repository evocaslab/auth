# claude/B-261202-credential-metadata

First step of `B-261202-auth-credential-metadata-in-key-list` (HQ backlog; it stays open).

## What changed

- `webauthn`: the AAGUID is captured at registration (`Credential::aaguid`), named from a small bundled list
  (`Credential::model_name`), and attachment and transports read in plain words. Decision 0005 has the column, the
  migration, the data source and licence, and what is left for later.

## Tests

`tests/webauthn_stored.rs` (registration, unknown and zero AAGUID, a row without the column) and the unit tests in `src/webauthn/model.rs`.

## Skipped

The key lists in the apps and the per-app rollout notes.
