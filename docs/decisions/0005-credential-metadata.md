---
id: 0005-credential-metadata
status: accepted
date: 2026-12-22
reopen_when: a passkey-provider or FIDO list under a licence that allows bundling appears, an app needs proven authenticator models (attestation), or the later items are asked for
---

# 0005: What a key list shows: authenticator model by AAGUID, attachment and transports in words

## Context

A key list shows a label, a synced badge and two dates, so two keys named "phone" look alike. The maintainer asked to
store and show more (HQ backlog `B-261202-auth-credential-metadata-in-key-list`, seven proposals). None of it may
change which registration or sign-in is accepted.

## Considered options

Where the model names come from (checked on 2026-12-22):

| Source | Licence | Use |
| --- | --- | --- |
| `passkeydeveloper/passkey-authenticator-aaguids` (the usual passkey-provider list) | none stated | not bundled |
| Lists derived from it, for example Keycloak's `keycloak-webauthn-metadata.json` | the repository is Apache-2.0, the data comes from the unlicensed list | not bundled |
| FIDO Metadata Service | its own terms, not reviewed here | not bundled |
| `darrenjrobinson/PasskeyProviderAAGUIDs` | GPL-3.0 | incompatible with this crate's licences |
| `kanidm/webauthn-rs`, `device-catalog` | MPL-2.0, data written in that project | bundled: two YubiKey entries |

## Decision

First step, in:

1. **Authenticator model (AAGUID).** Captured at registration from the attested credential data into
   `Credential::aaguid`; `Credential::model_name()` looks it up in `src/webauthn/aaguid.txt` (versioned, its source
   and licence in the header). An AAGUID not in the list has no name; all zeros is stored as none. Icons are not
   bundled.
2. **Attachment and transports in words.** `Credential::attachment()` and `Credential::transport_hints()`, with
   English `Display` text; an app in another language matches on the variants. Both come from stored data.

Later:

| Proposal | Why not now |
| --- | --- |
| 3. Where it was registered and last used | personal data: needs its own retention and visibility decision, and input the library does not receive (User-Agent, location) |
| 4. Use count, last-used surface | changes what a login writes (`update_state`), so every store changes; kept out of the login path in this step |
| 5. Needs-attention markers | policy over dates and flags; needs thresholds chosen with the apps' list design |
| 6. Sort and group | presentation in each app, over fields it already has |
| 7. Event trail | a separate store with personal data, joined to step-up and alert mail |

Storage and migration, for every app with a credential table: one nullable 16-byte column, run once as a schema
migration before the release that writes it.

```sql
ALTER TABLE credential ADD COLUMN aaguid BYTEA; -- PostgreSQL
ALTER TABLE credential ADD COLUMN aaguid BLOB;  -- SQLite
```

`insert` writes `credential.aaguid.map(|a| a.as_bytes().to_vec())`; reading a row gives
`aaguid: column.as_deref().and_then(Aaguid::from_bytes)`. There is no backfill: a key registered earlier stays
unknown until it is enrolled again. Nothing else changes, and the previous release ignores the column.

Privacy line: the AAGUID names a device or provider model, shared by all its units, not a person; it is shown only to
the key's owner (and whoever may already list their keys), stored in the credential's row and deleted with it, and
never used to accept or refuse anyone.

## Consequences

- Breaking at compile time: `Credential` has a new field, so an app that builds it sets `aaguid`.
- Most keys show as unknown until the list grows. An entry is added only from a source whose licence allows bundling.
- Attestation stays `none`, so the model is a claim, not proof. WebAuthn Level 3 no longer has the browser zero the
  AAGUID under `none`; a browser or authenticator that still does gives no model.
- The data file is MPL-2.0 (file-level copyleft, its text in `LICENSES/`), inside a crate offered as
  `MIT OR Apache-2.0`; `webauthn-rs-core`, which the same feature pulls in, is MPL-2.0 already. The crate's `license`
  field is not changed here.
- `serde_cbor_2` (already in `webauthn-rs-core`'s tree) is a direct dependency of the `webauthn` feature.
