# feat/totp-seal

Moves the TOTP glue an app wrote on top of the primitives into the library (asked from a consumer review, HQ request
R-2611220116-c824).

- `totp::Secret::seal` / `Secret::open`: the seed at rest under a labelled subkey, bound to the owner id.
- `totp::looks_like_code`: authenticator code or recovery code, for one "code" field.
- `recovery::digest_under`: the recovery-code digest under the master key's labelled subkey.
- Tests: owner, label and key binding of a sealed seed; the code-shape table; `digest_under` equals the subkey digest.
- Skipped: a storage-trait enrolment flow (enrol, confirm, verify, recovery spend) shared by the apps; it needs the
  consumers' stores compared first.
