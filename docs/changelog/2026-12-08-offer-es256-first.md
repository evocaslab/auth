# 2026-12-08: `feat/offer-es256-first`

- New enrolments no longer offer Ed25519; ES256 is first. Stored Ed25519 keys still sign in.
- Test: `new_enrolments_offer_es256_first_and_no_ed25519` (second-factor and passkey options).
- Skipped: the library swap itself (`webauthn-rs-core`), the key conversion and a release tag.
- HQ item: `B-261207-auth-webauthn-library` (step 2 of its plan; the item stays open).
