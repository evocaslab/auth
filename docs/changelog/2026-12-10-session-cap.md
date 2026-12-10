# feat/session-cap

## What changed

New module `session_cap`: `Class`, `Cap` (`narrow`, `allows`, `permits`, `limit`) and the `v1:class:` column text.
Access is the user's rights intersected with the session's cap, administrators included. New `Error::Cap`. First build
step of `docs/design/session-scope-qr-and-roles.md`.

## Tests

`tests/session_cap.rs` (one test per law, every cap and class), one practice in `tests/practices.rs`, one property in
`tests/properties.rs`.

## Skipped

Allow-list presets, a scope part, the policy cap and `raise`, and any storage or HTTP code. No release.
