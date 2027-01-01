# claude/desk-findings-270101c

`require_auth` writes the sliding session cookie percent-encoded and recognises a handler's own `Set-Cookie` by its
parsed name. Docs corrected: device cookie attributes, `has_passkey` on the legacy RP ID, the `session_cap` and
`throttle` table rows, the clock statement, a link that broke without the `access` feature.

Tests: two new cases in `tests/axum.rs`.
