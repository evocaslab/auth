# docs/login-methods

Design note and backlog for new login methods (request R-2611291501-efba). No code changes.

## What changed

- `docs/design/login-methods.md`: guest session on the session cap, e-mail one-time links (verdict per use), sign-in
  through Google and other OIDC providers (rules and verdict), other improvements ranked by value per effort, risks,
  studied and not taken, sources (NIST SP 800-63B-4, OWASP ASVS 5, RFC 9700, OIDC Core, RFC 8252, vendor docs).
- Four backlog items, ranked: `B-261129-pwned-range-helper` (small, first), `B-261129-email-link-module`,
  `B-261129-federation-rules`, `B-261129-new-device-alert`.
- `docs/README.md` lists the design folder.

## Tests

`just q-check` (full gate).
