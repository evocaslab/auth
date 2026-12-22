# docs/sign-in-with-phone

Closes `B-261210-auth-doc-sign-in-with-phone` (HQ backlog).

## What changed

- New page [sign-in-with-your-phone.md](../sign-in-with-your-phone.md): what the site, the phone and the computer each
  need for WebAuthn hybrid sign-in, and what to offer a phone with no passkey for the site. Linked from the docs index.
- Every support claim carries a source and the date it was read (2026-12-21); points with no source are marked
  "unknown".

## Tests

Docs only; the commit hooks (markdownlint, gitleaks, dev-flow) passed.

## Skipped

The button itself is application work, not part of this library.
