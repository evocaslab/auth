# feat/testkit-totp-replace

Part of `B-261220-auth-ui-replace-totp-without-removing` (HQ backlog; it stays open).

## What changed

- `testkit::replace` (feature `testkit`): a suite an app runs against its own routes to check atomic TOTP
  replacement. `begin`, a wrong code and `cancel` leave the old authenticator working; a right code swaps them; a
  second `begin` supersedes the first.

## Tests

`tests/testkit_replace.rs`.

## Skipped

No replace method in the library itself: the app keeps its own routes and store.
