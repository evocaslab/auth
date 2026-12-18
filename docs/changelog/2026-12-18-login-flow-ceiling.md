# claude/login-flow-ceiling

Part of `B-261129-auth-login-flow-engine` (review of `src/sign_in.rs`, decision hq#338 option 2).

## What changed

- `Config::login_failures` / `login_window`: an account-wide ceiling on failed password steps, keyed by the normalized
  login, so unknown logins behave the same. Past it only `Typed::known_device` requests may try; the rest answer
  `Wrong` after the same hash. A known-device sign-in clears the count.
- `sign_in::Client` replaces the bare string client (`from_ip` masks IPv6 to `/64`, `from_trusted_header` refuses
  blank and non-IP text, no constant fallback). Engine, testkit and tests migrated. Breaking, so 0.13.0.
- The module claim in `sign_in` now says what holds behind a shared address. The per-client count and the ceiling
  count failed password steps only (a right password is given back its count).
- Testkit: `Rule::LoginCeiling`, `Limits::login_failures`, `App::many_clients`; the test app without the ceiling
  (`Hole::NoCeiling`) is found, an adapter that cannot do it is listed in `Report::skipped`.

## Tests

`tests/sign_in.rs`: many-client stranger stopped at the ceiling, successes not counted, owner with a known device gets in
past it and clears it, a stranger cannot lock the device, unknown logins answer the same and share the normalized key,
failures only for a client, `Client` constructors. `tests/testkit.rs`: `NoCeiling` found, `Bare` adapter skipped.

## Skipped

The testkit cannot send a device cookie, so "the owner with a device still gets in" is tested on the engine only.
Memory of the ceiling's counter follows the other throttles (swept once per window, so up to 24 h for this one).
