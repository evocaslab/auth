# chore/public-ready

Closes the in-repo gaps of `just repos-public-ready` (HQ backlog `B-261125-public-ready-gaps-auth`). Going public is
the maintainer's step; nothing here changes visibility or GitHub settings.

## What changed

- License `MIT OR Apache-2.0`: `LICENSE`, `LICENSE-MIT`, `LICENSE-APACHE`, README section, `Cargo.toml`, a note in
  `pyproject.toml` (the workspace root has no `[project]` table).
- `docs/use-cases.md`: what the library is for, one row per step, and what is out of scope.
- `.github/workflows/check.yml` (the gate on push, pull request and merge queue) and `release.yml` (a GitHub release on
  a `v*` tag); Actions pinned by SHA, read-only default token, GitHub-hosted runner. The draft in
  `.github/workflow-drafts/` is gone; `needs.yaml` names the `ci` context.
- `skills/auth/SKILL.md` and a README "Use with AI agents" section.
- `just q-bulwark`: the bulwark static scan with the public preset; `SECURITY.md` lists the two advisories without a
  fix (RUSTSEC-2023-0071 `rsa`, RUSTSEC-2026-0387 `crypto-bigint`) and why they stay.
- `url` 2.5.9 (RUSTSEC-2026-0592).
- `needs.yaml`: the uv fix is a link to its install page instead of a piped install script.
- E-mail test fixtures use `example.com` instead of `x.com`.

## Tests

`just q-check` (full gate).

## Skipped

- History secrets (the RFC 6238 TOTP test vector in an old commit of `tests/policy_tables.rs`) and commit identity
  e-mails: a fresh repository drops the history.
- Brand kit: needs a naming decision.
- Registry description: lives in HQ's registry.
