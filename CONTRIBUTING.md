# Contributing

auth is a small hobby project: there is no SLA or support contract, and a first answer to an issue or pull request is
meant to come within a week.

Keep a change small and focused, with a test for new behaviour. Every commit of an outside contribution carries a
`Signed-off-by` line (`git commit --signoff`): with it you certify the [DCO](https://developercertificate.org/). Say in
the pull request if an AI tool wrote part of the change; you must understand and be able to explain all of it. A
vulnerability goes through [SECURITY.md](SECURITY.md), not an issue.

## Develop

CI runs the same prek hooks as `just q-check`.

```bash
just setup-all   # tools, hooks (needs rustup; cargo-deny, cargo-nextest, cargo-shear, cargo-semver-checks via `cargo install --locked`)
just q-fast      # edit loop
just q-check     # full gate: fmt, clippy -D warnings, doc, tests, cargo-deny, cargo-shear, script checks
just release X.Y.Z        # maintainers: on a clean main with a green gate, tag vX.Y.Z (add `push` to push it)
```

`.github/workflows/release.yml` calls the org's reusable
[rust-lib-release](https://github.com/evocaslab/.github#release-kit) workflow: for a `v*` tag it runs fmt, clippy and
the tests, publishes the crate to crates.io from the environment `crates-io` while the repo variable
`PUBLISH_CRATES` is `true` (the secret `CARGO_REGISTRY_TOKEN` while it exists, trusted publishing otherwise), then
creates the GitHub release. Its notes are the version's `CHANGELOG.md` section, and a tag with none is refused before
publishing. For an existing tag:
`gh workflow run release.yml --ref vX.Y.Z`.

`.github/workflows/nightly.yml` runs `just q-check` and a whole-history secret scan on `main` once a day, so a new
advisory shows up without a commit.

`.github/workflows/msrv.yml` builds the library on its `rust-version` when a manifest or the lockfile changes, and weekly.

crates.io shows the short [docs/crates-io.md](docs/crates-io.md), not this file: its links must be absolute. The
`dossier` hook checks that, and the documents listed in `dossier.yaml`.

The public API is the exported items, the cargo features and the config keys. `just q-semver` checks it against the
last tag with `cargo-semver-checks`; `just release` runs it too. Tags are never moved or deleted.
