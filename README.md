# auth

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/generated/wordmark-dark.svg">
  <img alt="auth logo" src="brand/generated/wordmark.svg" height="56">
</picture>

<!-- dossier:readme-badges:start -->

[![CI](https://github.com/evocaslab/auth/actions/workflows/check.yml/badge.svg)](https://github.com/evocaslab/auth/actions/workflows/check.yml) [![Release](https://img.shields.io/github/v/tag/evocaslab/auth?sort=semver&label=release)](https://github.com/evocaslab/auth/tags) [![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](https://github.com/evocaslab/auth/blob/HEAD/LICENSE) ![MSRV 1.99.1](https://img.shields.io/badge/MSRV-1.99.1-blue)

<!-- dossier:readme-badges:end -->

auth is a Rust library with the building blocks for a web login with a mandatory second factor, for apps that bring
their own framework and storage. It is part of [evocaslab](https://github.com/evocaslab) and published as
[`evocaslab-auth`](https://crates.io/crates/evocaslab-auth).

Status: beta. Releases are `0.x`, so a minor version may break the API;
[CHANGELOG.md](CHANGELOG.md) marks such a change with a **Migration** line.

## Install 📦

From [crates.io](https://crates.io/crates/evocaslab-auth), for versions published there (the first is 0.10.0):

```toml
[dependencies]
# The package is `evocaslab-auth`; the key `auth` keeps `use auth::...`.
auth = { version = "0.12.0", package = "evocaslab-auth" }
```

Or a git dependency pinned to a tag, never a branch (`Cargo.lock` records the commit):

```toml
[dependencies]
auth = { git = "https://github.com/evocaslab/auth", tag = "v0.12.0", package = "evocaslab-auth" }
```

## Use 🚀

```rust
use auth::password::{Hasher, Params, Policy};

Policy::default().check("correct horse battery", "ali")?;
let hasher = Hasher::new(Params::default())?;
let phc = hasher.hash("correct horse battery")?;
assert!(hasher.verify("correct horse battery", &phc));
# Ok::<(), auth::Error>(())
```

## Docs 📚

- [Usage](docs/usage.md): every module, the cargo features, the second-factor example, upgrading
- [API reference](https://docs.rs/evocaslab-auth): every public item
- [Use cases](docs/use-cases.md): what it is for, one row per login step, and what is out of scope
- [User stories](docs/user-stories.md): who needs what, with the test of each story
- [Sign in with your phone](docs/sign-in-with-your-phone.md): what the site, phone and computer need
- [Why](WHY.md): in plain words, what else does this job and when to pick it
- [Architecture](ARCHITECTURE.md): how it is built
- [Decisions](docs/decisions/README.md): the reasons behind design choices
- [Changelog](CHANGELOG.md): what each version changes, with the **Migration** lines
- [Security](SECURITY.md): how to report a vulnerability, known advisories
- [Contributing](CONTRIBUTING.md): set up, the gate, releases
- [Needs](docs/needs.md): what to install to work on it
- [Runbook](docs/runbook.md): running a service (a stub for this library)
- [Chores](docs/CHORES.md): recurring work
- [Brand](docs/brand.md): name and colours, defined in [brand.yaml](brand/brand.yaml)
- [All docs](docs/README.md): design notes, incidents, the changelog archive

## Use with AI agents 🤖

One agent skill, [skills/auth/SKILL.md](skills/auth/SKILL.md): which module serves which login step, how to add the
dependency, and the rules an app must keep around the library. Copy the `skills/auth` folder into your agent's skills
directory (for Claude Code, `.claude/skills/`) to use it; it targets auth 0.5 or later.

## How this is built

Most of this code and documentation is written by AI coding agents (Claude Code and others) under the maintainer's
direction. Changes pass the repository's automated checks before they land: tests, lints, secret and dependency scans.
Not every line is reviewed by a person. The working rules are in [AGENTS.md](AGENTS.md).

## License 📄

Code, schemas and examples: licensed under either of the Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
or the MIT license ([LICENSE-MIT](LICENSE-MIT)), at your option (SPDX: `MIT OR Apache-2.0`). Documentation:
CC BY 4.0. The name and logo are not licensed; see [TRADEMARKS.md](TRADEMARKS.md).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
