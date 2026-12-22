# chore/rust-template-leftovers

Closes `B-261104-review-auth-rust-lib-template-leftovers` (HQ backlog).

- AGENTS.md "Layout" describes the single Rust crate, not a uv workspace with `packages/`.
- `just q-metrics` runs vulture and radon on `scripts` and `tests` (the `packages` dir does not exist).
- Lints: `clippy::unwrap_used`, `expect_used` and `allow_attributes` are denied; `clippy.toml` allows unwrap and expect
  inside `#[test]` code; integration test files carry a narrow `#![expect(...)]` with a reason.
- MSRV: `rust-version` 1.99.1 equals the pinned toolchain; nothing to decide.
- Not done: folding the month's older changelog files (a chore, `docs/CHORES.md`).
