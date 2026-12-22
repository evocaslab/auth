# Instructions for AI agents

Keep `ARCHITECTURE.md` current: a change that adds or removes a container, store, external system or state updates it
and its "Reviewed against the code on" date in the same commit.

Keep this project simple, readable and easy to extend. Prefer the smallest change that solves
the task; do not refactor outside its scope unless asked.

General practices (Python style, typing, data, errors and logging, CLI/GUI, tests, subagents)
live in HQ: [evocaslab/hq `practices/`](https://github.com/evocaslab/hq/tree/main/practices).
This file holds only what is specific to this repo; it wins where the two differ.

- The README is the front door: it starts with how to run the repo and is updated in the same commit as any change to a command, recipe, config key, check or layout; run its Quick start once before landing ([HQ docs-match-code](https://github.com/evocaslab/hq/blob/main/practices/docs-match-code.md#the-readme-is-the-front-door)).

## Read when

| Task | Read |
| --- | --- |
| Branching, landing | "Git flow" below; [HQ git-worktrees-and-autoland](https://github.com/evocaslab/hq/blob/main/practices/git-worktrees-and-autoland.md) |
| Checks, the gate | [HQ quality-gate](https://github.com/evocaslab/hq/blob/main/practices/quality-gate.md), [lint-strictness](https://github.com/evocaslab/hq/blob/main/practices/lint-strictness.md) |
| Writing Python (repo scripts only), tests | [HQ python-style](https://github.com/evocaslab/hq/blob/main/practices/python-style.md), [testing](https://github.com/evocaslab/hq/blob/main/practices/testing.md) |
| Dependencies, `just` recipes, scripts | [HQ tooling-and-deps](https://github.com/evocaslab/hq/blob/main/practices/tooling-and-deps.md), [just-task-runner](https://github.com/evocaslab/hq/blob/main/practices/just-task-runner.md) |
| Architecture page, diagrams | `ARCHITECTURE.md`; [HQ architecture-diagrams](https://github.com/evocaslab/hq/blob/main/practices/architecture-diagrams.md) |
| Backlog, chores, changelog, decisions | [docs/README.md](docs/README.md) (`just docs-backlog`) |
| Delegating to subagents or the local model | [docs/agents/subagents.md](docs/agents/subagents.md) |
| Long unattended sessions (`/autopilot`) | [HQ autonomous-sessions](https://github.com/evocaslab/hq/blob/main/practices/autonomous-sessions.md) |
| Running a service: health, logs, incidents, data, releases | "Operations" below |
| Setting up a machine | `just setup-all`; [HQ dev-environment](https://github.com/evocaslab/hq/blob/main/practices/dev-environment.md) |

## Workflow

1. Never edit on `main`: work in a branch inside a worktree (below). Read-only questions need no branch.
2. Read the relevant code and tests before editing.
3. Make the narrowest change, with tests for changed behavior.
4. Track work in files: every request not finished in the same session, and every follow-up you leave for
   later, becomes `docs/backlog/B-YYMMDD-<slug>.md` at once; delete the file in the commit that finishes it
   (no `done` status). `just docs-backlog` before picking work; `just docs-backlog-check` validates.
   Questions for the maintainer are `maintainer-question` GitHub issues, asked with `just docs-questions-ask`
   (`scripts/docs/questions.sh`); do not stop for them (take the safe, reversible option meanwhile and say so in
   the question). Rules: [HQ maintainer-questions](https://github.com/evocaslab/hq/blob/main/practices/maintainer-questions.md).
   A step only the maintainer can do (deploy, publish, login) is a `manual-action` issue
   (`just docs-actions-add`, list with `just docs-actions`), never only a line in chat.
5. `just q-fast` while editing; `just q-check` (the full gate) before calling it done.
6. Land (below) and report what landed and which checks ran.

## Code rules

- Checks run in their strictest mode. The crate (`src/`, `tests/*.rs`, `examples/`) is checked by the cargo hooks of
  `.pre-commit-config.yaml`: `cargo fmt --all --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`
  (`all` and `pedantic` denied in `Cargo.toml`), `cargo doc` with `-D warnings`, `cargo test --all-features --locked` and
  `cargo deny check`. The repo scripts (`scripts/`, `tests/*.py`) keep the Python tooling (ruff `ALL`, basedpyright
  `all` + `failOnWarnings`, pytest strict options, shellcheck `enable=all`). Fix, don't silence: fix the code, then
  make the types stricter, then restructure; only then suppress one line with a rule code and a reason, or turn a rule
  off in config with a commented reason. Never a bare `#[allow]`, `# noqa` or `# type: ignore`, a `cast`, a skipped
  test, a lowered threshold, `continue-on-error` or `|| true` on a check. Details:
  [HQ lint-strictness](https://github.com/evocaslab/hq/blob/main/practices/lint-strictness.md).
- Dependencies resolve with a 7-day cooldown (`[tool.uv] exclude-newer = "7 days"`); an urgent fix gets
  `exclude-newer-package` after reading its advisory. Never commit a secret: the gitleaks hook stops it, a real hit
  is rotated. Details: [HQ supply-chain-security](https://github.com/evocaslab/hq/blob/main/practices/supply-chain-security.md).
- __Needs__: `needs.yaml` states what the repo needs per context (tools, packages, services, display, env names,
  network); add a new need in the same commit that introduces it, then `needs lint` and `render` (the README
  table between the markers is generated). Never copy a pinned version into it. Details: HQ
  [needs-by-context](https://github.com/evocaslab/hq/blob/main/practices/needs-by-context.md).

- To find HQ practices or backlog items, call the `hq` MCP tools first (`practices_for`, `practices_get`,
  `practices_search`, `backlog_list`, `backlog_get`; load them with ToolSearch `hq`); fall back to the HQ checkout's
  files and `just` when the server is not connected. Reasoning: HQ
  [agent-instructions](https://github.com/evocaslab/hq/blob/main/practices/agent-instructions.md#use-the-mcp-for-practices-and-tasks).

- Change repo files with the Edit and Write tools, never `cat >`, `sed -i` or a heredoc through Bash: the command guard
  denies them and every denial costs a turn. For a change in many files, Write a script and run it. Reasons:
  [practices/agent-instructions.md](https://github.com/evocaslab/hq/blob/main/practices/agent-instructions.md).
- Conformance: edit-rule-present
- Development flow (kind: library; [HQ dev-flow](https://github.com/evocaslab/hq/blob/main/practices/dev-flow.md)):
  T0 `prek` hooks, T1 `just q-gate-bg`, T2 `just q-check` plus CI `check` and `scan`, T4 the daily `nightly` workflow,
  release gate `just release <version>`; no environments, no deploy, so no T3. The path is the Atlas model
  [docs/architecture/dev-flow](docs/architecture/dev-flow/atlas.yaml); change it in the commit that changes a tier.
- A refusal at commit or landing is fixed at its cause on the branch, then run again. Never `--no-verify` or `SKIP=`,
  never a hand-written push to main; a weakened gate needs a `Gate-change:` line.
- WIP is committed and pushed to the work branch too. An unlanded or WIP branch merges `origin/main` first, then
  continues, and lands only by the dev flow.
- Conformance: dev-flow

## Slow tests

Every full run prints the slowest tests: cargo nextest `slow-timeout` (in `.config/nextest.toml`; doctests run with
`cargo test --doc`) and pytest `--durations=10 --durations-min=1.0` (in `pyproject.toml`). Do not raise them to hide a
slow test; fix the test or file a backlog item.
[HQ continuous-improvement](https://github.com/evocaslab/hq/blob/main/practices/continuous-improvement.md#tests-as-a-measured-system).

## Gate integrity

- Never weaken a gate to get green: no skipped, `xfail`ed or deleted tests, removed assertions, raised timeouts,
  `--no-verify`, or bare suppressions, unless the commit carries a `Gate-change: <reason>` line.
  [HQ review-lenses](https://github.com/evocaslab/hq/blob/main/practices/review-lenses.md#gate-integrity).
- Run `just q-integrity` on the branch before landing.
- The command guard hook (blocks `rm -rf ~`, force-push to main, `--no-verify`) is user-level in `~/.claude`; nothing
  to do per repo. [HQ agent-security](https://github.com/evocaslab/hq/blob/main/practices/agent-security.md#command-guard).

## Commands

- `just`: list every recipe.
- `just q-fast`: fixers, cargo fmt and clippy, ruff checks on the scripts, `ty` on changed files.
- `just q-check`: full gate (fixers, the cargo hooks fmt, clippy, doc, test and deny, then the script checks: ruff,
  type hatches, basedpyright, pytest); logs in `.quality/logs/`; on a clean tree it records a pass that
  `just q-passed` checks.
- `just q-type-hatches` (a gate stage, `scripts/quality/check_type_hatches.py`): fails on a `cast`,
  `# type: ignore` or `# pyright: ignore` without a reason comment on its line or just above.
- `just q-architecture` (a gate stage, `scripts/docs/check_architecture.py`): `ARCHITECTURE.md` has its review date,
  `accTitle`/`accDescr` on every diagram and only the palette's colours.
- `just q-lint`: ruff with unsafe fixes, then the type-hatch check; review `git diff` after it.
- `just q-integrity`: flag a branch diff that weakens a gate unless a commit has a `Gate-change:` line.
- `just q-secrets`: gitleaks over the whole history (the commit hook scans staged changes); a real hit is
  rotated, never allowlisted.
- `just q-ommascan`: the ommascan static scan with the public preset (rules, osv, gitleaks history); needs `ommascan` on
  PATH and `OMMASCAN_RULES`. Known findings and why they stay: [SECURITY.md](SECURITY.md).
- `just git-cleanup`: delete agent branches already merged into `origin/main`.
- `just setup-all`: set up a machine (just + completion, uv environment + git hooks, repo shortcut), then
  `just setup-check` (read-only report). `just setup-upgrade`: uv, uv tools, hook revisions.
- `just docs-backlog` (`--status <s>`): open backlog items by status.
- `just docs-questions` (`--answered`): open maintainer questions (GitHub issues); `just docs-questions-ask`
  asks one; `scripts/docs/questions.sh wait [minutes]` blocks until one gets an answer (only when nothing else is
  pickable).
- `just docs-chores`: recurring chores with the last run (`Chore: <id>` commit trailer) and whether they are due.
- markdownlint (a prek hook) needs Node.js on PATH.

Opt in later, once the suite takes minutes or there is browser e2e (not shipped here, the reasoning is in
[HQ quality-gate](https://github.com/evocaslab/hq/blob/main/practices/quality-gate.md)): a heavy-check lock so
parallel agent sessions run one full suite per machine (`heavy-lock.sh`, `q-lock`, `GATE_PRIORITY=land` for a
landing run), and a `FLAKY_TESTS` table for tests that pass on retry
([HQ testing](https://github.com/evocaslab/hq/blob/main/practices/testing.md#flaky_tests-doc)).

## Git flow

```bash
git fetch origin
git worktree add -b <type>/<short-name> .worktrees/<short-name> origin/main
```

- Commits are Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`).
- Branches: `feat/…`, `fix/…`, `chore/…`, `docs/…`. Worktrees stay in `.worktrees/` (gitignored).
- Push every commit right away; work in progress goes to the work branch only. Never leave `main` ahead of
  `origin/main`.
- Land when the gate is green, only by the T2 step of the development flow, which merges `origin/main` first and
  gates the merged tree; then remove the worktree and run `just git-cleanup`.
- Do not land, and ask instead, when the user wants to review first or asked for a PR, the gate
  fails, a merge conflict was not trivial, or the change is hard to undo (data, secrets, CI, deploy).

## Layout

- Single Rust crate: `Cargo.toml`, `src/` (library modules, one per feature area) and `tests/*.rs` (integration and
  property tests, `tests/support/` helpers, `tests/fixtures/`). The root `pyproject.toml` holds only the tooling for
  repo scripts (`scripts/`, `tests/*.py`), with no Python packages.
- `rust-version` in `Cargo.toml` is what consumers need and may trail the pinned toolchain (`rust-toolchain.toml`);
  raise it only when the code needs a newer Rust.
- `justfile` imports one module per area from `just/<module>.just`; recipes are `<prefix>-<action>`
  with a one-line comment above. Longer shell goes to `scripts/<module>/`.

| Prefix | Group | Module | Area |
| --- | --- | --- | --- |
| `q-` | `quality` | `quality.just` | lint, types, tests, the gate |
| `git-` | `git` | `git.just` | branch and worktree housekeeping |
| `docs-` | `docs` | `docs.just` | backlog listing and check, maintainer questions |
| `setup-` | `setup` | `setup.just` | machine setup, check, upgrade, uv pins |
| `cc-` | `claude` | `claude.just` | Claude Code sessions in tmux, Remote Control autostart |
| `release-` | `release` | `release.just` | release checks before tagging |

A new area gets a new module, prefix and group, an `import` in `justfile`, and a row here. Scripts are
bash 3.2 compatible (`set -euo pipefail`, usage header, executable bit); Python helpers are uv scripts
(`#!/usr/bin/env -S uv run --script`, PEP 723), never bare `python3`.

## Operations

Rules for a repo that runs a service or keeps data; mark a rule "n/a" in the repo's own file when it does not
apply yet. Start from the stubs `docs/runbook.md` and `docs/incidents/`.

- Observability and incidents ([HQ page](https://github.com/evocaslab/hq/blob/main/practices/observability-and-incidents.md)),
  once a service runs unattended: liveness and readiness routes, structured logs without secrets, an external check
  that tells the maintainer; keep `docs/runbook.md` current in the same branch as any change to a failure mode;
  after an incident write `docs/incidents/I-YYMMDD-<slug>.md` and turn each follow-up into a backlog item.
- Backup and restore ([HQ page](https://github.com/evocaslab/hq/blob/main/practices/backup-and-restore.md)), once
  the repo keeps data: inventory, RPO and RTO in the runbook; a scheduled, verified backup with a copy off the host
  (SQLite: online backup API, never `cp` a live database); a restore drill before the repo counts as done and then
  quarterly (a row in `docs/CHORES.md`).
- Releases and versions ([HQ page](https://github.com/evocaslab/hq/blob/main/practices/releases-and-versions.md)):
  cut from a green `main` by a recipe, never by hand; `just release-check` (`scripts/release/check.sh`) fails when
  the tag differs from the pyproject version, the tree is dirty or the tag exists (point it at the released
  package's pyproject); SemVer for packages; release notes from `docs/changelog/`; publishing and promoting to
  production are the maintainer's steps; a service keeps the previous release and pre-migration backup for rollback.

## Library

This repo is a shared Rust library (variant `rust-crate` of the template; rules:
[HQ shared-libraries](https://github.com/evocaslab/hq/blob/main/practices/shared-libraries.md)). Where it differs
from the text above, this section wins.

- The uv/Python part (`scripts/`, `tests/`) is repo tooling only; the code is the crate (`src/`, `tests/`, `examples/`).
- Every public item has docs (`#![deny(missing_docs)]`); every practice the library promises has a test in
  `tests/practices.rs`. Changing a practice test is a behavior change for all consumers: CHANGELOG entry.
- A breaking change is a major version (minor while `0.x`) with a __Migration__ line in `CHANGELOG.md`.
- Releases: only `just release <version>` from a green `main` (tag = `Cargo.toml` version, CHANGELOG section,
  `cargo-semver-checks`). Tags are never moved or deleted; a bad release is superseded by the next patch.
- Version stamp: none, on purpose. A library is not a running build: consumers pin a tag or a registry version
  (visible in their `Cargo.lock`), and HQ's `just repos-versions` compares the newest tag with the code.
- Dependencies: `cargo deny check` is a gate stage (`deny.toml`); keep the dependency list short, a library's
  dependencies become every consumer's.
- Refactoring ([HQ refactoring-and-smells](https://github.com/evocaslab/hq/blob/main/practices/refactoring-and-smells.md)):
  clippy `pedantic` is the smell scan (it covers `too_many_lines` and `too_many_arguments`); a real smell it cannot
  count becomes a backlog item, and no refactor lands without a characterization test first.
- TDD ([HQ tdd](https://github.com/evocaslab/hq/blob/main/practices/tdd.md)): new work names its Done-when lines and a
  test list in the backlog item; every parser of client text gets a property test in `tests/properties.rs` (never
  panics; round trip).
- Boundaries ([HQ service-boundaries](https://github.com/evocaslab/hq/blob/main/practices/service-boundaries.md)): what a
  word means inside the library is in the "Vocabulary" table of `ARCHITECTURE.md`; add a row with a new public term.
- Run the gate as a background job with `just q-gate-bg` and read it with `just q-gate-result`, never a hand-rolled
  `just q-check > log; tail` chain ([HQ prepared-commands](https://github.com/evocaslab/hq/blob/main/practices/prepared-commands.md)).

## Tasks live in HQ

This repo keeps no `docs/backlog/B-*.md` files: its tasks live in HQ's backlog (`backlog_repo.source = hub`,
exported at `53360c968152b92b5505245e94a6e65904af2dc5`). Pick, claim, note, file and close them with the `hq` MCP (`backlog_next`,
`backlog_file`, `backlog_done`) or `hq backlog`; the `no-backlog-files` hook refuses an item file. The old
text of an item: `git show 53360c968152b92b5505245e94a6e65904af2dc5:docs/backlog/<id>.md`. Practice:
[tasks-in-hq](https://github.com/evocaslab/hq/blob/main/practices/tasks-in-hq.md).
