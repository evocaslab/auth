# Type-hatch guard in the gate (`feat/gate-guards`)

Ported from another evocaslab app (HQ backlog item B-261024-template-gate-guards), simplified for a Python-only template.

## Changed

- `scripts/quality/check_type_hatches.py` (uv script): fails on a `typing.cast`, `# type: ignore` or
  `# pyright: ignore` without a reason comment on its line or within the three lines above. Default roots
  `packages` and `scripts`; `.venv`, `.worktrees` and `node_modules` are skipped.
- `scripts/quality/gate.sh`: new `type-hatches` stage after `check-ruff`, in both the fast and the full gate.
- `just q-type-hatches` runs it alone; `just q-lint` runs it after the unsafe ruff fixes.
- `pyproject.toml`: pytest also collects `tests/` (tests of the repo scripts); AGENTS.md and README name the stage.
- AGENTS.md lists the opt-ins that were not ported: the heavy-check lock (`heavy-lock.sh`, `q-lock`,
  `GATE_PRIORITY=land`) and a `FLAKY_TESTS.md` table; both only pay off with a slow suite or browser e2e.

## Tests

`tests/test_check_type_hatches.py` runs the script as a subprocess: hatches with and without a reason, the
look-back limit, directory walking with `.venv` skipped, and the repo itself being clean. `just q-check`.

## Skipped

TypeScript casts (no frontend in the template), the docs-only pass carry-over, coverage history and gate
timings of a larger app: more than a template needs on day one.
