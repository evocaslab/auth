# Practices from HQ: docs system, setup and claude modules, hook parity

Branch `feat/practices-sync`.

- Docs: `docs/backlog/` (one file per item, `just docs-backlog`, a prek check), `docs/CHORES.md`,
  `docs/changelog/`, `docs/decisions/`, `docs/QUESTIONS.md` (questions instead of stopping).
- `just setup-*` (`scripts/setup/`): just with shell completion, environment and git hooks, shortcuts, a read-only
  check, upgrades, `setup-uv-bump`.
- `just cc-*` (`scripts/claude/`): Claude Code sessions in tmux, Remote Control autostart per project.
- Hooks: markdownlint, shebang/executable checks, shellcheck bump, the same set as HQ.
- AGENTS.md: a "Read when" table linking HQ practices, the backlog rule, Conventional Commits, the recipe table.
- Checks: `just q-check`.
