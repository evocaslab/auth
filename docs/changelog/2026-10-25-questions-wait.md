# `questions.sh wait` and the "Asked from" footer (`chore/questions-wait`)

Copied from HQ (`scripts/docs/questions.sh`), HQ backlog item B-261024-share-questions-wait.

## Changed

- `scripts/docs/questions.sh wait [minutes]`: polls every 60 s until an open question of this repo gets a new
  comment (exit 0, prints the answer) or the time is up (default 30 min, exit 1). Run it in the background when
  nothing else is pickable; rule in
  [HQ maintainer-questions](https://github.com/evocaslab/hq/blob/main/practices/maintainer-questions.md#waiting).
- `questions.sh ask` appends `Asked from: tmux session <name> on <host>` to the issue body, for a later notifier.
- AGENTS.md names `wait` next to the other `docs-` commands.

## Tests

`just q-check`.
