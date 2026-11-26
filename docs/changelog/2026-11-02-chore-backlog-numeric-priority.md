# chore/backlog-numeric-priority

`scripts/docs/backlog.py` now follows HQ's rule: `priority` is a signed integer (default 0) with derived bands,
optional `due:` and `depends_on:` (unknown ids and cycles fail the check), items list highest priority first, the old
words `high`, `normal`, `low` are rejected (`--migrate-priority` rewrites them). The shared case table
`scripts/docs/backlog-priority-cases.json` is tested in `tests/test_backlog.py`. No item used a priority word.
