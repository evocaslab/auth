# docs/worktree-add-flag

## Changed

- AGENTS.md "Git flow": `git worktree add -b <branch> …`; `--branch` is not a `git worktree add` option and fails.
  Same fix as in HQ's [git-worktrees-and-autoland](https://github.com/evocaslab/hq/blob/main/practices/git-worktrees-and-autoland.md).

## Tests

`just q-check`.
