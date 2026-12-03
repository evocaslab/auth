#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["typer>=0.15"]
# ///
"""no-backlog-files: fail on any backlog item file in a repo whose items live in the backlog hub.

Usage: scripts/no_backlog_files.py [FILE ...]   the files prek passes (hook `files:` matches the item files)
       scripts/no_backlog_files.py --staged      the files staged in the current git repo
Exit 1 when any path is an item file (`docs/backlog/B-*.md`), naming each; exit 0 otherwise. No network, no LLM.

A repo whose `backlog_repo.source` is `hub` keeps its items in the backlog database, so an item file in a commit is
a mistake: file the item with the MCP `backlog_file` or `hq backlog file`, then drop the file from the commit
(`git rm --cached <file>`). HQ's copy is scripts/repos/no_backlog_files.py; `just practices-vendor <repo>` vendors it
as scripts/no_backlog_files.py with its prek hook, only into a hub repo (B-261125-backlog-db-ship-closes, point 1).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Annotated, Final

import typer

VERSION: Final[str] = "1.0.2"  # bump on a behaviour change (docs/design/script-versions.md)
ITEM_FILE: Final = re.compile(r"(?:^|/)docs/backlog/B-[^/]*\.md$")
GIT_TIMEOUT: Final = 30

app = typer.Typer(add_completion=False, help=__doc__)


def item_files(paths: list[str]) -> list[str]:
    """Return the paths that are backlog item files, in the given order, without repeats (pure)."""
    return list(dict.fromkeys(p for p in paths if ITEM_FILE.search(p.replace("\\", "/"))))


def staged() -> list[str]:
    """Return the paths added, copied, modified or renamed in the index of the current repo (a deletion is fine)."""
    git = shutil.which("git")
    if git is None:
        typer.echo("no-backlog-files: git not found on PATH", err=True)
        raise typer.Exit(2)
    done = subprocess.run(  # noqa: S603, RUF100  (S603 fires in repos with the full S rules, not in HQ)
        [git, "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        check=False,
        timeout=GIT_TIMEOUT,
    )
    if done.returncode != 0:
        typer.echo(f"no-backlog-files: git diff --cached failed: {done.stderr.strip()}", err=True)
        raise typer.Exit(2)
    return done.stdout.splitlines()


@app.command()
def main(
    files: Annotated[list[str] | None, typer.Argument(help="paths to check (prek passes them)")] = None,
    *,
    staged_files: Annotated[bool, typer.Option("--staged", help="check the files staged in git")] = False,
) -> None:
    """Fail on any backlog item file among FILES (or the staged files)."""
    paths = [*(files or []), *(staged() if staged_files else [])]
    found = item_files(paths)
    if not found:
        return
    for path in found:
        typer.echo(f"no-backlog-files: {path}: items of this repo live in the backlog hub, not in files")
    typer.echo(
        "File each item with the MCP backlog_file (or `hq backlog file`), then drop the file: git rm --cached <file>"
    )
    raise typer.Exit(1)


if __name__ == "__main__":
    app()
