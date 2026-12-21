"""Tests of scripts/release/notes.sh, which the release workflow uses for the GitHub release notes."""

import subprocess
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "scripts" / "release" / "notes.sh"

CHANGELOG = """# Changelog

## [Unreleased]

## [1.2.0](https://example.invalid/1.2.0) - 2026-01-02

### Added

- one

## [1.1.0]

- older

[1.1.0]: https://example.invalid/1.1.0
"""


def notes(tmp_path: Path, tag: str) -> subprocess.CompletedProcess[str]:
    """Run the script for `tag` over the sample changelog, without the compare link."""
    changelog = tmp_path / "CHANGELOG.md"
    _ = changelog.write_text(CHANGELOG, encoding="utf-8")
    return subprocess.run(  # noqa: S603 - the repo's own script with test arguments
        [str(SCRIPT), tag, str(changelog)], capture_output=True, text=True, check=False, env={"PATH": "/usr/bin:/bin"}
    )


def test_prints_only_the_section_of_the_tag(tmp_path: Path) -> None:
    """A linked and dated heading matches; the next section is left out."""
    assert notes(tmp_path, "v1.2.0").stdout == "### Added\n\n- one\n"


def test_stops_at_the_link_definitions(tmp_path: Path) -> None:
    """The last section does not take the link list with it."""
    assert notes(tmp_path, "v1.1.0").stdout == "- older\n"


def test_refuses_a_missing_or_empty_section(tmp_path: Path) -> None:
    """No section and an empty one both fail."""
    assert notes(tmp_path, "v9.9.9").returncode == 1
    assert notes(tmp_path, "vUnreleased").returncode == 1
