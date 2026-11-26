"""Tests for scripts/docs/backlog.py: the priority rule shared with HQ (backlog-priority-cases.json)."""

from pathlib import Path
from typing import Final

import backlog as b
import pytest
from pydantic import BaseModel

_CASES: Final[Path] = Path(__file__).resolve().parent.parent / "scripts" / "docs" / "backlog-priority-cases.json"


class ParseCase(BaseModel):
    """One `priority` value and how it parses."""

    input: str
    form: str
    value: int | None = None


class BandCase(BaseModel):
    """A priority number and its band."""

    priority: int
    band: str


class DepItem(BaseModel):
    """An item with a `depends_on` value."""

    id: str
    depends_on: str


class DepCase(BaseModel):
    """Items and the dependency problems they give."""

    items: list[DepItem]
    problems: list[str]


class Cases(BaseModel):
    """The parts of the shared table that this repo's script implements."""

    parse: list[ParseCase]
    bands: list[BandCase]
    dependencies: list[DepCase]


CASES: Final[Cases] = Cases.model_validate_json(_CASES.read_text(encoding="utf-8"))


def _item(item_id: str, fields: dict[str, str]) -> b.Item:
    return b.Item(path=Path(f"{item_id}.md"), fields={"id": item_id, **fields}, title="T")


@pytest.mark.parametrize("case", CASES.parse, ids=[repr(c.input) for c in CASES.parse])
def test_parse_priority(case: ParseCase) -> None:
    value, form = b.parse_priority(case.input)
    assert form == case.form
    if form != "invalid":
        assert value == case.value


@pytest.mark.parametrize("case", CASES.bands, ids=[str(c.priority) for c in CASES.bands])
def test_bands(case: BandCase) -> None:
    assert b.band_of(case.priority) == case.band


@pytest.mark.parametrize("case", CASES.dependencies)
def test_dependency_problems(case: DepCase) -> None:
    items = [_item(i.id, {"depends_on": i.depends_on}) for i in case.items]
    assert b.dependency_problems(items) == case.problems


def test_check_rejects_words_and_bad_dates() -> None:
    fields = {"status": "todo", "requested": "2026-11-01", "area": "docs", "priority": "high", "due": "soon"}
    problems = b.check([_item("B-261001-a", fields)])
    assert any("old word" in p for p in problems)
    assert any("`due` is not a YYYY-MM-DD date" in p for p in problems)


def test_migrate_rewrites_only_the_priority_line(tmp_path: Path) -> None:
    path = tmp_path / "B-261001-a.md"
    before = "---\nid: B-261001-a\npriority: high\nstatus: todo\n---\n\n# T\n\npriority: high\n"
    _ = path.write_text(before, encoding="utf-8")
    assert b.migrate_priority(tmp_path) == [path]
    assert path.read_text(encoding="utf-8") == before.replace("priority: high\nstatus", "priority: 10\nstatus")


def test_render_lists_highest_priority_first() -> None:
    items = [
        _item("B-261001-a", {"status": "todo", "area": "docs"}),
        _item("B-261002-b", {"status": "todo", "area": "docs", "priority": "20"}),
    ]
    lines = b.render(items, None).splitlines()
    assert lines[1].startswith("- B-261002-b")
    assert "(high 20)" in lines[1]
