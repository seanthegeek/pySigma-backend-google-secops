"""Checks that the two tables in the `IntegrityLevel` section of `docs/field-values.md` match `integrity_level_rids`.

The page's name table lists the names in the order of the code's table, written with a capital first letter, as the
conversion's error message spells them, and the SID table lists the `s-1-16-` keys in upper case, also in order. Rows
are compared in order, so a changed number, a missing, extra or repeated row, or a reordered row fails.
"""

import re
from pathlib import Path

from sigma.pipelines.secops.mappings import integrity_level_rids

PAGE = Path(__file__).resolve().parent.parent / "docs" / "field-values.md"
SECTION = "## IntegrityLevel"
_ROW = re.compile(r"^\| `(?P<key>[^`]+)` \| (?P<number>[0-9]+) \|$")


def _section_tables() -> list[list[tuple[str, int]]]:
    """The rows (key, number) of each table in the `IntegrityLevel` section, in page order."""
    lines = PAGE.read_text(encoding="utf-8").splitlines()
    start = lines.index(SECTION)
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    tables: list[list[tuple[str, int]]] = []
    in_table = False
    for line in lines[start + 1 : end]:
        if not line.startswith("|"):
            in_table = False
            continue
        if not in_table:
            tables.append([])
            in_table = True
        match = _ROW.match(line)
        if match:
            tables[-1].append((match["key"], int(match["number"])))
    return tables


def test_section_has_exactly_the_name_and_sid_tables():
    assert len(_section_tables()) == 2


def test_name_table_matches_the_code():
    expected = [(key.capitalize(), rid) for key, rid in integrity_level_rids.items() if not key.startswith("s-1-16-")]
    assert _section_tables()[0] == expected
    assert len(expected) == 6


def test_sid_table_matches_the_code():
    expected = [(key.upper(), rid) for key, rid in integrity_level_rids.items() if key.startswith("s-1-16-")]
    assert _section_tables()[1] == expected
    assert len(expected) == 7
