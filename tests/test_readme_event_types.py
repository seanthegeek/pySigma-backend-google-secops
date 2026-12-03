"""Checks that the tables in the README's "Event types" section match the tables in `event_types.py`.

The README tables are written from the code (`python -m tests.test_readme_event_types` prints them), and this test
parses the README and compares every table and every row, in order, so a change to a table in the code that isn't made
in the README fails, and so does a repeated row or a repeated table.
"""

import re
from pathlib import Path

from sigma.pipelines.secops import event_types

README = Path(__file__).resolve().parent.parent / "README.md"
SECTION_HEADING = "### Event types"

# The Security event IDs the README's Security table lists: the 13 that 1.0.0 knew. The generated table has rows for
# hundreds more (#57); a table by channel and provider will replace this one.
README_SECURITY_EVENT_IDS = (
    "4624",
    "4625",
    "4656",
    "4657",
    "4660",
    "4663",
    "4688",
    "4697",
    "4720",
    "4728",
    "4732",
    "4756",
    "5156",
)

Row = tuple[str, ...]
Table = tuple[str, list[Row]]


def _types(names: frozenset[str]) -> str:
    return ", ".join(f"`{name}`" for name in sorted(names)) if names else "none"


def _group(field_group: str | None) -> str:
    return f"`{field_group}`" if field_group else "common only"


def expected_tables() -> list[Table]:
    """Each README table as it should read, from the code: the header line, then the rows in order."""
    windows_categories = [
        (f"`{name}`", ", ".join(event_types.CATEGORY_SYSMON_EVENT_IDS[name]) or "none", _types(names))
        for name, names in event_types.WINDOWS_CATEGORIES.items()
    ]
    sysmon_ids = [(event_id, _types(names)) for event_id, names in event_types.SYSMON_EVENT_IDS.items()]
    security = event_types.WINEVTLOG_EVENT_TYPES[str(event_types.CHANNEL_PROVIDERS["security"])]
    security_ids = [(event_id, _types(security[event_id])) for event_id in README_SECURITY_EVENT_IDS]
    other: list[Row] = []
    for kind, table in (
        ("category", event_types.GENERIC_CATEGORIES),
        ("service", event_types.SERVICES),
        ("product", event_types.PRODUCTS),
    ):
        other += [(f"`{kind}: {name}`", _types(names)) for name, names in table.items()]
    mapping_sources: list[Row] = []
    for kind, groups in (
        ("category", event_types.CATEGORY_FIELD_GROUPS),
        ("service", event_types.SERVICE_FIELD_GROUPS),
        ("product", event_types.PRODUCT_FIELD_GROUPS),
    ):
        mapping_sources += [(f"`{kind}: {name}`", _group(group)) for name, group in groups.items()]
    mapping_ids = [(event_id, _group(group)) for event_id, group in event_types.EVENT_ID_FIELD_GROUPS.items()]
    return [
        ("| Windows category | Sysmon event IDs | Event types |", windows_categories),
        ("| Sysmon event ID | Event types |", sysmon_ids),
        ("| Security event ID | Event types |", security_ids),
        ("| Log source | Event types |", other),
        ("| Category, service or product | Field mappings |", mapping_sources),
        ("| Event ID, on any log | Field mappings |", mapping_ids),
    ]


def render_tables() -> str:
    """The README tables, written from the code."""
    lines: list[str] = []
    for header, rows in expected_tables():
        lines += [header, "| " + " | ".join("---" for _ in header.strip("|").split("|")) + " |"]
        lines += ["| " + " | ".join(row) + " |" for row in rows]
        lines.append("")
    return "\n".join(lines)


def _readme_tables(text: str | None = None) -> list[Table]:
    """The tables in the README section (of `text`, by default the README's), in order: the header line and the rows
    after the separator line."""
    if text is None:
        text = README.read_text(encoding="utf-8")
    start = text.index(SECTION_HEADING)
    end = re.search(r"^#{1,3} ", text[start + len(SECTION_HEADING) :], re.MULTILINE)
    section = text[start : start + len(SECTION_HEADING) + end.start()] if end else text[start:]
    tables: list[Table] = []
    current: list[Row] | None = None
    for line in section.splitlines():
        if not line.startswith("|"):
            current = None
            continue
        cells = tuple(cell.strip() for cell in line.strip().strip("|").split("|"))
        if current is None:
            current = []
            tables.append((line.strip(), current))
        elif not set("".join(cells)) <= {"-", " "}:
            current.append(cells)
    return tables


def test_readme_tables_match_the_code():
    assert _readme_tables() == expected_tables()


def test_a_repeated_row_or_table_would_fail():
    # A README with one row written twice, or one table written twice, is read with the repeat in place, so the
    # comparison with the code's tables fails at exactly that row or table.
    readme = README.read_text(encoding="utf-8")
    expected = expected_tables()
    last_sysmon_row = "\n| 255 | `SERVICE_UNSPECIFIED` |\n"
    assert readme.count(last_sysmon_row) == 1
    tables = _readme_tables(readme.replace(last_sysmon_row, last_sysmon_row + last_sysmon_row[1:]))
    header, rows = expected[1]
    assert header == "| Sysmon event ID | Event types |"
    assert tables == [expected[0], (header, [*rows, ("255", "`SERVICE_UNSPECIFIED`")]), *expected[2:]]
    security_table = render_tables().split("\n\n")[2] + "\n"
    assert readme.count(security_table) == 1
    tables = _readme_tables(readme.replace(security_table, security_table + "\n" + security_table))
    assert tables == [*expected[:3], expected[2], *expected[3:]]


if __name__ == "__main__":
    print(render_tables())
