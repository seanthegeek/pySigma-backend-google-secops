"""Checks that the tables in `docs/event-types.md` and `docs/field-mappings.md` match the tables in `event_types.py`.

The tables are written from the code (`python -m tests.test_event_types_pages` prints them), and this test parses the
two pages and compares every table and every row, in order, so a change to a table in the code that isn't made in the
pages fails, and so does a repeated row or a repeated table. The first four tables are on the event types page and the
last three on the field mappings page.
"""

import json
from pathlib import Path

from sigma.pipelines.secops import event_types
from sigma.pipelines.secops.mappings import get_field_mappings

DOCS = Path(__file__).resolve().parent.parent / "docs"
EVENT_TYPES_PAGE = DOCS / "event-types.md"
FIELD_MAPPINGS_PAGE = DOCS / "field-mappings.md"
EVENT_TYPE_TABLES = 4

_PROVIDER_FILE = json.loads(
    Path(event_types.__file__).with_name("winevtlog_event_types.json").read_text(encoding="utf-8")
)

Row = tuple[str, ...]
Table = tuple[str, list[Row]]


def _types(names: frozenset[str]) -> str:
    return ", ".join(f"`{name}`" for name in sorted(names)) if names else "none"


def _channel_row(service: str, provider: str | None) -> Row:
    """A channel's row: the service, its default provider as the generated file spells it (or "required" when
    the channel has none), and the number of EventIDs the file documents for that provider."""
    if provider is None:
        return (f"`{service}`", "required", "none: depends on the provider")
    name = _PROVIDER_FILE["providers"][provider]["name"]
    return (f"`{service}`", name, str(len(event_types.WINEVTLOG_EVENT_TYPES[provider])))


def _group(field_group: str | None) -> str:
    return f"`{field_group}`" if field_group else "common only"


def expected_tables() -> list[Table]:
    """Each table as it should read, from the code: the header line, then the rows in order."""
    windows_categories = [
        (f"`{name}`", ", ".join(event_types.CATEGORY_SYSMON_EVENT_IDS[name]) or "none", _types(names))
        for name, names in event_types.WINDOWS_CATEGORIES.items()
    ]
    sysmon_ids = [(event_id, _types(names)) for event_id, names in event_types.SYSMON_EVENT_IDS.items()]
    channels = [_channel_row(service, provider) for service, provider in event_types.CHANNEL_PROVIDERS.items()]
    other: list[Row] = []
    for kind, table in (
        ("category", event_types.GENERIC_CATEGORIES),
        ("service", event_types.SERVICES),
        ("product", event_types.PRODUCTS),
    ):
        other += [(f"`{kind}: {name}`", _types(names)) for name, names in table.items()]
        if kind == "category":
            other += [
                (f"`category: network`, `service: {service}`", _types(names))
                for service, (names, _) in event_types.NETWORK_CATEGORY_SERVICES.items()
            ]
    mapping_sources: list[Row] = []
    for kind, groups in (
        ("category", event_types.CATEGORY_FIELD_GROUPS),
        ("service", event_types.SERVICE_FIELD_GROUPS),
        ("product", event_types.PRODUCT_FIELD_GROUPS),
    ):
        mapping_sources += [(f"`{kind}: {name}`", _group(group)) for name, group in groups.items()]
    mapping_ids = [(event_id, _group(group)) for event_id, group in event_types.EVENT_ID_FIELD_GROUPS.items()]
    network_fields = [
        (f"`{service}`", f"`{sigma}`", f"`{udm}`")
        for service, (_, group) in event_types.NETWORK_CATEGORY_SERVICES.items()
        for sigma, udm in get_field_mappings()[group].items()
    ]
    return [
        ("| Windows category | Sysmon event IDs | Event types |", windows_categories),
        ("| Sysmon event ID | Event types |", sysmon_ids),
        ("| Service | Default provider | Documented EventIDs for the default provider |", channels),
        ("| Log source | Event types |", other),
        ("| Service | Sigma field | UDM field |", network_fields),
        ("| Category, service or product | Field mappings |", mapping_sources),
        ("| Event ID, on any log | Field mappings |", mapping_ids),
    ]


def render_tables() -> str:
    """The tables, written from the code."""
    lines: list[str] = []
    for header, rows in expected_tables():
        lines += [header, "| " + " | ".join("---" for _ in header.strip("|").split("|")) + " |"]
        lines += ["| " + " | ".join(row) + " |" for row in rows]
        lines.append("")
    return "\n".join(lines)


def _tables(text: str) -> list[Table]:
    """The tables in `text`, in order: the header line and the rows after the separator line."""
    tables: list[Table] = []
    current: list[Row] | None = None
    for line in text.splitlines():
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


def _page_tables(event_types_text: str | None = None) -> list[Table]:
    """The seven tables as the pages give them: the event types page's four (of `event_types_text`, by default the
    page's own), then the field mappings page's three."""
    if event_types_text is None:
        event_types_text = EVENT_TYPES_PAGE.read_text(encoding="utf-8")
    return _tables(event_types_text) + _tables(FIELD_MAPPINGS_PAGE.read_text(encoding="utf-8"))


def test_page_tables_match_the_code():
    tables = _page_tables()
    assert len(_tables(EVENT_TYPES_PAGE.read_text(encoding="utf-8"))) == EVENT_TYPE_TABLES
    assert tables == expected_tables()


def test_a_repeated_row_or_table_would_fail():
    # A page with one row written twice, or one table written twice, is read with the repeat in place, so the
    # comparison with the code's tables fails at exactly that row or table.
    page = EVENT_TYPES_PAGE.read_text(encoding="utf-8")
    expected = expected_tables()
    last_sysmon_row = "\n| 255 | `SERVICE_UNSPECIFIED` |\n"
    assert page.count(last_sysmon_row) == 1
    tables = _page_tables(page.replace(last_sysmon_row, last_sysmon_row + last_sysmon_row[1:]))
    header, rows = expected[1]
    assert header == "| Sysmon event ID | Event types |"
    assert tables == [expected[0], (header, [*rows, ("255", "`SERVICE_UNSPECIFIED`")]), *expected[2:]]
    channel_table = render_tables().split("\n\n")[2] + "\n"
    assert page.count(channel_table) == 1
    tables = _page_tables(page.replace(channel_table, channel_table + "\n" + channel_table))
    assert tables == [*expected[:2], expected[2], expected[2], *expected[3:]]


def test_a_changed_count_or_a_missing_or_extra_channel_would_fail():
    # The channel table is compared row by row with the code, in both directions: a wrong count, a channel the code
    # has and the page lacks, and a channel the page has and the code lacks all give a different table.
    page = EVENT_TYPES_PAGE.read_text(encoding="utf-8")
    expected = expected_tables()
    header, rows = expected[2]
    services = [row[0] for row in rows]
    assert services == [f"`{service}`" for service in event_types.CHANNEL_PROVIDERS]
    security_row = "| `security` | Microsoft-Windows-Security-Auditing | " + rows[0][2] + " |\n"
    assert page.count(security_row) == 1
    wrong_count = security_row.replace(rows[0][2], str(int(rows[0][2]) + 1))
    assert _page_tables(page.replace(security_row, wrong_count))[2] != expected[2]
    assert _page_tables(page.replace(security_row, ""))[2] == (header, rows[1:])
    extra_row = security_row.replace("`security`", "`bits-client`")
    assert _page_tables(page.replace(security_row, security_row + extra_row))[2] == (
        header,
        [rows[0], ("`bits-client`", *rows[0][1:]), *rows[1:]],
    )


def test_page_states_the_counts_of_the_generated_file():
    providers = _PROVIDER_FILE["providers"]
    pairs = sum(len(entry["event_ids"]) for entry in providers.values())
    assert len(providers) == len(event_types.WINEVTLOG_EVENT_TYPES)
    assert pairs == sum(len(table) for table in event_types.WINEVTLOG_EVENT_TYPES.values())
    text = " ".join(EVENT_TYPES_PAGE.read_text(encoding="utf-8").split())
    assert f"It has {len(providers)} providers and {pairs:,} provider and EventID pairs." in text
    assert f"It leaves out {len(_PROVIDER_FILE['skipped'])} more pairs" in text
    assert f"(last updated {_PROVIDER_FILE['source']['page_last_updated']})" in text


if __name__ == "__main__":
    print(render_tables())
