"""Tests for utils/docs_tables.py, the reader for headings and tables on Google's docs pages."""

import logging
import pathlib

import pytest

from utils.docs_tables import Cell, Section, Table, find_section, read_sections, sections_under

FILES = pathlib.Path(__file__).resolve().parent / "files"
# Saved excerpts of the UDM field list page: the layout of 2026 (each table's <div> inside an
# unclosed <p>, stray </p> tags inside cells) and of 2024 (each <div> next to its heading).
PAGE_2026 = (FILES / "udm_field_list_2026.html").read_text(encoding="utf-8")
PAGE_2024 = (FILES / "udm_field_list_2024.html").read_text(encoding="utf-8")


def outline(sections: list[Section]) -> list[tuple[int, str, str | None, int]]:
    return [(s.level, s.title, s.parent, len(s.tables)) for s in sections]


def field_rows(table: Table) -> list[tuple[str, str, tuple[str, ...]]]:
    """(field name, type, links in the type cell) for each row of a field table."""
    return [(row["Field Name"].text, row["Type"].text, row["Type"].links) for row in table.records()]


def test_reads_the_2026_layout() -> None:
    sections = read_sections(PAGE_2026)

    assert outline(sections) == [
        (1, "Unified Data Model field list", None, 0),
        (2, "UDM Entity data model", "Unified Data Model field list", 0),
        (3, "Entity", "UDM Entity data model", 1),
        (2, "UDM Event data model", "Unified Data Model field list", 1),
        (2, "Event top level types", "Unified Data Model field list", 0),
        (3, "Metadata", "Event top level types", 1),
        (3, "Noun", "Event top level types", 1),
        (3, "SecurityResult", "Event top level types", 1),
        (2, "Event subtypes", "Unified Data Model field list", 0),
        (3, "File", "Event subtypes", 1),
        (3, "Process", "Event subtypes", 1),
        (3, "Registry", "Event subtypes", 1),
        (2, "Data access fields", "Unified Data Model field list", 0),
        (3, "DataAccessLabels", "Data access fields", 1),
        (2, "Event enumerated types", "Unified Data Model field list", 0),
        (3, "Asset.DeploymentStatus", "Event enumerated types", 1),
        (3, "Metadata.EventType", "Event enumerated types", 1),
        (3, "Noun.Platform", "Event enumerated types", 1),
        (3, "SecurityResult.ProductSeverity", "Event enumerated types", 1),
    ]
    event_model = find_section(sections, "UDM Event data model", level=2)
    assert event_model is not None
    assert event_model.anchor == "udm_event_data_model"
    (table,) = event_model.tables
    assert table.headers == ("Field Name", "Type", "Label", "Description")
    # On this page each table's <div> sits inside a <p> that isn't closed before it.
    assert field_rows(table) == [
        ("metadata", "Metadata", ("#Metadata",)),
        (
            "additional",
            "google.protobuf.Struct",
            ("https://developers.google.com/protocol-buffers/docs/reference/google.protobuf",),
        ),
        ("principal", "Noun", ("#Noun",)),
        ("src", "Noun", ("#Noun",)),
        ("about", "Noun", ("#Noun",)),
        ("security_result", "SecurityResult", ("#SecurityResult",)),
    ]
    # The src row's description has two stray </p><p> pairs in it. They end neither the
    # cell nor the table, and the text on both sides stays in the cell.
    src = list(table.records())[3]
    assert src["Description"].text == (
        "Represents a source entity being acted upon by the participant along with the device or process "
        "context for the source object (the machine where the source object resides). For example, if user U "
        "copies file A on machine X to file B on machine Y, both file A and machine X would be specified in "
        "the src portion of the UDM event."
    )
    assert src["Label"] == Cell("", ())


def test_reads_the_2024_layout() -> None:
    sections = read_sections(PAGE_2024)

    assert outline(sections) == [
        (1, "Unified Data Model field list", None, 0),
        (2, "UDM Entity data model", "Unified Data Model field list", 0),
        (3, "Entity", "UDM Entity data model", 1),
        (2, "UDM Event data model", "Unified Data Model field list", 1),
        (2, "Event top level types", "Unified Data Model field list", 0),
        (3, "Metadata", "Event top level types", 1),
        (3, "Noun", "Event top level types", 1),
        (3, "SecurityResult", "Event top level types", 1),
        (2, "Event subtypes", "Unified Data Model field list", 0),
        (3, "File", "Event subtypes", 1),
        (3, "Process", "Event subtypes", 1),
        (3, "Registry", "Event subtypes", 1),
        (2, "Event enumerated types", "Unified Data Model field list", 0),
        (3, "Asset.DeploymentStatus", "Event enumerated types", 1),
        (3, "Metadata.EventType", "Event enumerated types", 1),
        (3, "Noun.Platform", "Event enumerated types", 1),
        (3, "SecurityResult.ProductSeverity", "Event enumerated types", 1),
    ]
    noun = find_section(sections, "Noun", level=3)
    assert noun is not None
    (table,) = noun.tables
    assert field_rows(table) == [
        ("hostname", "string", ("#string",)),
        ("process", "Process", ("#Process",)),
        ("file", "File", ("#File",)),
        ("registry", "Registry", ("#Registry",)),
    ]
    severity = find_section(sections, "SecurityResult.ProductSeverity", level=3)
    assert severity is not None
    (enum_table,) = severity.tables
    assert enum_table.headers == ("Enum Value", "Enum Number", "Description")
    assert [(row["Enum Value"].text, row["Enum Number"].text) for row in enum_table.records()] == [
        ("UNKNOWN_SEVERITY", "0"),
        ("LOW", "200"),
        ("HIGH", "400"),
    ]


def test_sections_under_returns_only_that_headings_sections() -> None:
    sections = read_sections(PAGE_2026)

    assert [s.title for s in sections_under(sections, "Event top level types", level=3)] == [
        "Metadata",
        "Noun",
        "SecurityResult",
    ]
    assert sections_under(sections, "Event top level types", level=4) == []
    assert find_section(sections, "Noun", level=2) is None


def test_finds_a_table_in_a_devsite_filter_without_a_div() -> None:
    html = """
    <h2 id="types">Types</h2>
    <devsite-filter sortable="0"><table>
      <thead><tr><th>Field Name</th><th>Type</th></tr></thead>
      <tbody><tr><td>hostname</td><td>string</td></tr></tbody>
    </table></devsite-filter>
    """

    (section,) = read_sections(html)

    assert section.tables == (Table(("Field Name", "Type"), ((Cell("hostname"), Cell("string")),)),)


def test_finds_a_table_nested_in_unclosed_wrappers() -> None:
    html = """
    <h2>Types</h2>
    <p>Intro <div><section><div><devsite-filter><table>
      <tr><th>Field Name</th><th>Type</th></tr>
      <tr><td>a</td><td>string</p><p>more</td></tr>
    </table>
    <h3>Next</h3>
    """

    sections = read_sections(html)

    assert outline(sections) == [(2, "Types", None, 1), (3, "Next", "Types", 0)]
    assert sections[0].tables[0].rows == ((Cell("a"), Cell("string more")),)


def test_a_table_belongs_to_the_nearest_heading_of_any_level() -> None:
    html = """
    <h2>Outer</h2><table><tr><th>A</th></tr><tr><td>1</td></tr></table>
    <h3>Inner</h3><table><tr><th>A</th></tr><tr><td>2</td></tr></table>
    <table><tr><th>A</th></tr><tr><td>3</td></tr></table>
    <h2>Second</h2>
    """

    sections = read_sections(html)

    assert outline(sections) == [(2, "Outer", None, 1), (3, "Inner", "Outer", 2), (2, "Second", None, 0)]
    assert [t.rows for t in sections[1].tables] == [((Cell("2"),),), ((Cell("3"),),)]


def test_a_heading_closes_deeper_headings_for_parent_lookup() -> None:
    html = "<h2>A</h2><h3>A1</h3><h4>A1x</h4><h2>B</h2><h4>B-deep</h4><h3>B1</h3>"

    assert [(s.title, s.parent) for s in read_sections(html)] == [
        ("A", None),
        ("A1", "A"),
        ("A1x", "A1"),
        ("B", None),
        # B-deep must not inherit A1 from the earlier, closed h3.
        ("B-deep", "B"),
        ("B1", "B"),
    ]


def test_cells_without_end_tags_and_header_cells_outside_thead() -> None:
    html = """
    <h2>T</h2>
    <table>
      <tr><th>Name<th>Value
      <tr><td>one<td>1
      <td>stray
      <tr><td>two<td>2
    </table>
    """

    (section,) = read_sections(html)

    assert section.tables[0] == Table(
        ("Name", "Value"),
        (
            (Cell("one"), Cell("1"), Cell("stray")),
            (Cell("two"), Cell("2")),
        ),
    )


def test_records_skip_rows_that_dont_fit_the_headers(caplog: pytest.LogCaptureFixture) -> None:
    table = Table(("Name", "Value"), ((Cell("one"), Cell("1"), Cell("stray")), (Cell("two"), Cell("2"))))

    with caplog.at_level(logging.WARNING, logger="utils.docs_tables"):
        records = list(table.records())

    assert records == [{"Name": Cell("two"), "Value": Cell("2")}]
    assert caplog.messages == [
        "Skipping a table row with 3 cells under 2 headers ['Name', 'Value']: ['one', '1', 'stray']"
    ]


def test_text_of_a_nested_table_stays_in_the_outer_cell() -> None:
    html = """
    <h2>T</h2>
    <table>
      <tr><th>Name</th><th>Notes</th></tr>
      <tr><td>a</td><td>see <table><tr><td>inner</td><td>cells</td></tr></table> here</td></tr>
      <tr><td>b</td><td>plain</td></tr>
    </table>
    """

    (section,) = read_sections(html)

    assert section.tables == (
        Table(
            ("Name", "Notes"),
            ((Cell("a"), Cell("see inner cells here")), (Cell("b"), Cell("plain"))),
        ),
    )


def test_ignores_hidden_text_and_tables_before_the_first_heading() -> None:
    html = """
    <table><tr><th>Navigation</th></tr><tr><td>menu</td></tr></table>
    <h2>T<script>var h = "<h3>no</h3>";</script></h2>
    <table>
      <tr><th>Name</th></tr>
      <tr><td>a<style>td { color: red }</style><template><b>hidden</b></template></td></tr>
    </table>
    """

    sections = read_sections(html)

    assert outline(sections) == [(2, "T", None, 1)]
    assert sections[0].tables[0].rows == ((Cell("a"),),)


def test_line_breaks_and_whitespace_become_single_spaces() -> None:
    html = "<h2> Two\n  words </h2><table><tr><th>A</th></tr><tr><td> x<br>y<br/>\n z &amp; w </td></tr></table>"

    (section,) = read_sections(html)

    assert section.title == "Two words"
    assert section.tables[0].rows == ((Cell("x y z & w"),),)


def test_tag_text_replaces_tags_inside_cells_only() -> None:
    # Google's page writes the field name registry_key as "registry<em>key", the emphasis
    # left open into the next cell.
    html = """
    <h2>A <em>b</em></h2>
    <table>
      <tr><th>Field Name</th><th>Description</th></tr>
      <tr><td>registry<em>key</td><td>(for example, HKEY</em>, HKCU)</td></tr>
    </table>
    """

    default = read_sections(html)
    replaced = read_sections(html, tag_text={"br": " ", "em": "_"})

    assert default[0].tables[0].rows == ((Cell("registrykey"), Cell("(for example, HKEY, HKCU)")),)
    assert replaced[0].title == "A b"
    assert replaced[0].tables[0].rows == ((Cell("registry_key"), Cell("(for example, HKEY_, HKCU)")),)


def test_links_in_a_cell_are_kept_in_order() -> None:
    html = (
        "<h2>T</h2><table><tr><th>Type</th></tr>"
        '<tr><td><a href="#A">A</a> or <a>B</a> <a href="#C">C</a></td></tr></table>'
    )

    (section,) = read_sections(html)

    assert section.tables[0].rows == ((Cell("A or B C", ("#A", "#C")),),)


def test_a_table_left_open_at_the_end_still_counts() -> None:
    html = "<h2>T</h2><table><tr><th>A</th></tr><tr><td>1</td></tr><tr><td>2"

    (section,) = read_sections(html)

    assert section.tables == (Table(("A",), ((Cell("1"),), (Cell("2"),))),)


def test_a_heading_left_open_at_the_end_still_counts() -> None:
    assert outline(read_sections("<h2>T</h2><h3>Last")) == [(2, "T", None, 0), (3, "Last", "T", 0)]


def test_an_empty_page_has_no_sections() -> None:
    assert read_sections("") == []


TABLE_V = "<table><tr><th>A</th></tr><tr><td>v</td></tr></table>"
TABLE_W = "<table><tr><th>A</th></tr><tr><td>w</td></tr></table>"


@pytest.mark.parametrize("hidden", ["template", "noscript"])
def test_a_heading_inside_a_hidden_element_is_ignored(hidden: str) -> None:
    html = f"<h2>Real</h2><{hidden}><h3>Ghost</h3></{hidden}>{TABLE_V}"

    sections = read_sections(html)

    assert outline(sections) == [(2, "Real", None, 1)]
    assert sections[0].tables[0].rows == ((Cell("v"),),)


@pytest.mark.parametrize("hidden", ["template", "noscript"])
def test_a_table_inside_a_hidden_element_is_ignored(hidden: str) -> None:
    html = f"<h2>Real</h2><{hidden}>{TABLE_W}</{hidden}>{TABLE_V}"

    (section,) = read_sections(html)

    assert section.tables == (Table(("A",), ((Cell("v"),),)),)


def test_hidden_elements_nest_and_close_at_their_own_end_tag() -> None:
    # The </noscript> inside the template doesn't end the template; </template> ends both.
    html = f"<h2>Real</h2><template><noscript></noscript><h3>Ghost</h3><noscript></template>{TABLE_V}"

    assert outline(read_sections(html)) == [(2, "Real", None, 1)]


def test_an_unclosed_hidden_element_hides_the_rest_and_warns(caplog: pytest.LogCaptureFixture) -> None:
    html = f"<h2>Real</h2>{TABLE_V}<template><h2>Ghost</h2>{TABLE_W}"

    with caplog.at_level(logging.WARNING, logger="utils.docs_tables"):
        sections = read_sections(html)

    assert outline(sections) == [(2, "Real", None, 1)]
    assert caplog.messages == [
        "The page ends inside a <template> element that is never closed; everything after it was ignored"
    ]


def test_a_table_ends_a_heading_left_open() -> None:
    html = f"<h2>Real{TABLE_V}<h2>Next</h2>{TABLE_W}"

    sections = read_sections(html)

    assert outline(sections) == [(2, "Real", None, 1), (2, "Next", None, 1)]
    assert [s.tables[0].rows for s in sections] == [((Cell("v"),),), ((Cell("w"),),)]


def test_a_heading_start_ends_a_heading_left_open() -> None:
    sections = read_sections(f"<h2>Outer<h3>Inner</h3>{TABLE_V}")

    assert outline(sections) == [(2, "Outer", None, 0), (3, "Inner", "Outer", 1)]


def test_a_mismatched_heading_end_tag_ends_the_heading() -> None:
    sections = read_sections(f"<h2>Outer</h3>{TABLE_V}<h3>Inner</h3>")

    assert outline(sections) == [(2, "Outer", None, 1), (3, "Inner", "Outer", 0)]


# --- Table.lead: the visible text just before a table ---

WINEVTLOG_2026 = (FILES / "winevtlog_2026.html").read_text(encoding="utf-8")


def test_lead_is_the_text_since_the_previous_table_or_heading() -> None:
    # The WINEVTLOG page's layout: the provider in a paragraph before each table, the table in a
    # <p> that is never closed, and empty links and paragraphs around it.
    html = """
    <p>Text before the heading belongs to no table.</p>
    <h3 id="event-id-0"><code>Event ID 0</code></h3>
    <p><code>Provider: Directory Synchronization</code></p>
    <p><a></a><a></a>
    <table><tr><td>A</td></tr></table>
    <p></p><p><code>Provider: gupdate</code></p><a></a>
    <table><tr><td>B</td></tr></table>
    <table><tr><td>C</td></tr></table>
    """

    (section,) = read_sections(html)

    assert [table.lead for table in section.tables] == ["Provider: Directory Synchronization", "Provider: gupdate", ""]


def test_lead_ignores_hidden_text_and_separates_blocks() -> None:
    html = (
        "<h2>T</h2>version 0 /<br>Windows<p>Server<script>var x = 1;</script></p><div>2019</div>"
        "<template>hidden</template>/ Provider: <em>X</em>\n"
        f"{TABLE_V}"
    )

    (section,) = read_sections(html, tag_text={"br": " ", "em": "_"})

    # tag_text applies inside cells only, as for headings: <em> stays plain text in the lead.
    assert section.tables[0].lead == "version 0 / Windows Server 2019 / Provider: X"


def test_lead_ends_at_a_heading_even_one_left_open() -> None:
    html = f"<h2>A</h2>before B<h3>B {TABLE_V}after{TABLE_W}"

    sections = read_sections(html)

    assert outline(sections) == [(2, "A", None, 0), (3, "B", "A", 2)]
    assert [table.lead for table in sections[1].tables] == ["", "after"]


def test_lead_of_a_table_skips_the_text_of_the_one_before_and_of_nested_tables() -> None:
    html = """
    <h2>T</h2>
    <p>first</p>
    <table><tr><th>A</th></tr><tr><td>cell <table><tr><td>inner</td></tr></table> text</td></tr></table>
    <p>second</p>
    <table><tr><th>A</th></tr><tr><td>v</td></tr></table>
    """

    (section,) = read_sections(html)

    assert [table.lead for table in section.tables] == ["first", "second"]
    assert section.tables[0].rows == ((Cell("cell inner text"),),)


def test_text_inside_a_table_but_outside_its_cells_is_no_lead() -> None:
    html = "<h2>T</h2><table>stray<tr><td>1</td></tr>more</table>x<table><tr><td>2</td></tr></table>"

    (section,) = read_sections(html)

    assert [table.lead for table in section.tables] == ["", "x"]
    assert [table.rows for table in section.tables] == [((Cell("1"),),), ((Cell("2"),),)]


def test_a_table_built_without_a_lead_has_an_empty_one() -> None:
    assert Table(("A",), ((Cell("1"),),)).lead == ""
    assert Table(("A",), ((Cell("1"),),)) != Table(("A",), ((Cell("1"),),), "Provider: X")


def test_reads_the_leads_of_the_winevtlog_page() -> None:
    sections = read_sections(WINEVTLOG_2026)
    event_20 = find_section(sections, "Event ID 20", level=3)
    assert event_20 is not None

    assert event_20.parent == "Field mapping reference: device event field to UDM field by EventID"
    assert [table.lead for table in event_20.tables] == [
        "Provider: Microsoft-Windows-Eventlog",
        "Provider: Microsoft-Windows-Kernel-Boot",
        "Provider: Microsoft-Windows-WindowsUpdateClient",
        # The page writes this one without "Provider:".
        "Microsoft-Windows-Kernel-General",
        "Provider : Microsoft-Windows-Bits-Client",
    ]
    # The header row is written with <td><strong>, so it is a data row and there are no headers.
    assert event_20.tables[0].headers == ()
    assert [cell.text for cell in event_20.tables[0].rows[0]] == ["NXLog field", "Event Viewer field", "UDM field"]
