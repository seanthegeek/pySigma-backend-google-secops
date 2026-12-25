"""Tests for utils/get_field_schema_from_docs.py, which builds udm_field_schema.json from Google's page."""

import json
import logging
import pathlib
import types

import pytest
import requests

from sigma.pipelines.secops.validators import is_valid_udm_field
from utils import get_field_schema_from_docs as gen

FILES = pathlib.Path(__file__).resolve().parent / "files"
PAGE_2026 = FILES / "udm_field_list_2026.html"
PAGE_2024 = FILES / "udm_field_list_2024.html"

NOUN = {"hostname": "string", "process": "@process", "file": "@file", "registry": "@registry"}
SECURITY_RESULT = {"about": "@noun", "severity": "@enum:security_result.product_severity"}
SUBTYPES_BOTH_YEARS = {
    "noun": NOUN,
    "security_result": SECURITY_RESULT,
    "file": {"sha256": "string", "full_path": "string"},
    "process": {"pid": "string", "parent_process": "@process", "file": "@file"},
    "registry": {"registry_key": "string", "registry_value_name": "string"},
}

# What each saved excerpt of the page must produce, in full.
EXPECTED_2026 = {
    "Nouns": ["about", "principal", "src"],
    "Enums": {
        # Each type's value numbered 0 first. Then the page's new spellings, then the old ones the generator keeps
        # (KEPT_ENUM_VALUES).
        "asset.deployment_status": [
            "DEPLOYMENT_STATUS_UNSPECIFIED",
            "ACTIVE",
            "PENDING_DECOMISSION",
            "DECOMISSIONED",
            "PENDING_DECOMMISSION",
            "DECOMMISSIONED",
        ],
        "metadata.event_type": [
            "EVENTTYPE_UNSPECIFIED",
            "PROCESS_LAUNCH",
            "ENTITY_RISK_CHANGE",
            "TRIAGE_AGENT_UPDATE_INVESTIGATION",
        ],
        "noun.platform": ["UNKNOWN_PLATFORM", "LINUX", "GCP", "Google Cloud"],
        "security_result.product_severity": ["UNKNOWN_SEVERITY", "LOW", "HIGH"],
    },
    "Subtypes": {
        "metadata": {"id": "bytes", "event_type": "@enum:metadata.event_type", "base_labels": "@data_access_labels"},
        **SUBTYPES_BOTH_YEARS,
        "data_access_labels": {"log_types": "string", "namespaces": "string"},
    },
    "TopLevelFields": {
        "metadata": {"id": "bytes", "event_type": "@enum:metadata.event_type", "base_labels": "@data_access_labels"},
        "additional": {},
        "principal": NOUN,
        "src": NOUN,
        "about": NOUN,
        "security_result": SECURITY_RESULT,
        "noun": NOUN,
    },
    "GroupedFields": gen.add_grouped_fields(),
    "RepeatedEventFields": ["about", "security_result"],
    "RepeatedTopLevelFields": {},
    "RepeatedFields": {"data_access_labels": ["log_types", "namespaces"]},
}

# The 2024 page had no "Data access fields" section, so DataAccessLabels is a plain type name.
EXPECTED_2024 = {
    "Nouns": ["about", "principal", "src"],
    "Enums": {
        # The kept values are already on the 2024 page, so nothing is added.
        "asset.deployment_status": [
            "DEPLOYMENT_STATUS_UNSPECIFIED",
            "ACTIVE",
            "PENDING_DECOMMISSION",
            "DECOMMISSIONED",
        ],
        "metadata.event_type": ["EVENTTYPE_UNSPECIFIED", "PROCESS_LAUNCH"],
        "noun.platform": ["UNKNOWN_PLATFORM", "LINUX", "Google Cloud"],
        "security_result.product_severity": ["UNKNOWN_SEVERITY", "LOW", "HIGH"],
    },
    "Subtypes": {
        "metadata": {"id": "bytes", "event_type": "@enum:metadata.event_type", "base_labels": "data_access_labels"},
        **SUBTYPES_BOTH_YEARS,
    },
    "TopLevelFields": {
        "metadata": {"id": "bytes", "event_type": "@enum:metadata.event_type", "base_labels": "data_access_labels"},
        "additional": {},
        "principal": NOUN,
        "src": NOUN,
        "about": NOUN,
        "security_result": SECURITY_RESULT,
        "noun": NOUN,
    },
    "GroupedFields": gen.add_grouped_fields(),
    "RepeatedEventFields": ["about", "security_result"],
    "RepeatedTopLevelFields": {},
    "RepeatedFields": {},
}


def test_builds_the_schema_from_the_2026_layout() -> None:
    assert gen.extract_udm_schema(PAGE_2026.read_text(encoding="utf-8")) == EXPECTED_2026


def test_builds_the_schema_from_the_2024_layout(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="utils.get_field_schema_from_docs"):
        schema = gen.extract_udm_schema(PAGE_2024.read_text(encoding="utf-8"))

    assert schema == EXPECTED_2024
    assert caplog.messages == [
        "The type 'DataAccessLabels' is used but not defined on the page; writing it as a plain type"
    ]


@pytest.mark.parametrize("page", [PAGE_2026, PAGE_2024], ids=["2026", "2024"])
@pytest.mark.parametrize(
    ("field", "valid"),
    [
        # Issue #14: security_result.about is a Noun, so it has the Noun's fields.
        ("security_result.about.hostname", True),
        ("security_result.about.file.sha256", True),
        ("security_result.about.process.parent_process.file.full_path", True),
        ("security_result.about.nothing", False),
        ("security_result.about.hostname.more", False),
        ("principal.process.parent_process.pid", True),
        ("src.registry.registry_key", True),
        ("about.registry.registrykey", False),
        ("metadata.event_type", True),
        ("metadata.event_type.more", False),
        ("additional", True),
        ("additional.anything", False),
    ],
)
def test_generated_schema_accepts_exactly_the_documented_fields(page: pathlib.Path, field: str, valid: bool) -> None:
    schema = gen.extract_udm_schema(page.read_text(encoding="utf-8"))

    assert is_valid_udm_field(field, dict(schema)) is valid


@pytest.mark.parametrize(
    ("cell", "expected"),
    [
        ("Metadata.EventType (Enumerated list)", "Metadata.EventType"),
        ("Noun", "Noun"),
        ("  string ", "string"),
        ("Odd (one) name", "Odd (one) name"),
    ],
)
def test_type_name_drops_only_a_trailing_note(cell: str, expected: str) -> None:
    assert gen.type_name(cell) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("SecurityResult.ProductSeverity", "security_result.product_severity"),
        ("PDFInfo", "pdf_info"),
        ("SSLCertificate.EC", "ssl_certificate.ec"),
        ("SecurityResult.IoCStats", "security_result.io_c_stats"),
        ("event_type", "event_type"),
    ],
)
def test_camel_to_snake_keeps_the_existing_names(name: str, expected: str) -> None:
    assert gen.camel_to_snake(name) == expected


# The enumerated types that KEPT_ENUM_VALUES adds to, each with one value of its own. Each value is numbered 0, because
# the generator requires each type's first value to be the one numbered 0.
KEPT_ENUM_SECTIONS = [
    "<h3>Asset.DeploymentStatus</h3>",
    "<table><tr><th>Enum Value</th><th>Enum Number</th></tr><tr><td>ACTIVE</td><td>0</td></tr></table>",
    "<h3>Noun.Platform</h3>",
    "<table><tr><th>Enum Value</th><th>Enum Number</th></tr><tr><td>LINUX</td><td>0</td></tr></table>",
]


def page(*parts: str) -> str:
    """A minimal page: the h2 sections the generator needs, with ``parts`` added at the end."""
    return "\n".join(
        [
            "<h2>UDM Event data model</h2>",
            "<table><tr><th>Field Name</th><th>Type</th><th>Label</th></tr>"
            "<tr><td>principal</td><td>Noun</td><td></td></tr></table>",
            "<h2>Event top level types</h2>",
            "<h3>Noun</h3>",
            "<table><tr><th>Field name</th><th>Type</th><th>Label</th></tr>"
            "<tr><td>hostname</td><td>string</td><td></td></tr></table>",
            "<h2>Event subtypes</h2>",
            "<h2>Event enumerated types</h2>",
            "<h3>Metadata.EventType</h3>",
            "<table><tr><th>Enum value</th><th>Enum number</th></tr><tr><td>GENERIC_EVENT</td><td>0</td></tr></table>",
            *KEPT_ENUM_SECTIONS,
            *parts,
        ]
    )


def test_a_minimal_page_and_lower_case_headers() -> None:
    schema = gen.extract_udm_schema(page())

    assert schema == {
        "Nouns": ["principal"],
        "Enums": {
            "metadata.event_type": ["GENERIC_EVENT"],
            "asset.deployment_status": ["ACTIVE", "PENDING_DECOMMISSION", "DECOMMISSIONED"],
            "noun.platform": ["LINUX", "Google Cloud"],
        },
        "Subtypes": {"noun": {"hostname": "string"}},
        "TopLevelFields": {"principal": {"hostname": "string"}, "noun": {"hostname": "string"}},
        "GroupedFields": gen.add_grouped_fields(),
        "RepeatedEventFields": [],
        "RepeatedTopLevelFields": {},
        "RepeatedFields": {},
    }


def test_kept_enum_values_are_added_once_and_only_to_their_own_type() -> None:
    html = page().replace(
        "<td>ACTIVE</td><td>0</td></tr>", "<td>ACTIVE</td><td>0</td></tr><tr><td>DECOMMISSIONED</td><td>3</td></tr>"
    )

    enums = gen.extract_udm_schema(html)["Enums"]

    assert enums == {
        "metadata.event_type": ["GENERIC_EVENT"],
        "asset.deployment_status": ["ACTIVE", "DECOMMISSIONED", "PENDING_DECOMMISSION"],
        "noun.platform": ["LINUX", "Google Cloud"],
    }


def test_warns_when_a_kept_enum_type_is_missing(caplog: pytest.LogCaptureFixture) -> None:
    html = page().replace("<h3>Noun.Platform</h3>", "<h3>Noun.Gone</h3>")

    with caplog.at_level(logging.WARNING, logger="utils.get_field_schema_from_docs"):
        enums = gen.extract_udm_schema(html)["Enums"]

    assert enums["noun.gone"] == ["LINUX"]
    assert "noun.platform" not in enums
    assert caplog.messages == ["The page has no enumerated type 'noun.platform'; its kept values are left out"]


def test_skips_a_field_without_a_type_and_warns(caplog: pytest.LogCaptureFixture) -> None:
    html = page(
        "<h2>Data access fields</h2><h3>Http</h3>",
        "<table><tr><th>Field Name</th><th>Type</th><th>Label</th></tr>",
        "<tr><td>parsed_user_agent</td><td> </td><td></td></tr>",
        "<tr><td>method</td><td>string</td><td></td></tr></table>",
    )

    with caplog.at_level(logging.WARNING, logger="utils.get_field_schema_from_docs"):
        schema = gen.extract_udm_schema(html)

    assert schema["Subtypes"]["http"] == {"method": "string"}
    assert caplog.messages == ["Skipping field 'parsed_user_agent' of 'Http': the page gives no name or no type"]


def test_a_table_without_field_columns_is_skipped_and_its_empty_type_refused(
    caplog: pytest.LogCaptureFixture,
) -> None:
    html = page(
        "<h2>Data access fields</h2><h3>Odd</h3>",
        "<table><tr><th>Name</th></tr><tr><td>x</td></tr></table>",
    )

    with (
        caplog.at_level(logging.WARNING, logger="utils.get_field_schema_from_docs"),
        pytest.raises(gen.SchemaPageError) as error,
    ):
        gen.extract_udm_schema(html)

    assert str(error.value) == "The page doesn't have the expected tables: types with no fields: odd"
    assert caplog.messages == ["Skipping a table without Field Name and Type columns under 'Odd'"]


def test_refuses_the_2026_page_with_a_type_table_missing() -> None:
    # Copilot's finding on PR #67: without the File table, file.* names would all become invalid.
    html = PAGE_2026.read_text(encoding="utf-8")
    start = html.index('<h3 id="file"')
    table_start = html.index("<table>", start)
    table_end = html.index("</table>", table_start) + len("</table>")

    with pytest.raises(gen.SchemaPageError) as error:
        gen.extract_udm_schema(html[:table_start] + html[table_end:])

    assert str(error.value) == "The page doesn't have the expected tables: types with no fields: file"


@pytest.mark.parametrize(
    ("html", "message"),
    [
        ("", "The page has no 'UDM Event data model' heading"),
        (page().replace("<h2>Event subtypes</h2>", ""), "The page has no 'Event subtypes' heading"),
        (
            # Issue #50: every heading found, but no table read. The old generator wrote this out.
            "<h2>UDM Event data model</h2><h2>Event top level types</h2><h3>Noun</h3><h2>Event subtypes</h2>"
            "<h2>Event enumerated types</h2><h3>Metadata.EventType</h3>",
            "The page doesn't have the expected tables: no fields in the 'UDM Event data model' table; "
            "no Noun type, or no event fields of that type; no values for the 'metadata.event_type' enumerated type; "
            "types with no fields: noun; enumerated types with no values: metadata.event_type",
        ),
        (
            page("<h2>Data access fields</h2><h3>Empty</h3>"),
            "The page doesn't have the expected tables: types with no fields: empty",
        ),
        (
            page("<h3>Empty.Enum</h3>"),
            "The page doesn't have the expected tables: enumerated types with no values: empty.enum",
        ),
        (
            page("<h3>Noun.Platform</h3><table><tr><th>Enum Value</th></tr><tr><td>MAC</td></tr></table>"),
            "The page defines the enumerated type 'Noun.Platform' more than once",
        ),
        (
            page("<h2>Data access fields</h2><h3>Noun</h3>"),
            "The page defines the type 'Noun' more than once",
        ),
        (
            page("<h2>Data access fields</h2><h3>Metadata.EventType</h3>"),
            "The page defines the type 'Metadata.EventType' more than once",
        ),
    ],
    ids=[
        "empty",
        "missing-section",
        "no-tables",
        "empty-type",
        "empty-enum",
        "duplicate-enum",
        "duplicate-type",
        "type-named-like-an-enum",
    ],
)
def test_refuses_a_page_without_the_expected_tables(html: str, message: str) -> None:
    with pytest.raises(gen.SchemaPageError) as error:
        gen.extract_udm_schema(html)

    assert str(error.value) == message


def test_main_writes_the_schema_from_a_saved_page(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    output = tmp_path / "schema.json"

    with caplog.at_level(logging.INFO, logger="utils.get_field_schema_from_docs"):
        status = gen.main(["--html", str(PAGE_2026), "--output", str(output)])

    assert status == 0
    assert output.read_text(encoding="utf-8") == json.dumps(EXPECTED_2026, indent=2, ensure_ascii=False)
    assert caplog.messages == [
        "Read 7 top-level fields, 7 types and 4 enumerated types (4 event types)",
        f"Saved the schema to {output}",
    ]


def test_main_prints_nothing_to_standard_output(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert gen.main(["--html", str(PAGE_2026), "--output", str(tmp_path / "schema.json")]) == 0

    assert capsys.readouterr().out == ""


def test_main_writes_nothing_when_the_page_is_wrong(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    saved = tmp_path / "page.html"
    saved.write_text("<h2>Something else</h2>", encoding="utf-8")
    output = tmp_path / "schema.json"

    with caplog.at_level(logging.ERROR, logger="utils.get_field_schema_from_docs"):
        status = gen.main(["--html", str(saved), "--output", str(output)])

    assert status == 1
    assert not output.exists()
    assert caplog.messages == ["Could not build the schema: The page has no 'UDM Event data model' heading"]


def test_main_reports_an_unreadable_page(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    output = tmp_path / "schema.json"

    with caplog.at_level(logging.ERROR, logger="utils.get_field_schema_from_docs"):
        status = gen.main(["--html", str(tmp_path / "missing.html"), "--output", str(output)])

    assert status == 1
    assert not output.exists()
    assert len(caplog.messages) == 1
    assert caplog.messages[0].startswith("Could not build the schema: [Errno 2] No such file or directory: ")


def test_main_downloads_the_page_by_default(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    requests_made: list[tuple[str, object]] = []

    def fake_get(url: str, timeout: object) -> types.SimpleNamespace:
        requests_made.append((url, timeout))
        return types.SimpleNamespace(text=PAGE_2026.read_text(encoding="utf-8"), raise_for_status=lambda: None)

    monkeypatch.setattr(gen.requests, "get", fake_get)
    output = tmp_path / "schema.json"

    with caplog.at_level(logging.INFO, logger="utils.get_field_schema_from_docs"):
        status = gen.main(["--output", str(output)])

    assert status == 0
    assert requests_made == [("https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list", 60)]
    assert json.loads(output.read_text(encoding="utf-8")) == EXPECTED_2026
    assert caplog.messages[0] == "Downloading https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list"


def test_main_reports_a_failed_download(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fake_get(url: str, timeout: object) -> types.SimpleNamespace:
        raise requests.ConnectionError("no route to host")

    monkeypatch.setattr(gen.requests, "get", fake_get)
    output = tmp_path / "schema.json"

    with caplog.at_level(logging.ERROR, logger="utils.get_field_schema_from_docs"):
        status = gen.main(["--output", str(output)])

    assert status == 1
    assert not output.exists()
    assert caplog.messages == ["Could not build the schema: no route to host"]


def test_default_output_is_the_bundled_schema() -> None:
    bundled = pathlib.Path(__file__).resolve().parent.parent / "sigma/pipelines/secops/udm_field_schema.json"

    assert bundled == gen.DEFAULT_OUTPUT


# The backend writes an enum field's first value where a rule asks for an unset field, so the generator requires each
# enumerated type's first row to be the one the page numbers 0 in its "Enum Number" column.
ENUM_TABLE = "<table><tr><th>Enum Value</th><th>Enum Number</th></tr>{rows}</table>"


def _enum_rows(*rows: tuple[str, str]) -> str:
    return ENUM_TABLE.format(rows="".join(f"<tr><td>{value}</td><td>{number}</td></tr>" for value, number in rows))


def test_the_zero_value_first_is_accepted() -> None:
    html = page("<h3>Network.Direction</h3>", _enum_rows(("UNKNOWN_DIRECTION", "0"), ("INBOUND", "1")))

    assert gen.extract_udm_schema(html)["Enums"]["network.direction"] == ["UNKNOWN_DIRECTION", "INBOUND"]


@pytest.mark.parametrize(
    ("table", "message"),
    [
        (
            _enum_rows(("INBOUND", "1"), ("UNKNOWN_DIRECTION", "0")),
            "The enumerated type 'Network.Direction' lists 'INBOUND' (Enum Number 1) before 'UNKNOWN_DIRECTION', its "
            "value with Enum Number 0, which must come first",
        ),
        (
            _enum_rows(("INBOUND", "1"), ("OUTBOUND", "2")),
            "The enumerated type 'Network.Direction' has no value with Enum Number 0",
        ),
        (
            _enum_rows(("UNKNOWN_DIRECTION", "0"), ("INBOUND", "one")),
            "The enumerated type 'Network.Direction' has no readable Enum Number for its value 'INBOUND' (found 'one')",
        ),
        (
            "<table><tr><th>Enum Value</th></tr><tr><td>UNKNOWN_DIRECTION</td></tr></table>",
            "The enumerated type 'Network.Direction' has no readable Enum Number for its value "
            "'UNKNOWN_DIRECTION' (found '')",
        ),
    ],
    ids=["zero-not-first", "no-zero", "unreadable-number", "no-number-column"],
)
def test_refuses_an_enum_whose_first_value_isnt_numbered_zero(table: str, message: str) -> None:
    with pytest.raises(gen.SchemaPageError) as error:
        gen.extract_udm_schema(page("<h3>Network.Direction</h3>", table))

    assert str(error.value) == message


def test_refuses_the_2026_page_with_its_zero_value_moved_last() -> None:
    html = PAGE_2026.read_text(encoding="utf-8")
    zero_row = "\n  <tr>\n    <td>UNKNOWN_SEVERITY</td>\n    <td>0</td>\n    <td></td>\n  </tr>"
    start = html.index('<h3 id="securityresultproductseverity"')
    assert html.count(zero_row, start) == 1
    end = html.index("</tbody>", start)
    moved = html[:start] + html[start:end].replace(zero_row, "") + zero_row + html[end:]

    with pytest.raises(gen.SchemaPageError) as error:
        gen.extract_udm_schema(moved)

    assert str(error.value) == (
        "The enumerated type 'SecurityResult.ProductSeverity' lists 'LOW' (Enum Number 200) before "
        "'UNKNOWN_SEVERITY', its value with Enum Number 0, which must come first"
    )


# Fields that can hold several values: the page marks them "repeated" in a field table's Label column (#75).


def field_table(*rows: tuple[str, str, str]) -> str:
    """A field table with a Label column, one (field, type, label) row each."""
    cells = "".join(f"<tr><td>{name}</td><td>{of}</td><td>{label}</td></tr>" for name, of, label in rows)
    return f"<table><tr><th>Field Name</th><th>Type</th><th>Label</th></tr>{cells}</table>"


def repeated_page() -> str:
    """A page with repeated and optional fields at every level, and a field whose type has another name."""
    return "\n".join(
        [
            "<h2>UDM Event data model</h2>",
            field_table(
                ("principal", "Noun", ""),
                ("about", "Noun", "repeated"),
                ("grouped", "GroupedFields", "optional"),
                ("network", "Network", ""),
            ),
            "<h2>Event top level types</h2>",
            "<h3>Noun</h3>",
            field_table(("hostname", "string", ""), ("ip", "string", "repeated"), ("port", "int32", "optional")),
            "<h3>Network</h3>",
            field_table(("dns_domain", "string", ""), ("questions", "Question", "repeated")),
            "<h2>Event subtypes</h2>",
            "<h3>GroupedFields</h3>",
            field_table(("ip", "string", "repeated"), ("domain", "string", "")),
            "<h3>Question</h3>",
            field_table(("name", "string", "")),
            "<h2>Event enumerated types</h2>",
            "<h3>Metadata.EventType</h3>",
            "<table><tr><th>Enum value</th><th>Enum number</th></tr><tr><td>GENERIC_EVENT</td><td>0</td></tr></table>",
            *KEPT_ENUM_SECTIONS,
        ]
    )


def test_records_the_repeated_fields_by_event_field_top_level_name_and_type() -> None:
    schema = gen.extract_udm_schema(repeated_page())

    assert schema["RepeatedEventFields"] == ["about"]
    # TopLevelFields' own names: principal and about hold the Noun type's fields, grouped those of GroupedFields.
    assert schema["RepeatedTopLevelFields"] == {
        "principal": ["ip"],
        "about": ["ip"],
        "grouped": ["ip"],
        "network": ["questions"],
        "noun": ["ip"],
    }
    assert schema["RepeatedFields"] == {"noun": ["ip"], "network": ["questions"], "grouped_fields": ["ip"]}


def test_a_field_listed_twice_counts_as_its_last_row_does() -> None:
    html = repeated_page()
    rows = {
        "about": ("<td>about</td><td>Noun</td><td>repeated</td>", "<td>about</td><td>Noun</td><td></td>"),
        "port": ("<td>port</td><td>int32</td><td>optional</td>", "<td>port</td><td>string</td><td>repeated</td>"),
    }
    for first, last in rows.values():
        assert html.count(first) == 1
        html = html.replace(first, f"{first}</tr><tr>{last}")
    schema = gen.extract_udm_schema(html)

    # about is repeated only in its first row, and port only in its last, which also has another type.
    assert schema["RepeatedEventFields"] == []
    assert schema["Subtypes"]["noun"] == {"hostname": "string", "ip": "string", "port": "string"}
    assert schema["RepeatedFields"]["noun"] == ["ip", "port"]


def test_the_new_keys_follow_the_old_ones() -> None:
    assert list(gen.extract_udm_schema(repeated_page())) == [
        "Nouns",
        "Enums",
        "Subtypes",
        "TopLevelFields",
        "GroupedFields",
        "RepeatedEventFields",
        "RepeatedTopLevelFields",
        "RepeatedFields",
    ]


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (
            "<td>about</td><td>Noun</td><td>repeated</td>",
            "<td>about</td><td>Noun</td><td>Repeated</td>",
            "The field 'about' of 'UDM Event data model' has the unknown label 'Repeated'",
        ),
        (
            "<td>ip</td><td>string</td><td>repeated</td></tr><tr><td>port</td>",
            "<td>ip</td><td>string</td><td>deprecated</td></tr><tr><td>port</td>",
            "The field 'ip' of 'Noun' has the unknown label 'deprecated'",
        ),
        (
            # A row with no type is skipped, but its label is still checked.
            "<td>name</td><td>string</td><td></td>",
            "<td>name</td><td></td><td>required</td>",
            "The field 'name' of 'Question' has the unknown label 'required'",
        ),
    ],
    ids=["event-field", "type-field", "skipped-row"],
)
def test_refuses_an_unknown_label(old: str, new: str, message: str) -> None:
    html = repeated_page()
    assert html.count(old) == 1

    with pytest.raises(gen.SchemaPageError) as error:
        gen.extract_udm_schema(html.replace(old, new))

    assert str(error.value) == message


@pytest.mark.parametrize(
    ("section", "title"),
    [("<h2>UDM Event data model</h2>", "UDM Event data model"), ("<h3>Question</h3>", "Question")],
    ids=["event-model", "subtype"],
)
def test_refuses_a_field_table_without_a_label_column(section: str, title: str) -> None:
    html = repeated_page()
    start = html.index("<th>Label</th>", html.index(section))
    without = html[:start] + "<th>Notes</th>" + html[start + len("<th>Label</th>") :]

    with pytest.raises(gen.SchemaPageError) as error:
        gen.extract_udm_schema(without)

    assert str(error.value) == f"The field table of {title!r} has no Label column"


def test_main_writes_nothing_for_an_unknown_label(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    saved = tmp_path / "page.html"
    saved.write_text(PAGE_2026.read_text(encoding="utf-8").replace("<td>repeated</td>", "<td>list</td>"), "utf-8")
    output = tmp_path / "schema.json"

    with caplog.at_level(logging.ERROR, logger="utils.get_field_schema_from_docs"):
        status = gen.main(["--html", str(saved), "--output", str(output)])

    assert status == 1
    assert not output.exists()
    assert caplog.messages == [
        "Could not build the schema: The field 'log_types' of 'DataAccessLabels' has the unknown label 'list'"
    ]
