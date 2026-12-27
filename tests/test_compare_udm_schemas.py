"""Tests for utils/compare_udm_schemas.py, which compares two UDM field schemas."""

import copy
import json
import logging
import pathlib
from typing import Any

import pytest

from utils import compare_udm_schemas as cmp

BUNDLED = pathlib.Path(__file__).resolve().parent.parent / "sigma/pipelines/secops/udm_field_schema.json"


def schema() -> dict[str, Any]:
    """A small schema in the layout the old generator wrote: a bare type name, an empty noun subtype."""
    return {
        "Nouns": ["principal", "target"],
        "Enums": {
            "metadata.event_type": ["GENERIC_EVENT", "PROCESS_LAUNCH"],
            "noun.platform": ["LINUX", "Google Cloud"],
        },
        "Subtypes": {
            "process": {"pid": "string", "parent_process": "@process", "file": "file"},
            "file": {"full_path": "string", "md5": "string"},
            "noun": {},
        },
        "TopLevelFields": {
            "metadata": {"event_type": "@enum:metadata.event_type", "product_name": "string"},
            "principal": {},
            "target": {},
            "security_result": {"about": "noun", "summary": "string"},
            "noun": {"hostname": "string", "process": "process", "platform": "noun.platform"},
        },
        "GroupedFields": {"hostname": ["principal.hostname"], "namespace": ["principal.namespace"]},
    }


def test_a_schema_matches_itself() -> None:
    old = schema()

    comparison = cmp.compare_schemas(old, copy.deepcopy(old))

    assert comparison == {
        "counts": {
            "old": {"top_level_fields": 5, "subtypes": 3, "enums": 2, "event_types": 2},
            "new": {"top_level_fields": 5, "subtypes": 3, "enums": 2, "event_types": 2},
        },
        "removed_fields": [],
        "added_fields": [],
        "changed_field_types": [],
        "removed_enums": [],
        "added_enums": [],
        "changed_enums": {},
        "changed_first_values": [],
        "enum_field_names": {"removed": [], "added": []},
        "grouped_fields": {"removed": [], "added": [], "changed": {}},
        "records_repeated": {"old": False, "new": False},
        "changed_repeated": {"now_repeated": [], "no_longer_repeated": []},
    }
    assert not cmp.has_removals(comparison)


def test_spelling_of_a_type_reference_doesnt_count_as_a_change() -> None:
    old = schema()
    new = copy.deepcopy(old)
    new["Subtypes"]["process"]["file"] = "@file"
    new["TopLevelFields"]["noun"]["process"] = "@process"
    new["TopLevelFields"]["noun"]["platform"] = "@enum:noun.platform"

    comparison = cmp.compare_schemas(old, new)

    assert comparison["removed_fields"] == []
    assert comparison["added_fields"] == []
    assert comparison["changed_field_types"] == []


def test_lists_every_difference() -> None:
    old = schema()
    new = copy.deepcopy(old)
    # The noun type gets its fields (issue #14), one field moves, one type changes.
    new["Subtypes"]["noun"] = {"hostname": "string", "ip": "string"}
    new["Subtypes"]["file"] = {"full_path": "string", "sha256": "string"}
    new["Subtypes"]["process"]["pid"] = "int64"
    new["TopLevelFields"]["security_result"]["about"] = "@noun"
    new["TopLevelFields"]["extensions"] = {}
    del new["TopLevelFields"]["metadata"]["product_name"]
    new["Nouns"].append("about")
    new["Enums"]["noun.platform"] = ["LINUX", "GCP"]
    new["Enums"]["network.direction"] = ["INBOUND"]
    del new["Enums"]["metadata.event_type"]
    new["TopLevelFields"]["metadata"]["event_type"] = "string"
    new["TopLevelFields"]["network"] = {"direction": "@enum:network.direction"}
    del new["GroupedFields"]["namespace"]
    new["GroupedFields"]["hostname"] = ["target.hostname"]

    comparison = cmp.compare_schemas(old, new)

    assert comparison == {
        "counts": {
            "old": {"top_level_fields": 5, "subtypes": 3, "enums": 2, "event_types": 2},
            "new": {"top_level_fields": 7, "subtypes": 3, "enums": 2, "event_types": 0},
        },
        # The fields of the Noun type are reported under the first noun both schemas have.
        "removed_fields": [
            "metadata.product_name",
            "namespace",
            "principal.process.file.md5",
        ],
        "added_fields": [
            "about",
            "extensions",
            "network",
            "principal.process.file.sha256",
            "security_result.about.hostname",
            "security_result.about.ip",
        ],
        "changed_field_types": [
            {"field": "metadata.event_type", "old": "enum metadata.event_type", "new": "string"},
            {"field": "principal.process.pid", "old": "string", "new": "int64"},
            {"field": "security_result.about", "old": "noun", "new": "type noun"},
        ],
        "removed_enums": ["metadata.event_type"],
        "added_enums": ["network.direction"],
        "changed_enums": {"noun.platform": {"removed": ["Google Cloud"], "added": ["GCP"]}},
        "changed_first_values": [],
        "enum_field_names": {"removed": ["metadata.event_type"], "added": ["network.direction"]},
        "grouped_fields": {
            "removed": ["namespace"],
            "added": [],
            "changed": {"hostname": {"removed": ["principal.hostname"], "added": ["target.hostname"]}},
        },
        "records_repeated": {"old": False, "new": False},
        "changed_repeated": {"now_repeated": [], "no_longer_repeated": []},
    }
    assert cmp.has_removals(comparison)


def test_a_new_noun_counts_as_an_added_name_only_once() -> None:
    old = schema()
    new = copy.deepcopy(old)
    new["Nouns"].append("observer")

    comparison = cmp.compare_schemas(old, new)

    assert comparison["added_fields"] == ["observer"]
    assert comparison["removed_fields"] == []


def test_names_below_a_name_that_becomes_grouped_only_are_removed() -> None:
    # Copilot's finding on PR #67: "x" stays valid as a grouped-field alias, but x.leaf doesn't.
    old = schema()
    old["TopLevelFields"]["x"] = {"leaf": "string"}
    old["GroupedFields"]["x"] = ["principal.hostname"]
    new = copy.deepcopy(old)
    del new["TopLevelFields"]["x"]

    comparison = cmp.compare_schemas(old, new)

    assert comparison["removed_fields"] == ["x.leaf"]
    assert comparison["added_fields"] == []
    assert cmp.has_removals(comparison)


def test_names_below_a_grouped_only_name_that_gains_fields_are_added() -> None:
    old = schema()
    old["GroupedFields"]["x"] = ["principal.hostname"]
    new = copy.deepcopy(old)
    new["TopLevelFields"]["x"] = {"leaf": "string"}

    comparison = cmp.compare_schemas(old, new)

    assert comparison["added_fields"] == ["x.leaf"]
    assert comparison["removed_fields"] == []
    assert not cmp.has_removals(comparison)


def test_a_changed_grouped_field_member_is_reported_but_isnt_a_removal() -> None:
    old = schema()
    new = copy.deepcopy(old)
    new["GroupedFields"]["namespace"] = ["target.namespace"]

    comparison = cmp.compare_schemas(old, new)

    assert comparison["grouped_fields"] == {
        "removed": [],
        "added": [],
        "changed": {"namespace": {"removed": ["principal.namespace"], "added": ["target.namespace"]}},
    }
    assert not cmp.has_removals(comparison)


@pytest.mark.parametrize(
    ("change", "removed"),
    [
        (lambda s: s["Enums"]["noun.platform"].remove("LINUX"), True),
        (lambda s: s["Enums"].pop("noun.platform"), True),
        (lambda s: s["TopLevelFields"]["noun"].pop("hostname"), True),
        (lambda s: s["Enums"]["noun.platform"].append("MAC"), False),
        (lambda s: s["Subtypes"]["file"].update(sha256="string"), False),
    ],
    ids=["enum-value", "enum", "field", "added-value", "added-field"],
)
def test_has_removals_only_for_something_the_old_schema_accepted(change: Any, removed: bool) -> None:
    old = schema()
    new = copy.deepcopy(old)
    change(new)

    assert cmp.has_removals(cmp.compare_schemas(old, new)) is removed


def test_main_prints_the_report_and_exits_1_on_removals(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    old = schema()
    new = copy.deepcopy(old)
    new["Enums"]["noun.platform"] = ["LINUX"]
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    (tmp_path / "new.json").write_text(json.dumps(new), encoding="utf-8")

    with caplog.at_level(logging.WARNING, logger="utils.compare_udm_schemas"):
        status = cmp.main([str(tmp_path / "old.json"), str(tmp_path / "new.json")])

    assert status == 1
    assert json.loads(capsys.readouterr().out) == cmp.compare_schemas(old, new)
    assert caplog.messages == ["The new schema rejects names or values the old one accepts; give a reason for each."]


def test_main_exits_0_for_the_bundled_schema_against_itself(capsys: pytest.CaptureFixture[str]) -> None:
    status = cmp.main([str(BUNDLED), str(BUNDLED)])

    report = json.loads(capsys.readouterr().out)
    assert status == 0
    assert report["counts"]["old"] == {"top_level_fields": 14, "subtypes": 122, "enums": 63, "event_types": 105}
    assert report["removed_fields"] == report["added_fields"] == report["changed_field_types"] == []


@pytest.mark.parametrize("content", [None, "{not json"], ids=["missing", "malformed"])
def test_main_exits_2_for_an_unreadable_schema(
    tmp_path: pathlib.Path, content: str | None, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "schema.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")

    with caplog.at_level(logging.ERROR, logger="utils.compare_udm_schemas"):
        status = cmp.main([str(BUNDLED), str(path)])

    assert status == 2
    assert capsys.readouterr().out == ""
    assert len(caplog.messages) == 1
    assert caplog.messages[0].startswith("Could not read a schema: ")


def test_reports_a_changed_first_value_but_not_other_reordering() -> None:
    # The backend writes an enum field's first value for an unset field, so a new first value changes queries even
    # when no value was added or removed.
    old = schema()
    new = copy.deepcopy(old)
    new["Enums"]["noun.platform"] = ["Google Cloud", "LINUX"]

    comparison = cmp.compare_schemas(old, new)

    assert comparison["changed_first_values"] == [{"enum": "noun.platform", "old": "LINUX", "new": "Google Cloud"}]
    assert comparison["changed_enums"] == {}
    assert cmp.has_removals(comparison) is False

    # The other half of the name: moving any value but the first is not reported.
    reordered = copy.deepcopy(old)
    reordered["Enums"]["noun.platform"] = ["LINUX", "Google Cloud", "WINDOWS"]
    widened = copy.deepcopy(old)
    widened["Enums"]["noun.platform"] = ["LINUX", "WINDOWS", "Google Cloud"]

    comparison = cmp.compare_schemas(reordered, widened)

    assert comparison["changed_first_values"] == []
    assert comparison["changed_enums"] == {}


def test_an_empty_enum_has_no_first_value_to_compare() -> None:
    # Either schema file may list an enumerated type with no values; that is reported as added or removed values,
    # not as a changed first value, and doesn't fail with an IndexError.
    old = schema()
    new = copy.deepcopy(old)
    new["Enums"]["noun.platform"] = []

    forward = cmp.compare_schemas(old, new)
    backward = cmp.compare_schemas(new, old)

    assert forward["changed_first_values"] == []
    assert backward["changed_first_values"] == []
    assert forward["changed_enums"] == {"noun.platform": {"removed": ["Google Cloud", "LINUX"], "added": []}}
    assert backward["changed_enums"] == {"noun.platform": {"removed": [], "added": ["Google Cloud", "LINUX"]}}


def test_the_internal_noun_entry_is_not_a_first_part() -> None:
    """#146: "noun" holds the shared noun fields and is not a name SecOps accepts, so it isn't walked or listed."""
    old = schema()

    assert "noun" in old["TopLevelFields"]
    assert cmp._first_parts(old) == {"hostname", "namespace", "principal", "target", "metadata", "security_result"}
    assert cmp._first_level(old, "noun") is None
    assert cmp._first_level(old, "principal") is old["TopLevelFields"]["noun"]
    assert cmp._first_level(old, "metadata") is old["TopLevelFields"]["metadata"]
    assert cmp._first_level(old, "nosuchname") is None


def test_the_bundled_schema_compared_with_itself_reports_nothing() -> None:
    bundled = json.loads(BUNDLED.read_text(encoding="utf-8"))

    comparison = cmp.compare_schemas(bundled, copy.deepcopy(bundled))

    assert comparison["removed_fields"] == []
    assert comparison["added_fields"] == []
    assert comparison["changed_field_types"] == []
    assert not cmp.has_removals(comparison)


# Repeated fields (#75): fields that can hold several values.


def marked_schema() -> dict[str, Any]:
    """The small schema, recording some repeated fields the way the generator does."""
    marked = schema()
    marked["TopLevelFields"]["security_result"]["about"] = "@noun"
    marked["Subtypes"]["noun"] = {"hostname": "string", "ip": "string"}
    marked["RepeatedEventFields"] = ["security_result"]
    marked["RepeatedTopLevelFields"] = {"noun": ["process"]}
    marked["RepeatedFields"] = {"process": ["file"], "noun": ["ip"]}
    return marked


def test_reports_fields_that_start_and_stop_being_repeated() -> None:
    old = marked_schema()
    new = copy.deepcopy(old)
    new["RepeatedEventFields"] = ["metadata"]
    new["RepeatedTopLevelFields"] = {"noun": ["platform"], "metadata": ["product_name"]}
    new["RepeatedFields"] = {"process": ["file", "pid"]}

    forward = cmp.compare_schemas(old, new)
    backward = cmp.compare_schemas(new, old)

    # The noun fields are reported once, under the first noun; "@noun" below security_result is Subtypes["noun"].
    now = ["metadata", "metadata.product_name", "principal.platform", "principal.process.pid"]
    no_longer = ["principal.process", "security_result", "security_result.about.ip"]
    assert forward["changed_repeated"] == {"now_repeated": now, "no_longer_repeated": no_longer}
    assert backward["changed_repeated"] == {"now_repeated": no_longer, "no_longer_repeated": now}
    assert forward["records_repeated"] == {"old": True, "new": True}
    assert forward["removed_fields"] == forward["added_fields"] == forward["changed_field_types"] == []
    assert not cmp.has_removals(forward)


def test_a_field_only_one_schema_has_is_not_listed_as_repeated() -> None:
    old = marked_schema()
    new = copy.deepcopy(old)
    new["Subtypes"]["file"]["names"] = "string"
    new["RepeatedFields"]["file"] = ["names"]

    comparison = cmp.compare_schemas(old, new)

    assert comparison["added_fields"] == ["principal.process.file.names"]
    assert comparison["changed_repeated"] == {"now_repeated": [], "no_longer_repeated": []}


def test_a_schema_that_records_no_repeated_fields_counts_as_marking_none() -> None:
    new = marked_schema()
    old = copy.deepcopy(new)
    for key in ("RepeatedEventFields", "RepeatedTopLevelFields", "RepeatedFields"):
        del old[key]
    marked = ["principal.process", "principal.process.file", "security_result", "security_result.about.ip"]

    forward = cmp.compare_schemas(old, new)
    backward = cmp.compare_schemas(new, old)

    assert forward["records_repeated"] == {"old": False, "new": True}
    assert forward["changed_repeated"] == {"now_repeated": marked, "no_longer_repeated": []}
    assert backward["records_repeated"] == {"old": True, "new": False}
    assert backward["changed_repeated"] == {"now_repeated": [], "no_longer_repeated": marked}


def test_main_exits_0_when_only_repeated_fields_changed(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = marked_schema()
    new = copy.deepcopy(old)
    new["RepeatedEventFields"] = []
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    (tmp_path / "new.json").write_text(json.dumps(new), encoding="utf-8")

    status = cmp.main([str(tmp_path / "old.json"), str(tmp_path / "new.json")])

    assert status == 0
    report = json.loads(capsys.readouterr().out)
    assert report["changed_repeated"] == {"now_repeated": [], "no_longer_repeated": ["security_result"]}


# Map fields (#111): names with a key, such as additional.fields["key"].


def map_schema() -> dict[str, Any]:
    """The small schema with a Struct event field, a Struct field of a type and a Label field."""
    mapped = schema()
    mapped["Subtypes"]["label"] = {"key": "string", "value": "string"}
    mapped["Subtypes"]["tag"] = {"key": "string", "value": "string"}
    mapped["Subtypes"]["url"] = {"html_meta": "google.protobuf.struct"}
    mapped["TopLevelFields"]["extracted"] = {}
    mapped["TopLevelFields"]["noun"].update(labels="@label", url="url")
    return mapped


@pytest.mark.parametrize(
    ("before", "after", "removed", "added", "status"),
    [
        pytest.param(
            lambda s: None,
            lambda s: s["TopLevelFields"]["extracted"].update(foo="string"),
            ['extracted.fields["key"]'],
            ["extracted.foo"],
            1,
            id="event-field-gets-listed-fields",
        ),
        pytest.param(
            lambda s: None,
            lambda s: s["Subtypes"]["url"].update(html_meta="string"),
            ['principal.url.html_meta.fields["key"]'],
            [],
            1,
            id="struct-field-becomes-text",
        ),
        pytest.param(
            lambda s: None,
            lambda s: s["TopLevelFields"]["noun"].update(labels="@tag"),
            ['principal.labels["key"]'],
            [],
            1,
            id="label-field-gets-another-type-with-the-same-fields",
        ),
        pytest.param(
            lambda s: s["Subtypes"]["url"].update(html_meta="string"),
            lambda s: None,
            [],
            ['principal.url.html_meta.fields["key"]'],
            0,
            id="text-field-becomes-struct",
        ),
        pytest.param(
            lambda s: s["TopLevelFields"]["noun"].update(labels="label"),
            lambda s: None,
            [],
            [],
            0,
            id="the-two-spellings-of-the-label-type-are-one-type",
        ),
        pytest.param(
            lambda s: s["TopLevelFields"]["extracted"].update(fields="@label"),
            lambda s: s["TopLevelFields"]["extracted"].update(fields="string"),
            ["extracted.fields.key", "extracted.fields.value", 'extracted.fields["key"]'],
            [],
            1,
            id="a-field-named-fields-is-listed-once",
        ),
    ],
)
def test_main_lists_names_with_a_map_key_that_only_one_schema_accepts(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    before: Any,
    after: Any,
    removed: list[str],
    added: list[str],
    status: int,
) -> None:
    old = map_schema()
    before(old)
    new = map_schema()
    after(new)
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    (tmp_path / "new.json").write_text(json.dumps(new), encoding="utf-8")

    assert cmp.main([str(tmp_path / "old.json"), str(tmp_path / "new.json")]) == status

    report = json.loads(capsys.readouterr().out)
    assert report["removed_fields"] == removed
    assert report["added_fields"] == added
