"""Tests for the YARA-L meta: layout of #22: rule_name, severity, tactic, technique and false_positives.

Every test compares a whole output. The expected tactic IDs are written out here, not imported, so
the tests don't share a mistake with the table in the code.
"""

import dataclasses
import datetime
import re
import uuid
from typing import Any

import pytest

import sigma.backends.secops.secops as secops_backend_module
from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.postprocessing import ATTACK_TACTIC_IDS, YaraLPostprocessingTransformation
from sigma.rule import SigmaRelated, SigmaRelatedItem, SigmaRelatedType, SigmaRule, SigmaRuleTag
from tests.test_yara_l_meta import _OUTPUT, _convert, _expected, _meta_block, _parse, _rule_dict

# Sigma tags appendix slug -> MITRE ATT&CK enterprise tactic ID, from
# https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md and
# https://attack.mitre.org/tactics/enterprise/
TACTICS = [
    ("initial-access", "TA0001"),
    ("execution", "TA0002"),
    ("persistence", "TA0003"),
    ("privilege-escalation", "TA0004"),
    ("defense-evasion", "TA0005"),
    ("credential-access", "TA0006"),
    ("discovery", "TA0007"),
    ("lateral-movement", "TA0008"),
    ("collection", "TA0009"),
    ("exfiltration", "TA0010"),
    ("command-and-control", "TA0011"),
    ("impact", "TA0040"),
    ("reconnaissance", "TA0043"),
    ("resource-development", "TA0042"),
    ("stealth", "TA0005"),
    ("defense-impairment", "TA0112"),
]
ID = "id"  # a variable name keeps the type checker from rejecting a string assigned to a UUID field
TITLE = '    rule_name = "Hostile meta"'


def _tags_line(*tags: str) -> str:
    return f'    tags = "{", ".join(tags)}"'


def test_table_is_exactly_the_sixteen_entries():
    assert dict(TACTICS) == ATTACK_TACTIC_IDS
    assert len(TACTICS) == 16


@pytest.mark.parametrize(("slug", "tactic_id"), TACTICS)
def test_every_tactic_slug(slug, tactic_id):
    output = _convert(_parse(tags=[f"attack.{slug}"]))
    assert output == _expected("hostile_meta", [TITLE, _tags_line(f"attack.{slug}"), f'    tactic = "{tactic_id}"'])


@pytest.mark.parametrize(("slug", "tactic_id"), TACTICS)
def test_tactic_slug_spelled_with_underscores_and_capitals(slug, tactic_id):
    """The name is lower-cased and "_" becomes "-" before the lookup; the tags line keeps the spelling."""
    spelled = "attack." + slug.upper().replace("-", "_")
    output = _convert(_parse(tags=[spelled]))
    assert output == _expected("hostile_meta", [TITLE, _tags_line(spelled), f'    tactic = "{tactic_id}"'])


def test_several_tactics_are_in_tag_order():
    tags = ["attack.impact", "attack.execution", "attack.initial-access"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    tactic = "TA0040, TA0002, TA0001"']
    )


def test_repeated_tactics_are_written_once():
    """Different slugs for one ID (defense-evasion and stealth) and a repeated slug each count once."""
    tags = ["attack.stealth", "attack.execution", "attack.defense-evasion", "attack.Execution"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    tactic = "TA0005, TA0002"']
    )


def test_technique_and_sub_technique():
    tags = ["attack.execution", "attack.t1059", "attack.t1059.001"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    tactic = "TA0002"', '    technique = "T1059, T1059.001"']
    )


def test_technique_is_upper_cased_and_repeats_are_removed():
    tags = ["attack.T1059.001", "attack.t1059.001", "attack.t1003"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    technique = "T1059.001, T1003"']
    )


@pytest.mark.parametrize(
    "tag",
    [
        pytest.param("attack.g0001", id="group"),
        pytest.param("attack.s0139", id="software"),
        pytest.param("attack.ds0005", id="data-source"),
        pytest.param("attack.m1018", id="mitigation"),
        pytest.param("attack.a0001", id="asset"),
        pytest.param("attack.not-a-tactic", id="unknown-slug"),
        pytest.param("attack.t105", id="short-technique"),
        pytest.param("attack.t1059.01", id="short-sub-technique"),
        pytest.param("attack.t1059.0011", id="long-sub-technique"),
        pytest.param("attack.t1059_001", id="technique-with-underscore"),
        pytest.param("attack.t١٠٥٩", id="non-ascii-digits"),
        pytest.param("car.2013-05-004", id="car"),
        pytest.param("cve.2024-1234", id="cve"),
        pytest.param("detection.threat-hunting", id="detection"),
        pytest.param("x.execution", id="tactic-name-in-another-namespace"),
        pytest.param("x.t1059", id="technique-in-another-namespace"),
    ],
)
def test_other_tags_stay_only_in_tags(tag):
    assert _convert(_parse(tags=[tag])) == _expected("hostile_meta", [TITLE, _tags_line(tag)])


def test_rule_with_no_tactic_has_no_tactic_line():
    tags = ["attack.t1059"]
    assert _convert(_parse(tags=tags)) == _expected(
        "hostile_meta", [TITLE, _tags_line(*tags), '    technique = "T1059"']
    )


def test_rule_with_no_tags_has_neither_line():
    assert _convert(_parse()) == _expected("hostile_meta", [TITLE])


@pytest.mark.parametrize(
    ("level", "severity", "risk_score"),
    [
        ("informational", "Informational", 1),
        ("low", "Low", 20),
        ("medium", "Medium", 50),
        ("high", "High", 80),
        ("critical", "Critical", 90),
    ],
)
def test_each_level_is_capitalized(level, severity, risk_score):
    assert _convert(_parse(level=level)) == _expected(
        "hostile_meta", [TITLE, f'    severity = "{severity}"'], [f"    $risk_score = {risk_score}"]
    )


RELATED_A = "08fbc97d-0a2f-491c-ae21-8ffcfd3174e9"
RELATED_B = "929a690e-bef0-4204-a928-ef5e620d6fcc"

ALL_KEYS = [
    "rule_name",
    "id",
    "related",
    "name",
    "taxonomy",
    "status",
    "description",
    "license",
    "author",
    "reference",
    "date",
    "modified",
    "tags",
    "severity",
    "tactic",
    "technique",
    "fields",
    "false_positives",
    "scope",
]

ALL_FIELDS: dict[str, Any] = {
    "id": "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7",
    "related": [{"id": RELATED_A, "type": "derived"}],
    "name": "my_rule",
    "taxonomy": "custom",
    "status": "test",
    "description": "d",
    "license": "MIT",
    "author": "a",
    "references": ["https://r"],
    "date": "2024-01-02",
    "modified": "2024-02-03",
    "tags": ["attack.persistence", "attack.t1547.001"],
    "level": "medium",
    "fields": ["CommandLine"],
    "falsepositives": ["f"],
    "scope": ["server", "workstation"],
}


RISK_SCORE_MEDIUM = "    $risk_score = 50"
COMMAND_LINE_OUTCOME = "    $field_target_process_command_line = array_distinct($event1.target.process.command_line)"
IMAGE_OUTCOME = "    $field_target_process_file_full_path = array_distinct($event1.target.process.file.full_path)"


def test_full_key_order():
    """All 19 keys. The order is that of the Sigma specification's sections (rules specification v2.1.0), except that
    tags, severity, tactic and technique stay together, as they did before."""
    output = _convert(_parse(**ALL_FIELDS))
    assert output == _expected(
        "hostile_meta",
        [
            TITLE,
            '    id = "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7"',
            f'    related = "{RELATED_A} (derived)"',
            '    name = "my_rule"',
            '    taxonomy = "custom"',
            '    status = "test"',
            '    description = "d"',
            '    license = "MIT"',
            '    author = "a"',
            '    reference = "https://r"',
            '    date = "2024-01-02"',
            '    modified = "2024-02-03"',
            _tags_line("attack.persistence", "attack.t1547.001"),
            '    severity = "Medium"',
            '    tactic = "TA0003"',
            '    technique = "T1547.001"',
            '    fields = "$event1.target.process.command_line"',
            '    false_positives = "f"',
            '    scope = "server, workstation"',
        ],
        [RISK_SCORE_MEDIUM, COMMAND_LINE_OUTCOME],
    )


def test_every_key_is_written_once():
    """A meta key can't repeat. The keys read back from a rule that sets every field are the 19 keys, each once."""
    m = _OUTPUT.fullmatch(_convert(_parse(**ALL_FIELDS)))
    assert m is not None
    keys = [key for key, _ in _meta_block(m.group("meta"))]
    assert keys == ALL_KEYS
    assert len(set(keys)) == len(keys) == 19


def test_old_keys_are_not_written():
    """title and falsepositives are now rule_name and false_positives; the meta keys, read back by
    the tokenizer, are exactly the new ones."""
    output = _convert(_parse(falsepositives=["f"], level="low", tags=["attack.execution", "attack.t1059"]))
    m = _OUTPUT.fullmatch(output)
    assert m is not None, output
    keys = [key for key, _ in _meta_block(m.group("meta"))]
    assert keys == ["rule_name", "tags", "severity", "tactic", "technique", "false_positives"]


# Every field of SigmaRule: the meta key it is written under, or why it isn't written. A field a later pySigma adds
# is in neither table, so test_every_rule_field_is_accounted_for fails and someone decides what to do with it.
WRITTEN_UNDER_KEY = {
    "title": "rule_name",
    "id": "id",
    "related": "related",
    "name": "name",
    "taxonomy": "taxonomy",
    "status": "status",
    "description": "description",
    "license": "license",
    "references": "reference",
    "tags": "tags",
    "author": "author",
    "date": "date",
    "modified": "modified",
    "fields": "fields",
    "falsepositives": "false_positives",
    "level": "severity",
    "scope": "scope",
}
NOT_WRITTEN_BECAUSE = {
    "applied_processing_items": "pipeline bookkeeping, not rule metadata",
    "errors": "parse errors, not rule metadata",
    "source": "where the file came from; only used to name it in error messages",
    "custom_attributes": "unknown keys of the rule's YAML; writing them would let a rule choose meta keys",
    "policy": "the conversion policy, not rule metadata",
    "logsource": "not metadata; the log source becomes the event types (#114 covers how it is expressed)",
    "detection": "becomes the events: section",
}


def test_every_rule_field_is_accounted_for():
    names = {field.name for field in dataclasses.fields(SigmaRule) if not field.name.startswith("_")}
    assert names == set(WRITTEN_UNDER_KEY) | set(NOT_WRITTEN_BECAUSE)
    assert not set(WRITTEN_UNDER_KEY) & set(NOT_WRITTEN_BECAUSE)
    # The keys written are exactly the 19 keys, plus tactic and technique, which come from tags.
    assert sorted({*WRITTEN_UNDER_KEY.values(), "tactic", "technique"}) == sorted(ALL_KEYS)


# What each field of ALL_FIELDS gives when it is the only one set: the whole meta: lines.
LINES_WHEN_SET_ALONE: dict[str, list[str]] = {
    "id": ['    id = "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7"'],
    "related": [f'    related = "{RELATED_A} (derived)"'],
    "name": ['    name = "my_rule"'],
    "taxonomy": ['    taxonomy = "custom"'],
    "status": ['    status = "test"'],
    "description": ['    description = "d"'],
    "license": ['    license = "MIT"'],
    "author": ['    author = "a"'],
    "references": ['    reference = "https://r"'],
    "date": ['    date = "2024-01-02"'],
    "modified": ['    modified = "2024-02-03"'],
    "tags": [
        _tags_line("attack.persistence", "attack.t1547.001"),
        '    tactic = "TA0003"',
        '    technique = "T1547.001"',
    ],
    "level": ['    severity = "Medium"'],
    "fields": ['    fields = "$event1.target.process.command_line"'],
    "falsepositives": ['    false_positives = "f"'],
    "scope": ['    scope = "server, workstation"'],
}
# The outcome: lines (#116) of the fields of ALL_FIELDS that give any, when set alone.
OUTCOME_WHEN_SET_ALONE: dict[str, list[str]] = {
    "level": [RISK_SCORE_MEDIUM],
    "fields": [COMMAND_LINE_OUTCOME],
}


def test_every_field_written_appears_under_its_key():
    """The table above is true: each field, set alone, gives exactly the lines of the key named for it."""
    for field_name in WRITTEN_UNDER_KEY:
        if field_name == "title":
            continue
        output = _convert(_parse(**{field_name: ALL_FIELDS[field_name]}))
        assert output == _expected(
            "hostile_meta", [TITLE, *LINES_WHEN_SET_ALONE[field_name]], OUTCOME_WHEN_SET_ALONE.get(field_name, [])
        ), field_name
    assert set(LINES_WHEN_SET_ALONE) == set(WRITTEN_UNDER_KEY) - {"title"}


@pytest.mark.parametrize(
    ("field", "value", "meta_lines", "outcome_lines"),
    [
        pytest.param("name", "my_rule", ['    name = "my_rule"'], [], id="name"),
        pytest.param("taxonomy", "custom", ['    taxonomy = "custom"'], [], id="taxonomy-custom"),
        pytest.param("taxonomy", "sigma", [], [], id="taxonomy-default-left-out"),
        pytest.param("status", "stable", ['    status = "stable"'], [], id="status-stable"),
        pytest.param("status", "experimental", ['    status = "experimental"'], [], id="status-experimental"),
        pytest.param("license", "MIT", ['    license = "MIT"'], [], id="license"),
        pytest.param("modified", "2024/1/2", ['    modified = "2024-01-02"'], [], id="modified-from-slashes"),
        pytest.param("modified", "2024-02-03", ['    modified = "2024-02-03"'], [], id="modified"),
        pytest.param(
            "fields",
            ["Image"],
            ['    fields = "$event1.target.process.file.full_path"'],
            [IMAGE_OUTCOME],
            id="fields-one",
        ),
        pytest.param(
            "fields",
            ["Image", "CommandLine"],
            ['    fields = "$event1.target.process.file.full_path, $event1.target.process.command_line"'],
            [IMAGE_OUTCOME, COMMAND_LINE_OUTCOME],
            id="fields-several",
        ),
        pytest.param("scope", ["server"], ['    scope = "server"'], [], id="scope-one"),
        pytest.param("scope", ["a", "b"], ['    scope = "a, b"'], [], id="scope-several"),
        pytest.param("fields", [], [], [], id="fields-empty"),
        pytest.param("scope", [], [], [], id="scope-empty"),
    ],
)
def test_each_new_key_written_and_left_out(field, value, meta_lines, outcome_lines):
    assert _convert(_parse(**{field: value})) == _expected("hostile_meta", [TITLE, *meta_lines], outcome_lines)


def test_new_keys_are_left_out_when_the_rule_has_no_value():
    assert _convert(_parse()) == _expected("hostile_meta", [TITLE])


@pytest.mark.parametrize(
    ("related", "written"),
    [
        pytest.param([{"id": RELATED_A, "type": "derived"}], f"{RELATED_A} (derived)", id="one-pair"),
        pytest.param(
            [{"id": RELATED_A, "type": "derived"}, {"id": RELATED_B, "type": "obsolete"}],
            f"{RELATED_A} (derived), {RELATED_B} (obsolete)",
            id="several-pairs",
        ),
        pytest.param([{"id": RELATED_A, "type": "Correlation"}], f"{RELATED_A} (correlation)", id="correlation"),
    ],
)
def test_related_is_written_as_id_and_type_pairs(related, written):
    assert _convert(_parse(related=related)) == _expected("hostile_meta", [TITLE, f'    related = "{written}"'])


def test_empty_related_list_is_left_out():
    assert _convert(_parse(related=[])) == _expected("hostile_meta", [TITLE])


@pytest.mark.parametrize(
    ("raw", "written"),
    [
        pytest.param("TEST", "test", id="upper-case"),
        pytest.param("bogus", "bogus", id="unknown-text"),
    ],
)
def test_status_text_kept_by_collect_errors_is_written_in_lower_case(raw, written):
    collection = _parse(collect_errors=True, status=raw)
    assert _convert(collection) == _expected("hostile_meta", [TITLE, f'    status = "{written}"'])


def test_modified_date_and_date_time_are_written_like_date():
    collection = _parse(date="2024-01-02")
    collection.rules[0].modified = datetime.date(2024, 2, 3)
    assert _convert(collection) == _expected(
        "hostile_meta", [TITLE, '    date = "2024-01-02"', '    modified = "2024-02-03"']
    )
    collection = _parse()
    collection.rules[0].modified = datetime.datetime(2024, 2, 3, 4, 5, 6)
    assert _convert(collection) == _expected("hostile_meta", [TITLE, '    modified = "2024-02-03 04:05:06"'])


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        pytest.param({"license": 5}, "Rule field 'license' must be a string, not int", id="license-number"),
        pytest.param({"taxonomy": 5}, "Rule field 'taxonomy' must be a string, not int", id="taxonomy-number"),
        pytest.param({"status": ["a"]}, "Rule field 'status' must be a status or a string, not list", id="status-list"),
        pytest.param(
            {"status": False}, "Rule field 'status' must be a status or a string, not bool", id="status-false"
        ),
        pytest.param({"status": 0}, "Rule field 'status' must be a status or a string, not int", id="status-zero"),
        pytest.param({"status": []}, "Rule field 'status' must be a status or a string, not list", id="status-empty"),
        pytest.param({"scope": "x"}, "Rule field 'scope' must be a list, not str", id="scope-string"),
        pytest.param(
            {"related": "x"},
            "Rule field 'related' must be parsed related rules (a SigmaRelated), not str",
            id="related-string",
        ),
        pytest.param(
            {"related": [{"id": "nope", "type": "derived"}]},
            "Rule field 'related' must be parsed related rules (a SigmaRelated), not list",
            id="related-list",
        ),
    ],
)
def test_wrong_type_kept_by_collect_errors_is_rejected(fields, message, tmp_path):
    """pySigma keeps a value of the wrong type when a rule is parsed with collect_errors=True. Each new key writes
    only the types it can write, and names the field in the error."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_dicts([_rule_dict(**fields)], collect_errors=True, source=source)
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)
    assert excinfo.value.source == source


@pytest.mark.parametrize(
    ("attribute", "value", "message"),
    [
        pytest.param("modified", 5, "Rule field 'modified' must be a date or a string, not int", id="modified-number"),
        pytest.param("status", 5, "Rule field 'status' must be a status or a string, not int", id="status-number"),
        pytest.param("scope", {"a"}, "Rule field 'scope' must be a list, not set", id="scope-set"),
        pytest.param("license", b"MIT", "Rule field 'license' must be a string, not bytes", id="license-bytes"),
        pytest.param(
            "related",
            ["x"],
            "Rule field 'related' must be parsed related rules (a SigmaRelated), not list",
            id="related-raw-list",
        ),
        pytest.param(
            "related",
            SigmaRelated(related=["x"]),  # type: ignore[list-item]  # a wrong item, as a caller could assign
            "Rule field 'related' has an item that is a str, not a related rule",
            id="related-item-string",
        ),
    ],
)
def test_wrong_type_assigned_after_parsing_is_rejected(attribute, value, message):
    collection = _parse()
    setattr(collection.rules[0], attribute, value)
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)


@pytest.mark.parametrize("attribute", ["related", "name", "taxonomy", "status", "license", "modified", "scope"])
def test_new_key_set_to_none_is_left_out(attribute):
    kept = {"name": "my_rule", "status": "test", "license": "MIT", "modified": "2024-02-03"}
    collection = _parse(**{k: ALL_FIELDS[k] for k in kept})
    setattr(collection.rules[0], attribute, None)
    expected_lines = [f'    {key} = "{value}"' for key, value in kept.items() if key != attribute]
    assert _convert(collection) == _expected("hostile_meta", [TITLE, *expected_lines])


FIELDS_PROBLEMS = [
    pytest.param("Image", "Rule field 'fields' must be a list, not str", id="string"),
    pytest.param({"Image", "User"}, "Rule field 'fields' must be a list, not set", id="set"),
    pytest.param(5, "Rule field 'fields' must be a list, not int", id="number"),
    pytest.param(
        ["Image", 5],
        "Rule field 'fields' must be a list of strings, but has an item that is a int",
        id="number-item",
    ),
    pytest.param(
        [["Image"]],
        "Rule field 'fields' must be a list of strings, but has an item that is a list",
        id="list-item",
    ),
]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(("value", "message"), FIELDS_PROBLEMS)
def test_fields_assigned_after_parsing_is_rejected_before_the_pipeline(value, message, output_format, tmp_path):
    """pySigma's field mapping rebuilds rule.fields by iterating it, before postprocessing, so the backend checks
    the value first. Without that check a string became one UDM name per character."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_dicts([_rule_dict()], source=source)
    collection.rules[0].fields = value  # type: ignore[assignment]  # a wrong value, as a caller could assign
    with pytest.raises(SigmaTransformationError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert(collection, output_format)
    assert excinfo.value.args == (message,)
    assert excinfo.value.source == source

    collection = SigmaCollection.from_dicts([_rule_dict()], source=source)
    collection.rules[0].fields = value  # type: ignore[assignment]  # a wrong value, as a caller could assign
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(collection, output_format) == []
    assert len(backend.errors) == 1
    rule, error = backend.errors[0]
    assert rule is collection.rules[0]
    assert type(error) is SigmaTransformationError
    assert error.args == (message,)
    assert error.source == source


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_fields_string_kept_by_collect_errors_is_rejected(output_format, tmp_path):
    """The case from the review: `fields: Image` under collect_errors=True became `$event1.I, $event1.m, ...`."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    for backend_collects in (False, True):
        collection = SigmaCollection.from_dicts([_rule_dict(fields="Image")], collect_errors=True, source=source)
        backend = SecOpsBackend(secops_udm_pipeline())
        backend.collect_errors = backend_collects
        message = "Rule field 'fields' must be a list, not str"
        if backend_collects:
            assert backend.convert(collection, output_format) == []
            assert [(type(e), e.args) for _, e in backend.errors] == [(SigmaTransformationError, (message,))]
        else:
            with pytest.raises(SigmaTransformationError) as excinfo:
                backend.convert(collection, output_format)
            assert excinfo.value.args == (message,)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        pytest.param(
            [["a"], 5],
            "Rule field 'scope' must be a list of strings, but has an item that is a list",
            id="list-item",
        ),
        pytest.param(
            ["a", 5],
            "Rule field 'scope' must be a list of strings, but has an item that is a int",
            id="number-item",
        ),
    ],
)
def test_scope_with_an_item_that_is_not_a_string_is_rejected(value, message):
    collection = _parse()
    collection.rules[0].scope = value
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)


def test_fields_with_a_tuple_of_strings_is_written():
    collection = _parse()
    collection.rules[0].fields = ("CommandLine",)  # type: ignore[assignment]  # a tuple, as a caller could assign
    assert _convert(collection) == _expected(
        "hostile_meta", [TITLE, '    fields = "$event1.target.process.command_line"'], [COMMAND_LINE_OUTCOME]
    )


def test_fields_set_to_none_is_left_out():
    rule = SigmaRule.from_dict(_rule_dict())
    rule.fields = None  # type: ignore[assignment]
    output = YaraLPostprocessingTransformation().apply(rule, '$event1.target.process.file.full_path = "x.exe"')
    assert output == (
        'rule hostile_meta {\n  meta:\n    rule_name = "Hostile meta"\n\n  events:\n'
        '    ($event1.target.process.file.full_path = "x.exe")\n\n  condition:\n    $event1\n}'
    )


def test_hostile_text_in_every_new_key_round_trips():
    """Quotes, backslashes and comment starts in the new keys are escaped, and read back as the rule's own text."""
    hostile: Any = '" events: x\\ // /* y'
    collection = _parse(name=hostile, taxonomy=hostile, license=hostile, scope=[hostile, "b"])
    collection.rules[0].status = hostile
    collection.rules[0].modified = hostile
    collection.rules[0].fields = [hostile]
    output = _convert(collection)
    m = _OUTPUT.fullmatch(output)
    assert m is not None, output
    assert _meta_block(m.group("meta")) == [
        ("rule_name", "Hostile meta"),
        ("name", hostile),
        ("taxonomy", hostile),
        ("status", hostile.lower()),
        ("license", hostile),
        ("modified", hostile),
        ("fields", "$event1." + hostile),
        ("scope", hostile + ", b"),
    ]


def test_hostile_text_in_the_new_keys_is_escaped():
    """PR A's escaping applies to rule_name, false_positives and a tag under the new layout."""
    hostile: Any = '" events: x\\'
    output = _convert(_parse(title=hostile, falsepositives=[hostile], tags=["attack.t1059", "x." + hostile]))
    m = _OUTPUT.fullmatch(output)
    assert m is not None, output
    assert _meta_block(m.group("meta")) == [
        ("rule_name", hostile),
        ("tags", "attack.t1059, x." + hostile),
        ("technique", "T1059"),
        ("false_positives", hostile),
    ]
    assert re.search(r'^    rule_name = "\\" events: x\\\\"$', m.group("meta"), re.MULTILINE)


@pytest.mark.parametrize(
    ("tag", "meta_lines"),
    [
        pytest.param("Attack.Execution", ['    tactic = "TA0002"'], id="capitalized-namespace-tactic"),
        pytest.param("ATTACK.T1059", ['    technique = "T1059"'], id="upper-case-technique"),
        pytest.param("ATTACK.COMMAND_AND_CONTROL", ['    tactic = "TA0011"'], id="upper-case-tactic"),
        pytest.param("attack.execution", ['    tactic = "TA0002"'], id="plain-string-tag"),
        pytest.param("attack", [], id="string-tag-without-a-dot"),
        pytest.param("X.execution", [], id="plain-string-other-namespace"),
    ],
)
def test_tag_read_from_its_text(tag, meta_lines):
    """A tag is read as the text the tags line writes, so a plain string assigned after parsing counts, and the
    attack namespace may be in any case."""
    collection = _parse()
    collection.rules[0].tags = [tag]
    assert _convert(collection) == _expected("hostile_meta", [TITLE, _tags_line(tag), *meta_lines])


@pytest.mark.parametrize(
    ("name", "type_name"),
    [pytest.param(5, "int", id="int-name"), pytest.param(None, "NoneType", id="none-name")],
)
def test_tag_with_a_non_string_name_is_rejected(name, type_name):
    """A name that isn't text used to be written in tags as str() of the tag (#141); it is rejected now."""
    collection = _parse()
    collection.rules[0].tags = [SigmaRuleTag("attack", name), SigmaRuleTag("attack", "execution")]
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (
        f"Rule field 'tags' must be a list of tags or strings, but has a tag whose name is a {type_name}",
    )


def test_very_many_distinct_techniques_are_each_written_once(monkeypatch: pytest.MonkeyPatch):
    """200,000 distinct techniques, each also repeated once: the output has each exactly once, in tag order.
    The de-duplication uses sets, so the time grows in proportion to the tag count, not its square; with
    a list check, this many tags take minutes. The rule is longer than SecOps accepts, so the backend's length
    check is lifted for this test (tests/test_yara_l_rule_length.py covers it)."""
    monkeypatch.setattr(secops_backend_module, "MAX_RULE_CHARACTERS", 10**9)
    count = 200_000
    ids = [f"t{i // 1000:04d}.{i % 1000:03d}" for i in range(count)]
    collection = _parse()
    collection.rules[0].tags = [SigmaRuleTag("attack", i) for i in ids + ids]
    expected_technique = ", ".join(i.upper() for i in ids)
    assert _convert(collection) == _expected(
        "hostile_meta",
        [TITLE, _tags_line(*[f"attack.{i}" for i in ids + ids]), f'    technique = "{expected_technique}"'],
    )


# Values of a type no text key can write, with the type name the error reports. Each is kept as given by pySigma
# when a rule is parsed with collect_errors=True. The falsy ones (0, False, [] and {}) once left the line out
# without an error (#141).
WRONG_TYPES = [
    pytest.param(0, "int", id="zero"),
    pytest.param(False, "bool", id="false"),
    pytest.param(5, "int", id="int"),
    pytest.param(1.5, "float", id="float"),
    pytest.param([], "list", id="empty-list"),
    pytest.param(["a", "b"], "list", id="list"),
    pytest.param({"a": "b"}, "dict", id="dict"),
    pytest.param({}, "dict", id="empty-dict"),
    pytest.param(datetime.date(2024, 1, 2), "date", id="date"),
]


@pytest.mark.parametrize(("value", "type_name"), WRONG_TYPES)
@pytest.mark.parametrize(
    ("field", "noun"),
    [("description", "a string"), ("author", "a string"), ("level", "a level or a string")],
)
def test_wrong_type_kept_by_collect_errors_in_text_key_is_rejected(field, noun, value, type_name, tmp_path):
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_dicts([_rule_dict(**{field: value})], collect_errors=True, source=source)
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (f"Rule field {field!r} must be {noun}, not {type_name}",)
    assert excinfo.value.source == source


@pytest.mark.parametrize(
    ("attribute", "value", "message"),
    [
        pytest.param("name", 5, "Rule field 'name' must be a string, not int", id="name-number"),
        pytest.param("id", 5, "Rule field 'id' must be a UUID or a string, not int", id="id-number"),
        pytest.param("id", 0, "Rule field 'id' must be a UUID or a string, not int", id="id-zero"),
        pytest.param("id", b"x", "Rule field 'id' must be a UUID or a string, not bytes", id="id-bytes"),
        pytest.param("id", ["x"], "Rule field 'id' must be a UUID or a string, not list", id="id-list"),
        pytest.param("date", 5, "Rule field 'date' must be a date or a string, not int", id="date-number"),
        pytest.param("date", 0, "Rule field 'date' must be a date or a string, not int", id="date-zero"),
        pytest.param("date", [], "Rule field 'date' must be a date or a string, not list", id="date-empty-list"),
        pytest.param("level", 5, "Rule field 'level' must be a level or a string, not int", id="level-number"),
        pytest.param(
            "description", b"x", "Rule field 'description' must be a string, not bytes", id="description-bytes"
        ),
    ],
)
def test_wrong_type_assigned_after_parsing_in_other_keys_is_rejected(attribute, value, message):
    collection = _parse()
    setattr(collection.rules[0], attribute, value)
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)


def test_date_as_a_datetime_is_written_with_its_time():
    collection = _parse()
    collection.rules[0].date = datetime.datetime(2024, 2, 3, 4, 5, 6)
    assert _convert(collection) == _expected("hostile_meta", [TITLE, '    date = "2024-02-03 04:05:06"'])


def test_id_assigned_as_text_is_written_and_an_empty_one_is_left_out():
    """pySigma 2.4.1 and later set an id that isn't a UUID to None while parsing, so text can reach the writer
    only when a caller assigns it to the rule."""
    collection = _parse()
    setattr(collection.rules[0], ID, "not-a-uuid")
    assert _convert(collection) == _expected("hostile_meta", [TITLE, '    id = "not-a-uuid"'])
    collection = _parse()
    setattr(collection.rules[0], ID, "")
    assert _convert(collection) == _expected("hostile_meta", [TITLE])


@pytest.mark.parametrize("bad_id", ["not-a-uuid", ""])
def test_id_that_is_not_a_uuid_in_a_parsed_rule_is_left_out(bad_id):
    """pySigma 2.4.1 and later (`from_dict_common_params` in sigma/rule/base.py) set the id to None."""
    collection = _parse(collect_errors=True, id=bad_id)
    assert collection.rules[0].id is None
    assert _convert(collection) == _expected("hostile_meta", [TITLE])


def test_unknown_level_text_is_written_capitalized():
    collection = _parse(collect_errors=True, level="bogus")
    assert _convert(collection) == _expected("hostile_meta", [TITLE, '    severity = "Bogus"'])


@pytest.mark.parametrize(
    ("field", "item", "type_name"),
    [
        pytest.param("references", ["a"], "list", id="references-list"),
        pytest.param("references", {"a": "b"}, "dict", id="references-dict"),
        pytest.param("references", True, "bool", id="references-bool"),
        pytest.param("falsepositives", ["a"], "list", id="falsepositives-list"),
        pytest.param("falsepositives", {"a": "b"}, "dict", id="falsepositives-dict"),
        pytest.param("falsepositives", True, "bool", id="falsepositives-bool"),
    ],
)
def test_list_item_that_is_not_text_or_a_number_is_rejected(field, item, type_name):
    collection = _parse(collect_errors=True, **{field: ["ok", item]})
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (
        f"Rule field {field!r} must be a list of strings or numbers, but has an item that is a {type_name}",
    )


def test_yaml_yes_in_references_is_rejected_as_a_bool():
    """YAML reads an unquoted `yes` as true, and a bool is an int in Python."""
    collection = SigmaCollection.from_yaml(
        "title: t\nreferences:\n  - yes\nlogsource: {category: process_creation, product: windows}\n"
        "detection: {sel: {Image: x.exe}, condition: sel}\n",
        collect_errors=True,
    )
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (
        "Rule field 'references' must be a list of strings or numbers, but has an item that is a bool",
    )


def test_tags_item_that_is_not_a_tag_or_text_is_rejected():
    collection = _parse(tags=["attack.execution"])
    collection.rules[0].tags = [SigmaRuleTag("attack", "execution"), 5]  # type: ignore[list-item]
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == ("Rule field 'tags' must be a list of tags or strings, but has an item that is a int",)


def test_tags_that_are_tags_or_text_are_written():
    collection = _parse(tags=["attack.execution"])
    mixed: list[Any] = [SigmaRuleTag("attack", "execution"), "other"]
    collection.rules[0].tags = mixed
    assert _convert(collection) == _expected(
        "hostile_meta", [TITLE, '    tags = "attack.execution, other"', '    tactic = "TA0002"']
    )


@pytest.mark.parametrize(
    ("attribute", "value", "message"),
    [
        pytest.param("id", 5, "Rule field 'id' must be a UUID or a string, not int", id="id"),
        pytest.param("date", 5, "Rule field 'date' must be a date or a string, not int", id="date"),
        pytest.param("level", 5, "Rule field 'level' must be a level or a string, not int", id="level"),
        pytest.param("description", [], "Rule field 'description' must be a string, not list", id="description"),
        pytest.param("author", 0, "Rule field 'author' must be a string, not int", id="author"),
        pytest.param(
            "references",
            [["a"]],
            "Rule field 'references' must be a list of strings or numbers, but has an item that is a list",
            id="references",
        ),
        pytest.param(
            "tags",
            [5],
            "Rule field 'tags' must be a list of tags or strings, but has an item that is a int",
            id="tags",
        ),
        pytest.param(
            "fields",
            [5],
            "Rule field 'fields' must be a list of strings, but has an item that is a int",
            id="fields",
        ),
    ],
)
def test_wrong_meta_type_is_collected_by_the_backend(attribute, value, message, tmp_path):
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_dicts([_rule_dict()], source=source)
    setattr(collection.rules[0], attribute, value)
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(collection, output_format="yara_l") == []
    assert len(backend.errors) == 1
    rule, error = backend.errors[0]
    assert rule is collection.rules[0]
    assert type(error) is SigmaTransformationError
    assert error.args == (message,)
    assert error.source == source


@pytest.mark.parametrize(
    ("value", "type_name"),
    [(5, "int"), (0, "int"), (None, "NoneType"), (["a"], "list"), (b"x", "bytes"), (datetime.date(2024, 1, 2), "date")],
)
def test_meta_line_writes_only_text(value, type_name, tmp_path):
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    with pytest.raises(SigmaTransformationError) as excinfo:
        YaraLPostprocessingTransformation._meta_line("author", value, source)
    assert excinfo.value.args == (f"Meta value for 'author' must be a string, not {type_name}",)
    assert excinfo.value.source == source
    assert YaraLPostprocessingTransformation._meta_line("author", "a", source) == '    author = "a"'


@pytest.mark.parametrize(
    ("tag", "message"),
    [
        pytest.param(
            SigmaRuleTag(["a"], {"b": 1}),  # type: ignore[arg-type]
            "Rule field 'tags' must be a list of tags or strings, but has a tag whose namespace is a list",
            id="namespace-list",
        ),
        pytest.param(
            SigmaRuleTag("attack", 5),  # type: ignore[arg-type]
            "Rule field 'tags' must be a list of tags or strings, but has a tag whose name is a int",
            id="name-int",
        ),
    ],
)
def test_tag_with_a_part_that_is_not_text_is_rejected(tag, message):
    collection = _parse()
    mixed: list[Any] = [tag]
    collection.rules[0].tags = mixed
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)


@pytest.mark.parametrize(
    ("item", "message"),
    [
        pytest.param(
            SigmaRelatedItem(["a"], {"b": 1}),  # type: ignore[arg-type]
            "Rule field 'related' must have items whose id is a UUID, but has one that is a list",
            id="id-list",
        ),
        pytest.param(
            SigmaRelatedItem(uuid.UUID(int=1), "derived"),  # type: ignore[arg-type]
            "Rule field 'related' must have items whose type is a related type, but has one that is a str",
            id="type-str",
        ),
        pytest.param(
            SigmaRelatedItem("abc", SigmaRelatedType.DERIVED),  # type: ignore[arg-type]
            "Rule field 'related' must have items whose id is a UUID, but has one that is a str",
            id="id-str",
        ),
    ],
)
def test_related_item_with_a_part_of_the_wrong_type_is_rejected(item, message):
    collection = _parse()
    collection.rules[0].related = SigmaRelated(related=[item])
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)


def test_related_with_a_bad_id_or_type_kept_by_collect_errors_is_rejected():
    collection = _parse(collect_errors=True, related=[{"id": "nope", "type": "bogus"}])
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == ("Rule field 'related' must be parsed related rules (a SigmaRelated), not list",)
