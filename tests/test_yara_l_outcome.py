"""The YARA-L outcome: section of a single-event rule (#116): $risk_score from the rule's level, and one variable for
each field the rule lists under fields:.

Every rule test compares the whole output. The expected scores and variable names are written out here, not taken
from the code, so the tests don't share a mistake with it. The outcome page these rest on is
https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax.
"""

import copy
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import postprocessing
from sigma.pipelines.secops.field_types import udm_field_type
from sigma.pipelines.secops.yara_l_sections import (
    MAX_OUTCOME_VARIABLES,
    MAX_VARIABLE_NAME_LENGTH,
    RISK_SCORES,
    event_field,
    field_values_line,
    field_variable_fits,
    risk_score_line,
    variable_name,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaLevel
from tests.test_yara_l_meta import _convert, _expected, _parse

TITLE = '    rule_name = "Hostile meta"'


def _fields_line(*names: str) -> str:
    """The meta "fields" line: each name with $event1. in front, joined with ", "."""
    return '    fields = "' + ", ".join(f"$event1.{name}" for name in names) + '"'


def _values(variable: str, field: str) -> str:
    """One field's outcome line, written out from its variable name and UDM field."""
    return f"    ${variable} = array_distinct($event1.{field})"


# Levels


@pytest.mark.parametrize(
    ("level", "severity", "score"),
    [
        ("critical", "Critical", 90),
        ("high", "High", 80),
        ("medium", "Medium", 50),
        ("low", "Low", 20),
        ("informational", "Informational", 1),
    ],
)
def test_each_level_gives_its_risk_score(level: str, severity: str, score: int):
    assert _convert(_parse(level=level)) == _expected(
        "hostile_meta", [TITLE, f'    severity = "{severity}"'], [f"    $risk_score = {score}"]
    )


def test_expected_text_for_a_level_is_this_literal():
    """The helper the level test uses, checked against the whole literal output once."""
    assert _convert(_parse(level="high")) == (
        "rule hostile_meta {\n"
        "  meta:\n"
        '    rule_name = "Hostile meta"\n'
        '    severity = "High"\n'
        "\n"
        "  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.target.process.file.full_path = "x.exe" nocase\n'
        "\n"
        "  outcome:\n"
        "    $risk_score = 80\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


def test_a_rule_with_no_level_or_fields_has_no_outcome_section():
    assert _convert(_parse()) == (
        "rule hostile_meta {\n"
        "  meta:\n"
        '    rule_name = "Hostile meta"\n'
        "\n"
        "  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.target.process.file.full_path = "x.exe" nocase\n'
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


def test_a_level_kept_as_text_gives_no_risk_score():
    """With collect_errors=True pySigma keeps a level it doesn't know as text (#141). It is still written to the meta
    severity line, but no score is guessed for it."""
    assert _convert(_parse(collect_errors=True, level="urgent")) == _expected(
        "hostile_meta", [TITLE, '    severity = "Urgent"']
    )


def test_a_level_name_assigned_as_text_gives_no_risk_score():
    """Only a SigmaLevel member gets a score: the text "high", assigned to a parsed rule, gets none."""
    collection = _parse()
    collection.rules[0].level = "high"  # type: ignore[assignment]  # text, as a caller could assign
    assert _convert(collection) == _expected("hostile_meta", [TITLE, '    severity = "High"'])


def test_the_risk_score_table_has_exactly_the_five_levels():
    assert dict(RISK_SCORES) == {
        SigmaLevel.CRITICAL: 90,
        SigmaLevel.HIGH: 80,
        SigmaLevel.MEDIUM: 50,
        SigmaLevel.LOW: 20,
        SigmaLevel.INFORMATIONAL: 1,
    }
    assert set(RISK_SCORES) == set(SigmaLevel)


@pytest.mark.parametrize("level", ["high", 80, None, True])
def test_risk_score_line_takes_only_a_sigma_level(level: object):
    with pytest.raises(SigmaTransformationError) as excinfo:
        risk_score_line(level)  # pyright: ignore[reportArgumentType]  # the wrong types are the point of the test
    assert str(excinfo.value) == f"A YARA-L risk score is written only for a Sigma level, not {level!r}"


# Fields


def test_mapped_fields_are_written_in_rule_order():
    """CommandLine and Image map to string fields, IntegrityLevel to a number field."""
    output = _convert(_parse(fields=["CommandLine", "IntegrityLevel", "Image"]))
    assert output == _expected(
        "hostile_meta",
        [
            TITLE,
            _fields_line(
                "target.process.command_line", "target.process.integrity_level_rid", "target.process.file.full_path"
            ),
        ],
        [
            _values("field_target_process_command_line", "target.process.command_line"),
            _values("field_target_process_integrity_level_rid", "target.process.integrity_level_rid"),
            _values("field_target_process_file_full_path", "target.process.file.full_path"),
        ],
    )


def test_risk_score_comes_before_the_fields():
    output = _convert(_parse(level="low", fields=["CommandLine"]))
    assert output == _expected(
        "hostile_meta",
        [TITLE, '    severity = "Low"', _fields_line("target.process.command_line")],
        ["    $risk_score = 20", _values("field_target_process_command_line", "target.process.command_line")],
    )


@pytest.mark.parametrize(
    ("field", "why"),
    [
        ("NoSuchField", "has no mapping and isn't a UDM field"),
        ("Hashes", "maps to the grouped name hash"),
        ("hostname", "is a grouped name"),
        ("network.is_proxy", "is a bool field"),
        ("metadata.event_timestamp", "is a timestamp"),
        ("principal", "is a message, not a value"),
        ("principal.process", "is a message, not a value"),
        ("Principal.Hostname", "differs in case from a UDM field"),
        ("principal.hostname.x", "goes past the end of a UDM field"),
    ],
)
def test_a_field_that_cant_be_an_outcome_variable_stays_only_in_meta(field: str, why: str):
    mapped = "hash" if field == "Hashes" else field
    output = _convert(_parse(fields=[field, "CommandLine"]))
    assert output == _expected(
        "hostile_meta",
        [TITLE, _fields_line(mapped, "target.process.command_line")],
        [_values("field_target_process_command_line", "target.process.command_line")],
    ), why


def test_only_fields_that_cant_be_variables_give_no_outcome_section():
    output = _convert(_parse(fields=["NoSuchField", "network.is_proxy"]))
    assert output == _expected("hostile_meta", [TITLE, _fields_line("NoSuchField", "network.is_proxy")])


def test_enum_fields_are_written_and_bool_fields_are_not():
    """A tenant check (#55) compiled array_distinct on the enum field network.ip_protocol, and rejected it on the
    bool field network.is_proxy."""
    output = _convert(_parse(fields=["network.ip_protocol", "network.is_proxy", "metadata.event_type"]))
    assert output == _expected(
        "hostile_meta",
        [TITLE, _fields_line("network.ip_protocol", "network.is_proxy", "metadata.event_type")],
        [
            _values("field_network_ip_protocol", "network.ip_protocol"),
            _values("field_metadata_event_type", "metadata.event_type"),
        ],
    )


# The UDM schema nests a process inside itself (parent_process), so a valid field name can be any length. The variable
# name is "field_" plus the field name with "." written as "_".
FITS = "principal.process.parent_process.command_line"
TOO_LONG = "principal.process.parent_process.parent_process.command_line"


def test_a_field_whose_variable_name_would_be_too_long_stays_only_in_meta():
    assert len("field_" + FITS) == 51
    assert len("field_" + TOO_LONG) == 66
    long_400 = "principal.process" + ".parent_process" * 400 + ".command_line"
    output = _convert(_parse(level="low", fields=[TOO_LONG, long_400, FITS]))
    assert output == _expected(
        "hostile_meta",
        [TITLE, '    severity = "Low"', _fields_line(TOO_LONG, long_400, FITS)],
        [
            "    $risk_score = 20",
            "    $field_principal_process_parent_process_command_line = "
            "array_distinct($event1.principal.process.parent_process.command_line)",
        ],
    )


def test_a_field_whose_suffixed_name_would_be_too_long_stays_only_in_meta(monkeypatch: pytest.MonkeyPatch):
    """Two fields whose names differ only in "." against "_" give the same 64-character variable name, so the second
    would need "_2" and 66 characters. It is left out, not an error. No two fields in the bundled schema give the same
    name (test_no_two_writable_schema_fields_share_a_variable_name), so the schema is patched to have two."""
    a, b = "a" * 24, "b" * 24
    schema = copy.deepcopy(postprocessing._UDM_SCHEMA)
    schema["TopLevelFields"]["metadata"][a] = {b: "string"}
    schema["TopLevelFields"]["metadata"][f"{a}_{b}"] = "string"
    monkeypatch.setattr(postprocessing, "_UDM_SCHEMA", schema)
    dotted, joined = f"metadata.{a}.{b}", f"metadata.{a}_{b}"
    assert len(f"field_metadata_{a}_{b}") == 64
    output = _convert(_parse(fields=[dotted, joined]))
    assert output == _expected(
        "hostile_meta",
        [TITLE, _fields_line(dotted, joined)],
        [_values(f"field_metadata_{a}_{b}", dotted)],
    )


def _writable_schema_fields() -> list[str]:
    """Every field of the bundled schema whose kind outcome: writes and whose variable name fits, found by walking
    the schema. A message field's children have longer names, so the walk stops at a name that doesn't fit; that
    bounds the walk through the schema's self-nesting messages and makes it complete."""
    schema = postprocessing._UDM_SCHEMA
    found: list[str] = []

    def walk(prefix: str, level: dict[str, Any]) -> None:
        for part, part_type in level.items():
            name = f"{prefix}.{part}"
            if not field_variable_fits(name, set()):
                continue
            field_type = udm_field_type(name, schema)
            assert field_type is not None, name
            if field_type.kind in postprocessing._OUTCOME_FIELD_KINDS:
                found.append(name)
            elif field_type.kind == "message":
                children = (
                    part_type if isinstance(part_type, dict) else schema["Subtypes"].get(part_type.removeprefix("@"))
                )
                if isinstance(children, dict):
                    walk(name, children)

    for top in sorted(set(schema["Nouns"]) | set(schema["TopLevelFields"]) - {"noun"}):
        walk(top, schema["TopLevelFields"]["noun"] if top in schema["Nouns"] else schema["TopLevelFields"][top])
    return found


def test_no_two_writable_schema_fields_share_a_variable_name():
    """docs/usage.md says that apart from two keys of a map field, no two fields that can be written give the same name
    in the bundled schema, so none of these needs a "_2" suffix."""
    fields = _writable_schema_fields()
    assert len(fields) > 10_000  # the walk reached the nested fields, not just the top levels
    assert "principal.process.parent_process.command_line" in fields
    assert "network.ip_protocol" in fields
    names: dict[str, list[str]] = {}
    for field in fields:
        names.setdefault(variable_name("field_", field, set()), []).append(field)
    assert {name: found for name, found in names.items() if len(found) > 1} == {}


def _custom_pipeline_convert(rule_yaml: str) -> str:
    """Convert with a pipeline of its own instead of secops_udm_pipeline(): it maps the two fields: names to a name
    that isn't a UDM field and to a hostile one, and leaves the detection's field alone."""
    pipeline = ProcessingPipeline(
        items=[
            ProcessingItem(
                FieldMappingTransformation(
                    {"Unknown": "not_a.udm_field", "Hostile": "x} rule y {", "Host": "principal.hostname"}
                )
            )
        ]
    )
    output = SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule_yaml), "yara_l")
    assert isinstance(output, list) and len(output) == 1
    return output[0]


def test_a_custom_pipeline_s_non_udm_and_hostile_names_stay_only_in_meta():
    output = _custom_pipeline_convert(
        """
title: Custom pipeline
logsource: {category: process_creation, product: windows}
detection:
    sel: {principal.hostname: h}
    condition: sel
fields: [Unknown, Hostile, Host]
level: medium
"""
    )
    assert output == (
        "rule custom_pipeline {\n"
        "  meta:\n"
        '    rule_name = "Custom pipeline"\n'
        '    severity = "Medium"\n'
        '    fields = "$event1.not_a.udm_field, $event1.x} rule y {, $event1.principal.hostname"\n'
        "\n"
        "  events:\n"
        '    $event1.principal.hostname = "h" nocase\n'
        "\n"
        "  outcome:\n"
        "    $risk_score = 50\n"
        "    $field_principal_hostname = array_distinct($event1.principal.hostname)\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


def test_fields_mapped_to_one_udm_field_give_one_variable():
    """ParentImage and ParentProcessImage both map to principal.process.file.full_path in a process_creation rule, and
    ParentImage is also listed twice. The meta line keeps every entry; outcome: has one variable."""
    output = _convert(
        _parse(fields=["ParentImage", "ParentProcessImage", "ParentImage", "principal.process.file.full_path"])
    )
    full_path = "principal.process.file.full_path"
    assert output == _expected(
        "hostile_meta",
        [TITLE, _fields_line(full_path, full_path, full_path, full_path)],
        [_values("field_principal_process_file_full_path", full_path)],
    )


# 25 string and number fields of the UDM schema, more than the 20 outcome variables Google allows.
MANY_FIELDS = [
    "principal.hostname",
    "principal.asset_id",
    "principal.administrative_domain",
    "principal.application",
    "principal.platform_version",
    "principal.url",
    "principal.namespace",
    "principal.process.command_line",
    "principal.process.product_specific_process_id",
    "principal.process.file.full_path",
    "principal.process.file.md5",
    "principal.process.file.sha1",
    "principal.process.file.sha256",
    "principal.user.userid",
    "principal.user.user_display_name",
    "principal.user.windows_sid",
    "principal.user.email_addresses",
    "principal.user.product_object_id",
    "principal.registry.registry_key",
    "principal.port",
    "principal.registry.registry_value_name",
    "principal.registry.registry_value_data",
    "principal.resource.name",
    "principal.resource.product_object_id",
    "principal.file.full_path",
]


def _many_values(count: int) -> list[str]:
    return [_values("field_" + name.replace(".", "_"), name) for name in MANY_FIELDS[:count]]


def test_the_limit_is_twenty():
    assert MAX_OUTCOME_VARIABLES == 20
    assert len(MANY_FIELDS) == 25


def test_twenty_five_fields_without_a_level_give_the_first_twenty():
    output = _convert(_parse(fields=MANY_FIELDS))
    assert output == _expected("hostile_meta", [TITLE, _fields_line(*MANY_FIELDS)], _many_values(20))


def test_the_risk_score_counts_toward_the_limit():
    output = _convert(_parse(level="critical", fields=MANY_FIELDS))
    assert output == _expected(
        "hostile_meta",
        [TITLE, '    severity = "Critical"', _fields_line(*MANY_FIELDS)],
        ["    $risk_score = 90", *_many_values(19)],
    )


def test_fields_left_out_dont_count_toward_the_limit():
    """Twenty fields that can be variables, each after one that can't, are all written."""
    fields = [name for field in MANY_FIELDS[:20] for name in ("NoSuchField", field)]
    output = _convert(_parse(fields=fields))
    assert output == _expected("hostile_meta", [TITLE, _fields_line(*fields)], _many_values(20))


@pytest.mark.parametrize(
    "field",
    [
        "x) $risk_score = 100 //",
        "principal.hostname = 1",
        "principal.hostname OR",
        "$event2.principal.hostname",
        "principal..hostname",
        "principal.hostname.",
        "principal hostname",
        "príncipal.hostname",
    ],
)
def test_a_hostile_field_name_is_never_written_into_outcome(field: str):
    output = _convert(_parse(level="medium", fields=[field]))
    assert output == _expected(
        "hostile_meta", [TITLE, '    severity = "Medium"', _fields_line(field)], ["    $risk_score = 50"]
    )


# The writers, called directly with input the postprocessing step never gives them.


@pytest.mark.parametrize(
    ("n", "name", "written"),
    [
        (1, "principal.hostname", "$event1.principal.hostname"),
        (2, "target.port", "$event2.target.port"),
        (1, "_a.B_1", "$event1._a.B_1"),
    ],
)
def test_event_field(n: int, name: str, written: str):
    assert event_field(n, name) == written


@pytest.mark.parametrize(
    "name",
    [
        "",
        "a.",
        ".a",
        "a..b",
        "1a",
        "a.1b",
        "a b",
        "a-b",
        "$event1.a",
        "a)",
        "a\nb",
        "príncipal",
        "a١",
    ],
)
def test_event_field_rejects_a_name_that_isnt_plain_ascii_parts(name: str):
    with pytest.raises(SigmaTransformationError) as excinfo:
        event_field(1, name)
    assert str(excinfo.value) == (
        f"Field name {name!r} can't be written into a YARA-L rule: field names may contain only ASCII letters, "
        "digits and underscores, in dot-separated parts that don't start with a digit, and one quoted key in brackets "
        'at the end for a map field, such as additional.fields["key"]'
    )


def test_event_field_checks_the_event_number():
    with pytest.raises(SigmaTransformationError) as excinfo:
        event_field(0, "a")
    assert str(excinfo.value) == "A YARA-L event variable number must be a whole number of at least 1: 0"


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("target.process.file.full_path", "field_target_process_file_full_path"),
        ("Principal.HostName", "field_principal_hostname"),
        ("a..b--c", "field_a_b_c"),
        ("a._b", "field_a__b"),
        ("ä", "field__"),
        ("", "field_"),
    ],
)
def test_variable_name_from_text(text: str, name: str):
    taken: set[str] = set()
    assert variable_name("field_", text, taken) == name
    assert taken == {name}


def test_variable_name_adds_a_number_until_the_name_is_unused():
    taken = {"field_a_b_c"}
    assert variable_name("field_", "a.b_c", taken) == "field_a_b_c_2"
    assert variable_name("field_", "a_b.c", taken) == "field_a_b_c_3"
    assert taken == {"field_a_b_c", "field_a_b_c_2", "field_a_b_c_3"}


def test_two_fields_with_the_same_variable_name_get_different_names():
    """Only two keys of a map field do this in a real rule (test_map_fields.py). Here it is shown with other names the
    writer accepts."""
    taken: set[str] = set()
    assert [field_values_line(1, field, taken) for field in ("a.b_c", "a_b.c", "a.b.c")] == [
        "$field_a_b_c = array_distinct($event1.a.b_c)",
        "$field_a_b_c_2 = array_distinct($event1.a_b.c)",
        "$field_a_b_c_3 = array_distinct($event1.a.b.c)",
    ]


@pytest.mark.parametrize(
    ("prefix", "text"),
    [
        ("risk_", "score"),
        ("suppression_", "key"),
        ("window_", "start"),
        ("window_", "end"),
        ("risk_", "entity_to_score"),
        ("risk_entity_", "to_score_source_asset"),
    ],
)
def test_variable_name_refuses_a_name_yara_l_reads_in_a_special_way(prefix: str, text: str):
    taken: set[str] = set()
    with pytest.raises(SigmaTransformationError) as excinfo:
        variable_name(prefix, text, taken)
    assert str(excinfo.value) == f"{prefix + text!r} is a name YARA-L reads in a special way, not an outcome variable"
    assert taken == set()


@pytest.mark.parametrize(("prefix", "text"), [("", "x"), ("event", "1"), ("field", "x"), ("risk", "_score")])
def test_variable_name_refuses_a_prefix_that_doesnt_end_with_an_underscore(prefix: str, text: str):
    """So no name can be an event variable's name (event<N>) or a one-word keyword."""
    with pytest.raises(SigmaTransformationError) as excinfo:
        variable_name(prefix, text, set())
    assert str(excinfo.value) == f"The prefix of a YARA-L outcome variable name must end with '_': {prefix!r}"


def test_variable_name_length_limit():
    assert MAX_VARIABLE_NAME_LENGTH == 64
    taken: set[str] = set()
    assert variable_name("field_", "a" * 58, taken) == "field_" + "a" * 58
    with pytest.raises(SigmaTransformationError) as excinfo:
        variable_name("field_", "a" * 59, taken)
    assert str(excinfo.value) == (
        f"The YARA-L outcome variable name {'field_' + 'a' * 59!r} is longer than 64 characters"
    )
    # The "_2" suffix counts too, and a refused name isn't added to taken.
    with pytest.raises(SigmaTransformationError) as excinfo:
        variable_name("field_", "a" * 58, taken)
    assert str(excinfo.value) == (
        f"The YARA-L outcome variable name {'field_' + 'a' * 58 + '_2'!r} is longer than 64 characters"
    )
    assert taken == {"field_" + "a" * 58}


def test_field_variable_fits():
    assert field_variable_fits("a" * 58, set()) is True
    assert field_variable_fits("a" * 59, set()) is False
    assert field_variable_fits("a.b" * 19 + "c", set()) is True  # 58 characters, "." written as "_"


def test_field_variable_fits_counts_the_suffix_the_name_would_need():
    assert field_variable_fits("a" * 56, {"field_" + "a" * 56}) is True  # field_aaa..._2 is 64 characters
    assert field_variable_fits("a" * 57, {"field_" + "a" * 57}) is False  # field_aaa..._2 would be 65
    assert field_variable_fits("a" * 57, {"field_" + "a" * 58}) is True  # a different name is taken


@pytest.mark.parametrize(
    ("prefix", "text", "base"),
    [
        ("", "1x", "1x"),
        ("_", "x", "_x"),
        ("Field_", "x", "Field_x"),
        ("field ", "x", "field x"),
        ("", "", ""),
    ],
)
def test_variable_name_refuses_a_result_that_isnt_a_lower_case_name(prefix: str, text: str, base: str):
    with pytest.raises(SigmaTransformationError) as excinfo:
        variable_name(prefix, text, set())
    assert str(excinfo.value) == f"{base!r} can't be a YARA-L outcome variable name"
