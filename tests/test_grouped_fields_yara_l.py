"""Grouped fields in YARA-L rules (#145).

A grouped field (hash, file_path, user, hostname, ip, domain, email, process_id and namespace) is a UDM search
shortcut that searches all of the group's member fields. The default (UDM search) format writes the grouped name as
it is. A YARA-L rule doesn't accept $event1.hostname (a tenant check, #55: "field "hostname" does not exist"), but it
does compile $event1.grouped.<name> in a comparison with a quoted string for eight of the nine names (#55, tests
G2, G11 and G12; compiling shows nothing about which events match). SecOps rejected $event1.grouped.namespace ("field
"namespace" does not exist, valid fields are: "ip", "domain", "hostname", "user", "email", "file_path", "hash",
"process_id""), so namespace is an error in YARA-L.

Every expected output below is written out in full, not built by the code under test.
"""

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.pipelines.secops import field_types, secops_udm_pipeline
from sigma.processing.pipeline import ProcessingPipeline

# The eight grouped names that compiled in a comparison with a quoted string under grouped. (#55, tests G2, G11 and
# G12), in the order of SecOps's error message. Compiling shows nothing about which events match.
RULE_GROUPED_NAMES = ["ip", "domain", "hostname", "user", "email", "file_path", "hash", "process_id"]

# A log source with no event types, so the query isn't preceded by a metadata.event_type condition.
RULE = """
title: t
status: test
{extra}
logsource:
    product: nosuchproduct
detection:
    sel:
{sel}
    filter:
        user: x
    condition: {condition}
"""


def _yara_l(events: str, meta: str = "", outcome: str = "") -> str:
    """A whole YARA-L rule named sigma_t, with the given events: line, extra meta: lines and outcome: lines."""
    outcome_section = f"  outcome:\n{outcome}\n\n" if outcome else ""
    return (
        f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n{meta}\n  events:\n    {events}\n\n'
        f"{outcome_section}  condition:\n    $event1\n}}"
    )


def _convert(sel: str, output_format: str, condition: str = "sel", extra: str = "") -> str:
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition, extra=extra))
    queries = SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert len(queries) == 1
    return queries[0]


@pytest.fixture(scope="module")
def udm_schema() -> dict[str, Any]:
    text = resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
    return json.loads(text)


def test_the_schema_has_the_grouped_names_the_tenant_listed(udm_schema):
    # The tests below are written for these names; a regenerated schema that changes them should fail here first.
    assert sorted(udm_schema["GroupedFields"]) == sorted([*RULE_GROUPED_NAMES, "namespace"])
    assert sorted(udm_schema["TopLevelFields"]["grouped"]) == sorted(RULE_GROUPED_NAMES)


@pytest.mark.parametrize("name", sorted(RULE_GROUPED_NAMES))
def test_grouped_name_in_both_formats(name: str):
    assert _convert(f"        {name}: v", "default") == f'{name} = "v" nocase'
    assert _convert(f"        {name}: v", "yara_l") == _yara_l(f'$event1.grouped.{name} = "v" nocase')


def test_namespace_is_written_in_the_default_format():
    assert _convert("        namespace: v", "default") == 'namespace = "v" nocase'


NAMESPACE_ERROR = (
    "The grouped field 'namespace' can't be used in a YARA-L rule: SecOps rules have no field grouped.namespace. "
    "Use one of its member fields instead: principal.namespace, src.namespace, target.namespace"
)


@pytest.mark.parametrize(
    ("sel", "extra"),
    [
        ("        namespace: v", ""),
        ("        user: v", "fields: [namespace]"),
        ("        user|fieldref: namespace", ""),
    ],
    ids=["detection", "fields", "field reference"],
)
def test_namespace_is_rejected_in_yara_l(sel: str, extra: str):
    with pytest.raises(SigmaTransformationError) as error:
        _convert(sel, "yara_l", extra=extra)
    assert str(error.value) == NAMESPACE_ERROR


def test_namespace_error_names_the_rule_file_and_is_collected(tmp_path: Path):
    path = tmp_path / "rule.yml"
    path.write_text(RULE.format(sel="        namespace: v", condition="sel", extra=""), encoding="utf-8")
    with pytest.raises(SigmaTransformationError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([path]), "yara_l")
    assert str(error.value) == f"{NAMESPACE_ERROR} in {path.resolve()}"

    backend = SecOpsBackend(secops_udm_pipeline())
    backend.collect_errors = True
    assert backend.convert(SigmaCollection.load_ruleset([path]), "yara_l") == []
    assert [str(collected) for _, collected in backend.errors] == [f"{NAMESPACE_ERROR} in {path.resolve()}"]


def test_negated_condition():
    assert _convert("        hash: abc", "yara_l", "sel and not filter") == _yara_l(
        '$event1.grouped.hash = "abc" nocase AND $event1.grouped.user != "x" nocase'
    )


def test_value_list():
    assert _convert("        hostname:\n            - a\n            - b*", "yara_l") == _yara_l(
        "$event1.grouped.hostname = /a|b/ nocase"
    )


def test_cidr():
    assert _convert("        ip|cidr: 10.0.0.0/8", "yara_l") == _yara_l(
        'net.ip_in_range_cidr($event1.grouped.ip, "10.0.0.0/8")'
    )


def test_negated_cidr():
    assert _convert("        ip|cidr: 10.0.0.0/8", "yara_l", "not sel") == _yara_l(
        '(NOT net.ip_in_range_cidr($event1.grouped.ip, "10.0.0.0/8"))'
    )


def test_regular_expression():
    assert _convert("        file_path|re: '^C:\\\\temp\\\\.*'", "yara_l") == _yara_l(
        "$event1.grouped.file_path = /^C:\\\\temp\\\\.*/"
    )


def test_number():
    # process_id's members are all strings, so a number is written as a quoted string, as in the default format.
    assert _convert("        process_id: 4", "yara_l") == _yara_l('$event1.grouped.process_id = "4" nocase')


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_error_messages_name_the_grouped_field_as_the_default_format_does(output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert("        process_id|gt: 5", output_format)
    assert str(error.value) == (
        "A comparison (|gt) can't be used on the string field 'process_id': SecOps compares a string field only as "
        "text, not by size"
    )


def test_meta_fields_and_outcome():
    # Grouped fields are written in the meta fields line as the events: section writes them, and left out of
    # outcome:, because Google's functions page says grouped fields can't be used in the outcome section.
    output = _convert("        Hashes: abc", "yara_l", extra="level: high\nfields: [Hashes, hostname, target.ip]")
    assert output == _yara_l(
        '$event1.grouped.hash = "abc" nocase',
        meta='    severity = "High"\n'
        '    fields = "$event1.grouped.hash, $event1.grouped.hostname, $event1.target.ip"\n',
        outcome="    $risk_score = 80\n    $field_target_ip = array_distinct($event1.target.ip)",
    )


@pytest.mark.parametrize("name", ["hash", "grouped.hash"])
def test_grouped_field_written_out_behaves_like_the_grouped_name_in_yara_l(name: str):
    output = _convert(f"        {name}: abc", "yara_l", extra=f"fields: [{name}]")
    assert output == _yara_l('$event1.grouped.hash = "abc" nocase', meta='    fields = "$event1.grouped.hash"\n')


def test_grouped_field_written_out_is_unchanged_in_the_default_format():
    assert _convert("        grouped.hash: abc", "default") == 'grouped.hash = "abc" nocase'


_BARE_GROUPED = re.compile(r"\$event1\.(?:" + "|".join([*RULE_GROUPED_NAMES, "namespace"]) + r")\b")


def test_no_output_names_a_bare_grouped_field_after_the_event_variable():
    sel = "\n".join(f"        {name}: v" for name in RULE_GROUPED_NAMES)
    output = _convert(sel, "yara_l", "sel and not filter", extra=f"fields: [{', '.join(RULE_GROUPED_NAMES)}]")
    assert _BARE_GROUPED.findall(output) == []
    # The other half: every grouped name is in the output as grouped.<name>, once in events: and once in meta, and
    # user once more in events:, for the negated filter.
    counts = {name: output.count(f"$event1.grouped.{name}") for name in RULE_GROUPED_NAMES}
    assert counts == {**dict.fromkeys(RULE_GROUPED_NAMES, 2), "user": 3}


def test_yara_l_field_name_and_strip_event_variable_undo_each_other(udm_schema):
    for name in RULE_GROUPED_NAMES:
        written = field_types.yara_l_field_name(name, udm_schema)
        assert written == f"grouped.{name}"
        assert field_types.strip_event_variable(f"$event1.{written}", udm_schema) == name
    # Every other name is written as it is, and comes back as it is.
    for name in ["principal.ip", "target.file.md5", "metadata.event_type", "grouped", "nosuchfield"]:
        assert field_types.yara_l_field_name(name, udm_schema) == name
        assert field_types.strip_event_variable(f"$event1.{name}", udm_schema) == name
    with pytest.raises(SigmaTransformationError) as error:
        field_types.yara_l_field_name("namespace", udm_schema)
    assert str(error.value) == NAMESPACE_ERROR


def test_a_literal_grouped_namespace_is_rejected_like_namespace(udm_schema):
    with pytest.raises(SigmaTransformationError) as error:
        field_types.yara_l_field_name("grouped.namespace", udm_schema)
    assert str(error.value) == NAMESPACE_ERROR


def test_a_literal_grouped_namespace_is_rejected_in_yara_l_with_no_field_mapping_pipeline():
    # With no secops_udm pipeline, the rule's own field name grouped.namespace reaches the yara_l pipeline as it is.
    rule = SigmaCollection.from_yaml(RULE.format(sel="        grouped.namespace: v", condition="sel", extra=""))
    with pytest.raises(SigmaTransformationError) as error:
        SecOpsBackend(ProcessingPipeline()).convert(rule, "yara_l")
    assert str(error.value) == NAMESPACE_ERROR


def test_strip_event_variable_removes_grouped_only_after_the_event_variable(udm_schema):
    # Without $event1. the name is the default format's, where grouped.hash is a field of its own.
    assert field_types.strip_event_variable("grouped.hash", udm_schema) == "grouped.hash"
    assert field_types.udm_field_type("grouped.hash", udm_schema) is not None
    # After it, only grouped.<grouped name> becomes the grouped name.
    assert field_types.strip_event_variable("$event1.grouped.principal", udm_schema) == "grouped.principal"
    assert field_types.strip_event_variable("$event1.grouped.hash.x", udm_schema) == "grouped.hash.x"
    assert field_types.strip_event_variable("$event1.principal.grouped.hash", udm_schema) == "principal.grouped.hash"
    assert field_types.strip_event_variable("$event2.grouped.hash", udm_schema) == "$event2.grouped.hash"
    # namespace is a grouped name too, though YARA-L has no grouped.namespace.
    assert field_types.strip_event_variable("$event1.grouped.namespace", udm_schema) == "namespace"
