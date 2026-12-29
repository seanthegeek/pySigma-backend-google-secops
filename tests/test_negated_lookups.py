"""A negated lookup in a data table or reference list, written from a pipeline's query expression (#119).

SecOps tests a lookup on one value of a field at a time, so "NOT ... in" is written only on a field that holds one
value, or a grouped field whose members all do. The text must be one of the lookups Google documents, with a plain list
name. A field that can hold several values gets another form in a YARA-L rule: see test_data_table_exclusions.py.
"""

import re
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.field_types import is_repeated
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from tests.correlation_helpers import (
    GROUP_LINE,
    LOGIN,
    LOGIN_TYPES,
    collection,
    correlation,
    expected_rule,
    new_backend,
)

DOCS_PAGE = Path(__file__).resolve().parent.parent / "docs" / "data-tables.md"

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

RULE = """
title: Lookup
logsource: {{category: process_creation, product: windows}}
detection:
  sel: {{ {field}|expand: '%admins%' }}
  other: {{ CommandLine: a }}
  second: {{ {second}|expand: '%others%' }}
  condition: {condition}
"""

MAPPING = {"admins": "sigma_lists.admins", "others": "others_list"}
TEMPLATES = [
    "{field} in %{id}",
    "{field} in %{id} nocase",
    "{field} in regex %{id}",
    "{field} in regex %{id} nocase",
    "{field} in cidr %{id}",
]
USER = "target.user.userid"
MEMBERS = {
    "file_path": [
        "principal.file.full_path",
        "principal.process.file.full_path",
        "principal.process.parent_process.file.full_path",
        "target.file.full_path",
        "target.process.file.full_path",
        "target.process.parent_process.file.full_path",
    ],
    "process_id": [
        "principal.process.parent_process.pid",
        "principal.process.parent_process.product_specific_process_id",
        "principal.process.pid",
        "principal.process.product_specific_process_id",
        "target.process.parent_process.pid",
        "target.process.parent_process.product_specific_process_id",
        "target.process.pid",
        "target.process.product_specific_process_id",
    ],
    "namespace": ["principal.namespace", "src.namespace", "target.namespace"],
}


def _pipeline(expression: str, mapping: dict[str, str] | None = None) -> ProcessingPipeline:
    step = QueryExpressionPlaceholderTransformation(
        expression=expression, mapping=MAPPING if mapping is None else mapping
    )
    return ProcessingPipeline([ProcessingItem(step)])


def _convert(
    output_format: str,
    condition: str = "not sel",
    field: str = USER,
    second: str = "principal.hostname",
    expression: str = "{field} in %{id}",
    mapping: dict[str, str] | None = None,
    udm: bool = True,
) -> str:
    rules = SigmaCollection.from_yaml(RULE.format(field=field, second=second, condition=condition))
    pipeline = _pipeline(expression, mapping)
    [converted] = SecOpsBackend(secops_udm_pipeline() + pipeline if udm else pipeline).convert(rules, output_format)
    return converted


def _expected(line: str, output_format: str, udm: bool = True) -> str:
    """The whole output for a condition written as line, with {e} where YARA-L has the event variable."""
    if output_format == "default":
        event_type = 'metadata.event_type = "PROCESS_LAUNCH" AND ' if udm else ""
        return event_type + line.format(e="")
    events = ['$event1.metadata.event_type = "PROCESS_LAUNCH"'] if udm else []
    events.append(line.format(e="$event1."))
    body = "\n".join(f"    {event}" for event in events)
    meta = '  meta:\n    rule_name = "Lookup"'
    return f"rule sigma_lookup {{\n{meta}\n\n  events:\n{body}\n\n  condition:\n    $event1\n}}"


def _error(output_format: str, **kwargs) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(output_format, **kwargs)
    return str(excinfo.value)


# How the text of each template is written for the field {e}target.user.userid and the list sigma_lists.admins.
WRITTEN = {
    "{field} in %{id}": "{e}target.user.userid in %sigma_lists.admins",
    "{field} in %{id} nocase": "{e}target.user.userid in %sigma_lists.admins nocase",
    "{field} in regex %{id}": "{e}target.user.userid in regex %sigma_lists.admins",
    "{field} in regex %{id} nocase": "{e}target.user.userid in regex %sigma_lists.admins nocase",
    "{field} in cidr %{id}": "{e}target.user.userid in cidr %sigma_lists.admins",
}


@FORMATS
@pytest.mark.parametrize("expression", TEMPLATES)
def test_each_lookup_is_written_under_not(expression: str, output_format: str):
    line = "(NOT " + WRITTEN[expression] + ")"
    if output_format == "default":
        line = line.replace("{e}", "")
    assert _convert(output_format, expression=expression) == _expected(line, output_format)


NOT_ADMIN = "(NOT {e}target.user.userid in %sigma_lists.admins)"
NOT_OTHER = "(NOT {e}principal.hostname in %others_list)"
OTHER = '{e}target.process.command_line = "a" nocase'


@FORMATS
@pytest.mark.parametrize(
    ("condition", "line"),
    [
        ("other and not sel", f"{OTHER} AND {NOT_ADMIN}"),
        ("other or not sel", f"{OTHER} OR ({NOT_ADMIN})"),
        ("not sel and not second", f"{NOT_ADMIN} AND {NOT_OTHER}"),
        ("not (sel or second)", f"{NOT_ADMIN} AND {NOT_OTHER}"),
        ("not (sel and second)", f"({NOT_ADMIN}) OR ({NOT_OTHER})"),
        ("not (not sel)", "{e}target.user.userid in %sigma_lists.admins"),
    ],
)
def test_negated_lookups_are_joined_like_other_conditions(condition: str, line: str, output_format: str):
    converted = _convert(output_format, condition=condition)
    if output_format == "default":
        # The event-type prefix puts a query with a bare OR, or one the backend can't read, in parentheses (#102).
        query = line.format(e="")
        if " OR " in query or condition == "not (not sel)":
            query = f"({query})"
        assert converted == 'metadata.event_type = "PROCESS_LAUNCH" AND ' + query
    else:
        if " OR " in line or condition == "not (not sel)":
            line = f"({line})"
        assert converted == _expected(line, output_format)


@FORMATS
def test_an_unmapped_placeholder_name_is_the_list_name(output_format: str):
    assert _convert(output_format, mapping={}) == _expected("(NOT {e}target.user.userid in %admins)", output_format)


NOT_A_LOOKUP = (
    "A negated query expression on the field 'target.user.userid' isn't supported by the SecOps backend. Under "
    '"not" it writes only a data table or reference list lookup, with exactly the text "{field} in %{id}", '
    '"{field} in regex %{id}" (either can end in " nocase") or "{field} in cidr %{id}", and a list name of '
    'ASCII letters, digits and "_", with at most one "." before a column name'
)


@FORMATS
@pytest.mark.parametrize(
    "expression",
    [
        "{field} = %{id}",
        '{field} in %{id} AND {field} != "x"',
        "{field} in %{id} OR {field} in %{id}",
        "NOT {field} in %{id}",
        "({field} in %{id})",
        "{field} in cidr %{id} nocase",
        "{field} in %{id} nocase nocase",
        "{field} IN %{id}",
        "{field}  in %{id}",
        "{field} in %{id} ",
        "{field} in %{id}\n",
        "{field} in %lists.{id}",
    ],
)
def test_other_text_is_refused_under_not(expression: str, output_format: str):
    assert _error(output_format, expression=expression) == NOT_A_LOOKUP


@FORMATS
@pytest.mark.parametrize(
    "name", ["sigma-lists", "a.b.c", "a.", ".a", "a b", "ädmins", "admins\n", "admins) OR (x", "admins nocase"]
)
def test_a_list_name_that_is_not_plain_is_refused_under_not(name: str, output_format: str):
    assert _error(output_format, mapping={"admins": name}) == NOT_A_LOOKUP


def _several_values(subject: str, reason: str) -> str:
    return (
        f"A negated lookup can't be written on {subject}: SecOps tests one value at a time, so an event would "
        f"still match when only some of its values are in the list. {reason}"
    )


@FORMATS
@pytest.mark.parametrize("field", ["target.ip", "principal.user.email_addresses", "intermediary.hostname"])
def test_a_field_with_several_values_is_refused_in_an_or(field: str, output_format: str):
    reason = (
        "The backend can leave out such an event only for the whole rule, as in 'selection and not filter', and here "
        "the exclusion is only one of several ways to match, as in 'selection or not filter'"
    )
    expected = _several_values(f"the field {field!r}, which can hold several values", reason)
    assert _error(output_format, condition="other or not sel", field=field) == expected


@FORMATS
@pytest.mark.parametrize(
    ("alias", "member"),
    [
        ("user", "about.user.userid"),
        ("hostname", "intermediary.hostname"),
        ("ip", "intermediary.ip"),
        ("domain", "about.administrative_domain"),
        ("email", "intermediary.user.email_addresses"),
        ("hash", "about.file.md5"),
    ],
)
def test_a_grouped_field_with_such_a_member_is_refused(alias: str, member: str, output_format: str):
    expected = _several_values(
        f"the grouped field {alias!r}, because its member {member!r} can hold several values",
        f"Name one member field in the rule instead, such as {member!r}",
    )
    assert _error(output_format, condition="other and not sel", field=alias) == expected


def test_the_written_grouped_fields_are_those_whose_members_all_hold_one_value():
    schema = SecOpsBackend.udm_schema
    single = {
        alias: members
        for alias, members in schema["GroupedFields"].items()
        if not any(is_repeated(member, schema) for member in members)
    }
    assert single == MEMBERS


@pytest.mark.parametrize("alias", MEMBERS)
def test_a_grouped_field_is_written_by_its_name_in_udm_search(alias: str):
    assert _convert("default", field=alias) == _expected(f"(NOT {alias} in %sigma_lists.admins)", "default")


@pytest.mark.parametrize("alias", MEMBERS)
@pytest.mark.parametrize("expression", ["{field} in %{id}", "{field} in regex %{id} nocase"])
def test_a_grouped_field_is_written_for_each_member_in_yara_l(alias: str, expression: str):
    lookup = expression.replace("%{id}", "%sigma_lists.admins")
    parts = [f"(NOT {lookup.replace('{field}', '$event1.' + member)})" for member in MEMBERS[alias]]
    line = " AND ".join(parts)
    assert _convert("yara_l", field=alias, expression=expression) == _expected(line, "yara_l")


def test_a_grouped_field_inside_an_or_keeps_its_members_together():
    members = " AND ".join(f"(NOT $event1.{member} in %sigma_lists.admins)" for member in MEMBERS["namespace"])
    line = f'$event1.target.process.command_line = "a" nocase OR ({members})'
    assert _convert("yara_l", condition="other or not sel", field="namespace") == _expected(f"({line})", "yara_l")


def _no_field(field: str) -> str:
    return (
        f"A negated lookup can't be written on the field {field!r}, which the UDM schema doesn't have, so the backend "
        "can't tell whether it can hold several values"
    )


@FORMATS
def test_a_field_the_schema_does_not_have_is_refused(output_format: str):
    # secops_udm rejects such a field itself, so this is a conversion without it.
    rules = SigmaCollection.from_yaml(RULE.format(field="Image", second="User", condition="not sel"))
    backend = SecOpsBackend(_pipeline("{field} in %{id}"))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(rules, output_format)
    assert str(excinfo.value) == _no_field("Image")


@FORMATS
def test_a_map_field_with_a_key_holds_one_value(output_format: str):
    field = 'security_result.detection_fields["key"]'
    rules = SigmaCollection.from_yaml(
        RULE.format(field=USER, second="User", condition="not sel").replace(f"{USER}|expand", f"'{field}|expand'")
    )
    converted = SecOpsBackend(secops_udm_pipeline() + _pipeline("{field} in %{id}")).convert(rules, output_format)
    line = '(NOT {e}security_result.detection_fields["key"] in %sigma_lists.admins)'
    assert converted == [
        _expected(line.replace("{e}", "" if output_format == "default" else "$event1."), output_format)
    ]


def test_a_correlation_rule_can_refer_to_a_rule_with_a_negated_lookup():
    base = LOGIN.replace("{metadata.product_event_type: '4625'}", "{principal.hostname|expand: '%admins%'}").replace(
        "condition: sel", "condition: not sel"
    )
    pipeline = _pipeline("{field} in %{id}")
    assert new_backend(pipeline).convert(collection(base, correlation()), "yara_l") == [
        expected_rule(
            [LOGIN_TYPES, "(NOT $event1.principal.hostname in %sigma_lists.admins)", GROUP_LINE], "#event1 >= 10"
        )
    ]


def test_the_pipeline_on_the_docs_page_converts_the_pages_rule():
    page = DOCS_PAGE.read_text(encoding="utf-8")
    rule, pipeline = re.findall(r"```yaml\n(.*?)```", page, re.DOTALL)[:2]
    [query] = re.findall(r"The first command writes:\n\n```text\n(.*?)\n```", page, re.DOTALL)
    backend = SecOpsBackend(secops_udm_pipeline() + ProcessingPipeline.from_yaml(pipeline))
    assert backend.convert(SigmaCollection.from_yaml(rule)) == [query]
