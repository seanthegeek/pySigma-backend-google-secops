"""A negated data table lookup on a field that can hold several values, written as a join in YARA-L (#195).

SecOps tests a lookup on one value at a time, so "NOT ... in" would report an event when only some of its values are in
the table. The rule joins the event with the table instead, grouped by the event's ID, and needs no joined row. The join
covers the whole rule, so everything here is about writing it only where that is right, and about never losing it.
"""

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.exclusions import EXCLUSION_ATTRIBUTE, TableExclusion, handed_over
from sigma.pipelines.secops.yara_l import yara_l_pipeline
from sigma.pipelines.secops.yara_l_sections import exclusion_condition, exclusion_is_written, exclusion_lines
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import EmbedQueryTransformation, ReplaceQueryTransformation
from sigma.processing.transformations import DropDetectionItemTransformation, QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from sigma.types import SigmaExpansion, SigmaQueryExpression, SigmaString
from tests.correlation_helpers import collection, correlation, new_backend
from tests.yara_l_checker import rule_problems

DOCS_PAGE = Path(__file__).resolve().parent.parent / "docs" / "data-tables.md"
FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

LOOKUP = "{field} in %{id} nocase"
TEXT_JOIN = "$listed = %sigma_lists.legit nocase"
IMAGE = r"$event1.principal.process.file.full_path = /\\certsrv\.exe$/ nocase"

RULE = r"""
title: Outbound connection
{extra}logsource: {{category: network_connection, product: windows}}
detection:
  selection: {{Image|endswith: '\certsrv.exe'}}
  port: {{DestinationPort: 445}}
  wanted: {{{wanted}}}
  filter: {{'{field}|expand': '%legit%'}}
  neq: {{'{field}|expand|neq': '%legit%'}}
  user: {{User|expand: '%admins%'}}
  source: {{SourceIp|expand: '%others%'}}
  two: {{'{field}|expand': ['%legit%', '%others%']}}
  every: {{'{field}|expand|all': ['%legit%', '%others%']}}
  neq_two: {{'{field}|expand|neq': ['%legit%', '%others%']}}
  with_port: {{'{field}|expand': '%legit%', DestinationPort: 445}}
  condition: {condition}
"""
MAPPING = {"legit": "sigma_lists.legit", "admins": "sigma_lists.admins", "others": "other_lists.addresses"}


def _pipeline(expression: str = LOOKUP, mapping: dict[str, str] | None = None) -> ProcessingPipeline:
    step = QueryExpressionPlaceholderTransformation(
        expression=expression, mapping=MAPPING if mapping is None else mapping
    )
    return ProcessingPipeline([ProcessingItem(step)])


def _yaml(
    condition: str = "selection and not filter",
    field: str = "DestinationIp",
    extra: str = "",
    wanted: str = "DestinationPort: 1",
) -> str:
    return RULE.format(condition=condition, field=field, extra=extra, wanted=wanted)


def _rules(*args: str, **options: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(_yaml(*args, **options))


def _rule(*args: str) -> SigmaRule:
    [rule] = _rules(*args).rules
    assert isinstance(rule, SigmaRule)
    return rule


def _backend(expression: str = LOOKUP, mapping: dict[str, str] | None = None, **options: Any) -> Any:
    """A backend that checks the form of every YARA-L rule it returns with tests/yara_l_checker.py."""
    return new_backend(_pipeline(expression, mapping), **options)


def _convert(
    *args: str,
    expression: str = LOOKUP,
    mapping: dict[str, str] | None = None,
    output_format: str = "yara_l",
    **options: str,
) -> str:
    [converted] = _backend(expression, mapping).convert(_rules(*args, **options), output_format)
    return converted


def _error(*args: str, **options: Any) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(*args, **options)
    return str(excinfo.value)


def _plain_rule(query: str) -> str:
    """The whole rule for a query without an exclusion."""
    return f"""rule outbound_connection {{
  meta:
    rule_name = "Outbound connection"

  events:
    $event1.metadata.event_type = "NETWORK_CONNECTION"
    {query}

  condition:
    $event1
}}"""


def _joined_rule(
    query: str = IMAGE,
    join: str = TEXT_JOIN,
    field: str = "target.ip",
    table: str = "sigma_lists",
    meta: str = "",
    outcome: str = "",
) -> str:
    """The whole rule for a query with an exclusion."""
    return f"""rule outbound_connection {{
  meta:
    rule_name = "Outbound connection"{meta}

  events:
    $event1.metadata.event_type = "NETWORK_CONNECTION"
    {query}
    $event_id = $event1.metadata.id
    $listed = $event1.{field}
    {join}

  match:
    $event_id over 5m
{outcome}
  condition:
    $event1 and #{table} = 0
}}"""


@pytest.mark.parametrize(
    ("expression", "join"),
    [
        ("{field} in %{id}", "$listed = %sigma_lists.legit"),
        ("{field} in %{id} nocase", "$listed = %sigma_lists.legit nocase"),
        ("{field} in regex %{id}", "re.regex($listed, %sigma_lists.legit)"),
        ("{field} in cidr %{id}", "net.ip_in_range_cidr($listed, %sigma_lists.legit)"),
    ],
)
def test_each_lookup_has_its_join(expression: str, join: str):
    assert _convert(expression=expression) == _joined_rule(join=join)


ADMINS = "$event1.principal.user.userid in %sigma_lists.admins nocase"
PORT = "$event1.target.port = 445"


@pytest.mark.parametrize(
    ("condition", "query"),
    [
        ("selection and not filter", IMAGE),
        ("not filter and selection", IMAGE),
        ("selection and not 1 of filter", IMAGE),
        ("selection and neq", IMAGE),
        ("selection and not not neq", IMAGE),
        ("not (not selection or filter)", IMAGE),
        ("not (filter or not (selection and port))", f"{IMAGE} AND {PORT}"),
        ("selection and not (port or filter)", f"{IMAGE} AND $event1.target.port != 445"),
        ("(selection or port) and not filter", f"({IMAGE} OR {PORT})"),
        # A lookup on a field that holds one value stays in the query, also on the same table.
        ("selection and not user and not filter", f"{IMAGE} AND (NOT {ADMINS})"),
        ("not user and not filter", f"(NOT {ADMINS})"),
        ("user and not filter", f"({ADMINS})"),
        ("(selection or not user) and not filter", f"({IMAGE} OR ((NOT {ADMINS})))"),
        # A positive lookup on another repeated field stays in the query too.
        ("source and not filter", "($event1.principal.ip in %other_lists.addresses nocase)"),
    ],
)
def test_an_exclusion_that_always_holds_is_taken_out_of_the_query(condition: str, query: str):
    assert _convert(condition) == _joined_rule(query)


def test_the_outcome_section_is_aggregated():
    outcome = "\n  outcome:\n    $risk_score = max(80)\n    $field_target_ip = array_distinct($event1.target.ip)\n"
    meta = '\n    severity = "High"\n    fields = "$event1.target.ip"'
    converted = _convert(extra="level: high\nfields: [DestinationIp]\n")
    assert converted == _joined_rule(meta=meta, outcome=outcome)


def test_a_rule_without_event_types_and_a_query_in_parentheses():
    [converted] = _backend(prepend_metadata=False).convert(_rules("(selection or port) and not filter"), "yara_l")
    line = '    $event1.metadata.event_type = "NETWORK_CONNECTION"\n'
    assert converted == _joined_rule(f"({IMAGE} OR {PORT})").replace(line, "")


def test_a_field_inside_a_repeated_message():
    assert _convert(field="network.dns.answers.data") == _joined_rule(field="network.dns.answers.data")


@pytest.mark.parametrize(
    ("field", "name"),
    [
        ("User", "principal.user.userid"),
        ('additional.fields["k"]', 'additional.fields["k"]'),
        ('security_result.detection_fields["k"]', 'security_result.detection_fields["k"]'),
    ],
)
def test_a_field_that_holds_one_value_keeps_its_lookup(field: str, name: str):
    # This is unchanged output, which the old code wrote too.
    lookup = f"$event1.{name} in %sigma_lists.legit nocase"
    assert _convert(field=field) == _plain_rule(f"{IMAGE} AND (NOT {lookup})")
    assert _convert("selection or not filter", field) == _plain_rule(f"({IMAGE} OR ((NOT {lookup})))")


LOGON = """
title: DC logon
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
    TargetUserName|endswith: '$'
    TargetUserName|expand: '%dc_accounts%'
  filter_main_dc: {IpAddress|expand: '%dc_addresses%'}
  filter_main_loopback:
    - IpAddress: ['127.0.0.1', '-']
    - IpAddress|startswith: 'fe80:'
  condition: selection and not 1 of filter_main_*
level: critical
"""
DNS = r"""
title: Script DNS
logsource: {product: windows, category: dns_query}
detection:
  selection:
    Image|endswith: ['\wscript.exe', '\cscript.exe']
    QueryName|contains: '.'
  filter_main_internal: {QueryName|expand: '%internal%'}
  filter_optional_trusted:
    - QueryName: ['a.test', 'b.test']
    - QueryName|endswith: ['.c.test', '.d.test']
  condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
level: low
"""
CONNECTION = r"""
title: CA connection
logsource: {category: network_connection, product: windows}
detection:
  selection: {Image|endswith: '\certsrv.exe', Initiated: 'true', DestinationPort: [389, 445]}
  filter_main_loopback: {DestinationIp: ['127.0.0.1', '::1']}
  filter_main_known: {DestinationIp|expand: '%legit%'}
  condition: selection and not 1 of filter_main_*
level: high
"""


def _not_any(field: str, *patterns: str) -> str:
    """The conditions that no value of the field matches a pattern, whose dots are escaped here."""
    escaped = [pattern.replace(".", r"\.") for pattern in patterns]
    return " AND ".join(f"all $event1.{field} != /{pattern}/ nocase" for pattern in escaped)


@pytest.mark.parametrize(
    ("rule", "name", "severity", "score", "event_type", "query", "field", "column"),
    [
        (
            LOGON,
            "DC logon",
            "Critical",
            90,
            "USER_LOGIN",
            # The lookup that isn't negated is on the same table.
            '$event1.metadata.product_event_type = "4624" nocase AND $event1.target.user.userid = /\\$$/ nocase AND '
            "($event1.target.user.userid in %t.dc_accounts nocase) AND "
            f"({_not_any('principal.ip', '^127.0.0.1$', '^-$')}) AND {_not_any('principal.ip', '^fe80:')}",
            "principal.ip",
            "dc_addresses",
        ),
        (
            DNS,
            "Script DNS",
            "Low",
            20,
            "NETWORK_DNS",
            r"$event1.principal.process.file.full_path = /\\wscript\.exe$|\\cscript\.exe$/ nocase AND "
            r"any $event1.network.dns.questions.name = /\./ nocase AND "
            f"({_not_any('network.dns.questions.name', '^a.test$', '^b.test$')}) AND "
            f"({_not_any('network.dns.questions.name', '.c.test$', '.d.test$')})",
            "network.dns.questions.name",
            "internal",
        ),
        (
            CONNECTION,
            "CA connection",
            "High",
            80,
            "NETWORK_CONNECTION",
            f'{IMAGE} AND $event1.network.direction = "OUTBOUND" AND '
            "($event1.target.port = 389 OR $event1.target.port = 445) AND "
            f"({_not_any('target.ip', '^127.0.0.1$', '^::1$')})",
            "target.ip",
            "legit",
        ),
    ],
)
def test_rules_in_the_form_of_sigmahqs(
    rule: str, name: str, severity: str, score: int, event_type: str, query: str, field: str, column: str
):
    # The rules in SigmaHQ's rules-placeholder folder that have such a filter, with fewer values.
    names = {name: f"t.{name}" for name in ("dc_accounts", "dc_addresses", "internal", "legit")}
    [converted] = _backend(mapping=names).convert(SigmaCollection.from_yaml(rule), "yara_l")
    assert (
        converted
        == f"""rule {name.lower().replace(" ", "_")} {{
  meta:
    rule_name = "{name}"
    severity = "{severity}"

  events:
    $event1.metadata.event_type = "{event_type}"
    {query}
    $event_id = $event1.metadata.id
    $listed = $event1.{field}
    $listed = %t.{column} nocase

  match:
    $event_id over 5m

  outcome:
    $risk_score = max({score})

  condition:
    $event1 and #t = 0
}}"""
    )


# What stays an error, and why.


def _several(reason: str, field: str = "target.ip") -> str:
    return (
        f"A negated lookup can't be written on the field {field!r}, which can hold several values: SecOps tests one "
        f"value at a time, so an event would still match when only some of its values are in the list. {reason}"
    )


ALWAYS = (
    "The backend can leave out such an event only for the whole rule, as in 'selection and not filter', and here the "
    "exclusion is only one of several ways to match, as in 'selection or not filter'"
)
ONLY_ONE = "The backend can leave out such events with only one lookup in a rule, and this rule has several"
USE_YARA_L = "No UDM search is known that leaves out such an event, but a YARA-L rule can: use the output format yara_l"
NOTHING_ELSE = (
    "The rule has nothing but an exclusion with a data table, on a field that can hold several values. Add a condition "
    "that says which events the rule is about"
)


def test_a_udm_search_says_that_a_yara_l_rule_can():
    assert _error(output_format="default") == _several(USE_YARA_L)


@FORMATS
@pytest.mark.parametrize(
    "condition",
    [
        "selection or not filter",
        "selection and (port or not filter)",
        "selection and (port or neq)",
        "not (selection and filter)",
        "selection and not with_port",
        "selection and not every",
        "selection and not (port and not neq)",
    ],
)
def test_an_exclusion_that_does_not_always_hold_is_refused(condition: str, output_format: str):
    assert _error(condition, output_format=output_format) == _several(ALWAYS)


@FORMATS
@pytest.mark.parametrize(
    "condition",
    [
        "selection and not filter and not source",
        "selection and not (filter or source)",
        "selection and not two",
        "selection and neq_two",
        "selection and not filter and neq",
    ],
)
def test_several_exclusions_are_refused(condition: str, output_format: str):
    assert _error(condition, output_format=output_format) == _several(ONLY_ONE)


def test_an_exclusion_that_always_holds_next_to_one_that_does_not():
    condition = "selection and not filter and (port or not source)"
    assert _error(condition) == _several(ALWAYS, "principal.ip")
    assert _error(condition, output_format="default") == _several(USE_YARA_L)


@FORMATS
def test_a_reference_list_is_refused(output_format: str):
    assert _error(mapping={"legit": "legit_list"}, output_format=output_format) == _several(
        "Only with a data table can the backend leave out such an event, and 'legit_list' names no column, as in "
        "table.column, so it is a reference list"
    )


@FORMATS
def test_nocase_with_regular_expressions_is_refused(output_format: str):
    assert _error(expression="{field} in regex %{id} nocase", output_format=output_format) == _several(
        'The backend can leave out such an event by joining the data table, but there SecOps doesn\'t accept "nocase" '
        "with a regular expression: remove it from the expression in the pipeline, and start the patterns in the data "
        "table with (?i) to ignore letter case"
    )


@FORMATS
@pytest.mark.parametrize(
    "field", ["security_result.risk_score", "security_result.action", "security_result.verdict_info.pwn"]
)
def test_a_field_that_does_not_hold_text_is_refused(field: str, output_format: str):
    reason = "Only on a field that holds text can the backend leave out such an event"
    assert _error(field=field, output_format=output_format) == _several(reason, field)


@pytest.mark.parametrize("condition", ["not filter", "neq", "not not neq"])
def test_a_rule_with_nothing_but_the_exclusion_is_refused(condition: str):
    # The event type filter doesn't count as a condition.
    assert _error(condition) == NOTHING_ELSE


def _without_image() -> ProcessingPipeline:
    """A pipeline that removes the condition on Image, after secops_udm renamed it."""
    condition = IncludeFieldCondition(["principal.process.file.full_path"])
    return ProcessingPipeline(
        [ProcessingItem(DropDetectionItemTransformation(), field_name_conditions=[condition])],
    )


@pytest.mark.parametrize("condition", ["selection and not filter", "selection or not filter"])
def test_a_rule_whose_other_conditions_a_pipeline_removed_is_refused(condition: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        new_backend(_pipeline(), _without_image()).convert(_rules(condition), "yara_l")
    assert str(excinfo.value) == NOTHING_ELSE


def test_an_or_with_one_part_left_is_that_part():
    rules = _rules("port and (selection or not filter)")
    assert new_backend(_pipeline(), _without_image()).convert(rules, "yara_l") == [_joined_rule(PORT)]


SEVERAL_CONDITIONS = (
    "A rule with several conditions can't leave out events with a data table on a field that can hold several values. "
    "Make a rule of each condition"
)


@pytest.mark.parametrize(
    "condition",
    [
        "[port, selection and not filter]",
        "[selection and not filter, port]",
        # Both conditions give the same query text.
        "[selection, selection and not filter]",
        "[selection and not filter, selection and not source]",
    ],
)
def test_a_rule_with_several_conditions_is_refused(condition: str):
    assert _error(condition) == SEVERAL_CONDITIONS


def test_a_rule_with_a_condition_that_gives_no_query_is_refused():
    # pySigma leaves out the first condition, and pairs the query of the second one with the first one's state.
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        new_backend(_pipeline(), _without_image()).convert(_rules("[selection, port and not filter]"), "yara_l")
    assert str(excinfo.value) == SEVERAL_CONDITIONS


def test_errors_are_collected():
    conditions = ["not filter", "selection or not filter", "[port, selection and not filter]"]
    backend = _backend(collect_errors=True)
    rules = SigmaCollection([_rule(condition) for condition in [*conditions, "selection and not filter"]])
    assert backend.convert(rules, "yara_l") == [_joined_rule()]
    assert [str(error) for _, error in backend.errors] == [NOTHING_ELSE, _several(ALWAYS), SEVERAL_CONDITIONS]


# The values that the join can see.


def _hides(field: str, shared: str, joined: str = "target.ip") -> str:
    return (
        f"The rule can't leave out events by the field {joined!r} with a data table, because another condition of the "
        f"rule, on {field!r}, is tested on one value of {shared!r} at a time. The exclusion would then look only at "
        "the values that meet that condition"
    )


def test_a_positive_lookup_on_the_same_field_is_refused():
    # An event with one address in "others" and another one in "legit" would be reported.
    error = _error("wanted and not filter", wanted="DestinationIp|expand: '%others%'")
    assert error == _hides("target.ip", "target.ip")


def test_a_comparison_in_the_same_repeated_message_is_refused():
    joined = "network.dns.questions.name"
    error = _error("wanted and not filter", field=joined, wanted="network.dns.questions.type|lt: 5")
    assert error == _hides("network.dns.questions.type", "network.dns.questions", joined)


def test_a_comparison_in_another_repeated_message_is_accepted():
    kind = "$event1.network.dns.questions.type"
    converted = _convert(
        "wanted and not filter", field="network.dns.answers.data", wanted="network.dns.questions.type|lt: 5"
    )
    assert converted == _joined_rule(f"({kind} < 5 AND {kind} != 0)", field="network.dns.answers.data")


def test_conditions_on_the_whole_list_of_the_field_are_accepted():
    # The text of a value that looks like a condition isn't one.
    converted = _convert("wanted and not filter", wanted="DestinationIp: ['1', 'x $event1.target.ip %x.y']")
    pattern = r"/^1$|^x \$event1\.target\.ip %x\.y$/ nocase"
    assert converted == _joined_rule(f"any $event1.target.ip = {pattern}")
    converted = _convert("wanted and not filter", wanted="DestinationIp|cidr: 10.0.0.0/8")
    assert converted == _joined_rule('net.ip_in_range_cidr(any $event1.target.ip, "10.0.0.0/8")')


def _callback(result: Callable[[Any], Any]) -> Any:
    return lambda rule, output_format, index, cond, query: result(query)


def test_the_name_of_the_field_is_compared_in_whole_parts():
    # target.ip_location is another list than target.ip, though its name starts with the same letters.
    text = '$event1.target.ip_location.city = "x"'
    [converted] = _backend().convert(_rules(), "yara_l", callback=_callback(lambda query: text))
    assert converted == _joined_rule(f"({text})")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend().convert(_rules(), "yara_l", callback=_callback(lambda query: '$event1.target.ip = "x"'))
    assert str(excinfo.value) == _hides("target.ip", "target.ip")


def _converted_with(text: str) -> list[str]:
    """The rule whose query a callback replaced with text. The checker doesn't read such text, so it isn't asked."""
    return SecOpsBackend(secops_udm_pipeline() + _pipeline()).convert(
        _rules(), "yara_l", callback=_callback(lambda query: text)
    )


@pytest.mark.parametrize("modifier", ["any", "ANY", "All"])
def test_any_and_all_are_read_in_any_letter_case(modifier: str):
    text = f'{modifier} $event1.target.ip = "x"'
    assert _converted_with(text) == [_joined_rule(f"({text})")]


@pytest.mark.parametrize("text", ['$EVENT1.target.ip = "x"', '%t.many $event1.target.ip = "x"'])
def test_other_text_in_front_of_the_field_does_not_hide_it(text: str):
    # A word that only ends in "any" isn't "any". That text isn't valid YARA-L, and is refused to be safe.
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _converted_with(text)
    assert str(excinfo.value) == _hides("target.ip", "target.ip")


def _other_lookup(expression: str) -> ProcessingPipeline:
    """A step that writes the placeholder others with its own text."""
    step = QueryExpressionPlaceholderTransformation(expression=expression, include=["others"], mapping=MAPPING)
    return ProcessingPipeline([ProcessingItem(step)])


# A word that only ends in "in" isn't "in". That text isn't valid YARA-L, and is refused to be safe.
@pytest.mark.parametrize("expression", ["{field} = %{id}", "{field} = $admin %{id}"])
def test_a_join_that_the_pipeline_writes_itself_is_refused(expression: str):
    # A row would have to match both joins, so the exclusion would miss events.
    backend = new_backend(_other_lookup(expression), _pipeline())
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(_rules("source and not filter"), "yara_l")
    assert str(excinfo.value) == (
        "The rule can't leave out events by the field 'target.ip' with a data table, because another condition of the "
        "rule already joins %other_lists.addresses. The backend writes only one join in a rule"
    )


@pytest.mark.parametrize("lookup", ["in regex", "in cidr", "IN", "in"])
def test_other_lookups_next_to_a_join_are_accepted(lookup: str):
    pipeline = secops_udm_pipeline() + _other_lookup("{field} " + lookup + " %{id}") + _pipeline()
    converted = SecOpsBackend(pipeline).convert(_rules("source and not filter"), "yara_l")
    assert converted == [_joined_rule(f"($event1.principal.ip {lookup} %other_lists.addresses)")]


# Names of tables.


@pytest.mark.parametrize(
    "name",
    [
        "event1",
        "Event1",
        "EVENT_ID",
        "event_id",
        "listed",
        "risk_score",
        "field_target_ip",
        "suppression_key",
        "window_start",
        "risk_entity_to_score_x",
    ],
)
def test_a_table_named_like_a_variable_is_refused(name: str):
    expected = (
        f"The data table {name!r} has the name of a variable of the YARA-L rule, so the rule can't count the rows of "
        "the table: give the table another name"
    )
    extra = "fields: [DestinationIp]\n"
    assert _error(extra=extra, mapping={"legit": f"{name}.legit"}) == expected
    # Without a mapping, the rule's own placeholder name is the name of the table and the column.
    rules = SigmaCollection.from_yaml(_yaml(extra=extra).replace("%legit%", f"%{name}.legit%"))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(mapping={}).convert(rules, "yara_l")
    assert str(excinfo.value) == expected


@pytest.mark.parametrize("variable", ["$sigma_lists", "$Sigma_Lists", "#sigma_lists", "#SIGMA_LISTS"])
def test_a_table_named_like_a_variable_in_the_pipelines_text_is_refused(variable: str):
    # The backend writes no such variable itself.
    backend = new_backend(_other_lookup("{field} = " + variable), _pipeline())
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(_rules("source and not filter"), "yara_l")
    assert str(excinfo.value) == (
        "The data table 'sigma_lists' has the name of a variable of the YARA-L rule, so the rule can't count the rows "
        "of the table: give the table another name"
    )


@pytest.mark.parametrize("name", ["field_target_ip", "event2", "event", "events", "group_ip", "_t", "env"])
def test_a_table_name_that_no_variable_has_is_accepted(name: str):
    # $env in a string of the rule isn't a variable, and without "fields" there is no $field_target_ip.
    converted = _convert(
        "wanted and not filter", wanted="Image: '$env:x \"$env/$env'", mapping={"legit": f"{name}.legit"}
    )
    query = '$event1.principal.process.file.full_path = "$env:x \\"$env/$env" nocase'
    assert converted == _joined_rule(query, f"$listed = %{name}.legit nocase", table=name)


@pytest.mark.parametrize("name", ["1lists", "9"])
def test_a_table_name_that_starts_with_a_digit_is_refused(name: str):
    assert _error(mapping={"legit": f"{name}.legit"}) == (
        f"The data table name {name!r} can't be written in the condition of a YARA-L rule: it must be ASCII letters, "
        "digits and underscores, and must not start with a digit"
    )


@FORMATS
@pytest.mark.parametrize("name", ["a.b.c", "a-b.c", "a.b-c", "a.", ".a", "a.b\n", "a.b = 0 or #x", "ä.b"])
def test_other_names_are_refused_before_anything_is_written(name: str, output_format: str):
    error = _error(mapping={"legit": name}, output_format=output_format)
    assert error.startswith("A negated query expression on the field 'target.ip' isn't supported by the SecOps backend")


EXCLUSION = TableExclusion("target.ip", "text", "t", "c")


@pytest.mark.parametrize(
    ("exclusion", "message"),
    [
        (TableExclusion("target.ip", "text", "t = 0 or #x", "c"), "data table name"),
        (TableExclusion("target.ip", "text", "t\n", "c"), "data table name"),
        (TableExclusion("target.ip", "text", "t", "c nocase"), "data table's column"),
        (TableExclusion("target.ip", "text", "t", "c\n"), "data table's column"),
        (TableExclusion("target.ip", "text", "t", ""), "data table's column"),
        (TableExclusion('target.ip = "" or $x', "text", "t", "c"), "Field name"),
        (TableExclusion("target.ip", "regex", "t", "c", nocase=True), "kind regex can't have nocase"),
        (TableExclusion("target.ip", "cidr", "t", "c", nocase=True), "kind cidr can't have nocase"),
    ],
)
def test_the_writer_checks_the_names_again(exclusion: TableExclusion, message: str):
    with pytest.raises(SigmaError, match=message):
        exclusion_lines(1, exclusion)


@pytest.mark.parametrize("table", ["t = 0 or #x", "1", "", "t.c"])
def test_the_condition_writer_checks_the_table_name_again(table: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="can't be written in the condition"):
        exclusion_condition(1, TableExclusion("target.ip", "text", table, "c"))


# An exclusion must never be lost.

LOST = (
    "The rule leaves out events by the field 'target.ip' with a data table, and the finished text doesn't have the "
    "lines for it: use the output format yara_l, whose own step must write the rule, and no step of a pipeline may "
    "change those lines"
)


def _format_backend(
    *steps: QueryPostprocessingItem, own_step: bool = True, output_format: str = "yara_l"
) -> SecOpsBackend:
    """A backend whose pipeline for an output format is the yara_l one, with more postprocessing steps at its end, or
    without the step that writes the rule."""
    # A pipeline of its own, so that the steps every backend uses aren't touched.
    own = yara_l_pipeline()
    if not own_step:
        own.postprocessing_items.clear()
    pipeline = own + ProcessingPipeline(postprocessing_items=list(steps))

    class Backend(SecOpsBackend):
        output_format_processing_pipeline = {
            **SecOpsBackend.output_format_processing_pipeline,
            output_format: pipeline,
        }

    return Backend(secops_udm_pipeline() + _pipeline())


def test_a_pipeline_without_the_yara_l_step_is_an_error():
    backend = _format_backend(own_step=False)
    # A rule without an exclusion loses nothing.
    line = '$event1.metadata.event_type = "NETWORK_CONNECTION"'
    assert backend.convert(_rules("selection"), "yara_l") == [f"{line}\n\n{IMAGE}"]
    with pytest.raises(SigmaTransformationError) as excinfo:
        backend.convert(_rules(), "yara_l")
    assert str(excinfo.value) == LOST


def test_the_default_format_is_an_error_when_its_fields_look_like_those_of_a_rule():
    with pytest.raises(SigmaTransformationError) as excinfo:
        _format_backend(own_step=False, output_format="default").convert(_rules(), "default")
    assert str(excinfo.value) == LOST


@pytest.mark.parametrize(
    ("pattern", "replacement"),
    [
        (r"legit nocase", "legit"),
        (r" and #\w+ = 0", ""),
        (r"#\w+ = 0", "#sigma_lists >= 0"),
        (r"#\w+ = 0", "#sigma_lists = 0 or $event1"),
        (r"\$event_id over 5m", "$listed over 5m"),
        (r"\$event_id = \$event1", "$event_id = $event2"),
        (r"    \$listed = %.*", "    // left out"),
        (r"\s+", " "),
    ],
)
def test_a_step_that_changes_the_lines_of_the_exclusion_is_an_error(pattern: str, replacement: str):
    step = QueryPostprocessingItem(ReplaceQueryTransformation(pattern=pattern, replacement=replacement))
    with pytest.raises(SigmaTransformationError) as excinfo:
        _format_backend(step).convert(_rules(), "yara_l")
    assert str(excinfo.value) == LOST


def test_a_step_that_adds_something_around_the_rule_is_accepted():
    step = QueryPostprocessingItem(EmbedQueryTransformation(prefix="// mine\n", suffix="\n"))
    assert _format_backend(step).convert(_rules(), "yara_l") == [f"// mine\n{_joined_rule()}\n"]


def test_a_result_that_is_not_text_has_no_exclusion():
    exclusion = TableExclusion("target.ip", "text", "sigma_lists", "legit", nocase=True)
    assert exclusion_is_written(_joined_rule(), 1, exclusion)
    assert not exclusion_is_written(None, 1, exclusion)
    assert not exclusion_is_written([_joined_rule()], 1, exclusion)


def test_a_step_or_callback_that_adds_to_the_query_keeps_the_exclusion():
    expected = [_joined_rule(f"({IMAGE} OR {PORT})")]
    step = QueryPostprocessingItem(EmbedQueryTransformation(prefix="", suffix=f" OR {PORT}"))
    # The step runs after the one that puts the event type in front of the query.
    backend = new_backend(_pipeline(), ProcessingPipeline(postprocessing_items=[step]))
    assert backend.convert(_rules(), "yara_l") == expected
    callback = _callback(lambda query: f"{query} OR {PORT}")
    assert _backend().convert(_rules(), "yara_l", callback=callback) == expected


def test_a_callback_that_drops_the_query_gives_no_rule():
    assert _backend().convert(_rules(), "yara_l", callback=_callback(lambda query: None)) == []


@pytest.mark.parametrize("inner_format", ["default", "yara_l"])
def test_a_callback_that_converts_the_same_rule_keeps_the_exclusion(inner_format: str):
    backend = _backend(collect_errors=True)
    rule = _rule()

    def convert_again(query: Any) -> Any:
        backend.convert_rule(rule, inner_format)
        return query

    # The second conversion fails, because the first one has renamed the fields, and it clears the record of queries
    # that need no parentheses. That one is safe to lose.
    assert backend.convert_rule(rule, "yara_l", _callback(convert_again)) == [_joined_rule(f"({IMAGE})")]
    assert len(backend.errors) == 1


def test_a_step_that_converts_the_same_rule_keeps_the_exclusion():
    plain, inner = _rule("selection"), _backend()

    class ConvertAgain(ReplaceQueryTransformation):
        def apply(self, rule: Any, query: Any) -> Any:
            detection, rule.detection = rule.detection, plain.detection
            # The rule has no exclusion now, so the one of the outer conversion isn't written into this one.
            assert inner.convert_rule(rule, "yara_l") == [_plain_rule(IMAGE)]
            rule.detection = detection
            return query

    step = QueryPostprocessingItem(ConvertAgain(pattern="", replacement=""))
    backend = new_backend(_pipeline(), ProcessingPipeline(postprocessing_items=[step]))
    assert backend.convert(_rules(), "yara_l") == [_joined_rule()]


# The record of a conversion belongs to that conversion.


def test_the_record_is_not_left_on_the_rule():
    backend, rule = _backend(), _rule()
    assert backend.convert_rule(rule, "yara_l") == [_joined_rule()]
    assert getattr(rule, EXCLUSION_ATTRIBUTE) is None
    # The same rule object, now without the filter.
    rule.detection = _rule("selection").detection
    assert backend.convert_rule(rule, "yara_l") == [_plain_rule(IMAGE)]


def test_a_failed_conversion_leaves_no_record():
    rule = _rule()
    with pytest.raises(SigmaTransformationError):
        _format_backend(own_step=False).convert_rule(rule, "yara_l")
    assert getattr(rule, EXCLUSION_ATTRIBUTE) is None
    # The same rule object, now without the filter.
    rule.detection = _rule("selection").detection
    assert _backend().convert_rule(rule, "yara_l") == [_plain_rule(IMAGE)]


def test_the_record_before_a_with_block_is_put_back_when_the_block_fails():
    rule = _rule()
    with handed_over(rule, EXCLUSION):
        with pytest.raises(ValueError, match="stop"), handed_over(rule, None):
            assert getattr(rule, EXCLUSION_ATTRIBUTE) is None
            raise ValueError("stop")
        assert getattr(rule, EXCLUSION_ATTRIBUTE) is EXCLUSION
    assert getattr(rule, EXCLUSION_ATTRIBUTE) is None


def test_a_rule_file_cannot_set_the_record():
    extra = f"{EXCLUSION_ATTRIBUTE}: {{field: target.ip, table: x, column: y}}\n_secops_joinable: [1]\n"
    assert _convert("selection", extra=extra) == _plain_rule(IMAGE)
    assert _convert(extra=extra) == _joined_rule()


# Which conditions hold for the whole rule.


def _lookup() -> ConditionFieldEqualsValueExpression:
    return ConditionFieldEqualsValueExpression("$event1.target.ip", SigmaQueryExpression(LOOKUP, "t.c"))


def _other() -> ConditionFieldEqualsValueExpression:
    return ConditionFieldEqualsValueExpression("$event1.principal.hostname", SigmaString("a"))


def _tree_error(tree: Any, backend: SecOpsBackend | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        (backend or SecOpsBackend()).convert_condition(tree, ConversionState())
    return str(excinfo.value)


@pytest.mark.parametrize("shared", [True, False])
def test_each_place_of_a_condition_in_the_tree_counts(shared: bool):
    # One place holds for the whole rule and the other doesn't. In a rule file each place has an object of its own, and
    # only a tree built in Python can have one object in both. Two objects are equal here.
    first = _lookup()
    second = first if shared else _lookup()
    assert first == second
    tree = ConditionAND([ConditionNOT([first]), ConditionOR([_other(), ConditionNOT([second])])])
    assert _tree_error(tree) == _several(ALWAYS)


def test_an_expansion_of_lookups_is_refused():
    expansion = SigmaExpansion([SigmaQueryExpression(LOOKUP, "t.c")])
    condition = ConditionFieldEqualsValueExpression("$event1.target.ip", expansion)
    assert _tree_error(ConditionAND([_other(), ConditionNOT([condition])])) == _several(ALWAYS)


def test_a_part_of_a_condition_is_not_taken_for_the_whole():
    part = ConditionAND([_other(), ConditionNOT([_lookup()])])

    class ConvertsParts(SecOpsBackend):
        def _or_written(self, cond: ConditionOR, state: ConversionState) -> Any:
            return self.convert_condition(cond.args[1], state)  # type: ignore[arg-type]

    assert _tree_error(ConditionOR([_other(), part]), ConvertsParts()) == _several(ALWAYS)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        SecOpsBackend().convert_condition_and(part, ConversionState())
    assert str(excinfo.value) == _several(ALWAYS)


def test_a_condition_with_very_many_lookups_is_read_once():
    # If each lookup were compared with all the others, this many would take minutes.
    count = 30_000
    tree = ConditionAND([_other(), *(ConditionNOT([_lookup()]) for _ in range(count))])
    assert len(SecOpsBackend()._joinable(tree)) == count


# Correlation rules.

BASE = _yaml(extra="name: base\n")
CORRELATION_ERROR = (
    "The rule 'base', which the correlation rule refers to, leaves out events with a data table on a field that can "
    "hold several values. That needs a match: section that groups by the event's ID, and a correlation rule groups by "
    "its own fields, so the rule can't be used in a correlation rule"
)


def test_a_correlation_rule_cannot_refer_to_such_a_rule():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend().convert(collection(BASE, correlation(rules="[base]", group_by="[SourceIp]")), "yara_l")
    assert str(excinfo.value) == CORRELATION_ERROR


def test_the_rule_itself_is_still_written_when_a_correlation_rule_refers_to_it():
    backend = _backend(collect_errors=True)
    rules = collection(BASE, correlation(rules="[base]", group_by="[SourceIp]", more="  generate: true\n"))
    assert backend.convert(rules, "yara_l") == [_joined_rule(meta='\n    name = "base"')]
    assert [str(error) for _, error in backend.errors] == [CORRELATION_ERROR]
    [base] = [rule for rule in rules.rules if isinstance(rule, SigmaRule)]
    assert getattr(base, EXCLUSION_ATTRIBUTE) is None


def test_the_docs_page_shows_what_the_backend_writes():
    page = DOCS_PAGE.read_text(encoding="utf-8")
    section = page.split("## Exclusions on a field that can hold several values\n")[1].split("\n## ")[0]
    [rule, pipeline] = re.findall(r"```yaml\n(.*?)```", section, re.DOTALL)
    [written] = re.findall(r"```text\n(.*?)\n```", section, re.DOTALL)
    backend = SecOpsBackend(secops_udm_pipeline() + ProcessingPipeline.from_yaml(pipeline))
    assert backend.convert(SigmaCollection.from_yaml(rule), "yara_l") == [written]
    assert rule_problems(written) == []
    joins = dict(re.findall(r"^\| `(\{field\} in [^`]*)` \| `([^`]*)` \|", section, re.MULTILINE))
    assert len(joins) == 4
    for expression, join in joins.items():
        converted = _convert(expression=expression, mapping={"legit": "table.column"})
        assert converted == _joined_rule(join=join, table="table")
