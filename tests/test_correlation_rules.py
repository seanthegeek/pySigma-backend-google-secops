"""Sigma correlation rules converted to YARA-L (#97).

Every test compares the whole rule, written out from the lines of its sections, and the backend of
tests/correlation_helpers.py also checks the form of each rule. The queries of temporal rules are evaluated on sample
events too, against the condition of the base rule. The Sigma side is
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md, and
the YARA-L side is Google's pages on the match, outcome and condition sections
(https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax and its neighbors).
"""

from collections.abc import Callable
from typing import Any

import pytest

from sigma.pipelines.secops.grouping import RECORDED_QUERIES_ATTRIBUTE
from sigma.pipelines.secops.yara_l_sections import MAX_OUTCOME_VARIABLES, MAX_VARIABLE_NAME_LENGTH
from sigma.processing.conditions import (
    IncludeFieldCondition,
    IsSigmaRuleCondition,
    LogsourceCondition,
    RuleProcessingItemAppliedCondition,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    ChangeLogsourceTransformation,
    DropDetectionItemTransformation,
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    SetStateTransformation,
)
from sigma.rule import SigmaRule
from tests.correlation_helpers import (
    GROUP_LINE,
    LOGIN,
    LOGIN_EVENTS,
    LOGIN_QUERY,
    LOGIN_TYPES,
    NETWORK,
    NETWORK_QUERY,
    NETWORK_TYPES,
    PROCESS,
    PROCESS_QUERY,
    PROCESS_TYPES,
    collection,
    convert,
    correlation,
    correlation_of,
    expected_rule,
    for_event,
    in_order,
    new_backend,
)
from tests.query_oracle import UnsupportedQuery, compile_query, sample_events, sigma_matches
from tests.yara_l_checker import event_query

# Types and operators


@pytest.mark.parametrize(
    ("condition", "written"),
    [
        ("{gte: 10}", "#event1 >= 10"),
        ("{gt: 10}", "#event1 > 10"),
        ("{gt: 0}", "#event1 > 0"),
        ("{lt: 10}", "$event1 and #event1 < 10"),
        ("{lte: 10}", "$event1 and #event1 <= 10"),
        ("{eq: 10}", "$event1 and #event1 = 10"),
        ("{neq: 10}", "$event1 and #event1 != 10"),
        # Google calls "#var >= m" bounded only for m > 0, so this needs the event variable.
        ("{gte: 0}", "$event1 and #event1 >= 0"),
        # The smallest numbers a group of events can meet.
        ("{lt: 2}", "$event1 and #event1 < 2"),
        ("{lte: 1}", "$event1 and #event1 <= 1"),
        ("{eq: 1}", "$event1 and #event1 = 1"),
        ("{neq: 0}", "$event1 and #event1 != 0"),
    ],
)
def test_event_count_with_each_operator(condition: str, written: str):
    assert convert(LOGIN, correlation(condition=condition)) == [expected_rule(LOGIN_EVENTS, written)]


OPERATORS = [("gte", ">="), ("gt", ">"), ("lt", "<"), ("lte", "<="), ("eq", "="), ("neq", "!=")]


@pytest.mark.parametrize(("operator", "written"), OPERATORS)
@pytest.mark.parametrize(
    ("type", "field", "set_line", "outcome"),
    [
        (
            "value_count",
            "target.user.userid",
            '$event1.target.user.userid != ""',
            "$value_count = count_distinct($event1.target.user.userid)",
        ),
        (
            "value_count",
            "target.port",
            "$event1.target.port != 0",
            "$value_count = count_distinct($event1.target.port)",
        ),
        (
            "value_sum",
            "network.sent_bytes",
            "$event1.network.sent_bytes != 0",
            "$value_sum = sum($event1.network.sent_bytes)",
        ),
        (
            "value_avg",
            "network.sent_bytes",
            "$event1.network.sent_bytes != 0",
            "$value_avg = window.avg($event1.network.sent_bytes, true)",
        ),
        (
            "value_median",
            "network.sent_bytes",
            "$event1.network.sent_bytes != 0",
            "$value_median = window.median($event1.network.sent_bytes, true)",
        ),
    ],
)
def test_each_value_type_with_each_operator(
    type: str, field: str, set_line: str, outcome: str, operator: str, written: str
):
    # The line that leaves out events without the field is there for every type and operator: such an event reads as
    # "" or 0, so a group without any value would meet a condition such as lt: 10.
    events = [LOGIN_TYPES, LOGIN_QUERY, set_line, GROUP_LINE]
    rule = correlation(type, condition=f"{{{operator}: 10, field: {field}}}")
    assert convert(LOGIN, rule) == [expected_rule(events, f"$event1 and ${type} {written} 10", outcome=[outcome])]


@pytest.mark.parametrize("operator", ["lt", "lte", "eq"])
@pytest.mark.parametrize(
    ("type", "function"), [("value_sum", "sum({})"), ("value_avg", "window.avg({}, true)"),
                           ("value_median", "window.median({}, true)")]
)  # fmt: skip
@pytest.mark.parametrize("field", ["security_result.verdict_info.source_count", "security_result.risk_score"])
def test_a_field_that_can_be_negative_can_have_any_sum_or_average(type: str, function: str, field: str, operator: str):
    # source_count is a signed number (int32) and risk_score a float, so -1 and 1 have the sum and the average 0.
    written = dict(OPERATORS)[operator]
    rule = correlation(type, condition=f"{{{operator}: 0, field: {field}}}")
    assert convert(LOGIN, rule) == [
        expected_rule(
            [LOGIN_TYPES, LOGIN_QUERY, f"$event1.{field} != 0", GROUP_LINE],
            f"$event1 and ${type} {written} 0",
            outcome=[f"${type} = {function.format(f'$event1.{field}')}"],
        )
    ]


@pytest.mark.parametrize("condition", ["lt: 2", "lte: 1", "eq: 1", "neq: 0", "gte: 0"])
def test_the_smallest_sum_of_an_unsigned_field_is_accepted(condition: str):
    operator, number = condition.split(": ")
    rule = correlation("value_sum", condition=f"{{{condition}, field: network.sent_bytes}}")
    assert convert(LOGIN, rule) == [
        expected_rule(
            [LOGIN_TYPES, LOGIN_QUERY, "$event1.network.sent_bytes != 0", GROUP_LINE],
            f"$event1 and $value_sum {dict(OPERATORS)[operator]} {number}",
            outcome=["$value_sum = sum($event1.network.sent_bytes)"],
        )
    ]


def test_the_counted_field_is_looked_up_in_the_base_rule():
    # DestinationPort is target.port only for the log source of the base rule; the correlation rule has none.
    rule = correlation("value_count", "[network]", condition="{gte: 5, field: DestinationPort}")
    assert convert(NETWORK, rule) == [
        expected_rule(
            [NETWORK_TYPES, NETWORK_QUERY, "$event1.target.port != 0", GROUP_LINE],
            "$event1 and $value_count >= 5",
            outcome=["$value_count = count_distinct($event1.target.port)"],
        )
    ]


def test_the_counted_field_can_be_a_list_of_one():
    rule = correlation("value_count", condition="{gte: 5, field: [target.user.userid]}")
    assert convert(LOGIN, rule) == [
        expected_rule(
            [LOGIN_TYPES, LOGIN_QUERY, '$event1.target.user.userid != ""', GROUP_LINE],
            "$event1 and $value_count >= 5",
            outcome=["$value_count = count_distinct($event1.target.user.userid)"],
        )
    ]


# Timespans


@pytest.mark.parametrize(
    ("timespan", "window"),
    [
        ("60s", "1m"),
        ("300s", "5m"),
        ("1m", "1m"),
        ("90m", "90m"),
        ("48h", "48h"),
        ("2880m", "2880m"),
        ("172800s", "2880m"),
        ("2d", "2d"),
        ("005m", "5m"),
    ],
)
def test_the_timespan_becomes_the_match_window(timespan: str, window: str):
    rule = correlation(timespan=timespan)
    assert convert(LOGIN, rule) == [
        expected_rule(LOGIN_EVENTS, "#event1 >= 10", match=f"$group_principal_ip over {window}")
    ]


# Group-by fields


def test_several_group_by_fields_of_every_kind():
    # Text, a whole number and an enum.
    rule = correlation(group_by="[principal.ip, target.port, network.ip_protocol]")
    assert convert(LOGIN, rule) == [
        expected_rule(
            [
                *LOGIN_EVENTS,
                "$group_target_port = $event1.target.port",
                "$group_network_ip_protocol = $event1.network.ip_protocol",
            ],
            "#event1 >= 10",
            match="$group_principal_ip, $group_target_port, $group_network_ip_protocol over 5m",
        )
    ]


@pytest.mark.parametrize(
    ("name", "rule", "types", "query", "field"),
    [
        ("process", PROCESS, PROCESS_TYPES, PROCESS_QUERY, "target.user.userid"),
        ("network", NETWORK, NETWORK_TYPES, NETWORK_QUERY, "principal.user.userid"),
    ],
)
def test_a_group_by_field_is_looked_up_in_the_base_rule(name: str, rule: str, types: str, query: str, field: str):
    assert convert(rule, correlation(rules=f"[{name}]", group_by="[User]")) == [
        expected_rule([types, query, f"$group_user = $event1.{field}"], "#event1 >= 10", match="$group_user over 5m")
    ]


def test_group_by_entries_for_one_field_are_written_once():
    rule = correlation(rules="[process]", group_by="[User, target.user.userid, User]")
    assert convert(PROCESS, rule) == [
        expected_rule(
            [PROCESS_TYPES, PROCESS_QUERY, "$group_user = $event1.target.user.userid"],
            "#event1 >= 10",
            match="$group_user over 5m",
        )
    ]


def test_group_by_as_a_single_name():
    assert convert(LOGIN, correlation(group_by="principal.ip")) == [expected_rule(LOGIN_EVENTS, "#event1 >= 10")]


def test_names_that_reduce_to_one_variable_name_are_kept_apart():
    # The aliases "src ip" and "src-ip" both become src_ip.
    aliases = "  aliases:\n    src ip: {login: principal.ip}\n    src-ip: {login: target.ip}\n"
    rule = correlation(group_by="['src ip', src-ip]", more=aliases)
    assert convert(LOGIN, rule) == [
        expected_rule(
            [
                LOGIN_TYPES,
                LOGIN_QUERY,
                "$group_src_ip = $event1.principal.ip",
                "$group_src_ip_2 = $event1.target.ip",
            ],
            "#event1 >= 10",
            match="$group_src_ip, $group_src_ip_2 over 5m",
        )
    ]


# Several base rules and aliases


def test_several_base_rules_share_one_event_variable():
    rule = correlation(rules="[login, network]")
    assert convert(LOGIN, NETWORK, rule) == [
        expected_rule(
            [
                f"((({LOGIN_TYPES}) AND ({LOGIN_QUERY})) OR (({NETWORK_TYPES}) AND ({NETWORK_QUERY})))",
                GROUP_LINE,
            ],
            "#event1 >= 10",
        )
    ]


def test_an_alias_names_a_field_for_each_rule():
    # User is a different field in the two rules, and the alias names the one field they share.
    aliases = "  aliases:\n    who: {process: principal.user.userid, network: User}\n"
    rule = correlation(rules="[process, network]", group_by="[who]", more=aliases)
    assert convert(PROCESS, NETWORK, rule) == [
        expected_rule(
            [
                f"((({PROCESS_TYPES}) AND ({PROCESS_QUERY})) OR (({NETWORK_TYPES}) AND ({NETWORK_QUERY})))",
                "$group_who = $event1.principal.user.userid",
            ],
            "#event1 >= 10",
            match="$group_who over 5m",
        )
    ]


@pytest.mark.parametrize("key", ["login", "9a1bbb01-1e9d-4a4a-8fd3-1a6c4c2a4a11", "{ID}"], ids=["name", "id", "upper"])
def test_an_alias_can_name_the_rule_by_name_or_id(key: str):
    rule_id = "9a1bbb01-1e9d-4a4a-8fd3-1a6c4c2a4a11"
    key = key.replace("{ID}", rule_id)
    login = LOGIN.replace("name: login", f"name: login\nid: {rule_id}")
    for reference in ("login", rule_id):
        rule = correlation(
            rules=f"[{reference}]", group_by="[who]", more=f"  aliases:\n    who: {{{key}: target.user.userid}}\n"
        )
        assert convert(login, rule) == [
            expected_rule(
                [LOGIN_TYPES, LOGIN_QUERY, "$group_who = $event1.target.user.userid"],
                "#event1 >= 10",
                match="$group_who over 5m",
            )
        ]


def test_an_alias_entry_for_a_rule_the_correlation_doesnt_use_is_ignored():
    aliases = "  aliases:\n    who: {login: target.user.userid, network: User}\n"
    assert convert(LOGIN, NETWORK, correlation(group_by="[who]", more=aliases))[-1] == expected_rule(
        [LOGIN_TYPES, LOGIN_QUERY, "$group_who = $event1.target.user.userid"],
        "#event1 >= 10",
        match="$group_who over 5m",
    )


def test_an_alias_no_group_by_uses_changes_nothing():
    aliases = "  aliases:\n    who: {login: Nope}\n"
    assert convert(LOGIN, correlation(more=aliases)) == [expected_rule(LOGIN_EVENTS, "#event1 >= 10")]


# The base rules' queries


def test_a_base_rule_with_several_conditions():
    base = LOGIN.replace(
        "  condition: sel", "  other: {metadata.product_event_type: '4771'}\n  condition: [sel, other]"
    )
    other = '$event1.metadata.product_event_type = "4771" nocase'
    assert convert(base, correlation()) == [
        expected_rule(
            [f"((({LOGIN_TYPES}) AND ({LOGIN_QUERY})) OR (({LOGIN_TYPES}) AND ({other})))", GROUP_LINE],
            "#event1 >= 10",
        )
    ]


def test_a_condition_the_pipeline_empties_adds_no_query():
    # The pipeline removes the field of the second condition, so only the first one has a query.
    base = LOGIN.replace("  condition: sel", "  other: {principal.hostname: x}\n  condition: [sel, other]")
    drop = ProcessingPipeline(
        [
            ProcessingItem(
                DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(["principal.hostname"])],
            )
        ]
    )
    assert new_backend(drop).convert(collection(base, correlation()), "yara_l") == [
        expected_rule(LOGIN_EVENTS, "#event1 >= 10")
    ]


@pytest.mark.parametrize(
    ("detection", "line"),
    [
        pytest.param(
            "{a: {principal.hostname: x}, b: {target.port: 1}, condition: a or b}",
            '($event1.principal.hostname = "x" nocase OR $event1.target.port = 1)',
            id="or",
        ),
        pytest.param(
            "{a: {principal.ip|cidr: 10.0.0.0/8}, condition: a}",
            'net.ip_in_range_cidr(any $event1.principal.ip, "10.0.0.0/8")',
            id="cidr",
        ),
        pytest.param(
            "{a: {principal.ip|cidr: 10.0.0.0/8}, condition: not a}",
            '(NOT net.ip_in_range_cidr(any $event1.principal.ip, "10.0.0.0/8"))',
            id="negated-cidr",
        ),
        pytest.param(
            "{a: {namespace: x}, condition: a}",
            '($event1.principal.namespace = "x" nocase OR $event1.src.namespace = "x" nocase OR '
            '$event1.target.namespace = "x" nocase)',
            id="grouped-alias",
        ),
        pytest.param(
            "{a: {principal.hostname: [x, y]}, condition: a}",
            "$event1.principal.hostname = /^x$|^y$/ nocase",
            id="value-list",
        ),
        pytest.param(
            # A value that looks like a field name stays as it is.
            "{a: {principal.hostname: '$event1.principal.ip'}, condition: a}",
            '$event1.principal.hostname = "$event1.principal.ip" nocase',
            id="value-like-a-field",
        ),
    ],
)
def test_the_base_rule_query_is_the_one_it_has_alone(detection: str, line: str):
    base = f"title: Base\nname: login\nlogsource: {{category: x}}\nevent_types: USER_LOGIN\ndetection: {detection}\n"
    assert convert(base, correlation()) == [expected_rule([LOGIN_TYPES, line, GROUP_LINE], "#event1 >= 10")]


def test_a_query_with_an_or_is_grouped_in_each_alternative():
    either = (
        "title: Either\nname: either\nlogsource: {category: x}\n"
        "detection: {a: {principal.hostname: x}, b: {target.port: 1}, condition: a or b}\n"
    )
    cidr = (
        "title: Cidr\nname: cidr\nlogsource: {category: x}\n"
        "detection: {a: {principal.ip|cidr: 10.0.0.0/8}, condition: a}\n"
    )
    # Neither rule has an event type.
    assert convert(either, cidr, correlation(rules="[either, cidr]")) == [
        expected_rule(
            [
                '(($event1.principal.hostname = "x" nocase OR $event1.target.port = 1) OR '
                '(net.ip_in_range_cidr(any $event1.principal.ip, "10.0.0.0/8")))',
                GROUP_LINE,
            ],
            "#event1 >= 10",
        )
    ]


def test_several_event_types_keep_their_parentheses():
    base = LOGIN.replace("event_types: USER_LOGIN", "event_types: [USER_LOGIN, USER_LOGOUT]")
    types = '($event1.metadata.event_type = "USER_LOGIN" OR $event1.metadata.event_type = "USER_LOGOUT")'
    assert convert(base, correlation()) == [expected_rule([types, LOGIN_QUERY, GROUP_LINE], "#event1 >= 10")]


def test_without_the_metadata_prefix_no_event_type_is_written():
    backend = new_backend(prepend_metadata=False)
    assert backend.convert(collection(LOGIN, NETWORK, correlation()), "yara_l") == [
        # The network rule isn't one of the correlation rule's rules, so it is converted as an ordinary rule.
        'rule sigma_network {\n  meta:\n    rule_name = "Network"\n    name = "network"\n\n  events:\n'
        "    $event1.target.port = 445\n\n"
        "  condition:\n    $event1\n}",
        expected_rule([LOGIN_QUERY, GROUP_LINE], "#event1 >= 10"),
    ]


# meta: and outcome:


def test_meta_and_the_risk_score_come_from_the_correlation_rule_only():
    base = LOGIN.replace("title: Failed login", "title: Failed login\nlevel: low\nauthor: Base\ntags: [attack.t1110]")
    extra = (
        "id: 7dc2dedd-7603-461a-bc13-15803d132355\ndescription: Many failures\nauthor: Someone\n"
        "date: 2026-12-24\ntags: [attack.t1078]\nlevel: high\nfalsepositives: [Typos]\n"
    )
    assert convert(base, correlation(extra=extra)) == [
        expected_rule(
            LOGIN_EVENTS,
            "#event1 >= 10",
            outcome=["$risk_score = max(80)"],
            meta=[
                'id = "7dc2dedd-7603-461a-bc13-15803d132355"',
                'description = "Many failures"',
                'author = "Someone"',
                'date = "2026-12-24"',
                'tags = "attack.t1078"',
                'severity = "High"',
                'technique = "T1078"',
                'false_positives = "Typos"',
            ],
        )
    ]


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
def test_the_risk_score_of_each_level_is_aggregated(level: str, severity: str, score: int):
    assert convert(LOGIN, correlation(extra=f"level: {level}\n")) == [
        expected_rule(
            LOGIN_EVENTS,
            "#event1 >= 10",
            outcome=[f"$risk_score = max({score})"],
            meta=[f'severity = "{severity}"'],
        )
    ]


def test_outcome_lists_the_fields_of_every_rule_except_the_group_by_fields():
    process = PROCESS.replace("detection:", "fields: [CommandLine, User, principal.hostname]\ndetection:")
    network = NETWORK.replace("detection:", "fields: [User, principal.hostname, DestinationPort]\ndetection:")
    # The correlation rule's own User is a different field in each of the two rules, both already listed.
    rule = correlation(
        rules="[process, network]", group_by="[target.port]", extra="fields: [User, target.ip]\nlevel: high\n"
    )
    assert convert(process, network, rule) == [
        expected_rule(
            [
                f"((({PROCESS_TYPES}) AND ({PROCESS_QUERY})) OR (({NETWORK_TYPES}) AND ({NETWORK_QUERY})))",
                "$group_target_port = $event1.target.port",
            ],
            "#event1 >= 10",
            match="$group_target_port over 5m",
            meta=[
                'severity = "High"',
                'fields = "$event1.target.user.userid, $event1.target.ip, $event1.principal.user.userid"',
            ],
            outcome=[
                "$risk_score = max(80)",
                "$field_target_process_command_line = array_distinct($event1.target.process.command_line)",
                "$field_target_user_userid = array_distinct($event1.target.user.userid)",
                "$field_principal_hostname = array_distinct($event1.principal.hostname)",
                "$field_principal_user_userid = array_distinct($event1.principal.user.userid)",
                "$field_target_ip = array_distinct($event1.target.ip)",
            ],
        )
    ]


def test_the_outcome_section_has_at_most_20_variables_and_the_needed_ones_come_first():
    names = [f"{noun}.{field}" for noun in ("principal", "target") for field in
             ("hostname", "port", "mac", "url", "namespace", "application", "administrative_domain", "asset_id",
              "email", "resource.name", "file.full_path")]  # fmt: skip
    assert len(names) == 22
    rule = correlation(
        "value_sum", condition="{gt: 1, field: network.sent_bytes}", extra="level: low\nfields: [target.ip]\n"
    )
    base = LOGIN.replace("detection:", f"fields: [{', '.join(names)}]\ndetection:")
    outcome = ["$risk_score = max(20)", "$value_sum = sum($event1.network.sent_bytes)"]
    outcome += [f"$field_{name.replace('.', '_')} = array_distinct($event1.{name})" for name in names[:18]]
    assert len(outcome) == MAX_OUTCOME_VARIABLES == 20
    assert convert(base, rule) == [
        expected_rule(
            [LOGIN_TYPES, LOGIN_QUERY, "$event1.network.sent_bytes != 0", GROUP_LINE],
            "$event1 and $value_sum > 1",
            meta=['severity = "Low"', 'fields = "$event1.target.ip"'],
            outcome=outcome,
        )
    ]


# generate, and several conversions


LOGIN_RULE = (
    'rule failed_login {\n  meta:\n    rule_name = "Failed login"\n    name = "login"\n\n  events:\n'
    f"    {LOGIN_TYPES}\n    {LOGIN_QUERY}\n\n  condition:\n    $event1\n}}"
)
CORRELATED = expected_rule(LOGIN_EVENTS, "#event1 >= 10")


@pytest.mark.parametrize(
    ("generate", "rules"), [("true", [LOGIN_RULE, CORRELATED]), ("false", [CORRELATED])], ids=["true", "false"]
)
def test_generate_decides_whether_the_base_rule_is_written_too(generate: str, rules: list[str]):
    assert convert(LOGIN, correlation(more=f"  generate: {generate}\n")) == rules


def test_two_correlation_rules_can_use_one_base_rule():
    second = correlation(condition="{gt: 3}", timespan="1h")
    assert convert(LOGIN, correlation(), second) == [
        CORRELATED,
        expected_rule(LOGIN_EVENTS, "#event1 > 3", match="$group_principal_ip over 1h"),
    ]


def test_a_backend_can_convert_several_collections():
    backend = new_backend()
    for _ in range(2):
        assert backend.convert(collection(LOGIN, correlation()), "yara_l") == [CORRELATED]
        assert backend.convert(collection(LOGIN)) == [
            'metadata.event_type = "USER_LOGIN" AND metadata.product_event_type = "4625" nocase'
        ]
        assert backend.convert(collection(LOGIN), "yara_l") == [LOGIN_RULE]


def test_the_base_rules_keep_their_own_conversion():
    rules = collection(LOGIN, NETWORK, correlation(rules="[login, network]"))
    backend = new_backend()
    backend.convert(rules, "yara_l")
    login, network = (rule for rule in rules.rules if rule is not correlation_of(rules))
    for rule, query in ((login, LOGIN_QUERY), (network, NETWORK_QUERY)):
        assert rule.get_conversion_result() == [query]
        assert getattr(rule, RECORDED_QUERIES_ATTRIBUTE) == frozenset({query})


def test_converting_without_convert():
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    assert backend.convert_rule(rules.rules[0], "yara_l") == []
    assert backend.convert_correlation_rule(correlation_of(rules), "yara_l") == [CORRELATED]


# Temporal types

BOTH = "$event1 and $event2"
ALL_THREE = "$event1 and $event2 and $event3"
NETWORK_EVENTS = [NETWORK_TYPES, NETWORK_QUERY, GROUP_LINE]
PROCESS_EVENTS = [PROCESS_TYPES, PROCESS_QUERY, GROUP_LINE]


def test_a_temporal_rule():
    rule = correlation("temporal", "[process, network]", "[User]", condition="null", extra="level: high\n")
    assert convert(PROCESS, NETWORK, rule) == [
        """rule sigma_correlated {
  meta:
    rule_name = "Correlated"
    severity = "High"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    $event1.target.process.command_line = "whoami" nocase
    $group_user = $event1.target.user.userid
    $event2.metadata.event_type = "NETWORK_CONNECTION"
    $event2.target.port = 445
    $group_user = $event2.principal.user.userid

  match:
    $group_user over 5m

  outcome:
    $risk_score = max(80)

  condition:
    $event1 and $event2
}"""
    ]


def test_a_temporal_ordered_rule_with_three_rules():
    rule = correlation("temporal_ordered", "[login, process, network]", timespan="1h", condition="null")
    assert convert(LOGIN, PROCESS, NETWORK, rule) == [
        """rule sigma_correlated {
  meta:
    rule_name = "Correlated"

  events:
    $event1.metadata.event_type = "USER_LOGIN"
    $event1.metadata.product_event_type = "4625" nocase
    $group_principal_ip = $event1.principal.ip
    $event2.metadata.event_type = "PROCESS_LAUNCH"
    $event2.target.process.command_line = "whoami" nocase
    $group_principal_ip = $event2.principal.ip
    $event3.metadata.event_type = "NETWORK_CONNECTION"
    $event3.target.port = 445
    $group_principal_ip = $event3.principal.ip
    $event1.metadata.event_timestamp.seconds <= $event2.metadata.event_timestamp.seconds
    $event2.metadata.event_timestamp.seconds <= $event3.metadata.event_timestamp.seconds

  match:
    $group_principal_ip over 1h

  condition:
    $event1 and $event2 and $event3
}"""
    ]


@pytest.mark.parametrize("type", ["temporal", "temporal_ordered"])
@pytest.mark.parametrize(
    "condition",
    ["null", "{gte: 2}", "{gt: 1}", "{eq: 2}", "{neq: 1}", "login and network", "network and login",
     "(login and network)", "login and (network and login)"],
)  # fmt: skip
def test_conditions_that_need_both_rules(type: str, condition: str):
    # The order is the one of rules, whatever the order of the condition: "the events appear in the order provided in
    # the rule attribute", the specification's section on temporal_ordered.
    events = [*LOGIN_EVENTS, *for_event(2, *NETWORK_EVENTS)]
    if type == "temporal_ordered":
        events.append(in_order(1))
    assert convert(LOGIN, NETWORK, correlation(type, "[login, network]", condition=condition)) == [
        expected_rule(events, BOTH)
    ]


@pytest.mark.parametrize("condition", ["{gte: 3}", "{gt: 2}", "{eq: 3}", "network and (login and process)"])
def test_conditions_that_need_three_rules(condition: str):
    rule = correlation("temporal", "[process, login, network]", condition=condition)
    assert convert(LOGIN, NETWORK, PROCESS, rule) == [
        expected_rule([*PROCESS_EVENTS, *for_event(2, *LOGIN_EVENTS), *for_event(3, *NETWORK_EVENTS)], ALL_THREE)
    ]


def test_without_rules_the_order_is_the_one_of_the_condition():
    rule = correlation("temporal_ordered", condition="network and (login and network)").replace(
        "  rules: [login]\n", ""
    )
    assert "rules:" not in rule
    assert convert(LOGIN, NETWORK, rule) == [
        expected_rule([*NETWORK_EVENTS, *for_event(2, *LOGIN_EVENTS), in_order(1)], BOTH)
    ]


@pytest.mark.parametrize("type", ["temporal", "temporal_ordered"])
@pytest.mark.parametrize("condition", ["null", "{gte: 1}", "{gte: 0}", "{gt: 0}", "{eq: 1}", "{lte: 1}", "{lt: 2}",
                                       "{neq: 0}", "login"])  # fmt: skip
def test_a_temporal_rule_with_one_rule_needs_one_event(type: str, condition: str):
    # All of one rule: any event it matches, once for each group and window. There is no order to check.
    login = LOGIN.replace("detection:", "fields: [target.ip]\ndetection:")
    assert convert(login, correlation(type, "[login]", condition=condition)) == [
        expected_rule(LOGIN_EVENTS, "$event1", outcome=["$field_target_ip = array_distinct($event1.target.ip)"])
    ]


PROCESS_OR_NETWORK = (
    f"((({PROCESS_TYPES}) AND ({PROCESS_QUERY})) OR (({NETWORK_TYPES}) AND ({NETWORK_QUERY})))"  # one events: line
)


@pytest.mark.parametrize(
    "condition",
    ["process or network", "network or process", "(network) or (process)", "{gte: 1}", "{gte: 0}", "{gt: 0}",
     "{neq: 0}", "{neq: 3}", "{lte: 2}", "{lt: 3}"],
)  # fmt: skip
def test_conditions_that_any_rule_meets_give_one_event(condition: str):
    # The same events: lines as an event_count of the two rules.
    process = PROCESS.replace("detection:", "fields: [CommandLine, target.ip]\ndetection:")
    network = NETWORK.replace("detection:", "fields: [target.ip, DestinationPort]\ndetection:")
    rule = correlation(
        "temporal", "[process, network]", condition=condition, extra="level: high\nfields: [User, target.url]\n"
    )
    assert convert(process, network, rule) == [
        expected_rule(
            [PROCESS_OR_NETWORK, GROUP_LINE],
            "$event1",
            meta=[
                'severity = "High"',
                'fields = "$event1.target.user.userid, $event1.target.url, $event1.principal.user.userid"',
            ],
            outcome=[
                "$risk_score = max(80)",
                "$field_target_process_command_line = array_distinct($event1.target.process.command_line)",
                "$field_target_ip = array_distinct($event1.target.ip)",
                "$field_target_port = array_distinct($event1.target.port)",
                "$field_target_user_userid = array_distinct($event1.target.user.userid)",
                "$field_target_url = array_distinct($event1.target.url)",
                "$field_principal_user_userid = array_distinct($event1.principal.user.userid)",
            ],
        )
    ]


@pytest.mark.parametrize("condition", ["login or process or network", "network or (process or login)", "{gte: 1}"])
def test_any_of_three_rules(condition: str):
    # "or" between events isn't used, which SecOps accepts for two events only (#55, C6).
    rule = correlation("temporal", "[login, process, network]", condition=condition)
    line = PROCESS_OR_NETWORK.replace("((", f"((({LOGIN_TYPES}) AND ({LOGIN_QUERY})) OR (", 1)
    assert convert(LOGIN, PROCESS, NETWORK, rule) == [expected_rule([line, GROUP_LINE], "$event1")]


@pytest.mark.parametrize("type", ["temporal", "temporal_ordered"])
@pytest.mark.parametrize(
    "condition", ["login and (process or network)", "(network or process) and login", "login and (process or network) "
                  "and login"]
)  # fmt: skip
def test_a_rule_and_an_or_group(type: str, condition: str):
    # The alias is one field in the login event and another in the two that share an event variable.
    process = PROCESS.replace("detection:", "fields: [CommandLine]\ndetection:")
    aliases = "  aliases:\n    host: {login: principal.hostname, process: target.hostname, network: target.hostname}\n"
    rule = correlation(
        type, "[login, process, network]", "[host]", condition=condition, more=aliases, extra="fields: [target.ip]\n"
    )
    events = [
        LOGIN_TYPES,
        LOGIN_QUERY,
        "$group_host = $event1.principal.hostname",
        *for_event(2, PROCESS_OR_NETWORK, "$group_host = $event1.target.hostname"),
    ]
    if type == "temporal_ordered":
        events.append(in_order(1))
    assert convert(LOGIN, process, NETWORK, rule) == [
        expected_rule(
            events,
            BOTH,
            match="$group_host over 5m",
            meta=['fields = "$event1.target.ip, $event2.target.ip"'],
            outcome=[
                "$field_target_process_command_line_event2 = array_distinct($event2.target.process.command_line)",
                "$field_target_ip_event1 = array_distinct($event1.target.ip)",
                "$field_target_ip_event2 = array_distinct($event2.target.ip)",
            ],
        )
    ]


def test_an_or_group_follows_the_order_of_the_rules():
    rule = correlation("temporal_ordered", "[process, network, login]", condition="login and (network or process)")
    assert convert(LOGIN, PROCESS, NETWORK, rule) == [
        expected_rule([PROCESS_OR_NETWORK, GROUP_LINE, *for_event(2, *LOGIN_EVENTS), in_order(1)], BOTH)
    ]


def test_without_rules_an_or_group_comes_where_the_condition_names_it():
    rule = correlation("temporal_ordered", condition="(process or network) and login")
    rule = rule.replace("  rules: [login]\n", "")
    assert "rules:" not in rule
    assert convert(LOGIN, PROCESS, NETWORK, rule) == [
        expected_rule([PROCESS_OR_NETWORK, GROUP_LINE, *for_event(2, *LOGIN_EVENTS), in_order(1)], BOTH)
    ]


def test_every_condition_of_a_rule_in_an_or_group_is_an_alternative():
    login = LOGIN.replace(
        "  condition: sel\n", "  other: {metadata.product_event_type: '4771'}\n  condition: [sel, other]\n"
    )
    other = LOGIN_QUERY.replace("4625", "4771")
    alternatives = [
        f"(({LOGIN_TYPES}) AND ({LOGIN_QUERY}))",
        f"(({LOGIN_TYPES}) AND ({other}))",
        f"(({NETWORK_TYPES}) AND ({NETWORK_QUERY}))",
    ]
    assert convert(login, NETWORK, correlation("temporal", "[login, network]", condition="login or network")) == [
        expected_rule([f"({' OR '.join(alternatives)})", GROUP_LINE], "$event1")
    ]


@pytest.mark.parametrize(
    ("rules", "window"), [("[login, network]", "after $event1"), ("[network, login]", "before $event1")]
)
@pytest.mark.parametrize(
    "condition", ["login and not network", "not network and login", "login and not network and login"]
)
def test_a_rule_that_must_not_match(rules: str, window: str, condition: str):
    # The event that must exist is the first, whatever the order, and the window starts or ends at it. Only its fields
    # are listed, though both rules and the correlation rule name some. DestinationPort is a UDM field only for the
    # network rule, so it stays as it is, as any field without a mapping does.
    login = LOGIN.replace("detection:", "fields: [target.ip, principal.ip]\ndetection:")
    network = NETWORK.replace("detection:", "fields: [DestinationPort, target.ip]\ndetection:")
    rule = correlation(
        "temporal_ordered", rules, condition=condition, extra="level: medium\nfields: [target.url, DestinationPort]\n"
    )
    assert convert(login, network, rule) == [
        f"""rule sigma_correlated {{
  meta:
    rule_name = "Correlated"
    severity = "Medium"
    fields = "$event1.target.url, $event1.DestinationPort"

  events:
    $event1.metadata.event_type = "USER_LOGIN"
    $event1.metadata.product_event_type = "4625" nocase
    $group_principal_ip = $event1.principal.ip
    $event2.metadata.event_type = "NETWORK_CONNECTION"
    $event2.target.port = 445
    $group_principal_ip = $event2.principal.ip

  match:
    $group_principal_ip over 5m {window}

  outcome:
    $risk_score = max(50)
    $field_target_ip_event1 = array_distinct($event1.target.ip)
    $field_target_url_event1 = array_distinct($event1.target.url)

  condition:
    $event1 and !$event2
}}"""
    ]


NOTHING = "$event1 and !$event2"


@pytest.mark.parametrize(
    "condition", ["login and not (process or network)", "login and not network and not process",
                  "not process and (login and not (network))"]
)  # fmt: skip
def test_several_rules_that_must_not_match_share_an_event(condition: str):
    aliases = "  aliases:\n    host: {login: principal.hostname, process: target.hostname, network: target.hostname}\n"
    rule = correlation(
        "temporal_ordered", "[login, process, network]", "[host]", "48h", condition=condition, more=aliases
    )
    assert convert(LOGIN, PROCESS, NETWORK, rule) == [
        expected_rule(
            [
                LOGIN_TYPES,
                LOGIN_QUERY,
                "$group_host = $event1.principal.hostname",
                *for_event(2, PROCESS_OR_NETWORK, "$group_host = $event1.target.hostname"),
            ],
            NOTHING,
            match="$group_host over 48h after $event1",
        )
    ]


@pytest.mark.parametrize(
    ("rules", "window"),
    [("[process, network, login]", "after $event1"), ("[login, process, network]", "before $event1")],
)
def test_an_or_group_and_a_rule_that_must_not_match(rules: str, window: str):
    rule = correlation("temporal_ordered", rules, condition="(process or network) and not login")
    assert convert(LOGIN, PROCESS, NETWORK, rule) == [
        expected_rule(
            [PROCESS_OR_NETWORK, GROUP_LINE, *for_event(2, *LOGIN_EVENTS)],
            NOTHING,
            match=f"$group_principal_ip over 5m {window}",
        )
    ]


@pytest.mark.parametrize(
    ("condition", "window"), [("login and not network", "after"), ("not network and login", "before")]
)
def test_without_rules_a_not_covers_the_side_the_condition_names_it_on(condition: str, window: str):
    rule = correlation("temporal_ordered", condition=condition).replace("  rules: [login]\n", "")
    assert "rules:" not in rule
    assert convert(LOGIN, NETWORK, rule) == [
        expected_rule(
            [*LOGIN_EVENTS, *for_event(2, *NETWORK_EVENTS)],
            NOTHING,
            match=f"$group_principal_ip over 5m {window} $event1",
        )
    ]


def test_group_by_fields_can_differ_between_the_events():
    # User is another field in each rule, the alias peer names one for each, and principal.ip is the same in both.
    aliases = "  aliases:\n    peer: {process: principal.hostname, network: target.hostname}\n"
    rule = correlation("temporal", "[network, process]", "[User, peer, principal.ip]", condition="null", more=aliases)
    assert convert(PROCESS, NETWORK, rule) == [
        expected_rule(
            [
                NETWORK_TYPES,
                NETWORK_QUERY,
                "$group_user = $event1.principal.user.userid",
                "$group_peer = $event1.target.hostname",
                GROUP_LINE,
                *for_event(2, PROCESS_TYPES, PROCESS_QUERY),
                "$group_user = $event2.target.user.userid",
                "$group_peer = $event2.principal.hostname",
                *for_event(2, GROUP_LINE),
            ],
            BOTH,
            match="$group_user, $group_peer, $group_principal_ip over 5m",
        )
    ]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        # Whole numbers of different sizes, and the same list of names in two places.
        ("principal.port", "network.sent_bytes"),
        ("principal.platform", "target.platform"),
    ],
)
def test_fields_of_one_kind_can_be_joined(first: str, second: str):
    aliases = f"  aliases:\n    both: {{login: {first}, network: {second}}}\n"
    assert convert(
        LOGIN, NETWORK, correlation("temporal", "[login, network]", "[both]", condition="null", more=aliases)
    ) == [
        expected_rule(
            [
                LOGIN_TYPES,
                LOGIN_QUERY,
                f"$group_both = $event1.{first}",
                *for_event(2, NETWORK_TYPES, NETWORK_QUERY),
                f"$group_both = $event2.{second}",
            ],
            BOTH,
            match="$group_both over 5m",
        )
    ]


def test_entries_that_are_one_field_in_only_one_event_are_kept_apart():
    # In the process rule User and target.user.userid are one field, and in the network rule two.
    rule = correlation("temporal", "[process, network]", "[User, target.user.userid]", condition="null")
    assert convert(PROCESS, NETWORK, rule) == [
        expected_rule(
            [
                PROCESS_TYPES,
                PROCESS_QUERY,
                "$group_user = $event1.target.user.userid",
                "$group_target_user_userid = $event1.target.user.userid",
                *for_event(2, NETWORK_TYPES, NETWORK_QUERY),
                "$group_user = $event2.principal.user.userid",
                "$group_target_user_userid = $event2.target.user.userid",
            ],
            BOTH,
            match="$group_user, $group_target_user_userid over 5m",
        )
    ]


def test_outcome_lists_each_events_fields_with_the_event_in_the_name():
    process = PROCESS.replace("detection:", "fields: [CommandLine, User, target.ip]\ndetection:")
    network = NETWORK.replace("detection:", "fields: [DestinationPort, target.user.userid, User]\ndetection:")
    rule = correlation(
        "temporal", "[process, network]", "[User]", condition="null", extra="fields: [target.ip, User, Nope]\n"
    )
    # User is a group-by field, so it is left out of both events: target.user.userid in the first and
    # principal.user.userid in the second. target.user.userid in the second event is another value.
    assert convert(process, network, rule) == [
        expected_rule(
            [
                PROCESS_TYPES,
                PROCESS_QUERY,
                "$group_user = $event1.target.user.userid",
                *for_event(2, NETWORK_TYPES, NETWORK_QUERY),
                "$group_user = $event2.principal.user.userid",
            ],
            BOTH,
            match="$group_user over 5m",
            meta=[
                'fields = "$event1.target.ip, $event1.target.user.userid, $event1.Nope, $event2.target.ip, '
                '$event2.principal.user.userid, $event2.Nope"'
            ],
            outcome=[
                "$field_target_process_command_line_event1 = array_distinct($event1.target.process.command_line)",
                "$field_target_ip_event1 = array_distinct($event1.target.ip)",
                "$field_target_port_event2 = array_distinct($event2.target.port)",
                "$field_target_user_userid_event2 = array_distinct($event2.target.user.userid)",
                "$field_target_ip_event2 = array_distinct($event2.target.ip)",
            ],
        )
    ]


def test_the_limit_of_20_outcome_variables_covers_all_events():
    names = ["hostname", "port", "mac", "url", "namespace", "application", "administrative_domain", "asset_id",
             "email", "resource.name", "file.full_path"]  # fmt: skip
    fields = [f"target.{name}" for name in names]
    listed = f"fields: [{', '.join(fields)}]\ndetection:"
    rule = correlation("temporal", "[login, network]", condition="null", extra="level: low\n")
    outcome = ["$risk_score = max(20)"]
    outcome += [f"$field_{name.replace('.', '_')}_event1 = array_distinct($event1.{name})" for name in fields]
    outcome += [f"$field_{name.replace('.', '_')}_event2 = array_distinct($event2.{name})" for name in fields[:8]]
    assert len(outcome) == MAX_OUTCOME_VARIABLES
    assert convert(LOGIN.replace("detection:", listed), NETWORK.replace("detection:", listed), rule) == [
        expected_rule([*LOGIN_EVENTS, *for_event(2, *NETWORK_EVENTS)], BOTH, meta=['severity = "Low"'], outcome=outcome)
    ]


def test_a_field_whose_name_is_too_long_with_the_event_is_left_out():
    # With field_ in front the name has 61 characters, and with _event1 it would have 68.
    long = "principal.process.parent_process.file.exif_info.product"
    variable = f"field_{long.replace('.', '_')}"
    assert len(variable) + len("_event1") > MAX_VARIABLE_NAME_LENGTH >= len(variable)
    login = LOGIN.replace("detection:", f"fields: [{long}, target.ip]\ndetection:")
    assert convert(login, NETWORK, correlation("temporal", "[login, network]", condition="null")) == [
        expected_rule(
            [*LOGIN_EVENTS, *for_event(2, *NETWORK_EVENTS)],
            BOTH,
            outcome=["$field_target_ip_event1 = array_distinct($event1.target.ip)"],
        )
    ]
    # With one event the name fits.
    assert convert(login, correlation()) == [
        expected_rule(
            LOGIN_EVENTS,
            "#event1 >= 10",
            outcome=[
                f"${variable} = array_distinct($event1.{long})",
                "$field_target_ip = array_distinct($event1.target.ip)",
            ],
        )
    ]


@pytest.mark.parametrize(
    ("detection", "types", "lines"),
    [
        pytest.param(
            "{a: {principal.ip|cidr: 10.0.0.0/8}, condition: not a}",
            "USER_LOGIN",
            [LOGIN_TYPES, '(NOT net.ip_in_range_cidr(any $event1.principal.ip, "10.0.0.0/8"))'],
            id="cidr",
        ),
        pytest.param(
            "{a: {principal.ip|cidr: 10.0.0.0/8}, b: {target.port|gt: 5}, condition: a or b}",
            "USER_LOGIN",
            [LOGIN_TYPES, '(net.ip_in_range_cidr(any $event1.principal.ip, "10.0.0.0/8") OR $event1.target.port > 5)'],
            id="or",
        ),
        pytest.param(
            "{a: {target.port: 1}, b: {target.port: 2}, condition: [a, b]}",
            "USER_LOGIN",
            [f"((({LOGIN_TYPES}) AND ($event1.target.port = 1)) OR (({LOGIN_TYPES}) AND ($event1.target.port = 2)))"],
            id="several-conditions",
        ),
        pytest.param(
            "{a: {target.port: 1}, condition: a}",
            "[USER_LOGIN, USER_LOGOUT]",
            [
                '($event1.metadata.event_type = "USER_LOGIN" OR $event1.metadata.event_type = "USER_LOGOUT")',
                "$event1.target.port = 1",
            ],
            id="several-event-types",
        ),
        pytest.param(
            "{a: {namespace: x}, condition: a}",
            None,
            [
                '($event1.principal.namespace = "x" nocase OR $event1.src.namespace = "x" nocase OR '
                '$event1.target.namespace = "x" nocase)'
            ],
            id="grouped-alias-and-no-event-type",
        ),
    ],
)
def test_the_second_rules_query_is_about_the_second_event(detection: str, types: str | None, lines: list[str]):
    event_types = "" if types is None else f"event_types: {types}\n"
    second = f"title: Second\nname: second\nlogsource: {{category: x}}\n{event_types}detection: {detection}\n"
    assert convert(LOGIN, second, correlation("temporal", "[login, second]", condition="null")) == [
        expected_rule([*LOGIN_EVENTS, *for_event(2, *lines, GROUP_LINE)], BOTH)
    ]


def test_a_query_expression_on_a_field_in_the_second_rule():
    second = LOGIN.replace("{metadata.product_event_type: '4625'}", "{principal.hostname|expand: '%admins%'}")
    pipeline = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    rule = correlation("temporal", "[network, login]", condition="null")
    assert new_backend(pipeline).convert(collection(second, NETWORK, rule), "yara_l") == [
        expected_rule(
            [*NETWORK_EVENTS, *for_event(2, LOGIN_TYPES, "($event1.principal.hostname in %admins)", GROUP_LINE)], BOTH
        )
    ]


def test_without_the_metadata_prefix_a_temporal_rule_has_no_event_types():
    backend = new_backend(prepend_metadata=False)
    rule = correlation("temporal", "[login, network]", condition="null")
    assert backend.convert(collection(LOGIN, NETWORK, rule), "yara_l") == [
        expected_rule([LOGIN_QUERY, GROUP_LINE, *for_event(2, NETWORK_QUERY, GROUP_LINE)], BOTH)
    ]


# The conditions of the second rule whose queries are evaluated, with fields and values that sample_events() has.
SECOND_DETECTIONS = [
    "{a: {target.ip|cidr: 192.168.0.0/16}, b: {target.port|gte: 0}, condition: not a and b}",
    "{a: {target.port: [80, 443]}, b: {principal.user.userid: Alice}, condition: a or b}",
    "{a: {principal.process.file.full_path|contains: [abc, xx], target.port|lt: 1024}, condition: not a}",
    "{a: {network.ip_protocol: [tcp, UDP]}, b: {principal.user.userid|re: '^.o'}, condition: 'a and not b'}",
    "{a: {principal.process.file.full_path|windash|contains: '-c'}, b: {target.port: 80}, condition: [a, b, a or b]}",
    "{a: {principal.process.file.full_path: null}, b: {target.ip: 8.8.8.8}, condition: 1 of them}",
]


@pytest.mark.parametrize("detection", SECOND_DETECTIONS)
def test_each_events_query_means_what_its_rule_means(detection: str):
    first = (
        "title: First\nname: first\nlogsource: {category: x}\nevent_types: NETWORK_CONNECTION\n"
        "detection: {a: {target.port|gt: 1000}, condition: a}\n"
    )
    second = (
        "title: Second\nname: second\nlogsource: {category: x}\nevent_types: [USER_LOGIN, USER_LOGOUT]\n"
        f"detection: {detection}\n"
    )
    aliases = "  aliases:\n    who: {first: principal.user.userid, second: target.user.userid}\n"
    rules = collection(
        first, second, correlation("temporal_ordered", "[first, second]", "[who]", condition="null", more=aliases)
    )
    base_rules = [reference.rule for reference in correlation_of(rules).rules or []]
    [rule] = new_backend().convert(rules, "yara_l")
    types = [{"NETWORK_CONNECTION"}, {"USER_LOGIN", "USER_LOGOUT"}]
    # Every fifth event has every value of every field, because no field has a multiple of five values.
    events = sample_events()[::5]
    for number, (base, event_types) in enumerate(zip(base_rules, types, strict=True), start=1):
        assert isinstance(base, SigmaRule)
        query = event_query(rule, number)
        evaluate = compile_query(query, f"$event{number}.")
        with pytest.raises(UnsupportedQuery):
            compile_query(query, f"$event{3 - number}.")
        trees = [condition.parsed for condition in base.detection.parsed_condition]
        results = set()
        for event_type in ("NETWORK_CONNECTION", "USER_LOGIN", "USER_LOGOUT"):
            for event in events:
                sample = {**event, "metadata.event_type": event_type}
                expected = event_type in event_types and any(sigma_matches(tree, sample) for tree in trees)
                assert evaluate(sample) is expected, (query, sample)
                results.add(expected)
        # The samples have events that match and events that don't.
        assert results == {True, False}


@pytest.mark.parametrize("generate", [True, False])
def test_generate_writes_the_rules_of_a_temporal_rule_too(generate: bool):
    network = (
        'rule sigma_network {\n  meta:\n    rule_name = "Network"\n    name = "network"\n\n  events:\n'
        f"    {NETWORK_TYPES}\n    {NETWORK_QUERY}\n\n  condition:\n    $event1\n}}"
    )
    rule = correlation("temporal", "[login, network]", condition="null", more=f"  generate: {str(generate).lower()}\n")
    correlated = expected_rule([*LOGIN_EVENTS, *for_event(2, *NETWORK_EVENTS)], BOTH)
    assert convert(LOGIN, NETWORK, rule) == ([LOGIN_RULE, network, correlated] if generate else [correlated])


def test_a_backend_can_convert_rules_with_different_numbers_of_events():
    backend = new_backend()
    three = correlation("temporal", "[process, login, network]", condition="null")
    two = correlation("temporal_ordered", "[network, login]", condition="null")
    for _ in range(2):
        assert backend.convert(collection(LOGIN, NETWORK, PROCESS, three, two, correlation()), "yara_l") == [
            expected_rule([*PROCESS_EVENTS, *for_event(2, *LOGIN_EVENTS), *for_event(3, *NETWORK_EVENTS)], ALL_THREE),
            expected_rule([*NETWORK_EVENTS, *for_event(2, *LOGIN_EVENTS), in_order(1)], BOTH),
            CORRELATED,
        ]
        assert backend.convert(collection(LOGIN), "yara_l") == [LOGIN_RULE]
        assert backend.convert(collection(NETWORK)) == [
            'metadata.event_type = "NETWORK_CONNECTION" AND target.port = 445'
        ]


# The queries for another event variable, written directly


def _slot_two(base: str, *pipelines: ProcessingPipeline) -> list[tuple[str, bool]]:
    rules = collection(base, correlation())
    backend = new_backend(*pipelines)
    [rule] = [rule for rule in rules.rules if rule is not correlation_of(rules)]
    backend.convert_rule(rule, "yara_l")
    recorded, stored = getattr(rule, RECORDED_QUERIES_ATTRIBUTE), rule.get_conversion_result()
    queries = backend._slot_queries(rule, 2)
    # What the rule keeps from its own conversion stays as it was.
    assert (getattr(rule, RECORDED_QUERIES_ATTRIBUTE), rule.get_conversion_result()) == (recorded, stored)
    return queries


@pytest.mark.parametrize(
    ("detection", "query", "no_bare_or"),
    [
        (
            "{a: {principal.ip|cidr: 10.0.0.0/8}, b: {target.port|gt: 5}, condition: a or b}",
            'net.ip_in_range_cidr(any $event2.principal.ip, "10.0.0.0/8") OR $event2.target.port > 5',
            False,
        ),
        (
            "{a: {principal.hostname: '$event1.x', target.port: 1}, condition: not a}",
            '($event2.principal.hostname != "$event1.x" nocase) OR ($event2.target.port != 1)',
            False,
        ),
        (
            "{a: {namespace: x}, condition: not a}",
            '$event2.principal.namespace != "x" nocase AND $event2.src.namespace != "x" nocase AND '
            '$event2.target.namespace != "x" nocase',
            True,
        ),
        (
            "{a: {principal.hostname|contains: [x, y]}, condition: a}",
            "$event2.principal.hostname = /x|y/ nocase",
            True,
        ),
    ],
)
def test_a_query_can_be_written_for_the_second_event(detection: str, query: str, no_bare_or: bool):
    base = f"title: Base\nname: login\nlogsource: {{category: x}}\ndetection: {detection}\n"
    assert _slot_two(base) == [(query, no_bare_or)]


# Other pipelines


def _step(transformation: Any, condition: Any, negated: bool = False, identifier: str | None = None) -> ProcessingItem:
    """A pipeline step that applies only to rules for which the condition holds, or doesn't."""
    return ProcessingItem(
        transformation,
        rule_conditions=[condition],
        rule_condition_negation=negated,
        identifier=identifier,
    )


def _address() -> FieldMappingTransformation:
    return FieldMappingTransformation({"SourceAddress": "principal.ip"})


def _change() -> ChangeLogsourceTransformation:
    return ChangeLogsourceTransformation(category="mine")


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param(
            lambda: [
                _step(_change(), LogsourceCondition(category="authentication")),
                _step(_address(), LogsourceCondition(category="mine")),
            ],
            id="new-log-source",
        ),
        pytest.param(
            lambda: [
                _step(_address(), LogsourceCondition(category="authentication")),
                _step(_change(), LogsourceCondition(category="authentication")),
            ],
            id="old-log-source",
        ),
        pytest.param(
            lambda: [
                _step(_address(), RuleProcessingItemAppliedCondition("change"), negated=True),
                _step(_change(), LogsourceCondition(category="authentication"), identifier="change"),
            ],
            id="step-not-applied-yet",
        ),
    ],
)
def test_a_group_by_field_is_mapped_as_the_base_rules_own_fields_were(steps: Callable[[], list[ProcessingItem]]):
    # Whether SourceAddress is mapped depends on what earlier steps did to the rule. The base rule uses it too.
    base = LOGIN.replace("{metadata.product_event_type: '4625'}", "{SourceAddress: 10.0.0.1}")
    backend = _before_secops(ProcessingPipeline(steps()))
    assert backend.convert(collection(base, correlation(group_by="[SourceAddress]")), "yara_l") == [
        expected_rule(
            [
                LOGIN_TYPES,
                'any $event1.principal.ip = "10.0.0.1" nocase',
                "$group_sourceaddress = $event1.principal.ip",
            ],
            "#event1 >= 10",
            match="$group_sourceaddress over 5m",
        )
    ]


def _before_secops(pipeline: ProcessingPipeline) -> Any:
    """A backend whose pipeline runs the given steps before the SecOps pipeline."""
    backend = new_backend()
    backend.processing_pipeline = pipeline + backend.processing_pipeline
    return backend


def test_a_query_expression_in_a_base_rule():
    base = LOGIN.replace("{metadata.product_event_type: '4625'}", "{principal.hostname|expand: '%admins%'}")
    pipeline = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    assert new_backend(pipeline).convert(collection(base, correlation()), "yara_l") == [
        # The backend can't tell whether an operator's expression has an OR, so it keeps the parentheses.
        expected_rule([LOGIN_TYPES, "($event1.principal.hostname in %admins)", GROUP_LINE], "#event1 >= 10")
    ]


def test_a_query_template_can_use_what_the_pipeline_recorded_for_a_base_rule():
    # A backend made from this one can write a pipeline's state into each query. Here only the base rule has any.
    site = '$event1.principal.location.city = "berlin" AND '
    step = ProcessingItem(SetStateTransformation("site", site), rule_conditions=[IsSigmaRuleCondition()])
    backend = new_backend(ProcessingPipeline([step]))
    backend.query_expression = "{state[site]}{query}"
    backend.state_defaults = {"site": ""}
    assert backend.convert(collection(LOGIN, correlation()), "yara_l") == [
        expected_rule([LOGIN_TYPES, f"({site}{LOGIN_QUERY})", GROUP_LINE], "#event1 >= 10")
    ]
