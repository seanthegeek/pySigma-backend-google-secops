"""Sigma correlation rules converted to YARA-L (#97): the types that count events or look at a field's values.

Every test compares the whole rule, written out from the lines of its sections. The Sigma side is
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md, and
the YARA-L side is Google's pages on the match, outcome and condition sections
(https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax and its neighbors).
"""

from collections.abc import Callable
from typing import Any

import pytest

from sigma.pipelines.secops.grouping import RECORDED_QUERIES_ATTRIBUTE
from sigma.pipelines.secops.yara_l_sections import MAX_OUTCOME_VARIABLES
from sigma.processing.conditions import IncludeFieldCondition, LogsourceCondition, RuleProcessingItemAppliedCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    ChangeLogsourceTransformation,
    DropDetectionItemTransformation,
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
)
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
    new_backend,
)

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
            'net.ip_in_range_cidr($event1.principal.ip, "10.0.0.0/8")',
            id="cidr",
        ),
        pytest.param(
            "{a: {principal.ip|cidr: 10.0.0.0/8}, condition: not a}",
            '(NOT net.ip_in_range_cidr($event1.principal.ip, "10.0.0.0/8"))',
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
                '(net.ip_in_range_cidr($event1.principal.ip, "10.0.0.0/8")))',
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


# The queries for another event variable, which the temporal types will use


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
            'net.ip_in_range_cidr($event2.principal.ip, "10.0.0.0/8") OR $event2.target.port > 5',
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
                '$event1.principal.ip = "10.0.0.1" nocase',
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
