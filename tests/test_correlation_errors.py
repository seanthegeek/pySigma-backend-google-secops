"""Correlation rules that can't be converted (#97), and how the errors are reported.

Each refusal compares the whole message, raised by convert(). The last tests check where an error is reported: raised
or collected, with the rule's file named once, and without affecting the rules converted before and after it.
"""

from pathlib import Path
from typing import Any, cast

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    DropDetectionItemTransformation,
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
)
from tests.correlation_helpers import (
    GROUP_LINE,
    LOGIN,
    LOGIN_EVENTS,
    NETWORK,
    NETWORK_QUERY,
    NETWORK_TYPES,
    PROCESS,
    collection,
    correlation,
    correlation_of,
    expected_rule,
    for_event,
    new_backend,
)

UNSUPPORTED = SigmaFeatureNotSupportedByBackendError
WRONG = SigmaTransformationError
CORRELATED = expected_rule(LOGIN_EVENTS, "#event1 >= 10")


def _error(*rules: str, backend=None, output_format: str = "yara_l") -> SigmaError:
    with pytest.raises(SigmaError) as excinfo:
        (backend or new_backend()).convert(collection(*rules), output_format)
    return excinfo.value


def _check(error: SigmaError, error_type: type[SigmaError], message: str) -> None:
    assert (type(error), str(error)) == (error_type, message)


# Output format and correlation type


def test_the_default_format_is_refused():
    message = (
        "The SecOps backend converts correlation rules only to YARA-L rules, not to UDM searches: use the output format "
        "yara_l"
    )
    _check(_error(LOGIN, correlation(), output_format="default"), UNSUPPORTED, message)
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    backend.convert_rule(rules.rules[0])
    with pytest.raises(SigmaError) as excinfo:
        backend.convert_correlation_rule(correlation_of(rules))
    _check(excinfo.value, UNSUPPORTED, message)


def test_value_percentile_is_refused():
    rule = correlation("value_percentile", condition="{gte: 5, field: target.port, percentile: 95}")
    _check(
        _error(LOGIN, rule),
        UNSUPPORTED,
        "The correlation type value_percentile can't be converted: YARA-L has no percentile function. value_median "
        "is the 50th percentile",
    )


# The rules it refers to


def test_a_correlation_of_correlations_is_refused():
    inner = correlation(extra="name: inner\n")
    _check(
        _error(LOGIN, inner, correlation(rules="[inner]")),
        UNSUPPORTED,
        "The rule 'inner' is a correlation rule itself, and the SecOps backend can't convert a correlation of "
        "correlations",
    )


def test_a_rule_listed_twice_is_refused():
    rule_id = "9a1bbb01-1e9d-4a4a-8fd3-1a6c4c2a4a11"
    login = LOGIN.replace("name: login", f"name: login\nid: {rule_id}")
    _check(
        _error(login, correlation(rules=f"[login, {rule_id}]")),
        UNSUPPORTED,
        f"The correlation rule refers to the rule '{rule_id}' twice",
    )


def test_a_base_rule_without_a_query_is_refused():
    # The pipeline removes the rule's only condition, so it has no query.
    drop = ProcessingPipeline(
        [
            ProcessingItem(
                DropDetectionItemTransformation(),
                field_name_conditions=[IncludeFieldCondition(["metadata.product_event_type"])],
            )
        ]
    )
    _check(
        _error(LOGIN, correlation(), backend=new_backend(drop)),
        WRONG,
        "The rule 'login', which the correlation rule refers to, has no query",
    )


def test_event_types_on_the_correlation_rule_is_refused():
    _check(
        _error(LOGIN, correlation(extra="event_types: USER_LOGIN\n")),
        WRONG,
        "event_types can't be used on a correlation rule, because it doesn't look at events itself: set it on the "
        "rules the correlation rule refers to",
    )


# group-by


@pytest.mark.parametrize("group_by", [None, "[]"], ids=["missing", "empty"])
def test_a_rule_without_group_by_is_refused(group_by: str | None):
    _check(
        _error(LOGIN, correlation(group_by=group_by)),
        UNSUPPORTED,
        "The correlation rule has no group-by, and a YARA-L rule that looks at events over time must group them by at "
        "least one field",
    )


NAMESPACES = "principal.namespace, src.namespace, target.namespace"


@pytest.mark.parametrize("field", ["namespace", "grouped.namespace"])
def test_a_grouped_field_is_refused_and_its_members_listed(field: str):
    _check(
        _error(LOGIN, correlation(group_by=f"[{field}]")),
        UNSUPPORTED,
        f"The group-by field '{field}' (in the rule 'login') maps to 'namespace', which covers several UDM fields "
        f"({NAMESPACES}), and a YARA-L rule needs one field here. Use one of them in group-by, or in aliases, such as "
        "principal.namespace",
    )


def test_a_grouped_field_in_an_alias_or_a_condition_is_refused():
    aliases = "  aliases:\n    where: {login: namespace}\n"
    _check(
        _error(LOGIN, correlation(group_by="[where]", more=aliases)),
        UNSUPPORTED,
        "The field 'namespace' of the alias 'where' (in the rule 'login') maps to 'namespace', which covers several "
        f"UDM fields ({NAMESPACES}), and a YARA-L rule needs one field here. Use one of them in group-by, or in "
        "aliases, such as principal.namespace",
    )
    _check(
        _error(LOGIN, correlation("value_count", condition="{gte: 2, field: namespace}")),
        UNSUPPORTED,
        "The condition's field 'namespace' (in the rule 'login') maps to 'namespace', which covers several UDM "
        f"fields ({NAMESPACES}), and a YARA-L rule needs one field here. Use one of them as the condition's field, "
        "such as principal.namespace",
    )


def test_the_sigma_field_computername_gives_a_field_to_use_instead():
    # The specification's own examples group by ComputerName.
    message = str(_error(LOGIN, correlation(group_by="[ComputerName]")))
    assert message.startswith(
        "The group-by field 'ComputerName' (in the rule 'login') maps to 'hostname', which covers several UDM fields ("
    )
    assert message.endswith(
        "), and a YARA-L rule needs one field here. Use one of them in group-by, or in aliases, such as "
        "principal.hostname"
    )


@pytest.mark.parametrize(
    ("field", "type"),
    [
        ("network.is_proxy", "bool"),
        ("security_result.risk_score", "float"),
        ("metadata.event_timestamp", "google.protobuf.timestamp"),
        ("principal.asset.hardware", "@hardware"),
    ],
)
def test_group_by_fields_of_other_kinds_are_refused(field: str, type: str):
    _check(
        _error(LOGIN, correlation(group_by=f"[{field}]")),
        UNSUPPORTED,
        f"The group-by field '{field}' (in the rule 'login') is the UDM field '{field}' of type {type}, and the "
        "SecOps backend groups only by fields that hold text, a whole number or one of a fixed list of names",
    )


def test_a_field_with_no_mapping_is_refused():
    _check(
        _error(LOGIN, correlation(group_by="[Nope]")),
        UNSUPPORTED,
        "The group-by field 'Nope' (in the rule 'login') isn't a UDM field, and the pipeline didn't map it to one",
    )


def _mapping(names: dict[str | None, str | list[str]]):
    backend = new_backend()
    # In front of the SecOps pipeline, whose steps then see the new names.
    backend.processing_pipeline = (
        ProcessingPipeline([ProcessingItem(FieldMappingTransformation(names))]) + backend.processing_pipeline
    )
    return backend


def test_a_field_mapped_to_something_else_is_refused():
    _check(
        _error(LOGIN, correlation(group_by="[Mine]"), backend=_mapping({"Mine": "nowhere"})),
        UNSUPPORTED,
        "The group-by field 'Mine' (in the rule 'login') isn't a UDM field, and the pipeline maps it to 'nowhere', "
        "which isn't one either",
    )
    _check(
        _error(LOGIN, correlation(group_by="[Mine]"), backend=_mapping({"Mine": ["principal.ip", "target.ip"]})),
        UNSUPPORTED,
        "The group-by field 'Mine' (in the rule 'login') maps to several fields (principal.ip, target.ip), and only "
        "one can be used",
    )
    _check(
        _error(LOGIN, correlation(group_by="[Mine]"), backend=_mapping({"Mine": []})),
        UNSUPPORTED,
        "The group-by field 'Mine' (in the rule 'login') can't be found after the pipeline ran: a step drops the name "
        "from the rule's list of fields, or moves it to another place there",
    )


def test_a_field_that_differs_between_the_base_rules_is_refused():
    _check(
        _error(PROCESS, NETWORK, correlation(rules="[process, network]", group_by="[User]")),
        UNSUPPORTED,
        "The group-by field 'User' is a different UDM field in different rules (target.user.userid in 'process' and "
        "principal.user.userid in 'network'), and event_count looks at the events of all its rules together, so it "
        "needs one field",
    )
    rule = correlation("value_count", "[process, network]", condition="{gte: 2, field: User}")
    _check(
        _error(PROCESS, NETWORK, rule),
        UNSUPPORTED,
        "The condition's field 'User' is a different UDM field in different rules (target.user.userid in 'process' "
        "and principal.user.userid in 'network'), and value_count looks at the events of all its rules together, so "
        "it needs one field",
    )


def test_an_alias_that_leaves_out_a_rule_is_refused():
    aliases = "  aliases:\n    who: {process: User}\n"
    _check(
        _error(PROCESS, NETWORK, correlation(rules="[process, network]", group_by="[who]", more=aliases)),
        WRONG,
        "The alias 'who' names no field for the rule 'network'",
    )


def test_an_alias_with_two_fields_for_one_rule_is_refused():
    rule_id = "9a1bbb01-1e9d-4a4a-8fd3-1a6c4c2a4a11"
    login = LOGIN.replace("name: login", f"name: login\nid: {rule_id}")
    aliases = f"  aliases:\n    who: {{login: principal.ip, {rule_id}: target.ip}}\n"
    _check(
        _error(login, correlation(group_by="[who]", more=aliases)),
        WRONG,
        "The alias 'who' names two fields for the rule 'login'",
    )


# The condition


@pytest.mark.parametrize("condition", ["lt: 1", "lt: 0", "lte: 0", "eq: 0"])
@pytest.mark.parametrize("type", ["event_count", "value_count"])
def test_counts_only_nothing_can_meet_are_refused(type: str, condition: str):
    field = ", field: target.ip" if type == "value_count" else ""
    _check(
        _error(LOGIN, correlation(type, condition=f"{{{condition}{field}}}")),
        UNSUPPORTED,
        f"The condition {condition} can't be converted: YARA-L reports only on events that happened, and the smallest "
        f"value they can give {type} is 1",
    )


@pytest.mark.parametrize("condition", ["lt: 1", "lt: 0", "lte: 0", "eq: 0"])
@pytest.mark.parametrize("type", ["value_sum", "value_avg", "value_median"])
def test_ranges_an_unsigned_field_cant_reach_are_refused(type: str, condition: str):
    # Events without the field, or with 0 in it, are left out, so every value is at least 1.
    _check(
        _error(LOGIN, correlation(type, condition=f"{{{condition}, field: network.sent_bytes}}")),
        UNSUPPORTED,
        f"The condition {condition} can't be converted: YARA-L reports only on events that happened, and the smallest "
        f"value they can give {type} is 1",
    )


def test_a_fractional_threshold_is_refused():
    _check(
        _error(LOGIN, correlation("value_avg", condition="{gt: 500.5, field: network.sent_bytes}")),
        UNSUPPORTED,
        "The condition's threshold 500.5 isn't a whole number, and a YARA-L condition accepts only a whole number",
    )


def test_a_negative_threshold_is_refused():
    _check(
        _error(LOGIN, correlation("value_sum", condition="{gt: -1, field: network.sent_bytes}")),
        UNSUPPORTED,
        "The condition's threshold is negative, and YARA-L has no negative numbers",
    )


def test_the_largest_threshold():
    assert new_backend().convert(collection(LOGIN, correlation(condition=f"{{gt: {2**63 - 1}}}")), "yara_l") == [
        expected_rule(LOGIN_EVENTS, "#event1 > 9223372036854775807")
    ]
    _check(
        _error(LOGIN, correlation(condition=f"{{gt: {2**63}}}")),
        UNSUPPORTED,
        "The condition's threshold is larger than 9223372036854775807, the largest number the backend writes",
    )


def test_a_percentile_on_another_type_is_refused():
    _check(
        _error(LOGIN, correlation("value_avg", condition="{gt: 5, field: target.port, percentile: 95}")),
        WRONG,
        "The condition has a percentile, which only value_percentile uses, not value_avg",
    )


def test_a_field_on_event_count_is_refused():
    _check(
        _error(LOGIN, correlation(condition="{gt: 5, field: target.port}")),
        WRONG,
        "The condition of an event_count correlation has a field, but event_count counts events, not a field's "
        "values: use value_count, or remove the field",
    )


def test_several_fields_in_the_condition_are_refused():
    _check(
        _error(LOGIN, correlation("value_count", condition="{gt: 5, field: [target.port, target.ip]}")),
        UNSUPPORTED,
        "The condition names 2 fields, and the SecOps backend can look at the values of one field only",
    )


def test_an_alias_as_the_conditions_field_is_refused():
    aliases = "  aliases:\n    who: {login: target.user.userid}\n"
    _check(
        _error(LOGIN, correlation("value_count", condition="{gt: 5, field: who}", more=aliases)),
        UNSUPPORTED,
        "The condition's field 'who' is an alias, and aliases can be used only in group-by: write the field's own name",
    )


@pytest.mark.parametrize(
    ("type", "field", "schema_type", "needs"),
    [
        ("value_count", "network.is_proxy", "bool", "text or a number"),
        ("value_count", "network.direction", "@enum:network.direction", "text or a number"),
        ("value_sum", "target.ip", "string", "a number"),
        ("value_avg", "network.is_proxy", "bool", "a number"),
        ("value_median", "metadata.event_timestamp", "google.protobuf.timestamp", "a number"),
    ],
)
def test_counted_fields_of_other_kinds_are_refused(type: str, field: str, schema_type: str, needs: str):
    _check(
        _error(LOGIN, correlation(type, condition=f"{{gt: 5, field: {field}}}")),
        UNSUPPORTED,
        f"The condition's field '{field}' (in the rule 'login') is the UDM field '{field}' of type {schema_type}, and "
        f"{type} needs a field that holds {needs}",
    )


# Temporal types


@pytest.mark.parametrize(
    ("condition", "met_by_some"),
    [
        ("gte: 0", True),
        ("gte: 1", True),
        ("gte: 3", False),
        ("gt: 0", True),
        ("gt: 2", False),
        ("eq: 0", False),
        ("eq: 1", True),
        ("eq: 3", False),
        ("lt: 1", False),
        ("lt: 2", True),
        ("lt: 3", True),
        ("lte: 0", False),
        ("lte: 2", True),
        ("neq: 0", True),
        ("neq: 2", True),
        ("neq: 3", True),
    ],
)
@pytest.mark.parametrize("type", ["temporal", "temporal_ordered"])
def test_a_number_of_rules_other_than_all_is_refused(type: str, condition: str, met_by_some: bool):
    _check(
        _error(LOGIN, NETWORK, correlation(type, "[login, network]", condition=f"{{{condition}}}")),
        UNSUPPORTED,
        f"The condition {condition} can be met when only some of the correlation rule's 2 rules match, and the SecOps "
        "backend can only write that all of them must match: use gte: 2, or leave out the condition"
        if met_by_some
        else f"The condition {condition} can't be met: it compares how many of the correlation rule's rules match, "
        "which is from 1 to 2",
    )


@pytest.mark.parametrize("number_of_rules", [2, 3])
def test_only_these_numbers_mean_every_rule(number_of_rules: int):
    names = ["login", "network", "process"][:number_of_rules]
    accepted: list[str] = []
    for operator in ("gte", "gt", "eq", "neq", "lte", "lt"):
        for count in range(6):
            rule = correlation("temporal", f"[{', '.join(names)}]", condition=f"{{{operator}: {count}}}")
            try:
                new_backend().convert(collection(LOGIN, NETWORK, PROCESS, rule), "yara_l")
            except SigmaFeatureNotSupportedByBackendError:
                continue
            accepted.append(f"{operator}: {count}")
    # YARA-L reports only on events that happened, so with two rules "not 1" leaves only 2.
    assert (
        accepted
        == {
            2: ["gte: 2", "gt: 1", "eq: 2", "neq: 1"],
            3: ["gte: 3", "gt: 2", "eq: 3"],
        }[number_of_rules]
    )


@pytest.mark.parametrize(
    ("condition", "word"),
    [
        ("login or network", "or"),
        ("login and not network", "not"),
        ("login and (network or login)", "or"),
        ("not (login and network)", "not"),
        ("not (not login) and network", "not"),
    ],
)
@pytest.mark.parametrize("rules", ["[login, network]", "null"])
def test_a_temporal_condition_with_or_or_not_is_refused(condition: str, word: str, rules: str):
    _check(
        _error(LOGIN, NETWORK, correlation("temporal", rules, condition=condition)),
        UNSUPPORTED,
        f"The condition uses '{word}', and the SecOps backend can only write that all the rules of a temporal "
        "correlation must match: join their names with 'and', or leave out the condition",
    )


def test_a_temporal_condition_with_a_field_a_percentile_or_a_fraction_is_refused():
    def error(condition: str) -> SigmaError:
        return _error(LOGIN, NETWORK, correlation("temporal_ordered", "[login, network]", condition=condition))

    _check(
        error("{gte: 2, field: target.ip}"),
        WRONG,
        "The condition of a temporal_ordered correlation has a field, but it counts the rules that match, not a "
        "field's values: remove the field",
    )
    _check(
        error("{gte: 2, percentile: 50}"),
        WRONG,
        "The condition has a percentile, which only value_percentile uses, not temporal_ordered",
    )
    _check(
        error("{gt: 1.5}"),
        UNSUPPORTED,
        "The condition's threshold 1.5 isn't a whole number, and a YARA-L condition accepts only a whole number",
    )


TWO_FIELDS = "  aliases:\n    both: {{login: {}, network: {}}}\n"


@pytest.mark.parametrize(
    ("first", "first_type", "second", "second_type"),
    [
        ("target.user.userid", "string", "target.port", "int32"),
        ("network.sent_bytes", "uint64", "target.ip", "string"),
        ("network.ip_protocol", "@enum:network.ip_protocol", "target.application", "string"),
        ("network.ip_protocol", "@enum:network.ip_protocol", "target.port", "int32"),
        ("network.ip_protocol", "@enum:network.ip_protocol", "network.direction", "@enum:network.direction"),
    ],
)
def test_group_by_fields_that_cant_be_equal_are_refused(first: str, first_type: str, second: str, second_type: str):
    more = TWO_FIELDS.format(first, second)
    _check(
        _error(LOGIN, NETWORK, correlation("temporal", "[login, network]", "[both]", condition="{gte: 2}", more=more)),
        UNSUPPORTED,
        f"The group-by field 'both' stands for fields that can't be compared: {first} of type {first_type} in the "
        f"rule 'login', and {second} of type {second_type} in the rule 'network'. The fields must all hold text, all "
        "hold whole numbers, or all have the same fixed list of names",
    )


def test_a_grouped_name_in_the_second_rule_is_refused():
    # User is one field for the network rule, and the grouped name user for the login rule.
    message = str(_error(LOGIN, NETWORK, correlation("temporal", "[network, login]", "[User]", condition="{gte: 2}")))
    assert message.startswith(
        "The group-by field 'User' (in the rule 'login') maps to 'user', which covers several UDM"
    )


def test_an_alias_that_leaves_out_a_rule_of_a_temporal_type_is_refused():
    aliases = "  aliases:\n    who: {login: target.ip}\n"
    _check(
        _error(LOGIN, NETWORK, correlation("temporal", "[login, network]", "[who]", condition="null", more=aliases)),
        WRONG,
        "The alias 'who' names no field for the rule 'network'",
    )


def test_a_temporal_type_with_the_same_rule_twice_is_refused():
    _check(
        _error(LOGIN, correlation("temporal", "[login, login]", condition="null")),
        UNSUPPORTED,
        "The correlation rule refers to the rule 'login' twice",
    )


@pytest.mark.parametrize(
    ("expression", "variable"),
    [
        # Written in the second rule, this would compare the first rule's event.
        ('{field} = "x" or $event1.target.ip = "10.0.0.1"', "$event1"),
        # A placeholder the queries of two rules share would join their events.
        ("{field} = $host", "$host"),
        ('{field} = "x" or $event3.target.ip = "10.0.0.1"', "$event3"),
    ],
)
def test_a_query_expression_with_a_variable_of_its_own_is_refused(expression: str, variable: str):
    lookup = LOGIN.replace("{metadata.product_event_type: '4625'}", "{principal.hostname|expand: '%admins%'}")
    pipeline = ProcessingPipeline([ProcessingItem(QueryExpressionPlaceholderTransformation(expression=expression))])
    rule = correlation("temporal", "[network, login]", condition="{gte: 2}")
    _check(
        _error(lookup, NETWORK, rule, backend=new_backend(pipeline)),
        UNSUPPORTED,
        f"A query expression from the pipeline names the variable {variable}, so it can't be used in a correlation "
        "rule, where the rule's event can have another variable. Use {field} for the field, or write a condition on "
        "another field as a separate detection item",
    )


def test_a_failure_in_the_second_rules_query_doesnt_affect_the_next_conversion():
    # The expression fits the first event, so the rule converts alone and fails when it is written for $event2.
    lookup = LOGIN.replace("{metadata.product_event_type: '4625'}", "{principal.hostname|expand: '%admins%'}")
    lookup = lookup.replace("name: login", "name: lookup")
    expression = '{field} = "x" and $event1.target.ip = "10.0.0.1"'
    pipeline = ProcessingPipeline([ProcessingItem(QueryExpressionPlaceholderTransformation(expression=expression))])
    backend = new_backend(pipeline, collect_errors=True)
    bad = correlation("temporal", "[login, lookup]", condition="null")
    good = correlation("temporal", "[login, network]", condition="null")
    expected = expected_rule(
        [*LOGIN_EVENTS, *for_event(2, NETWORK_TYPES, NETWORK_QUERY, GROUP_LINE)], "$event1 and $event2"
    )
    for _ in range(2):
        assert backend.convert(collection(LOGIN, NETWORK, lookup, bad, good, correlation()), "yara_l") == [
            expected,
            CORRELATED,
        ]
        [(_, error)] = backend.errors
        assert str(error).startswith("A query expression from the pipeline names the variable $event1,")
        backend.errors.clear()
        assert (backend._event_number, backend._correlation_plan) == (None, None)
        assert backend.convert(collection(LOGIN)) == [
            'metadata.event_type = "USER_LOGIN" AND metadata.product_event_type = "4625" nocase'
        ]


# The timespan


@pytest.mark.parametrize(
    ("timespan", "reason"),
    [
        ("59s", "is too short: a YARA-L match window must be between 1 minute and 48 hours"),
        ("49h", "is too long: a YARA-L match window must be between 1 minute and 48 hours"),
        ("2881m", "is too long: a YARA-L match window must be between 1 minute and 48 hours"),
        ("3d", "is too long: a YARA-L match window must be between 1 minute and 48 hours"),
        ("1w", "is too long: a YARA-L match window must be between 1 minute and 48 hours"),
        ("1M", "is too long: a YARA-L match window must be between 1 minute and 48 hours"),
        ("1y", "is too long: a YARA-L match window must be between 1 minute and 48 hours"),
        ("9999999m", "is too long: a YARA-L match window must be between 1 minute and 48 hours"),
        (
            "90s",
            "isn't a whole number of minutes, and YARA-L writes a match window in minutes, hours or days",
        ),
    ],
)
def test_timespans_that_arent_a_match_window_are_refused(timespan: str, reason: str):
    _check(_error(LOGIN, correlation(timespan=timespan)), UNSUPPORTED, f"The timespan '{timespan}' {reason}")


# The length of the rule


def test_a_correlation_rule_longer_than_secops_accepts_is_refused():
    login = LOGIN.replace("'4625'", "'" + "a" * 1_000_000 + "'")
    message = str(_error(login, correlation()))
    length = len(expected_rule(LOGIN_EVENTS, "#event1 >= 10")) - len("4625") + 1_000_000
    assert message == (
        f"The YARA-L rule is {length:,} characters long, more than the 1,000,000 characters SecOps accepts in a rule. "
        "Put long value lists in a SecOps data table and look them up with `in %table.column` instead"
    )


# Reporting

KEYWORD = """
title: Keyword
name: keyword
logsource: {category: process_creation, product: windows}
detection:
  sel: [abc]
  condition: sel
"""
KEYWORD_ERROR = "Keyword searches (values without a field name) aren't supported by the SecOps backend"


# Each name alone gives a variable name of 64 characters, the longest one allowed. They give the same one, so the
# second needs "_2" after it, which is known only when the YARA-L rule is written.
TWO_LONG_NAMES = correlation(
    group_by=f"[{'a' * 58}, {'A' * 58}]",
    more=f"  aliases:\n    {'a' * 58}: {{login: principal.ip}}\n    {'A' * 58}: {{login: target.ip}}\n",
)


def _load(directory: Path, **rules: str) -> SigmaCollection:
    for name, text in rules.items():
        (directory / f"{name}.yml").write_text(text, encoding="utf-8")
    return SigmaCollection.load_ruleset([directory])


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        pytest.param(
            correlation(timespan="3d"),
            "The timespan '3d' is too long: a YARA-L match window must be between 1 minute and 48 hours",
            id="found-before-the-pipeline",
        ),
        pytest.param(
            TWO_LONG_NAMES,
            f"The group-by field '{'A' * 58}' is too long to name a YARA-L variable after (64 characters at most, with "
            "the prefix group_). Give the field a shorter name in the correlation rule's aliases and group by that "
            "name",
            id="found-after-the-pipeline",
        ),
    ],
)
def test_an_error_names_the_rules_file_once(tmp_path: Path, rule: str, message: str):
    where = f"{message} in {tmp_path / 'b_rule.yml'}"
    with pytest.raises(SigmaError) as excinfo:
        new_backend().convert(_load(tmp_path, a_login=LOGIN, b_rule=rule), "yara_l")
    assert str(excinfo.value) == where

    backend = new_backend(collect_errors=True)
    good = correlation(condition="{gt: 9}")
    rules = _load(tmp_path, a_login=LOGIN, b_rule=rule, c_good=good)
    assert backend.convert(rules, "yara_l") == [expected_rule(LOGIN_EVENTS, "#event1 > 9")]
    [(failed, error)] = backend.errors
    assert failed.source is not None
    assert (failed.source.path, str(error)) == (tmp_path / "b_rule.yml", where)


def test_a_base_rule_that_failed_is_reported_with_the_correlation_rule(tmp_path: Path):
    rules = _load(tmp_path, a_keyword=KEYWORD, b_login=LOGIN, c_rule=correlation(rules="[login, keyword]"))
    backend = new_backend(collect_errors=True)
    assert backend.convert(rules, "yara_l") == []
    assert [str(error) for _, error in backend.errors] == [
        f"{KEYWORD_ERROR} in {tmp_path / 'a_keyword.yml'}",
        f"The rule 'keyword', which the correlation rule refers to, couldn't be converted in {tmp_path / 'c_rule.yml'}",
    ]


def test_a_base_rule_that_failed_after_an_earlier_success_is_refused():
    # The rule object keeps the result of its first conversion; the second one fails and must not leave it there.
    rules = collection(LOGIN, correlation())
    backend = new_backend(collect_errors=True)
    login = rules.rules[0]
    backend.convert_rule(login, "yara_l")
    login.fields = cast(Any, "not a list")
    assert backend.convert(rules, "yara_l") == []
    assert [str(error) for _, error in backend.errors][1:] == [
        "The rule 'login', which the correlation rule refers to, couldn't be converted"
    ]


@pytest.mark.parametrize(
    "bad",
    [
        correlation(timespan="3d"),
        correlation(group_by="[Nope]"),
        TWO_LONG_NAMES,
    ],
    ids=["checking", "looking-up", "writing"],
)
def test_a_failure_doesnt_affect_the_next_conversion(bad: str):
    backend = new_backend()
    for _ in range(2):
        with pytest.raises(SigmaError):
            backend.convert(collection(LOGIN, bad), "yara_l")
        assert backend.convert(collection(LOGIN)) == [
            'metadata.event_type = "USER_LOGIN" AND metadata.product_event_type = "4625" nocase'
        ]
        assert backend.convert(collection(LOGIN, correlation()), "yara_l") == [CORRELATED]


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("{gte: ten}", "'ten' is no valid Sigma correlation condition count"),
        ("{nope: 5}", "Sigma correlation condition must have exactly one condition item"),
    ],
)
def test_a_correlation_rule_pysigma_couldnt_read_is_refused(condition: str, message: str):
    # With collect_errors, pySigma keeps the rule with the condition "at least 1" in place of the invalid one.
    rules = SigmaCollection.from_yaml(LOGIN + "\n---\n" + correlation(condition=condition), collect_errors=True)
    backend = new_backend(collect_errors=True)
    assert backend.convert(rules, "yara_l") == []
    assert [str(error) for _, error in backend.errors] == [
        f"The correlation rule has an error, so it can't be converted: {message}"
    ]
