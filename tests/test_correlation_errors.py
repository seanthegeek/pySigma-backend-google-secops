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
from sigma.processing.transformations import DropDetectionItemTransformation, FieldMappingTransformation
from tests.correlation_helpers import (
    LOGIN,
    LOGIN_EVENTS,
    NETWORK,
    PROCESS,
    collection,
    correlation,
    correlation_of,
    expected_rule,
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
        "Correlation rules can be converted only to YARA-L rules, because UDM search can't count or compare events "
        "over time: use the output format yara_l"
    )
    _check(_error(LOGIN, correlation(), output_format="default"), UNSUPPORTED, message)
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    backend.convert_rule(rules.rules[0])
    with pytest.raises(SigmaError) as excinfo:
        backend.convert_correlation_rule(correlation_of(rules))
    _check(excinfo.value, UNSUPPORTED, message)


@pytest.mark.parametrize("type", ["temporal", "temporal_ordered"])
def test_temporal_types_are_refused(type: str):
    rule = correlation(type, "[login, network]", condition="{gte: 2}")
    _check(
        _error(LOGIN, NETWORK, rule),
        UNSUPPORTED,
        f"The correlation type {type} isn't supported by the SecOps backend",
    )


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
        "The correlation rule has no group-by, and a YARA-L rule that counts events over time must group them by at "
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
        "The group-by field 'Mine' (in the rule 'login') is removed by the pipeline",
    )


def test_a_field_that_differs_between_the_base_rules_is_refused():
    _check(
        _error(PROCESS, NETWORK, correlation(rules="[process, network]", group_by="[User]")),
        UNSUPPORTED,
        "The group-by field 'User' is a different UDM field in different rules (target.user.userid in 'process' and "
        "principal.user.userid in 'network'), and this correlation type counts the events of all its rules together, "
        "so it needs one field",
    )
    rule = correlation("value_count", "[process, network]", condition="{gte: 2, field: User}")
    _check(
        _error(PROCESS, NETWORK, rule),
        UNSUPPORTED,
        "The condition's field 'User' is a different UDM field in different rules (target.user.userid in 'process' "
        "and principal.user.userid in 'network'), and this correlation type counts the events of all its rules "
        "together, so it needs one field",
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
            correlation(group_by=f"[{'a' * 70}]", more=f"  aliases:\n    {'a' * 70}: {{login: principal.ip}}\n"),
            f"The group-by field '{'a' * 70}' is too long to name a YARA-L variable after (64 characters at most, with "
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
        correlation(group_by=f"[{'a' * 70}]", more=f"  aliases:\n    {'a' * 70}: {{login: principal.ip}}\n"),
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
