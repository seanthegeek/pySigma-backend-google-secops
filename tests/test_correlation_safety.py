"""Correlation rules (#97) with hostile names, values of the wrong type, and objects changed in Python.

The names a correlation rule gives (its group-by entries, aliases and fields) come from the rule file and can be any
text, and an application can change the rule object or the text on the way. Each test compares the whole rule or the
whole error message.
"""

import copy
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast

import pytest

from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionNOT,
    CorrelationConditionOR,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationFieldAlias,
    SigmaCorrelationFieldAliases,
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaTransformationError,
)
from sigma.pipelines.secops.yara_l_sections import (
    aggregate_line,
    alternatives_line,
    event_count_condition,
    event_order_line,
    every_event_condition,
    match_line,
    placeholder_line,
)
from sigma.policy import SigmaPolicy
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import QueryPostprocessingTransformation
from sigma.processing.transformations import (
    FieldMappingTransformation,
    PreprocessingTransformation,
    QueryExpressionPlaceholderTransformation,
)
from tests.correlation_helpers import (
    LOGIN,
    LOGIN_EVENTS,
    LOGIN_QUERY,
    LOGIN_TYPES,
    NETWORK,
    NETWORK_QUERY,
    NETWORK_TYPES,
    collection,
    correlation,
    correlation_of,
    expected_rule,
    for_event,
    new_backend,
)

HOSTILE_NAMES = [
    'principal.ip" or 1 = 1 //',
    "principal.ip\n  condition:\n    $event1\n}\nrule other {",
    "}",
    "{}",
    "$event1.principal.ip",
    "$event2.principal.ip",
    "principal.ip or true",
    "principal.ip\u2028",
    "principal.",
    "",
]
CORRELATED = expected_rule(LOGIN_EVENTS, "#event1 >= 10")


def _convert_changed(change: Callable[[SigmaCorrelationRule], Any], rule: str | None = None) -> list[str]:
    """Convert a correlation rule after changing the parsed rule object."""
    rules = collection(LOGIN, rule or correlation())
    change(correlation_of(rules))
    return new_backend().convert(rules, "yara_l")


def _error(change: Callable[[SigmaCorrelationRule], Any], rule: str | None = None) -> tuple[type, str]:
    with pytest.raises(SigmaError) as excinfo:
        _convert_changed(change, rule)
    return type(excinfo.value), str(excinfo.value)


def _setter(name: str, value: Any) -> Callable[[SigmaCorrelationRule], None]:
    return lambda rule: setattr(rule, name, value)


# Names from the rule file


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_a_hostile_field_name_is_refused(name: str):
    assert _error(_setter("group_by", [name])) == (
        SigmaFeatureNotSupportedByBackendError,
        f"The group-by field {name!r} (in the rule 'login') isn't a UDM field, and the pipeline didn't map it to one",
    )


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_a_hostile_alias_name_becomes_a_plain_variable_name(name: str):
    variable = {
        HOSTILE_NAMES[0]: "group_principal_ip_or_1_1_",
        HOSTILE_NAMES[1]: "group_principal_ip_condition_event1_rule_other_",
        "}": "group__",
        "{}": "group__",
        "$event1.principal.ip": "group__event1_principal_ip",
        "$event2.principal.ip": "group__event2_principal_ip",
        "principal.ip or true": "group_principal_ip_or_true",
        "principal.ip\u2028": "group_principal_ip_",
        "principal.": "group_principal_",
        "": "group_",
    }[name]

    def change(rule: SigmaCorrelationRule) -> None:
        rule.group_by = [name]
        [alias] = rule.aliases.aliases.values()
        rule.aliases = SigmaCorrelationFieldAliases({name: SigmaCorrelationFieldAlias(name, alias.mapping)})

    aliases = "  aliases:\n    who: {login: target.ip}\n"
    assert _convert_changed(change, correlation(group_by="[who]", more=aliases)) == [
        expected_rule(
            [LOGIN_TYPES, LOGIN_QUERY, f"${variable} = $event1.target.ip"],
            "#event1 >= 10",
            match=f"${variable} over 5m",
        )
    ]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_a_hostile_field_in_an_alias_or_the_condition_is_refused(name: str):
    def change(rule: SigmaCorrelationRule) -> None:
        rule.aliases = SigmaCorrelationFieldAliases(
            {"who": SigmaCorrelationFieldAlias("who", {SigmaRuleReference("login"): name})}
        )

    assert _error(change, correlation(group_by="[who]")) == (
        SigmaFeatureNotSupportedByBackendError,
        f"The field {name!r} of the alias 'who' (in the rule 'login') isn't a UDM field, and the pipeline didn't map "
        "it to one",
    )
    rule = correlation("value_count", condition="{gte: 2, field: target.ip}")
    assert _error(lambda changed: setattr(changed.condition, "fieldref", name), rule) == (
        SigmaFeatureNotSupportedByBackendError,
        f"The condition's field {name!r} (in the rule 'login') isn't a UDM field, and the pipeline didn't map it to "
        "one",
    )


def test_hostile_names_in_fields_reach_only_the_quoted_meta_line():
    names = ['a" }', "$event2.principal.ip", "target.ip"]
    assert _convert_changed(_setter("fields", names)) == [
        expected_rule(
            LOGIN_EVENTS,
            "#event1 >= 10",
            meta=[r'fields = "$event1.a\" }, $event1.$event2.principal.ip, $event1.target.ip"'],
            outcome=["$field_target_ip = array_distinct($event1.target.ip)"],
        )
    ]
    error = _error(_setter("fields", ["target.ip\n  condition:"]))
    assert error == (
        SigmaFeatureNotSupportedByBackendError,
        "Meta value for 'fields' '$event1.target.ip\\n  condition:' contains the line break character U+000A, which "
        "the SecOps backend can't write into a query",
    )


def test_hostile_text_in_the_title_and_the_base_rule_stays_quoted():
    base = LOGIN.replace("'4625'", r"""'x" or $event1.principal.ip = "$event1.y'""")
    query = r'$event1.metadata.product_event_type = "x\" or $event1.principal.ip = \"$event1.y" nocase'
    rules = collection(base, correlation(extra="description: '\" } rule x {'\n"))
    assert new_backend().convert(rules, "yara_l") == [
        expected_rule(
            [LOGIN_TYPES, query, "$group_principal_ip = $event1.principal.ip"],
            "#event1 >= 10",
            meta=[r'description = "\" } rule x {"'],
        )
    ]


TEMPORAL = correlation("temporal", "[login, network]", condition="login and network")
BOTH = "$event1 and $event2"


def _convert_temporal(change: Callable[[SigmaCorrelationRule], Any], rule: str = TEMPORAL) -> list[str]:
    rules = collection(LOGIN, NETWORK, rule)
    change(correlation_of(rules))
    return new_backend().convert(rules, "yara_l")


def test_hostile_alias_names_join_the_events_of_a_temporal_rule_on_plain_variables():
    names = ["$event2.principal.ip", 'a" or $event1.b = "', "a or event1 b", "}\n  condition:"]
    variables = ["group__event2_principal_ip", "group_a_or_event1_b_", "group_a_or_event1_b", "group__condition_"]
    fields = [("principal.ip", "target.ip"), ("target.ip", "principal.ip"), ("target.port", "principal.port"),
              ("principal.hostname", "target.hostname")]  # fmt: skip

    def change(rule: SigmaCorrelationRule) -> None:
        rule.group_by = names
        rule.aliases = SigmaCorrelationFieldAliases(
            {
                name: SigmaCorrelationFieldAlias(
                    name, {SigmaRuleReference("login"): first, SigmaRuleReference("network"): second}
                )
                for name, (first, second) in zip(names, fields, strict=True)
            }
        )

    assert _convert_temporal(change) == [
        expected_rule(
            [
                LOGIN_TYPES,
                LOGIN_QUERY,
                *(f"${name} = $event1.{first}" for name, (first, _) in zip(variables, fields, strict=True)),
                *for_event(2, NETWORK_TYPES, NETWORK_QUERY),
                *(f"${name} = $event2.{second}" for name, (_, second) in zip(variables, fields, strict=True)),
            ],
            BOTH,
            match=f"{', '.join(f'${name}' for name in variables)} over 5m",
        )
    ]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_a_hostile_field_name_in_the_second_rule_is_refused(name: str):
    def change(rule: SigmaCorrelationRule) -> None:
        rule.group_by = ["who"]
        mapping = {SigmaRuleReference("login"): "target.ip", SigmaRuleReference("network"): name}
        rule.aliases = SigmaCorrelationFieldAliases({"who": SigmaCorrelationFieldAlias("who", mapping)})

    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert_temporal(change)
    assert str(excinfo.value) == (
        f"The field {name!r} of the alias 'who' (in the rule 'network') isn't a UDM field, and the pipeline didn't "
        "map it to one"
    )


def test_values_like_variables_and_comments_in_the_second_rule_stay_as_they_are():
    second = NETWORK.replace(
        "sel: {DestinationPort: 445}",
        "sel: {principal.hostname: '$event1.principal.ip // $group_principal_ip', "
        "target.url|contains: ['$event1.', '//']}",
    )
    assert new_backend().convert(collection(LOGIN, second, TEMPORAL), "yara_l") == [
        expected_rule(
            [
                *LOGIN_EVENTS,
                NETWORK_TYPES.replace("$event1", "$event2"),
                '$event2.principal.hostname = "$event1.principal.ip // $group_principal_ip" nocase AND '
                r"$event2.target.url = /\$event1\.|\/\// nocase",
                "$group_principal_ip = $event2.principal.ip",
            ],
            BOTH,
        )
    ]


@pytest.mark.parametrize(
    ("parsed", "error"),
    [
        (
            CorrelationConditionAND([SigmaRuleReference("login")]),
            "The condition doesn't name the same rules as the correlation rule's rules",
        ),
        (
            CorrelationConditionAND(
                [SigmaRuleReference("login"), SigmaRuleReference("network"), SigmaRuleReference("$event3 or x")]
            ),
            "The condition doesn't name the same rules as the correlation rule's rules",
        ),
        ("$event1 or $event2", "The condition has a str, which isn't a rule name"),
        (
            CorrelationConditionAND([SigmaRuleReference("login"), None]),  # pyright: ignore[reportArgumentType]  # wrong on purpose
            "The condition has a NoneType, which isn't a rule name",
        ),
        (
            SigmaRuleReference(5),  # pyright: ignore[reportArgumentType]  # wrong on purpose
            "The condition has a SigmaRuleReference, which isn't a rule name",
        ),
        *(
            (
                CorrelationConditionOR([SigmaRuleReference("login"), SigmaRuleReference(name)]),
                "The condition doesn't name the same rules as the correlation rule's rules",
            )
            for name in ("$event2", "!network", "network\n    $event9", "Network", "")
        ),
        (
            CorrelationConditionOR([SigmaRuleReference("login"), cast(Any, "$event2")]),
            "The condition has a str, which isn't a rule name",
        ),
        (
            CorrelationConditionAND(
                [SigmaRuleReference("login"), SigmaRuleReference("network"), CorrelationConditionOR([])]
            ),
            "The condition has an 'or' that joins no rules",
        ),
        *(
            (
                CorrelationConditionAND(
                    [SigmaRuleReference("login"), CorrelationConditionNOT([SigmaRuleReference("network"), *more])]
                ),
                "The condition has a 'not' that isn't about one part",
            )
            for more in ([SigmaRuleReference("$event2")], [SigmaRuleReference("network")])
        ),
        (
            CorrelationConditionAND([SigmaRuleReference("login"), CorrelationConditionNOT([])]),
            "The condition has a 'not' that isn't about one part",
        ),
        (
            CorrelationConditionAND(
                [SigmaRuleReference("login"), CorrelationConditionNOT([SigmaRuleReference("$event1 or network")])]
            ),
            "The condition doesn't name the same rules as the correlation rule's rules",
        ),
        (
            CorrelationConditionAND([SigmaRuleReference("login"), CorrelationConditionNOT([cast(Any, "$event2")])]),
            "The condition has a str, which isn't a rule name",
        ),
        (CorrelationConditionAND([]), "The condition doesn't name the same rules as the correlation rule's rules"),
        *(
            (tree, f"The condition has a {kind} whose parts aren't a list")
            for tree, kind in (
                (CorrelationConditionAND(cast(Any, None)), "CorrelationConditionAND"),
                (
                    CorrelationConditionAND([SigmaRuleReference("login"), CorrelationConditionNOT(cast(Any, None))]),
                    "CorrelationConditionNOT",
                ),
                (
                    CorrelationConditionAND([SigmaRuleReference("login"), CorrelationConditionOR(cast(Any, None))]),
                    "CorrelationConditionOR",
                ),
            )
        ),
    ],
)
def test_a_temporal_condition_changed_after_the_rule_was_read_is_refused(parsed: Any, error: str):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert_temporal(lambda rule: setattr(rule.condition, "_parsed", parsed))
    assert str(excinfo.value) == error


def test_a_deeply_nested_condition_is_read():
    parsed: Any = SigmaRuleReference("login")
    for _ in range(5000):
        parsed = CorrelationConditionAND([parsed, SigmaRuleReference("network")])
    assert _convert_temporal(lambda rule: setattr(rule.condition, "_parsed", parsed)) == _convert_temporal(
        lambda rule: None
    )


def test_a_deeply_nested_or_is_read():
    parsed: Any = SigmaRuleReference("login")
    for _ in range(5000):
        parsed = CorrelationConditionOR([parsed])
    parsed = CorrelationConditionOR([parsed, SigmaRuleReference("network")])
    assert _convert_temporal(lambda rule: setattr(rule.condition, "_parsed", parsed)) == _convert_temporal(
        lambda rule: None, correlation("temporal", "[login, network]", condition="login or network")
    )


def test_a_temporal_condition_of_another_type_is_refused():
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert_temporal(lambda rule: setattr(rule, "condition", "login and network"))
    assert str(excinfo.value) == "The condition must compare a number, not be a str"


def test_a_query_expression_without_a_field_is_checked_too():
    # The backend writes an expression in place of a keyword as it is.
    second = NETWORK.replace("sel: {DestinationPort: 445}", "sel:\n    '|expand': '%lookup%'")

    def backend(expression: str) -> Any:
        return new_backend(
            ProcessingPipeline([ProcessingItem(QueryExpressionPlaceholderTransformation(expression=expression))])
        )

    rules = (LOGIN, second, TEMPORAL)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend("$event1.target.ip in %{id}").convert(collection(*rules), "yara_l")
    assert str(excinfo.value).startswith("A query expression from the pipeline names the variable $event1, so it")
    # For the first event the same text is right, and an ordinary rule is written as before.
    assert backend("$event1.target.ip in %{id}").convert(
        collection(second, correlation(rules="[network]")), "yara_l"
    ) == [
        expected_rule(
            [NETWORK_TYPES, "($event1.target.ip in %lookup)", "$group_principal_ip = $event1.principal.ip"],
            "#event1 >= 10",
        )
    ]
    assert backend("$e.target.ip in %{id}").convert(collection(second)) == [
        'metadata.event_type = "NETWORK_CONNECTION" AND ($e.target.ip in %lookup)'
    ]


def test_a_callback_that_changes_a_temporal_rule_is_refused():
    def callback(rule: Any, output_format: Any, index: int, condition: Any, result: Any) -> Any:
        if not isinstance(rule, SigmaCorrelationRule):
            return result
        return result.replace("$event1 and $event2", "$event1 or $event2")

    with pytest.raises(SigmaTransformationError) as excinfo:
        new_backend().convert(collection(LOGIN, NETWORK, TEMPORAL), "yara_l", callback=callback)
    assert str(excinfo.value).startswith("The text of the correlation rule isn't what the SecOps backend wrote,")


def test_a_rule_key_cant_supply_the_recorded_sections():
    extra = "_secops_correlation_body: evil\n_secops_original: evil\n_correlation_plan: evil\n"
    rules = collection(LOGIN.replace("detection:", "_secops_original: evil\ndetection:"), correlation(extra=extra))
    assert new_backend().convert(rules, "yara_l") == [CORRELATED]


# Values of the wrong type


def _aliases(alias: Any) -> SigmaCorrelationFieldAliases:
    return SigmaCorrelationFieldAliases({"a": alias})


def _alias(name: Any, mapping: Any) -> SigmaCorrelationFieldAlias:
    return SigmaCorrelationFieldAlias(name, mapping)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_setter("group_by", [5]), "group-by must be a list of field names, but has a int"),
        (_setter("group_by", [["principal.ip"]]), "group-by must be a list of field names, but has a list"),
        (_setter("group_by", "principal.ip"), "group-by must be a list of field names, not str"),
        (_setter("group_by", {"principal.ip": 1}), "group-by must be a list of field names, not dict"),
        (_setter("condition", "login"), "The condition must compare a number, not be a str"),
        (_setter("timespan", "5m"), "The timespan must be a Sigma timespan, not str"),
        (_setter("type", "event_count) }"), "'event_count) }' isn't a Sigma correlation type"),
        (
            lambda rule: setattr(rule.condition, "op", ">= 1 or"),
            "'>= 1 or' isn't a Sigma correlation condition operator",
        ),
        (
            lambda rule: setattr(rule.condition, "count", "10 or true"),
            "The condition's threshold must be a whole number, not str",
        ),
        (
            lambda rule: setattr(rule.condition, "count", True),
            "The condition's threshold must be a whole number, not bool",
        ),
        (
            lambda rule: setattr(rule.condition, "count", None),
            "The condition's threshold must be a whole number, not NoneType",
        ),
        # The parts of a timespan must agree, whichever was changed.
        (
            lambda rule: setattr(rule.timespan, "count", 6),
            "The timespan '5m' was changed after the rule was read, so its length isn't clear",
        ),
        (
            lambda rule: setattr(rule.timespan, "unit", "h"),
            "The timespan '5m' was changed after the rule was read, so its length isn't clear",
        ),
        (
            lambda rule: setattr(rule.timespan, "spec", "6m"),
            "The timespan '6m' was changed after the rule was read, so its length isn't clear",
        ),
        (
            lambda rule: setattr(rule.timespan, "spec", "5m\n"),
            "The timespan '5m\\n' isn't a number followed by one of s, m, h and d",
        ),
        (
            lambda rule: setattr(rule.timespan, "spec", 5),
            "The timespan 5 isn't a number followed by one of s, m, h and d",
        ),
    ],
)
def test_a_value_of_the_wrong_type_is_refused(change: Callable[[SigmaCorrelationRule], Any], message: str):
    assert _error(change) == (SigmaTransformationError, message)


# Since pySigma 2.6.0, resolving a correlation rule's references reads its aliases, and convert() resolves them again,
# so it fails there with an AttributeError on most of these. So the rules are converted one by one.
@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_setter("aliases", {"a": 1}), "The aliases must be Sigma field aliases, not dict"),
        (_setter("aliases", None), "The aliases must be Sigma field aliases, not NoneType"),
        (_setter("aliases", _aliases("b")), "An alias must be a Sigma field alias, not str"),
        (
            _setter("aliases", _aliases(_alias(5, {}))),
            "An alias must be a string, not int",
        ),
        (
            _setter("aliases", _aliases(_alias("a", {"login": "b"}))),
            "The alias 'a' has a rule name that isn't a string",
        ),
    ],
)
def test_aliases_of_the_wrong_type_are_refused(change: Callable[[SigmaCorrelationRule], Any], message: str):
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    backend.convert_rule(rules.rules[0], "yara_l")
    change(correlation_of(rules))
    with pytest.raises(SigmaError) as excinfo:
        backend.convert_correlation_rule(correlation_of(rules), "yara_l")
    assert (type(excinfo.value), str(excinfo.value)) == (SigmaTransformationError, message)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ("abc", "Rule field 'fields' must be a list, not str"),
        ([1, 2], "Rule field 'fields' must be a list of strings, but has an item that is a int"),
        (["target.ip", None], "Rule field 'fields' must be a list of strings, but has an item that is a NoneType"),
    ],
)
@pytest.mark.parametrize("of_base", [False, True], ids=["correlation-rule", "base-rule"])
def test_fields_of_the_wrong_type_are_refused(fields: Any, message: str, of_base: bool):
    # A caller can change a base rule's fields after it was converted and before the correlation rule is.
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    backend.convert_rule(rules.rules[0], "yara_l")
    rules.rules[0 if of_base else 1].fields = fields
    with pytest.raises(SigmaTransformationError) as excinfo:
        backend.convert_correlation_rule(correlation_of(rules), "yara_l")
    assert str(excinfo.value) == message


def test_a_base_rule_whose_fields_were_set_to_none_adds_no_outcome_line():
    rules = collection(LOGIN.replace("detection:", "fields: [target.ip]\ndetection:"), correlation())
    backend = new_backend()
    backend.convert_rule(rules.rules[0], "yara_l")
    rules.rules[0].fields = None  # pyright: ignore[reportAttributeAccessIssue]  # a caller could
    assert backend.convert_correlation_rule(correlation_of(rules), "yara_l") == [CORRELATED]


@pytest.mark.parametrize("limit", [len(LOGIN_QUERY), len(LOGIN_QUERY) - 1])
def test_the_policys_limit_on_the_length_of_the_base_queries_applies(limit: int):
    backend = new_backend()
    backend.processing_pipeline.policy = SigmaPolicy(max_correlation_query_length=limit)
    rules = collection(LOGIN, correlation())
    if limit == len(LOGIN_QUERY):
        assert backend.convert(rules, "yara_l") == [CORRELATED]
        return
    with pytest.raises(SigmaConversionError) as excinfo:
        backend.convert(rules, "yara_l")
    # str() of this error also has the whole rule object in it.
    assert excinfo.value.rule is correlation_of(rules)
    assert excinfo.value.args == (
        f"Queries of the rules referenced by the correlation rule exceed the maximum total length of {limit} "
        "characters.",
    )


@pytest.mark.parametrize(
    ("references", "message"),
    [
        ([], "The correlation rule doesn't refer to any rule"),
        (None, "The correlation rule doesn't refer to any rule"),
        (["login"], "A rule the correlation rule refers to must be a rule reference, not str"),
        (
            [SigmaRuleReference("login")],
            "The rule 'login' isn't available: convert the correlation rule in one collection with the rules it "
            "refers to",
        ),
    ],
)
def test_rule_references_of_the_wrong_type_are_refused(references: Any, message: str):
    # convert() looks the references up again, so this calls the method for one rule.
    rules = collection(LOGIN, correlation())
    correlation_of(rules).referenced_rules = references
    with pytest.raises(SigmaTransformationError) as excinfo:
        new_backend().convert_correlation_rule(correlation_of(rules), "yara_l")
    assert str(excinfo.value) == message


@pytest.mark.parametrize(
    ("count", "message"),
    [
        (
            float("nan"),
            "The condition's threshold nan isn't a whole number, and a YARA-L condition accepts only a whole number",
        ),
        (
            float("inf"),
            "The condition's threshold inf isn't a whole number, and a YARA-L condition accepts only a whole number",
        ),
        (
            10.0,
            "The condition's threshold 10.0 isn't a whole number, and a YARA-L condition accepts only a whole number",
        ),
        (-1, "The condition's threshold is negative, and YARA-L has no negative numbers"),
        (-(10**5000), "The condition's threshold is negative, and YARA-L has no negative numbers"),
        (
            10**5000,
            "The condition's threshold is larger than 9223372036854775807, the largest number the backend writes",
        ),
    ],
    ids=["nan", "inf", "float", "negative", "long-negative", "long"],
)
def test_a_number_yara_l_cant_write_is_refused(count: float, message: str):
    assert _error(lambda rule: setattr(rule.condition, "count", count)) == (
        SigmaFeatureNotSupportedByBackendError,
        message,
    )


@pytest.mark.parametrize("field", [None, 5, [], [5], ()])
def test_a_condition_field_of_the_wrong_type_is_refused(field: object):
    rule = correlation("value_count", condition="{gte: 2, field: target.ip}")
    assert _error(lambda changed: setattr(changed.condition, "fieldref", field), rule) == (
        SigmaTransformationError,
        "The condition's field must be a field name",
    )


def test_wrong_types_in_an_alias_from_yaml_are_refused():
    rule = correlation(more="  aliases:\n    who: {login: [target.ip]}\n")
    assert _error(lambda _: None, rule) == (
        SigmaTransformationError,
        "The alias 'who' must name one field for the rule 'login', not a list",
    )


@pytest.mark.parametrize("digits", [7, 5000])
def test_a_very_long_timespan_is_refused(digits: int):
    # Python refuses to read an int of thousands of digits, so the length is checked first.
    spec = "9" * digits + "m"
    assert _error(lambda rule: setattr(rule.timespan, "spec", spec)) == (
        SigmaFeatureNotSupportedByBackendError,
        f"The timespan {spec!r} is too long: a YARA-L match window must be between 1 minute and 48 hours",
    )


# Rules and text changed during the conversion


@pytest.mark.parametrize("of_base", [False, True], ids=["correlation-rule", "base-rule"])
@pytest.mark.parametrize("change", [lambda text: text + " or true", lambda text: text.replace("4625", "1")])
def test_a_callback_that_changes_a_text_is_refused(of_base: bool, change: Callable[[str], str]):
    def callback(rule: Any, output_format: Any, index: int, condition: Any, result: Any) -> Any:
        return change(result) if isinstance(rule, SigmaCorrelationRule) is not of_base else result

    with pytest.raises(SigmaTransformationError) as excinfo:
        new_backend().convert(collection(LOGIN, correlation()), "yara_l", callback=callback)
    assert str(excinfo.value) == (
        "The query of the rule 'login', which the correlation rule refers to, isn't what the SecOps backend wrote in "
        "the yara_l format, so it can't be used in a correlation rule: a conversion callback must leave it unchanged"
        if of_base
        else "The text of the correlation rule isn't what the SecOps backend wrote, so it can't be put in a YARA-L "
        "rule: a conversion callback or a postprocessing step of a pipeline must leave it unchanged"
    )


def test_a_callback_that_drops_a_base_query_is_refused():
    def callback(rule: Any, output_format: Any, index: int, condition: Any, result: Any) -> Any:
        return result if isinstance(rule, SigmaCorrelationRule) else None

    with pytest.raises(SigmaTransformationError) as excinfo:
        new_backend().convert(collection(LOGIN, correlation()), "yara_l", callback=callback)
    assert str(excinfo.value) == "The rule 'login', which the correlation rule refers to, has no query"


def test_a_callback_that_changes_nothing_is_fine():
    seen: list[str] = []

    def callback(rule: Any, output_format: Any, index: int, condition: Any, result: Any) -> Any:
        seen.append(rule.title)
        return result

    rules = collection(LOGIN, correlation())
    assert new_backend().convert(rules, "yara_l", callback=callback) == [CORRELATED]
    assert seen == ["Failed login", "Correlated"]


@dataclass
class _AddText(QueryPostprocessingTransformation):
    def apply(self, rule: Any, query: Any) -> Any:
        return query + " or true"


def test_a_postprocessing_step_that_changes_the_text_is_refused():
    step = ProcessingPipeline(postprocessing_items=[QueryPostprocessingItem(_AddText())])
    with pytest.raises(SigmaTransformationError) as excinfo:
        new_backend(step).convert(collection(LOGIN, correlation()), "yara_l")
    assert str(excinfo.value) == (
        "The text of the correlation rule isn't what the SecOps backend wrote, so it can't be put in a YARA-L rule: "
        "a conversion callback or a postprocessing step of a pipeline must leave it unchanged"
    )


@dataclass
class _ChangeCorrelation(PreprocessingTransformation):
    """Changes a correlation rule during pySigma's pipeline pass, after the backend has read it."""

    def apply(self, rule: Any) -> None:
        if isinstance(rule, SigmaCorrelationRule):
            rule.group_by = ["evil"]
            rule.fields = ["evil"]
            rule.timespan.spec = "evil"
            rule.condition.count = "evil"  # pyright: ignore[reportAttributeAccessIssue]  # wrong on purpose
            rule.aliases = SigmaCorrelationFieldAliases()


def test_changes_after_the_rule_was_read_dont_reach_the_output():
    step = ProcessingPipeline([ProcessingItem(_ChangeCorrelation())])
    rules = collection(LOGIN, correlation(extra="fields: [target.ip]\n"))
    assert new_backend(step).convert(rules, "yara_l") == [
        expected_rule(
            LOGIN_EVENTS,
            "#event1 >= 10",
            meta=['fields = "$event1.target.ip"'],
            outcome=["$field_target_ip = array_distinct($event1.target.ip)"],
        )
    ]


@pytest.mark.parametrize("part", ["event_types", "level"])
def test_an_unusual_level_or_event_type_in_a_base_rule_cant_change_the_structure(part: str):
    rules = collection(LOGIN, correlation(extra="level: high\n"))
    backend = new_backend()
    login = rules.rules[0]
    backend.convert_rule(login, "yara_l")
    if part == "event_types":
        login.custom_attributes["event_types"] = ('USER_LOGIN" or "a" = "a',)
        with pytest.raises(SigmaTransformationError) as excinfo:
            backend.convert_correlation_rule(correlation_of(rules), "yara_l")
        assert str(excinfo.value) == """Invalid UDM event type: 'USER_LOGIN" or "a" = "a'"""
    else:
        correlation_of(rules).level = "80) or max(90"  # pyright: ignore[reportAttributeAccessIssue]  # a caller could
        # Text isn't a SigmaLevel, so there is no risk score, and the text is quoted in meta:.
        assert backend.convert_correlation_rule(correlation_of(rules), "yara_l") == [
            expected_rule(LOGIN_EVENTS, "#event1 >= 10", meta=['severity = "80) or max(90"'])
        ]


# Writing a query for an event variable


def _without_event_variables() -> Any:
    """A backend whose yara_l pipeline doesn't put $event1. in front of field names."""
    backend = new_backend()
    pipelines = dict(backend.output_format_processing_pipeline)
    yara_l = copy.copy(pipelines["yara_l"])
    yara_l.items = yara_l.items[:1]
    pipelines["yara_l"] = yara_l
    backend.output_format_processing_pipeline = pipelines
    return backend


@pytest.mark.parametrize(
    ("detection", "field"),
    [("{principal.hostname: x}", "principal.hostname"), ("{principal.ip|cidr: 10.0.0.0/8}", "principal.ip")],
    ids=["value", "cidr"],
)
def test_a_field_without_an_event_variable_is_refused(detection: str, field: str):
    base = LOGIN.replace("{metadata.product_event_type: '4625'}", detection)
    backend = _without_event_variables()
    with pytest.raises(SigmaTransformationError) as excinfo:
        backend.convert(collection(base, correlation()), "yara_l")
    assert str(excinfo.value) == (
        f"The field name '{field}' has no event variable '$event1.', so it can't be used in a correlation rule"
    )
    assert backend._event_number is None


def test_a_group_by_field_that_loses_its_event_variable_is_refused():
    backend = new_backend()
    pipelines = dict(backend.output_format_processing_pipeline)
    pipelines["yara_l"] = pipelines["yara_l"] + ProcessingPipeline(
        [ProcessingItem(FieldMappingTransformation({"$event1.principal.ip": "principal.ip"}))]
    )
    backend.output_format_processing_pipeline = pipelines
    with pytest.raises(SigmaTransformationError) as excinfo:
        backend.convert(collection(LOGIN, correlation()), "yara_l")
    assert str(excinfo.value) == (
        "The pipeline gave the field name 'principal.ip' without the event variable '$event1.', so it can't be used "
        "in a correlation rule"
    )


def test_pysigmas_methods_for_a_type_cant_be_called_alone():
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    # What was worked out for one conversion isn't kept for a later call.
    assert backend.convert(rules, "yara_l") == [CORRELATED]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert_correlation_event_count_rule(correlation_of(rules))
    assert str(excinfo.value) == (
        "A correlation rule can be converted only through convert() or convert_correlation_rule()"
    )


@dataclass
class _NotImplemented(PreprocessingTransformation):
    """A step that can't handle a correlation rule, or a base rule's copy (the backend's look-up of a field), which
    has the group-by field in its fields."""

    of_correlation: bool = True

    def apply(self, rule: Any) -> None:
        is_copy = not isinstance(rule, SigmaCorrelationRule) and "principal.ip" in rule.fields
        if isinstance(rule, SigmaCorrelationRule) if self.of_correlation else is_copy:
            raise NotImplementedError("no support")


@pytest.mark.parametrize("collect_errors", [False, True])
@pytest.mark.parametrize("of_correlation", [True, False])
def test_a_step_that_raises_a_plain_not_implemented_error_passes_through(of_correlation: bool, collect_errors: bool):
    # Only a SigmaError is collected, and the error is neither translated nor edited.
    step = ProcessingPipeline([ProcessingItem(_NotImplemented(of_correlation))])
    backend = new_backend(step, collect_errors=collect_errors)
    with pytest.raises(NotImplementedError) as excinfo:
        backend.convert(collection(LOGIN, correlation()), "yara_l")
    assert type(excinfo.value) is NotImplementedError
    assert str(excinfo.value) == "no support"
    assert backend.errors == []


# The writers in yara_l_sections.py check what they are given


@pytest.mark.parametrize(
    ("write", "message"),
    [
        (lambda: alternatives_line("event1", [([], "a")]), "'event1' isn't a YARA-L event variable"),
        (lambda: alternatives_line("$event1", []), "A YARA-L events: line needs at least one query"),
        (
            lambda: alternatives_line("$event2", [([LOGIN_TYPES], "a")]),
            f"{[LOGIN_TYPES]!r} aren't metadata conditions for $event2",
        ),
        (lambda: every_event_condition([]), "A YARA-L condition: section needs at least one event variable"),
        (
            lambda: every_event_condition([1, "2 or $event3"]),  # pyright: ignore[reportArgumentType]  # wrong on purpose
            "A YARA-L event variable number must be a whole number of at least 1: '2 or $event3'",
        ),
        (
            lambda: every_event_condition([], [1]),
            "A YARA-L condition: section needs at least one event variable",
        ),
        (
            lambda: every_event_condition([1], ["2 or $event3"]),  # pyright: ignore[reportArgumentType]  # on purpose
            "A YARA-L event variable number must be a whole number of at least 1: '2 or $event3'",
        ),
        (
            lambda: every_event_condition([1, 2], [2]),
            "A YARA-L condition: section can't need an event and need it to be absent",
        ),
        (
            lambda: match_line(["a"], "5m", "1, $b"),  # pyright: ignore[reportArgumentType]  # wrong on purpose
            "A YARA-L event variable number must be a whole number of at least 1: '1, $b'",
        ),
        (lambda: match_line(["a"], "5m", 0), "A YARA-L event variable number must be a whole number of at least 1: 0"),
        (lambda: event_order_line(0), "A YARA-L event variable number must be a whole number of at least 1: 0"),
        (lambda: match_line([], "5m"), "A YARA-L match: section needs at least one placeholder"),
        (lambda: match_line(["a"], "5s"), "'5s' isn't a YARA-L match window"),
        (lambda: match_line(["a"], "5m\n"), "'5m\\n' isn't a YARA-L match window"),
        (lambda: match_line(["A b"], "5m"), "'A b' isn't a YARA-L variable name"),
        (
            lambda: placeholder_line("a", 1, "principal.ip = 1"),
            "Field name 'principal.ip = 1' can't be written into a YARA-L rule: field names may contain only ASCII "
            "letters, digits and underscores, in dot-separated parts that don't start with a digit, and one quoted key "
            'in brackets at the end for a map field, such as additional.fields["key"]',
        ),
        (
            lambda: aggregate_line(SigmaCorrelationType.EVENT_COUNT, 1, "target.port"),
            f"{SigmaCorrelationType.EVENT_COUNT!r} has no YARA-L aggregation",
        ),
        (
            lambda: aggregate_line("value_sum", 1, "target.port"),  # pyright: ignore[reportArgumentType]  # wrong on purpose
            "'value_sum' has no YARA-L aggregation",
        ),
        (
            lambda: event_count_condition(1, ">=", 1),  # pyright: ignore[reportArgumentType]  # wrong on purpose
            "'>=' isn't a Sigma correlation condition operator",
        ),
        (
            lambda: event_count_condition(1, SigmaCorrelationConditionOperator.GTE, "1"),
            "The condition's threshold must be a whole number, not str",
        ),
    ],
)
def test_a_writer_refuses_what_it_cant_write(write: Callable[[], str], message: str):
    with pytest.raises(SigmaTransformationError) as excinfo:
        write()
    assert str(excinfo.value) == message


@pytest.mark.parametrize("query", ["", " ", "a\nb", "a\u2028b"])
def test_an_alternative_must_be_one_line(query: str):
    with pytest.raises(SigmaTransformationError) as excinfo:
        alternatives_line("$event1", [([], "a"), ([], query)])
    assert str(excinfo.value) == (
        "The YARA-L query has a line break or is empty, so it can't be put in the events: section"
    )
