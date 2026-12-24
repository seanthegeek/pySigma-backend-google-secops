"""How a correlation rule's field names are looked up in the rules it refers to (#97, field_lookup.py).

The pipeline runs once on a copy of each rule from before its conversion. These tests use pipeline steps that depend on
the rule's detection, count the runs, and use steps after which the run doesn't show what became of each name. Except
where a test is about one field's line, each compares the whole YARA-L rule.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import (
    SigmaConversionError,
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaTransformationError,
)
from sigma.modifiers import SigmaAllModifier
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.conditions import (
    ExcludeFieldCondition,
    IncludeFieldCondition,
    LogsourceCondition,
    RuleAttributeCondition,
    RuleContainsDetectionItemCondition,
    RuleProcessingItemAppliedCondition,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddFieldnamePrefixTransformation,
    AddFieldTransformation,
    ChangeLogsourceTransformation,
    DetectionItemFailureTransformation,
    FieldFunctionTransformation,
    FieldMappingTransformation,
    PreprocessingTransformation,
    SetFieldTransformation,
)
from sigma.rule import SigmaRule, SigmaRuleTag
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
    correlation,
    correlation_of,
    expected_rule,
    for_event,
    new_backend,
)

CORRELATED = expected_rule(LOGIN_EVENTS, "#event1 >= 10")


def _backend(*steps: ProcessingItem, collect_errors: bool = False) -> Any:
    """A backend whose pipeline runs the given steps before the SecOps pipeline."""
    backend = new_backend(collect_errors=collect_errors)
    backend.processing_pipeline = ProcessingPipeline(list(steps)) + backend.processing_pipeline
    return backend


@dataclass
class _Seen(PreprocessingTransformation):
    """Records the name of each rule the pipeline runs on."""

    names: list[str | None] = field(default_factory=list)

    def apply(self, rule: Any) -> None:
        self.names.append(rule.name)


# Steps that depend on the rule's detection


def _who_by_event_id() -> list[ProcessingItem]:
    """Maps Who to the target's user in a rule for event ID 4625, and to the principal's in any other rule."""
    return [
        ProcessingItem(
            FieldMappingTransformation({"Who": "target.user.userid"}),
            rule_conditions=[RuleContainsDetectionItemCondition("EventID", 4625)],
            identifier="target",
        ),
        ProcessingItem(
            FieldMappingTransformation({"Who": "principal.user.userid"}),
            rule_conditions=[RuleProcessingItemAppliedCondition("target")],
            rule_condition_negation=True,
        ),
    ]


def _who_rule(name: str, event_id: int, detection: str = "") -> str:
    detection = detection or f"{{EventID: {event_id}, Who: bob}}"
    return f"""
title: {name}
name: {name}
logsource: {{category: authentication}}
detection:
  sel: {detection}
  condition: sel
"""


def _who_query(event_id: int, side: str) -> str:
    return f'$event1.metadata.product_event_type = "{event_id}" nocase AND $event1.{side}.user.userid = "bob" nocase'


FAILED = _who_rule("failed", 4625)
WORKED = _who_rule("worked", 4624)
BY_WHO = correlation(rules="[failed]", group_by="[Who]")
FAILED_BY_WHO = expected_rule(
    [_who_query(4625, "target"), "$group_who = $event1.target.user.userid"],
    "#event1 >= 10",
    match="$group_who over 5m",
)


def test_a_group_by_field_is_mapped_as_the_rules_detection_decides():
    worked = correlation(rules="[worked]", group_by="[Who]")
    assert _backend(*_who_by_event_id()).convert(collection(FAILED, WORKED, BY_WHO, worked), "yara_l") == [
        FAILED_BY_WHO,
        expected_rule(
            [_who_query(4624, "principal"), "$group_who = $event1.principal.user.userid"],
            "#event1 >= 10",
            match="$group_who over 5m",
        ),
    ]


def test_every_field_of_a_temporal_rule_is_mapped_as_each_rules_detection_decides():
    rule = correlation(
        "temporal", "[failed, worked]", group_by="[Who]", condition="null", extra="fields: [Who, principal.ip]\n"
    )
    ip_lines = [f"$field_principal_ip_event{n} = array_distinct($event{n}.principal.ip)" for n in (1, 2)]
    assert _backend(*_who_by_event_id()).convert(collection(FAILED, WORKED, rule), "yara_l") == [
        expected_rule(
            [
                _who_query(4625, "target"),
                "$group_who = $event1.target.user.userid",
                *for_event(2, _who_query(4624, "principal"), "$group_who = $event1.principal.user.userid"),
            ],
            "$event1 and $event2",
            match="$group_who over 5m",
            outcome=ip_lines,
            meta=[
                'fields = "$event1.target.user.userid, $event1.principal.ip, $event2.principal.user.userid, '
                '$event2.principal.ip"'
            ],
        )
    ]


def test_a_counted_field_is_mapped_as_the_rules_detection_decides():
    rule = correlation("value_count", "[failed]", condition="{gte: 3, field: Who}")
    assert _backend(*_who_by_event_id()).convert(collection(FAILED, rule), "yara_l") == [
        expected_rule(
            [_who_query(4625, "target"), '$event1.target.user.userid != ""', GROUP_LINE],
            "$event1 and $value_count >= 3",
            outcome=["$value_count = count_distinct($event1.target.user.userid)"],
        )
    ]


def test_a_condition_on_a_nested_detection_is_seen():
    nested = _who_rule("failed", 4625, "[{EventID: 4625, Who: bob}, [{EventID: 4625}, {Who: bob}]]")
    [rule] = _backend(*_who_by_event_id()).convert(collection(nested, BY_WHO), "yara_l")
    assert "    $group_who = $event1.target.user.userid\n" in rule


def test_a_step_that_refuses_unknown_detection_fields_doesnt_refuse_the_look_up():
    def guard() -> ProcessingItem:
        return ProcessingItem(
            DetectionItemFailureTransformation("field not supported"),
            field_name_conditions=[ExcludeFieldCondition(fields=["CommandLine", "User"])],
        )

    rule = correlation(rules="[process]", group_by="[User]")
    assert _backend(guard()).convert(collection(PROCESS, rule), "yara_l") == [
        expected_rule(
            [PROCESS_TYPES, PROCESS_QUERY, "$group_user = $event1.target.user.userid"],
            "#event1 >= 10",
            match="$group_user over 5m",
        )
    ]
    # The step does refuse the detection of another rule.
    with pytest.raises(SigmaTransformationError) as excinfo:
        _backend(guard()).convert(collection(NETWORK, correlation(rules="[network]", group_by="[User]")), "yara_l")
    assert str(excinfo.value) == "field not supported"


def test_a_log_source_that_a_step_sets_by_event_id_is_used():
    # User is target.user.userid for a process and principal.user.userid for a network connection.
    change = ProcessingItem(
        ChangeLogsourceTransformation(category="network_connection", product="windows"),
        rule_conditions=[RuleContainsDetectionItemCondition("EventID", 3)],
    )
    base = """
title: P
name: process
logsource: {category: process_creation, product: windows}
detection:
  sel: {EventID: 3, User: bob}
  condition: sel
"""
    rule = correlation(rules="[process]", group_by="[User]")
    assert _backend(change).convert(collection(base, rule), "yara_l") == [
        expected_rule(
            [
                NETWORK_TYPES,
                '$event1.metadata.product_event_type = "3" nocase AND $event1.principal.user.userid = "bob" nocase',
                "$group_user = $event1.principal.user.userid",
            ],
            "#event1 >= 10",
            match="$group_user over 5m",
        )
    ]


# The copy from before the conversion


def test_correlation_rules_that_come_first_or_share_a_rule_get_the_same_answer():
    backend = _backend(*_who_by_event_id())
    assert backend.convert(collection(BY_WHO, FAILED, BY_WHO), "yara_l") == [FAILED_BY_WHO, FAILED_BY_WHO]


def _state(rule: Any) -> dict[str, object]:
    """What a step can see of a rule with one item for the event ID in its first detection."""
    [condition] = rule.detection.parsed_condition
    item: Any = rule.detection.detections["sel"].detection_items[0]
    return {
        "value": item.value[0].number,
        "modifiers": list(item.modifiers),
        "conditions": [*rule.detection.condition, condition.condition],
        # What the condition's own detections say, which is what a step that parses it sees.
        "value in the condition": condition.parsed.args[0].value.number,
        "steps": [*rule.applied_processing_items, *item.applied_processing_items, *condition.applied_processing_items],
        "tags": list(rule.tags),
        "custom": dict(rule.custom_attributes),
    }


@dataclass
class _LookThenChange(PreprocessingTransformation):
    """Records what it sees of each base rule and then changes all of it in place."""

    seen: list[dict[str, object]] = field(default_factory=list)

    def apply(self, rule: Any) -> None:
        if not isinstance(rule, SigmaRule):
            return
        self.seen.append(_state(rule))
        [condition] = rule.detection.parsed_condition
        item: Any = rule.detection.detections["sel"].detection_items[0]
        item.value[0].number = 1
        item.modifiers.append(SigmaAllModifier)
        rule.detection.condition.append("other")
        condition.condition = "sel and sel"
        for part in (rule, item, condition):
            part.applied_processing_items.add("other")
        rule.tags.append(SigmaRuleTag("other", "tag"))
        rule.custom_attributes["other"] = 1


def test_what_steps_change_in_place_doesnt_change_the_copy():
    step = _LookThenChange()
    rules = collection(FAILED, BY_WHO, BY_WHO)
    start = _state(rules.rules[0])
    assert start == {
        "value": 4625,
        "modifiers": [],
        "conditions": ["sel", "sel"],
        "value in the condition": 4625,
        "steps": [],
        "tags": [],
        "custom": {},
    }
    first, second = _backend(ProcessingItem(step), *_who_by_event_id()).convert(rules, "yara_l")
    # The conversion and both look-ups start from the same rule.
    assert step.seen == [start] * 3
    assert first == second


def test_a_rule_converted_to_the_default_format_first():
    # The first conversion renames EventID, so a copy made for the second one couldn't tell what Who is.
    rules = collection(FAILED, BY_WHO)
    backend = _backend(*_who_by_event_id(), collect_errors=True)
    assert backend.convert(rules) == []
    backend.errors.clear()
    assert backend.convert(rules, "yara_l") == [FAILED_BY_WHO]
    assert backend.errors == []


def _set_field(rule: Any, name: str) -> None:
    rule.detection.detections["sel"].detection_items[0].field = name


def test_a_rule_corrected_after_a_failure_is_looked_up_as_corrected():
    rules = collection(LOGIN, correlation())
    login = rules.rules[0]
    _set_field(login, "Nope")
    backend = new_backend(collect_errors=True)
    assert backend.convert(rules, "yara_l") == []
    assert len(backend.errors) == 2
    backend.errors.clear()
    _set_field(login, "metadata.product_event_type")
    assert backend.convert(rules, "yara_l") == [CORRELATED]
    assert backend.errors == []


def test_a_rule_given_another_detection_is_looked_up_with_it():
    rules = collection(WORKED.replace("worked", "failed"), BY_WHO)
    backend = _backend(*_who_by_event_id(), collect_errors=True)
    backend.convert(rules)
    backend.errors.clear()
    rule: Any = rules.rules[0]
    rule.detection = SigmaRule.from_yaml(FAILED).detection
    assert backend.convert(rules, "yara_l") == [FAILED_BY_WHO]
    # The new copy doesn't hold on to the old one.
    assert "_secops_original" not in vars(rule._secops_original.rule)


def test_only_a_rule_a_correlation_refers_to_is_copied_and_looked_up():
    seen = _Seen()
    rules = collection(LOGIN, NETWORK, correlation())
    _backend(ProcessingItem(seen)).convert(rules, "yara_l")
    assert seen.names == ["login", "network", "login", None]
    kept = {rule.name: "_secops_original" in vars(rule) for rule in rules.rules}
    assert kept == {"login": True, "network": False, None: False}


def test_a_rule_converted_before_anything_referred_to_it_is_refused():
    login = SigmaRule.from_yaml(LOGIN)
    backend = new_backend()
    backend.convert_rule(login, "yara_l")
    rule = correlation_of(collection(LOGIN, correlation()))
    SigmaCollection([login, rule])
    with pytest.raises(SigmaTransformationError) as excinfo:
        backend.convert_correlation_rule(rule, "yara_l")
    assert str(excinfo.value) == (
        "The rule 'login' was converted before a correlation rule referred to it: convert the correlation rule in one "
        "collection with the rules it refers to"
    )


def test_a_backend_that_hasnt_converted_anything_can_convert_the_correlation_rule():
    rules = collection(LOGIN, correlation())
    new_backend().convert_rule(rules.rules[0], "yara_l")
    assert new_backend().convert_correlation_rule(correlation_of(rules), "yara_l") == [CORRELATED]


# The number of runs

MANY_NAMES = [
    f"{noun}.{name}"
    for noun in ("principal", "target", "src", "observer", "about")
    for name in ("ip", "hostname", "user.userid", "port", "url", "application", "asset_id", "process.pid")
]


@pytest.mark.parametrize("count", [1, 20])
@pytest.mark.parametrize("type", ["event_count", "temporal"])
def test_the_pipeline_runs_once_for_each_rule_whatever_the_number_of_names(count: int, type: str):
    seen = _Seen()
    names = MANY_NAMES[:count]
    rule = correlation(
        type,
        "[login, network]",
        f"[{', '.join(names)}]",
        condition="{gte: 2}",
        extra=f"fields: [{', '.join(MANY_NAMES)}]\n",
    )
    [converted] = _backend(ProcessingItem(seen)).convert(collection(LOGIN, NETWORK, rule), "yara_l")
    assert seen.names == ["login", "network", "login", "network", None]
    first = [line for line in converted.splitlines() if line.startswith("    $group_") and " = $event1." in line]
    assert [line.split("$event1.")[1] for line in first] == names


HOSTILE = """
  aliases:
    a: {login: secops_field_lookup_marker_0_}
    b: {login: "secops_field_lookup_marker_00000000000000000000000000000000_1_"}
    c: {login: ""}
    d: {login: "$event1.principal.ip"}
    e: {login: ComputerName}
    f: {login: nope}
    g: {login: "%x%*?"}
"""


def test_a_rule_file_cant_make_the_pipeline_run_more_than_once_for_a_rule():
    seen = _Seen()
    fields = (
        '[a, a, "", secops_field_lookup_marker_0_, "secops_field_lookup_marker_00000000000000000000000000000000_0_", '
        'ComputerName, "%x%", "\\u2028"]'
    )
    login = LOGIN.replace("logsource:", f"fields: {fields}\nlogsource:")
    rule = correlation(group_by="[a, b, c, d, e, f, g, a]", more=HOSTILE[1:], extra=f"fields: {fields}\n")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(ProcessingItem(seen)).convert(collection(login, rule), "yara_l")
    assert str(excinfo.value) == (
        "The field 'secops_field_lookup_marker_0_' of the alias 'a' (in the rule 'login') isn't a UDM field, and the "
        "pipeline didn't map it to one"
    )
    assert seen.names == ["login", "login"]


def test_a_group_by_name_that_is_too_long_is_refused_before_any_look_up():
    seen = _Seen()
    long = "a" * 59
    rule = correlation(group_by=f"[principal.ip, {long}]", more=f"  aliases:\n    {long}: {{login: target.ip}}\n")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(ProcessingItem(seen)).convert(collection(LOGIN, rule), "yara_l")
    assert str(excinfo.value) == (
        f"The group-by field '{long}' is too long to name a YARA-L variable after (64 characters at most, with the "
        "prefix group_). Give the field a shorter name in the correlation rule's aliases and group by that name"
    )
    assert seen.names == ["login"]


def test_more_than_20_group_by_entries_are_refused_before_any_look_up():
    seen = _Seen()
    names = MANY_NAMES[:21]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(ProcessingItem(seen)).convert(
            collection(LOGIN, correlation(group_by=f"[{', '.join(names)}]")), "yara_l"
        )
    assert str(excinfo.value) == (
        "The correlation rule has 21 group-by entries, and the SecOps backend accepts at most 20"
    )
    assert seen.names == ["login"]


@pytest.mark.parametrize("count", [100, 102])
def test_only_the_first_100_of_the_correlation_rules_own_fields_are_looked_up(count: int):
    # The first name is there twice and counts once. The step would map Late, and outcome: would have a line for it and
    # for target.ip, if they were looked up.
    names = ["DestinationPort", *(f"x{number}" for number in range(2, 101)), "Late", "target.ip"][:count]
    looked_up = ["target.port", *names[1:100]]
    rule = correlation(rules="[network]", extra=f"fields: [DestinationPort, {', '.join(names)}]\n")
    late = ProcessingItem(FieldMappingTransformation({"Late": "src.ip"}))
    written = [*(f"$event1.{name}" for name in looked_up), *names[100:]]
    assert _backend(late).convert(collection(NETWORK, rule), "yara_l") == [
        expected_rule(
            [NETWORK_TYPES, NETWORK_QUERY, GROUP_LINE],
            "#event1 >= 10",
            meta=[f'fields = "{", ".join(written)}"'],
            outcome=["$field_target_port = array_distinct($event1.target.port)"],
        )
    ]


def _numbered(number: int) -> str:
    return LOGIN.replace("name: login", f"name: login{number}")


def _too_much_to_look_up(total: str, rules: str, limit: str) -> str:
    return (
        f"The names of the fields the correlation rule uses have {total} characters in all, counted once for every "
        f"rule it refers to ({rules}), and the SecOps backend accepts at most {limit}: use fewer or shorter names "
        "in group-by, aliases, the condition's field and fields, or refer to fewer rules"
    )


@pytest.mark.parametrize("more", [0, 1])
def test_the_names_to_look_up_have_at_most_10_million_characters(more: int):
    # 100 own fields and principal.ip, each with "$event1." in front, have 500,000 characters for each of 20 rules.
    seen = _Seen()
    names = [f"n{number:02}".ljust(4_992, "x") for number in range(99)] + ["n99".ljust(4_972 + more, "x")]
    listed = ", ".join(f"login{number}" for number in range(20))
    rule = correlation(rules=f"[{listed}]", extra=f"fields: [{', '.join(names)}]\n")
    rules = collection(*(_numbered(number) for number in range(20)), rule)
    backend = _backend(ProcessingItem(seen), collect_errors=True)
    converted = backend.convert(rules, "yara_l")
    base_names = [f"login{number}" for number in range(20)]
    if more:
        assert converted == []
        assert [str(error) for _, error in backend.errors] == [_too_much_to_look_up("10,000,020", "20", "10,000,000")]
        assert seen.names == base_names
        return
    one = f"(({LOGIN_TYPES}) AND ({LOGIN_QUERY}))"
    # Not a comparison pytest would explain, which takes long for half a million characters.
    same = converted == [
        expected_rule(
            [f"({' OR '.join([one] * 20)})", GROUP_LINE],
            "#event1 >= 10",
            meta=[f'fields = "{", ".join(f"$event1.{name}" for name in names)}"'],
        )
    ]
    assert same
    assert seen.names == [*base_names, *base_names, None]


@pytest.mark.parametrize("limit", [118, 117])
def test_an_alias_counts_as_the_field_it_names_in_each_rule(monkeypatch: pytest.MonkeyPatch, limit: int):
    # With "$event1." in front, a is principal.ip (20) in login and target.port (19) in network, and so on:
    # login: 20 for a and b together, 19 for the condition's field and 20 for the correlation rule's own.
    # network: 19 for a, 20 for b and 20 for its own; the condition's field is the same as a's.
    monkeypatch.setattr("sigma.backends.secops.secops.MAX_LOOK_UP_CHARACTERS", limit)
    aliases = (
        "  aliases:\n    a: {login: principal.ip, network: target.port}\n"
        "    b: {login: principal.ip, network: principal.ip}\n"
    )
    rule = correlation(
        "value_count",
        "[login, network]",
        "[a, b]",
        condition="{gte: 3, field: target.port}",
        more=aliases,
        extra="fields: [src.hostname, src.hostname]\n",
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        new_backend().convert(collection(LOGIN, NETWORK, rule), "yara_l")
    accepted = (
        "The group-by field 'a' is a different UDM field in different rules (principal.ip in 'login' and target.port "
        "in 'network'), and value_count looks at the events of all its rules together, so it needs one field"
    )
    assert str(excinfo.value) == (accepted if limit == 118 else _too_much_to_look_up("118", "2", "117"))


def test_the_error_about_the_names_to_look_up_reads_well_for_one_rule(monkeypatch: pytest.MonkeyPatch):
    # principal.ip counts twice, as a group-by field and as one of the correlation rule's own.
    monkeypatch.setattr("sigma.backends.secops.secops.MAX_LOOK_UP_CHARACTERS", 39)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        new_backend().convert(collection(LOGIN, correlation(extra="fields: [principal.ip]\n")), "yara_l")
    assert str(excinfo.value) == (
        "The names of the fields the correlation rule uses have 40 characters in all, counted once for every rule it "
        "refers to (1), and the SecOps backend accepts at most 39: use fewer or shorter names in group-by, aliases, "
        "the condition's field and fields, or refer to fewer rules"
    )


@pytest.mark.parametrize("limit", [78, 77])
def test_the_rules_that_must_not_match_count_too(monkeypatch: pytest.MonkeyPatch, limit: int):
    # With "$event1." in front, principal.ip (20) for each rule, and target.port (19) as the correlation rule's own,
    # which is looked up in each rule though only the first event's fields are listed.
    monkeypatch.setattr("sigma.backends.secops.secops.MAX_LOOK_UP_CHARACTERS", limit)
    rule = correlation(
        "temporal_ordered", "[login, network]", condition="login and not network", extra="fields: [target.port]\n"
    )
    rules = collection(LOGIN, NETWORK, rule)
    if limit == 78:
        assert len(new_backend().convert(rules, "yara_l")) == 1
        return
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        new_backend().convert(rules, "yara_l")
    assert str(excinfo.value) == _too_much_to_look_up("78", "2", "77")


def test_a_temporal_rule_whose_fields_are_too_much_text_is_refused_for_its_length():
    # The names, with "$event1." in front, have 500,000 characters for each of two rules, and meta: has them all.
    names = [f"n{number:02}".ljust(4_992, "x") for number in range(100)]
    rule = correlation("temporal", "[login, network]", condition="null", extra=f"fields: [{', '.join(names)}]\n")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        new_backend().convert(collection(LOGIN, NETWORK, rule), "yara_l")
    written = [f"$event{event}.{name}" for event in (1, 2) for name in names]
    whole = expected_rule(
        [*LOGIN_EVENTS, *for_event(2, NETWORK_TYPES, NETWORK_QUERY, GROUP_LINE)],
        "$event1 and $event2",
        meta=[f'fields = "{", ".join(written)}"'],
    )
    assert str(excinfo.value).startswith(
        f"The YARA-L rule is {len(whole):,} characters long, more than the 1,000,000 characters SecOps accepts in a "
        "rule. "
    )


# Steps after which the run doesn't show what became of each name


@dataclass
class _Fields(PreprocessingTransformation):
    """Replaces a rule's list of fields by what a function makes of it."""

    change: Callable[[list[str]], list[str]]

    def apply(self, rule: Any) -> None:
        rule.fields = self.change(rule.fields)


GONE = (
    "The group-by field 'a' (in the rule 'login') can't be found after the pipeline ran: a step drops the name from "
    "the rule's list of fields, or moves it to another place there"
)
KNOWN = {name: name for name in ("metadata.product_event_type", "DestinationPort", "principal.ip", "target.ip")}


def _function(function: Callable[[str], str]) -> FieldFunctionTransformation:
    """A step that maps every field name with a function."""
    call: Any = function
    return FieldFunctionTransformation({}, call)


def _strict(**mapping: str) -> FieldMappingTransformation:
    """A step that raises an error for a name it has no mapping for."""
    names: Any = {**KNOWN, **mapping}
    return FieldMappingTransformation(names, strict=True)


def _for_base_rules(step: Any) -> ProcessingItem:
    """The step, only for the base rules: a correlation rule's own names go through the pipeline too."""
    return ProcessingItem(step, rule_conditions=[RuleAttributeCondition("title", "Correlated", "ne")])


SWAPPED = """  aliases:
    a: {login: principal.ip, network: target.ip}
    b: {login: target.ip, network: principal.ip}
"""


def test_each_name_keeps_its_own_field():
    seen = _Seen()
    rule = correlation("temporal", "[login, network]", "[a, b]", condition="null", more=SWAPPED)
    backend = _backend(ProcessingItem(seen), _for_base_rules(_function(lambda name: name.swapcase().swapcase())))
    assert backend.convert(collection(LOGIN, NETWORK, rule), "yara_l") == [
        expected_rule(
            [
                LOGIN_TYPES,
                LOGIN_QUERY,
                "$group_a = $event1.principal.ip",
                "$group_b = $event1.target.ip",
                *for_event(2, NETWORK_TYPES, NETWORK_QUERY),
                "$group_a = $event2.target.ip",
                "$group_b = $event2.principal.ip",
            ],
            "$event1 and $event2",
            match="$group_a, $group_b over 5m",
        )
    ]
    assert seen.names == ["login", "network", "login", "network", None]


@pytest.mark.parametrize("group_by", ["[principal.ip]", "[a, b]"], ids=["one-name", "two-names"])
@pytest.mark.parametrize(
    "step",
    [
        pytest.param(lambda: SetFieldTransformation(["target.hostname"]), id="set-field"),
        pytest.param(lambda: SetFieldTransformation([]), id="set-no-field"),
        pytest.param(lambda: _Fields(sorted), id="sorted"),
        pytest.param(lambda: _Fields(lambda names: sorted(names, reverse=True)), id="sorted-backwards"),
        pytest.param(lambda: _Fields(lambda names: sorted(names, key=len)), id="sorted-by-length"),
        pytest.param(lambda: _Fields(lambda names: names[::-1]), id="reversed"),
        pytest.param(lambda: _Fields(lambda names: list(dict.fromkeys(names))), id="without-repeated-names"),
        pytest.param(lambda: _Fields(lambda names: names * 2), id="repeated"),
        pytest.param(lambda: _Fields(lambda names: names[:-1]), id="without-the-last"),
        pytest.param(lambda: _Fields(lambda names: [name for name in names if name in KNOWN]), id="only-known-names"),
        pytest.param(lambda: _function(lambda name: KNOWN.get(name, name.title())), id="title-case"),
    ],
)
def test_a_step_that_changes_the_list_of_fields_as_a_whole_is_refused(step: Callable[[], Any], group_by: str):
    seen = _Seen()
    rule = correlation("temporal", "[login, network]", group_by, condition="null", more=SWAPPED)
    with pytest.raises(SigmaTransformationError) as excinfo:
        _backend(ProcessingItem(seen), _for_base_rules(step())).convert(collection(LOGIN, NETWORK, rule), "yara_l")
    assert str(excinfo.value) == (
        "The correlation rule's fields can't be looked up in the rule 'login', because a step of the processing "
        "pipeline changes the rule's list of fields as a whole (it sorts, drops, replaces or repeats names, or "
        "rewrites every name, for example to title case), so the SecOps backend can't tell which name became "
        "which field"
    )
    assert seen.names == ["login", "network", "login"]


def test_a_step_that_adds_a_prefix_to_every_name_works():
    base = LOGIN.replace("metadata.product_event_type", "product_event_type")
    pipeline = [
        ProcessingItem(FieldMappingTransformation({"product_event_type": "metadata.product_event_type"})),
        ProcessingItem(
            AddFieldnamePrefixTransformation("principal."),
            field_name_conditions=[ExcludeFieldCondition(["metadata.product_event_type"])],
        ),
    ]
    rule = correlation(group_by="[address]", more="  aliases:\n    address: {login: ip}\n")
    assert _backend(*pipeline).convert(collection(base, rule), "yara_l") == [
        expected_rule(
            [LOGIN_TYPES, LOGIN_QUERY, "$group_address = $event1.principal.ip"],
            "#event1 >= 10",
            match="$group_address over 5m",
        )
    ]


def test_the_error_names_the_rule_whose_fields_a_step_changes():
    step = ProcessingItem(
        SetFieldTransformation(["target.hostname"]),
        rule_conditions=[LogsourceCondition(category="network_connection")],
    )
    rule = correlation("temporal", "[login, network]", condition="null")
    with pytest.raises(SigmaTransformationError) as excinfo:
        _backend(step).convert(collection(LOGIN, NETWORK, rule), "yara_l")
    assert str(excinfo.value) == (
        "The correlation rule's fields can't be looked up in the rule 'network', because a step of the processing "
        "pipeline changes the rule's list of fields as a whole (it sorts, drops, replaces or repeats names, or "
        "rewrites every name, for example to title case), so the SecOps backend can't tell which name became "
        "which field"
    )


def test_a_step_that_moves_a_name_past_the_markers_is_refused():
    step = _Fields(lambda names: sorted(names, key=lambda name: name not in KNOWN))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(_for_base_rules(step)).convert(collection(LOGIN, correlation()), "yara_l")
    assert str(excinfo.value) == GONE.replace("'a'", "'principal.ip'")


def test_a_step_that_refuses_unknown_names_is_refused_with_the_reason():
    seen = _Seen()
    backend = _backend(ProcessingItem(seen), _for_base_rules(_strict()), collect_errors=True)
    assert backend.convert(collection(LOGIN, correlation()), "yara_l") == []
    [(_, error)] = backend.errors
    assert type(error) is SigmaTransformationError
    assert re.sub("[0-9a-f]{32}", "<token>", str(error)) == (
        "The correlation rule's fields can't be looked up in the rule 'login', because a step of the processing "
        "pipeline refuses field names it doesn't know. The SecOps backend puts marker names of its own between the "
        "fields it looks up, and the step refused one: Field 'secops_field_lookup_marker_<token>_end_' does not have "
        "a mapping in strict mode."
    )
    cause = error.__cause__
    assert type(cause) is SigmaTransformationError
    assert str(error).endswith(f": {cause}")
    assert re.sub("[0-9a-f]{32}", "<token>", str(cause)) == (
        "Field 'secops_field_lookup_marker_<token>_end_' does not have a mapping in strict mode."
    )
    assert seen.names == ["login", "login"]


def test_a_steps_own_error_about_a_looked_up_name_isnt_changed():
    # This step accepts the markers and refuses a name of the rule.
    step = _strict()
    item = ProcessingItem(step, field_name_conditions=[IncludeFieldCondition(["Nope"])])
    with pytest.raises(SigmaTransformationError) as excinfo:
        _backend(item).convert(collection(LOGIN, correlation(group_by="[Nope]")), "yara_l")
    assert str(excinfo.value) == "Field 'Nope' does not have a mapping in strict mode."


def test_an_error_of_another_kind_isnt_hidden_and_names_the_look_up():
    backend = _backend(_for_base_rules(_function(KNOWN.__getitem__)), collect_errors=True)
    with pytest.raises(KeyError, match="secops_field_lookup_marker_[0-9a-f]{32}_end_"):
        backend.convert(collection(LOGIN, correlation()), "yara_l")


@pytest.mark.parametrize(
    ("group_by", "error"),
    [
        ("[a, b]", GONE),
        (
            "[b, a]",
            "The group-by field 'b' (in the rule 'login') maps to several fields (principal.ip, target.ip), and only "
            "one can be used",
        ),
        # Two results for two names, but not one each.
        ("[principal.ip, a, b]", GONE),
    ],
)
def test_a_dropped_name_and_a_name_with_two_fields_arent_mistaken_for_each_other(group_by: str, error: str):
    step = ProcessingItem(FieldMappingTransformation({"a": [], "b": ["principal.ip", "target.ip"]}))
    with pytest.raises(SigmaError) as excinfo:
        _backend(step).convert(collection(LOGIN, correlation(group_by=group_by)), "yara_l")
    assert str(excinfo.value) == error


def test_a_field_that_a_step_adds_to_every_rule_isnt_a_group_by_field():
    step = ProcessingItem(AddFieldTransformation("target.hostname"))
    assert _backend(step).convert(collection(LOGIN, correlation()), "yara_l") == [
        expected_rule(
            LOGIN_EVENTS, "#event1 >= 10", outcome=["$field_target_hostname = array_distinct($event1.target.hostname)"]
        )
    ]


def test_the_correlation_rules_own_fields_can_be_dropped_or_become_several():
    for fields, meta, outcome in (
        ("[a]", None, None),
        (
            "[a, b]",
            ['fields = "$event1.target.port, $event1.target.ip"'],
            [
                "$field_target_port = array_distinct($event1.target.port)",
                "$field_target_ip = array_distinct($event1.target.ip)",
            ],
        ),
    ):
        rule = correlation(extra=f"fields: {fields}\n")
        step = ProcessingItem(FieldMappingTransformation({"a": [], "b": ["target.port", "target.ip"]}))
        assert _backend(step).convert(collection(LOGIN, rule), "yara_l") == [
            expected_rule(LOGIN_EVENTS, "#event1 >= 10", meta=meta, outcome=outcome)
        ]


def test_a_step_that_looks_for_one_of_the_rules_own_fields_finds_it():
    step = ProcessingItem(
        FieldMappingTransformation({"Who": "target.user.userid"}),
        rule_conditions=[RuleAttributeCondition("fields", "principal.port", "in")],
        field_name_conditions=[IncludeFieldCondition(["Who"])],
    )
    base = FAILED.replace("detection:", "fields: [principal.port]\ndetection:")
    assert _backend(step).convert(collection(base, BY_WHO), "yara_l") == [
        expected_rule(
            [_who_query(4625, "target"), "$group_who = $event1.target.user.userid"],
            "#event1 >= 10",
            match="$group_who over 5m",
            outcome=["$field_principal_port = array_distinct($event1.principal.port)"],
        )
    ]


def test_the_backends_pipeline_object_isnt_changed_by_a_look_up():
    pipeline = secops_udm_pipeline()
    before = (list(pipeline.items), dict(pipeline.vars), dict(pipeline.state))
    backend = new_backend()
    backend.processing_pipeline = pipeline
    assert backend.convert(collection(LOGIN, correlation()), "yara_l") == [CORRELATED]
    assert (pipeline.items, pipeline.vars, pipeline.state) == before


# Converting a rule again


def _again(convert_again: Callable[[Any, SigmaCollection], Any]) -> None:
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    assert backend.convert(rules, "yara_l") == [CORRELATED]
    rule = correlation_of(rules)
    assert rule.get_conversion_result() == [CORRELATED]
    with pytest.raises(SigmaTransformationError) as excinfo:
        convert_again(backend, rules)
    assert str(excinfo.value) == (
        "The correlation rule has been converted before, which renamed its fields, so it can't be converted again: "
        "load the rule file again for each conversion"
    )
    # The earlier result isn't left as if it were this conversion's.
    assert rule._conversion_result is None


def test_a_correlation_rule_converted_again_is_refused():
    _again(lambda backend, rules: backend.convert_correlation_rule(correlation_of(rules), "yara_l"))
    _again(lambda _, rules: new_backend().convert_correlation_rule(correlation_of(rules), "yara_l"))


def test_a_correlation_rule_refused_before_the_pipeline_ran_can_be_converted_after_a_correction():
    rules = collection(LOGIN, correlation(group_by="[Nope]"))
    backend = new_backend(collect_errors=True)
    assert backend.convert(rules, "yara_l") == []
    correlation_of(rules).group_by = ["principal.ip"]
    assert backend.convert_correlation_rule(correlation_of(rules), "yara_l") == [CORRELATED]


def test_a_correlation_rule_refused_for_its_method_can_be_converted():
    # pySigma refuses the method before it runs the pipeline on the correlation rule.
    rules = collection(LOGIN, correlation())
    backend = new_backend()
    backend.convert_rule(rules.rules[0], "yara_l")
    rule = correlation_of(rules)
    with pytest.raises(SigmaConversionError, match="Correlation method 'bogus' is not supported"):
        backend.convert_correlation_rule(rule, "yara_l", method="bogus")
    assert backend.convert_correlation_rule(rule, "yara_l") == [CORRELATED]


def test_a_correlation_rule_whose_conversion_failed_after_the_pipeline_ran_is_refused():
    def fail(*_: Any) -> Any:
        raise SigmaTransformationError("stopped")

    rules = collection(LOGIN, correlation())
    backend = new_backend()
    backend.convert_rule(rules.rules[0], "yara_l")
    rule = correlation_of(rules)
    with pytest.raises(SigmaTransformationError, match="stopped"):
        backend.convert_correlation_rule(rule, "yara_l", callback=fail)
    with pytest.raises(SigmaTransformationError) as excinfo:
        backend.convert_correlation_rule(rule, "yara_l")
    assert str(excinfo.value) == (
        "The correlation rule has been converted before, which renamed its fields, so it can't be converted again: "
        "load the rule file again for each conversion"
    )


# Filters added by a caller's pipeline

LOG_TYPE = '$event1.metadata.log_type = "WINEVTLOG"'


def _with_filter(steps: str) -> list[str]:
    """Convert LOGIN and a correlation rule that also has it written on its own, with a pipeline of these steps."""
    backend = new_backend()
    backend.processing_pipeline = (
        ProcessingPipeline.from_yaml(f"name: Only Windows logs\npriority: 5\n{steps}") + backend.processing_pipeline
    )
    return backend.convert(collection(LOGIN, correlation(more="  generate: true\n")), "yara_l")


def _login_rule(query: str) -> str:
    return (
        'rule failed_login {\n  meta:\n    rule_name = "Failed login"\n    name = "login"\n\n'
        f"  events:\n    {LOGIN_TYPES}\n    {query}\n\n  condition:\n    $event1\n}}"
    )


def test_a_postprocessing_filter_isnt_in_the_correlation_rule():
    # A documented limit (docs/correlation-rules.md, "Your own pipeline"), not a wish: pySigma leaves the query of a
    # rule that a correlation rule refers to without postprocessing.
    steps = """
postprocessing:
  - type: embed
    prefix: '$event1.metadata.log_type = "WINEVTLOG" AND '
    rule_conditions: [{type: is_sigma_rule}]
"""
    assert _with_filter(steps) == [_login_rule(f"({LOG_TYPE} AND {LOGIN_QUERY})"), CORRELATED]


def test_a_filter_added_to_the_condition_is_in_the_correlation_rule():
    steps = """
transformations:
  - type: add_condition
    conditions: {metadata.log_type: WINEVTLOG}
"""
    query = f"{LOG_TYPE} nocase AND {LOGIN_QUERY}"
    assert _with_filter(steps) == [
        _login_rule(query),
        expected_rule([LOGIN_TYPES, query, GROUP_LINE], "#event1 >= 10"),
    ]
