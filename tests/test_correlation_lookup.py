"""How a correlation rule's field names are looked up in the rules it refers to (#97, field_lookup.py).

The pipeline runs once on a copy of each rule from before its conversion. These tests use pipeline steps that depend on
the rule's detection, count the runs, and use steps that make a run for all names at once unusable. Except where a
test is about one field's line, each compares the whole YARA-L rule.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.modifiers import SigmaAllModifier
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.conditions import (
    ExcludeFieldCondition,
    IncludeFieldCondition,
    RuleAttributeCondition,
    RuleContainsDetectionItemCondition,
    RuleProcessingItemAppliedCondition,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddFieldTransformation,
    ChangeLogsourceTransformation,
    DetectionItemFailureTransformation,
    FieldFunctionTransformation,
    FieldMappingTransformation,
    PreprocessingTransformation,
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


def _state(rule: SigmaRule) -> dict[str, object]:
    """What a step can see of a rule with one item for the event ID in its first detection."""
    [condition] = rule.detection.parsed_condition
    item: Any = rule.detection.detections["sel"].detection_items[0]
    return {
        "value": item.value[0].number,
        "modifiers": list(item.modifiers),
        "conditions": [*rule.detection.condition, condition.condition],
        # What the condition's own detections say, which is what a step that parses it sees.
        "value in the condition": condition.parsed.args[0].value.number,  # type: ignore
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
    start = _state(rules.rules[0])  # type: ignore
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
    rules.rules[0].detection = SigmaRule.from_yaml(FAILED).detection  # type: ignore
    assert backend.convert(rules, "yara_l") == [FAILED_BY_WHO]
    # The new copy doesn't hold on to the old one.
    assert "_secops_original" not in vars(rules.rules[0]._secops_original.rule)  # type: ignore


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


@pytest.mark.parametrize("names", [MANY_NAMES[:1], MANY_NAMES], ids=["one-name", "many-names"])
@pytest.mark.parametrize("type", ["event_count", "temporal"])
def test_the_pipeline_runs_once_for_each_rule_whatever_the_number_of_names(names: list[str], type: str):
    seen = _Seen()
    listed = ", ".join(names)
    rule = correlation(type, "[login, network]", f"[{listed}]", condition="{gte: 2}", extra=f"fields: [{listed}]\n")
    [converted] = _backend(ProcessingItem(seen)).convert(collection(LOGIN, NETWORK, rule), "yara_l")
    assert seen.names == ["login", "network", "login", "network", None]
    first = [line for line in converted.splitlines() if line.startswith("    $group_") and " = $event1." in line]
    assert [line.split("$event1.")[1] for line in first] == names


HOSTILE = """
  aliases:
    a: {login: marker_0_}
    b: {login: "marker_00000000000000000000000000000000_1_"}
    c: {login: ""}
    d: {login: "$event1.principal.ip"}
    e: {login: ComputerName}
    f: {login: nope}
    g: {login: "%x%*?"}
"""


def test_a_rule_file_cant_make_the_pipeline_run_more_than_once_for_a_rule():
    seen = _Seen()
    fields = '[a, a, "", marker_0_, "marker_00000000000000000000000000000000_0_", ComputerName, "%x%", "\\u2028"]'
    login = LOGIN.replace("logsource:", f"fields: {fields}\nlogsource:")
    rule = correlation(group_by="[a, b, c, d, e, f, g, a]", more=HOSTILE[1:], extra=f"fields: {fields}\n")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(ProcessingItem(seen)).convert(collection(login, rule), "yara_l")
    assert str(excinfo.value) == (
        "The field 'marker_0_' of the alias 'a' (in the rule 'login') isn't a UDM field, and the pipeline didn't map "
        "it to one"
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


def _numbered(number: int) -> str:
    return LOGIN.replace("name: login", f"name: login{number}")


@pytest.mark.parametrize("of_group_by", [True, False], ids=["group-by", "own-fields"])
def test_a_temporal_rule_with_too_much_text_is_refused_before_every_rule_is_looked_up(of_group_by: bool):
    # 25,000 names of 12 characters are 300,000 characters for each rule, and "$event1." 200,000 more. So the own
    # fields of two rules have exactly 1,000,000 characters, which principal.ip makes too many, and the names in
    # group-by take a third rule.
    seen = _Seen()
    names = ", ".join(f"n{number:011}" for number in range(25_000))
    rules = [_numbered(number) for number in range(5)]
    rule = correlation(
        "temporal",
        "[login0, login1, login2, login3, login4]",
        f"[{names}]" if of_group_by else "[principal.ip]",
        condition="null",
        extra="" if of_group_by else f"fields: [{names}]\n",
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(ProcessingItem(seen)).convert(collection(*rules, rule), "yara_l")
    assert str(excinfo.value) == (
        "The YARA-L rule would be longer than the 1,000,000 characters SecOps accepts in a rule, because it writes the "
        "correlation rule's group-by fields and its own fields for each event: use fewer fields or fewer rules"
    )
    looked_up = 3 if of_group_by else 2
    assert seen.names == [f"login{number}" for number in (*range(5), *range(looked_up))]


# Steps after which one run for all the names isn't certain


@dataclass
class _Fields(PreprocessingTransformation):
    """Replaces a rule's list of fields by what a function makes of it."""

    change: Callable[[list[str]], list[str]]

    def apply(self, rule: Any) -> None:
        rule.fields = self.change(rule.fields)


KNOWN = {name: name for name in ("metadata.product_event_type", "DestinationPort", "principal.ip", "target.ip")}


@pytest.mark.parametrize(
    ("step", "alone"),
    [
        pytest.param(FieldMappingTransformation(KNOWN, strict=True), True, id="unknown-names-are-an-error"),  # type: ignore
        pytest.param(FieldFunctionTransformation({}, KNOWN.__getitem__), True, id="unknown-names-raise-keyerror"),  # type: ignore
        pytest.param(FieldFunctionTransformation({}, lambda name: name.swapcase().swapcase()), False, id="function"),  # type: ignore
        pytest.param(_Fields(sorted), True, id="sorted"),
        pytest.param(_Fields(lambda names: names[::-1]), True, id="reversed"),
        pytest.param(_Fields(lambda names: list(dict.fromkeys(names))), False, id="without-repeated-names"),
        pytest.param(
            _Fields(lambda names: [name for name in names if not name.startswith("marker")]), True, id="no-markers"
        ),
    ],
)
def test_each_name_keeps_its_own_field(step: Any, alone: bool):
    seen = _Seen()
    rule = correlation("temporal", "[login, network]", "[a, b]", condition="null", more=SWAPPED)
    # The steps are only for the base rules: a correlation rule's own names go through them too.
    only_base = RuleAttributeCondition("title", "Correlated", "ne")
    backend = _backend(ProcessingItem(seen), ProcessingItem(step, rule_conditions=[only_base]))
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
    # One run for each rule, and when its result isn't certain one more for each of the two names.
    runs = 3 if alone else 1
    assert seen.names == ["login", "network", *["login"] * runs, *["network"] * runs, None]


SWAPPED = """  aliases:
    a: {login: principal.ip, network: target.ip}
    b: {login: target.ip, network: principal.ip}
"""


@pytest.mark.parametrize(
    ("group_by", "error"),
    [
        ("[a, b]", "The group-by field 'a' (in the rule 'login') is removed by the pipeline"),
        (
            "[b, a]",
            "The group-by field 'b' (in the rule 'login') maps to several fields (principal.ip, target.ip), and only "
            "one can be used",
        ),
        # Two names and two results, but not one each.
        ("[principal.ip, a, b]", "The group-by field 'a' (in the rule 'login') is removed by the pipeline"),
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
