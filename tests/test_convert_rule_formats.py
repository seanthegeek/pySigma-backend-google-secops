"""Which pipeline each conversion uses: other formats, backends sharing a pipeline, and conversions in callbacks (#5).

pySigma's convert_rule builds a pipeline only when there is none, so the backend rebuilds it when the format changes.
pySigma's + moves the steps it combines to the new pipeline, so a backend takes its pipeline's steps back before it
converts another rule. pySigma reads the backend's pipeline again after a conversion callback, so a conversion started
there gets a pipeline of its own.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.exceptions import (
    SigmaConversionError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaPolicyError,
    SigmaRuleLocation,
)
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.policy import SigmaPolicy
from sigma.processing.conditions import LogsourceCondition, RuleProcessingStateCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import EmbedQueryTransformation
from sigma.processing.transformations import FieldMappingTransformation, SetStateTransformation
from sigma.rule import SigmaRule
from tests.correlation_helpers import (
    PROCESS,
    PROCESS_QUERY,
    PROCESS_TYPES,
    CheckedBackend,
    collection,
    correlation,
    correlation_of,
    expected_rule,
    new_backend,
)

SEARCH = 'metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = "whoami" nocase'
RULE = """rule sigma_process {
  meta:
    rule_name = "Process"
    name = "process"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    $event1.target.process.command_line = "whoami" nocase

  condition:
    $event1
}"""
EXPECTED = {None: [SEARCH], "default": [SEARCH], "yara_l": [RULE]}
CORRELATED = expected_rule(
    [PROCESS_TYPES, PROCESS_QUERY, "$group_user = $event1.target.user.userid"],
    "#event1 >= 10",
    match="$group_user over 5m",
)
# YARA-L refuses this negated comparison, because the field can hold several values in one event. UDM search takes it.
REFUSED_IN_YARA_L = """
title: Not a low record type
logsource: {category: test}
detection:
  sel: {'network.dns.questions.type|lt': 5}
  condition: not sel
"""
# Two rules for a caller's step that works only on Windows rules.
WINDOWS = """
title: On Windows
logsource: {category: process_creation, product: windows}
detection:
  sel: {metadata.description: h}
  condition: sel
"""
ELSEWHERE = """
title: Not Windows
logsource: {category: test}
detection:
  sel: {metadata.description: h}
  condition: sel
"""
WINDOWS_EXPECTED = {
    "default": ['metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "h" nocase'],
    "yara_l": [
        """rule on_windows {
  meta:
    rule_name = "On Windows"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    $event1.principal.hostname = "h" nocase

  condition:
    $event1
}"""
    ],
}
ELSEWHERE_EXPECTED = {
    "default": ['metadata.description = "h" nocase'],
    "yara_l": [
        """rule not_windows {
  meta:
    rule_name = "Not Windows"

  events:
    $event1.metadata.description = "h" nocase

  condition:
    $event1
}"""
    ],
}


class CountingBackend(SecOpsBackend):
    """Records the output format of every pipeline it builds."""

    built: list[str | None]

    def init_processing_pipeline(self, output_format: str | None = None) -> None:
        self.built.append(output_format)
        super().init_processing_pipeline(output_format)


def counting_backend() -> CountingBackend:
    backend = CountingBackend(secops_udm_pipeline())
    backend.built = []
    return backend


def fresh_rule(text: str) -> Any:
    """A freshly loaded rule, because a pipeline changes the rules it converts."""
    [rule] = collection(text).rules
    assert isinstance(rule, SigmaRule)
    return rule


def process_rule() -> Any:
    return fresh_rule(PROCESS)


def windows_state() -> ProcessingPipeline:
    """A caller's step that notes in the pipeline's state that a rule is for Windows."""
    return ProcessingPipeline(
        items=[
            ProcessingItem(
                SetStateTransformation("os", "windows"), rule_conditions=[LogsourceCondition(product="windows")]
            )
        ]
    )


def windows_mapping() -> ProcessingPipeline:
    """A caller's steps that rename a field in Windows rules, using the state windows_state() sets."""
    mapping = FieldMappingTransformation({"metadata.description": "principal.hostname"})
    return windows_state() + ProcessingPipeline(
        items=[ProcessingItem(mapping, rule_conditions=[RuleProcessingStateCondition("os", "windows")])]
    )


@pytest.mark.parametrize(
    "formats",
    [("default", "yara_l"), ("yara_l", "default"), ("default", "yara_l", "default"), ("yara_l", None, "yara_l")],
)
def test_each_call_uses_its_own_format(formats: tuple[str | None, ...]) -> None:
    backend = new_backend()
    for output_format in formats:
        assert backend.convert_rule(process_rule(), output_format) == EXPECTED[output_format]


@pytest.mark.parametrize(("first", "second"), [("default", "yara_l"), ("yara_l", "default"), ("yara_l", None)])
def test_convert_rule_after_convert(first: str, second: str | None) -> None:
    backend = new_backend()
    assert backend.convert(collection(PROCESS), first) == EXPECTED[first]
    assert backend.convert_rule(process_rule(), second) == EXPECTED[second]


def test_correlation_rule_after_a_default_conversion() -> None:
    backend = new_backend()
    assert backend.convert_rule(process_rule()) == [SEARCH]
    rules = collection(PROCESS, correlation(rules="[process]", group_by="[User]"))
    rules.resolve_rule_references()
    backend.convert_rule(rules.rules[0], "yara_l")
    assert backend.convert_correlation_rule(correlation_of(rules), "yara_l") == [CORRELATED]


def test_default_conversion_between_a_base_rule_and_its_correlation_rule() -> None:
    backend = new_backend()
    rules = collection(PROCESS, correlation(rules="[process]", group_by="[User]"))
    rules.resolve_rule_references()
    backend.convert_rule(rules.rules[0], "yara_l")
    assert backend.convert_rule(process_rule()) == [SEARCH]
    assert backend.convert_correlation_rule(correlation_of(rules), "yara_l") == [CORRELATED]


@pytest.mark.parametrize("output_format", [None, "default", "yara_l"])
def test_calls_in_one_format_share_a_pipeline(output_format: str | None) -> None:
    backend = counting_backend()
    backend.convert_rule(process_rule(), output_format)
    pipeline = backend.last_processing_pipeline
    assert backend.convert_rule(process_rule(), output_format) == EXPECTED[output_format]
    assert backend.last_processing_pipeline is pipeline
    assert backend.built == [output_format or "default"]


def test_convert_passes_the_correlation_method_on() -> None:
    with pytest.raises(SigmaConversionError) as raised:
        new_backend().convert(collection(*BASE_AND_CORRELATION), "yara_l", correlation_method="nope")
    # str() of the error adds the whole rule.
    assert raised.value.args == ("Correlation method 'nope' is not supported by backend 'Google SecOps UDM backend'.",)
    assert new_backend().convert(collection(*BASE_AND_CORRELATION), "yara_l", correlation_method="default") == [
        CORRELATED
    ]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_convert_builds_the_pipeline_once(output_format: str) -> None:
    backend = counting_backend()
    assert backend.convert(collection(PROCESS, PROCESS.replace("name: process", "name: again")), output_format)
    assert backend.built == [output_format]


def test_rule_refused_in_one_format_does_not_affect_the_next_call() -> None:
    backend = new_backend(collect_errors=True)
    [refused] = collection(REFUSED_IN_YARA_L).rules
    assert backend.convert_rule(refused, "yara_l") == []
    [refused] = collection(REFUSED_IN_YARA_L).rules
    assert backend.convert_rule(refused, "default") == [
        "(network.dns.questions.type >= 5 OR network.dns.questions.type = 0)"
    ]
    assert backend.convert_rule(process_rule(), "yara_l") == [RULE]
    [(_, error)] = backend.errors
    assert isinstance(error, SigmaFeatureNotSupportedByBackendError)


@pytest.mark.parametrize("before", [None, "default", "yara_l"])
def test_unknown_output_format_raises_key_error(before: str | None) -> None:
    backend = new_backend()
    if before is not None:
        backend.convert_rule(process_rule(), before)
    with pytest.raises(KeyError, match="nope"):
        backend.convert_rule(process_rule(), "nope")
    assert backend.convert_rule(process_rule(), "yara_l") == [RULE]


def test_unknown_output_format_in_convert_leaves_the_backend_usable() -> None:
    backend = new_backend()
    assert backend.convert_rule(process_rule(), "yara_l") == [RULE]
    with pytest.raises(KeyError, match="nope"):
        backend.convert(collection(PROCESS), "nope")
    assert backend.convert_rule(process_rule(), "yara_l") == [RULE]


@pytest.mark.parametrize(
    "formats",
    [
        ("default", "yara_l", "default", "yara_l"),
        ("yara_l", "default", "yara_l", "default"),
        (None, "yara_l", None, "yara_l"),
    ],
)
def test_backends_sharing_a_pipeline_take_turns_between_formats(formats: tuple[str | None, ...]) -> None:
    pipeline = secops_udm_pipeline()
    backends = [CheckedBackend(pipeline), CheckedBackend(pipeline)]
    for turn, output_format in enumerate(formats * 2):
        # a, b, a, b, then b, a, b, a, so that each backend converts to both formats.
        backend = backends[(turn + turn // len(formats)) % 2]
        assert backend.convert_rule(process_rule(), output_format) == EXPECTED[output_format]


@pytest.mark.parametrize("output_format", [None, "default", "yara_l"])
def test_backends_sharing_a_callers_steps_take_turns_in_one_format(output_format: str | None) -> None:
    pipeline = windows_mapping() + secops_udm_pipeline()
    first, second = CheckedBackend(pipeline), CheckedBackend(pipeline)
    windows, elsewhere = WINDOWS_EXPECTED[output_format or "default"], ELSEWHERE_EXPECTED[output_format or "default"]
    assert first.convert_rule(fresh_rule(WINDOWS), output_format) == windows
    assert second.convert_rule(fresh_rule(WINDOWS), output_format) == windows
    # Left alone, the first backend's steps would still read the state the second one's last rule set.
    assert first.convert_rule(fresh_rule(ELSEWHERE), output_format) == elsewhere
    assert second.convert_rule(fresh_rule(ELSEWHERE), output_format) == elsewhere
    assert first.convert_rule(fresh_rule(WINDOWS), output_format) == windows


def test_backends_sharing_only_a_callers_postprocessing_step() -> None:
    step = QueryPostprocessingItem(
        EmbedQueryTransformation(suffix=" // Windows"), rule_conditions=[RuleProcessingStateCondition("os", "windows")]
    )
    shared = ProcessingPipeline(postprocessing_items=[step])
    first = CheckedBackend(windows_state() + secops_udm_pipeline() + shared)
    second = CheckedBackend(secops_udm_pipeline() + shared)
    assert first.convert_rule(process_rule()) == [SEARCH + " // Windows"]
    assert second.convert_rule(process_rule()) == [SEARCH]
    assert first.convert_rule(process_rule()) == [SEARCH + " // Windows"]


@pytest.mark.parametrize("between", ["default", "yara_l"])
def test_another_backend_converts_between_a_base_rule_and_its_correlation_rule(between: str) -> None:
    pipeline = windows_mapping() + secops_udm_pipeline()
    first, second = CheckedBackend(pipeline), CheckedBackend(pipeline)
    base = ELSEWHERE.replace("title: Not Windows", "title: Not Windows\nname: elsewhere")
    rules = collection(base, correlation(rules="[elsewhere]", group_by="[metadata.description]"))
    rules.resolve_rule_references()
    first.convert_rule(rules.rules[0], "yara_l")
    assert second.convert_rule(fresh_rule(WINDOWS), between) == WINDOWS_EXPECTED[between]
    # The base rule isn't for Windows, so its group-by field keeps its name.
    assert first.convert_correlation_rule(correlation_of(rules), "yara_l") == [
        expected_rule(
            [
                '$event1.metadata.description = "h" nocase',
                "$group_metadata_description = $event1.metadata.description",
            ],
            "#event1 >= 10",
            match="$group_metadata_description over 5m",
        )
    ]


def test_backends_sharing_only_a_callers_processing_step() -> None:
    mapping = FieldMappingTransformation({"metadata.description": "principal.hostname"})
    shared = ProcessingPipeline(
        items=[ProcessingItem(mapping, rule_conditions=[RuleProcessingStateCondition("os", "windows")])]
    )
    first = CheckedBackend(windows_state() + shared + secops_udm_pipeline())
    second = CheckedBackend(shared + secops_udm_pipeline())
    assert first.convert_rule(fresh_rule(WINDOWS)) == WINDOWS_EXPECTED["default"]
    # The second backend has no step that sets the state, so the field keeps its name.
    assert second.convert_rule(fresh_rule(WINDOWS)) == [
        'metadata.event_type = "PROCESS_LAUNCH" AND metadata.description = "h" nocase'
    ]
    assert first.convert_rule(fresh_rule(WINDOWS)) == WINDOWS_EXPECTED["default"]


def test_backends_sharing_only_a_condition_added_to_one_of_this_packages_steps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Each conversion copies this package's steps, but not a condition someone adds to one.
    [step] = SecOpsBackend.output_format_processing_pipeline["yara_l"].postprocessing_items
    monkeypatch.setattr(step, "rule_conditions", [RuleProcessingStateCondition("os", "windows")])
    first, second = SecOpsBackend(windows_state() + secops_udm_pipeline()), SecOpsBackend(secops_udm_pipeline())
    assert first.convert_rule(process_rule(), "yara_l") == [RULE]
    # The second backend has no step that sets the state, so the step that writes the rule around the query is left out.
    assert second.convert_rule(process_rule(), "yara_l") == [f"{PROCESS_TYPES}\n\n{PROCESS_QUERY}"]
    assert first.convert_rule(process_rule(), "yara_l") == [RULE]


# Conversions started in a conversion callback.

FORMATS = ("default", "yara_l")
WAYS = ("convert_rule", "convert")
# What noting_backend() adds to the query of a Windows rule.
NOTE = " AND 1 = 1"
NOTED = {
    "default": [SEARCH + NOTE],
    "yara_l": [RULE.replace(PROCESS_QUERY, f"({PROCESS_QUERY}{NOTE})")],
}
BASE_AND_CORRELATION = (PROCESS, correlation(rules="[process]", group_by="[User]"))


def noting_pipeline() -> ProcessingPipeline:
    """The SecOps pipeline and a caller's steps that add NOTE to the queries of Windows rules.

    The last step reads the pipeline's state when a query is finished, which is after the callback.
    """
    note = QueryPostprocessingItem(
        EmbedQueryTransformation(suffix=NOTE), rule_conditions=[RuleProcessingStateCondition("os", "windows")]
    )
    return windows_state() + secops_udm_pipeline() + ProcessingPipeline(postprocessing_items=[note])


def converted(backend: Any, way: str, text: str, output_format: str | None, callback: Any = None) -> list[str]:
    """Converts one rule with convert_rule() or convert()."""
    if way == "convert_rule":
        return backend.convert_rule(fresh_rule(text), output_format, callback)
    return backend.convert(collection(text), output_format, callback=callback)


def converted_correlation(backend: Any, way: str, callback: Any = None) -> list[str]:
    """Converts a correlation rule and the rule it refers to. The callback is called only for the correlation rule."""
    rules = collection(*BASE_AND_CORRELATION)
    if way == "convert":

        def only_for_correlation(rule: Any, *others: Any) -> Any:
            return callback(rule, *others) if callback and rule is correlation_of(rules) else others[-1]

        return backend.convert(rules, "yara_l", callback=only_for_correlation)
    rules.resolve_rule_references()
    assert backend.convert_rule(rules.rules[0], "yara_l") == []
    return backend.convert_correlation_rule(correlation_of(rules), "yara_l", callback=callback)


def running(action: Callable[[], list[str]], results: list[list[str]]) -> Any:
    """A callback that keeps what action returns in results, and leaves the query as it is."""

    def callback(rule: Any, output_format: str | None, index: int, condition: Any, query: Any) -> Any:
        results.append(action())
        return query

    return callback


@pytest.mark.parametrize("inner_way", WAYS)
@pytest.mark.parametrize("outer_way", WAYS)
@pytest.mark.parametrize("inner", FORMATS)
@pytest.mark.parametrize("outer", FORMATS)
def test_a_conversion_in_a_callback(outer: str, inner: str, outer_way: str, inner_way: str) -> None:
    backend = CheckedBackend(noting_pipeline())
    results: list[list[str]] = []
    callback = running(lambda: converted(backend, inner_way, ELSEWHERE, inner), results)
    # Twice, so that the second conversion starts with the pipeline the first one left.
    for _ in range(2):
        assert converted(backend, outer_way, PROCESS, outer, callback) == NOTED[outer]
    assert results == [ELSEWHERE_EXPECTED[inner]] * 2


@pytest.mark.parametrize("inner_way", WAYS)
@pytest.mark.parametrize("outer_way", WAYS)
@pytest.mark.parametrize("inner", FORMATS)
def test_a_conversion_in_the_callback_of_a_correlation_rule(inner: str, outer_way: str, inner_way: str) -> None:
    backend = new_backend()
    results: list[list[str]] = []
    callback = running(lambda: converted(backend, inner_way, ELSEWHERE, inner), results)
    for _ in range(2):
        assert converted_correlation(backend, outer_way, callback) == [CORRELATED]
    assert results == [ELSEWHERE_EXPECTED[inner]] * 2


@pytest.mark.parametrize("inner_way", WAYS)
@pytest.mark.parametrize("outer_way", WAYS)
@pytest.mark.parametrize("outer", [*FORMATS, "correlation"])
def test_a_correlation_rule_converted_in_a_callback(outer: str, outer_way: str, inner_way: str) -> None:
    backend = new_backend()
    results: list[list[str]] = []
    callback = running(lambda: converted_correlation(backend, inner_way), results)
    if outer == "correlation":
        assert converted_correlation(backend, outer_way, callback) == [CORRELATED]
    else:
        assert converted(backend, outer_way, PROCESS, outer, callback) == EXPECTED[outer]
    assert results == [[CORRELATED]]


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize(
    "formats", [("yara_l", "default", "yara_l"), ("default", "yara_l", "default"), ("yara_l", "yara_l", "yara_l")]
)
def test_a_conversion_in_a_callback_of_a_conversion_in_a_callback(formats: tuple[str, str, str], way: str) -> None:
    backend = CheckedBackend(noting_pipeline())
    outer, middle, inner = formats
    middle_results: list[list[str]] = []
    inner_results: list[list[str]] = []
    in_middle = running(lambda: converted(backend, way, ELSEWHERE, inner), inner_results)
    in_outer = running(lambda: converted(backend, way, PROCESS, middle, in_middle), middle_results)
    assert converted(backend, way, PROCESS, outer, in_outer) == NOTED[outer]
    assert middle_results == [NOTED[middle]]
    assert inner_results == [ELSEWHERE_EXPECTED[inner]]


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("inner", FORMATS)
@pytest.mark.parametrize("outer", FORMATS)
def test_another_backend_sharing_the_pipeline_converts_in_a_callback(outer: str, inner: str, way: str) -> None:
    pipeline = noting_pipeline()
    first, second = CheckedBackend(pipeline), CheckedBackend(pipeline)
    # The second backend already has a pipeline, and takes its steps back in the callback.
    assert second.convert_rule(fresh_rule(ELSEWHERE), inner) == ELSEWHERE_EXPECTED[inner]
    results: list[list[str]] = []
    callback = running(lambda: converted(second, way, ELSEWHERE, inner), results)
    for _ in range(2):
        assert converted(first, way, PROCESS, outer, callback) == NOTED[outer]
    assert results == [ELSEWHERE_EXPECTED[inner]] * 2
    assert second.convert_rule(process_rule(), inner) == NOTED[inner]


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("inner", FORMATS)
@pytest.mark.parametrize("outer", FORMATS)
def test_a_callback_that_raises_does_not_affect_the_next_call(outer: str, inner: str, way: str) -> None:
    pipeline = noting_pipeline()
    backend, other = CheckedBackend(pipeline), CheckedBackend(pipeline)
    results: list[list[str]] = []

    def callback(*_: Any) -> Any:
        results.append(converted(backend, way, ELSEWHERE, inner))
        raise ValueError("stopped by the callback")

    for _ in range(2):
        with pytest.raises(ValueError, match="stopped by the callback"):
            converted(backend, way, PROCESS, outer, callback)
        # The other backend takes the steps, so the first one has to take them back.
        assert other.convert_rule(fresh_rule(ELSEWHERE), outer) == ELSEWHERE_EXPECTED[outer]
        assert backend.convert_rule(process_rule(), outer) == NOTED[outer]
    assert results == [ELSEWHERE_EXPECTED[inner]] * 2


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("output_format", FORMATS)
def test_a_callback_can_convert_again_after_a_conversion_in_it_failed(output_format: str, way: str) -> None:
    backend = CheckedBackend(noting_pipeline())

    def convert_twice() -> list[str]:
        with pytest.raises(KeyError, match="nope"):
            backend.convert(collection(PROCESS), "nope")
        # This must not use the pipeline of the conversion around the callback, whose state says that its rule is for
        # Windows.
        return backend.convert_rule(fresh_rule(ELSEWHERE), output_format)

    results: list[list[str]] = []
    assert converted(backend, way, PROCESS, output_format, running(convert_twice, results)) == NOTED[output_format]
    assert results == [ELSEWHERE_EXPECTED[output_format]]


def test_a_callback_can_convert_again_after_a_conversion_in_it_had_a_callback() -> None:
    pipeline = noting_pipeline()
    first, second = CheckedBackend(pipeline), CheckedBackend(pipeline)
    inner_queries: list[str] = []
    results: list[list[str]] = []

    def inner_callback(rule: Any, output_format: str | None, index: int, condition: Any, query: Any) -> Any:
        inner_queries.append(query)
        return query

    def callback(rule: Any, output_format: str | None, index: int, condition: Any, query: Any) -> Any:
        results.append(first.convert_rule(fresh_rule(ELSEWHERE), "default", inner_callback))
        # The second backend takes the steps of the first one's pipeline, and sets the state for a Windows rule.
        results.append(second.convert_rule(process_rule(), "default"))
        # The outer callback is still running, although the inner one has ended, so this gets its own pipeline too.
        results.append(first.convert_rule(fresh_rule(ELSEWHERE), "default"))
        return query

    assert first.convert(collection(PROCESS), "default", callback=callback) == NOTED["default"]
    assert results == [ELSEWHERE_EXPECTED["default"], NOTED["default"], ELSEWHERE_EXPECTED["default"]]
    assert inner_queries == ELSEWHERE_EXPECTED["default"]


def test_convert_in_a_callback_builds_one_pipeline_for_its_rules() -> None:
    backend = counting_backend()
    results: list[list[str]] = []
    callback = running(lambda: backend.convert(collection(ELSEWHERE, ELSEWHERE), "default"), results)
    assert backend.convert_rule(process_rule(), "yara_l", callback) == [RULE]
    assert results == [ELSEWHERE_EXPECTED["default"] * 2]
    assert backend.built == ["yara_l", "default"]
    # The pipeline of the first conversion is still there for the next one, so none is built.
    assert backend.convert_rule(process_rule(), "yara_l") == [RULE]
    assert backend.built == ["yara_l", "default"]


def test_a_pipeline_is_kept_after_a_callback_raises() -> None:
    backend = counting_backend()

    def callback(*_: Any) -> Any:
        assert backend.convert_rule(fresh_rule(ELSEWHERE), "default") == ELSEWHERE_EXPECTED["default"]
        raise ValueError("stopped by the callback")

    with pytest.raises(ValueError, match="stopped by the callback"):
        backend.convert_rule(process_rule(), "yara_l", callback)
    assert backend.convert_rule(process_rule(), "yara_l") == [RULE]
    assert backend.built == ["yara_l", "default"]


# Errors while the pipeline is built.

POLICY_ERROR = "Processing pipelines with different SigmaPolicy objects can't be merged."
LOCATION = SigmaRuleLocation(Path("process.yml"))


class UnbuildableYaraL(SecOpsBackend):
    """Its pipeline for YARA-L can't be combined with one that has unbuildable_backend()'s policy."""

    output_format_processing_pipeline = {
        **SecOpsBackend.output_format_processing_pipeline,
        "yara_l": ProcessingPipeline(policy=SigmaPolicy(allow_external_sources=True)),
    }


def unbuildable_backend(collect_errors: bool) -> UnbuildableYaraL:
    policy = ProcessingPipeline(policy=SigmaPolicy(allow_external_sources=False))
    return UnbuildableYaraL(policy + secops_udm_pipeline(), collect_errors=collect_errors)


def located_rule() -> Any:
    rule = process_rule()
    rule.source = LOCATION
    return rule


@pytest.mark.parametrize("before", [False, True])
def test_an_error_while_building_the_pipeline_is_collected_once(before: bool) -> None:
    backend = unbuildable_backend(collect_errors=True)
    if before:
        assert backend.convert_rule(process_rule()) == [SEARCH]
    rule = located_rule()
    assert backend.convert_rule(rule, "yara_l") == []
    [(refused, error)] = backend.errors
    assert refused is rule
    assert isinstance(error, SigmaPolicyError)
    assert error.source is LOCATION
    assert str(error) == f"{POLICY_ERROR} in {LOCATION}"
    assert backend.convert_rule(process_rule()) == [SEARCH]
    assert len(backend.errors) == 1


@pytest.mark.parametrize("before", [False, True])
def test_an_error_while_building_the_pipeline_is_raised_without_collect_errors(before: bool) -> None:
    backend = unbuildable_backend(collect_errors=False)
    if before:
        assert backend.convert_rule(process_rule()) == [SEARCH]
    with pytest.raises(SigmaPolicyError) as raised:
        backend.convert_rule(located_rule(), "yara_l")
    assert str(raised.value) == f"{POLICY_ERROR} in {LOCATION}"
    assert backend.errors == []
    assert backend.convert_rule(process_rule()) == [SEARCH]


def located_correlation_rule() -> Any:
    rules = collection(*BASE_AND_CORRELATION)
    rules.resolve_rule_references()
    rule = correlation_of(rules)
    rule.source = LOCATION
    return rule


@pytest.mark.parametrize("before", [False, True])
def test_an_error_while_building_the_pipeline_of_a_correlation_rule_is_collected_once(before: bool) -> None:
    backend = unbuildable_backend(collect_errors=True)
    if before:
        assert backend.convert_rule(process_rule()) == [SEARCH]
    rule = located_correlation_rule()
    assert backend.convert_correlation_rule(rule, "yara_l") == []
    [(refused, error)] = backend.errors
    assert refused is rule
    assert isinstance(error, SigmaPolicyError)
    assert error.source is LOCATION
    assert str(error) == f"{POLICY_ERROR} in {LOCATION}"


@pytest.mark.parametrize("before", [False, True])
def test_an_error_while_building_the_pipeline_of_a_correlation_rule_is_raised_without_collect_errors(
    before: bool,
) -> None:
    backend = unbuildable_backend(collect_errors=False)
    if before:
        assert backend.convert_rule(process_rule()) == [SEARCH]
    with pytest.raises(SigmaPolicyError) as raised:
        backend.convert_correlation_rule(located_correlation_rule(), "yara_l")
    assert raised.value.source is LOCATION
    assert str(raised.value) == f"{POLICY_ERROR} in {LOCATION}"
    assert backend.errors == []


@pytest.mark.parametrize("collect_errors", [False, True])
def test_convert_raises_an_error_while_building_the_pipeline(collect_errors: bool) -> None:
    # convert() builds the pipeline before it starts on a rule, so there is no rule to collect the error for.
    backend = unbuildable_backend(collect_errors)
    with pytest.raises(SigmaPolicyError) as raised:
        backend.convert(collection(PROCESS), "yara_l")
    assert str(raised.value) == POLICY_ERROR
    assert backend.errors == []


def test_an_unknown_format_is_not_collected() -> None:
    backend = new_backend(collect_errors=True)
    with pytest.raises(KeyError, match="nope"):
        backend.convert_rule(process_rule(), "nope")
    assert backend.errors == []
