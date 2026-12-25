"""One backend object converting to one output format and then another, and backends sharing a pipeline (#5).

pySigma's convert_rule builds a pipeline only when there is none, so the backend rebuilds it when the format changes.
pySigma's + moves the steps it combines to the new pipeline, so the backend also rebuilds a pipeline whose steps another
conversion has taken.
"""

from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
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
EXPECTED = {"default": [SEARCH], "yara_l": [RULE]}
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
        assert backend.convert_rule(process_rule(), output_format) == EXPECTED[output_format or "default"]


@pytest.mark.parametrize(("first", "second"), [("default", "yara_l"), ("yara_l", "default"), ("yara_l", None)])
def test_convert_rule_after_convert(first: str, second: str | None) -> None:
    backend = new_backend()
    assert backend.convert(collection(PROCESS), first) == EXPECTED[first]
    assert backend.convert_rule(process_rule(), second) == EXPECTED[second or "default"]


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


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_calls_in_one_format_share_a_pipeline(output_format: str) -> None:
    backend = counting_backend()
    backend.convert_rule(process_rule(), output_format)
    pipeline = backend.last_processing_pipeline
    assert backend.convert_rule(process_rule(), output_format) == EXPECTED[output_format]
    assert backend.last_processing_pipeline is pipeline
    assert backend.built == [output_format]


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
    [("default", "yara_l", "default", "yara_l"), ("yara_l", "default", "yara_l", "default")],
)
def test_backends_sharing_a_pipeline_take_turns_between_formats(formats: tuple[str, ...]) -> None:
    pipeline = secops_udm_pipeline()
    backends = [CheckedBackend(pipeline), CheckedBackend(pipeline)]
    for turn, output_format in enumerate(formats * 2):
        # a, b, a, b, then b, a, b, a, so that each backend converts to both formats.
        backend = backends[(turn + turn // len(formats)) % 2]
        assert backend.convert_rule(process_rule(), output_format) == EXPECTED[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_backends_sharing_a_callers_steps_take_turns_in_one_format(output_format: str) -> None:
    pipeline = windows_mapping() + secops_udm_pipeline()
    first, second = CheckedBackend(pipeline), CheckedBackend(pipeline)
    windows, elsewhere = WINDOWS_EXPECTED[output_format], ELSEWHERE_EXPECTED[output_format]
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
