"""One backend object converting to one output format and then another (#5).

pySigma's convert_rule builds a pipeline only when there is none, so the backend rebuilds it when the format changes.
"""

from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.rule import SigmaRule
from tests.correlation_helpers import (
    PROCESS,
    PROCESS_QUERY,
    PROCESS_TYPES,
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


def process_rule() -> Any:
    """A freshly loaded rule, because a pipeline changes the rules it converts."""
    [rule] = collection(PROCESS).rules
    assert isinstance(rule, SigmaRule)
    return rule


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
