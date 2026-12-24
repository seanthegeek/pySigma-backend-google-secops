"""Rules and helpers shared by the correlation rule tests (#97)."""

from typing import Any

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingPipeline
from tests.yara_l_checker import rule_problems

# Rules a correlation rule can refer to. User is target.user.userid for a process and principal.user.userid for a
# network connection, so a test can tell whose log source a field was looked up with.
LOGIN = """
title: Failed login
name: login
logsource: {category: authentication}
event_types: USER_LOGIN
detection:
  sel: {metadata.product_event_type: '4625'}
  condition: sel
"""
PROCESS = """
title: Process
name: process
logsource: {category: process_creation, product: windows}
detection:
  sel: {CommandLine: whoami}
  condition: sel
"""
NETWORK = """
title: Network
name: network
logsource: {category: network_connection, product: windows}
detection:
  sel: {DestinationPort: 445}
  condition: sel
"""

LOGIN_TYPES = '$event1.metadata.event_type = "USER_LOGIN"'
LOGIN_QUERY = '$event1.metadata.product_event_type = "4625" nocase'
PROCESS_TYPES = '$event1.metadata.event_type = "PROCESS_LAUNCH"'
PROCESS_QUERY = '$event1.target.process.command_line = "whoami" nocase'
NETWORK_TYPES = '$event1.metadata.event_type = "NETWORK_CONNECTION"'
NETWORK_QUERY = "$event1.target.port = 445"


def correlation(
    type: str = "event_count",
    rules: str = "[login]",
    group_by: str | None = "[principal.ip]",
    timespan: str = "5m",
    condition: str = "{gte: 10}",
    more: str = "",
    extra: str = "",
) -> str:
    """The YAML of a correlation rule. more adds lines to its correlation section, and extra to the rule itself."""
    group = "" if group_by is None else f"  group-by: {group_by}\n"
    return (
        f"title: Correlated\n{extra}correlation:\n  type: {type}\n  rules: {rules}\n{group}"
        f"  timespan: {timespan}\n  condition: {condition}\n{more}"
    )


def collection(*rules: str) -> SigmaCollection:
    return SigmaCollection.from_yaml("\n---\n".join(rules))


def correlation_of(rules: SigmaCollection) -> SigmaCorrelationRule:
    """The only correlation rule of a collection."""
    [rule] = [rule for rule in rules.rules if isinstance(rule, SigmaCorrelationRule)]
    return rule


class CheckedBackend(SecOpsBackend):
    """The backend, checking the form of every YARA-L rule it returns with tests/yara_l_checker.py."""

    def convert_rule(self, rule: Any, output_format: str | None = None, callback: Any = None) -> list[Any]:
        rules = super().convert_rule(rule, output_format, callback)
        return self._checked(rules) if output_format == "yara_l" else rules

    def convert_correlation_rule(
        self, rule: Any, output_format: str | None = None, method: str | None = None, callback: Any = None
    ) -> list[Any]:
        return self._checked(super().convert_correlation_rule(rule, output_format, method, callback))

    @staticmethod
    def _checked(rules: list[Any]) -> list[Any]:
        for rule in rules:
            assert rule_problems(rule) == [], rule
        return rules


def new_backend(*extra: ProcessingPipeline, collect_errors: bool = False, prepend_metadata: bool = True) -> Any:
    """A backend with the SecOps pipeline, then any other pipelines. Every rule it returns is checked."""
    pipeline = secops_udm_pipeline(prepend_metadata=prepend_metadata)
    for item in extra:
        pipeline += item
    backend = CheckedBackend(pipeline)
    backend.collect_errors = collect_errors
    return backend


def convert(*rules: str) -> list[str]:
    """Convert rules to YARA-L with a new backend."""
    return new_backend().convert(collection(*rules), "yara_l")


def expected_rule(
    events: list[str],
    condition: str,
    match: str = "$group_principal_ip over 5m",
    outcome: list[str] | None = None,
    meta: list[str] | None = None,
) -> str:
    """The whole YARA-L rule for a correlation rule with the title Correlated, from the lines of its sections."""

    def section(name: str, lines: list[str]) -> str:
        return f"  {name}:\n" + "\n".join(f"    {line}" for line in lines)

    sections = [
        section("meta", ['rule_name = "Correlated"', *(meta or [])]),
        section("events", events),
        section("match", [match]),
        *([section("outcome", outcome)] if outcome else []),
        section("condition", [condition]),
    ]
    return "rule sigma_correlated {\n" + "\n\n".join(sections) + "\n}"


GROUP_LINE = "$group_principal_ip = $event1.principal.ip"
LOGIN_EVENTS = [LOGIN_TYPES, LOGIN_QUERY, GROUP_LINE]


def for_event(number: int, *lines: str) -> list[str]:
    """Lines written for $event1, for another event."""
    return [line.replace("$event1.", f"$event{number}.") for line in lines]


def in_order(first: int) -> str:
    """The line that says an event didn't happen after the next one."""
    seconds = "metadata.event_timestamp.seconds"
    return f"$event{first}.{seconds} <= $event{first + 1}.{seconds}"
