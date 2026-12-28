"""The pipeline files shown in docs/custom-pipelines.md, run as sigma-cli runs them."""

import re
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.resolver import ProcessingPipelineResolver

_PAGE = Path(__file__).parents[1] / "docs" / "custom-pipelines.md"


def _pipeline_file(name: str, folder: Path) -> str:
    """Save the page's pipeline with this name, and return the path of the file."""
    found = [
        text
        for text in re.findall(r"```yaml\n(.*?)```", _PAGE.read_text(encoding="utf-8"), re.S)
        if f"name: {name}\n" in text
    ]
    assert len(found) == 1
    path = folder / "own.yml"
    path.write_text(found[0], encoding="utf-8")
    return str(path)


def _converted(name: str, folder: Path, logsource: str, *conditions: str) -> str:
    """The query of a rule converted with secops_udm and the page's pipeline, given in that order on purpose."""
    resolver = ProcessingPipelineResolver({"secops_udm": secops_udm_pipeline})
    pipeline = resolver.resolve(["secops_udm", _pipeline_file(name, folder)], "secops")
    selection = "\n".join(f"    {condition}" for condition in conditions)
    rule = f"""
title: Test
status: test
logsource: {{{logsource}}}
detection:
  selection:
{selection}
  condition: selection
"""
    return SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule))[0]


def test_the_page_maps_fields_for_one_product(tmp_path: Path):
    conditions = ("SessionId: abc", "Rule: deny", "Zone: dmz")
    assert _converted("Acme firewall", tmp_path, "product: acme", *conditions) == (
        'network.session_id = "abc" nocase AND security_result.rule_name = "deny" nocase AND '
        'additional.fields["zone"] = "dmz" nocase'
    )
    with pytest.raises(SigmaTransformationError, match="^Field 'SessionId' isn't a UDM field"):
        _converted("Acme firewall", tmp_path, "product: other", *conditions)


def test_the_page_adds_a_condition_for_one_log_source(tmp_path: Path):
    name = "Windows Security log"
    assert _converted(name, tmp_path, "product: windows, service: security", "EventID: 4625") == (
        'metadata.event_type = "USER_LOGIN" AND metadata.log_type = "WINEVTLOG" nocase AND '
        'metadata.product_event_type = "4625" nocase'
    )
    assert _converted(name, tmp_path, "product: windows, category: process_creation", "CommandLine: x") == (
        'metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = "x" nocase'
    )


def test_the_page_changes_the_values_of_one_field(tmp_path: Path):
    hosts = ("DestinationHostname: srv1.corp.example.com", "SourceHostname: srv1.corp.example.com")
    assert _converted("Short host names", tmp_path, "product: windows, category: network_connection", *hosts) == (
        'metadata.event_type = "NETWORK_CONNECTION" AND target.hostname = "srv1" nocase AND '
        'principal.hostname = "srv1.corp.example.com" nocase'
    )
