"""The pipeline files shown in docs/custom-pipelines.md, run as sigma-cli runs them."""

import re
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import secops_sysmon_pipeline, secops_udm_pipeline
from sigma.processing.pipeline import ProcessingPipeline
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


def _converted(name: str, folder: Path, logsource: str, *conditions: str, output_format: str = "default") -> str:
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
    return SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule), output_format)[0]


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


@pytest.mark.parametrize(
    ("condition", "query"),
    [
        ("DestinationHostname|endswith: .corp.example.com", r"/\.corp\.example\.com$/"),
        ("DestinationHostname|endswith: srv1.corp.example.com", r"/srv1\.corp\.example\.com$/"),
        ("DestinationHostname|contains: srv1.corp.example.com", r"/srv1\.corp\.example\.com/"),
    ],
)
def test_the_page_leaves_values_with_wildcards_alone(tmp_path: Path, condition: str, query: str):
    assert _converted("Short host names", tmp_path, "category: network_connection", condition) == (
        f'metadata.event_type = "NETWORK_CONNECTION" AND target.hostname = {query} nocase'
    )


@pytest.mark.parametrize(
    ("name", "logsource", "condition", "lines"),
    [
        ("Acme firewall", "product: acme", "Zone: dmz", ['$event1.additional.fields["zone"] = "dmz" nocase']),
        (
            "Windows Security log",
            "product: windows, service: security",
            "EventID: 4625",
            [
                '$event1.metadata.event_type = "USER_LOGIN"',
                '$event1.metadata.log_type = "WINEVTLOG" nocase AND '
                '$event1.metadata.product_event_type = "4625" nocase',
            ],
        ),
        (
            "Short host names",
            "category: network_connection",
            "DestinationHostname: srv1.corp.example.com",
            ['$event1.metadata.event_type = "NETWORK_CONNECTION"', '$event1.target.hostname = "srv1" nocase'],
        ),
    ],
)
def test_the_page_pipelines_also_work_in_yara_l(
    tmp_path: Path, name: str, logsource: str, condition: str, lines: list[str]
):
    rule = _converted(name, tmp_path, logsource, condition, output_format="yara_l")
    events = rule.split("  events:\n")[1].split("\n\n")[0]
    assert events == "\n".join(f"    {line}" for line in lines)


def test_every_pipeline_on_the_page_runs_before_this_packages_pipelines():
    priorities = re.findall(r"^priority: (\d+)$", _PAGE.read_text(encoding="utf-8"), re.M)
    assert priorities == ["5", "5", "5", "5"]
    assert (secops_sysmon_pipeline().priority, secops_udm_pipeline().priority) == (10, 20)


def test_a_value_step_at_the_pages_priority_reaches_a_field_that_secops_sysmon_renames(tmp_path: Path):
    path = tmp_path / "users.yml"
    text = Path(_pipeline_file("Short host names", tmp_path)).read_text(encoding="utf-8")
    text = text.replace("DestinationHostname", "User").replace(r"^([\w-]+)\.corp\.example\.com$", "^(OLD)CORP")
    path.write_text(text, encoding="utf-8")
    resolver = ProcessingPipelineResolver({"secops_udm": secops_udm_pipeline, "secops_sysmon": secops_sysmon_pipeline})
    pipeline = resolver.resolve(["secops_udm", "secops_sysmon", str(path)], "secops")
    rule = r"""
title: Test
status: test
logsource: {product: windows, category: process_creation}
detection:
  selection:
    User: 'OLDCORP\bob'
  condition: selection
"""
    assert SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule)) == [
        'metadata.event_type = "PROCESS_LAUNCH" AND principal.administrative_domain = "OLD" nocase AND '
        'principal.user.userid = "bob" nocase'
    ]


_SHA256 = "0123456789abcdef" * 4
_PROCESS = "product: windows, category: process_creation"


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        (f"Hashes|contains: SHA256={_SHA256}", f"/{_SHA256}/"),
        (f"Hashes: sha256={_SHA256}", f'"{_SHA256}"'),
        (f"Hashes: {_SHA256}", f'"{_SHA256}"'),
        ("Hashes|contains: MD5=0123", "/MD5=0123/"),
    ],
)
def test_the_page_maps_hashes_without_their_prefix(tmp_path: Path, condition: str, expected: str):
    field = "target.process.file.sha256"
    assert _converted("SHA-256 hashes", tmp_path, _PROCESS, condition) == (
        f'metadata.event_type = "PROCESS_LAUNCH" AND {field} = {expected} nocase'
    )
    rule = _converted("SHA-256 hashes", tmp_path, _PROCESS, condition, output_format="yara_l")
    assert rule.split("  events:\n")[1].split("\n\n")[0] == (
        f'    $event1.metadata.event_type = "PROCESS_LAUNCH"\n    $event1.{field} = {expected} nocase'
    )


def test_the_page_leaves_the_hashes_of_other_rules_to_secops_udm(tmp_path: Path):
    condition = f"Hashes|contains: SHA256={_SHA256}"
    assert _converted("SHA-256 hashes", tmp_path, "product: windows, category: file_event", condition) == (
        f'metadata.event_type = "FILE_CREATION" AND hash = /{_SHA256}/ nocase'
    )


def test_mapping_an_event_id_leaves_out_the_event_type_filter():
    own = ProcessingPipeline.from_yaml("""
name: Own field for the event ID
priority: 5
transformations:
  - type: field_name_mapping
    mapping:
      EventID: metadata.product_event_type
""")
    rule = """
title: Test
status: test
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4625
  condition: selection
"""
    query = 'metadata.product_event_type = "4625" nocase'
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule)) == [
        f'metadata.event_type = "USER_LOGIN" AND {query}'
    ]
    assert SecOpsBackend(own + secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule)) == [query]
