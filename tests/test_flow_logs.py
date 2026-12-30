"""Network flow logs (#232): `category: firewall` and `service: netflow` rules search NETWORK_CONNECTION and
NETWORK_FLOW events, and a `service: netflow` rule has mappings for addresses, ports and bytes (#235). Whole outputs are
compared."""

from typing import Any

import pytest

from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.event_types import resolve_event_source
from sigma.rule import SigmaRule
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

TYPES = '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_FLOW")'
EVENT_TYPES = '($event1.metadata.event_type = "NETWORK_CONNECTION" OR $event1.metadata.event_type = "NETWORK_FLOW")'


def _rule(selection: Any, logsource: dict[str, str], **extra: Any) -> dict[str, Any]:
    return {"title": "Case", "logsource": logsource, "detection": {"sel": selection, "condition": "sel"}, **extra}


def _convert(rule: dict[str, Any], output_format: str = "default") -> str:
    [converted] = CheckedBackend(secops_udm_pipeline()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return converted


def _yara_l(events: list[str], meta: str = "", outcome: str = "") -> str:
    lines = "".join(f"    {line}\n" for line in events)
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n{meta}\n  events:\n{lines}\n{outcome}'
        "  condition:\n    $event1\n}"
    )


NETFLOW = {"service": "netflow"}
ADDRESSES = {"source.ip": "10.0.0.1", "source.port": 5000, "destination.ip": "10.0.0.2", "destination.port": 80}


@pytest.mark.parametrize(
    "logsource",
    [
        NETFLOW,
        {"service": "netflow", "product": "cisco"},
        {"service": "netflow", "category": "network_connection", "product": "linux"},
    ],
    ids=str,
)
def test_a_netflow_rules_addresses_and_ports(logsource: dict[str, str]):
    types = TYPES if "category" not in logsource else 'metadata.event_type = "NETWORK_CONNECTION"'
    assert _convert(_rule(ADDRESSES, logsource)) == (
        f'{types} AND principal.ip = "10.0.0.1" nocase AND principal.port = 5000 AND '
        'target.ip = "10.0.0.2" nocase AND target.port = 80'
    )


def test_a_netflow_rule_in_yara_l():
    assert _convert(_rule(ADDRESSES, NETFLOW), "yara_l") == _yara_l(
        [
            EVENT_TYPES,
            'any $event1.principal.ip = "10.0.0.1" nocase AND $event1.principal.port = 5000 AND '
            'any $event1.target.ip = "10.0.0.2" nocase AND $event1.target.port = 80',
        ]
    )


@FORMATS
def test_a_netflow_rules_bytes(output_format: str):
    rule = _rule({"source.bytes|gt": 100000000, "destination.bytes": 0}, NETFLOW)
    if output_format == "default":
        expected = f"{TYPES} AND network.sent_bytes > 100000000 AND network.received_bytes = 0"
    else:
        expected = _yara_l(
            [EVENT_TYPES, "$event1.network.sent_bytes > 100000000 AND $event1.network.received_bytes = 0"]
        )
    assert _convert(rule, output_format) == expected


def test_sigmahqs_netflow_rule():
    """The detection of rules-compliance/other/netflow_cleartext_protocols.yml, with two of its ports."""
    rule = _rule({"destination.port": [8080, 21]}, NETFLOW)
    assert _convert(rule) == f"{TYPES} AND (target.port = 8080 OR target.port = 21)"
    assert _convert(rule, "yara_l") == _yara_l(
        [EVENT_TYPES, "($event1.target.port = 8080 OR $event1.target.port = 21)"]
    )


@FORMATS
def test_a_firewall_rule(output_format: str):
    rule = _rule({"dst_port": 80, "action": "allow"}, {"category": "firewall"})
    if output_format == "default":
        expected = f'{TYPES} AND target.port = 80 AND security_result.action = "ALLOW"'
    else:
        expected = _yara_l([EVENT_TYPES, '$event1.target.port = 80 AND any $event1.security_result.action = "ALLOW"'])
    assert _convert(rule, output_format) == expected


URL_PATTERN = r"target.url = /^([a-z]+:\/\/)?[^\/?]*\/a$/ nocase"
WEB_TYPES = '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_HTTP")'
# A category with mappings of its own: a condition that needs them, its query, and the event types.
CATEGORIES = {
    "firewall": ({"src_port": 53}, "principal.port = 53", TYPES),
    "dns": ({"query": "a"}, 'network.dns.questions.name = "a" nocase', 'metadata.event_type = "NETWORK_DNS"'),
    "proxy": ({"c-uri": "/a"}, URL_PATTERN, 'metadata.event_type = "NETWORK_HTTP"'),
    "webserver": ({"cs-uri": "/a"}, URL_PATTERN, WEB_TYPES),
}


@pytest.mark.parametrize("category", CATEGORIES)
def test_a_netflow_rule_with_such_a_category_has_both_groups(category: str):
    """The category decides the event types."""
    selection, query, types = CATEGORIES[category]
    rule = _rule({"destination.port": 80, **selection}, {"category": category, "service": "netflow"})
    assert _convert(rule) == f"{types} AND target.port = 80 AND {query}"


@pytest.mark.parametrize("category", CATEGORIES)
def test_such_a_category_keeps_its_mappings_only_with_a_network_type(category: str):
    """A `service: netflow` rule keeps the `netflow` mappings with any type."""
    selection, query, _ = CATEGORIES[category]
    logsource = {"category": category, "service": "netflow"}
    both = '(metadata.event_type = "NETWORK_UNCATEGORIZED" OR metadata.event_type = "USER_UNCATEGORIZED")'
    rule = _rule(selection, logsource, event_types=["USER_UNCATEGORIZED", "NETWORK_UNCATEGORIZED"])
    assert _convert(rule) == f"{both} AND {query}"
    [name] = selection
    with pytest.raises(InvalidUDMFieldError, match=f"Field '{name}' isn't a UDM field"):
        _convert(_rule(selection, logsource, event_types=["USER_UNCATEGORIZED"]))
    rule = _rule({"destination.port": 80}, logsource, event_types=["USER_UNCATEGORIZED"])
    assert _convert(rule) == 'metadata.event_type = "USER_UNCATEGORIZED" AND target.port = 80'


def test_the_names_in_a_netflow_rules_fields():
    rule = _rule({"destination.port": 80}, NETFLOW, fields=["source.ip", "destination.ip"])
    assert _convert(rule, "yara_l") == _yara_l(
        [EVENT_TYPES, "$event1.target.port = 80"],
        meta='    fields = "$event1.principal.ip, $event1.target.ip"\n',
        outcome=(
            "  outcome:\n    $field_principal_ip = array_distinct($event1.principal.ip)\n"
            "    $field_target_ip = array_distinct($event1.target.ip)\n\n"
        ),
    )


def test_a_netflow_rule_with_its_own_event_types_keeps_the_mappings():
    rule = _rule({"destination.port": 80}, NETFLOW, event_types=["NETWORK_FLOW"])
    assert _convert(rule) == 'metadata.event_type = "NETWORK_FLOW" AND target.port = 80'


def test_a_correlation_rule_over_netflow():
    base = """
title: Web
name: web
logsource: {service: netflow}
detection:
  sel: {destination.port: 80}
  condition: sel
"""
    rules = collection(
        base,
        correlation("value_count", "[web]", "[source.ip]", condition="{gte: 10, field: destination.ip}"),
    )
    [converted] = CheckedBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    assert converted == expected_rule(
        [
            EVENT_TYPES,
            "$event1.target.port = 80",
            '$event1.target.ip != ""',
            "$group_source_ip = $event1.principal.ip",
        ],
        "$event1 and $value_count >= 10",
        match="$group_source_ip over 5m",
        outcome=["$value_count = count_distinct($event1.target.ip)"],
    )


@pytest.mark.parametrize(
    "field", ["source.ip", "source.port", "source.bytes", "destination.ip", "destination.port", "destination.bytes"]
)
@pytest.mark.parametrize(
    "logsource",
    [
        {"category": "firewall"},
        {"category": "network_connection", "product": "windows"},
        {"category": "proxy"},
        {"service": "Netflow"},
        # A product with mappings of its own.
        {"service": "netflow", "product": "github"},
    ],
    ids=str,
)
def test_other_rules_have_none_of_the_netflow_names(logsource: dict[str, str], field: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({field: "1"}, logsource))
    assert str(error.value) == f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


@pytest.mark.parametrize("field", ["protocol", "bytes", "source.packets", "src_ip"])
def test_other_fields_of_a_netflow_rule_are_errors(field: str):
    with pytest.raises(InvalidUDMFieldError, match=f"Field '{field}' isn't a UDM field"):
        _convert(_rule({field: "1"}, NETFLOW))


@pytest.mark.parametrize(
    ("logsource", "types"),
    [
        ({"category": "network_connection"}, {"NETWORK_CONNECTION"}),
        ({"category": "proxy"}, {"NETWORK_HTTP"}),
        ({"category": "dns"}, {"NETWORK_DNS"}),
        ({"product": "fortigate", "service": "event"}, set()),
    ],
    ids=str,
)
def test_other_rules_types_are_unchanged(logsource: dict[str, str], types: set[str]):
    source = resolve_event_source(SigmaRule.from_dict(_rule({"x": "y"}, logsource)))
    assert source.event_types == types
    assert "netflow" not in source.field_groups


def test_a_fortigate_rule_is_unchanged():
    rule = _rule({"action": "deny"}, {"product": "fortigate", "service": "event"})
    assert _convert(rule) == (
        'metadata.log_type = "FORTINET_FIREWALL" AND security_result.action_details = "deny" nocase'
    )
