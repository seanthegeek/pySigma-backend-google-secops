"""Rules with `category: network` and `service: connection` or `service: dns`, the fields of Sigma's taxonomy under
"Network category" (#236). Whole outputs are compared."""

import random
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.exceptions import (
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaRuleLocation,
    SigmaTransformationError,
    SigmaValueError,
)
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.event_types import resolve_event_source
from sigma.pipelines.secops.mappings import dns_classes, dns_response_codes
from sigma.pipelines.secops.network import NetworkCategoryValueTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    ReplaceStringTransformation,
    StrictFieldMappingFailure,
    ValueListPlaceholderTransformation,
)
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule
from tests.query_oracle import Event, compile_query

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

CONNECTION = {"category": "network", "service": "connection"}
DNS = {"category": "network", "service": "dns"}
CONNECTION_TYPES = ["NETWORK_CONNECTION", "NETWORK_FLOW"]
DNS_TYPES = ["NETWORK_DNS"]

AA, TC = "network.dns.authoritative", "network.dns.truncated"
RD, RA = "network.dns.recursion_desired", "network.dns.recursion_available"


def _rule(selection: Any, logsource: dict[str, str], condition: str = "sel", **extra: Any) -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": logsource,
        "detection": {"sel": selection, "condition": condition},
        **extra,
    }


def _convert(rule: dict[str, Any], output_format: str = "default", prepend_metadata: bool = True) -> str:
    backend = CheckedBackend(secops_udm_pipeline(prepend_metadata=prepend_metadata))
    [converted] = backend.convert(SigmaCollection.from_dicts([rule]), output_format)
    return converted


def _expected(query: str, types: list[str], output_format: str) -> str:
    """The whole output for a query as a YARA-L rule has it, without an OR outside parentheses. A search has no "any"
    and no event variable."""
    conditions = [f'$event1.metadata.event_type = "{name}"' for name in types]
    filter_line = conditions[0] if len(conditions) == 1 else f"({' OR '.join(conditions)})"
    if output_format == "default":
        return f"{filter_line} AND {query}".replace("any ", "").replace("$event1.", "")
    return (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n\n  events:\n'
        f"    {filter_line}\n    {query}\n\n  condition:\n    $event1\n}}"
    )


# --- The fields and the log sources ---------------------------------------------------------------------------------

ADDRESSES = [
    ("source.ip", "10.0.0.1", 'any $event1.principal.ip = "10.0.0.1" nocase'),
    ("source.port", 5000, "$event1.principal.port = 5000"),
    ("destination.ip", "10.0.0.2", 'any $event1.target.ip = "10.0.0.2" nocase'),
    ("destination.port", 53, "$event1.target.port = 53"),
    ("network.community_id", "1:abc", '$event1.network.community_id = "1:abc" nocase'),
]
CONNECTION_FIELDS = [
    *ADDRESSES,
    ("source.bytes", 7, "$event1.network.sent_bytes = 7"),
    ("source.bytes|gt", 100000000, "$event1.network.sent_bytes > 100000000"),
    ("destination.bytes", 7, "$event1.network.received_bytes = 7"),
    ("source.packets", 7, "$event1.network.sent_packets = 7"),
    ("destination.packets", 7, "$event1.network.received_packets = 7"),
    ("network.transport", "tcp", '$event1.network.ip_protocol = "TCP"'),
    ("network.protocol", "http", '$event1.network.application_protocol = "HTTP"'),
]
DNS_FIELDS = [
    *ADDRESSES,
    ("dns.id", 7, "$event1.network.dns.id = 7"),
    ("dns.question.name", "a.test", 'any $event1.network.dns.questions.name = "a.test" nocase'),
    ("dns.question.type", "TXT", "any $event1.network.dns.questions.type = 16"),
    ("dns.question.class", "IN", "any $event1.network.dns.questions.class = 1"),
    ("dns.answers.name", "a.test", 'any $event1.network.dns.answers.name = "a.test" nocase'),
    ("dns.answers.type", "TXT", "any $event1.network.dns.answers.type = 16"),
    ("dns.answers.class", "IN", "any $event1.network.dns.answers.class = 1"),
    ("dns.answers.data", "x", 'any $event1.network.dns.answers.data = "x" nocase'),
    ("dns.answers.ttl", 60, "any $event1.network.dns.answers.ttl = 60"),
    ("dns.response.code", "NXDOMAIN", "$event1.network.dns.response_code = 3"),
    ("dns.header.flags", "AA", "$event1.network.dns.authoritative = true"),
]


@FORMATS
@pytest.mark.parametrize(("field", "value", "query"), CONNECTION_FIELDS, ids=str)
def test_the_fields_of_connection_rules(field: str, value: Any, query: str, output_format: str) -> None:
    converted = _convert(_rule({field: value}, CONNECTION), output_format)
    assert converted == _expected(query, CONNECTION_TYPES, output_format)


@FORMATS
@pytest.mark.parametrize(("field", "value", "query"), DNS_FIELDS, ids=str)
def test_the_fields_of_dns_rules(field: str, value: Any, query: str, output_format: str) -> None:
    assert _convert(_rule({field: value}, DNS), output_format) == _expected(query, DNS_TYPES, output_format)


def test_a_dns_rule_keeps_the_names_of_other_dns_rules() -> None:
    query = _convert(_rule({"record_type": "TXT", "answers": "x"}, DNS), prepend_metadata=False)
    assert query == 'network.dns.questions.type = 16 AND network.dns.answers.data = "x" nocase'


@pytest.mark.parametrize("product", ["windows", "linux", "cisco"])
def test_a_product_without_mappings_of_its_own_changes_nothing(product: str) -> None:
    for logsource, field in ((CONNECTION, "source.bytes"), (DNS, "dns.id")):
        assert _convert(_rule({field: 7}, {**logsource, "product": product})) == _convert(_rule({field: 7}, logsource))


@pytest.mark.parametrize(
    ("logsource", "types", "groups"),
    [
        ({"category": "network"}, set(), ()),
        ({"category": "network", "service": "Connection"}, set(), ()),
        ({"service": "connection"}, set(), ()),
        ({"category": "network", "service": "netflow"}, {"NETWORK_CONNECTION", "NETWORK_FLOW"}, ("netflow",)),
        ({"service": "dns"}, {"NETWORK_DNS"}, ("network",)),
        ({"category": "dns", "service": "connection"}, {"NETWORK_DNS"}, ("dns", "network")),
        # A product with mappings of its own.
        ({"category": "network", "service": "dns", "product": "zeek"}, set(), ("zeek_dns", "network")),
        ({"category": "network", "service": "connection", "product": "github"}, CONNECTION_TYPES, ("github",)),
    ],
    ids=str,
)
def test_other_log_sources_have_neither_group(logsource: dict[str, str], types: Any, groups: tuple[str, ...]) -> None:
    source = resolve_event_source(SigmaRule.from_dict(_rule({"x": "y"}, logsource)))
    assert (source.event_types, source.field_groups) == ({*types}, groups)


@pytest.mark.parametrize(("logsource", "field"), [(CONNECTION, "source.ip"), (DNS, "dns.answers.name")], ids=str)
def test_a_rule_with_its_own_event_types_keeps_the_mappings(logsource: dict[str, str], field: str) -> None:
    """Whatever the types are, as in a `service: netflow` rule."""
    udm = {"source.ip": "principal.ip", "dns.answers.name": "network.dns.answers.name"}[field]
    for name in ("GENERIC_EVENT", "PROCESS_LAUNCH", "NETWORK_UNCATEGORIZED"):
        rule = _rule({field: "a"}, logsource, event_types=[name])
        assert _convert(rule) == f'metadata.event_type = "{name}" AND {udm} = "a" nocase'


def test_the_names_in_a_rules_fields() -> None:
    fields = ["source.bytes", "network.protocol", "network.state"]
    rule = _rule({"source.port": 1}, CONNECTION, fields=fields)
    assert _convert(rule, "yara_l") == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n    fields = "$event1.network.sent_bytes, '
        '$event1.network.application_protocol, $event1.network.state"\n\n  events:\n'
        '    ($event1.metadata.event_type = "NETWORK_CONNECTION" OR $event1.metadata.event_type = "NETWORK_FLOW")\n'
        "    $event1.principal.port = 1\n\n  outcome:\n"
        "    $field_network_sent_bytes = array_distinct($event1.network.sent_bytes)\n"
        "    $field_network_application_protocol = array_distinct($event1.network.application_protocol)\n\n"
        "  condition:\n    $event1\n}"
    )


REASONS = {
    "event.duration": "SecOps keeps a connection's duration in network.session_duration as seconds and nanoseconds, "
    "and the backend can't write a condition on that yet",
    "network.type": "SecOps has no field for a connection's network layer type that Google's parsers are known to "
    "fill. In the rule, write the UDM field your parser fills, or map network.type to it in a processing pipeline of "
    "your own that runs before secops_udm",
    "network.state": "Google's parsers for Zeek write the state of a connection in metadata.description, one of them "
    'as a sentence such as "S0: Connection attempt seen, no reply". In the rule, write the UDM field your parser '
    "fills, or map network.state to it in a processing pipeline of your own that runs before secops_udm",
    "network.history": "Google's parsers for Zeek store a connection's history in different fields, one in "
    "additional.fields and one in about.labels. In the rule, write the UDM field your parser fills, or map "
    "network.history to it in a processing pipeline of your own that runs before secops_udm",
}


@FORMATS
@pytest.mark.parametrize("field", REASONS)
def test_a_refused_field(field: str, output_format: str) -> None:
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({field: "x"}, CONNECTION), output_format)
    assert str(error.value) == (
        f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one: {REASONS[field]}"
    )


def test_a_correlation_rule_that_adds_up_bytes() -> None:
    base = """
title: Upload
name: upload
logsource: {category: network, service: connection}
detection:
  sel: {destination.port: 443}
  condition: sel
"""
    rules = collection(
        base, correlation("value_sum", "[upload]", "[source.ip]", condition="{gte: 1000000, field: source.bytes}")
    )
    [converted] = CheckedBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    assert converted == expected_rule(
        [
            '($event1.metadata.event_type = "NETWORK_CONNECTION" OR $event1.metadata.event_type = "NETWORK_FLOW")',
            "$event1.target.port = 443",
            "$event1.network.sent_bytes != 0",
            "$group_source_ip = $event1.principal.ip",
        ],
        "$event1 and $value_sum >= 1000000",
        match="$group_source_ip over 5m",
        outcome=["$value_sum = sum($event1.network.sent_bytes)"],
    )


# --- Names that become numbers --------------------------------------------------------------------------------------

# Written out here from IANA's registry, so a change of a table has to be made twice.
CLASSES = {"in": 1, "ch": 3, "hs": 4, "none": 254, "any": 255}
RESPONSE_CODES = {
    0: "NoError",
    1: "FormErr",
    2: "ServFail",
    3: "NXDomain",
    4: "NotImp",
    5: "Refused",
    6: "YXDomain",
    7: "YXRRSet",
    8: "NXRRSet",
    9: "NotAuth",
    10: "NotZone",
    11: "DSOTYPENI",
    17: "BADKEY",
    18: "BADTIME",
    19: "BADMODE",
    20: "BADNAME",
    21: "BADALG",
    22: "BADTRUNC",
    23: "BADCOOKIE",
}


def test_the_tables_of_names() -> None:
    assert dict(dns_classes) == CLASSES
    codes = {name.lower(): number for number, name in RESPONSE_CODES.items()}
    assert dict(dns_response_codes) == {**codes, "badvers": 16, "badsig": 16}


CODE = "network.dns.response_code"
QUESTION_CLASS = "network.dns.questions.class"
CLASS_ERROR = (
    "The value '{value}' can't be used on '{field}': write a DNS class name (IN, CH, HS, NONE, ANY) or its number, "
    "without wildcards or the cased modifier"
)
CODE_ERROR = (
    "The value '{value}' can't be used on '{field}': write the name of a DNS response code from IANA's registry (such "
    "as NOERROR, SERVFAIL or NXDOMAIN) or its number, without wildcards or the cased modifier"
)


@pytest.mark.parametrize(
    ("selection", "query", "negated"),
    [
        ({"dns.response.code": "NoError"}, f"{CODE} = 0", f"{CODE} != 0"),
        ({"dns.response.code": "nxdomain"}, f"{CODE} = 3", f"{CODE} != 3"),
        ({"dns.response.code": "3"}, f"{CODE} = 3", f"{CODE} != 3"),
        ({"dns.response.code": ["NXDOMAIN", 3, "3"]}, f"{CODE} = 3", f"{CODE} != 3"),
        (
            {"dns.response.code": ["SERVFAIL", "REFUSED"]},
            f"({CODE} = 2 OR {CODE} = 5)",
            f"{CODE} != 2 AND {CODE} != 5",
        ),
        ({"dns.response.code|neq": "NOERROR"}, f"{CODE} != 0", f"{CODE} = 0"),
        ({"dns.response.code|gte": 4}, f"{CODE} >= 4", f"{CODE} < 4"),
        ({"dns.response.code": None}, f"{CODE} = 0", f"{CODE} != 0"),
        ({CODE: "NXDOMAIN"}, f"{CODE} = 3", f"{CODE} != 3"),
        ({"dns.question.class": "any"}, f"{QUESTION_CLASS} = 255", f"all {QUESTION_CLASS} != 255"),
        ({"dns.question.class": ["IN", 3]}, f"({QUESTION_CLASS} = 1 OR {QUESTION_CLASS} = 3)", None),
        ({"network.dns.answers.class": "ch"}, "network.dns.answers.class = 3", "all network.dns.answers.class != 3"),
    ],
    ids=str,
)
def test_names_become_numbers(selection: dict[str, Any], query: str, negated: str | None) -> None:
    assert _convert(_rule(selection, DNS), prepend_metadata=False) == query
    if negated is not None:
        assert _convert(_rule(selection, DNS, "not sel"), prepend_metadata=False) == negated


@FORMATS
@pytest.mark.parametrize(
    ("field", "value", "shown", "message"),
    [
        ("dns.response.code", "NOPE", "NOPE", CODE_ERROR),
        ("dns.response.code", "NX*", "NX*", CODE_ERROR),
        ("dns.response.code|contains", "DOMAIN", "*DOMAIN*", CODE_ERROR),
        ("dns.response.code|cased", "NXDOMAIN", "NXDOMAIN", CODE_ERROR),
        ("dns.question.class", "CS", "CS", CLASS_ERROR),
        ("dns.answers.class", "I*", "I*", CLASS_ERROR),
        # The dotless i isn't an ASCII letter.
        ("dns.question.class", "\u0131n", "\u0131n", CLASS_ERROR),
    ],
)
def test_other_names_are_errors(field: str, value: str, shown: str, message: str, output_format: str) -> None:
    udm = {"response": CODE, "question": QUESTION_CLASS, "answers": "network.dns.answers.class"}[field.split(".")[1]]
    with pytest.raises(SigmaTransformationError) as error:
        _convert(_rule({field: value}, DNS), output_format)
    assert str(error.value) == message.format(value=shown, field=udm)


# --- network.protocol -----------------------------------------------------------------------------------------------

PROTOCOL = "network.application_protocol"


@pytest.mark.parametrize(
    ("selection", "query"),
    [
        ({"network.protocol": "kerberos"}, f'{PROTOCOL} = "KRB5"'),
        ({"network.protocol": "Kerberos"}, f'{PROTOCOL} = "KRB5"'),
        ({"network.protocol": "krb"}, f'{PROTOCOL} = "KRB5"'),
        ({"network.protocol": "KRB_TCP"}, f'{PROTOCOL} = "KRB5"'),
        # Two names for one.
        ({"network.protocol": ["krb", "krb_tcp"]}, f'{PROTOCOL} = "KRB5"'),
        ({"network.protocol": ["krb", "ssh", "krb_tcp"]}, f'({PROTOCOL} = "KRB5" OR {PROTOCOL} = "SSH")'),
        ({"network.protocol|neq": ["krb", "krb_tcp"]}, f'{PROTOCOL} != "KRB5"'),
        ({"network.protocol": "krb5"}, f'{PROTOCOL} = "KRB5"'),
        ({"network.protocol": "DCE_RPC"}, f'{PROTOCOL} = "DCERPC"'),
        ({"network.protocol|neq": "kerberos"}, f'{PROTOCOL} != "KRB5"'),
        (
            {"network.protocol": ["kerberos", "ssh", "dce_rpc"]},
            f'({PROTOCOL} = "KRB5" OR {PROTOCOL} = "SSH" OR {PROTOCOL} = "DCERPC")',
        ),
        (
            {"network.protocol|neq": ["kerberos", "ssh"]},
            f'{PROTOCOL} != "KRB5" AND {PROTOCOL} != "SSH"',
        ),
    ],
    ids=str,
)
def test_other_names_of_two_protocols(selection: dict[str, Any], query: str) -> None:
    assert _convert(_rule(selection, CONNECTION), prepend_metadata=False) == query


@pytest.mark.parametrize(
    ("selection", "logsource"),
    [
        ({PROTOCOL: "kerberos"}, CONNECTION),
        ({PROTOCOL: "kerberos"}, DNS),
        ({"network.protocol|startswith": "kerberos"}, CONNECTION),
        ({"network.protocol|cased": "kerberos"}, CONNECTION),
        ({"network.protocol": "kerbero\u017f"}, CONNECTION),
        ({"network.protocol": "nope"}, CONNECTION),
    ],
    ids=str,
)
def test_only_the_plain_names_in_that_field(selection: dict[str, Any], logsource: dict[str, str]) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match=f"enum field '{PROTOCOL}'"):
        _convert(_rule(selection, logsource))


# --- dns.header.flags -----------------------------------------------------------------------------------------------

FLAGS = {"AA": AA, "TC": TC, "RD": RD, "RA": RA}
FLAGS_ERROR = (
    "dns.header.flags can only have the values AA, TC, RD and RA, as plain text or in a list, also with |all or |neq: "
    "SecOps has a field for each of these flags and for no other"
)


@pytest.mark.parametrize(
    ("selection", "query", "negated"),
    [
        *(({"dns.header.flags": flag}, f"{udm} = true", f"{udm} = false") for flag, udm in FLAGS.items()),
        ({"dns.header.flags": "aa"}, f"{AA} = true", f"{AA} = false"),
        ({"dns.header.flags": ["Ra", "RA"]}, f"{RA} = true", f"{RA} = false"),
        ({"dns.header.flags|neq": "AA"}, f"{AA} = false", f"{AA} = true"),
        ({"dns.header.flags": ["AA", "TC"]}, f"({AA} = true OR {TC} = true)", f"{AA} = false AND {TC} = false"),
        (
            {"dns.header.flags|all": ["RD", "RA"]},
            f"{RD} = true AND {RA} = true",
            f"({RD} = false) OR ({RA} = false)",
        ),
        ({"dns.header.flags|neq": ["AA", "TC"]}, f"{AA} = false AND {TC} = false", f"{AA} = true OR {TC} = true"),
        (
            {"dns.header.flags|all|neq": ["AA", "TC"]},
            f"(({AA} = false) OR ({TC} = false))",
            f"{AA} = true AND {TC} = true",
        ),
        ({"dns.header.flags|all": "TC"}, f"{TC} = true", f"{TC} = false"),
        ({"dns.header.flags|expand": "TC"}, f"{TC} = true", f"{TC} = false"),
        (
            {"dns.header.flags": ["AA", "TC"], "dns.id": 1},
            f"({AA} = true OR {TC} = true) AND network.dns.id = 1",
            None,
        ),
    ],
    ids=str,
)
def test_flags(selection: dict[str, Any], query: str, negated: str | None) -> None:
    assert _convert(_rule(selection, DNS), prepend_metadata=False) == query
    if negated is not None:
        assert _convert(_rule(selection, DNS, "not sel"), prepend_metadata=False) == negated


@FORMATS
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("", "QR"),
        ("", "AD"),
        ("", ["AA", "CD"]),
        ("", "AA,RD"),
        ("", "A*"),
        ("", "*"),
        ("", ""),
        ("", None),
        ("", 1),
        ("", True),
        ("", []),
        ("|contains", "AA"),
        ("|startswith", "AA"),
        ("|re", "AA"),
        ("|cased", "AA"),
        ("|windash", "AA"),
        ("|base64", "AA"),
        ("|exists", True),
        ("|gt", 1),
        ("|expand", "%flags%"),
        ("|fieldref", "dns.id"),
    ],
    ids=str,
)
def test_any_other_value_of_the_flags_is_an_error(key: str, value: Any, output_format: str) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(_rule({f"dns.header.flags{key}": value}, DNS), output_format)
    empty = "dns.header.flags needs at least one of the values AA, TC, RD and RA"
    assert str(error.value) == (empty if value == [] else FLAGS_ERROR)


def test_the_error_names_the_rule_file_and_is_collected(tmp_path: Path) -> None:
    path = tmp_path / "rule.yml"
    path.write_text(
        "title: t\nlogsource: {category: network, service: dns}\n"
        "detection:\n  sel: {dns.header.flags: QR}\n  condition: sel\n"
    )
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(SigmaCollection.load_ruleset([path])) == []
    [(_, error)] = backend.errors
    assert isinstance(error, SigmaFeatureNotSupportedByBackendError)
    assert error.source == SigmaRuleLocation(path)


FLAGS_REASON = (
    "Field 'dns.header.flags' isn't a UDM field, and the secops_udm pipeline didn't map it to one: SecOps has a field "
    "for each flag: network.dns.authoritative (AA), network.dns.truncated (TC), network.dns.recursion_desired (RD) and "
    "network.dns.recursion_available (RA). A rule with category: network and service: dns can have conditions on "
    "dns.header.flags with these four flags. Anywhere else, write the UDM field"
)


@pytest.mark.parametrize(
    ("selection", "logsource"),
    [
        ({"dns.header.flags": "AA"}, {"category": "dns"}),
        ({"dns.header.flags": "AA"}, {"service": "dns"}),
        ({"dns.header.flags": "AA"}, CONNECTION),
        ({"dns.question.name|fieldref": "dns.header.flags"}, DNS),
    ],
    ids=str,
)
def test_the_flags_anywhere_else_are_refused_with_the_reason(
    selection: dict[str, Any], logsource: dict[str, str]
) -> None:
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule(selection, logsource))
    assert str(error.value) == FLAGS_REASON


DNS_BASE = """
title: Base
name: base
logsource: {category: network, service: dns}
detection:
  sel: {dns.header.flags: [aa, tc]}
  condition: sel
"""


def test_the_flags_in_a_correlation_rule() -> None:
    rules = collection(DNS_BASE, correlation("event_count", "[base]", "[source.ip]"))
    [converted] = CheckedBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    assert converted == expected_rule(
        [
            '$event1.metadata.event_type = "NETWORK_DNS"',
            "($event1.network.dns.authoritative = true OR $event1.network.dns.truncated = true)",
            "$group_source_ip = $event1.principal.ip",
        ],
        "#event1 >= 10",
        match="$group_source_ip over 5m",
    )


def test_the_flags_cannot_be_grouped_by() -> None:
    rules = collection(DNS_BASE, correlation("event_count", "[base]", "[dns.header.flags]"))
    with pytest.raises(SigmaError, match=r"network\.dns\.authoritative \(AA\)"):
        SecOpsBackend(secops_udm_pipeline()).convert(rules, "yara_l")


def test_pysigmas_strict_mapping_step_accepts_the_fields() -> None:
    strict = ProcessingPipeline([ProcessingItem(StrictFieldMappingFailure())])
    for value, query in (("AA", f"{AA} = true"), (["AA", "TC"], f"({AA} = true OR {TC} = true)")):
        backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=False) + strict)
        [converted] = backend.convert(SigmaCollection.from_dicts([_rule({"dns.header.flags": value}, DNS)]))
        assert converted == query


def test_a_placeholder() -> None:
    values = ProcessingPipeline([ProcessingItem(ValueListPlaceholderTransformation())], vars={"flags": ["AA", "RD"]})
    rule = _rule({"dns.header.flags|expand": "%flags%"}, DNS)
    backend = SecOpsBackend(values + secops_udm_pipeline(prepend_metadata=False))
    assert backend.convert(SigmaCollection.from_dicts([rule])) == [f"({AA} = true OR {RD} = true)"]


def test_a_saved_rule_has_the_protocols_of_a_placeholder() -> None:
    values = ProcessingPipeline([ProcessingItem(ValueListPlaceholderTransformation())], vars={"names": ["krb", "ssh"]})
    rules = SigmaCollection.from_dicts([_rule({"network.protocol|expand": "%names%"}, CONNECTION)])
    [query] = SecOpsBackend(values + secops_udm_pipeline(prepend_metadata=False)).convert(rules)
    assert query == f'({PROTOCOL} = "KRB5" OR {PROTOCOL} = "SSH")'
    [rule] = rules.rules
    saved = rule.to_dict()
    assert saved["detection"]["sel"] == {f"{PROTOCOL}|expand": ["KRB5", "ssh"]}
    assert _convert(saved, prepend_metadata=False) == query


@dataclass
class _AddValue(DetectionItemTransformation):
    """A user's step that adds a value to `network.protocol`, and leaves what `to_dict()` saves alone or marks it as
    lost."""

    lost: bool = False

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        if detection_item.field == "network.protocol":
            detection_item.value = [*detection_item.value, SigmaString("ssh")]
            if self.lost:
                detection_item.original_value = None


@pytest.mark.parametrize("lost", [False, True], ids=["left alone", "marked as lost"])
def test_what_is_saved_after_a_step_that_added_a_protocol(lost: bool) -> None:
    pipeline = ProcessingPipeline([ProcessingItem(_AddValue(lost))]) + secops_udm_pipeline(prepend_metadata=False)
    rules = SigmaCollection.from_dicts([_rule({"network.protocol": "krb"}, CONNECTION)])
    [query] = SecOpsBackend(pipeline).convert(rules)
    assert query == f'({PROTOCOL} = "KRB5" OR {PROTOCOL} = "SSH")'
    [rule] = rules.rules
    if lost:
        with pytest.raises(SigmaValueError):
            rule.to_dict()
        return
    saved = rule.to_dict()
    assert saved["detection"]["sel"] == {PROTOCOL: ["KRB5", "ssh"]}
    assert _convert(saved, prepend_metadata=False) == query


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize(
    ("selection", "logsource"),
    [
        ({"dns.header.flags": "AA"}, DNS),
        ({"dns.header.flags|neq": "AA"}, DNS),
        ({"dns.header.flags": ["AA", "RD"]}, DNS),
        ({"network.protocol": ["kerberos", "ssh"]}, CONNECTION),
        ({"network.protocol|neq": "dce_rpc", "source.bytes|gt": 5}, CONNECTION),
        ({"dns.response.code|neq": "NXDOMAIN", "dns.question.class": "IN"}, DNS),
    ],
    ids=str,
)
def test_a_second_conversion_and_a_saved_rule(
    selection: dict[str, Any], logsource: dict[str, str], condition: str
) -> None:
    rules = SigmaCollection.from_dicts([_rule(selection, logsource, condition)])
    backend = SecOpsBackend(secops_udm_pipeline())
    first = backend.convert(rules)
    assert backend.convert(rules) == first
    [rule] = rules.rules
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_dicts([rule.to_dict()])) == first


@pytest.mark.parametrize(
    ("selection", "saved"),
    [
        ({"dns.header.flags|all": "aa"}, {AA: True}),
        ({"dns.header.flags|neq": "RD"}, {f"{RD}|neq": True}),
        ({"dns.header.flags": ["AA", "RD"]}, [{AA: True}, {RD: True}]),
    ],
    ids=str,
)
def test_what_is_saved(selection: dict[str, Any], saved: Any) -> None:
    rules = SigmaCollection.from_dicts([_rule(selection, DNS)])
    SecOpsBackend(secops_udm_pipeline()).convert(rules)
    [rule] = rules.rules
    assert rule.to_dict()["detection"]["sel"] == saved


def test_several_flags_next_to_another_condition_cannot_be_saved() -> None:
    rules = SigmaCollection.from_dicts([_rule({"dns.header.flags": ["AA", "RD"], "dns.id": 1}, DNS)])
    SecOpsBackend(secops_udm_pipeline()).convert(rules)
    [rule] = rules.rules
    with pytest.raises(SigmaError):
        rule.to_dict()


def test_running_the_step_twice_changes_nothing() -> None:
    """A failed conversion can leave a rule that the step has seen and the field mapping hasn't."""
    pipeline = secops_udm_pipeline(prepend_metadata=False)
    [at] = [n for n, item in enumerate(pipeline.items) if item.identifier == "secops_network_category_value"]
    pipeline.items.insert(at + 1, ProcessingItem(NetworkCategoryValueTransformation()))
    for selection, logsource in (
        ({"dns.header.flags|neq": ["AA", "RD"]}, DNS),
        ({"network.protocol": ["kerberos", "ssh"]}, CONNECTION),
    ):
        rule = _rule(selection, logsource)
        assert SecOpsBackend(pipeline).convert(SigmaCollection.from_dicts([rule])) == [
            _convert(rule, prepend_metadata=False)
        ]


def test_a_flag_that_an_earlier_step_wrote() -> None:
    replace = ProcessingPipeline([ProcessingItem(ReplaceStringTransformation("^authoritative$", "AA"))])
    rule = _rule({"dns.header.flags": "authoritative"}, DNS)
    backend = SecOpsBackend(replace + secops_udm_pipeline(prepend_metadata=False))
    assert backend.convert(SigmaCollection.from_dicts([rule])) == [f"{AA} = true"]


def _random_item(rng: random.Random) -> dict[str, Any]:
    flags = [rng.choice([flag, flag.lower()]) for flag in rng.choices(list(FLAGS), k=rng.choice([1, 2, 2, 3, 4]))]
    key = "dns.header.flags" + rng.choice(["", "", "|all", "|neq", "|all|neq", "|neq|all"])
    return {key: flags if len(flags) > 1 or rng.random() < 0.5 else flags[0]}


def _meaning(node: Any, is_set: set[str]) -> bool:
    """Whether a rule as it is written matches a DNS message with these flags."""
    if isinstance(node, ConditionAND):
        return all(_meaning(arg, is_set) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_meaning(arg, is_set) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _meaning(node.args[0], is_set)
    assert isinstance(node, ConditionFieldEqualsValueExpression) and node.field == "dns.header.flags"
    return str(node.value).upper() in is_set


@FORMATS
def test_random_flag_conditions(output_format: str) -> None:
    """The query finds a DNS message exactly when the rule means it, for every combination of the four flags."""
    rng = random.Random(236)
    seen: Counter[bool] = Counter()
    for _ in range(600):
        rule = _rule(_random_item(rng), DNS)
        rule["detection"]["second"] = _random_item(rng)
        rule["detection"]["condition"] = rng.choice(
            ["sel", "not sel", "sel and not second", "sel or not second", "not (sel and second)", "not (sel or second)"]
        )
        query = _convert(rule, output_format, prepend_metadata=False)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        finds = compile_query(query)
        [parsed] = SigmaCollection.from_dicts([rule]).rules
        assert isinstance(parsed, SigmaRule)
        tree = parsed.detection.parsed_condition[0].parsed
        for number in range(16):
            is_set = {flag for bit, flag in enumerate(FLAGS) if number >> bit & 1}
            event: Event = {udm: flag in is_set for flag, udm in FLAGS.items()}
            expected = _meaning(tree, is_set)
            assert finds(event) is expected, (rule["detection"], event, query)
            seen[expected] += 1
    assert min(seen.values()) > 2000, seen


def test_the_queries_on_the_page() -> None:
    page = (Path(__file__).parent.parent / "docs" / "field-values.md").read_text(encoding="utf-8")
    rows: list[tuple[str, str]] = []
    for heading in ("DNS classes and response codes", "dns.header.flags"):
        section = page.split(f"\n## {heading}\n")[1].split("\n## ")[0]
        rows += re.findall(r"^\| `(dns.+?)` \| `(.+?)` \|$", section, re.MULTILINE)
    assert len(rows) == 7
    for selection, query in rows:
        rule = _rule(yaml.safe_load(selection.replace("\\|", "|")), DNS)
        assert _convert(rule, prepend_metadata=False) == query
