"""Rules for Zeek's logs (#129): the conditions on the log type and the kind of log, and the field mappings."""

import random
import re
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError, SigmaValueError
from sigma.pipelines.secops import event_types, secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.postprocessing import YaraLPostprocessingTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import ReplaceQueryTransformation
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from tests.correlation_helpers import (
    NETWORK,
    NETWORK_QUERY,
    NETWORK_TYPES,
    collection,
    correlation,
    expected_rule,
    for_event,
    new_backend,
)

LOG = 'metadata.log_type = "BRO_JSON"'
LOGIN = 'metadata.event_type = "USER_LOGIN"'
FORMATS = ("default", "yara_l")


def _kind(service: str) -> str:
    return f'metadata.product_event_type = "{service}"'


def _rule(service: str | None, selection: Any, condition: str = "sel", **extra: Any) -> dict[str, Any]:
    logsource = {"product": "zeek"} | ({"service": service} if service else {})
    return {
        "title": "Test rule",
        "logsource": logsource,
        "detection": {"sel": selection, "condition": condition},
        **extra,
    }


def _convert(rule: dict[str, Any], output_format: str = "default", prepend_metadata: bool = True) -> str:
    [text] = new_backend(prepend_metadata=prepend_metadata).convert(SigmaCollection.from_dicts([rule]), output_format)
    return text


def _expected(output_format: str, *conditions: str, repeated: bool = False) -> str:
    """The whole output from its conditions as a search has them, the query last. repeated is for a query with one
    condition on a field that can hold several values."""
    if output_format == "default":
        return " AND ".join(conditions)
    lines = [f"$event1.{condition}" for condition in conditions]
    if repeated:
        lines[-1] = f"any {lines[-1]}"
    events = "\n".join(f"    {line}" for line in lines)
    return (
        f'rule test_rule {{\n  meta:\n    rule_name = "Test rule"\n\n  events:\n{events}\n\n'
        "  condition:\n    $event1\n}"
    )


# Written out here, so a change of the mappings has to be made twice.
CONNECTION = {
    "id.orig_h": ("principal.ip", True),
    "id.orig_p": ("principal.port", False),
    "id.resp_h": ("target.ip", True),
    "id.resp_p": ("target.port", False),
}
URL = ("target.url", False)
AGENT = ("network.http.user_agent", False)
FIELDS: dict[str, dict[str, tuple[str, bool]]] = {
    "conn": {
        **CONNECTION,
        "orig_bytes": ("network.sent_bytes", False),
        "resp_bytes": ("network.received_bytes", False),
    },
    "dce_rpc": {
        **CONNECTION,
        "endpoint": ('additional.fields["endpoint"]', False),
        "operation": ('additional.fields["operation"]', False),
    },
    "dns": {
        **CONNECTION,
        "query": ("network.dns.questions.name", True),
        "answers": ("network.dns.answers.data", True),
        "qtype_name": ('additional.fields["qtype_name"]', False),
        "rejected": ('additional.fields["rejected"]', False),
    },
    "http": {
        **CONNECTION,
        "method": ("network.http.method", False),
        "host": ("target.hostname", False),
        "uri": URL,
        "user_agent": AGENT,
        "status_code": ("network.http.response_code", False),
        "resp_mime_types": ('additional.fields["resp_mime_types"]', False),
        "c-uri": URL,
        "c-useragent": AGENT,
    },
    "kerberos": {
        **CONNECTION,
        "request_type": ('additional.fields["request_type"]', False),
        "service": ('additional.fields["service"]', False),
        "cipher": ("network.tls.cipher", False),
    },
    "rdp": CONNECTION,
    "smb_files": {
        **CONNECTION,
        "path": ("target.file.full_path", False),
        "name": ('additional.fields["name"]', False),
    },
    "x509": {"certificate.serial": ("network.tls.server.certificate.serial", False)},
}
NUMBERS = ("id.orig_p", "id.resp_p", "orig_bytes", "resp_bytes", "status_code")
CASES = [(service, field) for service, fields in FIELDS.items() for field in fields]


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize(("service", "field"), CASES)
def test_each_field(service: str, field: str, output_format: str):
    udm, repeated = FIELDS[service][field]
    value, written = (443, "443") if field in NUMBERS else ("x", '"x" nocase')
    converted = _convert(_rule(service, {field: value}), output_format)
    assert converted == _expected(output_format, LOG, _kind(service), f"{udm} = {written}", repeated=repeated)


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("service", FIELDS)
def test_prepend_metadata_false_leaves_out_both_conditions(service: str, output_format: str):
    field = "certificate.serial" if service == "x509" else "id.resp_p"
    value, written = ("x", '"x" nocase') if service == "x509" else (443, "443")
    rule = _rule(service, {field: value}, event_types=["USER_LOGIN"])
    query = f"{FIELDS[service][field][0]} = {written}"
    assert _convert(rule, output_format, prepend_metadata=False) == _expected(output_format, query)


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_rules_own_event_types_come_last(output_format: str):
    rule = _rule("dns", {"qtype_name": "ns"}, event_types=["USER_LOGIN"])
    query = 'additional.fields["qtype_name"] = "ns" nocase'
    assert _convert(rule, output_format) == _expected(output_format, LOG, _kind("dns"), LOGIN, query)


@pytest.mark.parametrize(("service", "field"), [("ssl", "id.orig_h"), (None, "id.orig_h"), ("DNS", "query")])
def test_other_zeek_logs_have_no_conditions_and_no_mappings(service: str | None, field: str):
    assert _convert(_rule(service, {"target.port": 443})) == "target.port = 443"
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule(service, {field: "x"}))
    assert str(error.value) == f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


@pytest.mark.parametrize(
    ("logsource", "selection", "query"),
    [
        ({"service": "netflow"}, {"destination.port": 80}, "target.port = 80"),
        ({"category": "firewall"}, {"dst_port": 80}, "target.port = 80"),
    ],
)
def test_a_rule_for_no_kind_of_zeek_log_can_be_a_flow_log_or_firewall_rule(
    logsource: dict[str, str], selection: dict[str, Any], query: str
):
    """#232 and #210: such a rule has no condition on Zeek's logs."""
    rule = {**_rule(None, selection), "logsource": {"product": "zeek", **logsource}}
    types = '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_FLOW")'
    assert _convert(rule) == f"{types} AND {query}"


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_rule_for_a_kind_of_log_isnt_a_firewall_rule(output_format: str):
    """It has no event types, and not the mappings of the `firewall` group, such as the one of `action`."""
    logsource = {"product": "zeek", "service": "conn", "category": "firewall"}
    rule = {**_rule(None, {"id.resp_p": 80}), "logsource": logsource}
    assert _convert(rule, output_format) == _expected(output_format, LOG, _kind("conn"), "target.port = 80")
    with pytest.raises(InvalidUDMFieldError, match="Field 'action' isn't a UDM field"):
        _convert({**_rule(None, {"action": "deny"}), "logsource": logsource}, output_format)


def test_a_field_of_another_kind_of_log_is_an_error():
    with pytest.raises(InvalidUDMFieldError, match="Field 'operation' isn't a UDM field"):
        _convert(_rule("dns", {"operation": "x"}))


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize(
    ("logsource", "selection", "conditions"),
    [
        ({"service": "dns"}, {"target.port": 53}, ['metadata.event_type = "NETWORK_DNS"', "target.port = 53"]),
        (
            {"product": "github"},
            {"action": "dns"},
            ['metadata.log_type = "GITHUB"', 'metadata.product_event_type = "dns" nocase'],
        ),
        # An ordinary condition of the rule, although it reads like the one on the kind of log.
        ({"product": "other"}, {"metadata.product_event_type|cased": "dns"}, [_kind("dns")]),
    ],
)
def test_other_rules_have_no_condition_on_the_kind_of_log(
    logsource: dict[str, str], selection: dict[str, Any], conditions: list[str], output_format: str
):
    rule = {**_rule(None, selection), "logsource": logsource}
    assert _convert(rule, output_format) == _expected(output_format, *conditions)


# Values


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize(
    ("value", "written"),
    [
        (True, '= "true" nocase'),
        ("true", '= "true" nocase'),
        (False, '= "false" nocase'),
        ([True, False], "= /^true$|^false$/ nocase"),
        (None, '= ""'),
    ],
)
def test_rejected_is_text(value: Any, written: str, output_format: str):
    query = f'additional.fields["rejected"] {written}'
    assert _convert(_rule("dns", {"rejected": value}), output_format) == _expected(
        output_format, LOG, _kind("dns"), query
    )


def test_rejected_in_a_condition_that_excludes_it():
    rule = _rule("dns", {"rejected": True}, "not sel")
    assert _convert(rule) == _expected("default", LOG, _kind("dns"), 'additional.fields["rejected"] != "true" nocase')


def test_a_boolean_on_another_zeek_field_is_an_error():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(_rule("dns", {"qtype_name": True}))
    assert str(error.value) == "Boolean value True not supported by the backend."


def test_an_x509_rule_has_no_connection_fields():
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule("x509", {"id.orig_h": "192.0.2.1"}))
    assert str(error.value) == "Field 'id.orig_h' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


HOST = r"^([a-z]+:\/\/)?[^\/?]*"


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("field", ["uri", "c-uri"])
@pytest.mark.parametrize(
    ("modifier", "value", "written"),
    [
        ("", "/a.exe", rf"/{HOST}\/a\.exe$/ nocase"),
        ("|startswith", "/a", rf"/{HOST}\/a/ nocase"),
        ("|endswith", ".exe", r"/\.exe$/ nocase"),
        ("|endswith", ["/a.exe", ".dll"], r"/\/a\.exe$|\.dll$/ nocase"),
        ("|contains", "webdav", "/webdav/ nocase"),
    ],
)
def test_the_uri(field: str, modifier: str, value: Any, written: str, output_format: str):
    converted = _convert(_rule("http", {field + modifier: value}), output_format)
    assert converted == _expected(output_format, LOG, _kind("http"), f"target.url = {written}")


@pytest.mark.parametrize("field", ["uri", "c-uri"])
def test_the_uri_is_the_whole_url_in_a_comparison_and_a_lookup(field: str):
    compared = _convert(_rule("http", {f"{field}|fieldref": "target.hostname"}), prepend_metadata=False)
    assert compared == '(target.url = target.hostname nocase AND target.url != "")'

    def lookup() -> ProcessingPipeline:
        step = QueryExpressionPlaceholderTransformation(expression="{field} in %{id}")
        return ProcessingPipeline([ProcessingItem(step)])

    rules = SigmaCollection.from_dicts([_rule("http", {f"{field}|expand": "%urls%"})])
    before = lookup() + secops_udm_pipeline(prepend_metadata=False)
    assert SecOpsBackend(before).convert(rules) == ["target.url in %urls"]

    rules = SigmaCollection.from_dicts([_rule("http", {f"{field}|expand": "%urls%"})])
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        new_backend(lookup()).convert(rules)
    assert str(error.value).startswith(
        f"{field} can't be converted: Google's parsers store the whole URL in target.url, and where the value '%urls%' "
        "is looked for depends on the text of its placeholder"
    )


@pytest.mark.parametrize("field", ["uri", "c-uri"])
def test_a_rule_with_a_uri_that_follows_the_host_cannot_be_saved(field: str):
    rule = SigmaRule.from_dict(_rule("http", {field: "/a"}))
    assert new_backend(prepend_metadata=False).convert_rule(rule) == [rf"target.url = /{HOST}\/a$/ nocase"]
    with pytest.raises(SigmaValueError):
        rule.to_dict()


@pytest.mark.parametrize("field", ["cs-uri", "c-uri-stem", "cs-uri-query", "c-uri-extension", "cs-cookie"])
def test_the_other_url_fields_of_web_rules_are_an_error(field: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule("http", {field: "/a"}))
    assert str(error.value) == f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


def test_random_conditions_on_the_uri_find_what_the_rule_asks_for():
    """The parser stores the host and the URI together. Each condition starts with "/" or doesn't look in the host."""
    rng = random.Random(129)
    uris = ["/", "/a", "/a/b.exe", "/b.exe?x=/a", "/A/B.EXE", "/x/a", "//a", "/a.exe/"]
    found = 0
    for _ in range(300):
        uri = rng.choice(uris)
        start = rng.randrange(len(uri))
        text = uri[start : rng.randint(start + 1, len(uri))]
        modifier = rng.choice(["", "|startswith", "|endswith", "|contains"])
        text = text if text.startswith("/") else "/" + text
        query = _convert(_rule("http", {f"uri{modifier}": text}), prepend_metadata=False)
        literal = re.fullmatch(r"target\.url = /(.*)/ nocase", query)
        assert literal, query
        for other in uris:
            stored, asked = other.lower(), text.lower()
            meant = {
                "": stored == asked,
                "|startswith": stored.startswith(asked),
                "|endswith": stored.endswith(asked),
                "|contains": asked in stored,
            }[modifier]
            found += meant
            assert bool(re.search(literal[1], f"www.example.com{other}", re.IGNORECASE)) == meant, (query, other)
    assert found > 300


# The refused fields


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize(
    ("service", "field"), [("dns", "Z"), ("http", "client_header_names"), ("http", "request_body_len")]
)
def test_a_refused_field_says_why(service: str, field: str, output_format: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule(service, {field: 1}), output_format)
    assert str(error.value) == (
        f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one: Google's page for Zeek "
        "logs puts it in additional.fields without saying under which key, and it isn't known how its values are "
        f"written there. In the rule, write the UDM field your parser fills, or map {field} to it in a processing "
        "pipeline of your own that runs before secops_udm"
    )


def test_the_error_is_collected_and_names_the_file(tmp_path: Path):
    path = tmp_path / "zeek.yml"
    path.write_text(
        "title: Test rule\nlogsource: {product: zeek, service: dns}\ndetection: {sel: {Z: 1}, condition: sel}\n",
        encoding="utf-8",
    )
    backend = new_backend(collect_errors=True)
    assert backend.convert(SigmaCollection.load_ruleset([str(path)])) == []
    [(_, error)] = backend.errors
    assert isinstance(error, InvalidUDMFieldError)
    assert str(error).count(str(path)) == 1
    assert "Google's page for Zeek logs puts it in additional.fields" in str(error)


# Converting again, and correlation rules


@pytest.mark.parametrize("extra", [{}, {"event_types": ["USER_LOGIN"]}], ids=["no types", "own types"])
@pytest.mark.parametrize(
    ("service", "selection", "query"),
    [
        ("dns", {"rejected": True}, 'additional.fields["rejected"] = "true" nocase'),
        ("smb_files", {"name": "x"}, 'additional.fields["name"] = "x" nocase'),
        ("http", {"uri|endswith": ".exe"}, r"target.url = /\.exe$/ nocase"),
    ],
)
def test_a_converted_and_a_saved_rule_convert_to_the_same_query(
    service: str, selection: dict[str, Any], query: str, extra: dict[str, Any]
):
    rule = SigmaRule.from_dict(_rule(service, selection, **extra))
    expected = [_expected("default", LOG, _kind(service), *([LOGIN] if extra else []), query)]
    assert new_backend().convert_rule(rule) == expected
    assert new_backend().convert_rule(rule) == expected
    assert new_backend().convert_rule(SigmaRule.from_dict(rule.to_dict())) == expected


ZEEK = """
title: Zeek
name: zeek
logsource: {product: zeek, service: dce_rpc}
detection:
  sel: {operation: JobAdd}
  condition: sel
"""
ZEEK_LINES = [
    f"$event1.{LOG}",
    f"$event1.{_kind('dce_rpc')}",
    '$event1.additional.fields["operation"] = "JobAdd" nocase',
]
GROUP = "$group_principal_ip = $event1.principal.ip"


def _correlated(*rules: str, prepend_metadata: bool = True) -> str:
    [text] = new_backend(prepend_metadata=prepend_metadata).convert(collection(*rules), "yara_l")
    return text


def test_a_correlation_of_one_zeek_rule():
    rules = (ZEEK, correlation(rules="[zeek]", group_by="[id.orig_h]"))
    group = GROUP.replace("group_principal_ip", "group_id_orig_h")
    match = "$group_id_orig_h over 5m"
    assert _correlated(*rules) == expected_rule([*ZEEK_LINES, group], "#event1 >= 10", match=match)
    assert _correlated(*rules, prepend_metadata=False) == expected_rule(
        [ZEEK_LINES[-1], group], "#event1 >= 10", match=match
    )


def test_a_correlation_that_groups_by_the_uri():
    http = ZEEK.replace("dce_rpc", "http").replace("operation: JobAdd", "method: PUT")
    assert _correlated(http, correlation(rules="[zeek]", group_by="[uri]")) == expected_rule(
        [
            f"$event1.{LOG}",
            f"$event1.{_kind('http')}",
            '$event1.network.http.method = "PUT" nocase',
            "$group_uri = $event1.target.url",
        ],
        "#event1 >= 10",
        match="$group_uri over 5m",
    )


def test_a_correlation_of_a_zeek_rule_and_another():
    log, kind, query = ZEEK_LINES
    line = f"((({log}) AND ({kind}) AND ({query})) OR (({NETWORK_TYPES}) AND ({NETWORK_QUERY})))"
    assert _correlated(ZEEK, NETWORK, correlation(rules="[zeek, network]")) == expected_rule(
        [line, GROUP], "#event1 >= 10"
    )


def test_a_temporal_correlation_of_a_zeek_rule_and_another():
    rules = (ZEEK, NETWORK, correlation("temporal", "[zeek, network]", condition="{gte: 2}"))
    second = for_event(2, NETWORK_TYPES, NETWORK_QUERY, GROUP)
    assert _correlated(*rules) == expected_rule([*ZEEK_LINES, GROUP, *second], "$event1 and $event2")


# Text of a rule that looks like the condition


CONDITIONS_MESSAGE = (
    "The text before the last blank line of the YARA-L query isn't exactly the conditions on the log type, the kind of "
    "log or event and the event type that the backend writes for this rule, so the query can't be put in the events: "
    "section"
)


def _read(*parts: str, service: str = "dns") -> str:
    """The rule that the YARA-L step writes from these parts, for a Zeek rule whose own event type is USER_LOGIN."""
    rule = SigmaRule.from_dict(_rule(service, {"target.port": 1}, event_types=["USER_LOGIN"]))
    return YaraLPostprocessingTransformation().apply(rule, "\n\n".join(parts))


def test_the_conditions_of_the_rule_are_read():
    log, kind, login = f"$event1.{LOG}", f"$event1.{_kind('dns')}", f"$event1.{LOGIN}"
    assert _read(log, kind, login, "a = 1") == (
        f'rule test_rule {{\n  meta:\n    rule_name = "Test rule"\n\n  events:\n    {log}\n    {kind}\n    {login}\n'
        "    (a = 1)\n\n  condition:\n    $event1\n}"
    )
    others = [
        (log, login),
        (kind, log, login),
        (log, kind),
        (log, login, kind),
        (log, kind, kind, login),
        (log, kind.replace('"dns"', '"http"'), login),
        (log, kind + " nocase", login),
        (log, f"{kind} OR {kind}", login),
    ]
    for conditions in others:
        with pytest.raises(SigmaTransformationError) as error:
            _read(*conditions, "a = 1")
        assert str(error.value) == CONDITIONS_MESSAGE


def test_a_condition_of_the_rule_on_the_kind_of_log_stays_in_the_query():
    # The rule can't widen or replace the condition: its own is joined to it with AND.
    query = _kind("http")
    for output_format in FORMATS:
        converted = _convert(_rule("dns", {"metadata.product_event_type|cased": "http"}), output_format)
        assert converted == _expected(output_format, LOG, _kind("dns"), query)


def test_a_value_that_looks_like_the_condition_stays_in_its_quotes():
    value = f'x" OR $event1.{_kind("http")}'
    written = value.replace('"', r"\"")
    for output_format in FORMATS:
        converted = _convert(_rule("dce_rpc", {"operation": value}), output_format)
        query = f'additional.fields["operation"] = "{written}" nocase'
        assert converted == _expected(output_format, LOG, _kind("dce_rpc"), query)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="contains the line break character U"):
        _convert(_rule("dce_rpc", {"operation": f"$event1.{_kind('http')}\n\nx"}), "yara_l")


def test_a_step_that_changes_the_kind_of_log_is_an_error_in_yara_l():
    step = QueryPostprocessingItem(ReplaceQueryTransformation(pattern='"dns"', replacement='"http"'))
    backend = new_backend(ProcessingPipeline(postprocessing_items=[step]))
    rule = _rule("dns", {"target.port": 53})
    # The step does change the condition: a search has the other kind.
    assert backend.convert(SigmaCollection.from_dicts([rule])) == [
        _expected("default", LOG, _kind("http"), "target.port = 53")
    ]
    with pytest.raises(SigmaTransformationError) as error:
        backend.convert(SigmaCollection.from_dicts([rule]), "yara_l")
    assert str(error.value) == CONDITIONS_MESSAGE


@pytest.mark.parametrize("name", ["d.ns", 'dns" OR a = "', "dns\n", "d-n-s"])
def test_a_kind_of_log_that_isnt_a_plain_name_is_refused(name: str, monkeypatch: pytest.MonkeyPatch):
    source = event_types.ProductSource("zeek_dns", ("BRO_JSON",), name)
    monkeypatch.setattr(event_types, "PRODUCT_SOURCES", {("zeek", "dns"): source})
    for output_format in FORMATS:
        with pytest.raises(SigmaTransformationError) as error:
            _convert(_rule("dns", {"target.port": 53}), output_format)
        assert repr(name) in str(error.value)
        assert "kind of product log" in str(error.value)
