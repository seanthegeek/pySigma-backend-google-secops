"""Conditions on enum fields: fields whose type in udm_field_schema.json is a fixed list of names.

SecOps rejects a regular expression on an enum field in UDM search and YARA-L (#79), and nocase too (#33). So the
backend matches the rule's value against the field's names and writes the names it matches as = comparisons: one
name as field = "NAME", several as (field = "A" OR field = "B"), and negated as field != "A" AND field != "B". A
plain value matches a name ignoring case, for ASCII text only (#77); a value that matches no name, and a value type
other than strings, regular expressions, null and exists, is rejected. The one exception is a boolean on
network.direction (Sysmon's Initiated), which the pipeline turns into a name before the backend sees it (#89).

Every expected query below is compared whole, in both output formats and under four conditions.
"""

import copy
import re

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.transformations import ConvertEnumValueTransformation
from sigma.policy import SigmaPolicy
from sigma.policy.profiles import TrustedPolicy
from sigma.types import SigmaString
from tests.query_oracle import query_line

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
CONDITIONS = ["sel", "not sel", "other and sel", "other or not sel"]

RULE = """
title: t
status: test
logsource:
    category: network_connection
    product: windows
detection:
    sel:
        {sel}
    other:
        User: alice
    condition: {condition}
"""

YARA_L = (
    'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
    '    $event1.metadata.event_type = "NETWORK_CONNECTION"\n    {query}'
    "\n\n  condition:\n    $event1\n}}"
)

PROTOCOL = "network.ip_protocol"
DIRECTION = "network.direction"
# In front of a condition that is about every value of a field that can hold several (#75), and of one that some value
# has to meet (#179): "all" and "any" in YARA-L, and "all" and nothing in the default format (#199).
ALL, ANY = "<all>", "<any>"
USER = 'principal.user.userid = "alice" nocase'


def _convert(sel: str, condition: str, output_format: str) -> str:
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    queries = SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert len(queries) == 1
    return queries[0]


def _with_prefix(text: str, output_format: str) -> str:
    """Write the yara_l event variable in front of every field name of a default-format query."""
    if output_format == "default":
        return text
    return re.sub(r"\b(network\.ip_protocol|network\.direction|principal\.\w+(?:\.\w+)*)\b", r"$event1.\1", text)


def _expected(query: str, output_format: str) -> str:
    for mark, word in ((ALL, "all "), (ANY, "any ")):
        query = query.replace(mark, "" if output_format == "default" and mark == ANY else word)
    query = _with_prefix(query, output_format)
    if output_format == "default":
        return f'metadata.event_type = "NETWORK_CONNECTION" AND {query_line(query)}'
    return YARA_L.format(query=query_line(query))


def _one_of(field: str, *names: str) -> tuple[str, str]:
    """The positive and the negated text the backend writes for a value that matches these names."""
    if len(names) == 1:
        return f'{field} = "{names[0]}"', f'{field} != "{names[0]}"'
    positive = "(" + " OR ".join(f'{field} = "{name}"' for name in names) + ")"
    negated = " AND ".join(f'{field} != "{name}"' for name in names)
    return positive, negated


def _under(condition: str, positive: str, negated: str) -> str:
    """The query for a condition, given the text written for sel and for not sel."""
    return {
        "sel": positive,
        "not sel": negated,
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": f"{USER} OR ({negated})",
    }[condition]


ALL_PROTOCOLS = (
    "UNKNOWN_IP_PROTOCOL",
    "EIGRP",
    "ESP",
    "ETHERIP",
    "GRE",
    "ICMP",
    "ICMP6",
    "IGMP",
    "IP6IN4",
    "PIM",
    "SCTP",
    "TCP",
    "UDP",
    "VRRP",
)

SET = (f'{PROTOCOL} != "UNKNOWN_IP_PROTOCOL"', f'{PROTOCOL} = "UNKNOWN_IP_PROTOCOL"')

# The sel section, and the text written for sel and for not sel.
WRITTEN: dict[str, tuple[str, tuple[str, str]]] = {
    # A plain value matches the name that equals it ignoring case (#77).
    "plain lower case": ("Protocol: tcp", _one_of(PROTOCOL, "TCP")),
    "plain upper case": ("Protocol: TCP", _one_of(PROTOCOL, "TCP")),
    "cased exact name": ("Protocol|cased: TCP", _one_of(PROTOCOL, "TCP")),
    # The same letter in the three positions gives three different sets of names.
    "startswith": ("Protocol|startswith: p", _one_of(PROTOCOL, "PIM")),
    "endswith": (
        "Protocol|endswith: p",
        _one_of(PROTOCOL, "EIGRP", "ESP", "ETHERIP", "ICMP", "IGMP", "SCTP", "TCP", "UDP", "VRRP"),
    ),
    "contains": ("Protocol|contains: p", _one_of(PROTOCOL, *(name for name in ALL_PROTOCOLS if name != "GRE"))),
    "single-character wildcard": ("Protocol: 'icmp?'", _one_of(PROTOCOL, "ICMP6")),
    "cased wildcard": ("Protocol|cased|startswith: IC", _one_of(PROTOCOL, "ICMP", "ICMP6")),
    # A |re pattern that matches every name is accepted (decision D3). The backend never writes "" on an enum field: it
    # treats an unset enum field as holding its first name (only network.ip_protocol was checked on a tenant, #55),
    # so a pattern that matches the empty string matches the first name too, in the schema's order and only once.
    "re matching everything": ("Protocol|re: '.*'", _one_of(PROTOCOL, *ALL_PROTOCOLS)),
    # "*" alone means that the field is set (#187). A wildcard value that needs a character matches every name.
    "star": ("Protocol: '*'", SET),
    "contains empty string": ("Protocol|contains: ''", SET),
    "cased star": ("Protocol|cased: '*'", SET),
    "wildcard matching every name": ("Protocol: '?*'", _one_of(PROTOCOL, *ALL_PROTOCOLS)),
    # A pattern that matches only the empty string writes the first name alone.
    "re matching only the empty string": ("Protocol|re: '^$'", _one_of(PROTOCOL, "UNKNOWN_IP_PROTOCOL")),
    # The first name comes first, in the schema's order, though the pattern names TCP first.
    "re matching a name or the empty string": (
        "Protocol|re: '^(TCP)?$'",
        _one_of(PROTOCOL, "UNKNOWN_IP_PROTOCOL", "TCP"),
    ),
    "re matching the empty string on another enum field": (
        "Initiated|re: '^(OUT)?$'",
        _one_of(DIRECTION, "UNKNOWN_DIRECTION"),
    ),
    # |re is an unanchored search, case-sensitive unless the rule gives the i flag.
    "re unanchored": ("Protocol|re: 'IP'", _one_of(PROTOCOL, "UNKNOWN_IP_PROTOCOL", "ETHERIP", "IP6IN4")),
    "re anchored": ("Protocol|re: '^IP'", _one_of(PROTOCOL, "IP6IN4")),
    "re i flag": ("Protocol|re|i: 'tcp'", _one_of(PROTOCOL, "TCP")),
    # |re|i follows RE2's Unicode case folding, unlike plain values and wildcards: the long s (U+017F) matches S.
    "re i flag with a long s": ("Protocol|re|i: '\u017f'", _one_of(PROTOCOL, "ESP", "SCTP")),
    "re inline i flag": ("Protocol|re: '(?i)^tcp$'", _one_of(PROTOCOL, "TCP")),
    "re m and s flags": ("Protocol|re|m|s: '^U.P$'", _one_of(PROTOCOL, "UDP")),
    # A list gives one condition per value, joined with OR (De Morgan when negated).
    "list": ("Protocol: [tcp, udp]", _one_of(PROTOCOL, "TCP", "UDP")),
    # |windash expands a value with a dash into several; a value without one expands into itself.
    "windash": ("Protocol|windash: tcp", _one_of(PROTOCOL, "TCP")),
    # Initiated is mapped to network.direction, and the pipeline turns true into OUTBOUND and false into INBOUND,
    # written as a YAML boolean or as a string in any case (#89).
    "Initiated true": ("Initiated: true", _one_of(DIRECTION, "OUTBOUND")),
    "Initiated false": ("Initiated: false", _one_of(DIRECTION, "INBOUND")),
    "Initiated both booleans": ("Initiated: [true, false]", _one_of(DIRECTION, "OUTBOUND", "INBOUND")),
    "Initiated boolean and string": ("Initiated: [true, 'true']", _one_of(DIRECTION, "OUTBOUND", "OUTBOUND")),
    "Initiated neq": (
        "Initiated|neq: true",
        (f'{DIRECTION} != "OUTBOUND"', f'{DIRECTION} = "OUTBOUND"'),
    ),
    "boolean on the raw direction field": ("network.direction: false", _one_of(DIRECTION, "INBOUND")),
    "Initiated string": ("Initiated: 'true'", _one_of(DIRECTION, "OUTBOUND")),
    "Initiated capitalized string": ("Initiated: 'True'", _one_of(DIRECTION, "OUTBOUND")),
    "Initiated upper case string": ("Initiated: 'FALSE'", _one_of(DIRECTION, "INBOUND")),
    "Initiated cased string": ("Initiated|cased: 'true'", _one_of(DIRECTION, "OUTBOUND")),
    "Initiated re": ("Initiated|re: 'true'", _one_of(DIRECTION, "OUTBOUND")),
    # A |windash expansion isn't looked up; the backend matches its value with the names.
    "Initiated windash": ("Initiated|windash: Outbound", _one_of(DIRECTION, "OUTBOUND")),
    "Initiated lower case name": ("Initiated: outbound", _one_of(DIRECTION, "OUTBOUND")),
    # A UDM field name used directly, not through the pipeline's Sigma field mappings.
    "raw UDM field": ("network.ip_protocol: udp", _one_of(PROTOCOL, "UDP")),
    # An enum field whose enum type has a different name (security_result.product_severity), which the old
    # name-based nocase check missed (#33).
    "enum named differently from its field": (
        "principal.security_result.severity: high",
        (f'{ANY}principal.security_result.severity = "HIGH"', f'{ALL}principal.security_result.severity != "HIGH"'),
    ),
    # The one enum name with a space, written through the quoted-string writer.
    "name with a space": ("principal.platform: 'google cloud'", _one_of("principal.platform", "Google Cloud")),
    # Null, an empty string and exists compare with the field's first name: the backend treats an unset enum field
    # as holding its first name. Only network.ip_protocol was checked on a tenant, where network.ip_protocol = ""
    # doesn't compile (#55).
    "null": ("Protocol: null", _one_of(PROTOCOL, "UNKNOWN_IP_PROTOCOL")),
    "empty string": ("Protocol: ''", _one_of(PROTOCOL, "UNKNOWN_IP_PROTOCOL")),
    "cased empty string": ("Protocol|cased: ''", _one_of(PROTOCOL, "UNKNOWN_IP_PROTOCOL")),
    "exists true": (
        "Protocol|exists: true",
        SET,
    ),
    "exists false": ("Protocol|exists: false", _one_of(PROTOCOL, "UNKNOWN_IP_PROTOCOL")),
    "null on another enum field": ("Initiated: null", _one_of(DIRECTION, "UNKNOWN_DIRECTION")),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", WRITTEN)
def test_enum_value_is_written_as_names(row: str, condition: str, output_format: str) -> None:
    sel, (positive, negated) = WRITTEN[row]
    assert _convert(sel, condition, output_format) == _expected(_under(condition, positive, negated), output_format)


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
def test_list_with_a_wildcard_value_groups_its_names(condition: str, output_format: str) -> None:
    # The wildcard value's names keep their own parentheses inside the list's OR.
    positive = (
        f'({PROTOCOL} = "TCP" OR ({PROTOCOL} = "ICMP" OR {PROTOCOL} = "ICMP6" OR {PROTOCOL} = "IGMP" OR '
        f'{PROTOCOL} = "IP6IN4"))'
    )
    negated = (
        f'{PROTOCOL} != "TCP" AND {PROTOCOL} != "ICMP" AND {PROTOCOL} != "ICMP6" AND {PROTOCOL} != "IGMP" AND '
        f'{PROTOCOL} != "IP6IN4"'
    )
    query = _under(condition, positive, negated)
    assert _convert("Protocol: [tcp, 'i*']", condition, output_format) == _expected(query, output_format)


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
def test_all_modifier_joins_the_values_with_and(condition: str, output_format: str) -> None:
    positive = f'({PROTOCOL} = "ICMP" OR {PROTOCOL} = "ICMP6") AND {PROTOCOL} = "ICMP6"'
    expected = {
        "sel": positive,
        "not sel": f'({PROTOCOL} != "ICMP" AND {PROTOCOL} != "ICMP6") OR ({PROTOCOL} != "ICMP6")',
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": (
            f'{USER} OR (({PROTOCOL} != "ICMP" AND {PROTOCOL} != "ICMP6") OR ({PROTOCOL} != "ICMP6"))'
        ),
    }[condition]
    assert _convert("Protocol|all: ['icmp*', '*6']", condition, output_format) == _expected(expected, output_format)


def test_a_plain_string_is_looked_up_ignoring_case() -> None:
    # The backend also ignores case when it matches names, so only the pipeline's own result shows the lookup.
    result = ConvertEnumValueTransformation().apply_value(DIRECTION, SigmaString("oUTBOUND"))
    assert isinstance(result, SigmaString)
    assert result.to_plain() == "OUTBOUND"


def test_yara_l_query_for_several_names_in_full() -> None:
    # One case written out without the helpers above.
    assert _convert("Protocol|re: '^IP|^PIM'", "other or not sel", "yara_l") == (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "NETWORK_CONNECTION"\n'
        '    ($event1.principal.user.userid = "alice" nocase OR '
        '($event1.network.ip_protocol != "IP6IN4" AND $event1.network.ip_protocol != "PIM"))'
        "\n\n  condition:\n    $event1\n}"
    )


def _no_match(described: str, field: str = PROTOCOL) -> str:
    return (
        f"{described} matches none of the names of the enum field {field!r}, so it can't be written in a SecOps query"
    )


def _non_ascii(described: str) -> str:
    return (
        f"{described} has a character outside ASCII, so it matches none of the names of the enum field "
        f"{PROTOCOL!r} (a value is compared with the names ignoring case only for ASCII text)"
    )


def _rejected_type(described: str, field: str = PROTOCOL) -> str:
    return (
        f"{described} can't be used on the enum field {field!r}: the SecOps backend writes only strings, "
        "regular expressions, null and exists on a field that takes one of a fixed list of names"
    )


# The sel section, and the whole error message.
REJECTED: dict[str, tuple[str, str]] = {
    "not a name": ("Protocol: tcpx", _no_match("Value 'tcpx'")),
    # |cased needs the exact name.
    "cased lower case": ("Protocol|cased: tcp", _no_match("Value 'tcp' (case-sensitive)")),
    # Without the i flag a regular expression is case-sensitive.
    "re without i flag": ("Protocol|re: 'tcp'", _no_match("Regular expression 'tcp'")),
    # A pattern Python's re would take exponential time on: RE2 finds no match at once.
    "re that backtracks in Python": ("Protocol|re: '([A-Z_]+)+!'", _no_match("Regular expression '([A-Z_]+)+!'")),
    # The Kelvin sign (U+212A) lower-cases to "k" and the long s (U+017F) case-folds to "s", but ASCII-only
    # matching rejects both.
    "Kelvin sign": ("Protocol: 'UN\u212anown_ip_protocol'", _non_ascii("Value 'UN\u212anown_ip_protocol'")),
    "long s": ("Protocol: '\u017fctp'", _non_ascii("Value '\u017fctp'")),
    # RE2's case-insensitive matching would match the long s with S; the ASCII check comes first.
    "long s wildcard": ("Protocol|startswith: '\u017f'", _non_ascii("Value '\u017f*'")),
    # A lone surrogate can't be encoded as UTF-8 for RE2, which would raise UnicodeEncodeError. Without |cased
    # the ASCII check rejects it first, so only a cased wildcard reaches the engine.
    "lone surrogate in a cased wildcard": (
        'Protocol|cased|contains: "\\uD800"',
        f"Value '*\\ud800*' on the enum field {PROTOCOL!r} contains a character that can't be encoded as UTF-8 "
        "(a lone surrogate, '\\ud800'), so it can't be matched against the field's names",
    ),
    # One bad value in a list rejects the rule, and the message names that value.
    "list with one bad value": ("Protocol: [tcp, nope, udp]", _no_match("Value 'nope'")),
    # Each value a |windash expansion gives goes through the same matching.
    "windash with a dash": ("Protocol|windash: '-tcp'", _no_match("Value '-tcp'")),
    # Every value type other than strings, regular expressions, null and exists (decision D2).
    "number": ("Protocol: 6", _rejected_type("A SigmaNumber value")),
    "comparison": ("Protocol|gt: 5", _rejected_type("A SigmaCompareExpression value")),
    "cidr": ("Protocol|cidr: 10.0.0.0/8", _rejected_type("A SigmaCIDRExpression value")),
    "boolean": ("Protocol: true", _rejected_type("A SigmaBool value")),
    # On network.direction, |cased needs the exact text, and a wildcard matches names only, not "true".
    "cased upper case Initiated": (
        "Initiated|cased: 'TRUE'",
        _no_match("Value 'TRUE' (case-sensitive)", DIRECTION),
    ),
    "wildcard Initiated": ("Initiated: 'tru*'", _no_match("Value 'tru*'", DIRECTION)),
    # A |windash expansion isn't looked up, and "true" is none of the field's names.
    "windash Initiated": ("Initiated|windash: 'true'", _no_match("Value 'true'", DIRECTION)),
    "Initiated comparison": ("Initiated|gt: 5", _rejected_type("A SigmaCompareExpression value", DIRECTION)),
    "Initiated cidr": ("Initiated|cidr: 10.0.0.0/8", _rejected_type("A SigmaCIDRExpression value", DIRECTION)),
    "Initiated field reference": (
        "Initiated|fieldref: User",
        _rejected_type("A field reference (|fieldref)", DIRECTION),
    ),
    "field reference": ("Protocol|fieldref: User", _rejected_type("A field reference (|fieldref)")),
    "timestamp part": ("Protocol|hour: 3", "The SecOps backend doesn't support the timestamp modifier |hour"),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", REJECTED)
def test_enum_value_is_rejected_with_a_clean_error(row: str, condition: str, output_format: str) -> None:
    sel, message = REJECTED[row]
    # The message names the UDM field without the yara_l "$event1." prefix, so both formats give the same text.
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="^" + re.escape(message) + "$"):
        _convert(sel, condition, output_format)


@FORMATS
def test_regex_re2_cannot_compile_is_rejected_with_a_clean_error(output_format: str) -> None:
    # pySigma checks a rule's regular expressions with RE2 by default, which rejects a lookahead. TrustedPolicy
    # checks them with Python's re instead, which accepts it, so the pattern reaches the backend. The backend's
    # own RE2 engine then rejects it: a Python re engine would have matched it against TCP.
    rule = SigmaCollection.from_yaml(RULE.format(sel="Protocol|re: '(?=T)TCP'", condition="sel"), policy=TrustedPolicy)
    message = (
        f"Regular expression '(?=T)TCP' on the enum field {PROTOCOL!r} can't be compiled by the RE2 engine, which the "
        "SecOps backend uses to match it against the field's names: invalid perl operator: (?="
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="^" + re.escape(message) + "$"):
        SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)


@pytest.mark.parametrize(
    ("sel", "policy"),
    [
        ("Protocol: tcpx", None),
        ("Protocol: [tcp, nope]", None),
        ("Protocol: 6", None),
        ('Protocol|cased|contains: "\\uD800"', None),
        ("Protocol|re: '(?=T)TCP'", TrustedPolicy),
    ],
)
def test_rejection_names_the_rule_file(tmp_path, sel: str, policy: SigmaPolicy | None) -> None:
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition="sel"), source=source, policy=policy)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule)
    assert error.value.source == source
    assert str(error.value).endswith(f" in {tmp_path / 'rule.yml'}")


def test_enum_without_names_is_rejected() -> None:
    # Every enum in the bundled schema has names, but the schema is a class attribute an operator can replace.
    # With no names there is no first name to stand for an unset field, so even null is rejected.
    schema = copy.deepcopy(SecOpsBackend.udm_schema)
    schema["Enums"]["network.ip_protocol"] = []

    class Backend(SecOpsBackend):
        udm_schema = schema

    rule = SigmaCollection.from_yaml(RULE.format(sel="Protocol: null", condition="sel"))
    message = f"The enum field {PROTOCOL!r} has no names in the UDM schema, so no condition on it can be written"
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="^" + re.escape(message) + "$"):
        Backend(secops_udm_pipeline()).convert(rule)


@FORMATS
def test_uncased_wildcard_skips_names_that_arent_ascii(output_format: str) -> None:
    # Every name in the bundled schema is ASCII, but the rule that case is ignored only for ASCII text holds on the
    # names' side too: RE2's case-insensitive matching would let ki* match a name spelled with the Kelvin sign.
    schema = copy.deepcopy(SecOpsBackend.udm_schema)
    schema["Enums"]["network.ip_protocol"] = ["UNKNOWN_IP_PROTOCOL", "\u212aILO", "KILO"]

    class Backend(SecOpsBackend):
        udm_schema = schema

    def convert(sel: str) -> str:
        rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition="sel"))
        return Backend(secops_udm_pipeline()).convert(rule, output_format)[0]

    assert convert("Protocol|startswith: ki") == _expected(f'{PROTOCOL} = "KILO"', output_format)
    # With |cased the name must match exactly, so the Kelvin-sign name can still be chosen.
    assert convert("Protocol|cased|startswith: '\u212a'") == _expected(f'{PROTOCOL} = "\u212aILO"', output_format)
