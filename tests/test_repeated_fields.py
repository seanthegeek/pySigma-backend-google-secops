"""Conditions on fields that can hold several values in one event (#75, #179, #199).

A UDM field is one when Google's UDM field list marks it, or any part of its name, "repeated": target.ip, and
network.dns.questions.name, because an event can have several questions. In a YARA-L rule, one value of such a field has
to meet every condition on it, and $event1.target.ip != "A" also finds an event that has A and another address. In Sigma
a condition holds when some value meets it, and "not" means that none does. So the backend writes "any" in front of the
field name, which looks at the whole list, and for a negated condition "all"
(https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields). null has "all" without "not", because it means
that no value is set. A UDM search tests each condition by itself, on one value at a time, so there the default format
writes "all" too, but not "any" (#199). tests/test_search_exclusions.py has more searches, with the grouped aliases.

The expected text is written out here, and the queries are also compared with the rules' meaning on events that hold
lists (tests/query_oracle.py), for the rules below and for random ones (tests/random_rules.py).
"""

import copy
import itertools
import re
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.device_paths import DevicePath
from sigma.pipelines.secops.registry import RegistryPath
from sigma.pipelines.secops.transformations import _ExistsFromStar
from sigma.pipelines.secops.web import UrlPattern
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaRegularExpression,
    SigmaString,
    SigmaTimestampPart,
)
from tests.correlation_helpers import collection, correlation, expected_rule, new_backend
from tests.pysigma_versions import encoded_strings, value_types
from tests.query_oracle import Event, Scalar, UnsupportedQuery, compile_query, disagreements, query_line, sigma_matches
from tests.random_rules import ALIASES, compare_many
from tests.repeated_fields import REPEATED as REPEATED_FIELDS
from tests.repeated_fields import search_text
from tests.yara_l_checker import rule_problems

RULE = """
title: Repeated
logsource:
    product: nosuchproduct
detection:
    sel:
        {sel}
    other:
        principal.hostname: h
    condition: {condition}
"""
OTHER = '$event1.principal.hostname = "h" nocase'


def _convert(sel: str, condition: str = "sel", output_format: str = "yara_l") -> str:
    rules = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(rules, output_format)
    return query


def _rule_text(line: str) -> str:
    return (
        'rule sigma_repeated {\n  meta:\n    rule_name = "Repeated"\n\n  events:\n'
        f"    {query_line(line)}\n\n  condition:\n    $event1\n}}"
    )


# One text for each kind of field that can hold several values, and one that holds a single value.
REPEATED = "target.ip"
IN_A_REPEATED_MESSAGE = "network.dns.questions.name"
BOTH = "intermediary.ip"
ONE_VALUE = "principal.artifact.ip"

# For each shape: the sel section, and the text for sel and for not sel. {f} is the field. {a} is "all " and {y} "any "
# where the field can hold several values, and nothing where it holds one.
TEXT_SHAPES: dict[str, tuple[str, str, str]] = {
    "string": ("{f}: abc", '{y}{f} = "abc" nocase', '{a}{f} != "abc" nocase'),
    "cased": ("{f}|cased: Abc", '{y}{f} = "Abc"', '{a}{f} != "Abc"'),
    "wildcard": ("{f}|contains: abc", "{y}{f} = /abc/ nocase", "{a}{f} != /abc/ nocase"),
    "only a wildcard": ("{f}: '*'", '{y}{f} != ""', '{a}{f} = ""'),
    "re": ("{f}|re: 'a.c'", "{y}{f} = /a.c/", "{a}{f} != /a.c/"),
    "number": ("{f}: 5", '{y}{f} = "5" nocase', '{a}{f} != "5" nocase'),
    "neq": ("{f}|neq: abc", '{a}{f} != "abc" nocase', '{y}{f} = "abc" nocase'),
    "cidr": (
        "{f}|cidr: 10.0.0.0/8",
        'net.ip_in_range_cidr({y}{f}, "10.0.0.0/8")',
        '(NOT net.ip_in_range_cidr({y}{f}, "10.0.0.0/8"))',
    ),
    "null": ("{f}: null", '{a}{f} = ""', '{y}{f} != ""'),
    "empty string": ("{f}: ''", '{a}{f} = "" nocase', '{y}{f} != "" nocase'),
    "cased empty string": ("{f}|cased: ''", '{a}{f} = ""', '{y}{f} != ""'),
    "exists": ("{f}|exists: true", '{y}{f} != ""', '{a}{f} = ""'),
    "not exists": ("{f}|exists: false", '{a}{f} = ""', '{y}{f} != ""'),
    "list": ("{f}: [a, 'b*']", "{y}{f} = /^a$|^b/ nocase", "({a}{f} != /^a$/ nocase AND {a}{f} != /^b/ nocase)"),
    "cased list": ("{f}|cased: [a, b]", "{y}{f} = /^a$|^b$/", "({a}{f} != /^a$/ AND {a}{f} != /^b$/)"),
    "re list": ("{f}|re: [a, b]", "({y}{f} = /a/ OR {y}{f} = /b/)", "{a}{f} != /a/ AND {a}{f} != /b/"),
    "list with null": (
        "{f}: [a, null]",
        '({y}{f} = "a" nocase OR {a}{f} = "")',
        '{a}{f} != "a" nocase AND {y}{f} != ""',
    ),
    "all": (
        "{f}|contains|all: [a, b]",
        "{y}{f} = /a/ nocase AND {y}{f} = /b/ nocase",
        "({a}{f} != /a/ nocase) OR ({a}{f} != /b/ nocase)",
    ),
    "windash": (
        "{f}|windash: '-a'",
        " OR ".join('{y}{f} = "' + dash + 'a" nocase' for dash in "-/\u2013\u2014\u2015"),
        " AND ".join('{a}{f} != "' + dash + 'a" nocase' for dash in "-/\u2013\u2014\u2015"),
    ),
}


def _text(template: str, field: str) -> str:
    several = field != ONE_VALUE
    return template.format(f=f"$event1.{field}", a="all " if several else "", y="any " if several else "")


@pytest.mark.parametrize("field", [REPEATED, IN_A_REPEATED_MESSAGE, BOTH, ONE_VALUE])
@pytest.mark.parametrize("shape", TEXT_SHAPES)
def test_a_text_field(shape: str, field: str):
    sel, positive, negated = TEXT_SHAPES[shape]
    sel = sel.format(f=field)
    for condition, text in (("sel", positive), ("not sel", negated), ("not not sel", positive)):
        converted = _convert(sel, condition)
        assert converted == _rule_text(_text(text, field))
        assert rule_problems(converted) == []


@pytest.mark.parametrize("shape", TEXT_SHAPES)
@pytest.mark.parametrize("field", [REPEATED, IN_A_REPEATED_MESSAGE, BOTH, ONE_VALUE])
def test_a_text_field_in_a_search_has_all_and_never_any(field: str, shape: str):
    sel, positive, negated = TEXT_SHAPES[shape]
    if shape == "cidr" and field != ONE_VALUE:
        negated = r"{a}{f} != /^10\./"
    for condition, text in (("sel", positive), ("not sel", negated), ("not not sel", positive)):
        expected = text.format(f=field, a="all " if field != ONE_VALUE else "", y="")
        assert _convert(sel.format(f=field), condition, "default") == expected


@pytest.mark.parametrize("field", [REPEATED, ONE_VALUE])
def test_a_list_with_an_empty_string(field: str):
    # "Not set" is about every value and "a" about any, so on a field that can hold several values each is written by
    # itself. On a field that holds one value, the list stays one regular expression.
    sel = f"{field}: ['', a]"
    f = f"$event1.{field}"
    if field == REPEATED:
        assert _convert(sel) == _rule_text(f'(all {f} = "" nocase OR any {f} = "a" nocase)')
        assert _convert(sel, "not sel") == _rule_text(f'any {f} != "" nocase AND all {f} != "a" nocase')
        assert _convert(sel, "sel", "default") == f'(all {field} = "" nocase OR {field} = "a" nocase)'
        assert _convert(sel, "not sel", "default") == f'{field} != "" nocase AND all {field} != "a" nocase'
    else:
        assert _convert(sel) == _rule_text(f"{f} = /^$|^a$/ nocase")
        assert _convert(sel, "not sel") == _rule_text(f"({f} != /^$/ nocase AND {f} != /^a$/ nocase)")
        assert _convert(sel, "sel", "default") == f"{field} = /^$|^a$/ nocase"
        assert _convert(sel, "not sel", "default") == f"({field} != /^$/ nocase AND {field} != /^a$/ nocase)"


ENUM, ONE_ENUM = "security_result.action", "network.ip_protocol"
NUMBER, ONE_NUMBER = "network.dns.questions.type", "network.dns.id"  # both uint32
BOOL, ONE_BOOL = "security_result.verdict_info.pwn", "network.is_proxy"


@pytest.mark.parametrize(
    ("sel", "positive", "negated"),
    [
        (f"{ENUM}: block", 'any $event1.{f} = "BLOCK"', 'all $event1.{f} != "BLOCK"'),
        (
            f"{ENUM}: allow*",
            '(any $event1.{f} = "ALLOW" OR any $event1.{f} = "ALLOW_WITH_MODIFICATION")',
            'all $event1.{f} != "ALLOW" AND all $event1.{f} != "ALLOW_WITH_MODIFICATION"',
        ),
        # The first name in the rule is a value like any other, although an enum field that isn't set reads as it too.
        (f"{ENUM}: UNKNOWN_ACTION", 'any $event1.{f} = "UNKNOWN_ACTION"', 'all $event1.{f} != "UNKNOWN_ACTION"'),
        (f"{ENUM}: null", 'all $event1.{f} = "UNKNOWN_ACTION"', 'any $event1.{f} != "UNKNOWN_ACTION"'),
        (f"{ENUM}: ''", 'all $event1.{f} = "UNKNOWN_ACTION"', 'any $event1.{f} != "UNKNOWN_ACTION"'),
        (f"{ENUM}|exists: true", 'any $event1.{f} != "UNKNOWN_ACTION"', 'all $event1.{f} = "UNKNOWN_ACTION"'),
        (f"{ENUM}|exists: false", 'all $event1.{f} = "UNKNOWN_ACTION"', 'any $event1.{f} != "UNKNOWN_ACTION"'),
        (
            f"{ENUM}: [block, null]",
            '(any $event1.{f} = "BLOCK" OR all $event1.{f} = "UNKNOWN_ACTION")',
            'all $event1.{f} != "BLOCK" AND any $event1.{f} != "UNKNOWN_ACTION"',
        ),
        (f"{ONE_ENUM}: tcp", '$event1.{f} = "TCP"', '$event1.{f} != "TCP"'),
        (f"{ONE_ENUM}: null", '$event1.{f} = "UNKNOWN_IP_PROTOCOL"', '$event1.{f} != "UNKNOWN_IP_PROTOCOL"'),
        (f"{NUMBER}: 5", "any $event1.{f} = 5", "all $event1.{f} != 5"),
        # An explicit 0 is a value like any other; null asks whether the field is set.
        (f"{NUMBER}: 0", "any $event1.{f} = 0", "all $event1.{f} != 0"),
        (f"{NUMBER}: null", "all $event1.{f} = 0", "any $event1.{f} != 0"),
        (f"{NUMBER}: ''", "all $event1.{f} = 0", "any $event1.{f} != 0"),
        (f"{NUMBER}|exists: true", "any $event1.{f} != 0", "all $event1.{f} = 0"),
        (f"{NUMBER}|exists: false", "all $event1.{f} = 0", "any $event1.{f} != 0"),
        (
            f"{NUMBER}: [5, 6]",
            "(any $event1.{f} = 5 OR any $event1.{f} = 6)",
            "all $event1.{f} != 5 AND all $event1.{f} != 6",
        ),
        (f"{NUMBER}|gt: 5", "any $event1.{f} > 5", "all $event1.{f} <= 5"),
        (f"{NUMBER}|gte: 5", "any $event1.{f} >= 5", "all $event1.{f} < 5"),
        # On an unsigned field this is "some value isn't 0", whose opposite can be written.
        (f"{NUMBER}|gte: 0", "any $event1.{f} != 0", "all $event1.{f} = 0"),
        (f"{ONE_NUMBER}: 5", "$event1.{f} = 5", "$event1.{f} != 5"),
        (f"{ONE_NUMBER}: null", "$event1.{f} = 0", "$event1.{f} != 0"),
        (f"{ONE_NUMBER}|lt: 5", "($event1.{f} < 5 AND $event1.{f} != 0)", "($event1.{f} >= 5 OR $event1.{f} = 0)"),
        (f"{BOOL}: true", "any $event1.{f} = true", "all $event1.{f} = false"),
        (f"{BOOL}: false", "any $event1.{f} = false", "all $event1.{f} = true"),
        (f"{BOOL}: null", "all $event1.{f} = false", "any $event1.{f} = true"),
        (f"{BOOL}: ''", "all $event1.{f} = false", "any $event1.{f} = true"),
        (f"{BOOL}|exists: true", "any $event1.{f} = true", "all $event1.{f} = false"),
        (f"{BOOL}|exists: false", "all $event1.{f} = false", "any $event1.{f} = true"),
        (f"{ONE_BOOL}: true", "$event1.{f} = true", "$event1.{f} = false"),
        (f"{ONE_BOOL}: null", "$event1.{f} = false", "$event1.{f} = true"),
    ],
)
def test_an_enum_a_number_and_a_bool_field(sel: str, positive: str, negated: str):
    field = sel.partition(":")[0].partition("|")[0]
    for condition, text in (("sel", positive), ("not sel", negated), ("not not sel", positive)):
        converted = _convert(sel, condition)
        assert converted == _rule_text(text.replace("{f}", field))
        assert rule_problems(converted) == []
        assert _convert(sel, condition, "default") == search_text(text.replace("{f}", field))


IP_MEMBERS = {  # The members of the alias ip in the schema's order, and whether each can hold several values.
    "intermediary.ip": True,
    "observer.ip": True,
    "principal.artifact.ip": False,
    "principal.asset.ip": True,
    "principal.ip": True,
    "src.artifact.ip": False,
    "src.asset.ip": True,
    "src.ip": True,
    "target.artifact.ip": False,
    "target.asset.ip": True,
    "target.ip": True,
}
ANY_MEMBER, NO_MEMBER, EVERY_MEMBER, SOME_MEMBER = "(OR)", "AND", "(AND)", "(OR)"


def _members(joined: str, template: str) -> str:
    operator = joined.strip("()")
    texts = [
        template.format(f=f"$event1.{name}", a="all " if several else "", y="any " if several else "")
        for name, several in IP_MEMBERS.items()
    ]
    text = f" {operator} ".join(texts)
    return f"({text})" if joined.startswith("(") else text


@pytest.mark.parametrize(
    ("sel", "positive", "negated"),
    [
        (
            "ip: 10.0.0.1",
            _members(ANY_MEMBER, '{y}{f} = "10.0.0.1" nocase'),
            _members(NO_MEMBER, '{a}{f} != "10.0.0.1" nocase'),
        ),
        (
            "ip|cidr: 10.0.0.0/8",
            _members(ANY_MEMBER, 'net.ip_in_range_cidr({y}{f}, "10.0.0.0/8")'),
            _members(NO_MEMBER, '(NOT net.ip_in_range_cidr({y}{f}, "10.0.0.0/8"))'),
        ),
        ("ip: null", _members(EVERY_MEMBER, '{a}{f} = ""'), _members(SOME_MEMBER, '{y}{f} != ""')),
        ("ip|exists: true", _members(ANY_MEMBER, '{y}{f} != ""'), _members(NO_MEMBER, '{a}{f} = ""')),
        (
            "ip: ['1', '2']",
            _members(ANY_MEMBER, "{y}{f} = /^1$|^2$/ nocase"),
            _members(NO_MEMBER, "({a}{f} != /^1$/ nocase AND {a}{f} != /^2$/ nocase)"),
        ),
        (
            "ip: ['', '2']",
            f"""({_members(EVERY_MEMBER, '{a}{f} = "" nocase')} OR {_members(ANY_MEMBER, '{y}{f} = "2" nocase')})""",
            f"""{_members(SOME_MEMBER, '{y}{f} != "" nocase')} AND {_members(NO_MEMBER, '{a}{f} != "2" nocase')}""",
        ),
    ],
)
def test_each_member_of_an_alias_decides_for_itself(sel: str, positive: str, negated: str):
    for condition, text in (("sel", positive), ("not sel", negated)):
        converted = _convert(sel, condition)
        assert converted == _rule_text(text)
        assert rule_problems(converted) == []


def test_a_condition_on_one_field_doesnt_change_the_next():
    sel = f"{REPEATED}: a\n        {ONE_VALUE}: b"
    assert _convert(sel, "other and not sel") == _rule_text(
        f'{OTHER} AND ((all $event1.{REPEATED} != "a" nocase) OR ($event1.{ONE_VALUE} != "b" nocase))'
    )


# A comparison that also needs field != 0, because SecOps reads 0 for a field that isn't set.


def _refusal(field: str, comparison: str) -> str:
    return (
        f"The comparison |{comparison} can't be negated on the field {field!r}, which can hold "
        "several values: its range includes 0, the value SecOps reads for a field that isn't set, and a SecOps query "
        "can't say that every value is either outside the range or 0"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("sel", "condition", "comparison"),
    [
        (f"{NUMBER}|lt: 5", "not sel", "lt: 5"),
        (f"{NUMBER}|lte: 5", "other and not sel", "lte: 5"),
        (f"{NUMBER}|lt: 5", "not (sel or other)", "lt: 5"),
        (f"{NUMBER}|lt: 5", "not (sel and other)", "lt: 5"),
        (f"{NUMBER}|lt: [6, 5]", "not sel", "lt: 6"),
        (f"{NUMBER}|lt|all: [6, 5]", "not sel", "lt: 6"),
        ("security_result.risk_score|gte: 0", "not sel", "gte: 0"),
    ],
)
def test_a_negated_comparison_that_also_needs_not_0_is_refused(
    sel: str, condition: str, comparison: str, output_format: str
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(sel, condition, output_format)
    assert str(error.value) == _refusal(sel.partition("|")[0], comparison)


def test_a_comparison_that_also_needs_not_0_is_written_when_it_isnt_negated():
    # One value has to meet both comparisons, so neither has "any", also under a double negation.
    f = f"$event1.{NUMBER}"
    for condition in ("sel", "not not sel"):
        assert _convert(f"{NUMBER}|lt: 5", condition) == _rule_text(f"({f} < 5 AND {f} != 0)")
        assert _convert(f"{NUMBER}|lt: 5", condition, "default") == f"({NUMBER} < 5 AND {NUMBER} != 0)"
    assert _convert(f"{NUMBER}|lt: [5, 6]") == _rule_text(f"(({f} < 5 AND {f} != 0) OR ({f} < 6 AND {f} != 0))")


def test_the_refusal_names_the_rule_file_and_is_collected(tmp_path: Path):
    path = tmp_path / "rule.yml"
    path.write_text(RULE.format(sel=f"{NUMBER}|lt: 5", condition="not sel"), encoding="utf-8")
    good = tmp_path / "good.yml"
    good.write_text(RULE.format(sel=f"{NUMBER}: 5", condition="sel"), encoding="utf-8")
    message = f"{_refusal(NUMBER, 'lt: 5')} in {path}"
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([path]), "yara_l")
    assert str(error.value) == message
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(SigmaCollection.load_ruleset([path, good]), "yara_l") == [
        _rule_text(f"any $event1.{NUMBER} = 5")
    ]
    [(_, collected)] = backend.errors
    assert isinstance(collected, SigmaFeatureNotSupportedByBackendError)
    assert str(collected) == message


class _NumberAliasBackend(SecOpsBackend):
    """A schema whose alias namespace has numbers as members, as no alias in the bundled one has."""

    udm_schema = copy.deepcopy(SecOpsBackend.udm_schema)
    udm_schema["GroupedFields"]["namespace"] = ["target.port", NUMBER]


def test_the_refusal_names_an_alias_and_not_its_member():
    rules = RULE.format(sel="namespace|lt: 5", condition="{condition}")
    backend = _NumberAliasBackend(secops_udm_pipeline())
    port, number = "$event1.target.port", f"$event1.{NUMBER}"
    assert backend.convert(SigmaCollection.from_yaml(rules.format(condition="sel")), "yara_l") == [
        _rule_text(f"(({port} < 5 AND {port} != 0) OR ({number} < 5 AND {number} != 0))")
    ]
    for output_format in ("yara_l", "default"):
        with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
            backend.convert(SigmaCollection.from_yaml(rules.format(condition="not sel")), output_format)
        assert str(error.value) == _refusal("namespace", "lt: 5")


def test_a_schema_without_repeated_fields_gives_neither_word():
    class OldSchemaBackend(SecOpsBackend):
        udm_schema = {key: value for key, value in SecOpsBackend.udm_schema.items() if not key.startswith("Repeated")}

    for condition, operator in (("sel", "="), ("not sel", "!=")):
        rules = SigmaCollection.from_yaml(RULE.format(sel=f"{REPEATED}: a", condition=condition))
        assert OldSchemaBackend(secops_udm_pipeline()).convert(rules, "yara_l") == [
            _rule_text(f'$event1.{REPEATED} {operator} "a" nocase')
        ]


def test_a_query_expression_stays_as_the_pipeline_writes_it():
    pipeline = secops_udm_pipeline() + ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    rules = SigmaCollection.from_yaml(RULE.format(sel=f"{REPEATED}|expand: '%list%'", condition="sel"))
    # The backend can't read the text, so it keeps the parentheses around it (#102).
    [converted] = SecOpsBackend(pipeline).convert(rules, "yara_l")
    assert converted == _rule_text(f"$event1.{REPEATED} in %list").replace(
        f"$event1.{REPEATED} in %list", f"($event1.{REPEATED} in %list)"
    )


# Different values can meet a rule's conditions (#179).

TWO_ADDRESSES = """
title: Repeated
logsource: {product: windows, category: network_connection}
detection:
    a: {DestinationIp: 10.0.0.1}
    b: {DestinationIp: 192.168.0.1}
    condition: a and b
"""
TWO_ANSWERS = """
title: Repeated
logsource: {category: dns}
detection:
    sel: {'answers|contains|all': [a.example, b.example]}
    condition: sel
"""
A_NAME_AND_A_TYPE = """
title: Repeated
logsource: {category: dns}
detection:
    sel: {QueryName: a.example, record_type: TXT}
    condition: sel
"""


@pytest.mark.parametrize(
    ("rule", "event_type", "query"),
    [
        (
            TWO_ADDRESSES,
            "NETWORK_CONNECTION",
            'any $event1.target.ip = "10.0.0.1" nocase AND any $event1.target.ip = "192.168.0.1" nocase',
        ),
        (
            TWO_ANSWERS,
            "NETWORK_DNS",
            r"any $event1.network.dns.answers.data = /a\.example/ nocase AND "
            r"any $event1.network.dns.answers.data = /b\.example/ nocase",
        ),
        (
            # Two fields of a DNS question, which may be met by two questions.
            A_NAME_AND_A_TYPE,
            "NETWORK_DNS",
            'any $event1.network.dns.questions.name = "a.example" nocase AND '
            "any $event1.network.dns.questions.type = 16",
        ),
    ],
    ids=["two addresses", "two answers", "a name and a type"],
)
def test_two_conditions_on_a_list_each_have_any(rule: str, event_type: str, query: str):
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), "yara_l") == [
        'rule sigma_repeated {\n  meta:\n    rule_name = "Repeated"\n\n  events:\n'
        f'    $event1.metadata.event_type = "{event_type}"\n    {query}\n\n  condition:\n    $event1\n}}'
    ]


SIGNED = "security_result.risk_score"  # a float, which can be negative
COMPARISON = [f"$event1.{NUMBER}"] * 2
# Every field in the sections below that can hold several values.
SEVERAL_VALUES = {*REPEATED_FIELDS, *(name for name, several in IP_MEMBERS.items() if several), ENUM, BOOL}

# For each value type, sel sections on fields that can hold several values, and the names each writes without "any" or
# "all". Only a comparison that also needs field != 0 and a query expression have such names.
EVERY_TYPE: dict[type, dict[str, list[str]]] = {
    SigmaString: {
        f"{REPEATED}: a": [],
        f"{REPEATED}: 'a*'": [],
        f"{REPEATED}: ''": [],
        f"{REPEATED}: [a, b]": [],
        f"{REPEATED}: ['', a]": [],
        f"{ENUM}: block": [],
        f"{ENUM}: allow*": [],
        f"{NUMBER}: '5'": [],
        f"{BOOL}: 'true'": [],
        "ip: a": [],
        "ip: [a, b]": [],
        "Hashes: ['MD5=a', 'b']": [],
    },
    SigmaCasedString: {f"{REPEATED}|cased: a": [], f"{REPEATED}|cased: [a, b]": [], f"{ENUM}|cased: BLOCK": []},
    SigmaNumber: {f"{REPEATED}: 5": [], f"{NUMBER}: 5": [], f"{NUMBER}: [5, 6]": []},
    SigmaBool: {f"{BOOL}: true": [], f"{BOOL}: false": []},
    SigmaRegularExpression: {f"{REPEATED}|re: a": [], f"{REPEATED}|re|i: a": [], f"{ENUM}|re: L": []},
    SigmaCIDRExpression: {f"{REPEATED}|cidr: 10.0.0.0/8": [], "ip|cidr: 10.0.0.0/8": []},
    SigmaCompareExpression: {
        f"{NUMBER}|gt: 5": [],
        f"{NUMBER}|gte: 5": [],
        f"{NUMBER}|gte: 0": [],
        f"{NUMBER}|lt: 5": COMPARISON,
        f"{NUMBER}|lte: 5": COMPARISON,
        f"{SIGNED}|gte: 0": [f"$event1.{SIGNED}"] * 2,
    },
    SigmaNull: {f"{field}: null": [] for field in (REPEATED, ENUM, NUMBER, BOOL, "ip")},
    SigmaExists: {f"{field}|exists: true": [] for field in (REPEATED, ENUM, NUMBER, BOOL, "ip")},
    _ExistsFromStar: {f"{field}: '*'": [] for field in (REPEATED, ENUM, NUMBER, BOOL, "ip")},
    SigmaExpansion: {f"{REPEATED}|windash: '-a'": [], "ip|windash: '-a'": []},
    SigmaQueryExpression: {f"{REPEATED}|expand: '%list%'": [f"$event1.{REPEATED}"]},
}
# These are refused on such a field: tests/test_negation.py and tests/test_field_references.py have the errors.
REFUSED_TYPES = [SigmaTimestampPart, SigmaFieldReference]
# A UrlPattern is only for target.url (tests/test_web_rules.py), and a RegistryPath only for the fields of a registry
# key and value (tests/test_registry_rules.py). All of them hold one value. A DevicePath is only for file paths, and
# tests/test_device_paths.py has it on a repeated field.
OTHER_TYPES = [UrlPattern, RegistryPath, DevicePath]
_NAME = re.compile(r"(?P<word>\b(?:any|all) )?(?P<name>\$event1\.(?P<field>[a-z0-9_.]+))")


# pySigma 2.6.0's strings with encoded bytes (tests/pysigma_versions.py), which no parsed rule keeps, so each is put in
# place of the value after parsing.
ENCODED_VALUES = encoded_strings("a")


def test_every_value_type_is_listed():
    assert set(value_types()) == {*EVERY_TYPE, *REFUSED_TYPES, *OTHER_TYPES, *ENCODED_VALUES}


@pytest.mark.parametrize("value_type", ENCODED_VALUES, ids=lambda t: t.__name__)
def test_a_string_with_encoded_bytes_has_any_or_all(value_type: type):
    nocase = "" if issubclass(value_type, SigmaCasedString) else " nocase"
    for condition, line in (
        ("sel", f'any $event1.{REPEATED} = "a"{nocase}'),
        ("not sel", f'all $event1.{REPEATED} != "a"{nocase}'),
    ):
        rules = SigmaCollection.from_yaml(RULE.format(sel=f"{REPEATED}: x", condition=condition))
        [rule] = rules.rules
        assert isinstance(rule, SigmaRule)
        item = rule.detection.detections["sel"].detection_items[0]
        assert isinstance(item, SigmaDetectionItem)
        item.value = [ENCODED_VALUES[value_type]]
        assert SecOpsBackend(secops_udm_pipeline()).convert(rules, "yara_l") == [
            'rule sigma_repeated {\n  meta:\n    rule_name = "Repeated"\n\n  events:\n'
            f"    {line}\n\n  condition:\n    $event1\n}}"
        ]


@pytest.mark.parametrize(
    ("sel", "bare"), [(sel, bare) for shapes in EVERY_TYPE.values() for sel, bare in shapes.items()]
)
def test_only_the_documented_conditions_have_neither_word(sel: str, bare: list[str]):
    pipeline = secops_udm_pipeline() + ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    # Those can't be negated.
    for condition in ["sel", "other and sel", "sel or other"] + ([] if bare else ["not sel", "other and not sel"]):
        rules = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
        [converted] = SecOpsBackend(pipeline).convert(rules, "yara_l")
        names = [name for name in _NAME.finditer(converted) if name["field"] in SEVERAL_VALUES]
        assert names
        assert [name["name"] for name in names if not name["word"]] == bare
        # A field that holds one value has neither word.
        assert rule_problems(converted) == []


# Correlation rules: the base rules' queries are written again for their event variables.

FIRST = """
title: First
name: first
logsource: {category: x}
detection:
  sel: {target.port: 1}
  condition: sel
"""
SECOND = """
title: Second
name: second
logsource: {category: x}
detection:
  sel: {target.ip: 10.0.0.1}
  range: {target.ip|cidr: 10.0.0.0/8}
  unset: {network.dns.questions.name: null}
  host: {principal.hostname: h}
  condition: not sel and not range and unset and not host
"""
GROUP = "$group_principal_ip = $event{n}.principal.ip"
SECOND_LINE = (
    'all $event{n}.target.ip != "10.0.0.1" nocase AND '
    '(NOT net.ip_in_range_cidr(any $event{n}.target.ip, "10.0.0.0/8")) AND '
    'all $event{n}.network.dns.questions.name = "" AND $event{n}.principal.hostname != "h" nocase'
)


def test_the_query_of_the_second_event_has_all_and_any():
    rules = collection(FIRST, SECOND, correlation("temporal", "[first, second]", condition="null"))
    assert new_backend().convert(rules, "yara_l") == [
        expected_rule(
            ["$event1.target.port = 1", GROUP.format(n=1), SECOND_LINE.format(n=2), GROUP.format(n=2)],
            "$event1 and $event2",
        )
    ]


def test_the_query_of_an_absent_event_has_all_and_any():
    rules = collection(
        FIRST, SECOND, correlation("temporal_ordered", "[first, second]", condition="first and not second")
    )
    assert new_backend().convert(rules, "yara_l") == [
        expected_rule(
            ["$event1.target.port = 1", GROUP.format(n=1), SECOND_LINE.format(n=2), GROUP.format(n=2)],
            "$event1 and !$event2",
            match="$group_principal_ip over 5m after $event1",
        )
    ]


def test_the_line_that_leaves_out_events_without_the_counted_field_has_neither_word():
    # The line is about the value that is counted, one at a time.
    rules = collection(
        FIRST, correlation("value_count", "[first]", condition=f"{{field: {IN_A_REPEATED_MESSAGE}, gte: 10}}")
    )
    [converted] = new_backend().convert(rules, "yara_l")
    assert converted == expected_rule(
        ["$event1.target.port = 1", f'$event1.{IN_A_REPEATED_MESSAGE} != ""', GROUP.format(n=1)],
        "$event1 and $value_count >= 10",
        outcome=[f"$value_count = count_distinct($event1.{IN_A_REPEATED_MESSAGE})"],
    )


def test_a_rule_grouped_by_the_field_it_has_a_condition_on():
    # The condition is about the whole list. The group variable takes each value of the event, not only 10.0.0.1.
    first = FIRST.replace("target.port: 1", "principal.ip: 10.0.0.1")
    assert new_backend().convert(collection(first, correlation(rules="[first]")), "yara_l") == [
        expected_rule(['any $event1.principal.ip = "10.0.0.1" nocase', GROUP.format(n=1)], "#event1 >= 10")
    ]


def test_the_refusal_in_a_base_rule():
    second = SECOND.replace("{target.ip: 10.0.0.1}", f"{{{NUMBER}|lt: 5}}")
    rules = collection(FIRST, second, correlation("temporal", "[first, second]", condition="null"))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        new_backend().convert(rules, "yara_l")
    assert str(error.value) == _refusal(NUMBER, "lt: 5")


# Meaning: the rule and the query on events that hold no, one or several values, among them entries without the field.


def _lists(values: list[Scalar]) -> list[list[Scalar]]:
    return [list(items) for count in range(3) for items in itertools.product(values, repeat=count)]


MEANING: dict[str, tuple[list[str], list[Scalar]]] = {
    # The sel sections for a field, and the values its events hold.
    REPEATED: (
        [
            "{f}: 10.0.0.1",
            "{f}|cidr: 10.0.0.0/8",
            "{f}|re: '^1'",
            "{f}: null",
            "{f}: ''",
            "{f}|cased: ''",
            "{f}|exists: true",
            "{f}|exists: false",
            "{f}: '*'",
            "{f}: [10.0.0.1, 192.168.0.1]",
            "{f}: ['*', 10.0.0.1]",
            "{f}: ['', 10.0.0.1]",
            "{f}: [null, 10.0.0.1]",
            "{f}|re: '^(192.168.0.1)?$'",
        ],
        ["", "10.0.0.1", "10.0.0.2", "192.168.0.1"],
    ),
    ENUM: (
        ["{f}: block", "{f}: allow*", "{f}: UNKNOWN_ACTION", "{f}: null", "{f}|exists: true", "{f}: '*'"],
        ["UNKNOWN_ACTION", "ALLOW", "ALLOW_WITH_MODIFICATION", "BLOCK"],
    ),
    NUMBER: (
        ["{f}: 5", "{f}: 0", "{f}: null", "{f}|exists: true", "{f}: '*'", "{f}|gt: 5", "{f}|gte: 0", "{f}: [5, 6]"],
        [0, 4, 5, 6],
    ),
    BOOL: (["{f}: true", "{f}: false", "{f}: null", "{f}|exists: true", "{f}: '*'"], [False, True]),
}
MEANING_CASES = [(field, sel.replace("{f}", field)) for field, (sels, _) in MEANING.items() for sel in sels]
CONDITIONS = ["sel", "not sel", "not not sel", "other and not sel", "other or not sel", "not (sel or other)"]


def _tree_and_line(sel: str, condition: str) -> tuple[Any, str]:
    rules = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    [converted] = SecOpsBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    # A tree of the rule as it is written: the pipelines change the values of the one that was converted.
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition)).rules[0]
    assert isinstance(rule, SigmaRule)
    line = converted.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
    return rule.detection.parsed_condition[0].parsed, line


def _events(field: str) -> list[Event]:
    hosts: list[Scalar] = ["h", "x"]
    return [{field: held, "principal.hostname": host} for held in _lists(MEANING[field][1]) for host in hosts]


@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize(("field", "sel"), MEANING_CASES)
def test_the_query_means_what_the_rule_means(field: str, sel: str, condition: str):
    tree, line = _tree_and_line(sel, condition)
    assert list(disagreements(tree, line, _events(field))) == []


def test_the_events_tell_all_from_a_plain_comparison():
    # The check above would miss a lost "all" if no event had a matching and another value.
    tree, line = _tree_and_line(f"{REPEATED}: 10.0.0.1", "not sel")
    assert line == f'all $event1.{REPEATED} != "10.0.0.1" nocase'
    events = _events(REPEATED)
    wrong = [found.event[REPEATED] for found in disagreements(tree, line.removeprefix("all "), events)]
    assert ["10.0.0.1", "10.0.0.2"] in wrong
    # "not" around the positive comparison is wrong for the same events (tenant, #55).
    negated = f'NOT $event1.{REPEATED} = "10.0.0.1" nocase'
    assert [found.event[REPEATED] for found in disagreements(tree, negated, events)] == wrong


def test_which_conditions_depend_on_how_any_and_all_read_a_field_that_isnt_set():
    # Google's page doesn't say whether "any" and "all" look at one zero value or at no value when the field isn't set.
    # It makes a difference only for a value that the zero value matches: if there is no value to look at, "any" doesn't
    # hold and the negated condition, with "all", does. A condition with "not set" or with any other value means the
    # same either way.
    differ: set[str] = set()
    for field, sel in MEANING_CASES:
        for condition in ("sel", "not sel"):
            _, line = _tree_and_line(sel, condition)
            event: Event = {field: [], "principal.hostname": "h"}
            if compile_query(line)(event) != compile_query(line, unset_is_empty=True)(event):
                differ.add(f"{condition} {sel}")
    matched_by_the_zero_value = [
        f"{REPEATED}|re: '^(192.168.0.1)?$'",
        f"{ENUM}: UNKNOWN_ACTION",
        f"{NUMBER}: 0",
        f"{BOOL}: false",
    ]
    assert differ == {f"{condition} {sel}" for sel in matched_by_the_zero_value for condition in ("sel", "not sel")}


@pytest.mark.parametrize("unset_is_empty", [False, True])
@pytest.mark.parametrize(("field", "sel"), MEANING_CASES)
def test_a_negated_condition_is_the_opposite_of_the_condition(field: str, sel: str, unset_is_empty: bool):
    # In this model each event meets exactly one of the two, whichever way it reads a field that isn't set. The notes in
    # query_oracle.py name the case in which SecOps does otherwise.
    [positive, negated] = [
        compile_query(_tree_and_line(sel, condition)[1], unset_is_empty=unset_is_empty)
        for condition in ("sel", "not sel")
    ]
    events = _events(field)
    assert any(event[field] == [] for event in events)
    assert all(positive(event) is not negated(event) for event in events)


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("sel", ["ip: 10.0.0.1", "ip|cidr: 10.0.0.0/8", "ip: null", "ip|exists: true", "ip: ['', a]"])
def test_an_alias_means_what_the_rule_means(sel: str, condition: str):
    values: list[Scalar] = ["", "10.0.0.1", "192.168.0.1"]
    unset: Event = {name: [] if several else "" for name, several in IP_MEMBERS.items()}
    events: list[Event] = [
        {**unset, "principal.ip": held, "target.ip": other, "principal.artifact.ip": single}
        for held in _lists(values)
        for other in _lists(values)
        for single in values
    ]
    tree, line = _tree_and_line(sel, condition)
    assert list(disagreements(tree, line, events, ALIASES)) == []


def _found(sel: str, condition: str, field: str, *held: list[Scalar]) -> list[tuple[bool, bool]]:
    """For each list of values, whether the rule matches an event with them and whether its query finds it."""
    tree, line = _tree_and_line(sel, condition)
    query = compile_query(line)
    events: list[Event] = [{field: values, "principal.hostname": "h"} for values in held]
    return [(sigma_matches(tree, event), query(event)) for event in events]


def test_different_values_can_meet_two_conditions_on_one_field():
    sel = f"{REPEATED}|endswith|all: ['.1', '.2']"
    assert _found(sel, "sel", REPEATED, ["10.0.0.1", "10.0.0.2"], ["10.0.0.1"], ["10.0.0.2"], []) == [
        (True, True),
        (False, False),
        (False, False),
        (False, False),
    ]
    # Without "any" one value would have to end with both.
    _, line = _tree_and_line(sel, "sel")
    event: Event = {REPEATED: ["10.0.0.1", "10.0.0.2"]}
    assert line.count("any ") == 2 and compile_query(line.replace("any ", ""))(event) is False


def test_one_value_has_to_meet_a_comparison_that_also_needs_not_0():
    # f < 5 AND f != 0 is one comparison of the rule. An event with 0 and 6 has no value that meets it, and "any" in
    # front of both would find it.
    found = _found(f"{NUMBER}|lt: 5", "sel", NUMBER, [0, 6], [4, 6], [0, 4])
    assert found == [(False, False), (True, True), (True, True)]
    f = f"$event1.{NUMBER}"
    assert compile_query(f"(any {f} < 5 AND any {f} != 0)")({NUMBER: [0, 6]}) is True


def test_one_value_has_to_meet_two_such_comparisons():
    # The known limit (docs/limitations.md): -1 is below 5 and 6 is at least 0, and neither is both. A comparison
    # without the extra != 0 isn't tied to the value that meets another one.
    both = f"{SIGNED}|lt: 5\n        {SIGNED}|gte: 0"
    assert _found(both, "sel", SIGNED, [-1, 6], [-1, 4]) == [(True, False), (True, True)]
    one = f"{SIGNED}|lt: 5\n        {SIGNED}|gt: 5"
    assert _found(one, "sel", SIGNED, [-1, 6], [-1, 4]) == [(True, True), (False, False)]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_random_rules_mean_what_their_queries_mean(output_format: str):
    # A larger run: python -c 'from tests.random_rules import compare_many; print(compare_many(7, 50000, "yara_l"))'
    counts = compare_many(75, 1500, output_format)
    # compare_rule() raises for any difference. Only the negated comparison SecOps can't express is left out.
    assert set(counts) == {"same", "refused"} and counts["same"] > 1400


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ('any a.b = "x"', 'The backend writes no "any" in a UDM search: \'any a.b = "x"\''),
        (
            '$event1.a.b = "x" AND c.d = "y"',
            'Some fields have an event variable and some don\'t in \'$event1.a.b = "x" AND c.d = "y"\'',
        ),
    ],
)
def test_the_evaluator_refuses_any_in_a_search_and_mixed_event_variables(query: str, message: str):
    with pytest.raises(UnsupportedQuery) as error:
        compile_query(query)
    assert str(error.value) == message


@pytest.mark.parametrize("query", [f"{BOOL} != true", f"{BOOL} = 1", "target.port = true"])
def test_the_evaluator_refuses_what_a_bool_field_doesnt_take(query: str):
    with pytest.raises(UnsupportedQuery, match="A bool field takes only = true and = false"):
        compile_query(query)({BOOL: True, "target.port": 1})
