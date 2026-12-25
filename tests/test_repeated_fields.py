"""Conditions on fields that can hold several values in one event, in YARA-L (#75).

A UDM field is one when Google's UDM field list marks it, or any part of its name, "repeated": target.ip, and
network.dns.questions.name, because an event can have several questions. A YARA-L rule tests a condition on such a field
on one value at a time, so $event1.target.ip != "A" also finds an event that has A and another address, which a test on
a SecOps tenant confirmed (#55). Sigma's "not" means that no value is A, so the backend writes "all" in front of the
field name, and for null "all" too, which then means that no value is set
(https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields). UDM search rejects "all", and its != already
means that no value matches (#55), so the default format has neither word.

The expected text is written out here, and the queries are also compared with the rules' meaning on events that hold
lists (tests/query_oracle.py), for the rules below and for random ones (tests/random_rules.py).
"""

import copy
import itertools
import random
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from tests.correlation_helpers import collection, correlation, expected_rule, new_backend
from tests.query_oracle import Event, Scalar, UnsupportedQuery, compile_query, disagreements, query_line
from tests.random_rules import ALIASES, compare_many, compare_rule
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

# For each shape: the sel section, and the text for sel and for not sel. {f} is the field, {a} is "all " where the field
# can hold several values, and {y} "any ".
TEXT_SHAPES: dict[str, tuple[str, str, str]] = {
    "string": ("{f}: abc", '{f} = "abc" nocase', '{a}{f} != "abc" nocase'),
    "cased": ("{f}|cased: Abc", '{f} = "Abc"', '{a}{f} != "Abc"'),
    "wildcard": ("{f}|contains: abc", "{f} = /abc/ nocase", "{a}{f} != /abc/ nocase"),
    "only a wildcard": ("{f}: '*'", "{f} = /^/ nocase", "{a}{f} != /^/ nocase"),
    "re": ("{f}|re: 'a.c'", "{f} = /a.c/", "{a}{f} != /a.c/"),
    "number": ("{f}: 5", '{f} = "5" nocase', '{a}{f} != "5" nocase'),
    "neq": ("{f}|neq: abc", '{a}{f} != "abc" nocase', '{f} = "abc" nocase'),
    "cidr": (
        "{f}|cidr: 10.0.0.0/8",
        'net.ip_in_range_cidr({f}, "10.0.0.0/8")',
        '(NOT net.ip_in_range_cidr({y}{f}, "10.0.0.0/8"))',
    ),
    "null": ("{f}: null", '{a}{f} = ""', '{f} != ""'),
    "empty string": ("{f}: ''", '{a}{f} = "" nocase', '{f} != "" nocase'),
    "cased empty string": ("{f}|cased: ''", '{a}{f} = ""', '{f} != ""'),
    "exists": ("{f}|exists: true", '{f} != ""', '{a}{f} = ""'),
    "not exists": ("{f}|exists: false", '{a}{f} = ""', '{f} != ""'),
    "list": ("{f}: [a, 'b*']", "{f} = /^a$|^b/ nocase", "({a}{f} != /^a$/ nocase AND {a}{f} != /^b/ nocase)"),
    "cased list": ("{f}|cased: [a, b]", "{f} = /^a$|^b$/", "({a}{f} != /^a$/ AND {a}{f} != /^b$/)"),
    "re list": ("{f}|re: [a, b]", "({f} = /a/ OR {f} = /b/)", "{a}{f} != /a/ AND {a}{f} != /b/"),
    "list with null": (
        "{f}: [a, null]",
        '({f} = "a" nocase OR {a}{f} = "")',
        '{a}{f} != "a" nocase AND {f} != ""',
    ),
    "all": (
        "{f}|contains|all: [a, b]",
        "{f} = /a/ nocase AND {f} = /b/ nocase",
        "({a}{f} != /a/ nocase) OR ({a}{f} != /b/ nocase)",
    ),
    "windash": (
        "{f}|windash: '-a'",
        " OR ".join('{f} = "' + dash + 'a" nocase' for dash in "-/\u2013\u2014\u2015"),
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
def test_the_default_format_never_has_all_or_any(shape: str):
    sel, positive, negated = TEXT_SHAPES[shape]
    for condition, text in (("sel", positive), ("not sel", negated)):
        expected = text.format(f=REPEATED, a="", y="")
        assert _convert(sel.format(f=REPEATED), condition, "default") == expected


@pytest.mark.parametrize("field", [REPEATED, ONE_VALUE])
def test_a_list_with_an_empty_string(field: str):
    # "Not set" is about every value and "a" about any, so on a field that can hold several values each is written by
    # itself. On a field that holds one value, the list stays one regular expression.
    sel = f"{field}: ['', a]"
    f = f"$event1.{field}"
    if field == REPEATED:
        assert _convert(sel) == _rule_text(f'(all {f} = "" nocase OR {f} = "a" nocase)')
        assert _convert(sel, "not sel") == _rule_text(f'{f} != "" nocase AND all {f} != "a" nocase')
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
        (f"{ENUM}: block", '$event1.{f} = "BLOCK"', 'all $event1.{f} != "BLOCK"'),
        (
            f"{ENUM}: allow*",
            '($event1.{f} = "ALLOW" OR $event1.{f} = "ALLOW_WITH_MODIFICATION")',
            'all $event1.{f} != "ALLOW" AND all $event1.{f} != "ALLOW_WITH_MODIFICATION"',
        ),
        # The first name in the rule is a value like any other, although an enum field that isn't set reads as it too.
        (f"{ENUM}: UNKNOWN_ACTION", '$event1.{f} = "UNKNOWN_ACTION"', 'all $event1.{f} != "UNKNOWN_ACTION"'),
        (f"{ENUM}: null", 'all $event1.{f} = "UNKNOWN_ACTION"', '$event1.{f} != "UNKNOWN_ACTION"'),
        (f"{ENUM}: ''", 'all $event1.{f} = "UNKNOWN_ACTION"', '$event1.{f} != "UNKNOWN_ACTION"'),
        (f"{ENUM}|exists: true", '$event1.{f} != "UNKNOWN_ACTION"', 'all $event1.{f} = "UNKNOWN_ACTION"'),
        (f"{ENUM}|exists: false", 'all $event1.{f} = "UNKNOWN_ACTION"', '$event1.{f} != "UNKNOWN_ACTION"'),
        (
            f"{ENUM}: [block, null]",
            '($event1.{f} = "BLOCK" OR all $event1.{f} = "UNKNOWN_ACTION")',
            'all $event1.{f} != "BLOCK" AND $event1.{f} != "UNKNOWN_ACTION"',
        ),
        (f"{ONE_ENUM}: tcp", '$event1.{f} = "TCP"', '$event1.{f} != "TCP"'),
        (f"{ONE_ENUM}: null", '$event1.{f} = "UNKNOWN_IP_PROTOCOL"', '$event1.{f} != "UNKNOWN_IP_PROTOCOL"'),
        (f"{NUMBER}: 5", "$event1.{f} = 5", "all $event1.{f} != 5"),
        # An explicit 0 is a value like any other; null asks whether the field is set.
        (f"{NUMBER}: 0", "$event1.{f} = 0", "all $event1.{f} != 0"),
        (f"{NUMBER}: null", "all $event1.{f} = 0", "$event1.{f} != 0"),
        (f"{NUMBER}: ''", "all $event1.{f} = 0", "$event1.{f} != 0"),
        (f"{NUMBER}|exists: true", "$event1.{f} != 0", "all $event1.{f} = 0"),
        (f"{NUMBER}|exists: false", "all $event1.{f} = 0", "$event1.{f} != 0"),
        (f"{NUMBER}: [5, 6]", "($event1.{f} = 5 OR $event1.{f} = 6)", "all $event1.{f} != 5 AND all $event1.{f} != 6"),
        (f"{NUMBER}|gt: 5", "$event1.{f} > 5", "all $event1.{f} <= 5"),
        (f"{NUMBER}|gte: 5", "$event1.{f} >= 5", "all $event1.{f} < 5"),
        # On an unsigned field this is "some value isn't 0", whose opposite can be written.
        (f"{NUMBER}|gte: 0", "$event1.{f} != 0", "all $event1.{f} = 0"),
        (f"{ONE_NUMBER}: 5", "$event1.{f} = 5", "$event1.{f} != 5"),
        (f"{ONE_NUMBER}: null", "$event1.{f} = 0", "$event1.{f} != 0"),
        (f"{ONE_NUMBER}|lt: 5", "($event1.{f} < 5 AND $event1.{f} != 0)", "($event1.{f} >= 5 OR $event1.{f} = 0)"),
        (f"{BOOL}: true", "$event1.{f} = true", "all $event1.{f} = false"),
        (f"{BOOL}: false", "$event1.{f} = false", "all $event1.{f} = true"),
        (f"{BOOL}: null", "all $event1.{f} = false", "$event1.{f} = true"),
        (f"{BOOL}: ''", "all $event1.{f} = false", "$event1.{f} = true"),
        (f"{BOOL}|exists: true", "$event1.{f} = true", "all $event1.{f} = false"),
        (f"{BOOL}|exists: false", "all $event1.{f} = false", "$event1.{f} = true"),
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
        default = text.replace("{f}", field).replace("$event1.", "").replace("all ", "")
        assert _convert(sel, condition, "default") == default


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
            _members(ANY_MEMBER, '{f} = "10.0.0.1" nocase'),
            _members(NO_MEMBER, '{a}{f} != "10.0.0.1" nocase'),
        ),
        (
            "ip|cidr: 10.0.0.0/8",
            _members(ANY_MEMBER, 'net.ip_in_range_cidr({f}, "10.0.0.0/8")'),
            _members(NO_MEMBER, '(NOT net.ip_in_range_cidr({y}{f}, "10.0.0.0/8"))'),
        ),
        ("ip: null", _members(EVERY_MEMBER, '{a}{f} = ""'), _members(SOME_MEMBER, '{f} != ""')),
        ("ip|exists: true", _members(ANY_MEMBER, '{f} != ""'), _members(NO_MEMBER, '{a}{f} = ""')),
        (
            "ip: ['1', '2']",
            _members(ANY_MEMBER, "{f} = /^1$|^2$/ nocase"),
            _members(NO_MEMBER, "({a}{f} != /^1$/ nocase AND {a}{f} != /^2$/ nocase)"),
        ),
        (
            "ip: ['', '2']",
            f"""({_members(EVERY_MEMBER, '{a}{f} = "" nocase')} OR {_members(ANY_MEMBER, '{f} = "2" nocase')})""",
            f"""{_members(SOME_MEMBER, '{f} != "" nocase')} AND {_members(NO_MEMBER, '{a}{f} != "2" nocase')}""",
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
        f"The comparison |{comparison} can't be negated in a YARA-L rule on the field {field!r}, which can hold "
        "several values: its range includes 0, the value SecOps reads for a field that isn't set, and YARA-L can't say "
        "that every value is either outside the range or 0"
    )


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
def test_a_negated_comparison_that_also_needs_not_0_is_refused(sel: str, condition: str, comparison: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(sel, condition)
    assert str(error.value) == _refusal(sel.partition("|")[0], comparison)


def test_a_comparison_that_also_needs_not_0_is_written_when_it_isnt_negated():
    # Both comparisons are about the same value, so the text is right as it is, also under a double negation.
    f = f"$event1.{NUMBER}"
    for condition in ("sel", "not not sel"):
        assert _convert(f"{NUMBER}|lt: 5", condition) == _rule_text(f"({f} < 5 AND {f} != 0)")
    assert _convert(f"{NUMBER}|lt: [5, 6]") == _rule_text(f"(({f} < 5 AND {f} != 0) OR ({f} < 6 AND {f} != 0))")
    # The default format has no such limit.
    assert _convert(f"{NUMBER}|lt: 5", "not sel", "default") == f"({NUMBER} >= 5 OR {NUMBER} = 0)"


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
        _rule_text(f"$event1.{NUMBER} = 5")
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
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        backend.convert(SigmaCollection.from_yaml(rules.format(condition="not sel")), "yara_l")
    assert str(error.value) == _refusal("namespace", "lt: 5")


def test_a_schema_without_repeated_fields_gives_no_all():
    class OldSchemaBackend(SecOpsBackend):
        udm_schema = {key: value for key, value in SecOpsBackend.udm_schema.items() if not key.startswith("Repeated")}

    rules = SigmaCollection.from_yaml(RULE.format(sel=f"{REPEATED}: a", condition="not sel"))
    assert OldSchemaBackend(secops_udm_pipeline()).convert(rules, "yara_l") == [
        _rule_text(f'$event1.{REPEATED} != "a" nocase')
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


def test_the_line_that_leaves_out_events_without_the_counted_field_has_no_all():
    # "Some value is set" is what the line has to say.
    rules = collection(
        FIRST, correlation("value_count", "[first]", condition=f"{{field: {IN_A_REPEATED_MESSAGE}, gte: 10}}")
    )
    [converted] = new_backend().convert(rules, "yara_l")
    assert converted == expected_rule(
        ["$event1.target.port = 1", f'$event1.{IN_A_REPEATED_MESSAGE} != ""', GROUP.format(n=1)],
        "$event1 and $value_count >= 10",
        outcome=[f"$value_count = count_distinct($event1.{IN_A_REPEATED_MESSAGE})"],
    )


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
        ["{f}: 5", "{f}: 0", "{f}: null", "{f}|exists: true", "{f}|gt: 5", "{f}|gte: 0", "{f}: [5, 6]"],
        [0, 4, 5, 6],
    ),
    BOOL: (["{f}: true", "{f}: false", "{f}: null", "{f}|exists: true"], [False, True]),
}
MEANING_CASES = [(field, sel.replace("{f}", field)) for field, (sels, _) in MEANING.items() for sel in sels]
CONDITIONS = ["sel", "not sel", "not not sel", "other and not sel", "other or not sel", "not (sel or other)"]


def _tree_and_line(sel: str, condition: str) -> tuple[Any, str]:
    rules = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    [converted] = SecOpsBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    rule = rules.rules[0]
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


def test_which_conditions_depend_on_how_all_reads_a_field_that_isnt_set():
    # Google's page doesn't say whether "all" looks at one zero value or at no value when the field isn't set. It makes
    # a difference only for a negated condition that the zero value satisfies, where a rule with "all ... !=" is true if
    # there is no value to look at. A condition with "not set" or with any other value means the same either way.
    differ: set[str] = set()
    for field, sel in MEANING_CASES:
        for condition in ("sel", "not sel"):
            _, line = _tree_and_line(sel, condition)
            event: Event = {field: [], "principal.hostname": "h"}
            if compile_query(line)(event) != compile_query(line, unset_is_empty=True)(event):
                differ.add(f"{condition} {sel}")
    assert differ == {
        f"not sel {REPEATED}: '*'",
        f"not sel {REPEATED}|re: '^(192.168.0.1)?$'",
        f"not sel {ENUM}: UNKNOWN_ACTION",
        f"not sel {ENUM}: '*'",
        f"not sel {NUMBER}: 0",
        f"not sel {BOOL}: false",
    }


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


def test_two_conditions_on_one_field_have_to_match_one_value():
    # The known difference #179, which #75 doesn't change: a rule that wants two addresses in one event. When it is
    # fixed, this test and the allowance for it in tests/random_rules.py go.
    tree, line = _tree_and_line(f"{REPEATED}|endswith|all: ['.1', '.2']", "sel")
    query = compile_query(line)
    assert query.conflicts == {REPEATED}
    event: Event = {REPEATED: ["10.0.0.1", "10.0.0.2"], "principal.hostname": "h"}
    [found] = disagreements(tree, line, [event])
    assert found.rule_matches is True
    # A condition with "all" isn't tied to the value another condition matches.
    assert compile_query(_tree_and_line(f"{REPEATED}: a", "not sel and not other")[1]).conflicts == frozenset()


def test_two_conditions_of_a_rule_arent_taken_for_one_comparison():
    # The backend writes f < 5 AND f != 0 for one comparison of the rule, about one value. f = 0 AND f != 0 is two
    # conditions of the rule, which is #179.
    f, port = f"$event1.{NUMBER}", "$event1.target.port"
    detection = {"a": {NUMBER: 0}, "b": {f"{NUMBER}|exists": True}, "condition": "a and b"}
    rule = {"title": "t", "logsource": {"product": "nosuch"}, "detection": detection}
    how, differences = compare_rule(rule, random.Random(1), "yara_l", 200)
    assert how == "one value for two conditions" and differences > 0
    assert compile_query(f"{f} = 0 AND {f} != 0").conflicts == {NUMBER}
    assert compile_query(f"{f} > 5 AND {f} != 0").conflicts == {NUMBER}
    assert compile_query(f"{f} < 5 AND {port} != 0").conflicts == frozenset()
    for operator in ("<", "<=", ">="):
        assert compile_query(f"({f} {operator} 5 AND {f} != 0)").conflicts == frozenset()
    # One written comparison and a second condition.
    assert compile_query(f"({f} < 5 AND {f} != 0) AND {f} != 0").conflicts == {NUMBER}


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_random_rules_mean_what_their_queries_mean(output_format: str):
    # A larger run: python -c 'from tests.random_rules import compare_many; print(compare_many(7, 50000, "yara_l"))'
    counts, _ = compare_many(75, 1500, output_format)
    assert sum(counts.values()) == 1500
    if output_format == "default":
        assert counts["same"] == 1500
    else:
        # Most rules can be compared on every event, and each of the other outcomes happens.
        assert counts["same"] > 900 and counts["refused"] > 10 and counts["one value for two conditions"] > 100


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ('all a.b = "x"', 'The backend writes no "any" or "all" in a UDM search: \'all a.b = "x"\''),
        (
            '$event1.a.b = "x" AND c.d = "y"',
            'Some fields have an event variable and some don\'t in \'$event1.a.b = "x" AND c.d = "y"\'',
        ),
    ],
)
def test_the_evaluator_refuses_all_and_any_outside_a_rule(query: str, message: str):
    with pytest.raises(UnsupportedQuery) as error:
        compile_query(query)
    assert str(error.value) == message


@pytest.mark.parametrize("query", [f"{BOOL} != true", f"{BOOL} = 1", "target.port = true"])
def test_the_evaluator_refuses_what_a_bool_field_doesnt_take(query: str):
    with pytest.raises(UnsupportedQuery, match="A bool field takes only = true and = false"):
        compile_query(query)({BOOL: True, "target.port": 1})
