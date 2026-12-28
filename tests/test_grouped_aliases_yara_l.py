"""A grouped alias in a YARA-L rule is written as its member fields (#145).

A YARA-L rule has no field for a grouped alias: on a SecOps tenant $event1.hash doesn't compile, and
$event1.grouped.hash compiles but finds no events (#55, G8 and G9). So in YARA-L the backend writes a condition on an
alias as the same condition on each member field from the schema's GroupedFields: an OR for a value any member may
match, and for null, an empty string and exists: false an AND, which is what UDM search gives the alias (#55, U2, U3
and M2). The default format keeps the bare alias, which UDM search accepts (U1).

The expected text is built from those rules (the helpers below), not copied from the backend's output.
"""

import copy
import itertools
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaPlaceholderError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from sigma.types import Placeholder, SigmaString, SpecialChars
from tests.pipeline_helpers import RemoveText
from tests.query_oracle import Event, disagreements, has_or_outside_parentheses, query_line
from tests.repeated_fields import any_value, every_value

RULE = """
title: Alias
logsource:
    product: nosuchproduct
detection:
    sel:
        {sel}
    other:
        principal.hostname: h
    condition: {condition}
"""

# The members of namespace in the bundled schema, in its order, with the event variable.
MEMBERS = ("$event1.principal.namespace", "$event1.src.namespace", "$event1.target.namespace")
OTHER = '$event1.principal.hostname = "h" nocase'


def _rule_text(events_line: str) -> str:
    return (
        'rule sigma_alias {\n  meta:\n    rule_name = "Alias"\n\n  events:\n'
        f"    {events_line}\n\n  condition:\n    $event1\n}}"
    )


def _yara_l(sel: str, condition: str = "sel") -> str:
    collection = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    queries = SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l")
    assert len(queries) == 1
    return queries[0]


def _each(text: str, members: tuple[str, ...] = MEMBERS) -> list[str]:
    return [text.format(m=member) for member in members]


def _any(text: str) -> str:
    """Positive, any member matches: the member conditions joined with OR, in parentheses."""
    return "(" + " OR ".join(_each(text)) + ")"


def _none(text: str) -> str:
    """Negated: no member matches, the opposite member conditions joined with AND, without parentheses."""
    return " AND ".join(_each(text))


def _every(text: str) -> str:
    return "(" + " AND ".join(_each(text)) + ")"


def _some(text: str) -> str:
    return "(" + " OR ".join(_each(text)) + ")"


# For each shape: the sel body, then the text for sel and for not sel.
SHAPES: dict[str, tuple[str, str, str]] = {
    "string": ("namespace: abc", _any('{m} = "abc" nocase'), _none('{m} != "abc" nocase')),
    "cased": ("namespace|cased: Abc", _any('{m} = "Abc"'), _none('{m} != "Abc"')),
    "contains": ("namespace|contains: abc", _any("{m} = /abc/ nocase"), _none("{m} != /abc/ nocase")),
    "re": ("namespace|re: 'a.c'", _any("{m} = /a.c/"), _none("{m} != /a.c/")),
    "number": ("namespace: 5", _any('{m} = "5" nocase'), _none('{m} != "5" nocase')),
    "cidr": (
        "namespace|cidr: 10.0.0.0/8",
        _any('net.ip_in_range_cidr({m}, "10.0.0.0/8")'),
        _none('(NOT net.ip_in_range_cidr({m}, "10.0.0.0/8"))'),
    ),
    "null": ("namespace: null", _every('{m} = ""'), _some('{m} != ""')),
    "empty": ("namespace: ''", _every('{m} = "" nocase'), _some('{m} != "" nocase')),
    "exists true": ("namespace|exists: true", _any('{m} != ""'), _none('{m} = ""')),
    "exists false": ("namespace|exists: false", _every('{m} = ""'), _some('{m} != ""')),
    "list": (
        "namespace|contains: [a, b]",
        _any("{m} = /a|b/ nocase"),
        " AND ".join(_each("({m} != /a/ nocase AND {m} != /b/ nocase)")),
    ),
    "all": (
        "namespace|contains|all: [a, b]",
        _any("{m} = /a/ nocase") + " AND " + _any("{m} = /b/ nocase"),
        "(" + _none("{m} != /a/ nocase") + ") OR (" + _none("{m} != /b/ nocase") + ")",
    ),
    "windash": (
        "namespace|windash: '-a'",
        " OR ".join(_any('{m} = "' + dash + 'a" nocase') for dash in "-/\u2013\u2014\u2015"),
        " AND ".join(_none('{m} != "' + dash + 'a" nocase') for dash in "-/\u2013\u2014\u2015"),
    ),
}


@pytest.mark.parametrize("shape", SHAPES)
def test_each_shape_alone(shape: str):
    sel, positive, negated = SHAPES[shape]
    # The events: line is put in parentheses only where it has an OR outside them (#102), never twice.
    assert _yara_l(sel) == _rule_text(query_line(positive))
    assert _yara_l(sel, "not sel") == _rule_text(query_line(negated))


def _in_and(text: str) -> str:
    # In an AND, a text with an OR outside parentheses gets them; a positive expansion is one (#16).
    return f"({text})" if has_or_outside_parentheses(text) else text


@pytest.mark.parametrize("shape", SHAPES)
def test_each_shape_in_and_and_or(shape: str):
    sel, positive, negated = SHAPES[shape]
    assert _yara_l(sel, "sel and other") == _rule_text(query_line(f"{_in_and(positive)} AND {OTHER}"))
    assert _yara_l(sel, "not sel and other") == _rule_text(query_line(f"{_in_and(negated)} AND {OTHER}"))
    # In an OR, an AND gets parentheses, and so does every negated condition, even one that has its own.
    positive_in_or = f"({positive})" if shape == "all" else positive
    assert _yara_l(sel, "sel or other") == _rule_text(f"({positive_in_or} OR {OTHER})")
    assert _yara_l(sel, "not sel or other") == _rule_text(f"(({negated}) OR {OTHER})")


def test_the_default_format_keeps_the_alias():
    collection = SigmaCollection.from_yaml(RULE.format(sel="namespace: abc", condition="not sel"))
    assert SecOpsBackend(secops_udm_pipeline()).convert(collection) == ['namespace != "abc" nocase']


def test_hash_in_a_process_creation_rule():
    rule = """
title: Alias
logsource: {category: process_creation, product: windows}
detection:
    sel: {Hashes: 'abc'}
    condition: sel
"""
    members = SecOpsBackend.udm_schema["GroupedFields"]["hash"]
    assert len(members) == 13
    line = any_value("(" + " OR ".join(f'$event1.{member} = "abc" nocase' for member in members) + ")")
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), "yara_l") == [
        'rule sigma_alias {\n  meta:\n    rule_name = "Alias"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        f"    {line}\n\n  condition:\n    $event1\n}}"
    ]


@pytest.mark.parametrize(
    ("sel", "message"),
    [
        (
            "namespace|gt: 5",
            "A comparison (|gt) can't be used on the string field 'namespace': SecOps compares a string field only "
            "as text, not by size",
        ),
        (
            "namespace: 9007199254740993",
            "Value '9007199254740992.0' can't be used on the string field 'namespace': the number is too large for "
            "pySigma to hold as a whole number, so it was read as an inexact floating-point number; quote it in "
            "the rule so its exact digits are used",
        ),
    ],
)
@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_rejected_value_names_the_alias_in_both_formats(sel: str, message: str, output_format: str):
    collection = SigmaCollection.from_yaml(RULE.format(sel=sel, condition="sel"))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(collection, output_format)
    assert str(error.value) == message


class _MixedBackend(SecOpsBackend):
    """A schema whose alias namespace has a string member and a numeric one, as no alias in the bundled one has."""

    udm_schema = copy.deepcopy(SecOpsBackend.udm_schema)
    udm_schema["GroupedFields"]["namespace"] = ["principal.namespace", "target.port"]


def _mixed(sel: str, condition: str = "sel") -> str:
    collection = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    return _MixedBackend(secops_udm_pipeline()).convert(collection, "yara_l")[0]


@pytest.mark.parametrize(
    ("sel", "condition", "line"),
    [
        ("namespace: 80", "sel", '($event1.principal.namespace = "80" nocase OR $event1.target.port = 80)'),
        ("namespace: 80", "not sel", '$event1.principal.namespace != "80" nocase AND $event1.target.port != 80'),
        ("namespace: null", "sel", '($event1.principal.namespace = "" AND $event1.target.port = 0)'),
        # A list isn't written as one regular expression per member, which a numeric member can't take: each value
        # is written by itself, each member through its own writer.
        (
            "namespace: [80, 443]",
            "sel",
            '(($event1.principal.namespace = "80" nocase OR $event1.target.port = 80) OR '
            '($event1.principal.namespace = "443" nocase OR $event1.target.port = 443))',
        ),
        (
            "namespace: [80, 443]",
            "not sel",
            '$event1.principal.namespace != "80" nocase AND $event1.target.port != 80 AND '
            '$event1.principal.namespace != "443" nocase AND $event1.target.port != 443',
        ),
    ],
)
def test_each_member_gets_its_own_writer(sel: str, condition: str, line: str):
    assert _mixed(sel, condition) == _rule_text(line)


# Sample values for the three members: each value, a near miss and an empty value, so events where the members
# differ tell an OR from an AND.
MEMBER_VALUES = ["abc", "Abc", "xabcx", "a", "", "10.1.1.1"]
NAMESPACE = {"namespace": tuple(member.removeprefix("$event1.") for member in MEMBERS)}
EVENTS: list[Event] = [
    {**dict(zip(NAMESPACE["namespace"], combo, strict=True)), "principal.hostname": host}
    for combo in itertools.product(MEMBER_VALUES, repeat=3)
    for host in ("h", "x")
]

ORACLE_SHAPES = {
    "string": "namespace: abc",
    "cased": "namespace|cased: Abc",
    "contains": "namespace|contains: abc",
    "re": "namespace|re: '^a.c$'",
    "null": "namespace: null",
    "empty": "namespace: ''",
    "exists true": "namespace|exists: true",
    "exists false": "namespace|exists: false",
    "list": "namespace|contains: [bc, x]",
    "all": "namespace|contains|all: [a, c]",
    "list with empty": "namespace: [abc, '']",
    "list with star": "namespace: ['*', abc]",
    "list with regex characters": "namespace: ['a.c', 'a+c', x]",
    "list of endswith values": "namespace|endswith: [bc, x]",
    "list with contains empty": "namespace|contains: ['', bc]",
    "re list matching empty": "namespace|re: ['^a*$', x]",
}


@pytest.mark.parametrize(
    "condition", ["sel", "not sel", "sel and other", "not sel and other", "sel or other", "not sel or other"]
)
@pytest.mark.parametrize("shape", ORACLE_SHAPES)
def test_the_events_line_matches_the_rule_on_events_whose_members_differ(shape: str, condition: str):
    collection = SigmaCollection.from_yaml(RULE.format(sel=ORACLE_SHAPES[shape], condition=condition))
    rule_text = SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l")[0]
    line = rule_text.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    tree = rule.detection.parsed_condition[0].parsed
    assert list(disagreements(tree, line, EVENTS, NAMESPACE)) == []


FIELD_EXPRESSION = ProcessingPipeline(
    [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %{id}"))]
)


def test_a_query_expression_is_written_for_each_member_and_refused_under_not_when_not_a_lookup():
    rule = RULE.format(sel="namespace|expand: '%admins%'", condition="{condition}")
    collection = SigmaCollection.from_yaml(rule.format(condition="sel"))
    backend = SecOpsBackend(secops_udm_pipeline() + FIELD_EXPRESSION)
    assert backend.convert(collection, "yara_l") == [
        _rule_text("(" + " OR ".join(f"({member} = %admins)" for member in MEMBERS) + ")")
    ]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        backend.convert(SigmaCollection.from_yaml(rule.format(condition="not sel")), "yara_l")
    assert str(error.value) == (
        "A negated query expression on the field 'namespace' isn't supported by the SecOps backend. Under "
        '"not" it writes only a data table or reference list lookup, with exactly the text "{field} in %{id}", '
        '"{field} in regex %{id}" (either can end in " nocase") or "{field} in cidr %{id}", and a list name of '
        'ASCII letters, digits and "_", with at most one "." before a column name'
    )


# Each value by itself, positive and negated (the single-value forms in SHAPES).
EMPTY = (_every('{m} = "" nocase'), _some('{m} != "" nocase'))
SET = (_any('{m} != ""'), _none('{m} = ""'))
EXACT_ABC = (_any('{m} = "abc" nocase'), _none('{m} != "abc" nocase'))
CONTAINS_BC = (_any("{m} = /bc/ nocase"), _none("{m} != /bc/ nocase"))


@pytest.mark.parametrize(
    ("sel", "parts"),
    [
        ("namespace: ['', abc]", [EMPTY, EXACT_ABC]),
        ("namespace: [abc, '']", [EXACT_ABC, EMPTY]),
        # "*" alone means that the field is set: some member is (#187).
        ("namespace: ['*', abc]", [SET, EXACT_ABC]),
        ("namespace: ['**', abc]", [SET, EXACT_ABC]),
        ("namespace: [abc, '*']", [EXACT_ABC, SET]),
        ("namespace|contains: ['', bc]", [SET, CONTAINS_BC]),
        # A |re list is never a value list (pySigma builds them only from strings and numbers), so a pattern that
        # matches the empty string stays one pattern per value.
        (
            "namespace|re: ['a*', x]",
            [(_any("{m} = /a*/"), _none("{m} != /a*/")), (_any("{m} = /x/"), _none("{m} != /x/"))],
        ),
    ],
)
def test_a_list_with_a_value_that_isnt_a_part_of_a_pattern_is_written_value_by_value(
    sel: str, parts: list[tuple[str, str]]
):
    # On an alias, '' means that no member is set, which "^$" on each member doesn't say, so each value is written
    # by itself, in its own form.
    assert _yara_l(sel) == _rule_text("(" + " OR ".join(positive for positive, _ in parts) + ")")
    assert _yara_l(sel, "not sel") == _rule_text(" AND ".join(negated for _, negated in parts))


# The regular expression characters a value without wildcards can hold (#28). Each is escaped, so a value that
# contains one stays in the list and matches only its own text.
REGEX_CHARACTERS = ".+^$[](){}|"


def _negated_lists(parts: list[str]) -> str:
    """Each member's negated list: one != per value, joined with AND, the members' groups joined with AND."""
    return " AND ".join(_each("(" + " AND ".join("{m} != /" + part + "/ nocase" for part in parts) + ")"))


@pytest.mark.parametrize("character", REGEX_CHARACTERS)
def test_a_list_value_with_a_regex_character_stays_in_the_list_escaped(character: str):
    # "a|b" or "a{0}b" would match other text unescaped, and "a(b" isn't a pattern at all; escaped, the value's part
    # of the list's pattern matches only its own text, anchored at both ends (#18, #28).
    escaped = "^a\\" + character.replace("{", "{{").replace("}", "}}") + "b$"
    sel = 'namespace: ["a' + character + 'b", abc]'
    assert _yara_l(sel) == _rule_text(_any("{m} = /" + escaped + "|^abc$/ nocase"))
    assert _yara_l(sel, "not sel") == _rule_text(_negated_lists([escaped, "^abc$"]))


def test_list_values_that_match_only_their_own_text_stay_one_list():
    # Every regular expression character and "/" is escaped in the list's pattern, and each value is anchored at both
    # ends; a number and a hex digest have no regular expression character. Each matches only its own text, so the
    # list stays one list.
    sel = "namespace: ['a\\*b', 'c\\?d', 'e\\f', 'g/h', 'i\"j', 5, d41d8cd98f00b204e9800998ecf8427e, abc]"
    parts = [
        "^a\\*b$",
        "^c\\?d$",
        "^e\\\\f$",
        "^g\\/h$",
        '^i"j$',
        "^5$",
        "^d41d8cd98f00b204e9800998ecf8427e$",
        "^abc$",
    ]
    assert _yara_l(sel) == _rule_text(_any("{m} = /" + "|".join(parts) + "/ nocase"))
    assert _yara_l(sel, "not sel") == _rule_text(_negated_lists(parts))


def test_a_list_value_with_an_unreplaced_placeholder_gets_pysigmas_error():
    # The same error pySigma's own writers raise.
    with pytest.raises(SigmaPlaceholderError) as error:
        _yara_l("namespace|expand: ['%foo%', abc]")
    assert str(error.value) == "Attempt to convert unhandled placeholder 'foo' into query."


def test_a_list_whose_values_cant_match_an_empty_string_stays_one_list():
    # '?*' needs at least one character: its part of the list's regular expression is "^.", which an empty string
    # doesn't match.
    assert _yara_l("namespace: ['?*', abc]") == _rule_text(_any("{m} = /^.|^abc$/ nocase"))


def test_an_empty_text_part_beside_a_wildcard_is_not_text():
    # A hand-built value whose parts are an empty string and "*" (pySigma's own concatenation drops the empty part).
    # The empty part is no text, so the value is only a wildcard, which the list writer writes as "^" when it is
    # called directly. In a conversion a pipeline step replaces such a value (#187).
    value = SigmaString("")
    value.s = ["", SpecialChars.WILDCARD_MULTI]
    assert SecOpsBackend._is_empty_string(value) is False
    backend = SecOpsBackend(secops_udm_pipeline())
    state = ConversionState()
    assert backend.convert_value_for_in_expression(value, state) == "^"
    # Real text next to the wildcard stays in the list too.
    value.s = ["a", SpecialChars.WILDCARD_MULTI]
    assert SecOpsBackend._is_empty_string(value) is False
    assert backend.convert_value_for_in_expression(value, state) == "^a"
    # An empty part after the wildcard is no text either.
    value.s = ["a", SpecialChars.WILDCARD_MULTI, ""]
    assert backend.convert_value_for_in_expression(value, state) == "^a"
    # The empty string itself is the pattern "^$", which matches only an empty value.
    assert backend.convert_value_for_in_expression(SigmaString(""), state) == "^$"
    # The empty string has no wildcard beside it, so it is written by itself.
    assert SecOpsBackend._is_empty_string(SigmaString("")) is True
    # So is a value whose only part is an empty one, as a step added after the backend's own can leave it.
    value.s = [""]
    assert SecOpsBackend._is_empty_string(value) is True
    # A placeholder no pipeline replaced isn't the empty string.
    value.s = [Placeholder("foo")]
    assert SecOpsBackend._is_empty_string(value) is False


def test_a_pipeline_that_empties_a_text_part_beside_a_wildcard_leaves_a_star():
    # "pre*" with "pre" removed has the parts "" and "*", which mean "*": the field is set (#187).
    pipeline = secops_udm_pipeline() + ProcessingPipeline([ProcessingItem(RemoveText())])
    for sel, positive, negated in (
        ("namespace: ['pre*', abc]", f"({SET[0]} OR {EXACT_ABC[0]})", f"{SET[1]} AND {EXACT_ABC[1]}"),
        ("namespace: 'pre*'", *SET),
    ):
        for condition, text in (("sel", positive), ("not sel", negated)):
            collection = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
            assert SecOpsBackend(pipeline).convert(collection, "yara_l") == [_rule_text(text)]


USER_MEMBERS = tuple(f"$event1.{member}" for member in SecOpsBackend.udm_schema["GroupedFields"]["user"])
FILTER_RULE = """
title: Alias
logsource:
    product: nosuchproduct
detection:
    selection:
        principal.hostname: h
    filter_main_system:
        user|contains: SYSTEM
    filter_main_empty:
        user: ''
    condition: selection and not 1 of filter_main_*
"""


def test_a_filter_on_an_empty_user_excludes_only_events_with_no_user():
    collection = SigmaCollection.from_yaml(FILTER_RULE)
    rule_text = SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l")[0]
    no_system = every_value(" AND ".join(_each("{m} != /SYSTEM/ nocase", USER_MEMBERS)))
    some_user = any_value("(" + " OR ".join(_each('{m} != "" nocase', USER_MEMBERS)) + ")")
    assert rule_text == _rule_text(f"{OTHER} AND {no_system} AND {some_user}")
    line = rule_text.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    members = tuple(member.removeprefix("$event1.") for member in USER_MEMBERS)
    empty = dict.fromkeys(members, "")
    events: list[Event] = [
        {**empty, "principal.hostname": "h"},
        {**empty, "principal.hostname": "h", "principal.user.userid": "alice"},
        {**empty, "principal.hostname": "h", "target.user.userid": "SYSTEM"},
        {**empty, "principal.hostname": "h", "principal.user.userid": "alice", "src.user.userid": "SYSTEM"},
    ]
    assert list(disagreements(rule.detection.parsed_condition[0].parsed, line, events, {"user": members})) == []


def test_a_bad_event_variable_on_an_alias_list_is_reported_as_written():
    # Without the secops pipeline nothing checks the name before the backend. The list on the alias is rejected with
    # the name the rule wrote, not one of the member names built from it.
    rule = RULE.format(sel="$bad-x.namespace: [a, b]", condition="sel")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(ProcessingPipeline()).convert(SigmaCollection.from_yaml(rule))
    assert str(error.value) == (
        "Field name '$bad-x.namespace' can't be used in a SecOps query: field names may contain only ASCII letters, "
        "digits and underscores, in dot-separated parts that don't start with a digit, and one quoted key in brackets "
        'at the end for a map field, such as additional.fields["key"]'
    )


def test_a_value_a_member_rejects_names_the_rule_file(tmp_path: Path):
    # The alias takes the string, and the numeric member target.port rejects it. A detection item's location holds
    # only the file, and pySigma 2.5.0 fills in the same file for an error raised without one, so this passes with or
    # without the member condition's copy of the location; it guards against an error that names no file.
    path = tmp_path / "rule.yml"
    path.write_text(RULE.format(sel="namespace: abc", condition="sel"), encoding="utf-8")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _MixedBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([path]), "yara_l")
    assert str(error.value) == (
        "Value 'abc' can't be used on the numeric field 'target.port' (int32): write a whole number from 0 to "
        f"2147483647 in decimal digits, without a sign, spaces or leading zeros in {path}"
    )
    assert error.value.source is not None
    assert error.value.source.path == path
