"""Conditions on bool fields: fields whose type in udm_field_schema.json is bool (#93).

On a SecOps tenant network.is_proxy = "true" is rejected, = true finds only events where the field is true, and
= false finds events where it is unset as well as false (#55). Google documents "Boolean fields accept true or false
(case-insensitive, no quotes required)" and false as a boolean's zero value. So the backend writes every condition on
a bool field as field = true or field = false, and a negated one with the opposite literal, never with !=. true and
the strings 'true' and 'false' are those literals; false, null, an empty string and exists: false are false; exists:
true is true; every other value is rejected.

Every expected query below is compared whole, in both output formats and under four conditions.
"""

import json
import re
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.field_types import udm_field_type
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

B = "network.is_proxy"
USER = 'principal.user.userid = "alice" nocase'


def _convert(sel: str, condition: str, output_format: str) -> str:
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    queries = SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert len(queries) == 1
    return queries[0]


def _expected(query: str, output_format: str) -> str:
    if output_format == "default":
        return f'metadata.event_type = "NETWORK_CONNECTION" AND {query_line(query)}'
    return YARA_L.format(
        query=query_line(re.sub(r"\b(network\.is_proxy|principal\.user\.userid)\b", r"$event1.\1", query))
    )


def _under(condition: str, positive: str, negated: str) -> str:
    """The query for a condition, given the text written for sel and for not sel."""
    return {
        "sel": positive,
        "not sel": negated,
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": f"{USER} OR ({negated})",
    }[condition]


TRUE = (f"{B} = true", f"{B} = false")
FALSE = (f"{B} = false", f"{B} = true")

# The sel section, and the text written for sel and for not sel.
WRITTEN: dict[str, tuple[str, tuple[str, str]]] = {
    "true": (f"{B}: true", TRUE),
    "false": (f"{B}: false", FALSE),
    "string true": (f"{B}: 'true'", TRUE),
    "string True": (f"{B}: 'True'", TRUE),
    "string TRUE": (f"{B}: 'TRUE'", TRUE),
    "cased string true": (f"{B}|cased: 'true'", TRUE),
    "string false": (f"{B}: 'false'", FALSE),
    "string FALSE": (f"{B}: 'FALSE'", FALSE),
    "null": (f"{B}: null", FALSE),
    "empty string": (f"{B}: ''", FALSE),
    "exists false": (f"{B}|exists: false", FALSE),
    "exists true": (f"{B}|exists: true", TRUE),
    # "*" alone means that the field is set (#187).
    "star": (f"{B}: '*'", TRUE),
    "contains empty string": (f"{B}|contains: ''", TRUE),
    # A list is one comparison per value, joined with OR (AND once negated).
    "list": (f"{B}: [true, 'false']", (f"({B} = true OR {B} = false)", f"{B} = false AND {B} = true")),
    "list of one spelling": (f"{B}: ['true', 'TRUE']", (f"({B} = true OR {B} = true)", f"{B} = false AND {B} = false")),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", WRITTEN)
def test_bool_is_written_as_a_literal(row: str, condition: str, output_format: str) -> None:
    sel, (positive, negated) = WRITTEN[row]
    assert _convert(sel, condition, output_format) == _expected(_under(condition, positive, negated), output_format)


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
def test_all_modifier_joins_the_values_with_and(condition: str, output_format: str) -> None:
    positive = f"{B} = true AND {B} = false"
    expected = {
        "sel": positive,
        "not sel": f"({B} = false) OR ({B} = true)",
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": f"{USER} OR (({B} = false) OR ({B} = true))",
    }[condition]
    assert _convert(f"{B}|all: [true, 'false']", condition, output_format) == _expected(expected, output_format)


def test_yara_l_query_for_a_negated_bool_in_full() -> None:
    # One case written out without the helpers above.
    assert _convert(f"{B}: true", "other or not sel", "yara_l") == (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "NETWORK_CONNECTION"\n'
        '    ($event1.principal.user.userid = "alice" nocase OR ($event1.network.is_proxy = false))'
        "\n\n  condition:\n    $event1\n}"
    )


_COMPARISON = re.compile(r" (=|!=|<|<=|>|>=) (\S+)( nocase)?")


@FORMATS
@pytest.mark.parametrize("row", WRITTEN)
def test_bool_field_never_gets_not_equal_quotes_or_nocase(row: str, output_format: str) -> None:
    # Both halves: every row writes at least one comparison on the bool field, and every one of them is
    # "= true" or "= false" with nothing after it.
    sel = WRITTEN[row][0]
    for condition in CONDITIONS:
        query = _convert(sel, condition, output_format)
        found = 0
        for match in re.finditer(r"network\.is_proxy(?=[ ])", query):
            comparison = _COMPARISON.match(query, match.end())
            assert comparison is not None, query
            operator, value, nocase = comparison.groups()
            assert operator == "=", query
            assert value.rstrip(")") in ("true", "false"), query
            assert nocase is None, query
            found += 1
        assert found > 0, query
    # No other text is added: in the part of the query written for sel, removing the bool comparisons leaves only
    # parentheses, AND and OR, so no quotes, slashes or "nocase".
    before, after = _expected("\0", output_format).split("\0")
    for condition in ("sel", "not sel"):
        query = _convert(sel, condition, output_format)
        assert query.startswith(before) and query.endswith(after), query
        body = query[len(before) : len(query) - len(after)]
        rest = re.sub(r"(?:\$event1\.)?network\.is_proxy = (?:true|false)", "", body)
        assert re.fullmatch(r"[() ]*(?:(?:AND|OR)[() ]*)*", rest), query


def _rejected(shown: str) -> str:
    return (
        f"{shown} can't be used on the boolean field {B!r}: the SecOps backend writes only true, false, the strings "
        "'true' and 'false', null and exists on a boolean field"
    )


# The sel section, and the whole error message.
REJECTED: dict[str, tuple[str, str]] = {
    "zero": (f"{B}: 0", _rejected("Value '0'")),
    "one": (f"{B}: 1", _rejected("Value '1'")),
    "number": (f"{B}: 5", _rejected("Value '5'")),
    "string zero": (f"{B}: '0'", _rejected("Value '0'")),
    "string one": (f"{B}: '1'", _rejected("Value '1'")),
    "yes": (f"{B}: 'yes'", _rejected("Value 'yes'")),
    "word": (f"{B}: 'truest'", _rejected("Value 'truest'")),
    "padded": (f"{B}: ' true'", _rejected("Value ' true'")),
    "trailing newline": (f'{B}: "true\\n"', _rejected("Value 'true\\n'")),
    "wildcard": (f"{B}: 'tr*'", _rejected("Value 'tr*'")),
    "any text": (f"{B}: '?*'", _rejected("Value '?*'")),
    "single character wildcard": (f"{B}: 'tru?'", _rejected("Value 'tru?'")),
    "contains": (f"{B}|contains: 'true'", _rejected("Value '*true*'")),
    "startswith": (f"{B}|startswith: 'true'", _rejected("Value 'true*'")),
    "endswith": (f"{B}|endswith: 'true'", _rejected("Value '*true'")),
    # The long s (U+017F) folds to "s" in some case-insensitive comparisons; it isn't plain ASCII.
    "non-ASCII spelling": (f"{B}: 'falſe'", _rejected("Value 'falſe'")),
    "fullwidth spelling": (f"{B}: 'ｔｒｕｅ'", _rejected("Value 'ｔｒｕｅ'")),
    "regular expression": (f"{B}|re: 'true'", _rejected("A SigmaRegularExpression value")),
    "cidr": (f"{B}|cidr: 10.0.0.0/8", _rejected("A SigmaCIDRExpression value")),
    "lt": (f"{B}|lt: 1", _rejected("A SigmaCompareExpression value")),
    "gt": (f"{B}|gt: 0", _rejected("A SigmaCompareExpression value")),
    "field reference": (f"{B}|fieldref: User", _rejected("A field reference (|fieldref)")),
    "list with a rejected value": (f"{B}: [true, 1]", _rejected("Value '1'")),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", REJECTED)
def test_other_values_are_rejected(row: str, condition: str, output_format: str) -> None:
    sel, message = REJECTED[row]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(sel, condition, output_format)
    assert str(error.value) == message
    assert "$event1" not in str(error.value)


@FORMATS
def test_the_error_carries_the_rule_source(output_format: str, tmp_path: Path) -> None:
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    rule = SigmaCollection.from_yaml(RULE.format(sel=f"{B}: 1", condition="sel"), source=source)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert error.value.source == source


def test_the_field_used_in_these_tests_is_a_bool_in_the_schema() -> None:
    schema = json.loads((Path(__file__).parent.parent / "sigma/pipelines/secops/udm_field_schema.json").read_text())
    field_type = udm_field_type(B, schema)
    assert field_type is not None and field_type.kind == "bool"


def test_a_boolean_on_a_string_field_still_takes_the_generic_path() -> None:
    # Only bool fields have a writer for a boolean value: another field keeps the existing error (#89 covers the
    # enum case).
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert("Image: true", "sel", "default")
    assert str(excinfo.value) == "Boolean value True not supported by the backend."
