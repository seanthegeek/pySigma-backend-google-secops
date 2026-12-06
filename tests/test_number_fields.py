"""Conditions on numeric fields: fields whose type in udm_field_schema.json is int32, int64, uint32, uint64, float or
double (#83).

SecOps rejects a quoted value and a regular expression on a numeric field (#55), and Google documents number
literals without quotes, non-negative only. So the backend writes every condition on a numeric field as
field <operator> <number>, in plain decimal digits: a value list becomes one = comparison per value instead of a
regular expression (which also matched 8080 for 80, AttackIQ#10), and null, an empty string and exists compare with
0, a number's zero value. SecOps compares an unset numeric field as 0 (#55), so a comparison whose range includes 0
(|lt, |lte, |gte: 0) also requires field != 0, and |lt: 0 and |lte: 0 are rejected. A value that isn't a
non-negative number the field's type can hold, and every value type other than numbers, strings of digits,
comparisons, null and exists, is rejected.

Every expected query below is compared whole, in both output formats and under four conditions.
"""

import re

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation
from sigma.pipelines.secops import secops_udm_pipeline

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
    '\nrule sigma_t {{\n  meta:\n    rule_name = "t"\n\n  events:\n'
    '    ($event1.metadata.event_type = "NETWORK_CONNECTION")\n    ({query})'
    "\n\n  condition:\n    $event1\n}}\n    "
)

# One field of each numeric type in the schema. DestinationPort is mapped to target.port; the others are UDM names
# used directly.
INT32 = "target.port"
INT64 = "network.received_packets"
UINT32 = "network.dns.id"
UINT64 = "network.sent_bytes"
FLOAT = "security_result.risk_score"
DOUBLE = "security_result.verdict_info.ml_priority_score"
NUMERIC_FIELDS = (INT32, INT64, UINT32, UINT64, FLOAT, DOUBLE)
# A grouped field, whose members are all strings, so it keeps the writers for strings.
PROCESS_ID = "process_id"
USER = 'principal.user.userid = "alice" nocase'


def _convert(sel: str, condition: str, output_format: str) -> str:
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    queries = SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert len(queries) == 1
    return queries[0]


_FIELD_NAMES = re.compile(
    r"\b(" + "|".join(re.escape(f) for f in (*NUMERIC_FIELDS, PROCESS_ID)) + r"|principal\.user\.userid)\b"
)


def _expected(query: str, output_format: str) -> str:
    if output_format == "default":
        return f'(metadata.event_type = "NETWORK_CONNECTION") AND ({query})'
    return YARA_L.format(query=_FIELD_NAMES.sub(r"$event1.\1", query))


def _under(condition: str, positive: str, negated: str) -> str:
    """The query for a condition, given the text written for sel and for not sel."""
    return {
        "sel": positive,
        "not sel": negated,
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": f"{USER} OR ({negated})",
    }[condition]


def _is(field: str, number: str) -> tuple[str, str]:
    """The positive and negated text for field = number."""
    return f"{field} = {number}", f"{field} != {number}"


# The sel section, and the text written for sel and for not sel.
WRITTEN: dict[str, tuple[str, tuple[str, str]]] = {
    "number": ("DestinationPort: 443", _is(INT32, "443")),
    # A string of digits is written as the same number, without quotes.
    "string of digits": ("DestinationPort: '443'", _is(INT32, "443")),
    "cased string of digits": ("DestinationPort|cased: '443'", _is(INT32, "443")),
    "zero": ("DestinationPort: 0", _is(INT32, "0")),
    "string zero": ("DestinationPort: '0'", _is(INT32, "0")),
    # A list is one = comparison per value, not /443|8443/ (which also matched 4430, AttackIQ#10).
    "list": (
        "DestinationPort: [443, '8443']",
        (f"({INT32} = 443 OR {INT32} = 8443)", f"{INT32} != 443 AND {INT32} != 8443"),
    ),
    # SecOps compares an unset numeric field as 0 (#55), and a Sigma comparison doesn't match a missing field. So a
    # comparison whose range includes 0 also requires "!= 0", and its negation includes "= 0", in parentheses.
    "lt": (
        "DestinationPort|lt: 1024",
        (f"({INT32} < 1024 AND {INT32} != 0)", f"({INT32} >= 1024 OR {INT32} = 0)"),
    ),
    "lt 1": ("DestinationPort|lt: 1", (f"({INT32} < 1 AND {INT32} != 0)", f"({INT32} >= 1 OR {INT32} = 0)")),
    "lte": (
        "DestinationPort|lte: 1024",
        (f"({INT32} <= 1024 AND {INT32} != 0)", f"({INT32} > 1024 OR {INT32} = 0)"),
    ),
    "gte 0": ("DestinationPort|gte: 0", (f"{INT32} != 0", f"{INT32} = 0")),
    # A range that doesn't include 0 is written as it is.
    "gt": ("DestinationPort|gt: 1024", (f"{INT32} > 1024", f"{INT32} <= 1024")),
    "gt 0": ("DestinationPort|gt: 0", (f"{INT32} > 0", f"{INT32} <= 0")),
    "gte": ("DestinationPort|gte: 1024", (f"{INT32} >= 1024", f"{INT32} < 1024")),
    "gte 1": ("DestinationPort|gte: 1", (f"{INT32} >= 1", f"{INT32} < 1")),
    "comparison on a float field": ("security_result.risk_score|gt: 0.5", (f"{FLOAT} > 0.5", f"{FLOAT} <= 0.5")),
    "lt on a float field": (
        "security_result.risk_score|lt: 0.5",
        (f"({FLOAT} < 0.5 AND {FLOAT} != 0)", f"({FLOAT} >= 0.5 OR {FLOAT} = 0)"),
    ),
    "gte 0 on a double field": (f"{DOUBLE}|gte: 0", (f"{DOUBLE} != 0", f"{DOUBLE} = 0")),
    # null, an empty string and exists compare with 0, a number's zero value.
    "null": ("DestinationPort: null", _is(INT32, "0")),
    "empty string": ("DestinationPort: ''", _is(INT32, "0")),
    "exists false": ("DestinationPort|exists: false", _is(INT32, "0")),
    "exists true": ("DestinationPort|exists: true", (f"{INT32} != 0", f"{INT32} = 0")),
    "null on a float field": ("security_result.risk_score: null", _is(FLOAT, "0")),
    # An expansion is written value by value; |windash leaves a value without a dash as it is.
    "windash": ("DestinationPort|windash: '443'", _is(INT32, "443")),
    # A timestamp part is a SigmaNumber, so it is still compared with the whole field (the known bug #64).
    "timestamp part": ("DestinationPort|hour: 3", _is(INT32, "3")),
    # The largest value of each integer type. int64's and uint64's are quoted: unquoted, pySigma reads them as
    # inexact floats (see REJECTED).
    "int32 maximum": ("DestinationPort: 2147483647", _is(INT32, "2147483647")),
    "int64 maximum": (f"{INT64}: '9223372036854775807'", _is(INT64, "9223372036854775807")),
    "uint32 maximum": (f"{UINT32}: 4294967295", _is(UINT32, "4294967295")),
    "uint64 maximum": (f"{UINT64}: '18446744073709551615'", _is(UINT64, "18446744073709551615")),
    # A uint64 above 2**53, quoted, keeps every digit.
    "uint64 above 2**53 quoted": (f"{UINT64}: '9007199254740993'", _is(UINT64, "9007199254740993")),
    # Floats keep their decimal text; a whole number is written without a fraction.
    "float": (f"{FLOAT}: 1.5", _is(FLOAT, "1.5")),
    "float string": (f"{FLOAT}: '0.25'", _is(FLOAT, "0.25")),
    "whole number on a float field": (f"{FLOAT}: 3", _is(FLOAT, "3")),
    "float maximum": (
        f"{FLOAT}: '340282346638528859811704183484516925440'",
        _is(FLOAT, "340282346638528859811704183484516925440"),
    ),
    "double": (f"{DOUBLE}: 2.5", _is(DOUBLE, "2.5")),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", WRITTEN)
def test_number_is_written_without_quotes(row: str, condition: str, output_format: str) -> None:
    sel, (positive, negated) = WRITTEN[row]
    assert _convert(sel, condition, output_format) == _expected(_under(condition, positive, negated), output_format)


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
def test_all_modifier_joins_the_values_with_and(condition: str, output_format: str) -> None:
    positive = f"{INT32} = 80 AND {INT32} = 443"
    expected = {
        "sel": positive,
        "not sel": f"({INT32} != 80) OR ({INT32} != 443)",
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": f"{USER} OR (({INT32} != 80) OR ({INT32} != 443))",
    }[condition]
    assert _convert("DestinationPort|all: [80, 443]", condition, output_format) == _expected(expected, output_format)


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
def test_grouped_field_keeps_the_string_writers(condition: str, output_format: str) -> None:
    # process_id stands for pid and product_specific_process_id fields, which are all strings in the schema, so a
    # value with a leading zero, which a numeric field rejects, is written as a quoted string.
    positive, negated = f'{PROCESS_ID} = "0443" nocase', f'{PROCESS_ID} != "0443" nocase'
    expected = _under(condition, positive, negated)
    assert _convert("ProcessId: '0443'", condition, output_format) == _expected(expected, output_format)


def test_yara_l_query_for_a_number_list_in_full() -> None:
    # One case written out without the helpers above.
    assert _convert("DestinationPort: [80, 443]", "other or not sel", "yara_l") == (
        '\nrule sigma_t {\n  meta:\n    rule_name = "t"\n\n  events:\n'
        '    ($event1.metadata.event_type = "NETWORK_CONNECTION")\n'
        '    ($event1.principal.user.userid = "alice" nocase OR '
        "($event1.target.port != 80 AND $event1.target.port != 443))"
        "\n\n  condition:\n    $event1\n}\n    "
    )


_COMPARISON = re.compile(r" (?:=|!=|<|<=|>|>=) ([^ ()]+)( nocase)?")


@FORMATS
@pytest.mark.parametrize("row", WRITTEN)
def test_numeric_field_never_gets_quotes_a_regex_or_nocase(row: str, output_format: str) -> None:
    # Both halves: every row writes at least one comparison on its numeric field, and every one of them has a bare
    # number with no nocase after it. The grouped-field test above shows the other writers do write quotes and nocase.
    sel = WRITTEN[row][0]
    for condition in CONDITIONS:
        query = _convert(sel, condition, output_format)
        found = 0
        for field in NUMERIC_FIELDS:
            for match in re.finditer(re.escape(field) + r"(?=[ ])", query):
                comparison = _COMPARISON.match(query, match.end())
                assert comparison is not None, query
                value, nocase = comparison.groups()
                assert re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value), query
                assert '"' not in value and "/" not in value
                assert nocase is None, query
                found += 1
        assert found > 0, query


def _unreadable(text: str, field: str = INT32, schema_type: str = "int32", maximum: int = 2**31 - 1) -> str:
    return (
        f"Value {text!r} can't be used on the numeric field {field!r} ({schema_type}): write a whole number from 0 to "
        f"{maximum} in decimal digits, without a sign, spaces or leading zeros"
    )


def _unreadable_decimal(text: str, field: str = FLOAT, schema_type: str = "float") -> str:
    return (
        f"Value {text!r} can't be used on the numeric field {field!r} ({schema_type}): write a number in decimal "
        "digits, with an optional decimal point and fraction, without a sign, an exponent, spaces or leading zeros"
    )


def _too_large(text: str, field: str, schema_type: str, maximum: str) -> str:
    return (
        f"Value {text!r} can't be used on the numeric field {field!r} ({schema_type}): it is larger than {maximum}, "
        "the largest value the field's type can hold"
    )


def _inexact(text: str, field: str, schema_type: str) -> str:
    return (
        f"Value {text!r} can't be used on the numeric field {field!r} ({schema_type}): the number is too large for "
        "pySigma to hold as a whole number, so it was read as an inexact floating-point number; quote it in the rule "
        "so its exact digits are used"
    )


def _exponent(text: str, field: str = FLOAT, schema_type: str = "float") -> str:
    return (
        f"Value {text!r} can't be used on the numeric field {field!r} ({schema_type}): pySigma read the number as a "
        "floating-point number that Python writes in exponent form, which the backend doesn't write; quote it in the "
        "rule, in decimal digits, so its exact digits are used"
    )


def _never_below_zero(field: str = INT32, schema_type: str = "int32") -> str:
    return (
        f"The comparison |lt: 0 can't be used on the numeric field {field!r} ({schema_type}): no value of the field "
        "is below 0, so the condition could never match"
    )


def _only_a_real_zero(field: str = INT32, schema_type: str = "int32") -> str:
    return (
        f"The comparison |lte: 0 can't be used on the numeric field {field!r} ({schema_type}): it matches only a "
        "field set to 0, and SecOps compares a numeric field that isn't set as 0, so a query can't tell the two "
        "apart; use the value 0 to match a field that is 0 or not set"
    )


def _wildcards(text: str) -> str:
    return (
        f"Value {text!r} has wildcards, which can't be used on the numeric field {INT32!r} (int32): SecOps compares a "
        "numeric field only with a number"
    )


def _rejected_type(type_name: str) -> str:
    return (
        f"A {type_name} value can't be used on the numeric field {INT32!r} (int32): the SecOps backend writes only "
        "numbers, comparisons with a number, null and exists on a numeric field"
    )


# The sel section, and the whole error message.
REJECTED: dict[str, tuple[str, str]] = {
    # Text that int() would accept, or that isn't plain decimal digits.
    "leading zero": ("DestinationPort: '0443'", _unreadable("0443")),
    "leading space": ("DestinationPort: ' 443'", _unreadable(" 443")),
    "trailing newline": ('DestinationPort: "443\\n"', _unreadable("443\n")),
    "plus sign": ("DestinationPort: '+5'", _unreadable("+5")),
    "exponent": ("DestinationPort: '1e3'", _unreadable("1e3")),
    "hex": ("DestinationPort: '0x10'", _unreadable("0x10")),
    "digit separator": ("DestinationPort: '1_000'", _unreadable("1_000")),
    "Arabic-Indic digits": ("DestinationPort: '٤٤٣'", _unreadable("٤٤٣")),
    "fullwidth digits": ("DestinationPort: '４４３'", _unreadable("４４３")),
    "word": ("DestinationPort: https", _unreadable("https")),
    # Negative numbers: YARA-L documents only non-negative literals.
    "negative number": ("DestinationPort: -1", _unreadable("-1")),
    "negative string": ("DestinationPort: '-1'", _unreadable("-1")),
    "negative comparison": ("DestinationPort|gt: -1", _unreadable("-1")),
    "negative float": (f"{FLOAT}: -1.5", _unreadable_decimal("-1.5")),
    # A fraction on an integer field.
    "fraction": ("DestinationPort: 1.5", _unreadable("1.5")),
    "fraction string": ("DestinationPort: '1.5'", _unreadable("1.5")),
    "fraction comparison": ("DestinationPort|lt: 1.5", _unreadable("1.5")),
    # Text a float field doesn't take.
    "float leading zero": (f"{FLOAT}: '01.5'", _unreadable_decimal("01.5")),
    "float exponent string": (f"{FLOAT}: '1e3'", _unreadable_decimal("1e3")),
    "float without leading digit": (f"{FLOAT}: '.5'", _unreadable_decimal(".5")),
    # pySigma writes a very small float in exponent form.
    "float in exponent form": (f"{FLOAT}: 0.0000001", _exponent("1e-07")),
    # One more than each type's maximum.
    "int32 maximum + 1": ("DestinationPort: 2147483648", _too_large("2147483648", INT32, "int32", "2147483647")),
    "int64 maximum + 1": (
        f"{INT64}: 9223372036854775808",
        _too_large("9223372036854775808", INT64, "int64", "9223372036854775807"),
    ),
    "int64 maximum + 1 quoted": (
        f"{INT64}: '9223372036854775808'",
        _too_large("9223372036854775808", INT64, "int64", "9223372036854775807"),
    ),
    "uint32 maximum + 1": (f"{UINT32}: 4294967296", _too_large("4294967296", UINT32, "uint32", "4294967295")),
    "uint64 maximum + 1": (
        f"{UINT64}: '18446744073709551616'",
        _too_large("18446744073709551616", UINT64, "uint64", "18446744073709551615"),
    ),
    "float maximum + 1": (
        f"{FLOAT}: '340282346638528859811704183484516925441'",
        _too_large("340282346638528859811704183484516925441", FLOAT, "float", "3.4028234663852886e+38"),
    ),
    "double above its maximum": (
        f"{DOUBLE}: '1{'0' * 309}'",
        _too_large("1" + "0" * 309, DOUBLE, "double", "1.7976931348623157e+308"),
    ),
    # pySigma turns a whole number above 2**53 that a float can't hold exactly into a float.
    "uint64 above 2**53 unquoted": (f"{UINT64}: 9007199254740993", _inexact("9007199254740992.0", UINT64, "uint64")),
    "uint64 maximum unquoted": (
        f"{UINT64}: 18446744073709551615",
        _inexact("1.8446744073709552e+19", UINT64, "uint64"),
    ),
    "int64 maximum unquoted": (f"{INT64}: 9223372036854775807", _inexact("9.223372036854776e+18", INT64, "int64")),
    "comparison above 2**53": (
        f"{UINT64}|lt: 18446744073709551615",
        _inexact("1.8446744073709552e+19", UINT64, "uint64"),
    ),
    # A whole number above 2**53 on a float field: pySigma's inexact float would be written as 9007199254740992.0.
    "float field above 2**53 unquoted": (f"{FLOAT}: 9007199254740993", _inexact("9007199254740992.0", FLOAT, "float")),
    "double field above 2**53 unquoted": (
        f"{DOUBLE}: 9007199254740993",
        _inexact("9007199254740992.0", DOUBLE, "double"),
    ),
    # |lt: 0 can never match, and |lte: 0 only a real 0, which SecOps can't tell from an unset field (#55).
    "lt 0": ("DestinationPort|lt: 0", _never_below_zero()),
    "lte 0": ("DestinationPort|lte: 0", _only_a_real_zero()),
    # pySigma reads 0.0 as the whole number 0.
    "lt 0.0 on a float field": (f"{FLOAT}|lt: 0.0", _never_below_zero(FLOAT, "float")),
    "lte 0 on a float field": (f"{FLOAT}|lte: 0", _only_a_real_zero(FLOAT, "float")),
    # Wildcards, including contains, startswith and endswith.
    "wildcard": ("DestinationPort: '44*'", _wildcards("44*")),
    "single-character wildcard": ("DestinationPort: '44?'", _wildcards("44?")),
    "contains": ("DestinationPort|contains: '44'", _wildcards("*44*")),
    "startswith": ("DestinationPort|startswith: '44'", _wildcards("44*")),
    "endswith": ("DestinationPort|endswith: '44'", _wildcards("*44")),
    # Every value type other than numbers, strings, comparisons, null and exists.
    "re": ("DestinationPort|re: '^443$'", _rejected_type("SigmaRegularExpression")),
    "cidr": ("DestinationPort|cidr: 10.0.0.0/8", _rejected_type("SigmaCIDRExpression")),
    "boolean": ("DestinationPort: true", _rejected_type("SigmaBool")),
    "field reference": ("DestinationPort|fieldref: User", _rejected_type("SigmaFieldReference")),
    # One bad value in a list rejects the rule, and the message names that value.
    "list with one bad value": ("DestinationPort: [80, '0443', 443]", _unreadable("0443")),
    # Each value of an expansion goes through the same checks: |base64offset gives base64 text.
    "base64offset": ("DestinationPort|base64offset: '443'", _unreadable("NDQz")),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", REJECTED)
def test_number_value_is_rejected_with_a_clean_error(row: str, condition: str, output_format: str) -> None:
    sel, message = REJECTED[row]
    # The message names the UDM field without the yara_l "$event1." prefix, so both formats give the same text.
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="^" + re.escape(message) + "$"):
        _convert(sel, condition, output_format)


@pytest.mark.parametrize(
    "sel",
    [
        "DestinationPort: '0443'",
        "DestinationPort: [80, '0443']",
        "DestinationPort|contains: '44'",
        "DestinationPort|re: '443'",
        f"{UINT64}: 18446744073709551615",
        f"{FLOAT}: 0.0000001",
        f"{UINT64}: '18446744073709551616'",
    ],
)
def test_rejection_names_the_rule_file(tmp_path, sel: str) -> None:
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition="sel"), source=source)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule)
    assert error.value.source == source
    assert str(error.value).endswith(f" in {tmp_path / 'rule.yml'}")
