"""A number on a string UDM field is written as a quoted string with nocase, as the same digits quoted in the rule
are (#84).

SecOps has no number to compare a string field with, so EventID: 4663 on metadata.product_event_type is the text
"4663", written exactly like EventID: '4663'. This holds for a field the schema types as a string and for a grouped
field whose members are all strings (process_id). A comparison (|lt, |lte, |gt, |gte) has no meaning on text and is
rejected, and so are a float that Python writes in exponent form and a whole number above 2**53 that pySigma read as
an inexact float, whose digits aren't what the author wrote, alone or in a list (#162). A list of numbers is a regular
expression with each number anchored, so it matches only those numbers (#28, #18); null, exists, strings, wildcards,
|re and |cidr keep their writers.
Fields the schema doesn't have keep the writers they had.

Every expected query below is compared whole, in both output formats and under four conditions.
"""

import re

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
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

# EventID is mapped to metadata.product_event_type, a string field. process_id is a grouped name whose members are
# all strings; ProcessId is mapped to it.
EVENT_TYPE = "metadata.product_event_type"
PROCESS_ID = "process_id"
USER = 'principal.user.userid = "alice" nocase'


def _convert(sel: str, condition: str, output_format: str) -> str:
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    queries = SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert len(queries) == 1
    return queries[0]


_FIELD_NAMES = re.compile(
    r"\b(" + "|".join(re.escape(f) for f in (EVENT_TYPE, PROCESS_ID)) + r"|principal\.user\.userid)\b"
)


def _process_id_texts(text: str, output_format: str) -> tuple[str, str]:
    """The positive and negated text for process_id compared with text, quoted and with nocase.

    In YARA-L the grouped alias is written as its member fields (#145): any member for the positive text, none for
    the negated one. The default format writes the members only for the negated text (#199).
    """
    variable = "" if output_format == "default" else "$event1."
    members = [variable + member for member in SecOpsBackend.udm_schema["GroupedFields"][PROCESS_ID]]
    negated = " AND ".join(f'{member} != "{text}" nocase' for member in members)
    if output_format == "default":
        return f'{PROCESS_ID} = "{text}" nocase', negated
    return "(" + " OR ".join(f'{member} = "{text}" nocase' for member in members) + ")", negated


def _expected(query: str, output_format: str) -> str:
    if output_format == "default":
        return f'metadata.event_type = "NETWORK_CONNECTION" AND {query_line(query)}'
    return YARA_L.format(query=query_line(_FIELD_NAMES.sub(r"$event1.\1", query)))


def _under(condition: str, positive: str, negated: str) -> str:
    """The query for a condition, given the text written for sel and for not sel."""
    return {
        "sel": positive,
        "not sel": negated,
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": f"{USER} OR ({negated})",
    }[condition]


def _quoted(field: str, text: str) -> tuple[str, str]:
    """The positive and negated text for a string field compared with text, quoted and with nocase."""
    return f'{field} = "{text}" nocase', f'{field} != "{text}" nocase'


# The sel section, and the text written for sel and for not sel.
WRITTEN: dict[str, tuple[str, tuple[str, str]]] = {
    "number": ("EventID: 4663", _quoted(EVENT_TYPE, "4663")),
    "zero": ("EventID: 0", _quoted(EVENT_TYPE, "0")),
    # The group's members are all strings, so a number on a grouped field is quoted too.
    "grouped field": ("ProcessId: 4", _quoted(PROCESS_ID, "4")),
    "float": ("EventID: 1.5", _quoted(EVENT_TYPE, "1.5")),
    # pySigma reads a float that equals a whole number as that whole number, so 4.0 and 10.0 lose their ".0": quote
    # a version-like value in the rule.
    "float equal to a whole number": ("EventID: 10.0", _quoted(EVENT_TYPE, "10")),
    "negative number": ("EventID: -5", _quoted(EVENT_TYPE, "-5")),
    "quoted number": ("EventID: '4663'", _quoted(EVENT_TYPE, "4663")),
    "quoted version": ("EventID: '10.0'", _quoted(EVENT_TYPE, "10.0")),
    "cased quoted number": ("EventID|cased: '4663'", (f'{EVENT_TYPE} = "4663"', f'{EVENT_TYPE} != "4663"')),
    # |all with numbers is one condition per number, each quoted.
    "all": (
        "EventID|all: [1, 2]",
        (
            f'{EVENT_TYPE} = "1" nocase AND {EVENT_TYPE} = "2" nocase',
            f'({EVENT_TYPE} != "1" nocase) OR ({EVENT_TYPE} != "2" nocase)',
        ),
    ),
    # A list of numbers is a regular expression with each number anchored, so it matches only that number, as a
    # single number does (#28, #18), and written negated as one != per value.
    "number list": (
        "EventID: [4624, 4625]",
        (
            f"{EVENT_TYPE} = /^4624$|^4625$/ nocase",
            f"({EVENT_TYPE} != /^4624$/ nocase AND {EVENT_TYPE} != /^4625$/ nocase)",
        ),
    ),
    # Everything that isn't a number is written as before.
    "null": ("EventID: null", (f'{EVENT_TYPE} = ""', f'{EVENT_TYPE} != ""')),
    "exists true": ("EventID|exists: true", (f'{EVENT_TYPE} != ""', f'{EVENT_TYPE} = ""')),
    "wildcard": ("EventID: '46*'", (f"{EVENT_TYPE} = /^46/ nocase", f"{EVENT_TYPE} != /^46/ nocase")),
    "startswith": ("EventID|startswith: '46'", (f"{EVENT_TYPE} = /^46/ nocase", f"{EVENT_TYPE} != /^46/ nocase")),
    "regex": ("EventID|re: '^46'", (f"{EVENT_TYPE} = /^46/", f"{EVENT_TYPE} != /^46/")),
    "cidr": (
        "EventID|cidr: '10.0.0.0/8'",
        (
            f'net.ip_in_range_cidr({EVENT_TYPE}, "10.0.0.0/8")',
            f'(NOT net.ip_in_range_cidr({EVENT_TYPE}, "10.0.0.0/8"))',
        ),
    ),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", WRITTEN)
def test_number_on_a_string_field_is_written_as_a_quoted_string(row: str, condition: str, output_format: str) -> None:
    sel, (positive, negated) = WRITTEN[row]
    if row == "grouped field":
        positive, negated = _process_id_texts("4", output_format)
    expected = _expected(_under(condition, positive, negated), output_format)
    assert _convert(sel, condition, output_format) == expected


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
def test_a_number_and_the_same_digits_quoted_give_the_same_query(condition: str, output_format: str) -> None:
    # Compared with each other and, so that two wrong outputs can't agree, with the expected text.
    number = _convert("EventID: 4663", condition, output_format)
    quoted = _convert("EventID: '4663'", condition, output_format)
    assert number == quoted == _expected(_under(condition, *_quoted(EVENT_TYPE, "4663")), output_format)


def test_yara_l_query_for_a_number_in_full() -> None:
    # One case written out without the helpers above.
    assert _convert("EventID: 4663", "other or not sel", "yara_l") == (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "NETWORK_CONNECTION"\n'
        '    ($event1.principal.user.userid = "alice" nocase OR '
        '($event1.metadata.product_event_type != "4663" nocase))'
        "\n\n  condition:\n    $event1\n}"
    )


def _exponent(text: str) -> str:
    return (
        f"Value {text!r} can't be used on the string field 'metadata.product_event_type': pySigma read the number as a "
        "floating-point number that Python writes in exponent form; quote it in the rule, in decimal digits, so its "
        "exact digits are used"
    )


def _inexact(text: str, field: str = EVENT_TYPE) -> str:
    return (
        f"Value {text!r} can't be used on the string field {field!r}: the number is too large for pySigma to hold as "
        "a whole number, so it was read as an inexact floating-point number; quote it in the rule so its exact digits "
        "are used"
    )


def _comparison(operator: str, field: str = EVENT_TYPE) -> str:
    return (
        f"A comparison (|{operator}) can't be used on the string field {field!r}: SecOps compares a string field "
        "only as text, not by size"
    )


REJECTED: dict[str, tuple[str, str]] = {
    "timestamp part": ("EventID|hour: 1", "The SecOps backend doesn't support the timestamp modifier |hour"),
    "timestamp list": ("EventID|hour: [1, 2]", "The SecOps backend doesn't support the timestamp modifier |hour"),
    "timestamp after a plain number in an OR": (
        "- EventID: 4\n        - EventID|hour: 1",
        "The SecOps backend doesn't support the timestamp modifier |hour",
    ),
    "lt": ("EventID|lt: 5", _comparison("lt")),
    "lte": ("EventID|lte: 5", _comparison("lte")),
    "gt": ("EventID|gt: 5", _comparison("gt")),
    "gte": ("EventID|gte: 5", _comparison("gte")),
    "comparison on a grouped field": ("ProcessId|gt: 5", _comparison("gt", PROCESS_ID)),
    "comparison with a float": ("EventID|lt: 1.5", _comparison("lt")),
    "small float": ("EventID: 0.0000001", _exponent("1e-07")),
    # A whole number that a float can't hold exactly: pySigma reads it as an inexact float, whose digits (here
    # 9007199254740992.0, or in exponent form) aren't the rule's.
    "whole number above 2**53": ("EventID: 9007199254740993", _inexact("9007199254740992.0")),
    "whole number above 2**53 on a grouped field": (
        "ProcessId: 9007199254740993",
        _inexact("9007199254740992.0", PROCESS_ID),
    ),
    # The same checks in a list (#162; tests/test_value_list_values.py has more).
    "whole number above 2**53 in a list": ("EventID: [9007199254740993, 1]", _inexact("9007199254740992.0")),
    "small float in a list": ("EventID: [1, 0.0000001]", _exponent("1e-07")),
    "large number": ("EventID: 123456789012345678901234567890", _inexact("1.2345678901234568e+29")),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", REJECTED)
def test_unsupported_number_on_a_string_field_is_rejected(row: str, condition: str, output_format: str) -> None:
    sel, message = REJECTED[row]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="^" + re.escape(message) + "$"):
        _convert(sel, condition, output_format)


def test_a_quoted_value_that_python_would_write_in_exponent_form_is_written_as_it_is() -> None:
    # The rejection is only for a float: quoted, the digits the author wrote are kept.
    assert _convert("EventID: '0.0000001'", "sel", "default") == (
        'metadata.event_type = "NETWORK_CONNECTION" AND metadata.product_event_type = "0.0000001" nocase'
    )


def test_a_field_the_schema_does_not_have_keeps_the_number_writer() -> None:
    # Without the SecOps pipeline there is no field mapping and no schema entry for the name, so the backend can't
    # tell it is a string field and writes the number as it did before.
    rule = SigmaCollection.from_yaml(RULE.format(sel="SomeField: 4663", condition="sel"))
    assert SecOpsBackend().convert(rule) == ["SomeField = 4663"]


@FORMATS
@pytest.mark.parametrize(
    ("condition", "query"),
    [
        ("sel", "SomeField < 4"),
        ("not sel", "SomeField >= 4"),
        ("other and sel", 'User = "alice" nocase AND SomeField < 4'),
        ("other or not sel", 'User = "alice" nocase OR (SomeField >= 4)'),
    ],
)
def test_a_comparison_on_a_field_the_schema_does_not_have_is_written_with_its_operator(
    condition: str, query: str, output_format: str
) -> None:
    # It is neither rejected, as on a string field, nor given the extra "!= 0" of a numeric field.
    rule = SigmaCollection.from_yaml(RULE.format(sel="SomeField|lt: 4", condition=condition))
    if output_format == "yara_l":
        for name in ("User", "SomeField"):
            query = query.replace(name, f"$event1.{name}")
        query = (
            'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
            f"    {query_line(query)}\n\n  condition:\n    $event1\n}}"
        )
    assert SecOpsBackend().convert(rule, output_format) == [query]
