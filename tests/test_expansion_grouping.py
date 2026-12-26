"""An expansion (|windash, |base64offset) stands for an OR of its values, and keeps that meaning in an AND (#16).

The backend writes the OR of a positive expansion without parentheses of its own, as pySigma does, so the AND that
contains it adds them. Without them, "image AND -c OR /c" reads as "(image AND -c) OR /c", which matches any event
whose command line has "/c". The same holds for a query expression, text an operator's pipeline supplies for a
placeholder, because the backend can't tell whether it has an OR.

The tests compare whole outputs in both formats, and check the meaning on sample events (tests/query_oracle.py).
"""

import itertools
import re
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTypeError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import DropDetectionItemTransformation, QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from tests.query_oracle import Event, compile_query, disagreements
from tests.repeated_fields import any_value

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

CMD = "target.process.command_line"  # CommandLine in process_creation
IMG = "target.process.file.full_path"  # Image
PARENT = "principal.process.file.full_path"  # ParentImage
EVENT_TYPE = 'metadata.event_type = "PROCESS_LAUNCH"'
DASHES = ["-", r"\/", "–", "—", "―"]  # as written inside a /regular expression/

DETECTION = """
    w: {CommandLine|windash|contains: ' -c '}
    l: {CommandLine|windash|contains: [' -c ', ' -d ']}
    all: {CommandLine|windash|contains|all: [' -c ', ' -d ']}
    b: {CommandLine|base64offset|contains: 'abc-x'}
    i: {Image|endswith: '\\cmd.exe'}
    o: {Image|endswith: '\\sh.exe'}
    d: {ParentImage: gone.exe}
    q: {Image|expand: '%admins%'}"""


def _any(*texts: str) -> str:
    return " OR ".join(texts)


def _flag(letter: str, operator: str = "=") -> list[str]:
    return [f"{CMD} {operator} / {dash}{letter} / nocase" for dash in DASHES]


def _none(*letters: str) -> str:
    return " AND ".join(text for letter in letters for text in _flag(letter, "!="))


W = _any(*_flag("c"))
L = _any(*_flag("c"), *_flag("d"))
ALL_C, ALL_D = _any(*_flag("c")), _any(*_flag("d"))
B = _any(*(f"{CMD} = /{part}/ nocase" for part in ["YWJjLX", "FiYy14", "hYmMte"]))
NOT_B = " AND ".join(f"{CMD} != /{part}/ nocase" for part in ["YWJjLX", "FiYy14", "hYmMte"])
CMD_EXE = rf"{IMG} = /\\cmd\.exe$/ nocase"
NOT_CMD_EXE = rf"{IMG} != /\\cmd\.exe$/ nocase"
SH_EXE = rf"{IMG} = /\\sh\.exe$/ nocase"

# The condition, and the query as it is written after the event type: in parentheses where it has an OR outside them.
CASES: list[Any] = [
    pytest.param("w", f"({W})", id="windash alone"),
    pytest.param("i and w", f"{CMD_EXE} AND ({W})", id="windash in AND"),
    pytest.param("w and i", f"({W}) AND {CMD_EXE}", id="windash first in AND"),
    pytest.param("i and l", f"{CMD_EXE} AND ({L})", id="list of windash values in AND"),
    pytest.param("all", f"({ALL_C}) AND ({ALL_D})", id="windash all"),
    pytest.param("i and all", f"{CMD_EXE} AND ({ALL_C}) AND ({ALL_D})", id="windash all in AND"),
    pytest.param("i and b", f"{CMD_EXE} AND ({B})", id="base64offset in AND"),
    pytest.param("b", f"({B})", id="base64offset alone"),
    pytest.param("w or o", f"({W} OR {SH_EXE})", id="windash in OR"),
    pytest.param("(i and w) or o", f"(({CMD_EXE} AND ({W})) OR {SH_EXE})", id="AND in OR"),
    pytest.param("i and (o or (i and w))", f"{CMD_EXE} AND ({SH_EXE} OR ({CMD_EXE} AND ({W})))", id="AND in OR in AND"),
    pytest.param("not w", _none("c"), id="not windash"),
    pytest.param("i and not w", f"{CMD_EXE} AND {_none('c')}", id="not windash in AND"),
    pytest.param("not (i and w)", f"(({NOT_CMD_EXE}) OR ({_none('c')}))", id="not of an AND"),
    pytest.param("not (i and b)", f"(({NOT_CMD_EXE}) OR ({NOT_B}))", id="not of an AND with base64offset"),
    pytest.param("not (not (i and w))", f"{CMD_EXE} AND ({W})", id="double negation of an AND"),
    pytest.param("i and not (not w)", f"{CMD_EXE} AND ({W})", id="double negation in AND"),
]


def _rule(condition: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        "title: t\nstatus: test\nlogsource: {category: process_creation, product: windows}\n"
        f"detection:{DETECTION}\n    condition: {condition}\n"
    )


def _expected(line: str, output_format: str) -> str:
    """The whole output for a query line written with the bare UDM field names."""
    if output_format == "default":
        return f"{EVENT_TYPE} AND {line}"
    line = re.sub(rf"\b({re.escape(CMD)}|{re.escape(IMG)})\b", r"$event1.\1", line)
    return (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        f"    $event1.{EVENT_TYPE}\n    {line}\n\n  condition:\n    $event1\n}}"
    )


@FORMATS
@pytest.mark.parametrize(("condition", "line"), CASES)
def test_an_expansion_is_grouped_in_an_and(condition: str, line: str, output_format: str):
    assert SecOpsBackend(secops_udm_pipeline()).convert(_rule(condition), output_format) == [
        _expected(line, output_format)
    ]


# Command lines and images that tell the grouped query from the ungrouped one: a flag with each image, so that an
# event with "/c" and another image tells "image AND (-c OR /c)" from "(image AND -c) OR /c".
COMMAND_LINES = [
    "x -c y",
    "x /c y",
    "x –c y",
    "x —c y",
    "x ―c y",
    "x -d y",
    "x /d y",
    "x -c -d y",
    "x /c /d y",
    "x y",
    "xYWJjLXg=",
    "xxFiYy14",
    "hYmMte",
]
IMAGES = [r"C:\cmd.exe", r"C:\sh.exe", r"C:\other.exe"]
EVENTS: list[Event] = [
    {"metadata.event_type": "PROCESS_LAUNCH", CMD: command_line, IMG: image}
    for command_line, image in itertools.product(COMMAND_LINES, IMAGES)
]


@pytest.mark.parametrize("condition", [pytest.param(case.values[0], id=case.id) for case in CASES])
def test_the_query_matches_the_events_the_rule_matches(condition: str):
    collection = _rule(condition)
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(collection)
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    # The conversion has mapped the field names, so the tree uses the same names as the query.
    assert list(disagreements(rule.detection.parsed_condition[0].parsed, query, EVENTS)) == []


def test_another_image_with_the_slash_form_does_not_match():
    collection = _rule("i and w")
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(collection)
    event: Event = {"metadata.event_type": "PROCESS_LAUNCH", CMD: "x /c y", IMG: r"C:\other.exe"}
    matching: Event = {**event, IMG: r"C:\cmd.exe"}
    matches = compile_query(query)
    assert not matches(event)
    assert matches(matching)


@FORMATS
@pytest.mark.parametrize(
    ("condition", "line"),
    [
        pytest.param("i and q", f"{CMD_EXE} AND ({IMG} = %admins OR {IMG} = 1)", id="AND"),
        pytest.param("q", f"({IMG} = %admins OR {IMG} = 1)", id="alone"),
        pytest.param("i and not (not q)", f"{CMD_EXE} AND ({IMG} = %admins OR {IMG} = 1)", id="double negation in AND"),
        pytest.param("not (not q) or o", f"(({IMG} = %admins OR {IMG} = 1) OR {SH_EXE})", id="double negation in OR"),
    ],
)
def test_a_query_expression_is_grouped_in_an_and(condition: str, line: str, output_format: str):
    expression = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %{id} OR {field} = 1"))]
    )
    backend = SecOpsBackend(expression + secops_udm_pipeline())
    assert backend.convert(_rule(condition), output_format) == [_expected(line, output_format)]


# Section d is removed by the pipeline, which leaves an AND or OR with one part fewer (DropDetectionItemTransformation).
DROP_PARENT = ProcessingPipeline(
    [ProcessingItem(DropDetectionItemTransformation(), field_name_conditions=[IncludeFieldCondition([PARENT])])]
)
EXPRESSION = f"{IMG} = %admins OR {IMG} = 1"


@FORMATS
@pytest.mark.parametrize(
    ("condition", "line"),
    [
        # not (d and not w) is (not d) or w; with d removed, the OR has one part, whose OR still needs parentheses.
        pytest.param("not (d and not w)", f"({W})", id="one-part OR of an expansion"),
        pytest.param("not (d and not q)", f"({EXPRESSION})", id="one-part OR of a query expression"),
        # A removed part in front of a kept one.
        pytest.param("d and i", CMD_EXE, id="removed part first"),
        pytest.param("d and w and i", f"({W}) AND {CMD_EXE}", id="removed part first, expansion after it"),
    ],
)
def test_a_removed_part_of_a_condition(condition: str, line: str, output_format: str):
    expression = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %{id} OR {field} = 1"))]
    )
    backend = SecOpsBackend(expression + secops_udm_pipeline() + DROP_PARENT)
    assert backend.convert(_rule(condition), output_format) == [_expected(line, output_format)]


# The rule in #16: both items in one map.
@FORMATS
def test_the_rule_from_issue_16(output_format: str):
    rule = (
        "title: t\nstatus: test\nlogsource: {category: process_creation, product: windows}\n"
        "detection:\n    sel:\n        Image|endswith: '\\x.exe'\n        CommandLine|windash|contains: ' -c '\n"
        "    condition: sel\n"
    )
    line = rf"{IMG} = /\\x\.exe$/ nocase AND ({W})"
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), output_format) == [
        _expected(line, output_format)
    ]


@pytest.mark.parametrize(
    ("condition", "line"),
    [
        pytest.param("sel and other", "({any_}) AND other", id="AND"),
        pytest.param("not (not sel) and other", "({any_}) AND other", id="double negation in AND"),
        pytest.param("sel or other", "({any_} OR other)", id="OR"),
    ],
)
def test_an_expansion_on_a_grouped_alias(condition: str, line: str):
    rule = (
        "title: t\nstatus: test\nlogsource: {category: process_creation, product: windows}\n"
        "detection:\n    sel: {hostname|windash: '-a'}\n    other: {Image: x.exe}\n"
        f"    condition: {condition}\n"
    )
    members = SecOpsBackend.udm_schema["GroupedFields"]["hostname"]
    any_ = " OR ".join(
        any_value("(" + " OR ".join(f'$event1.{member} = "{dash}a" nocase' for member in members) + ")")
        for dash in ["-", "/", "–", "—", "―"]
    )
    line = line.format(any_=any_).replace("other", f'$event1.{IMG} = "x.exe" nocase')
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), "yara_l") == [
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        f"    $event1.{EVENT_TYPE}\n    {line}\n\n  condition:\n    $event1\n}}"
    ]


# #85: two expanding modifiers on one value raised AttributeError before #140.
@pytest.mark.parametrize(
    ("condition", "query"),
    [
        pytest.param("sel", "({})", id="sel"),
        pytest.param("not sel", "{}", id="not sel"),
    ],
)
def test_base64offset_and_windash_together(condition: str, query: str):
    rule = (
        "title: t\nstatus: test\nlogsource: {category: process_creation, product: windows}\n"
        f"detection:\n    sel: {{CommandLine|base64offset|windash|contains: '-a'}}\n    condition: {condition}\n"
    )
    operator, joiner = ("=", " OR ") if condition == "sel" else ("!=", " AND ")
    text = joiner.join(f"{CMD} {operator} /{part}/ nocase" for part in ["LW", "1h", "tY"])
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule)) == [
        f"{EVENT_TYPE} AND {query.format(text)}"
    ]


# #135: a number as a regular expression raised AttributeError. pySigma 2.4.1 and newer reject it with its own error.
def test_a_number_as_a_regular_expression_is_a_sigma_type_error():
    rule = (
        "title: t\nstatus: test\nlogsource: {product: windows, service: security}\n"
        "detection:\n    sel: {EventID|re: 4.}\n    condition: sel\n"
    )
    backend = SecOpsBackend(secops_udm_pipeline())
    with pytest.raises(SigmaTypeError, match="Regular expression modifier requires a string value"):
        backend.convert(SigmaCollection.from_yaml(rule))
