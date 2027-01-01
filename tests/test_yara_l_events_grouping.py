"""Parentheses in the YARA-L events: section and after the default format's metadata conditions (#40, #102).

Google's expressions page says predicates on separate lines are joined with "and", and that an explicit "or" groups
the predicates around it, but doesn't say how a line with an OR in the middle groups with the line before it (#40).
So a line, and the query after the default format's conditions, is put in parentheses unless it can't have an OR
outside them: the line of a metadata condition (here, the event type) has none for a single name, and the query has
none only when the backend recorded that it wrote exactly that text and that the text has no OR outside parentheses
(#102). tests/test_products.py has the log type line, and tests/test_zeek_rules.py the line for the kind of log.

The expected text below is written out by hand for each case, parentheses included, and each case is checked again
against has_or_outside_parentheses (tests/query_oracle.py), which reads the text without the backend's code.
"""

import re
from typing import Any, ClassVar

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.grouping import RECORDED_QUERIES_ATTRIBUTE, has_no_bare_or, record_query_without_bare_or
from sigma.pipelines.secops.postprocessing import (
    PrependMetadataPostprocessingTransformation,
    YaraLPostprocessingTransformation,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import ReplaceQueryTransformation
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from tests.query_oracle import UnsupportedQuery, has_or_outside_parentheses

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

# The sections the conditions below use, on a network_connection log source, whose mappings give the UDM fields in
# FIELDS.
DETECTION = """
    a: {Image: x.exe}
    b: {User: bob}
    sel1: {Image: x.exe}
    sel2: {User: bob}
    w: {Image|windash|contains: ' -c '}
    l: {Image: [p.exe, q.exe]}
    e: {DestinationPort|lt: 1024}
    n: {DestinationIp|cidr: 10.0.0.0/8}
    pe: {Protocol|startswith: ic}
    s: {Image: 'x OR y'}
    r: {Image|re: 'a OR /b'}
    q: {Image|expand: '%admins%'}"""

FIELDS = {
    "IMG": "principal.process.file.full_path",  # Image
    "USER": "principal.user.userid",  # User
    "PORT": "target.port",  # DestinationPort
    "IP": "target.ip",  # DestinationIp
    "PROTO": "network.ip_protocol",  # Protocol, an enum field
}
TYPE = 'metadata.event_type = "NETWORK_CONNECTION"'
A = 'IMG = "x.exe" nocase'
B = 'USER = "bob" nocase'
A_AND_B = f"{A} AND {B}"
A_OR_B = f"{A} OR {B}"
WINDASH = (
    "IMG = / -c / nocase OR IMG = / \\/c / nocase OR IMG = / –c / nocase OR IMG = / —c / nocase OR IMG = / ―c / nocase"
)


def _rule(conditions: list[str], top: str = "") -> str:
    condition_lines = "".join(f"\n        - {condition}" for condition in conditions)
    return (
        f"title: t\nstatus: test\n{top}logsource: {{category: network_connection, product: windows}}\n"
        f"detection:{DETECTION}\n    condition:{condition_lines}\n"
    )


def _convert(
    rule: str, output_format: str, prepend_metadata: bool = True, pipeline: ProcessingPipeline | None = None
) -> list[str]:
    processing = secops_udm_pipeline(prepend_metadata=prepend_metadata)
    if pipeline is not None:
        # In front, so the SecOps postprocessing steps see what the operator's steps wrote.
        processing = pipeline + processing
    return SecOpsBackend(processing).convert(SigmaCollection.from_yaml(rule), output_format)


def _fields(text: str, output_format: str) -> str:
    """The text with the short field names of FIELDS replaced, and "$event1." in front of every field for YARA-L."""
    prefix = "$event1." if output_format == "yara_l" else ""
    if output_format == "yara_l":
        # target.ip can hold several addresses. "any" makes the call about all of them, so NOT means that none is in the
        # network (#75, #179).
        text = text.replace("net.ip_in_range_cidr(IP", "net.ip_in_range_cidr(any IP")
    else:
        # A search has a pattern for a negated range on such a field (#199).
        text = text.replace('(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8"))', r"all IP != /^10\./")
    text = re.sub(r"\b(IMG|USER|PORT|IP|PROTO)\b", lambda match: prefix + FIELDS[match[1]], text)
    return text.replace("metadata.event_type", prefix + "metadata.event_type")


def _template(events: str) -> str:
    return (
        f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
        f"  events:\n{events}\n\n  condition:\n    $event1\n}}"
    )


def _output(type_line: str | None, query_line: str, output_format: str) -> str:
    """The whole output, from the event-type line and the query line as each is written, parentheses included."""
    lines = [_fields(line, output_format) for line in (type_line, query_line) if line is not None]
    if output_format == "default":
        return " AND ".join(lines)
    return _template("\n".join(f"    {line}" for line in lines))


# Each case: the condition, and the query line as it is written after a single event type, in the events: section
# and after the default format's prefix.
CASES: list[Any] = [
    pytest.param("a", A, id="single"),
    pytest.param("a and b", A_AND_B, id="AND"),
    pytest.param("a or b", f"({A_OR_B})", id="OR"),
    # De Morgan's laws: not (a and b) is an OR, and not (a or b) an AND.
    pytest.param("not (a and b)", '((IMG != "x.exe" nocase) OR (USER != "bob" nocase))', id="De Morgan to OR"),
    pytest.param("not (a or b)", 'IMG != "x.exe" nocase AND USER != "bob" nocase', id="De Morgan to AND"),
    # A positive expansion is an OR. At the top of the query it has no parentheses of its own, so the line gets them.
    # Inside an AND it is put in parentheses (#16), and then the line has no OR outside them.
    pytest.param("w", f"({WINDASH})", id="windash"),
    pytest.param("a and w", f"{A} AND ({WINDASH})", id="a and windash"),
    # The OR is under a NOT, so it writes its own parentheses, and the text has no OR outside them.
    pytest.param("not (not (a or b))", f"({A_OR_B})", id="double negation of an OR"),
    # Each value of a list is its own anchored, escaped alternative (#18, #28).
    pytest.param("l", r"IMG = /^p\.exe$|^q\.exe$/ nocase", id="value list"),
    pytest.param("s", 'IMG = "x OR y" nocase', id="OR inside a quoted string"),
    pytest.param("r", r"IMG = /a OR \/b/", id="OR inside a regular expression"),
    pytest.param("pe", '(PROTO = "ICMP" OR PROTO = "ICMP6")', id="enum with several names"),
    pytest.param("not pe", 'PROTO != "ICMP" AND PROTO != "ICMP6"', id="negated enum"),
    pytest.param("not e", "(PORT >= 1024 OR PORT = 0)", id="negated lt"),
    pytest.param("not n", '(NOT net.ip_in_range_cidr(IP, "10.0.0.0/8"))', id="negated cidr"),
    pytest.param("1 of sel*", f"({A_OR_B})", id="1 of"),
    pytest.param("all of sel*", A_AND_B, id="all of"),
]


@FORMATS
@pytest.mark.parametrize(("condition", "query_line"), CASES)
def test_query_line(condition: str, query_line: str, output_format: str):
    assert _convert(_rule([condition]), output_format) == [_output(TYPE, query_line, output_format)]


@pytest.mark.parametrize(("condition", "query_line"), CASES)
def test_the_query_line_is_grouped_exactly_where_its_text_has_an_or_outside_parentheses(
    condition: str, query_line: str
):
    # The query as the backend writes it alone (the default format without a prefix), read without the backend's
    # code, gets parentheses where it has an OR outside them; the hand-written line above agrees.
    [query] = _convert(_rule([condition]), "default", prepend_metadata=False)
    assert (f"({query})" if has_or_outside_parentheses(query) else query) == _fields(query_line, "default")


@FORMATS
def test_each_condition_of_a_rule_is_decided_by_its_own_text(output_format: str):
    assert _convert(_rule(["a or b", "a and b"]), output_format) == [
        _output(TYPE, f"({A_OR_B})", output_format),
        _output(TYPE, A_AND_B, output_format),
    ]


# A query expression is text an operator's pipeline supplies for a placeholder (|expand). The backend can't tell
# whether it has an OR outside parentheses, so it keeps the parentheses, with or without one.
@FORMATS
@pytest.mark.parametrize(
    ("expression", "query_line"),
    [
        pytest.param("{field} = %{id} OR {field} = 1", "(IMG = %admins OR IMG = 1)", id="with an OR"),
        pytest.param("{field} = %{id}", "(IMG = %admins)", id="without an OR"),
    ],
)
def test_a_query_expression_keeps_its_parentheses(expression: str, query_line: str, output_format: str):
    pipeline = ProcessingPipeline([ProcessingItem(QueryExpressionPlaceholderTransformation(expression=expression))])
    assert _convert(_rule(["q"]), output_format, pipeline=pipeline) == [_output(TYPE, query_line, output_format)]


@FORMATS
@pytest.mark.parametrize(
    ("condition", "query_line"),
    [pytest.param("a and b", A_AND_B, id="AND"), pytest.param("a or b", f"({A_OR_B})", id="OR")],
)
def test_several_event_types_keep_their_parentheses(condition: str, query_line: str, output_format: str):
    rule = _rule([condition], top="event_types: [NETWORK_CONNECTION, NETWORK_HTTP]\n")
    type_line = '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_HTTP")'
    assert _convert(rule, output_format) == [_output(type_line, query_line, output_format)]


# Without an event type the default format writes the query alone, as the backend wrote it, and the events: section
# has only the query line.
ONLY_LINE = pytest.mark.parametrize(
    ("condition", "output_format", "query_line"),
    [
        pytest.param("a and b", "default", A_AND_B, id="AND-default"),
        pytest.param("a and b", "yara_l", A_AND_B, id="AND-yara_l"),
        pytest.param("a or b", "default", A_OR_B, id="OR-default"),
        pytest.param("a or b", "yara_l", f"({A_OR_B})", id="OR-yara_l"),
    ],
)


@ONLY_LINE
def test_with_prepend_metadata_false_the_query_is_the_only_line(condition: str, output_format: str, query_line: str):
    assert _convert(_rule([condition]), output_format, prepend_metadata=False) == [
        _output(None, query_line, output_format)
    ]


@ONLY_LINE
def test_without_event_types_the_query_is_the_only_line(condition: str, output_format: str, query_line: str):
    # A log source the pipeline doesn't map gives no event type. The rule uses the UDM field names.
    rule = (
        "title: t\nstatus: test\nlogsource: {category: unmapped_category_for_test, product: unmapped_product_for_test}"
        f"\ndetection:\n    a: {{{FIELDS['IMG']}: x.exe}}\n    b: {{{FIELDS['USER']}: bob}}"
        f"\n    condition: {condition}\n"
    )
    assert _convert(rule, output_format) == [_output(None, query_line, output_format)]


# Only the backend's own record leaves the parentheses out.


@FORMATS
@pytest.mark.parametrize(
    ("condition", "query_line"),
    [pytest.param("a and b", A_AND_B, id="AND"), pytest.param("a or b", f"({A_OR_B})", id="OR")],
)
def test_a_rule_key_with_the_records_name_is_not_a_record(condition: str, query_line: str, output_format: str):
    # pySigma puts an unknown top-level key into custom_attributes, not on the rule object. Here the rule lists the
    # exact query text of "a or b", which still keeps its parentheses.
    top = f"{RECORDED_QUERIES_ATTRIBUTE}: [{_fields(A_OR_B, output_format)!r}]\n"
    assert _convert(_rule([condition], top=top), output_format) == [_output(TYPE, query_line, output_format)]


def _parsed_rule() -> SigmaRule:
    return SigmaRule.from_yaml(_rule(["a"]))


def _yara_l_events(rule: SigmaRule, query: str) -> str:
    rule.custom_attributes["event_types"] = ["T"]
    return YaraLPostprocessingTransformation().apply(rule, f'$event1.metadata.event_type = "T"\n\n{query}')


def _default_prefix(rule: SigmaRule, query: str) -> str:
    rule.custom_attributes["event_types"] = ["T"]
    transformation = PrependMetadataPostprocessingTransformation()
    transformation._pipeline = ProcessingPipeline()
    return transformation.apply(rule, query)


def test_without_a_record_the_query_keeps_its_parentheses():
    # The postprocessing steps used without the backend: nothing recorded the query.
    rule = _parsed_rule()
    assert _yara_l_events(rule, "a = 1 AND b = 2") == _template(
        '    $event1.metadata.event_type = "T"\n    (a = 1 AND b = 2)'
    )
    assert _default_prefix(rule, "a = 1 AND b = 2") == 'metadata.event_type = "T" AND (a = 1 AND b = 2)'


def test_a_record_for_another_text_is_not_a_record_for_this_one():
    rule = _parsed_rule()
    record_query_without_bare_or(rule, "a = 1")
    assert _yara_l_events(rule, "a = 1 AND b = 2") == _template(
        '    $event1.metadata.event_type = "T"\n    (a = 1 AND b = 2)'
    )
    assert _default_prefix(rule, "a = 1 AND b = 2") == 'metadata.event_type = "T" AND (a = 1 AND b = 2)'
    # The recorded text itself is written without them.
    assert _yara_l_events(rule, "a = 1") == _template('    $event1.metadata.event_type = "T"\n    a = 1')
    assert _default_prefix(rule, "a = 1") == 'metadata.event_type = "T" AND a = 1'


def test_records_add_up_and_a_value_of_another_type_is_no_record():
    rule = _parsed_rule()
    record_query_without_bare_or(rule, "a = 1")
    record_query_without_bare_or(rule, "b = 2")
    assert has_no_bare_or(rule, "a = 1")
    assert has_no_bare_or(rule, "b = 2")
    assert not has_no_bare_or(rule, "c = 3")
    # A value of another type, set by code other than the backend, is no record, and recording replaces it.
    setattr(rule, RECORDED_QUERIES_ATTRIBUTE, {"c = 3"})
    assert not has_no_bare_or(rule, "c = 3")
    record_query_without_bare_or(rule, "d = 4")
    assert getattr(rule, RECORDED_QUERIES_ATTRIBUTE) == frozenset({"d = 4"})


def test_a_conversion_forgets_the_records_of_the_one_before():
    rule = SigmaRule.from_yaml(_rule(["a and b"]))
    record_query_without_bare_or(rule, "a = 1")
    assert SecOpsBackend(secops_udm_pipeline(prepend_metadata=False)).convert_rule(rule) == [
        _fields(A_AND_B, "default")
    ]
    assert getattr(rule, RECORDED_QUERIES_ATTRIBUTE) == frozenset({_fields(A_AND_B, "default")})


@FORMATS
def test_an_operator_postprocessing_step_that_adds_an_or_keeps_the_parentheses(output_format: str):
    appended = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(ReplaceQueryTransformation(pattern="nocase$", replacement="nocase OR x = 1"))
        ]
    )
    assert _convert(_rule(["a and b"]), output_format, pipeline=appended) == [
        _output(TYPE, f"({A_AND_B} OR x = 1)", output_format)
    ]


@FORMATS
def test_a_callback_that_changes_the_query_keeps_the_parentheses(output_format: str):
    def add_an_or(*args: Any) -> str:
        return args[-1] + " OR x = 1"

    rule = SigmaRule.from_yaml(_rule(["a and b"]))
    queries = SecOpsBackend(secops_udm_pipeline()).convert_rule(rule, output_format, callback=add_an_or)
    assert queries == [_output(TYPE, f"({A_AND_B} OR x = 1)", output_format)]


@FORMATS
def test_a_callback_that_keeps_the_query_keeps_the_record(output_format: str):
    def keep(*args: Any) -> str:
        return args[-1]

    rule = SigmaRule.from_yaml(_rule(["a and b"]))
    queries = SecOpsBackend(secops_udm_pipeline()).convert_rule(rule, output_format, callback=keep)
    assert queries == [_output(TYPE, A_AND_B, output_format)]


class _TemplateBackend(SecOpsBackend):
    """A backend whose query template adds to the text the condition writers wrote."""

    query_expression: ClassVar[str] = "{query} OR x = 1"


@FORMATS
def test_a_query_template_that_changes_the_text_keeps_the_parentheses(output_format: str):
    backend = _TemplateBackend(secops_udm_pipeline())
    assert backend.convert(SigmaCollection.from_yaml(_rule(["a and b"])), output_format) == [
        _output(TYPE, f"({A_AND_B} OR x = 1)", output_format)
    ]


# The reading of the text that doesn't use the backend.


@pytest.mark.parametrize(
    ("query", "found"),
    [
        ("a = 1", False),
        ("a = 1 OR b = 2", True),
        ("a = 1 AND b = 2", False),
        ("(a = 1 OR b = 2)", False),
        ("(a = 1 OR b = 2) AND c = 3", False),
        ("(a = 1) OR (b = 2)", True),
        ('a = "x OR y"', False),
        ('a = "x \\" OR y"', False),
        ("a = /x OR y/", False),
        ("a = /x \\/ OR y/", False),
        ("a = /(/ OR b = 2", True),
        ('a = ")" OR b = 2', True),
        ("ORx = 1 AND x.OR = 2 AND _OR = 3 AND OR_ = 4 AND $event1.OR = 5", False),
    ],
)
def test_has_or_outside_parentheses(query: str, found: bool):
    assert has_or_outside_parentheses(query) is found


@pytest.mark.parametrize("query", ["(a = 1", "a = 1)", ")(", 'a = "x', "a = /x", 'a = "x\\"'])
def test_has_or_outside_parentheses_rejects_text_it_cannot_read(query: str):
    with pytest.raises(UnsupportedQuery):
        has_or_outside_parentheses(query)


# The checks _grouped_predicates makes on the text it is given.


def _apply(query: str, recorded: str | None = None, event_types: tuple[str, ...] = ("T",)) -> str:
    rule = _parsed_rule()
    rule.custom_attributes["event_types"] = event_types
    if recorded is not None:
        record_query_without_bare_or(rule, recorded)
    return YaraLPostprocessingTransformation().apply(rule, query)


TYPE_LINE = '$event1.metadata.event_type = "T"'
LINE_BREAK_MESSAGE = "The YARA-L query has a line break or is empty, so it can't be put in the events: section"
CONDITIONS_MESSAGE = (
    "The text before the last blank line of the YARA-L query isn't exactly the conditions on the log type, the "
    "kind of log or event and the event type that the backend writes for this rule, so the query can't be put in the "
    "events: section"
)


def test_an_unrecorded_query_keeps_its_parentheses_after_a_single_type():
    assert _apply(f"{TYPE_LINE}\n\na = 1 OR b = 2") == _template(f"    {TYPE_LINE}\n    (a = 1 OR b = 2)")


def test_a_type_line_with_several_types_keeps_its_parentheses():
    types = f'{TYPE_LINE} OR $event1.metadata.event_type = "U"'
    assert _apply(f"{types}\n\na = 1", recorded="a = 1", event_types=("T", "U")) == _template(
        f"    ({types})\n    a = 1"
    )


@pytest.mark.parametrize("recorded", [False, True])
@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("a = 1 OR\nb = 2", LINE_BREAK_MESSAGE),
        (f"{TYPE_LINE}\n\na = 1 OR\nb = 2", LINE_BREAK_MESSAGE),
        ('a = "x\n\ny"', CONDITIONS_MESSAGE),
        (f"{TYPE_LINE}\n\na = 1\n\nb = 2", CONDITIONS_MESSAGE),
        (f"{TYPE_LINE}\nOR x\n\na = 1", CONDITIONS_MESSAGE),
        # A condition in the backend's form, but not the one it writes for this rule.
        ('$event1.metadata.event_type = "U"\n\na = 1', CONDITIONS_MESSAGE),
        (f'{TYPE_LINE} OR $event1.metadata.event_type = "U"\n\na = 1', CONDITIONS_MESSAGE),
        ('$event1.metadata.log_type = "GITHUB"\n\na = 1', CONDITIONS_MESSAGE),
        ("a = 1\u2028OR b = 2", LINE_BREAK_MESSAGE),
        ("", LINE_BREAK_MESSAGE),
        (f"{TYPE_LINE}\n\n", LINE_BREAK_MESSAGE),
    ],
)
def test_a_query_the_backend_would_not_write_is_rejected(query: str, message: str, recorded: bool):
    # A record of the text doesn't skip the checks.
    with pytest.raises(SigmaTransformationError) as excinfo:
        _apply(query, recorded=query.split("\n\n")[-1] if recorded else None)
    assert str(excinfo.value) == message
