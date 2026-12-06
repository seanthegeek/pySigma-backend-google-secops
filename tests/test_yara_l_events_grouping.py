"""The YARA-L events: section writes the event-type condition and the rule's query each as one parenthesised line (#40).

Google's expressions page says predicates on separate lines are joined with "and", and that an explicit "or" groups
the predicates around it, but doesn't say how a line with an OR in the middle groups with the line before it. With
each line in parentheses, the output means "event type AND (query)" whatever YARA-L does with adjacent OR lines.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.postprocessing import YaraLPostprocessingTransformation
from sigma.rule import SigmaRule

OR_DETECTION = """
    a: {Image: x.exe}
    b: {CommandLine: y}
    condition: a or b
"""
AND_DETECTION = """
    a: {Image: x.exe}
    b: {CommandLine: y}
    condition: a and b
"""


def _rule(detection: str, event_types: str = "") -> str:
    return f"""
title: t
status: test
{event_types}
logsource: {{category: process_creation, product: windows}}
detection:{detection}"""


def _convert(rule: str, prepend_metadata: bool = True) -> list[str]:
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=prepend_metadata))
    return backend.convert(SigmaCollection.from_yaml(rule), "yara_l")


def _template(events: str) -> str:
    return (
        f'\nrule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
        f"  events:\n{events}\n\n  condition:\n    $event1\n}}\n    "
    )


def test_single_event_type_with_an_or_query():
    assert _convert(_rule(OR_DETECTION)) == [
        _template(
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH")\n'
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            ' OR $event1.target.process.command_line = "y" nocase)'
        )
    ]


def test_several_event_types_with_an_or_query():
    rule = _rule(OR_DETECTION, "event_types: [PROCESS_LAUNCH, PROCESS_OPEN]")
    assert _convert(rule) == [
        _template(
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH" OR $event1.metadata.event_type = "PROCESS_OPEN")\n'
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            ' OR $event1.target.process.command_line = "y" nocase)'
        )
    ]


def test_and_query():
    assert _convert(_rule(AND_DETECTION)) == [
        _template(
            '    ($event1.metadata.event_type = "PROCESS_LAUNCH")\n'
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            ' AND $event1.target.process.command_line = "y" nocase)'
        )
    ]


@pytest.mark.parametrize(
    ("detection", "joiner"),
    [(OR_DETECTION, "OR"), (AND_DETECTION, "AND")],
)
def test_without_event_types_the_query_is_the_only_line(detection, joiner):
    assert _convert(_rule(detection), prepend_metadata=False) == [
        _template(
            '    ($event1.target.process.file.full_path = "x.exe" nocase'
            f' {joiner} $event1.target.process.command_line = "y" nocase)'
        )
    ]


def _apply(query: str) -> str:
    return YaraLPostprocessingTransformation().apply(SigmaRule.from_yaml(_rule(OR_DETECTION)), query)


TYPE_LINE = '$event1.metadata.event_type = "T"'
LINE_BREAK_MESSAGE = "The YARA-L query has a line break or is empty, so it can't be put in the events: section"
BLANK_LINE_MESSAGE = (
    "The YARA-L query has a blank line or a line break that the backend doesn't write, so it can't be put in the "
    "events: section"
)


def test_a_type_line_and_a_one_line_query_are_each_in_parentheses():
    assert _apply(f"{TYPE_LINE}\n\na = 1 OR b = 2") == _template(f"    ({TYPE_LINE})\n    (a = 1 OR b = 2)")


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("a = 1 OR\nb = 2", LINE_BREAK_MESSAGE),
        (f"{TYPE_LINE}\n\na = 1 OR\nb = 2", LINE_BREAK_MESSAGE),
        ('a = "x\n\ny"', BLANK_LINE_MESSAGE),
        (f"{TYPE_LINE}\n\na = 1\n\nb = 2", BLANK_LINE_MESSAGE),
        (f"{TYPE_LINE}\nOR x\n\na = 1", BLANK_LINE_MESSAGE),
        ("a = 1\u2028OR b = 2", LINE_BREAK_MESSAGE),
        ("", LINE_BREAK_MESSAGE),
        (f"{TYPE_LINE}\n\n", LINE_BREAK_MESSAGE),
    ],
)
def test_a_query_the_backend_would_not_write_is_rejected(query, message):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _apply(query)
    assert str(excinfo.value) == message


def test_an_unmapped_log_source_writes_only_the_query_line():
    rule = """
title: t
status: test
logsource: {category: unmapped_category_for_test, product: unmapped_product_for_test}
detection:
    a: {principal.hostname: x}
    b: {principal.user.userid: y}
    condition: a or b
"""
    assert _convert(rule) == [
        _template('    ($event1.principal.hostname = "x" nocase OR $event1.principal.user.userid = "y" nocase)')
    ]
