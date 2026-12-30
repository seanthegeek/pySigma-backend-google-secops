"""The writers in yara_l_sections.py, called directly with input the YARA-L postprocessing step never gives them.

Whole rules, as the backend writes them, are tested in tests/test_yara_l_events_grouping.py, tests/test_yara_l_meta.py
and tests/test_yara_l_outcome.py. These tests show that each writer makes its own checks rather than trusting its
caller.
"""

import pytest

from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops.yara_l_sections import (
    are_metadata_conditions,
    event_lines,
    event_variable,
    sections_text,
)

TYPE = '$event1.metadata.event_type = "PROCESS_LAUNCH"'
TWO_TYPES = f'{TYPE} OR $event1.metadata.event_type = "FILE_CREATION"'
LOG = '$event1.metadata.log_type = "GITHUB"'
KIND = '$event1.metadata.product_event_type = "smb_files"'
TWO_LOGS = f'{LOG} OR $event1.metadata.log_type = "OKTA"'


@pytest.mark.parametrize(("n", "written"), [(1, "$event1"), (2, "$event2"), (10, "$event10")])
def test_event_variable(n: int, written: str):
    assert event_variable(n) == written


@pytest.mark.parametrize("n", [0, -1, True, False, 1.0, "1", None])
def test_event_variable_rejects_anything_but_a_whole_number_of_at_least_one(n: object):
    with pytest.raises(SigmaTransformationError) as excinfo:
        event_variable(n)  # pyright: ignore[reportArgumentType]  # the wrong types are the point of the test
    assert str(excinfo.value) == f"A YARA-L event variable number must be a whole number of at least 1: {n!r}"


@pytest.mark.parametrize(
    ("variable", "conditions", "expected"),
    [
        ("$event1", [], True),
        ("$event1", [TYPE], True),
        ("$event1", [TWO_TYPES], True),
        ("$event1", [LOG], True),
        ("$event1", [TWO_LOGS], True),
        ("$event1", [LOG, TYPE], True),
        ("$event1", [TWO_LOGS, TWO_TYPES], True),
        ("$event1", [LOG, KIND], True),
        ("$event1", [LOG, KIND, TYPE], True),
        ("$event2", [LOG.replace("$event1", "$event2"), TYPE.replace("$event1", "$event2")], True),
        # The variable must be the one asked for, in every condition.
        ("$event2", [TYPE], False),
        ("$event2", [LOG], False),
        ("$event1", [LOG, TYPE.replace("$event1", "$event2")], False),
        # Each text must be a whole condition with plain names.
        ("$event1", [TYPE + " "], False),
        ("$event1", [f"{TYPE} AND a = 1"], False),
        ("$event1", ['$event1.metadata.event_type = "process_launch"'], False),
        ("$event1", ['$event1.metadata.log_type = "GITHUB" nocase'], False),
        ("$event1", ['$event1.metadata.log_type = "github"'], False),
        ("$event1", ['$event1.metadata.product_event_type = "DNS"'], False),
        ("$event1", [KIND + " nocase"], False),
        ("$event1", [""], False),
        # One condition is about one field, and only about these three.
        ("$event1", [f"{LOG} OR {TYPE}"], False),
        ("$event1", ['$event1.metadata.product_name = "GITHUB"'], False),
        ("$event1", ['$event1.metadataxlog_type = "GITHUB"'], False),
        # The log type comes first, then the kind of log, and each condition only once.
        ("$event1", [KIND, LOG], False),
        ("$event1", [LOG, TYPE, KIND], False),
        ("$event1", [LOG, KIND, KIND], False),
        ("$event1", [TYPE, LOG], False),
        ("$event1", [LOG, LOG], False),
        ("$event1", [TYPE, TYPE], False),
        ("$event1", [LOG, TYPE, TYPE], False),
    ],
)
def test_are_metadata_conditions(variable: str, conditions: list[str], expected: bool):
    assert are_metadata_conditions(variable, conditions) is expected


@pytest.mark.parametrize(
    ("conditions", "no_bare_or", "lines"),
    [
        ([], False, ["(a = 1)"]),
        ([], True, ["a = 1"]),
        ([TYPE], False, [TYPE, "(a = 1)"]),
        ([TYPE], True, [TYPE, "a = 1"]),
        ([TWO_TYPES], True, [f"({TWO_TYPES})", "a = 1"]),
        ([LOG], True, [LOG, "a = 1"]),
        ([TWO_LOGS, TYPE], True, [f"({TWO_LOGS})", TYPE, "a = 1"]),
        ([LOG, TWO_TYPES], False, [LOG, f"({TWO_TYPES})", "(a = 1)"]),
    ],
)
def test_event_lines(conditions: list[str], no_bare_or: bool, lines: list[str]):
    assert event_lines("$event1", conditions, "a = 1", no_bare_or) == lines


@pytest.mark.parametrize("variable", ["$event0", "$e", "event1", "$event1.x", "$event1\n"])
def test_event_lines_rejects_a_variable_event_variable_did_not_write(variable: str):
    with pytest.raises(SigmaTransformationError) as excinfo:
        event_lines(variable, [], "a = 1", True)
    assert str(excinfo.value) == f"{variable!r} isn't a YARA-L event variable"


@pytest.mark.parametrize("conditions", [[TYPE], [LOG], [LOG, TYPE]])
def test_event_lines_rejects_conditions_for_another_variable(conditions: list[str]):
    with pytest.raises(SigmaTransformationError) as excinfo:
        event_lines("$event2", conditions, "a = 1", True)
    assert str(excinfo.value) == f"{conditions!r} aren't metadata conditions for $event2"


@pytest.mark.parametrize("query", ["", " ", "a = 1\nb = 2", "a = 1\u2028b = 2"])
def test_event_lines_rejects_an_empty_query_or_one_with_a_line_break(query: str):
    with pytest.raises(SigmaTransformationError) as excinfo:
        event_lines("$event1", [TYPE], query, True)
    assert (
        str(excinfo.value) == "The YARA-L query has a line break or is empty, so it can't be put in the events: section"
    )


def test_sections_text_lays_out_every_section_in_order():
    text = sections_text(["e1", "e2"], ["c"], match=["m"], outcome=["o1", "o2"])
    assert text == "  events:\n    e1\n    e2\n\n  match:\n    m\n\n  outcome:\n    o1\n    o2\n\n  condition:\n    c"


def test_sections_text_leaves_out_empty_optional_sections():
    assert sections_text(["e"], ["c"]) == "  events:\n    e\n\n  condition:\n    c"


@pytest.mark.parametrize(("events", "condition"), [([], ["c"]), (["e"], [])])
def test_sections_text_needs_events_and_condition(events: list[str], condition: list[str]):
    with pytest.raises(SigmaTransformationError) as excinfo:
        sections_text(events, condition)
    assert str(excinfo.value) == "A YARA-L rule needs lines in both its events: and condition: sections"


@pytest.mark.parametrize("section", ["events", "match", "outcome", "condition"])
@pytest.mark.parametrize("line_break", ["\n", "\r", "\x85", "\u2028"])
def test_sections_text_rejects_a_line_break_in_any_section(section: str, line_break: str):
    sections = {"events": ["e"], "condition": ["c"], section: [f"x{line_break}y"]}
    with pytest.raises(SigmaTransformationError) as excinfo:
        sections_text(
            sections["events"],
            sections["condition"],
            match=sections.get("match", ()),
            outcome=sections.get("outcome", ()),
        )
    assert str(excinfo.value) == f"The YARA-L {section}: line {'x' + line_break + 'y'!r} has a line break"
