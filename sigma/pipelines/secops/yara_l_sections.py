"""Write the sections of a YARA-L rule that follow meta:, and the text inside them that isn't the query.

A YARA-L rule's sections after meta: are events:, then match: and outcome: when the rule has them, then condition:
(https://docs.cloud.google.com/chronicle/docs/yara-l/getting-started). sections_text() is the only code that lays
them out. The other functions here are the only writers of the text they return:

- event_variable() writes an event variable, $event<N>;
- event_lines() writes the lines of the events: section from the event-type condition and the query, and decides
  which of them need parentheses (#102).

This module imports nothing from the backend, so the pipeline modules can use it without a circular import.
"""

import re
from collections.abc import Sequence

from sigma.exceptions import SigmaTransformationError

from .quoting import LINE_BREAK_CHARS

# An event variable as event_variable() writes it.
_EVENT_VARIABLE = re.compile(r"\$event[1-9][0-9]*")

# The message for query text the backend doesn't write: empty, or with a line break in it.
_LINE_BREAK_MESSAGE = "The YARA-L query has a line break or is empty, so it can't be put in the events: section"


def event_variable(n: int) -> str:
    """Write the event variable for the n-th event of a rule, $event<n>, starting at 1.

    n must be an int (a bool isn't accepted, though it is one) of at least 1.
    """
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise SigmaTransformationError(f"A YARA-L event variable number must be a whole number of at least 1: {n!r}")
    return f"$event{n}"


def is_event_type_condition(variable: str, text: str) -> bool:
    """Whether text is exactly an event-type condition for variable, as PrependMetadataPostprocessingTransformation
    writes it: '<variable>.metadata.event_type = "NAME"', with several names joined by " OR "."""
    one = re.escape(variable) + r'\.metadata\.event_type = "[A-Z0-9_]+"'
    return re.fullmatch(f"{one}(?: OR {one})*", text) is not None


def event_lines(variable: str, event_types: str | None, query: str, no_bare_or: bool) -> list[str]:
    """Return the lines of the events: section for one event variable: the event-type condition, if any, then the
    query.

    event_types is the event-type condition for variable (see is_event_type_condition), or None when the rule has
    none (prepend_metadata=False, or no event type applies). no_bare_or says whether the backend recorded that the
    query's exact text has no OR outside parentheses (grouping.py).

    Google documents that predicates on separate lines are joined with "and", and that a predicate on either side of
    an explicit "or" is grouped with it (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions, "Logical
    expressions"), but not how a line with an OR in the middle groups with the line before it (#40). So a line that
    could have an OR outside parentheses is written in parentheses, and the others aren't (#102):

    - the event-type line has none when it names a single event type, and keeps them for several, joined with OR;
    - the query line has none only when no_bare_or is true.

    The backend writes the query on one line, because values containing a line break are rejected (quoting.py). So
    an empty part, a part with a line break, or an event-type part that isn't an event-type condition for variable
    means an earlier check failed, and this raises instead of writing lines that could change what the query means.
    """
    if not _EVENT_VARIABLE.fullmatch(variable):
        raise SigmaTransformationError(f"{variable!r} isn't a YARA-L event variable")
    if event_types is not None and not is_event_type_condition(variable, event_types):
        raise SigmaTransformationError(f"{event_types!r} isn't an event-type condition for {variable}")
    parts = [query] if event_types is None else [event_types, query]
    for part in parts:
        if not part.strip() or any(c in LINE_BREAK_CHARS for c in part):
            raise SigmaTransformationError(_LINE_BREAK_MESSAGE)
    lines = [f"({part})" for part in parts]
    if event_types is not None and " OR " not in event_types:
        lines[0] = event_types
    if no_bare_or:
        lines[-1] = query
    return lines


def sections_text(
    events: Sequence[str],
    condition: Sequence[str],
    *,
    match: Sequence[str] = (),
    outcome: Sequence[str] = (),
) -> str:
    """Lay out the sections of a YARA-L rule that follow meta: events:, match:, outcome: and condition:, in that
    order.

    Each section is its name, indented by two spaces, then its lines, indented by four. A blank line separates the
    sections. match: and outcome: are left out when they have no lines; events: and condition: must have lines.

    This is the only code that writes the lines of these sections into the rule, so it rejects any line containing a
    character from LINE_BREAK_CHARS, which could start a line the writers didn't intend.
    """
    if not events or not condition:
        raise SigmaTransformationError("A YARA-L rule needs lines in both its events: and condition: sections")
    blocks: list[str] = []
    for name, lines in (("events", events), ("match", match), ("outcome", outcome), ("condition", condition)):
        if not lines:
            continue
        for line in lines:
            if any(c in LINE_BREAK_CHARS for c in line):
                raise SigmaTransformationError(f"The YARA-L {name}: line {line!r} has a line break")
        blocks.append(f"  {name}:\n" + "\n".join(f"    {line}" for line in lines))
    return "\n\n".join(blocks)
