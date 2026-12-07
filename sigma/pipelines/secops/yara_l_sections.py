"""Write the sections of a YARA-L rule that follow meta:, and the text inside them that isn't the query.

A YARA-L rule's sections after meta: are events:, then match: and outcome: when the rule has them, then condition:
(https://docs.cloud.google.com/chronicle/docs/yara-l/getting-started). sections_text() is the only code that lays
them out. The other functions here are the only writers of the text they return in the section layout and the outcome
lines; the $event1. prefix inside the query, and the grouped. before a grouped field such as hash (#145), come from
the yara_l pipeline (PrependEventVariableTransformation, which uses yara_l_field_name in field_types.py, and the
event-type condition written by PrependMetadataPostprocessingTransformation):

- event_variable() writes an event variable, $event<N>;
- event_lines() writes the lines of the events: section from the event-type condition and the query, and decides
  which of them need parentheses (#102);
- event_field() writes a field of an event outside the query, $event<N>.<field>;
- variable_name() writes the name of an outcome variable;
- risk_score_line() writes the $risk_score line, from the fixed table RISK_SCORES;
- field_values_line() writes an outcome line that lists the values of a field, and field_variable_fits() says
  whether a field's variable name would be short enough.

This module imports nothing from the backend, so the pipeline modules can use it without a circular import.
"""

import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType

from sigma.exceptions import SigmaTransformationError
from sigma.rule import SigmaLevel

from .quoting import LINE_BREAK_CHARS

# An event variable as event_variable() writes it.
_EVENT_VARIABLE = re.compile(r"\$event[1-9][0-9]*")

# A UDM field name as event_field() accepts it: dot-separated parts of ASCII letters, digits and underscores, each
# starting with a letter or underscore. This is the backend's FIELD_NAME_PATTERN without the optional event variable,
# repeated here because this module imports nothing from the backend. [A-Za-z0-9_], not \w, which also matches
# letters and digits of other scripts.
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")

# An outcome variable name as variable_name() writes it. Google's outcome page says only that "the variable names
# themselves are arbitrary" (https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax), so names are kept
# to lower-case ASCII letters, digits and underscores, starting with a letter, like the rule names
# (postprocessing.py).
_VARIABLE_NAME = re.compile(r"[a-z][a-z0-9_]*")
# Each run of characters that can't be in a variable name, which variable_name() replaces with one "_".
_VARIABLE_NAME_OTHER_CHARS = re.compile(r"[^a-z0-9_]+")
# Outcome names that SecOps reads in a special way, which variable_name() never writes, nor any name starting with
# risk_entity_to_score: risk_score and risk_entity_to_score* are on the outcome page above, suppression_key on the
# options page (https://docs.cloud.google.com/chronicle/docs/yara-l/options-syntax), and window_start and window_end
# on the windowing page, which says "Don't use these as custom variable names"
# (https://docs.cloud.google.com/chronicle/docs/yara-l/windowing-logic).
_SPECIAL_OUTCOME_NAMES = frozenset({"risk_score", "suppression_key", "window_start", "window_end"})
_RISK_ENTITY_PREFIX = "risk_entity_to_score"
# The prefix of the variable a field's outcome line assigns.
_FIELD_PREFIX = "field_"

MAX_VARIABLE_NAME_LENGTH = 64
"""The longest outcome variable name variable_name() writes, without the "$". This is the backend's own limit: Google
documents none, and the UDM schema nests some messages inside themselves (a process's parent_process is a process),
so a valid field name, and the name built from it, can be any length."""

MAX_OUTCOME_VARIABLES = 20
"""The most outcome variables a rule may have: "You can define up to 20 outcome variables"
(https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax)."""

RISK_SCORES: Mapping[SigmaLevel, int] = MappingProxyType(
    {
        SigmaLevel.CRITICAL: 90,
        SigmaLevel.HIGH: 80,
        SigmaLevel.MEDIUM: 50,
        SigmaLevel.LOW: 20,
        SigmaLevel.INFORMATIONAL: 1,
    }
)
"""The $risk_score written for each Sigma level: the lowest score of the band with the same name in the score ranges
Google recommends on its outcome page (https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax,
"risk_score outcome variable"): Critical 90-100, High 80-89, Medium 50-79, Low 20-49, and 1-19 for observations. The
lowest score is used because Google's High means an active compromise, which Sigma's high doesn't require (#116)."""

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


def event_field(n: int, name: str) -> str:
    """Write a field of the n-th event outside the query, $event<n>.<name>.

    name must fully match _FIELD_NAME: Google's YARA-L documentation describes no way to quote a field name, so a
    name with any other character could add rule syntax of its own. name is written as given: a grouped field must
    already be in its YARA-L form, grouped.<name> (yara_l_field_name in field_types.py, #145).
    """
    variable = event_variable(n)
    if not _FIELD_NAME.fullmatch(name):
        raise SigmaTransformationError(
            f"Field name {name!r} can't be written into a YARA-L rule: field names may contain only ASCII letters, "
            "digits and underscores, in dot-separated parts that don't start with a digit"
        )
    return f"{variable}.{name}"


def variable_name(prefix: str, text: str, taken: set[str]) -> str:
    """Write an outcome variable name from a fixed prefix and some text, and add it to taken, the names already used
    in the rule.

    The name is prefix followed by text in lower case, with each run of characters other than ASCII letters, digits
    and "_" replaced by one "_". When the name is already in taken, "_2", "_3" and so on is added until it isn't. A
    name longer than MAX_VARIABLE_NAME_LENGTH, suffix included, is rejected.

    The result must fully match [a-z][a-z0-9_]*, the prefix must end with "_", so the name can't be an event
    variable's name (event<N>) or a one-word keyword, and the name must not be one of the outcome names SecOps reads
    in a special way ($risk_score, $suppression_key, $window_start, $window_end, any name starting with
    risk_entity_to_score). The callers' prefixes can't produce those, and this checks it anyway.
    """
    base = _base_name(prefix, text)
    if not _VARIABLE_NAME.fullmatch(base):
        raise SigmaTransformationError(f"{base!r} can't be a YARA-L outcome variable name")
    if not prefix.endswith("_"):
        raise SigmaTransformationError(f"The prefix of a YARA-L outcome variable name must end with '_': {prefix!r}")
    if base in _SPECIAL_OUTCOME_NAMES or base.startswith(_RISK_ENTITY_PREFIX):
        raise SigmaTransformationError(f"{base!r} is a name YARA-L reads in a special way, not an outcome variable")
    name = _unique_name(base, taken)
    if len(name) > MAX_VARIABLE_NAME_LENGTH:
        raise SigmaTransformationError(
            f"The YARA-L outcome variable name {name!r} is longer than {MAX_VARIABLE_NAME_LENGTH} characters"
        )
    taken.add(name)
    return name


def _unique_name(base: str, taken: set[str]) -> str:
    """base, or base with "_2", "_3" and so on added, whichever comes first that isn't in taken."""
    name = base
    number = 1
    while name in taken:
        number += 1
        name = f"{base}_{number}"
    return name


def _base_name(prefix: str, text: str) -> str:
    """prefix followed by text in lower case, with each run of characters outside [a-z0-9_] replaced by one "_"."""
    return prefix + _VARIABLE_NAME_OTHER_CHARS.sub("_", text.lower())


def risk_score_line(level: SigmaLevel) -> str:
    """Write the outcome line $risk_score = <score>, with the score RISK_SCORES gives the level.

    Only a member of SigmaLevel is accepted.
    """
    if not isinstance(level, SigmaLevel):
        raise SigmaTransformationError(f"A YARA-L risk score is written only for a Sigma level, not {level!r}")
    return f"$risk_score = {RISK_SCORES[level]}"


def field_values_line(n: int, field: str, taken: set[str]) -> str:
    """Write an outcome line that lists the distinct values of a field of the n-th event:
    $field_<name> = array_distinct($event<n>.<field>).

    The variable is named by variable_name from the prefix "field_" and the field name, and added to taken; a name
    too long for it raises, so callers check field_variable_fits first.
    array_distinct is used for every field because a repeated field needs an aggregation even in a rule without a
    match: section, and the schema doesn't record which fields repeat (#75). Google's outcome page shows
    "$source_ip = array_distinct($e.principal.ip)" in such a rule, and says the list is cut to 25 random values in a
    rule (https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax).
    """
    value = event_field(n, field)
    return f"${variable_name(_FIELD_PREFIX, field, taken)} = array_distinct({value})"


def field_variable_fits(field: str, taken: set[str]) -> bool:
    """Whether the variable name field_values_line() would build for field, given the names already in taken and so
    including any "_2" suffix it would need, is at most MAX_VARIABLE_NAME_LENGTH characters long."""
    return len(_unique_name(_base_name(_FIELD_PREFIX, field), taken)) <= MAX_VARIABLE_NAME_LENGTH
