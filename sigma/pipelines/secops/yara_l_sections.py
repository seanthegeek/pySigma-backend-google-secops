"""Write the sections of a YARA-L rule that follow meta:, and the text inside them that isn't the query.

A YARA-L rule's sections after meta: are events:, then match: and outcome: when the rule has them, then condition:
(https://docs.cloud.google.com/chronicle/docs/yara-l/getting-started). sections_text() is the only code that lays
them out. The other functions here are the only writers of the text they return in the section layout and the outcome
lines; the $event1. prefix inside the query comes from the yara_l pipeline (PrependEventVariableTransformation, and
the metadata conditions written by PrependMetadataPostprocessingTransformation):

- event_variable() writes an event variable, $event<N>;
- event_lines() writes the lines of the events: section from the metadata conditions (are_metadata_conditions) and the
  query, and decides which of them need parentheses (#102);
- metadata_field() writes the field of a metadata condition;
- event_field() writes a field of an event outside the query, $event<N>.<field>;
- variable_name() writes the name of an outcome variable, and placeholder_name() the name of a match variable;
- risk_score_line() writes the $risk_score line, from the fixed table RISK_SCORES;
- field_values_line() writes an outcome line that lists the values of a field, and field_variable_fits() says
  whether a field's variable name would be short enough.

A correlation rule (#97) also uses these:

- alternatives_line() writes one events: line that matches any one of several queries;
- field_is_set_line() and placeholder_line() write the events: lines that require a field to have a value and that
  give a field's value to a match variable;
- window_text() reads a Sigma timespan as a match window, and match_line() writes the match: line, which can tie the
  window to one event;
- aggregate_line() writes the outcome line that counts or adds up a field's values, from the fixed table AGGREGATES;
- event_order_line() writes the events: line that puts two events in order;
- event_count_condition() and aggregate_condition() write the condition: line, with the operators in COMPARISONS and
  a threshold from whole_number_text(), and every_event_condition() writes one that needs all of several events, and
  none of others.

An ordinary rule that leaves out events with a data table (#195, exclusions.py) also uses these:

- exclusion_lines() writes the events: lines that join the event with the table, exclusion_match_line() its match: line
  and exclusion_condition() its condition: line, after checking the table's name;
- exclusion_is_written() says whether a finished rule has all of them.

This module imports nothing from the backend, so the pipeline modules can use it without a circular import.
"""

import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType

from sigma.correlations import SigmaCorrelationConditionOperator, SigmaCorrelationType
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.rule import SigmaLevel

from .exclusions import TableExclusion
from .field_types import FIELD_NAME_RULE, is_field_name
from .quoting import LINE_BREAK_CHARS

# An event variable as event_variable() writes it.
_EVENT_VARIABLE = re.compile(r"\$event[1-9][0-9]*")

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
# The prefix of the placeholder that holds the value of a correlation rule's group-by field.
_GROUP_PREFIX = "group_"

METADATA_NAMES: Mapping[str, re.Pattern[str]] = MappingProxyType(
    {
        "metadata.log_type": re.compile(r"[A-Z0-9_]+"),
        "metadata.product_event_type": re.compile(r"[A-Za-z0-9_]+"),
        "security_result.summary": re.compile(r"[A-Za-z0-9_]+"),
        "metadata.event_type": re.compile(r"[A-Z0-9_]+"),
    }
)
"""The names that a metadata condition on each field may have. postprocessing.py checks each name against it before it
writes one, and are_metadata_conditions() reads the written text with it."""

METADATA_FIELDS = tuple(METADATA_NAMES)
"""The fields of the metadata conditions, which are written in front of a rule's query, in the order they are written:
the log types of the rule's product (#114), the kind of that product's log (#129) or the name a product gives the event
(#215), and the rule's event types."""

REPEATED_METADATA_FIELDS = frozenset({"security_result.summary"})
"""The fields of the metadata conditions that can hold several values. SecOps needs "any" in front of one in a rule to
look at the whole list, and rejects "any" in front of any other field (#55). tests/test_yara_l_sections.py compares this
with the UDM field schema."""

MAX_RULE_CHARACTERS = 1_000_000
"""The longest YARA-L rule SecOps accepts, in characters. A tenant rejected a longer one with "compilation error
parsing human rule: provided string is too long: 2908030, max rule characters: 1000000: invalid argument" (#55, M3).
Google documents no such limit for rules. SecOpsBackend.finalize_query_yara_l checks every rule against it.

Unverified (#55, M7): whether SecOps counts characters or UTF-8 bytes. The backend counts characters. If SecOps counts
bytes, a rule with non-ASCII text could pass the backend's check and still be rejected by SecOps."""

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

AGGREGATES: Mapping[SigmaCorrelationType, tuple[str, str]] = MappingProxyType(
    {
        SigmaCorrelationType.VALUE_COUNT: ("value_count", "count_distinct({field})"),
        SigmaCorrelationType.VALUE_SUM: ("value_sum", "sum({field})"),
        SigmaCorrelationType.VALUE_AVG: ("value_avg", "window.avg({field}, true)"),
        SigmaCorrelationType.VALUE_MEDIAN: ("value_median", "window.median({field}, true)"),
    }
)
"""The outcome variable and the function for each correlation type that looks at a field's values (#97).
count_distinct and sum are on Google's outcome page, "Aggregations"
(https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax), and window.avg and window.median on the functions
page (https://docs.cloud.google.com/chronicle/docs/yara-l/functions): "Setting the optional second argument to true
ignores zero values", which an event that doesn't have the field has. field_is_set_line() already leaves those events
out. The same page says of window.median: "If there are 2 median values, only 1 will be non-deterministically chosen as
the return value", so with an even number of values the result isn't always the mean of the middle two."""

COMPARISONS: Mapping[SigmaCorrelationConditionOperator, str] = MappingProxyType(
    {
        SigmaCorrelationConditionOperator.LT: "<",
        SigmaCorrelationConditionOperator.LTE: "<=",
        SigmaCorrelationConditionOperator.GT: ">",
        SigmaCorrelationConditionOperator.GTE: ">=",
        SigmaCorrelationConditionOperator.EQ: "=",
        SigmaCorrelationConditionOperator.NEQ: "!=",
    }
)
"""The YARA-L operator for each operator of a Sigma correlation condition."""

MAX_THRESHOLD = 2**63 - 1
"""The largest number whole_number_text() writes: the largest 64-bit signed integer. This is the backend's own limit."""

MIN_WINDOW_SECONDS = 60
MAX_WINDOW_SECONDS = 172_800
"""The shortest and longest match window: "Min: 1m / Max: 48h"
(https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)."""

# A Sigma timespan as window_text() reads it: a number and one unit letter.
_TIMESPAN = re.compile(r"([0-9]+)([smhdwMy])")
# The timespan units that have a fixed number of seconds. This is the backend's own table, not pySigma's, so changing
# pySigma's objects can't change the window.
_UNIT_SECONDS: Mapping[str, int] = MappingProxyType({"s": 1, "m": 60, "h": 3600, "d": 86400})

# The match variable and the placeholder of a data table exclusion, and the match window. Each group is one event,
# because the match variable is the event's ID, so the window can be short.
_EVENT_ID = "event_id"
_LISTED = "listed"
_EXCLUSION_WINDOW = "5m"
# The names of a data table and of its column. A table's name is also written as #<name>, like a variable, so it can't
# start with a digit.
_TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_COLUMN_NAME = re.compile(r"[A-Za-z0-9_]+")
# A quoted string or a /regular expression/, whose text can look like a variable, and a variable.
_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|/(?:[^/\\]|\\.)*/')
_ANY_VARIABLE = re.compile(r"[$#](\w+)")

# The message for query text the backend doesn't write: empty, or with a line break in it.
_LINE_BREAK_MESSAGE = "The YARA-L query has a line break or is empty, so it can't be put in the events: section"


def event_variable(n: int) -> str:
    """Write the event variable for the n-th event of a rule, $event<n>, starting at 1.

    n must be an int (a bool isn't accepted, though it is one) of at least 1.
    """
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise SigmaTransformationError(f"A YARA-L event variable number must be a whole number of at least 1: {n!r}")
    return f"$event{n}"


def metadata_field(variable: str, field: str) -> str:
    """Write a field of METADATA_NAMES for an event variable, with "any" in front when it can hold several values."""
    return f"{'any ' if field in REPEATED_METADATA_FIELDS else ''}{variable}.{field}"


def _is_condition_on(variable: str, field: str, text: str) -> bool:
    """Whether text is exactly '<variable>.<field> = "NAME"', or several of these joined by " OR ". A field that can
    hold several values must have "any" in front (metadata_field), and no other field may."""
    one = re.escape(metadata_field(variable, field)) + f' = "{METADATA_NAMES[field].pattern}"'
    return re.fullmatch(f"{one}(?: OR {one})*", text) is not None


def are_metadata_conditions(variable: str, conditions: Sequence[str]) -> bool:
    """Whether conditions are metadata conditions for variable as PrependMetadataPostprocessingTransformation writes
    them: one for each field of METADATA_FIELDS at most, in that order. No conditions at all are right too."""
    # Each condition looks for its field after the field of the one before it, so none is found twice or out of order.
    fields = iter(METADATA_FIELDS)
    return all(any(_is_condition_on(variable, field, text) for field in fields) for text in conditions)


def _check_event(variable: str, conditions: Sequence[str], query: str) -> None:
    """Raise unless variable is an event variable, conditions are metadata conditions for it, and query is one line."""
    if not _EVENT_VARIABLE.fullmatch(variable):
        raise SigmaTransformationError(f"{variable!r} isn't a YARA-L event variable")
    if not are_metadata_conditions(variable, conditions):
        raise SigmaTransformationError(f"{list(conditions)!r} aren't metadata conditions for {variable}")
    if not query.strip() or any(c in LINE_BREAK_CHARS for c in query):
        raise SigmaTransformationError(_LINE_BREAK_MESSAGE)


def event_lines(variable: str, conditions: Sequence[str], query: str, no_bare_or: bool) -> list[str]:
    """Return the lines of the events: section for one event variable: the metadata conditions, if any, then the
    query.

    conditions are the metadata conditions for variable (see are_metadata_conditions), which may be none
    (prepend_metadata=False, or none applies). no_bare_or says whether the backend recorded that the query's exact text
    has no OR outside parentheses (grouping.py).

    Google documents that predicates on separate lines are joined with "and", and that a predicate on either side of
    an explicit "or" is grouped with it (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions, "Logical
    expressions"), but not how a line with an OR in the middle groups with the line before it (#40). So a line that
    could have an OR outside parentheses is written in parentheses, and the others aren't (#102):

    - the line of a metadata condition has none when it has a single name, and keeps them for several, joined with OR;
    - the query line has none only when no_bare_or is true.

    The backend writes the query on one line, because values containing a line break are rejected (quoting.py). So
    an empty query, one with a line break, or conditions that aren't metadata conditions for variable mean an earlier
    check failed, and this raises instead of writing lines that could change what the query means.
    """
    _check_event(variable, conditions, query)
    return [
        *(f"({condition})" if " OR " in condition else condition for condition in conditions),
        query if no_bare_or else f"({query})",
    ]


def alternatives_line(variable: str, alternatives: Sequence[tuple[Sequence[str], str]]) -> str:
    """Write one line of the events: section that holds for an event matching any one of several queries.

    Each alternative is the metadata conditions for variable (which may be none, see event_lines) and the query. The
    line is (((conditions1) AND (query1)) OR ((conditions2) AND (query2))): every part is in its own parentheses, and so
    is the whole line, because a line with an OR outside parentheses could group with the line before it (see
    event_lines, #40).
    """
    if not _EVENT_VARIABLE.fullmatch(variable):
        raise SigmaTransformationError(f"{variable!r} isn't a YARA-L event variable")
    if not alternatives:
        raise SigmaTransformationError("A YARA-L events: line needs at least one query")
    texts: list[str] = []
    for conditions, query in alternatives:
        _check_event(variable, conditions, query)
        parts = " AND ".join(f"({part})" for part in (*conditions, query))
        texts.append(f"({parts})" if conditions else parts)
    return f"({' OR '.join(texts)})"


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

    name must be one is_field_name() (field_types.py) accepts, the check the backend makes too: Google's YARA-L
    documentation describes no way to quote a field name, so any other name could add rule syntax of its own.
    """
    variable = event_variable(n)
    if not is_field_name(name):
        raise SigmaTransformationError(f"Field name {name!r} can't be written into a YARA-L rule: {FIELD_NAME_RULE}")
    return f"{variable}.{name}"


def variable_name(prefix: str, text: str, taken: set[str], what: str = "outcome variable") -> str:
    """Write an outcome variable name from a fixed prefix and some text, and add it to taken, the names already used
    in the rule. what is what an error message calls the variable.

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
        raise SigmaTransformationError(f"{base!r} can't be a YARA-L {what} name")
    if not prefix.endswith("_"):
        raise SigmaTransformationError(f"The prefix of a YARA-L {what} name must end with '_': {prefix!r}")
    if base in _SPECIAL_OUTCOME_NAMES or base.startswith(_RISK_ENTITY_PREFIX):
        raise SigmaTransformationError(f"{base!r} is a name YARA-L reads in a special way, not an outcome variable")
    name = _unique_name(base, taken)
    if len(name) > MAX_VARIABLE_NAME_LENGTH:
        raise SigmaTransformationError(
            f"The YARA-L {what} name {name!r} is longer than {MAX_VARIABLE_NAME_LENGTH} characters"
        )
    taken.add(name)
    return name


def _unique_name(base: str, taken: set[str]) -> str:
    """base, or base with "_2", "_3" and so on added, whichever comes first that isn't in taken.

    This tries at most one name more than taken has, which is a few dozen: a rule has at most MAX_OUTCOME_VARIABLES
    outcome variables, and a correlation rule at most 20 placeholders (MAX_GROUP_BY in the backend's correlation.py).
    """
    name = base
    number = 1
    while name in taken:
        number += 1
        name = f"{base}_{number}"
    return name


def _base_name(prefix: str, text: str) -> str:
    """prefix followed by text in lower case, with each run of characters outside [a-z0-9_] replaced by one "_"."""
    return prefix + _VARIABLE_NAME_OTHER_CHARS.sub("_", text.lower())


def risk_score_line(level: SigmaLevel, aggregated: bool = False) -> str:
    """Write the outcome line $risk_score = <score>, with the score RISK_SCORES gives the level.

    Only a member of SigmaLevel is accepted. aggregated is for a rule with a match: section, where the line is
    $risk_score = max(<score>): "Multi-event rules require an aggregation function"
    (https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax).
    """
    if not isinstance(level, SigmaLevel):
        raise SigmaTransformationError(f"A YARA-L risk score is written only for a Sigma level, not {level!r}")
    score = RISK_SCORES[level]
    return f"$risk_score = max({score})" if aggregated else f"$risk_score = {score}"


def field_values_line(n: int, field: str, taken: set[str], several_events: bool = False) -> str:
    """Write an outcome line that lists the distinct values of a field of the n-th event:
    $field_<name> = array_distinct($event<n>.<field>). In a rule with several_events the variable is
    $field_<name>_event<n>, so that its name says which event the values come from.

    The variable is named by variable_name from the prefix "field_" and the field name, and added to taken; a name
    too long for it raises, so callers check field_variable_fits first.
    array_distinct is used for every field because a repeated field needs an aggregation even in a rule without a
    match: section, and nothing here looks up which fields repeat (#75). Google's outcome page shows
    "$source_ip = array_distinct($e.principal.ip)" in such a rule, and says the list is cut to 25 random values in a
    rule (https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax).
    """
    value = event_field(n, field)
    name = variable_name(_FIELD_PREFIX, _field_variable_text(n, field, several_events), taken)
    return f"${name} = array_distinct({value})"


def field_variable_fits(field: str, taken: set[str], n: int = 1, several_events: bool = False) -> bool:
    """Whether the variable name field_values_line() would build for field, given the names already in taken and so
    including any "_2" suffix it would need, is at most MAX_VARIABLE_NAME_LENGTH characters long."""
    base = _base_name(_FIELD_PREFIX, _field_variable_text(n, field, several_events))
    return len(_unique_name(base, taken)) <= MAX_VARIABLE_NAME_LENGTH


def _field_variable_text(n: int, field: str, several_events: bool) -> str:
    """What the variable of a field's outcome line is named after."""
    return f"{field}_{event_variable(n)[1:]}" if several_events else field


def placeholder_name(text: str, taken: set[str]) -> str:
    """Write the name of the placeholder that holds a group-by field's value, group_<text>, and add it to taken.

    text is the group-by entry as the rule writes it, which can be any text when it is an alias: variable_name keeps
    only [a-z0-9_] of it. Placeholders and outcome variables are written the same way ($name), so they share taken.
    """
    if len(_unique_name(_base_name(_GROUP_PREFIX, text), taken)) > MAX_VARIABLE_NAME_LENGTH:
        raise _group_name_too_long(text)
    return variable_name(_GROUP_PREFIX, text, taken, "placeholder")


def check_group_name(text: str) -> None:
    """Raise what placeholder_name() raises for a name that is too long whatever the other names are.

    The backend calls this before it looks up any field. placeholder_name() still checks a name with its suffix.
    """
    if len(_base_name(_GROUP_PREFIX, text)) > MAX_VARIABLE_NAME_LENGTH:
        raise _group_name_too_long(text)


def _group_name_too_long(text: str) -> SigmaFeatureNotSupportedByBackendError:
    return SigmaFeatureNotSupportedByBackendError(
        f"The group-by field {text!r} is too long to name a YARA-L variable after ({MAX_VARIABLE_NAME_LENGTH} "
        "characters at most, with the prefix group_). Give the field a shorter name in the correlation rule's "
        "aliases and group by that name"
    )


def _checked_variable(name: str) -> str:
    """$<name>, for a name that variable_name() or AGGREGATES gave, or one of the fixed names of a data table exclusion
    (_EVENT_ID and _LISTED)."""
    if not _VARIABLE_NAME.fullmatch(name):
        raise SigmaTransformationError(f"{name!r} isn't a YARA-L variable name")
    return f"${name}"


def placeholder_line(name: str, n: int, field: str) -> str:
    """Write the events: line that gives a field of the n-th event to a placeholder, $<name> = $event<n>.<field>."""
    return f"{_checked_variable(name)} = {event_field(n, field)}"


def event_order_line(n: int) -> str:
    """Write the events: line that says the n-th event didn't happen after the next one:
    $event<n>.metadata.event_timestamp.seconds <= $event<n+1>.metadata.event_timestamp.seconds.

    This is how Google's examples order events
    (https://docs.cloud.google.com/chronicle/docs/yara-l/yara-l-2-0-examples). Two events in the same second match in
    either order.
    """
    field = "metadata.event_timestamp.seconds"
    return f"{event_field(n, field)} <= {event_field(n + 1, field)}"


def field_is_set_line(n: int, field: str, number: bool) -> str:
    """Write the events: line that leaves out events that don't have the field: != "", or != 0 on a number field.

    A field an event doesn't have reads as the zero value of its type
    (https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax); on a tenant target.port = 0 finds events
    without a port (#55). "If a field is missing in some events, count_distinct counts the default zero value as an
    additional item", says Google's statistics page
    (https://docs.cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search), and a sum,
    average or median below a number would hold for a group whose events all lack the field. An ordinary |lt on a
    number field has the same != 0 (#83). An event that really holds 0 is left out too, because SecOps can't tell it
    from one without the field.
    """
    return f"{event_field(n, field)} != " + ("0" if number else '""')


def window_text(spec: object, count: object, unit: object) -> str:
    """Read a Sigma timespan as a YARA-L match window, such as 5m, or raise.

    spec is the text the rule gives, and count and unit are what pySigma read from it. The window comes from spec and
    this module's own table of units; count and unit must agree with it, so a timespan object changed after the rule
    was read is rejected rather than read one way or the other.

    Google writes a window as "<number><m/h/d>" (https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax),
    so a timespan in seconds must be a whole number of minutes. The window must be between MIN_WINDOW_SECONDS and
    MAX_WINDOW_SECONDS. A timespan in minutes, hours or days keeps its unit.
    """
    parsed = _TIMESPAN.fullmatch(spec) if isinstance(spec, str) else None
    if parsed is None:
        raise SigmaTransformationError(f"The timespan {spec!r} isn't a number followed by one of s, m, h and d")
    limits = "a YARA-L match window must be between 1 minute and 48 hours"
    digits, letter = parsed[1].lstrip("0"), parsed[2]
    if len(digits) > len(str(MAX_WINDOW_SECONDS)):
        # Checked before int(), which refuses text of thousands of digits.
        raise SigmaFeatureNotSupportedByBackendError(f"The timespan {spec!r} is too long: {limits}")
    number = int(digits or "0")
    if number != count or letter != unit:
        raise SigmaTransformationError(
            f"The timespan {spec!r} was changed after the rule was read, so its length isn't clear"
        )
    # The units left out of the table, weeks, months and years, are each longer than the longest window.
    seconds = number * _UNIT_SECONDS.get(letter, MAX_WINDOW_SECONDS + 1)
    if seconds > MAX_WINDOW_SECONDS:
        raise SigmaFeatureNotSupportedByBackendError(f"The timespan {spec!r} is too long: {limits}")
    if seconds < MIN_WINDOW_SECONDS:
        raise SigmaFeatureNotSupportedByBackendError(f"The timespan {spec!r} is too short: {limits}")
    if letter != "s":
        return f"{number}{letter}"
    if seconds % 60:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The timespan {spec!r} isn't a whole number of minutes, and YARA-L writes a match window in minutes, "
            "hours or days"
        )
    return f"{seconds // 60}m"


def match_line(names: Sequence[str], window: str, pivot: int | None = None, before: bool = False) -> str:
    """Write the match: line, $<name>, $<name> over <window>, from placeholder names and a window_text() result.

    With pivot, the number of an event, "after $event<pivot>" follows, or "before $event<pivot>" when before is true: a
    sliding window, which "is anchored to a specific pivot event and looks either forward (after) or backward (before)"
    (https://docs.cloud.google.com/chronicle/docs/yara-l/windowing-logic). Without it the windows are hop windows, whose
    start SecOps chooses.
    """
    if not names:
        raise SigmaTransformationError("A YARA-L match: section needs at least one placeholder")
    if not re.fullmatch(r"[1-9][0-9]*[mhd]", window):
        raise SigmaTransformationError(f"{window!r} isn't a YARA-L match window")
    line = f"{', '.join(_checked_variable(name) for name in names)} over {window}"
    if pivot is None:
        return line
    return f"{line} {'before' if before else 'after'} {event_variable(pivot)}"


def whole_number_text(value: object) -> str:
    """Write a condition's threshold in decimal digits.

    Only an int (not a bool, though it is one) from 0 to MAX_THRESHOLD is accepted. A float is refused even when it is
    a whole number, such as 500.0. A rule file's 500.0 isn't one by then, because pySigma reads it as the int 500
    (SigmaCorrelationCondition.from_dict in sigma/correlations.py, pySigma 2.5.0). On a tenant 500 compiles, and the
    texts 500.5 and 500.0 don't (#55, C5 and T5), and Google documents only non-negative number literals
    (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). The range is checked before the number is turned
    into text, because Python refuses to write an int of thousands of digits.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise SigmaTransformationError(f"The condition's threshold must be a whole number, not {type(value).__name__}")
    if isinstance(value, float):
        raise SigmaFeatureNotSupportedByBackendError(
            f"The condition's threshold {value!r} isn't a whole number, and a YARA-L condition accepts only a whole "
            "number"
        )
    if value < 0:
        raise SigmaFeatureNotSupportedByBackendError(
            "The condition's threshold is negative, and YARA-L has no negative numbers"
        )
    if value > MAX_THRESHOLD:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The condition's threshold is larger than {MAX_THRESHOLD}, the largest number the backend writes"
        )
    return str(value)


def _comparison(op: SigmaCorrelationConditionOperator) -> str:
    if not isinstance(op, SigmaCorrelationConditionOperator):
        raise SigmaTransformationError(f"{op!r} isn't a Sigma correlation condition operator")
    return COMPARISONS[op]


def event_count_condition(n: int, op: SigmaCorrelationConditionOperator, count: object) -> str:
    """Write the condition: line that compares the number of the n-th events with a whole number.

    A rule needs a condition that makes an event exist, a "bounded" one. On Google's condition page
    (https://docs.cloud.google.com/chronicle/docs/yara-l/condition-syntax) those are $var, "#var > n // where n >= 0"
    and "#var >= m // where m > 0", so those two are written alone (#event1 >= 10) and every other comparison after
    the event variable ($event1 and #event1 < 10).
    """
    number = whole_number_text(count)
    comparison = f"#{event_variable(n)[1:]} {_comparison(op)} {number}"
    bounded = op is SigmaCorrelationConditionOperator.GT or (
        op is SigmaCorrelationConditionOperator.GTE and number != "0"
    )
    return comparison if bounded else f"{event_variable(n)} and {comparison}"


def every_event_condition(events: Sequence[int], absent: Sequence[int] = ()) -> str:
    """Write the condition: line that needs at least one of each of the numbered events, and none of the events in
    absent: $event1 and $event2, or $event1 and !$event2.

    "$var // equivalent to #var > 0" is a bounded condition on Google's condition page (see event_count_condition), and
    "!$var // equivalent to #var = 0" is one that allows the event not to exist. "At least one UDM event must have a
    bounded condition", so events can't be empty.
    """
    if not events:
        raise SigmaTransformationError("A YARA-L condition: section needs at least one event variable")
    if set(events) & set(absent):
        raise SigmaTransformationError("A YARA-L condition: section can't need an event and need it to be absent")
    return " and ".join([*(event_variable(n) for n in events), *(f"!{event_variable(n)}" for n in absent)])


def _aggregate(correlation_type: SigmaCorrelationType) -> tuple[str, str]:
    if not isinstance(correlation_type, SigmaCorrelationType) or correlation_type not in AGGREGATES:
        raise SigmaTransformationError(f"{correlation_type!r} has no YARA-L aggregation")
    return AGGREGATES[correlation_type]


def aggregate_line(correlation_type: SigmaCorrelationType, n: int, field: str) -> str:
    """Write the outcome line that AGGREGATES gives the correlation type, on a field of the n-th event."""
    name, function = _aggregate(correlation_type)
    return f"${name} = {function.format(field=event_field(n, field))}"


def aggregate_condition(
    correlation_type: SigmaCorrelationType, n: int, op: SigmaCorrelationConditionOperator, count: object
) -> str:
    """Write the condition: line that compares aggregate_line()'s variable with a whole number:
    $event<n> and $value_count >= 10. The event variable is there because the condition must name it, and a comparison
    of an outcome variable doesn't make an event exist (see event_count_condition)."""
    name, _ = _aggregate(correlation_type)
    return f"{event_variable(n)} and ${name} {_comparison(op)} {whole_number_text(count)}"


def without_literals(line: str) -> str:
    """A line of a rule with the text of its strings and regular expressions left out: 'a = "x" nocase' is
    'a = "" nocase'. What is left is only the names, operators and numbers of the line."""
    return _LITERAL.sub('""', line)


def exclusion_lines(n: int, exclusion: TableExclusion) -> list[str]:
    """Write the events: lines that join the n-th event with the rows of a data table that hold one of its values.

        $event_id = $event1.metadata.id
        $listed = $event1.target.ip
        $listed = %table.column

    The last line has nocase when the exclusion ignores letter case, and is net.ip_in_range_cidr($listed, %table.column)
    for a column of network ranges and re.regex($listed, %table.column) for one of regular expressions, as Google writes
    a join on such columns (https://docs.cloud.google.com/chronicle/docs/investigation/data-tables). The value goes
    through $listed because SecOps doesn't leave the event out when net.ip_in_range_cidr is given the field itself.
    """
    table, column = _checked_table(exclusion), exclusion.column
    if not _COLUMN_NAME.fullmatch(column):
        raise SigmaTransformationError(f"{column!r} can't be written as the name of a data table's column")
    listed, looked_up = _checked_variable(_LISTED), f"%{table}.{column}"
    if exclusion.kind != "text" and exclusion.nocase:
        raise SigmaTransformationError(f"A join on a column of the kind {exclusion.kind} can't have nocase")
    joins = {
        "text": f"{listed} = {looked_up}" + (" nocase" if exclusion.nocase else ""),
        "regex": f"re.regex({listed}, {looked_up})",
        "cidr": f"net.ip_in_range_cidr({listed}, {looked_up})",
    }
    return [
        placeholder_line(_EVENT_ID, n, "metadata.id"),
        placeholder_line(_LISTED, n, exclusion.field),
        joins[exclusion.kind],
    ]


def exclusion_match_line() -> str:
    """Write the match: line of a data table exclusion, $event_id over 5m.

    Grouping by the event's ID makes the condition look at all the values of one event. Grouped by the value itself, as
    in Google's examples, each value would be a group of its own, and one that isn't in the table would be reported.
    """
    return match_line([_EVENT_ID], _EXCLUSION_WINDOW)


def exclusion_condition(n: int, exclusion: TableExclusion, lines: Sequence[str] = ()) -> str:
    """Write the condition: line that needs the n-th event and no row of the data table joined with it,
    $event<n> and #<table> = 0.

    "specify $e and #<data_table_name> = 0 in the condition section"
    (https://docs.cloud.google.com/chronicle/docs/investigation/data-tables). #<name> counts whatever has the name: with
    a table named event1 it would count the event. So a table that has the name of a variable is refused, whatever the
    letter case: a variable in lines, which are the events: and outcome: lines of the rule, or an outcome name that
    SecOps reads in a special way. A rule can choose the table's name when the pipeline has no mapping for its
    placeholder.
    """
    table = _checked_table(exclusion)
    name = table.lower()
    variables = {found.lower() for line in lines for found in _ANY_VARIABLE.findall(without_literals(line))}
    if name in variables or name in _SPECIAL_OUTCOME_NAMES or name.startswith(_RISK_ENTITY_PREFIX):
        raise SigmaFeatureNotSupportedByBackendError(
            f"The data table {table!r} has the name of a variable of the YARA-L rule, so the rule can't count the rows "
            "of the table: give the table another name"
        )
    return f"{event_variable(n)} and #{table} = 0"


def exclusion_is_written(rule: object, n: int, exclusion: TableExclusion) -> bool:
    """Whether a finished rule has the lines of a data table exclusion, each in its section."""
    if not isinstance(rule, str):
        return False
    joined = "".join(f"\n    {line}" for line in exclusion_lines(n, exclusion))
    return (
        f"{joined}\n\n  match:\n    {exclusion_match_line()}\n\n" in rule
        and f"\n\n  condition:\n    {exclusion_condition(n, exclusion)}\n}}" in rule
    )


def _checked_table(exclusion: TableExclusion) -> str:
    if not _TABLE_NAME.fullmatch(exclusion.table):
        raise SigmaFeatureNotSupportedByBackendError(
            f"The data table name {exclusion.table!r} can't be written in the condition of a YARA-L rule: it must be "
            "ASCII letters, digits and underscores, and must not start with a digit"
        )
    return exclusion.table
