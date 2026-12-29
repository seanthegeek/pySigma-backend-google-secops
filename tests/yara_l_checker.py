"""Check that a YARA-L rule is put together correctly, by reading its text.

rule_problems() reads a whole rule and returns what is wrong with it, one line of text for each problem. The only code
of this package it uses is is_repeated(), for "all" and "any", and to find the repeated message that the field joined
with a data table is in. The checks come from Google's pages on the sections of a rule
(https://docs.cloud.google.com/chronicle/docs/yara-l/events-syntax and its neighbors) and from what compiled on a tenant
(#55):

- the sections are meta:, events:, match:, outcome: and condition:, in that order, and each of them has lines. match:
  and outcome: may be missing;
- every variable is declared before it is used: an event variable by a field of it in events:, a placeholder by a line
  of events: that gives it a field, and an outcome variable by its own line of outcome:;
- no outcome variable is declared twice, or has the name of a placeholder or of an event variable;
- every match variable is given a field of every event variable, once, on a line of its own, so never inside an OR
  ("All event variables used in a rule must be joined with every other event variable", events page; #55, C1);
- a line of events: is about one event, unless it compares the times of two;
- every event variable is named in condition:, and "or" isn't, because the backend never needs it there and SecOps
  accepts it for two events only (#55, C6);
- "!" is written only in condition:, right before an event variable: that event must not exist. Then another event must
  exist, match: ties its window to one event, which is declared and must exist ("the pivot event variable must be
  involved in at least one bounded condition", condition page), and no line of outcome: and no comparison of times reads
  the event that must not exist, whose fields are all zero values;
- "all" and "any" are written only in events:, right before a field that can hold several values ("any and all operators
  are only compatible with repeated fields (not scalar fields)",
  https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields; #55). Which fields those are comes from the
  bundled UDM field schema. A missing "all" or "any" isn't reported;
- a data table or reference list is named after "in", "in regex" or "in cidr", or in one join of a data table that
  leaves out events (#195), in no other place. The join is one of three whole lines: $listed = %table.column, which can
  end in nocase, net.ip_in_range_cidr($listed, %table.column) and re.regex($listed, %table.column) (data tables page,
  https://docs.cloud.google.com/chronicle/docs/investigation/data-tables; #55, D16 to D20). $listed is a placeholder
  that is given a field, and not the match variable; the match variables are given metadata.id and nothing else (D13,
  D14); condition: is only "$event1 and #table = 0"; and no variable has the table's name, because "#name" counts
  whatever has it. No other line of events: may name the joined field, or another field of the same repeated message,
  without "any" or "all", which would hide some of the values from the join;
- "#name" in condition: is an event variable or the joined table, and every placeholder is matched or joined;
- there are at most 20 outcome variables, and in a rule with a match: section each is an aggregation;
- numbers in outcome: and condition: are whole (#55, T5 and C5).

A string or a regular expression in a query can hold any text, such as "$event1." or "//", so the rule is split into
tokens first and only the tokens are looked at. Text that isn't a token the backend writes raises UnreadableRule.
"""

import json
import re
from dataclasses import dataclass
from importlib import resources

from sigma.pipelines.secops.field_types import is_repeated

MAX_OUTCOME_VARIABLES = 20
SECTIONS = ("meta", "events", "match", "outcome", "condition")
AGGREGATIONS = frozenset(
    {"max", "min", "sum", "count", "count_distinct", "array", "array_distinct", "window.avg", "window.median"}
)


UDM_SCHEMA = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)


class UnreadableRule(ValueError):
    """The rule has text this checker doesn't know."""


# A comment is listed so that it is refused: the backend writes none, and "//" would hide the rest of its line.
_TOKEN = re.compile(
    r"""(?P<string>"(?:[^"\\]|\\.)*")
    |(?P<comment>//|/\*)
    |(?P<regex>/(?:[^/\\]|\\.)*/)
    |(?P<variable>[$\#][A-Za-z_][A-Za-z0-9_]*)(?P<path>(?:\.[A-Za-z_][A-Za-z0-9_]*)*(?:\["(?:[^"\\]|\\.)+"\])?)
    |(?P<window>[0-9]+[mhd]\b)
    |(?P<number>[0-9]+(?:\.[0-9]+)?\b)
    |(?P<list>%[A-Za-z0-9_.]+)
    |(?P<word>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)
    |(?P<mark>!=|<=|>=|[!=<>(){},:])""",
    re.X,
)


@dataclass(frozen=True)
class Token:
    """A piece of the rule. For a variable, text is its name with the "$" or "#", and path is its field, if any."""

    kind: str
    text: str
    path: str = ""


@dataclass(frozen=True)
class Line:
    text: str
    tokens: tuple[Token, ...]

    @property
    def variables(self) -> list[Token]:
        return [token for token in self.tokens if token.kind == "variable"]


def _line(text: str) -> Line:
    """Split one line of a rule into tokens."""
    tokens: list[Token] = []
    position = 0
    text = text.strip(" ")
    while position < len(text):
        if text[position] == " ":
            position += 1
            continue
        match = _TOKEN.match(text, position)
        if match is None or match["comment"]:
            raise UnreadableRule(f"Can't read {text[position : position + 40]!r}")
        if match["variable"]:
            tokens.append(Token("variable", match["variable"], match["path"].removeprefix(".")))
        else:
            tokens.append(Token(match.lastgroup or "", match[0]))
        position = match.end()
    return Line(text, tuple(tokens))


@dataclass(frozen=True)
class Join:
    """The line of events: that joins a data table: a placeholder with a column, by one of three kinds of comparison."""

    placeholder: str
    kind: str
    nocase: bool
    table: str
    column: str


# The three joins the backend writes. A line is compared as a whole.
_JOIN = re.compile(
    r"""(?P<text>\$[a-z_]+)\ =\ (?P<text_list>%\w+\.\w+)(?P<nocase>\ nocase)?
    |net\.ip_in_range_cidr\((?P<cidr>\$[a-z_]+),\ (?P<cidr_list>%\w+\.\w+)\)
    |re\.regex\((?P<regex>\$[a-z_]+),\ (?P<regex_list>%\w+\.\w+)\)""",
    re.X | re.A,
)


def _join(line: Line) -> Join | None:
    """The join of a data table that a line is, or None for any other line."""
    match = _JOIN.fullmatch(line.text)
    if match is None:
        return None
    [kind] = [kind for kind in ("text", "cidr", "regex") if match[kind]]
    table, column = match[f"{kind}_list"][1:].split(".")
    return Join(match[kind], kind, match["nocase"] is not None, table, column)


def _is(token: Token, text: str) -> bool:
    return token.kind == "mark" and token.text == text


def sections_of(rule: str) -> list[tuple[str, list[Line]]]:
    """The name and the lines of each section of a rule, in the order they are written."""
    lines = [_line(text) for text in rule.split("\n")]
    head, last = lines[0], lines[-1]
    if not re.fullmatch(r"rule [a-z_][a-z0-9_]* \{", head.text) or last.text != "}" or len(lines) < 2:
        raise UnreadableRule(f"The rule doesn't start with 'rule <name> {{' and end with '}}': {head.text!r}")
    sections: list[tuple[str, list[Line]]] = []
    for line in lines[1:-1]:
        if not line.tokens:
            continue
        if len(line.tokens) == 2 and line.tokens[0].kind == "word" and _is(line.tokens[1], ":"):
            sections.append((line.tokens[0].text, []))
        elif sections:
            sections[-1][1].append(line)
        else:
            raise UnreadableRule(f"A line before the first section: {line.text!r}")
    return sections


def _assigned(line: Line) -> tuple[str, str] | None:
    """The placeholder and the event variable of a line that is only $placeholder = $event.field, or None."""
    if len(line.tokens) != 3 or not _is(line.tokens[1], "=") or len(line.variables) != 2:
        return None
    placeholder, field = line.variables
    return None if placeholder.path or not field.path else (placeholder.text, field.text)


def _is_order(line: Line) -> bool:
    """Whether a line only compares the times of two events."""
    return (
        len(line.tokens) == 3
        and _is(line.tokens[1], "<=")
        and [token.path for token in line.variables] == ["metadata.event_timestamp.seconds"] * 2
    )


def _match_variables(match: list[Line]) -> tuple[list[str], list[str]]:
    """The variables that lines of match: group by, and the events their windows are tied to (over 5m after $event)."""
    grouped: list[str] = []
    pivots: list[str] = []
    for line in match:
        *_, word, last = [Token("", ""), *line.tokens]
        tied = word.kind == "word" and word.text in ("after", "before") and last.kind == "variable"
        names = [token.text for token in line.variables]
        if tied:
            pivots.append(names.pop())
        grouped += names
    return grouped, pivots


def _absence_problems(sections: dict[str, list[Line]], event_variables: list[str], pivots: list[str]) -> list[str]:
    """The problems of events that must not exist ("!$event2"), and of windows tied to one event."""
    problems: list[str] = []
    present: set[str] = set()
    absent: set[str] = set()
    for name in ("events", "match", "outcome", "condition"):
        for line in sections.get(name, []):
            before = [Token("", ""), *line.tokens]
            for previous, token in zip(before, [*line.tokens, Token("", "")], strict=True):
                is_event = token.kind == "variable" and token.text in event_variables and not token.path
                if _is(previous, "!") and not (name == "condition" and is_event):
                    problems.append(f"'!' isn't before an event variable of condition:: {line.text}")
                elif name == "condition" and token.kind == "variable":
                    event = token.text.replace("#", "$")
                    if event in event_variables:
                        (absent if _is(previous, "!") else present).add(event)
    if any(
        token.kind == "word" and token.text.lower() == "or" for line in sections["condition"] for token in line.tokens
    ):
        problems.append("condition: uses 'or'")
    if not present:
        problems.append("condition: needs no event to exist")
    problems += [f"{event} must exist and must not exist" for event in sorted(present & absent)]
    problems += [
        f"the window is tied to {event}, which isn't an event" for event in pivots if event not in event_variables
    ]
    problems += [f"the window is tied to {event}, which must not exist" for event in pivots if event in absent]
    if absent and not pivots:
        problems.append("an event must not exist, but the window isn't tied to an event")
    reading = [*sections.get("outcome", []), *(line for line in sections["events"] if _is_order(line))]
    for line in reading:
        problems += [
            f"a line reads {token.text}, which must not exist: {line.text}"
            for token in line.variables
            if token.text in absent
        ]
    return problems


def _modifier_problems(sections: dict[str, list[Line]]) -> list[str]:
    """The problems of "all" and "any"."""
    problems: list[str] = []
    for name in ("events", "match", "outcome", "condition"):
        for line in sections.get(name, []):
            for token, following in zip(line.tokens, [*line.tokens[1:], Token("", "")], strict=True):
                if token.kind != "word" or token.text.lower() not in ("all", "any"):
                    continue
                if name != "events" or following.kind != "variable" or not following.path:
                    problems.append(f"'{token.text}' isn't before a field in events:: {line.text}")
                elif not is_repeated(following.path, UDM_SCHEMA):
                    problems.append(f"'{token.text}' is before {following.path}, which holds one value")
    return problems


def _parentheses_match(line: Line) -> bool:
    depth = 0
    for token in line.tokens:
        depth += _is(token, "(") - _is(token, ")")
        if depth < 0:
            return False
    return depth == 0


def _events_problems(events: list[Line], matched: list[str]) -> tuple[list[str], list[str], set[str]]:
    """The problems of events:, the event variables it declares, and the placeholders it declares."""
    problems: list[str] = []
    event_variables = list(dict.fromkeys(token.text for line in events for token in line.variables if token.path))
    assignments: list[tuple[str, str]] = []
    for line in events:
        if _join(line) is not None:
            continue  # _join_problems looks at it.
        assigned = _assigned(line)
        if assigned is not None:
            assignments.append(assigned)
            continue
        inside_or = any(token.kind == "word" and token.text.lower() == "or" for token in line.tokens)
        for token in line.variables:
            if not token.path:
                problems.append(f"{token.text} is used {'inside an OR' if inside_or else 'in a longer line'}")
        if len({token.text for token in line.variables if token.path}) > 1 and not _is_order(line):
            problems.append(f"a line is about several events: {line.text}")
    for name in matched:
        for event in event_variables:
            times = assignments.count((name, event))
            if times != 1:
                problems.append(f"{name} is given a field of {event} {times} times")
    return problems, event_variables, {name for name, _ in assignments}


def _join_problems(sections: dict[str, list[Line]], matched: list[str], event_variables: list[str]) -> list[str]:
    """The problems of a data table's join, and of every other place that names a list or a table (see the top)."""
    problems: list[str] = []
    events = sections["events"]
    joins = [join for join in map(_join, events) if join is not None]
    for name in ("events", "match", "outcome", "condition"):
        for line in sections.get(name, []):
            if name == "events" and _join(line) is not None:
                continue
            words = [Token("", ""), Token("", ""), *line.tokens]
            for first, second, token in zip(words, words[1:], words[2:], strict=False):
                if token.kind != "list":
                    continue
                looked_up = second.text == "in" or (first.text == "in" and second.text in ("regex", "cidr"))
                if name != "events" or not looked_up:
                    problems.append(f"{token.text} is neither looked up with 'in' nor joined: {line.text}")
    fields = {
        placeholder.text: field.path for line in events if _assigned(line) for placeholder, field in [line.variables]
    }
    joined = {join.placeholder for join in joins}
    problems += [f"{name} is neither matched nor joined" for name in fields if name not in {*matched, *joined}]
    condition = " ".join(line.text for line in sections["condition"])
    counted = {token.text for line in sections["condition"] for token in line.variables if token.text[0] == "#"}
    tables = {f"#{join.table}" for join in joins}
    known = tables | {event.replace("$", "#") for event in event_variables}
    problems += [f"{name} counts neither an event nor a joined table" for name in sorted(counted - known)]
    if len(joins) > 1:
        problems.append("events: has several joins")
    for join in joins:
        field = fields.get(join.placeholder)
        if field is None:
            problems.append(f"{join.placeholder} is joined but not given a field")
        elif join.placeholder in matched:
            problems.append(f"{join.placeholder} is matched and joined, so its values are tested one at a time")
        if not matched or {fields.get(name) for name in matched} != {"metadata.id"}:
            problems.append("a rule with a join must match by metadata.id only")
        if condition != f"$event1 and #{join.table} = 0":
            problems.append(f"condition: doesn't need {join.table} to have no joined row: {condition}")
        declaring = [*events, *sections.get("outcome", [])]
        if join.table.lower() in {token.text[1:].lower() for line in declaring for token in line.variables}:
            problems.append(f"the table {join.table} has the name of a variable")
        if field is not None:
            problems += _hidden_values(events, field)
    return problems


def _hidden_values(events: list[Line], joined: str) -> list[str]:
    """The lines whose condition is tested on one entry of the list the joined field is in, before the join sees it."""
    parts = joined.split(".")
    prefixes = [".".join(parts[:count]) for count in range(1, len(parts) + 1)]
    shared = next((prefix for prefix in prefixes if is_repeated(prefix, UDM_SCHEMA)), None)
    problems: list[str] = []
    for line in events:
        if shared is None or _assigned(line) is not None:
            continue
        for before, token in zip([Token("", ""), *line.tokens], line.tokens, strict=False):
            if before.text not in ("any", "all") and f"{token.path}.".startswith(f"{shared}."):
                problems.append(f"a line hides values of {joined} from the join: {line.text}")
    return problems


def _outcome_problems(
    outcome: list[Line], event_variables: list[str], placeholders: set[str], has_match: bool
) -> tuple[list[str], set[str]]:
    """The problems of outcome:, and the variables it declares."""
    problems: list[str] = []
    names: set[str] = set()
    for line in outcome:
        if len(line.tokens) < 3 or line.tokens[0].kind != "variable" or not _is(line.tokens[1], "="):
            problems.append(f"a line of outcome: declares nothing: {line.text}")
            continue
        name, value = line.tokens[0].text, line.tokens[2:]
        if name in names:
            problems.append(f"{name} is declared twice in outcome:")
        if name in placeholders or name in event_variables:
            problems.append(f"{name} is declared in events: and in outcome:")
        for token in line.variables[1:]:
            if token.text not in {*event_variables, *placeholders, *names}:
                problems.append(f"{token.text} is used in outcome: but not declared before")
        aggregated = value[0].text in AGGREGATIONS and len(value) > 1 and _is(value[1], "(") and _is(value[-1], ")")
        if has_match and not aggregated:
            problems.append(f"{name} isn't an aggregation in a rule with a match: section")
        names.add(name)
    if len(outcome) > MAX_OUTCOME_VARIABLES:
        problems.append(f"outcome: has {len(outcome)} variables, more than {MAX_OUTCOME_VARIABLES}")
    return problems, names


def rule_problems(rule: str) -> list[str]:
    """What is wrong with a rule, or an empty list. See the module's description for the checks."""
    written = sections_of(rule)
    order = [name for name, _ in written]
    if order != [name for name in SECTIONS if name in order] or not {"meta", "events", "condition"} <= set(order):
        # The other checks need to know which section is which.
        return [f"the sections are {', '.join(order)}"]
    empty = [f"{name}: has no lines" for name, lines in written if not lines]
    if empty:
        return empty
    sections = dict(written)
    outcome, condition = sections.get("outcome", []), sections["condition"]

    matched, pivots = _match_variables(sections.get("match", []))
    problems = [f"{name} is matched twice" for name in sorted(set(matched)) if matched.count(name) > 1]
    more, event_variables, placeholders = _events_problems(sections["events"], matched)
    problems += more
    more, outcome_names = _outcome_problems(outcome, event_variables, placeholders, "match" in sections)
    problems += more

    problems += _join_problems(sections, matched, event_variables)

    in_condition = {token.text.replace("#", "$") for line in condition for token in line.variables}
    joined_tables = {f"${join.table}" for join in map(_join, sections["events"]) if join is not None}
    for name in sorted(in_condition - {*event_variables, *placeholders, *outcome_names, *joined_tables}):
        problems.append(f"{name} is used in condition: but not declared")
    problems += [f"{name} isn't named in condition:" for name in event_variables if name not in in_condition]
    problems += _absence_problems(sections, event_variables, pivots)
    problems += _modifier_problems(sections)
    for line in [*outcome, *condition]:
        numbers = [token.text for token in line.tokens if token.kind == "number"]
        problems += [f"{number} isn't a whole number" for number in numbers if not number.isdigit()]
    for line in [*sections["events"], *outcome, *condition]:
        if not _parentheses_match(line):
            problems.append(f"the parentheses don't match: {line.text}")
    return problems


def joined_table(rule: str) -> tuple[Join, str] | None:
    """The join of a data table in a rule, with the field whose values it looks at, or None. The rule must be right."""
    events = dict(sections_of(rule))["events"]
    fields = {
        placeholder.text: field.path for line in events if _assigned(line) for placeholder, field in [line.variables]
    }
    return next(((join, fields[join.placeholder]) for join in map(_join, events) if join is not None), None)


def event_query(rule: str, event: int) -> str:
    """The query of one event variable, $event<event>, as one text for tests/query_oracle.py.

    It joins the lines of events: about that event with AND, which is what separate lines mean ("predicates are joined
    using the and operator", https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). The lines that give a
    field to a placeholder or compare the times of two events are left out.
    """
    lines = [line for line in dict(sections_of(rule))["events"] if _assigned(line) is None and not _is_order(line)]
    about = [line.text for line in lines if any(token.text == f"$event{event}" for token in line.variables)]
    return " AND ".join(f"({text})" for text in about)
