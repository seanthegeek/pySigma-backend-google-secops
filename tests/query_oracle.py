"""Evaluate a Sigma condition and the query the backend wrote for it on the same sample events.

The Sigma side follows the Sigma specification's meaning of each value type, working on the parsed condition tree.
The query side reads the text of a default-format query: field comparisons (`=`, `!=`, `<`, `<=`, `>`, `>=`) with a
quoted string, a /regular expression/ or a whole number, an optional `nocase`, `net.ip_in_range_cidr(field, "net")`,
`AND`, `OR`, `NOT` and parentheses, where NOT binds tighter than AND and AND tighter than OR (the order Google's
YARA-L expressions page gives). Anything else in the query raises UnsupportedQuery, so a change to the backend's
output syntax fails the tests instead of passing unchecked. A field name may carry a YARA-L event variable, which both
sides remove, so the text of a YARA-L events: line can be read too. It must be the variable the caller says the query
is about (`$event1.` if the caller says nothing), so a query that names another event is refused.

A grouped alias (such as hash or user) stands for several member fields. The callers name the aliases they use and
their members (`aliases`); events hold the members' values. On the Sigma side a condition on an alias holds when it
holds for any member, except null, an empty string and exists: false, which hold when they hold for every member:
the meaning UDM search gives an alias on a SecOps tenant (#55, U2, U3 and M2).
"""

import ipaddress
import itertools
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.types import (
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

Event = dict[str, str | int]


class UnsupportedQuery(ValueError):
    """The query uses syntax this evaluator doesn't understand."""


# Sample values for every field the shapes in test_negation.py use. They include the values and near misses
# (different case, the value inside a longer one, an empty value) that tell a wrong query from a right one.
SAMPLES: dict[str, list[str | int]] = {
    "metadata.event_type": ["NETWORK_CONNECTION"],
    "principal.process.file.full_path": [
        "a.exe",
        "b.exe",
        "abc",
        "xabcx",
        "Abc",
        "abcdef",
        "def",
        "",
        "axxb",
        "x -c y",
        "x /c y",
        "adc",
        "YWJj",
    ],
    # 1024 is the number in the |lt, |lte, |gt and |gte shapes, and 1023 and 1025 are next to it, so a query that
    # gets the boundary wrong (< for <=, or > for >=) disagrees with the rule on at least one event. 0 also stands
    # for an unset port (see UNSET_NUMBER_FIELDS). target.port is a signed int32 in the UDM schema, so it can hold
    # -1, which a comparison with 0 (|gte: 0) must keep below its lower limit; rules and queries never write a
    # negative literal, but an event can hold one.
    "target.port": [-1, 0, 80, 443, 1000, 1023, 1024, 1025, 2000],
    "target.ip": ["10.1.1.1", "192.168.1.1", "8.8.8.8"],
    "principal.user.userid": ["alice", "bob", "carol"],
    # Every name of the network.ip_protocol enum (udm_field_schema.json). There is no "" sample: in this oracle's
    # model the first name also stands for an unset field (see UNSET_ENUM_NAMES).
    "network.ip_protocol": [
        "UNKNOWN_IP_PROTOCOL",
        "EIGRP",
        "ESP",
        "ETHERIP",
        "GRE",
        "ICMP",
        "ICMP6",
        "IGMP",
        "IP6IN4",
        "PIM",
        "SCTP",
        "TCP",
        "UDP",
        "VRRP",
    ],
}

# The enum fields in SAMPLES and the first name their enum lists. This oracle models an unset enum field as holding
# that first name, as the backend does. That model rests on what was observed for network.ip_protocol on a SecOps
# tenant (#55): network.ip_protocol = "" doesn't compile, and network.ip_protocol = "UNKNOWN_IP_PROTOCOL" finds events
# that have no protocol. In the model a query can't tell an unset field from one set to its first name, so the Sigma
# side treats an event with the first name as possibly unset: null, an empty string and exists: false match it,
# exists: true doesn't, and a string or regular expression matches it when it matches either the name or the empty
# string. The query side rejects a comparison with "" on these fields (_compare), as the tenant did for
# network.ip_protocol.
UNSET_ENUM_NAMES: dict[str, str] = {"network.ip_protocol": "UNKNOWN_IP_PROTOCOL"}

# The numeric fields in SAMPLES. This oracle models an unset numeric field as holding 0, as the backend does: on a
# SecOps tenant target.port = 0 finds events that have no target.port value, and target.port != 0 finds every event
# that has one, in UDM search and YARA-L (#55). As for enum fields, a query can't tell an unset field from one set
# to 0, so the Sigma side treats an event with 0 as possibly unset: null, an empty string and exists: false match it,
# and exists: true doesn't. A comparison (|lt, |lte, |gt, |gte) treats it as unset and doesn't match it, because in
# Sigma a comparison doesn't match a missing field, while in SecOps a comparison treats an unset numeric field as 0
# (target.port < 1 returns events without a port, #55); the backend adds field != 0 to a comparison whose range
# includes 0 for that reason. A plain number treats 0 as a real 0, since the backend writes field = 0 for it. The
# query side compares 0 like any other number, as SecOps does. It rejects a quoted value and a regular expression on
# these fields (_compare), which SecOps rejects on a numeric field (#55, #83), and a negative number, which the
# backend never writes.
UNSET_NUMBER_FIELDS: frozenset[str] = frozenset({"target.port"})


def sample_events() -> list[Event]:
    """Every combination of the sample values."""
    return [dict(zip(SAMPLES, combo, strict=True)) for combo in itertools.product(*SAMPLES.values())]


def _sigma_string_matches(value: SigmaString, text: str, cased: bool) -> bool:
    """Sigma string matching: the whole text must match, with * for any run and ? for any one character."""
    pattern = "".join(
        re.escape(part) if isinstance(part, str) else ".*" if part == SpecialChars.WILDCARD_MULTI else "."
        for part in value.s
    )
    return re.fullmatch(pattern, text, re.S | (0 if cased else re.I)) is not None


Aliases = dict[str, tuple[str, ...]]

EVENT_VARIABLE = "$event1."


def _leaf_matches(cond: ConditionFieldEqualsValueExpression, event: Event, aliases: Aliases) -> bool:
    field, value = cond.field.removeprefix(EVENT_VARIABLE), cond.value
    if isinstance(value, SigmaExpansion):
        return any(_leaf_matches(ConditionFieldEqualsValueExpression(field, v), event, aliases) for v in value.values)
    if field in aliases:
        members = [ConditionFieldEqualsValueExpression(member, value) for member in aliases[field]]
        unset = (
            isinstance(value, SigmaNull)
            or (isinstance(value, SigmaString) and not value.s)
            or (isinstance(value, SigmaExists) and not value)
        )
        return (all if unset else any)(_leaf_matches(member, event, aliases) for member in members)
    actual = event[field]
    if UNSET_ENUM_NAMES.get(field) == actual:
        # The field may be unset (see UNSET_ENUM_NAMES).
        if isinstance(value, SigmaNull):
            return True
        if isinstance(value, SigmaExists):
            return not value
        return _value_matches(value, actual) or _value_matches(value, "")
    if field in UNSET_NUMBER_FIELDS and actual == 0:
        # The field may be unset (see UNSET_NUMBER_FIELDS). A comparison treats it as unset, and a number as a real 0.
        if isinstance(value, SigmaNull) or (isinstance(value, SigmaString) and not value.s):
            return True
        if isinstance(value, SigmaExists):
            return not value
        if isinstance(value, SigmaCompareExpression):
            return False
    return _value_matches(value, actual)


def _value_matches(value: object, actual: str | int) -> bool:
    if isinstance(value, SigmaCasedString):
        return _sigma_string_matches(value, str(actual), cased=True)
    if isinstance(value, SigmaString):
        return _sigma_string_matches(value, str(actual), cased=False)
    if isinstance(value, SigmaCompareExpression):
        assert isinstance(actual, int)
        number = value.number.number
        return {"LT": actual < number, "LTE": actual <= number, "GT": actual > number, "GTE": actual >= number}[
            value.op.name
        ]
    if isinstance(value, SigmaNumber):
        if isinstance(actual, str):
            # A number on a string field is the text of its digits, compared like a quoted string, ignoring case
            # (#84).
            return str(actual).casefold() == str(value).casefold()
        return actual == value.number
    if isinstance(value, SigmaRegularExpression):
        # A regular expression is case-sensitive unless the rule has the i flag (|re|i), as the backend writes it (#76).
        flags = 0
        for flag in value.flags:
            flags |= SigmaRegularExpression.sigma_to_python_flags[flag]
        return re.search(str(value.regexp), str(actual), flags) is not None
    if isinstance(value, SigmaCIDRExpression):
        return ipaddress.ip_address(str(actual)) in value.network
    # Null and exists both mean a comparison with the empty string, on both sides: here null and exists: false are
    # == "" and exists: true is != "", and the query side reads the backend's = "" and != "" as the same tests
    # (_compare). The sample events have no missing fields, so neither side tells a missing field from an empty one.
    # An enum field is different: see UNSET_ENUM_NAMES and _leaf_matches.
    if isinstance(value, SigmaNull):
        return actual == ""
    if isinstance(value, SigmaExists):
        return (actual != "") == bool(value)
    raise TypeError(f"The evaluator has no meaning for {type(value).__name__}")


def sigma_matches(cond: object, event: Event, aliases: Aliases | None = None) -> bool:
    """Whether the parsed Sigma condition is true for the event. aliases names the grouped aliases and their members."""
    aliases = aliases or {}
    if isinstance(cond, ConditionAND):
        return all(sigma_matches(arg, event, aliases) for arg in cond.args)
    if isinstance(cond, ConditionOR):
        return any(sigma_matches(arg, event, aliases) for arg in cond.args)
    if isinstance(cond, ConditionNOT):
        return not sigma_matches(cond.args[0], event, aliases)
    if isinstance(cond, ConditionFieldEqualsValueExpression):
        return _leaf_matches(cond, event, aliases)
    raise TypeError(f"The evaluator has no meaning for {type(cond).__name__}")


_TOKEN = re.compile(
    r"""\s*(?:
    (?P<lp>\()
    |(?P<rp>\))
    |(?P<kw>AND|OR|NOT)\b
    |net\.ip_in_range_cidr\((?P<cf>(?:\$event[0-9]+\.)?[A-Za-z_][\w.]*),\ "(?P<cv>[^"]*)"\)
    |(?P<f>(?:\$event[0-9]+\.)?[A-Za-z_][\w.]*)
    \ (?P<op>!=|<=|>=|=|<|>)\ (?P<v>"(?:[^"\\]|\\.)*"|/(?:[^/\\]|\\.)*/|-?\d+)(?P<nc>\ nocase)?
    )""",
    re.X,
)

_Node = Callable[[Event], bool]


def _without_variable(field: str) -> str:
    return re.sub(r"^\$event[0-9]+\.", "", field)


def _tokens(query: str, variable: str) -> list[re.Match[str]]:
    position, tokens = 0, []
    while query[position:].strip():
        match = _TOKEN.match(query, position)
        if match is None:
            raise UnsupportedQuery(f"Can't read the query at {query[position : position + 60]!r}")
        name = match["cf"] or match["f"] or ""
        if name.startswith("$") and not name.startswith(variable):
            raise UnsupportedQuery(f"The query is about {variable!r}, but names {name!r}")
        tokens.append(match)
        position = match.end()
    return tokens


def _compare(match: re.Match[str], event: Event) -> bool:
    if match["cf"]:
        return ipaddress.ip_address(str(event[_without_variable(match["cf"])])) in ipaddress.ip_network(match["cv"])
    field = _without_variable(match["f"])
    actual, operator, literal, nocase = event[field], match["op"], match["v"], bool(match["nc"])
    if literal == '""' and field in UNSET_ENUM_NAMES:
        raise UnsupportedQuery(
            f'A comparison with "" on an enum field, which didn\'t compile for network.ip_protocol on a SecOps tenant '
            f"(#55): {match[0]!r}"
        )
    if field in UNSET_NUMBER_FIELDS and literal[0] in '"/':
        raise UnsupportedQuery(
            f"A quoted value or a regular expression on a numeric field, which SecOps rejects (#55, #83): {match[0]!r}"
        )
    if literal.startswith("-"):
        raise UnsupportedQuery(
            f"A negative number, which Google documents no literal for and the backend never writes: {match[0]!r}"
        )
    if literal.startswith('"'):
        text = re.sub(r"\\(.)", r"\1", literal[1:-1])
        left, right = (str(actual).casefold(), text.casefold()) if nocase else (str(actual), text)
        equal = left == right
    elif literal.startswith("/"):
        equal = re.search(literal[1:-1], str(actual), re.I if nocase else 0) is not None
    else:
        if nocase:
            raise UnsupportedQuery(f"nocase after a number in {match[0]!r}")
        assert isinstance(actual, int)
        number = int(literal)
        return {"=": actual == number, "!=": actual != number, "<": actual < number, "<=": actual <= number,
                ">": actual > number, ">=": actual >= number}[operator]  # fmt: skip
    if operator == "=":
        return equal
    if operator == "!=":
        return not equal
    raise UnsupportedQuery(f"Operator {operator} on a string or regular expression in {match[0]!r}")


def compile_query(query: str, variable: str = EVENT_VARIABLE) -> _Node:
    """Read the query text once and return a function that evaluates it on an event. variable is the only event variable
    a field name may carry."""
    tokens = _tokens(query, variable)
    position = 0

    def peek() -> re.Match[str] | None:
        return tokens[position] if position < len(tokens) else None

    def take() -> re.Match[str]:
        nonlocal position
        token = peek()
        if token is None:
            raise UnsupportedQuery(f"The query ends too early: {query!r}")
        position += 1
        return token

    def parse_or() -> _Node:
        parts = [parse_and()]
        while (token := peek()) is not None and token["kw"] == "OR":
            take()
            parts.append(parse_and())
        return lambda event: any(part(event) for part in parts)

    def parse_and() -> _Node:
        parts = [parse_not()]
        while (token := peek()) is not None and token["kw"] == "AND":
            take()
            parts.append(parse_not())
        return lambda event: all(part(event) for part in parts)

    def parse_not() -> _Node:
        token = peek()
        if token is not None and token["kw"] == "NOT":
            take()
            inner = parse_not()
            return lambda event: not inner(event)
        if token is not None and token["lp"]:
            take()
            inner = parse_or()
            if (closing := take())["rp"] is None:
                raise UnsupportedQuery(f"Expected ')' but found {closing[0]!r} in {query!r}")
            return inner
        atom = take()
        if atom["kw"] or atom["rp"]:
            raise UnsupportedQuery(f"Unexpected {atom[0]!r} in {query!r}")
        return lambda event: _compare(atom, event)

    node = parse_or()
    if position != len(tokens):
        raise UnsupportedQuery(f"Unexpected {tokens[position][0]!r} in {query!r}")
    return node


@dataclass(frozen=True)
class Disagreement:
    """An event where the query and the rule give different answers."""

    event: Event
    rule_matches: bool


def disagreements(
    tree: object, query: str, events: list[Event], aliases: Aliases | None = None
) -> Iterator[Disagreement]:
    """The events where the query and the Sigma condition tree (tree) differ. aliases is as for sigma_matches."""
    evaluate = compile_query(query)
    for event in events:
        expected = sigma_matches(tree, event, aliases)
        if evaluate(event) != expected:
            yield Disagreement(event, expected)


def has_or_outside_parentheses(query: str) -> bool:
    """Whether the query text has an OR that isn't inside parentheses, a "quoted string" or a /regular expression/.

    This reads the text on its own, without the backend's code or the tokenizer above, so tests can check the
    backend's decision to leave out the parentheses around a query (#102) against the text itself. A backslash
    escapes the next character inside a string or a regular expression. Outside them, a "/" can only start a
    regular expression, because the backend writes "/" nowhere else. OR counts as a word: not part of a field name
    or a longer word. Unbalanced parentheses, or a string or regular expression that isn't closed, raise
    UnsupportedQuery.
    """
    depth = 0
    position = 0
    found = False
    while position < len(query):
        char = query[position]
        if char in '"/':
            end = position + 1
            while end < len(query) and query[end] != char:
                end += 2 if query[end] == "\\" else 1
            if end >= len(query):
                raise UnsupportedQuery(f"A string or regular expression isn't closed in {query!r}")
            position = end + 1
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise UnsupportedQuery(f"Unbalanced parentheses in {query!r}")
        elif (
            depth == 0
            and query.startswith("OR", position)
            and (position == 0 or not (query[position - 1].isalnum() or query[position - 1] in "_.$"))
            and (position + 2 == len(query) or not (query[position + 2].isalnum() or query[position + 2] in "_."))
        ):
            found = True
        position += 1
    if depth != 0:
        raise UnsupportedQuery(f"Unbalanced parentheses in {query!r}")
    return found


def query_line(query: str) -> str:
    """The query as the events: section or the default format's event-type prefix writes it after an event type.

    In parentheses when its text has an OR outside them (has_or_outside_parentheses), without them otherwise (#102).
    Only for queries the backend writes from typed comparisons, value lists and the joins of those, where it can
    prove the text has no OR; plain text such as a query expression keeps the parentheses whatever it holds.
    """
    return f"({query})" if has_or_outside_parentheses(query) else query
