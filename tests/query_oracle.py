"""Evaluate a Sigma condition and the query the backend wrote for it on the same sample events.

The Sigma side follows the Sigma specification's meaning of each value type, working on the parsed condition tree.
The query side reads the text of a default-format query: field comparisons (`=`, `!=`, `<`, `<=`, `>`, `>=`) with a
quoted string, a /regular expression/, a whole number or another field, an optional `nocase`,
`net.ip_in_range_cidr(field, "net")`, `AND`, `OR`, `NOT` and parentheses, where NOT binds tighter than AND and AND
tighter than OR (the order Google's YARA-L expressions page gives). Anything else in the query raises UnsupportedQuery,
so a change to the backend's output syntax fails the tests instead of passing unchecked. A field name may carry a
YARA-L event variable, which both sides remove, so the text of a YARA-L events: line can be read too. It must be the
variable the caller says the query is about (`$event1.` if the caller says nothing), so a query that names another
event is refused. A map field with its key, such as `additional.fields["key"]`, is a field that holds one text
value, and "" when the event doesn't have the key (#111).

A grouped alias (such as hash or user) stands for several member fields. The callers name the aliases they use and
their members (`aliases`); events hold the members' values. On the Sigma side a condition on an alias holds when it
holds for any member, except null, an empty string and exists: false, which hold when they hold for every member:
the meaning UDM search gives a positive condition on an alias on a SecOps tenant (#55, U2 and M2).

On the Sigma side a string made only of "*" means the same as exists: true (#187). A converted rule already has exists
in its place, so only a tree parsed from an unconverted rule tests that.

An event may hold a list of values for a field, for a repeated field and for a field inside a repeated message (#75).
An empty list is a field that isn't set, and so is one whose values are all zero values, such as "" (the entries of a
repeated message that don't have the field). On the Sigma side a condition matches when it matches any value, except
null, an empty string and exists: false, which match when no value is set. The query side depends on the format, which
it tells by the event variable:

- In a YARA-L query, a condition with "any" or "all" looks at the event's whole list. A condition without them (a bare
  name) is tested on one copy of the event per value, and one copy must satisfy all the bare conditions
  (https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields). With several lists there is a copy for each
  combination of their values. Not modeled: bare conditions on two fields of one repeated message. SecOps tests those on
  one entry of the message, and an event here has a list of values for each field, without the entries they came from.
  So don't test such a query here. "any" and "all" don't need the entries.
- Assumption: the page says "any" holds when "any element of the repeated field satisfies the condition", and not what
  it looks at when the field isn't set. compile_query takes either answer (unset_is_empty). Neither is right for every
  field: on a tenant (#55) `any ... = 0` finds events where a numeric list isn't set, but on events where a text list
  isn't set neither `any ... = /^/` nor `all ... != /^/` finds anything. So a test here doesn't show what SecOps does
  with a pattern that matches empty text on a text list that isn't set.
- In a UDM search a condition with "all" looks at the event's whole list too. Any other condition is tested on one value
  at a time and holds when some value meets it, != included. Each condition is tested by itself, so two values can meet
  two conditions, and NOT in front of a function call holds when some value makes the call false. That was seen on a
  SecOps tenant for = and != and for net.ip_in_range_cidr (#55, #199), not for <, <=, > and >=. "any" is refused in a
  search, because the backend never writes it there. So are NOT in front of anything but one condition, and "all" with
  a grouped alias, which SecOps doesn't accept.

A lookup in a list outside the rule (#195) is a placeholder on the Sigma side, and the caller says for each placeholder
which values are in its list (`placeholders`). On the query side it is `field in %name`, with `regex`, `cidr` or
`nocase`, and the caller gives the rows of each list (`lists`). SecOps tests it on one value at a time, with NOT too
(#55, D4 and D5).

The key of a registry value and its name, joined to one text with a backslash between them, are read from
`strings.concat(key, "\\", name)` (#215), which is compared only with a /regular expression/. A part that the event
doesn't have is "". The Sigma side knows nothing of it, so a caller says itself what the rule means.

A comparison of two text fields (|fieldref, #118) is about fields that hold one value. On the Sigma side a field that
isn't set equals nothing. On the query side an unset field reads as "". So `a = b` holds here when both are unset, and
`a != b` doesn't. When only one is set, the caller chooses whether `a != b` holds (`unset_differs`), because the
backend's query must be right either way.
"""

import ipaddress
import itertools
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.types import (
    Placeholder,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

Scalar = str | int
Event = dict[str, str | int | list[str | int]]


class UnsupportedQuery(ValueError):
    """The query uses syntax this evaluator doesn't understand."""


# Sample values for every field the shapes in test_negation.py use. They include the values and near misses
# (different case, the value inside a longer one, an empty value) that tell a wrong query from a right one.
SAMPLES: dict[str, list[Scalar]] = {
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
    # "ABC" is a sample of principal.process.file.full_path in another case, for a comparison of the two fields.
    "principal.user.userid": ["alice", "bob", "ABC"],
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
UNSET_ENUM_NAMES: dict[str, str] = {
    "network.ip_protocol": "UNKNOWN_IP_PROTOCOL",
    "security_result.action": "UNKNOWN_ACTION",
    "principal.security_result.action": "UNKNOWN_ACTION",
}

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
UNSET_NUMBER_FIELDS: frozenset[str] = frozenset(
    {"target.port", "network.dns.questions.type", "security_result.risk_score"}
)

# The bool fields the oracle knows. An unset one holds false, as on a SecOps tenant (network.is_proxy, #55), and only
# = is written on one.
BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "network.dns.authoritative",
        "network.dns.recursion_available",
        "network.dns.recursion_desired",
        "network.dns.truncated",
        "network.is_proxy",
        "security_result.verdict_info.pwn",
    }
)


def zero_value(field: str) -> Scalar:
    """What a condition reads when the event doesn't have the field."""
    if field in UNSET_ENUM_NAMES:
        return UNSET_ENUM_NAMES[field]
    if field in BOOL_FIELDS:
        return False
    return 0 if field in UNSET_NUMBER_FIELDS else ""


def values_of(field: str, event: Event) -> list[Scalar]:
    """The values an event holds for a field: the zero value for an empty list."""
    held = event[field]
    return (held or [zero_value(field)]) if isinstance(held, list) else [held]


def sample_events() -> list[Event]:
    """Every combination of the sample values."""
    return [{**dict(zip(SAMPLES, combo, strict=True))} for combo in itertools.product(*SAMPLES.values())]


def _sigma_string_matches(value: SigmaString, text: str, cased: bool) -> bool:
    """Sigma string matching: the whole text must match, with * for any run and ? for any one character."""
    pattern = "".join(
        re.escape(part) if isinstance(part, str) else ".*" if part == SpecialChars.WILDCARD_MULTI else "."
        for part in value.s
    )
    return re.fullmatch(pattern, text, re.S | (0 if cased else re.I)) is not None


Aliases = dict[str, tuple[str, ...]]

# For each placeholder of a rule, whether a value is in the list it stands for.
Placeholders = dict[str, Callable[[str], bool]]
# The rows of each list or data table column, by the name a query has after "%".
Lists = dict[str, list[str]]

EVENT_VARIABLE = "$event1."

# The names that stand for several fields in a UDM search.
GROUPED_ALIASES = frozenset(
    {"domain", "email", "file_path", "hash", "hostname", "ip", "namespace", "process_id", "user"}
)


def _is_only_stars(value: object) -> bool:
    if not isinstance(value, SigmaString):
        return False
    return len(value.s) > 0 and all(part == SpecialChars.WILDCARD_MULTI for part in value.s)


def _leaf_matches(
    cond: ConditionFieldEqualsValueExpression, event: Event, aliases: Aliases, placeholders: Placeholders
) -> bool:
    field, value = cond.field.removeprefix(EVENT_VARIABLE), cond.value
    if isinstance(value, SigmaString) and value.contains_placeholder():
        [placeholder] = value.s
        assert isinstance(placeholder, Placeholder) and field not in aliases
        return any(placeholders[placeholder.name](str(actual)) for actual in values_of(field, event))
    if _is_only_stars(value):
        value = SigmaExists(True)
    if isinstance(value, SigmaExpansion):
        values = [ConditionFieldEqualsValueExpression(field, v) for v in value.values]
        return any(_leaf_matches(v, event, aliases, placeholders) for v in values)
    if isinstance(value, SigmaFieldReference):
        first, second = event[field], event[value.field.removeprefix(EVENT_VARIABLE)]
        assert isinstance(first, str) and isinstance(second, str)
        # A field that isn't set equals nothing.
        return "" not in (first, second) and _same_text(first, second, nocase=not value.cased)
    unset = (
        isinstance(value, SigmaNull)
        or (isinstance(value, SigmaString) and not value.s)
        or (isinstance(value, SigmaExists) and not value)
    )
    if field in aliases:
        members = [ConditionFieldEqualsValueExpression(member, value) for member in aliases[field]]
        return (all if unset else any)(_leaf_matches(member, event, aliases, placeholders) for member in members)
    values = values_of(field, event)
    if unset or isinstance(value, SigmaExists):
        # A field whose values are all the zero value may be unset (see UNSET_ENUM_NAMES and UNSET_NUMBER_FIELDS).
        return all(actual == zero_value(field) for actual in values) is unset
    return any(_one_value_matches(field, value, actual) for actual in values)


def _same_text(first: str, second: str, nocase: bool) -> bool:
    return first.casefold() == second.casefold() if nocase else first == second


def _one_value_matches(field: str, value: object, actual: Scalar) -> bool:
    if UNSET_ENUM_NAMES.get(field) == actual:
        # The field may be unset (see UNSET_ENUM_NAMES).
        return _value_matches(value, actual) or _value_matches(value, "")
    if field in UNSET_NUMBER_FIELDS and actual == 0 and isinstance(value, SigmaCompareExpression):
        # The field may be unset (see UNSET_NUMBER_FIELDS). A comparison treats it as unset, and a number as a real 0.
        return False
    return _value_matches(value, actual)


def _value_matches(value: object, actual: Scalar) -> bool:
    if isinstance(value, SigmaBool):
        return actual == bool(value)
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
        # An empty value is in no network.
        return actual != "" and ipaddress.ip_address(str(actual)) in value.network
    # Null, an empty string and exists never get here (_leaf_matches). The sample events have no missing fields other
    # than empty lists, so neither side tells a missing field from an empty one.
    raise TypeError(f"The evaluator has no meaning for {type(value).__name__}")


def sigma_matches(
    cond: object, event: Event, aliases: Aliases | None = None, placeholders: Placeholders | None = None
) -> bool:
    """Whether the parsed Sigma condition is true for the event. aliases names the grouped aliases and their members."""
    aliases, placeholders = aliases or {}, placeholders or {}
    if isinstance(cond, ConditionAND):
        return all(sigma_matches(arg, event, aliases, placeholders) for arg in cond.args)
    if isinstance(cond, ConditionOR):
        return any(sigma_matches(arg, event, aliases, placeholders) for arg in cond.args)
    if isinstance(cond, ConditionNOT):
        return not sigma_matches(cond.args[0], event, aliases, placeholders)
    if isinstance(cond, ConditionFieldEqualsValueExpression):
        return _leaf_matches(cond, event, aliases, placeholders)
    raise TypeError(f"The evaluator has no meaning for {type(cond).__name__}")


# The key after a map field, as in additional.fields["key"].
_MAP_KEY = r'(?:\["(?:[^"\\]|\\.)+"\])?'

_TOKEN = re.compile(
    rf"""\s*(?:
    (?P<lp>\()
    |(?P<rp>\))
    |(?P<kw>AND|OR|NOT)\b
    |net\.ip_in_range_cidr\((?:(?P<cm>any|all)\ )?(?P<cf>(?:\$event[0-9]+\.)?[A-Za-z_][\w.]*{_MAP_KEY})
        ,\ "(?P<cv>[^"]*)"\)
    |strings\.concat\((?P<jk>(?:\$event[0-9]+\.)?[a-z_.]+),\ "\\\\",\ (?P<jn>(?:\$event[0-9]+\.)?[a-z_.]+)\)
        \ (?P<jop>!?=)\ (?P<jv>/(?:[^/\\]|\\.)*/)(?P<jnc>\ nocase)?
    |(?P<lf>(?:\$event[0-9]+\.)?[A-Za-z_][\w.]*{_MAP_KEY})\ in(?:\ (?P<lk>regex|cidr))?\ %(?P<ln>[\w.]+)
        (?P<lnc>\ nocase)?
    |(?:(?P<m>any|all)\ )?(?P<f>(?:\$event[0-9]+\.)?[A-Za-z_][\w.]*{_MAP_KEY})
    \ (?P<op>!=|<=|>=|=|<|>)\ (?P<v>"(?:[^"\\]|\\.)*"|/(?:[^/\\]|\\.)*/|-?\d+|true\b|false\b
        |(?P<other>(?:\$event[0-9]+\.)?[A-Za-z_]\w*(?:\.\w+)+{_MAP_KEY}))(?P<nc>\ nocase)?
    )""",
    re.X,
)

# Tests one copy of an event, which holds one value for each field the query names without "any" or "all". The second
# event is the original one, whose lists "any" and "all" look at.
_Test = Callable[[Event, Event], bool]


@dataclass(frozen=True)
class _Node:
    """A part of a query. bare has the fields it names without "any" or "all"."""

    test: _Test
    bare: frozenset[str] = frozenset()


@dataclass(frozen=True)
class CompiledQuery:
    """A query that can be tested on events. bare is as for _Node."""

    node: _Node
    in_rule: bool

    @property
    def bare(self) -> frozenset[str]:
        return self.node.bare

    def __call__(self, event: Event) -> bool:
        if not self.in_rule:
            return self.node.test(event, event)
        return any(True for _ in self.copies(event))

    def copies(self, event: Event, *also: str) -> Iterator[Event]:
        """The copies of the event that meet a YARA-L query, one value of each list it names without "any" or "all" in
        each copy, and of each list in also, which other lines of the rule name."""
        lists = sorted(name for name in {*self.bare, *also} if isinstance(event[name], list))
        for values in itertools.product(*(values_of(name, event) for name in lists)):
            copy = {**event, **dict(zip(lists, values, strict=True))}
            if self.node.test(copy, event):
                yield copy


def _without_variable(field: str) -> str:
    return re.sub(r"^\$event[0-9]+\.", "", field)


def _names(match: re.Match[str]) -> list[str]:
    """The fields a token names, with their event variables."""
    return [name for name in (match["cf"], match["f"], match["other"], match["lf"], match["jk"], match["jn"]) if name]


def _tokens(query: str, variable: str) -> tuple[list[re.Match[str]], bool]:
    """The tokens of a query, and whether it is part of a YARA-L rule: then every field has the event variable."""
    position, tokens = 0, []
    while query[position:].strip():
        match = _TOKEN.match(query, position)
        if match is None:
            raise UnsupportedQuery(f"Can't read the query at {query[position : position + 60]!r}")
        for name in _names(match):
            if name.startswith("$") and not name.startswith(variable):
                raise UnsupportedQuery(f"The query is about {variable!r}, but names {name!r}")
        tokens.append(match)
        position = match.end()
    with_variable = {name.startswith("$") for token in tokens for name in _names(token)}
    if len(with_variable) > 1:
        raise UnsupportedQuery(f"Some fields have an event variable and some don't in {query!r}")
    in_rule = True in with_variable
    if not in_rule and any("any" in (token["m"], token["cm"]) for token in tokens):
        raise UnsupportedQuery(f'The backend writes no "any" in a UDM search: {query!r}')
    if any(token["m"] == "all" and token["f"] in GROUPED_ALIASES for token in tokens):
        raise UnsupportedQuery(f'SecOps doesn\'t accept "all" with a grouped alias: {query!r}')
    return tokens, in_rule


def _field_comparison(match: re.Match[str], unset_differs: bool) -> _Node:
    """A comparison of two fields. unset_differs is as for compile_query."""
    names = [_without_variable(match["f"]), _without_variable(match["other"])]
    if match["m"] or match["op"] not in ("=", "!="):
        raise UnsupportedQuery(f"The backend compares two fields only with = and !=: {match[0]!r}")
    if any(name in UNSET_ENUM_NAMES or name in UNSET_NUMBER_FIELDS or name in BOOL_FIELDS for name in names):
        raise UnsupportedQuery(f"The backend compares only text fields with each other: {match[0]!r}")

    def test(copy: Event, original: Event) -> bool:
        first, second = (copy[name] for name in names)
        assert isinstance(first, str) and isinstance(second, str)
        same = _same_text(first, second, nocase=bool(match["nc"]))
        if match["op"] == "=":
            return same
        return not same and (unset_differs or "" not in (first, second))

    return _Node(test, frozenset(names))


def _joined_text(match: re.Match[str]) -> _Node:
    """A comparison of two fields, joined to one text, with a regular expression."""
    names = [_without_variable(match["jk"]), _without_variable(match["jn"])]

    def test(copy: Event, original: Event) -> bool:
        found = re.search(match["jv"][1:-1], "\\".join(str(copy[name]) for name in names), re.I if match["jnc"] else 0)
        return (found is not None) is (match["jop"] == "=")

    return _Node(test, frozenset(names))


def _condition(
    match: re.Match[str],
    in_rule: bool,
    unset_is_empty: bool,
    unset_differs: bool,
    lists: Lists,
    negated: bool = False,
) -> _Node:
    """One condition. unset_is_empty and unset_differs are as for compile_query.

    negated is for a search only: NOT in front of the condition, which is about each value and not about the list.
    """
    if match["other"]:
        return _field_comparison(match, unset_differs)
    if match["jk"]:
        return _joined_text(match)
    name = _without_variable(match["cf"] or match["f"] or match["lf"])
    modifier = match["cm"] or match["m"]

    def holds(value: Scalar) -> bool:
        if match["lf"]:
            return in_list(str(value), match["lk"], bool(match["lnc"]), lists[match["ln"]])
        return _compare(match, value)

    def modified(copy: Event, original: Event) -> bool:
        values = [] if unset_is_empty and original[name] == [] else values_of(name, original)
        return (all if modifier == "all" else any)(holds(value) for value in values)

    def in_search(copy: Event, original: Event) -> bool:
        return any(holds(value) is not negated for value in values_of(name, original))

    def one_value(copy: Event, original: Event) -> bool:
        held = copy[name]
        assert not isinstance(held, list)
        return holds(held)

    if modifier:
        return _Node(modified)
    return _Node(one_value if in_rule else in_search, frozenset({name}))


def _joined(parts: list[_Node], holds: Callable[[Iterable[bool]], bool]) -> _Node:
    """Parts joined with AND (holds is all) or OR (any)."""
    if len(parts) == 1:
        return parts[0]
    bare = frozenset[str]().union(*(part.bare for part in parts))
    return _Node(lambda copy, event: holds(part.test(copy, event) for part in parts), bare)


def in_list(value: str, kind: str | None, nocase: bool, rows: list[str]) -> bool:
    """Whether a value is in a list of texts, or meets a row of a list of regular expressions or network ranges."""
    if kind == "cidr":
        return value != "" and any(ipaddress.ip_address(value) in ipaddress.ip_network(row) for row in rows)
    if kind == "regex":
        return any(re.search(row, value, re.I if nocase else 0) is not None for row in rows)
    return any(_same_text(value, row, nocase) for row in rows)


def _compare(match: re.Match[str], actual: Scalar) -> bool:
    if match["cf"]:
        # An event without an address isn't in the network (tenant, #55).
        return actual != "" and ipaddress.ip_address(str(actual)) in ipaddress.ip_network(match["cv"])
    field = _without_variable(match["f"])
    operator, literal, nocase = match["op"], match["v"], bool(match["nc"])
    if (literal in ("true", "false")) != (field in BOOL_FIELDS) or (field in BOOL_FIELDS and operator != "="):
        raise UnsupportedQuery(f"A bool field takes only = true and = false, and no other field does: {match[0]!r}")
    if field in BOOL_FIELDS:
        return actual == (literal == "true")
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


def compile_query(
    query: str,
    variable: str = EVENT_VARIABLE,
    unset_is_empty: bool = False,
    unset_differs: bool = False,
    lists: Lists | None = None,
) -> CompiledQuery:
    """Read the query text once and return a function that evaluates it on an event. variable is the only event variable
    a field name may carry.

    unset_is_empty says what "any" and "all" look at when an event's list is empty: the field's zero value, or no value
    at all, for which "all" holds and "any" doesn't, whatever the condition is. Google's page doesn't say which. They
    differ only for a condition that the zero value satisfies ("any"), or that it doesn't ("all"). The default is the
    zero value, because the Sigma side also takes a field that isn't set to hold it.

    unset_differs says whether `a != b` between two fields holds when only one of them is set. lists has the rows of
    the lists that the query looks up.
    """
    tokens, in_rule = _tokens(query, variable)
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
        return _joined(parts, any)

    def parse_and() -> _Node:
        parts = [parse_not()]
        while (token := peek()) is not None and token["kw"] == "AND":
            take()
            parts.append(parse_not())
        return _joined(parts, all)

    def parse_not() -> _Node:
        token = peek()
        if token is not None and token["kw"] == "NOT":
            take()
            if not in_rule:
                atom = take()
                if atom["kw"] or atom["lp"] or atom["rp"] or atom["m"] or atom["other"] or atom["jk"]:
                    raise UnsupportedQuery(f"The backend writes NOT only in front of a function call: {query!r}")
                return _condition(atom, in_rule, unset_is_empty, unset_differs, lists or {}, negated=True)
            inner = parse_not()
            return _Node(lambda copy, event: not inner.test(copy, event), inner.bare)
        if token is not None and token["lp"]:
            take()
            inner = parse_or()
            if (closing := take())["rp"] is None:
                raise UnsupportedQuery(f"Expected ')' but found {closing[0]!r} in {query!r}")
            return inner
        atom = take()
        if atom["kw"] or atom["rp"]:
            raise UnsupportedQuery(f"Unexpected {atom[0]!r} in {query!r}")
        return _condition(atom, in_rule, unset_is_empty, unset_differs, lists or {})

    node = parse_or()
    if position != len(tokens):
        raise UnsupportedQuery(f"Unexpected {tokens[position][0]!r} in {query!r}")
    return CompiledQuery(node, in_rule)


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
