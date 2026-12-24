"""Which conditions of a temporal correlation convert (#173), and that each YARA-L rule means what its condition says.

Each test converts every condition of a generated set, both temporal types, and compares two answers for the same
events:

- what the correlation rule asks for, worked out here from pySigma's condition tree or from the number;
- what the written rule finds, worked out from its text: which base rules each event variable matches, the order lines,
  the match window and the condition: line.

A condition may also be refused, so the accepted ones are pinned.
"""

import itertools
import re
from dataclasses import dataclass, field

import pytest

from sigma.backends.secops.correlation import CONVERTIBLE_CONDITIONS
from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionItem,
    CorrelationConditionNOT,
    CorrelationConditionOR,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from tests.correlation_helpers import convert, correlation
from tests.query_oracle import compile_query
from tests.yara_l_checker import event_query, sections_of

NAMES = "abcd"
TYPES = ["temporal", "temporal_ordered"]
WINDOW = 5
CONVERTS = {str(type): f". {conditions.text(type)}" for type, conditions in CONVERTIBLE_CONDITIONS.items()}

Happened = tuple[tuple[str, int], ...]
"""Events, each the name of the one base rule it matches and its time in minutes."""


def _base_rule(name: str) -> str:
    return (
        f"title: Rule {name}\nname: {name}\nlogsource: {{category: network_connection, product: windows}}\n"
        f"detection:\n  sel: {{DestinationPort: {_port(name)}}}\n  condition: sel\n"
    )


def _port(name: str) -> int:
    return NAMES.index(name) + 1


def _converted(type: str, rules: str, condition: str) -> str | None:
    """The YARA-L rule, or None when the condition is refused. rules has one letter for each rule, in order."""
    rule = correlation(type, f"[{', '.join(rules)}]", timespan=f"{WINDOW}m", condition=condition)
    try:
        [written] = convert(*(_base_rule(name) for name in sorted(rules)), rule)
    except SigmaFeatureNotSupportedByBackendError as error:
        # Every refusal of the conditions tried here ends with the conditions that convert.
        assert str(error).endswith(CONVERTS[type]), error
        return None
    return written


@dataclass
class Written:
    """What a YARA-L rule finds, read from its text."""

    text: str
    matches: dict[int, set[str]] = field(default_factory=dict)
    order: list[tuple[int, int]] = field(default_factory=list)
    present: list[int] = field(default_factory=list)
    absent: list[int] = field(default_factory=list)
    pivot: int | None = None
    """The event the window starts at (after) or ends at (before), or None for windows that start anywhere."""
    after: bool = True

    def __post_init__(self) -> None:
        sections = dict(sections_of(self.text))
        [condition], [match] = sections["condition"], sections["match"]
        assert re.fullmatch(r"\$event\d+(?: and !?\$event\d+)*", condition.text), condition.text
        for sign, number in re.findall(r"(!?)\$event(\d+)", condition.text):
            (self.absent if sign else self.present).append(int(number))
        window = re.fullmatch(rf"\$group_principal_ip over {WINDOW}m(?: (after|before) \$event(\d+))?", match.text)
        assert window is not None, match.text
        if window[1]:
            self.pivot, self.after = int(window[2]), window[1] == "after"
        seconds = r"\.metadata\.event_timestamp\.seconds"
        for line in sections["events"]:
            if found := re.fullmatch(rf"\$event(\d+){seconds} <= \$event(\d+){seconds}", line.text):
                self.order.append((int(found[1]), int(found[2])))
        for number in [*self.present, *self.absent]:
            matches = compile_query(event_query(self.text, number), f"$event{number}.")
            self.matches[number] = {
                name
                for name in NAMES
                if matches({"metadata.event_type": "NETWORK_CONNECTION", "target.port": _port(name)})
            }

    def finds(self, happened: Happened) -> bool:
        """Whether some event for each event variable that must exist meets the order lines, all within a window that
        has no event for the others."""
        choices = [[time for name, time in happened if name in self.matches[number]] for number in sorted(self.present)]
        for times in itertools.product(*choices):
            at = dict(zip(sorted(self.present), times, strict=True))
            if max(times) - min(times) > WINDOW or any(at[first] > at[second] for first, second in self.order):
                continue
            if not self.absent:
                return True
            assert self.pivot is not None, "a window that starts anywhere can miss the absent event"
            start = at[self.pivot] - (0 if self.after else WINDOW)
            excluded = {name for number in self.absent for name in self.matches[number]}
            if not any(name in excluded and start <= time <= start + WINDOW for name, time in happened):
                return True
        return False


def _holds(node: object, matching: set[str]) -> bool:
    """The value of a condition tree when exactly the rules in matching match."""
    if isinstance(node, SigmaRuleReference):
        return node.reference in matching
    assert isinstance(node, CorrelationConditionItem)
    values = [_holds(arg, matching) for arg in node.args]
    if isinstance(node, CorrelationConditionNOT):
        [value] = values
        return not value
    assert isinstance(node, CorrelationConditionAND | CorrelationConditionOR)
    return all(values) if isinstance(node, CorrelationConditionAND) else any(values)


def _in_order(happened: Happened, chosen: tuple[str, ...]) -> bool:
    """Whether the rules in chosen have events one after another in that order. The times are all different."""
    after = -1
    for name in chosen:
        later = [time for other, time in happened if other == name and time > after]
        if not later:
            return False
        after = min(later)
    return True


def _around(rules: str, name: str, time: int, happened: Happened) -> set[str]:
    """The rule of an event, and the rules that match on their side of it within the timespan."""
    place = rules.index(name)
    return {name} | {
        other
        for other, at in happened
        if (rules.index(other) > place and 0 <= at - time <= WINDOW)
        or (rules.index(other) < place and 0 <= time - at <= WINDOW)
    }


def _asked(type: str, rules: str, tree: object, happened: Happened, with_not: bool = False) -> bool:
    """Whether the correlation rule asks for these events, all within the timespan.

    For temporal, the rules that match must meet the condition. For temporal_ordered, some of them must meet it with
    events in the order of the rules. With a "not", an event of one rule is looked at together with the events of the
    rules that come later in the order, in the timespan after it, and of the rules that come earlier, in the timespan
    before it: the rules that match there must meet the condition.
    """
    matching = {name for name, _ in happened}
    if type == "temporal":
        return _holds(tree, matching)
    if with_not:
        return any(_holds(tree, _around(rules, name, time, happened)) for name, time in happened)
    subsets = (chosen for size in range(1, len(rules) + 1) for chosen in itertools.combinations(rules, size))
    return any(_holds(tree, set(chosen)) and _in_order(happened, chosen) for chosen in subsets)


def _sequences(rules: str, longest: int, apart: int = 1) -> list[Happened]:
    """Every sequence of up to longest events, a number of minutes apart, each matching one of rules."""
    return [
        tuple(zip(names, range(0, length * apart, apart), strict=True))
        for length in range(1, longest + 1)
        for names in itertools.product(rules, repeat=length)
    ]


def _expressions(names: str) -> list[str]:
    """Conditions over the names, up to two operators deep. The sides of an operator are in one order only."""
    level: list[str] = list(names)
    for _ in range(2):
        pairs = list(itertools.combinations_with_replacement(level, 2))
        level += [f"not {_side(one)}" for one in level]
        level += [f"{_side(one)} {word} {_side(two)}" for word in ("and", "or") for one, two in pairs]
    return list(dict.fromkeys(level))


def _side(expression: str) -> str:
    return f"({expression})" if " " in expression else expression


def _used(expression: str) -> str:
    """The names in an expression, in alphabetical order."""
    return "".join(sorted(set(re.findall(r"\b[a-d]\b", expression))))


FOUR_NAMES = [
    "a and b and c and d", "a or b or c or d", "(a or b) and (c or d)", "a and (b or c or d)", "a and b and (c or d)",
    "a or (b and (c or d))", "(a and b) or (c and d)", "(a or b) and c and (d or a)", "(a or b) and not (c or d)",
    "a and not b and not (c or d)", "(a or b) and c and not d",
]  # fmt: skip
EXPRESSIONS = [expression for expression in _expressions("abc") if _used(expression) in ("a", "ab", "abc")]

ACCEPTED = [
    "a", "a and a", "a and b", "a or b", "a and (a and a)", "a and (a and b)", "a and (b and b)", "a and (b and c)",
    "a and (b or c)", "b and (a and a)", "b and (a and b)", "b and (a and c)", "b and (a or c)", "c and (a and b)",
    "c and (a or b)", "(a and a) and (a and a)", "(a and a) and (a and b)", "(a and a) and (b and b)",
    "(a and a) and (b and c)", "(a and a) and (b or c)", "(a and b) and (a and b)", "(a and b) and (a and c)",
    "(a and b) and (b and b)", "(a and b) and (b and c)", "(a and b) and (c and c)", "(a and c) and (b and b)",
    "(a and c) and (b and c)", "(b and b) and (a or c)", "(c and c) and (a or b)", "a or (b or c)", "b or (a or c)",
    "c or (a or b)", "a and b and c and d", "a or b or c or d", "(a or b) and (c or d)", "a and (b or c or d)",
    "a and b and (c or d)",
]  # fmt: skip
"""The accepted conditions of a temporal rule. temporal_ordered accepts these too, except the ones where one event is
enough, and only for some orders of the rules."""


def test_the_expressions_a_temporal_rule_accepts():
    accepted = [
        expression
        for expression in [*EXPRESSIONS, *FOUR_NAMES]
        if _converted("temporal", _used(expression), expression) is not None
    ]
    assert accepted == ACCEPTED


ORDERED_WITH_OR = {
    "a and (b or c)": ["abc", "acb", "bca", "cba"],
    "b and (a or c)": ["acb", "bac", "bca", "cab"],
    "c and (a or b)": ["abc", "bac", "cab", "cba"],
    "(a or b) and (c or d)": ["abcd", "abdc", "bacd", "badc", "cdab", "cdba", "dcab", "dcba"],
    "a and b and (c or d)": ["abcd", "abdc", "acdb", "adcb", "bacd", "badc", "bcda", "bdca", "cdab", "cdba", "dcab",
                             "dcba"],
}  # fmt: skip
"""The orders of the rules that temporal_ordered accepts: those where the rules joined with "or" are neighbors."""


@pytest.mark.parametrize("expression", ORDERED_WITH_OR)
def test_the_orders_an_or_group_can_have(expression: str):
    orders = ["".join(order) for order in itertools.permutations(_used(expression))]
    accepted = [order for order in orders if _converted("temporal_ordered", order, expression) is not None]
    assert accepted == ORDERED_WITH_OR[expression]


ORDERED_WITH_NOT = {
    "a and (not b)": ["ab", "ba"],
    "b and (not a)": ["ab", "ba"],
    "(not a) and (b and b)": ["ab", "ba"],
    "(not a) and (b or c)": ["abc", "acb", "bca", "cba"],
    "(not b) and (a and a)": ["ab", "ba"],
    "(not b) and (a or c)": ["acb", "bac", "bca", "cab"],
    "(not c) and (a or b)": ["abc", "bac", "cab", "cba"],
    "(a or b) and not (c or d)": ["abcd", "abdc", "bacd", "badc", "cdab", "cdba", "dcab", "dcba"],
    "a and not b and not (c or d)": ["abcd", "abdc", "acbd", "acdb", "adbc", "adcb", "bcda", "bdca", "cbda", "cdba",
                                     "dbca", "dcba"],
}  # fmt: skip
"""The conditions with "not" that temporal_ordered accepts, and the orders of the rules: those where all the rules
after "not" are on one side of the others. temporal accepts none of them (ACCEPTED)."""


def test_the_orders_a_not_can_have():
    accepted: dict[str, list[str]] = {}
    for expression in [*EXPRESSIONS, *FOUR_NAMES]:
        if "not" not in expression:
            continue
        for order in itertools.permutations(_used(expression)):
            if _converted("temporal_ordered", "".join(order), expression) is not None:
                accepted.setdefault(expression, []).append("".join(order))
    assert accepted == ORDERED_WITH_NOT


@pytest.mark.parametrize("type", TYPES)
def test_an_accepted_expression_keeps_its_meaning(type: str):
    converted = 0
    for expression in [*EXPRESSIONS, *FOUR_NAMES]:
        tree = SigmaExtendedCorrelationCondition(expression).parsed
        for order in itertools.permutations(_used(expression)):
            rules = "".join(order)
            text = _converted(type, rules, expression)
            if text is None:
                continue
            converted += 1
            written = Written(text)
            with_not = "not" in expression
            assert bool(written.absent) is with_not
            # 3 minutes apart, the next event is inside the timespan of 5 minutes and the one after it isn't.
            for happened in [*_sequences(rules, 4), *(_sequences(rules, 4, apart=3) if with_not else [])]:
                asked = _asked(type, rules, tree, happened, with_not)
                assert written.finds(happened) is asked, (expression, rules, happened)
    assert converted > 100


ACCEPTED_NUMBERS = {
    1: (["gte: 0", "gte: 1", "gt: 0", "eq: 1", "neq: 0", "neq: 2", "neq: 3", "neq: 4", "neq: 5", "lte: 1", "lte: 2",
         "lte: 3", "lte: 4", "lte: 5", "lt: 2", "lt: 3", "lt: 4", "lt: 5"], []),
    2: (["gte: 2", "gt: 1", "eq: 2", "neq: 1"],
        ["gte: 0", "gte: 1", "gt: 0", "neq: 0", "neq: 3", "neq: 4", "neq: 5", "lte: 2", "lte: 3", "lte: 4", "lte: 5",
         "lt: 3", "lt: 4", "lt: 5"]),
    3: (["gte: 3", "gt: 2", "eq: 3"],
        ["gte: 0", "gte: 1", "gt: 0", "neq: 0", "neq: 4", "neq: 5", "lte: 3", "lte: 4", "lte: 5", "lt: 4", "lt: 5"]),
    4: (["gte: 4", "gt: 3", "eq: 4"],
        ["gte: 0", "gte: 1", "gt: 0", "neq: 0", "neq: 5", "lte: 4", "lte: 5", "lt: 5"]),
}  # fmt: skip
"""For each number of rules, the numbers that need every rule and the numbers that any one rule meets. An event that
happened matches a rule, so with two rules "not 1" leaves only 2."""

COMPARE = {
    "gte": lambda a, b: a >= b, "gt": lambda a, b: a > b, "eq": lambda a, b: a == b, "neq": lambda a, b: a != b,
    "lte": lambda a, b: a <= b, "lt": lambda a, b: a < b,
}  # fmt: skip


@pytest.mark.parametrize("number_of_rules", ACCEPTED_NUMBERS)
def test_the_numbers_that_are_accepted_keep_their_meaning(number_of_rules: int):
    rules = NAMES[:number_of_rules]
    every, any_one = ACCEPTED_NUMBERS[number_of_rules]
    for operator, count in itertools.product(COMPARE, range(6)):
        number = f"{operator}: {count}"
        text = _converted("temporal", rules, f"{{{number}}}")
        assert (text is not None) is (number in [*every, *any_one]), number
        # In temporal_ordered an event of any one rule has no order.
        ordered = _converted("temporal_ordered", rules, f"{{{number}}}")
        assert (ordered is not None) is (number in every), number
        if text is not None:
            written = Written(text)
            for happened in _sequences(rules, 4):
                asked = COMPARE[operator](len({name for name, _ in happened}), count)
                assert written.finds(happened) is asked, (number, happened)


@pytest.mark.parametrize(
    ("rules", "condition", "happened", "alerts"),
    [
        ("abc", "a and (b or c)", "ab", True),
        ("abc", "a and (b or c)", "ac", True),
        ("abc", "a and (b or c)", "ba", False),
        ("abc", "a and (b or c)", "bc", False),
        ("abc", "a and (b or c)", "bac", True),
        # The order is the one of the rules, not of the condition.
        ("cba", "a and (b or c)", "ba", True),
        ("cba", "a and (b or c)", "ab", False),
        # The order inside the group doesn't matter, and the group comes between the other two.
        ("abcd", "a and (b or c) and d", "acd", True),
        ("abcd", "a and (b or c) and d", "abd", True),
        ("abcd", "a and (b or c) and d", "adb", False),
        ("abcd", "a and (b or c) and d", "bad", False),
    ],
)
def test_an_or_group_takes_its_place_in_the_order(rules: str, condition: str, happened: str, alerts: bool):
    text = _converted("temporal_ordered", rules, condition)
    assert text is not None
    assert Written(text).finds(tuple(zip(happened, range(len(happened)), strict=True))) is alerts


@pytest.mark.parametrize(
    ("rules", "condition", "happened", "alerts"),
    [
        # b is listed after a: no b in the 5 minutes after a.
        ("ab", "a and not b", "a0", True),
        ("ab", "a and not b", "b0", False),
        ("ab", "a and not b", "a0 b1", False),
        ("ab", "a and not b", "a0 b5", False),
        ("ab", "a and not b", "a0 b6", True),
        ("ab", "a and not b", "b0 a1", True),
        ("ab", "a and not b", "a0 b1 a2", True),
        # The window after an event includes its timestamp, so a b at the same time counts, and so does one event that
        # matches both rules, which is the same here. A tenant showed this for "after" (#55, C16), not for "before".
        ("ab", "a and not b", "a0 b0", False),
        ("ab", "a and not b", "a0 b0 a1", True),
        # b is listed before a: no b in the 5 minutes before a.
        ("ba", "a and not b", "a0", True),
        ("ba", "a and not b", "b0 a1", False),
        ("ba", "a and not b", "b0 a5", False),
        ("ba", "a and not b", "b0 a6", True),
        ("ba", "a and not b", "a0 b1", True),
        # Any of several absent rules is enough to stop the alert, and any of several others is enough to give it.
        ("abc", "a and not (b or c)", "a0 c1", False),
        ("abc", "a and not b and not c", "a0 b1", False),
        ("abc", "a and not (b or c)", "c0 a1", True),
        ("bca", "a and not (b or c)", "c0 a1", False),
        ("abc", "(a or b) and not c", "b0", True),
        ("abc", "(a or b) and not c", "b0 c1", False),
        ("abc", "(a or b) and not c", "c0 b1", True),
        # b has no c after it, though a does.
        ("abc", "(a or b) and not c", "a0 c1 b2", True),
    ],
)
def test_a_not_covers_the_timespan_on_its_side_of_the_event(rules: str, condition: str, happened: str, alerts: bool):
    text = _converted("temporal_ordered", rules, condition)
    assert text is not None
    assert Written(text).finds(tuple((event[0], int(event[1:])) for event in happened.split())) is alerts
