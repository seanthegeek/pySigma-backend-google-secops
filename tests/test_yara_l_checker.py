"""The checker of whole YARA-L rules (tests/yara_l_checker.py) finds each problem it is there for.

GOOD is a rule without problems that has every section, two events, and strings and regular expressions with text that
looks like rule syntax. Each test changes one part of it and expects exactly the problems that change makes.
"""

import pytest

from tests import correlation_helpers
from tests.correlation_helpers import LOGIN, NETWORK, collection, correlation, new_backend
from tests.yara_l_checker import UnreadableRule, event_query, rule_problems

GOOD = r"""rule sigma_good {
  meta:
    rule_name = "Good } condition: $event9"
    description = "a \" // b"

  events:
    ($event1.metadata.event_type = "USER_LOGIN" OR $event1.metadata.event_type = "USER_LOGOUT")
    $event1.target.url = /\$event3\.x|\/\/ OR $y/ nocase AND $event1.target.hostname != "$event4.x \" OR // $z"
    $group_ip = $event1.principal.ip
    (NOT net.ip_in_range_cidr($event2.principal.ip, "10.0.0.0/8"))
    ($event2.security_result.risk_score > 5.5 AND $event2.principal.hostname in %list.name)
    $group_ip = $event2.target.ip
    $event1.metadata.event_timestamp.seconds <= $event2.metadata.event_timestamp.seconds

  match:
    $group_ip over 5m

  outcome:
    $risk_score = max(80)
    $sent = window.avg($event1.network.sent_bytes, true)
    $field_ip = array_distinct($event2.principal.ip)

  condition:
    $event1 and #event2 >= 3 and $sent > 500
}"""


def _changed(old: str, new: str) -> str:
    assert GOOD.count(old) == 1, old
    return GOOD.replace(old, new)


def test_a_good_rule_has_no_problems():
    assert rule_problems(GOOD) == []


def test_an_ordinary_rule_has_no_problems():
    assert rule_problems(
        'rule a_b {\n  meta:\n    a = "b"\n\n  events:\n    $event1.target.port = 1\n\n'
        "  outcome:\n    $risk_score = 80\n\n  condition:\n    $event1\n}"
    ) == []  # fmt: skip


def test_all_and_any_before_fields_that_can_hold_several_values_are_no_problem():
    rule = _changed("cidr($event2.principal.ip", "cidr(any $event2.principal.ip")
    assert rule_problems(rule.replace("($event2.security_result", "(all $event2.security_result")) == []


MATCH = "  match:\n    $group_ip over 5m\n\n"
OUTCOME = GOOD[GOOD.index("  outcome:") : GOOD.index("  condition:")]


@pytest.mark.parametrize(
    ("old", "new", "problems"),
    [
        pytest.param(
            MATCH + OUTCOME,
            OUTCOME + MATCH,
            ["the sections are meta, events, outcome, match, condition"],
            id="sections-out-of-order",
        ),
        pytest.param(
            MATCH,
            MATCH + MATCH,
            ["the sections are meta, events, match, match, outcome, condition"],
            id="section-twice",
        ),
        pytest.param(
            "  condition:\n    $event1 and #event2 >= 3 and $sent > 500\n",
            "",
            ["the sections are meta, events, match, outcome"],
            id="section-missing",
        ),
        pytest.param("    $group_ip over 5m\n", "", ["match: has no lines"], id="empty-section"),
        pytest.param(
            "$group_ip over",
            "$group_ip, $group_ip over",
            ["$group_ip is matched twice"],
            id="matched-twice",
        ),
        pytest.param(
            "$group_ip over",
            "$group_ip, $other over",
            ["$other is given a field of $event1 0 times", "$other is given a field of $event2 0 times"],
            id="match-variable-not-declared",
        ),
        pytest.param(
            "    $group_ip = $event2.target.ip\n",
            "",
            ["$group_ip is given a field of $event2 0 times"],
            id="event-not-joined",
        ),
        pytest.param(
            "    $group_ip = $event2.target.ip\n",
            "    $group_ip = $event2.target.ip\n    $group_ip = $event2.principal.ip\n",
            ["$group_ip is given a field of $event2 2 times"],
            id="joined-twice",
        ),
        pytest.param(
            "$group_ip = $event2.target.ip",
            "$group_ip = $event2.target.ip OR $group_ip = $event2.principal.ip",
            [
                "$group_ip is used inside an OR",
                "$group_ip is used inside an OR",
                "$group_ip is given a field of $event2 0 times",
            ],
            id="assigned-inside-an-or",
        ),
        pytest.param(
            "$group_ip = $event2.target.ip",
            "($group_ip = $event2.target.ip)",
            ["$group_ip is used in a longer line", "$group_ip is given a field of $event2 0 times"],
            id="assigned-in-parentheses",
        ),
        pytest.param(
            "$event2.principal.hostname in",
            "$event1.principal.hostname in",
            [
                "a line is about several events: ($event2.security_result.risk_score > 5.5 AND "
                "$event1.principal.hostname in %list.name)"
            ],
            id="a-line-about-two-events",
        ),
        pytest.param(
            "$event1.metadata.event_timestamp.seconds <= $event2.metadata.event_timestamp.seconds",
            "$event1.metadata.event_timestamp.seconds <= $event3.metadata.event_timestamp.seconds",
            ["$group_ip is given a field of $event3 0 times", "$event3 isn't named in condition:"],
            id="an-event-only-in-the-order",
        ),
        pytest.param(
            "$event1 and #event2 >= 3", "#event2 >= 3", ["$event1 isn't named in condition:"], id="event-not-needed"
        ),
        pytest.param(
            "$event1 and #event2",
            "$event1 and $event3 and #event2",
            ["$event3 is used in condition: but not declared"],
            id="condition-variable-not-declared",
        ),
        pytest.param(
            "$field_ip = array", "$sent = array", ["$sent is declared twice in outcome:"], id="outcome-variable-twice"
        ),
        pytest.param(
            "$field_ip = array",
            "$group_ip = array",
            ["$group_ip is declared in events: and in outcome:"],
            id="outcome-variable-is-a-placeholder",
        ),
        pytest.param(
            "array_distinct($event2.",
            "array_distinct($event3.",
            ["$event3 is used in outcome: but not declared before"],
            id="outcome-event-not-declared",
        ),
        pytest.param(
            "max(80)",
            "max($field_ip)",
            ["$field_ip is used in outcome: but not declared before"],
            id="outcome-variable-used-before",
        ),
        pytest.param(
            "$risk_score = max(80)",
            "max(80)",
            ["a line of outcome: declares nothing: max(80)"],
            id="outcome-line-without-a-variable",
        ),
        pytest.param(
            "max(80)", "80", ["$risk_score isn't an aggregation in a rule with a match: section"], id="not-aggregated"
        ),
        pytest.param(
            "    $risk_score = max(80)\n",
            "".join(f"    $a_{number} = max(1)\n" for number in range(19)),
            ["outcome: has 21 variables, more than 20"],
            id="too-many-outcome-variables",
        ),
        pytest.param("> 500", "> 500.0", ["500.0 isn't a whole number"], id="fraction-in-the-condition"),
        pytest.param("max(80)", "max(80.5)", ["80.5 isn't a whole number"], id="fraction-in-the-outcome"),
        pytest.param(
            "$event1 and #event2 >= 3",
            "($event1 and #event2 >= 3",
            ["the parentheses don't match: ($event1 and #event2 >= 3 and $sent > 500"],
            id="open-parenthesis",
        ),
        pytest.param(
            "$event1 and #event2 >= 3",
            ")$event1( and #event2 >= 3",
            ["the parentheses don't match: )$event1( and #event2 >= 3 and $sent > 500"],
            id="closed-before-opened",
        ),
        pytest.param(
            "$event1.target.hostname !=",
            "all $event1.target.hostname !=",
            ["'all' is before target.hostname, which holds one value"],
            id="all-on-a-field-with-one-value",
        ),
        pytest.param(
            "cidr($event2.principal.ip",
            "cidr(any $event2.principal.artifact.ip",
            ["'any' is before principal.artifact.ip, which holds one value"],
            id="any-on-a-field-with-one-value",
        ),
        pytest.param(
            "array_distinct($event2.",
            "array_distinct(all $event2.",
            ["'all' isn't before a field in events:: $field_ip = array_distinct(all $event2.principal.ip)"],
            id="all-outside-events",
        ),
        pytest.param(
            "($event2.security_result",
            "(all ($event2.security_result",
            [
                "'all' isn't before a field in events:: (all ($event2.security_result.risk_score > 5.5 AND "
                "$event2.principal.hostname in %list.name)",
                "the parentheses don't match: (all ($event2.security_result.risk_score > 5.5 AND "
                "$event2.principal.hostname in %list.name)",
            ],
            id="all-before-a-parenthesis",
        ),
    ],
)
def test_each_problem_is_found(old: str, new: str, problems: list[str]):
    assert rule_problems(_changed(old, new)) == problems


ABSENT = """rule sigma_absent {
  meta:
    rule_name = "Absent"

  events:
    $event1.target.port = 1
    $group_ip = $event1.principal.ip
    $event2.target.port = 2
    $group_ip = $event2.target.ip

  match:
    $group_ip over 5m after $event1

  outcome:
    $field_port = array_distinct($event1.target.port)

  condition:
    $event1 and !$event2
}"""
SECONDS = "metadata.event_timestamp.seconds"


@pytest.mark.parametrize("window", ["after $event1", "before $event1"])
def test_a_rule_with_an_absent_event_has_no_problems(window: str):
    assert rule_problems(ABSENT.replace("after $event1", window)) == []


@pytest.mark.parametrize(
    ("old", "new", "problems"),
    [
        pytest.param("5m after $event1", "5m", ["an event must not exist, but the window isn't tied to an event"],
                     id="window-not-tied"),
        pytest.param("after $event1", "after $event2", ["the window is tied to $event2, which must not exist"],
                     id="window-tied-to-the-absent-event"),
        pytest.param("after $event1", "before $event3", ["the window is tied to $event3, which isn't an event"],
                     id="window-tied-to-an-unknown-event"),
        pytest.param("after $event1", "after $group_ip", ["the window is tied to $group_ip, which isn't an event"],
                     id="window-tied-to-a-placeholder"),
        pytest.param("$event1 and !", "!$event1 and !",
                     ["condition: needs no event to exist", "the window is tied to $event1, which must not exist",
                      "a line reads $event1, which must not exist: $field_port = array_distinct($event1.target.port)"],
                     id="no-event-has-to-exist"),
        pytest.param("$event1 and !", "$event1 and $event2 and !", ["$event2 must exist and must not exist"],
                     id="event-present-and-absent"),
        pytest.param("$event1 and !", "$event1 or !", ["condition: uses 'or'"], id="or-in-the-condition"),
        pytest.param("$event1 and !$event2", "$event1 and !($event2)",
                     ["'!' isn't before an event variable of condition:: $event1 and !($event2)"],
                     id="not-before-a-parenthesis"),
        pytest.param("!$event2", "!#event2 > 3",
                     ["'!' isn't before an event variable of condition:: $event1 and !#event2 > 3"],
                     id="not-before-a-count"),
        pytest.param("!$event2", "$event2 !",
                     ["'!' isn't before an event variable of condition:: $event1 and $event2 !"], id="not-at-the-end"),
        pytest.param("    $event2.target.port = 2", "    !$event2.target.port = 2",
                     ["'!' isn't before an event variable of condition:: !$event2.target.port = 2"],
                     id="not-in-events"),
        pytest.param("array_distinct($event1.", "array_distinct($event2.",
                     ["a line reads $event2, which must not exist: $field_port = array_distinct($event2.target.port)"],
                     id="outcome-of-the-absent-event"),
        pytest.param("    $group_ip = $event2.target.ip\n",
                     f"    $group_ip = $event2.target.ip\n    $event1.{SECONDS} <= $event2.{SECONDS}\n",
                     [f"a line reads $event2, which must not exist: $event1.{SECONDS} <= $event2.{SECONDS}"],
                     id="order-of-the-absent-event"),
        pytest.param("    $group_ip = $event2.target.ip\n", "", ["$group_ip is given a field of $event2 0 times"],
                     id="absent-event-not-joined"),
    ],
)  # fmt: skip
def test_each_problem_of_an_absent_event_is_found(old: str, new: str, problems: list[str]):
    assert ABSENT.count(old) == 1
    assert rule_problems(ABSENT.replace(old, new)) == problems


def test_20_outcome_variables_are_allowed():
    more = "".join(f"    $a_{number} = max(1)\n" for number in range(18))
    assert rule_problems(_changed("    $risk_score = max(80)\n", more)) == []


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("rule sigma_good {", "rule {", "The rule doesn't start with 'rule <name> {' and end with '}': 'rule {'"),
        ("  meta:\n", '  a = "b"\n  meta:\n', "A line before the first section: 'a = \"b\"'"),
        ("max(80)", "max(80) // x", "Can't read '// x'"),
        ("max(80)", "max(80) /* x", "Can't read '/* x'"),
        ("max(80)", "max(-80)", "Can't read '-80)'"),
        ('"10.0.0.0/8"', '"10.0.0.0/8', "Can't read '\"10.0.0.0/8))'"),
        ("500\n}", "500\n}\n", "The rule doesn't start with 'rule <name> {' and end with '}': 'rule sigma_good {'"),
    ],
)
def test_text_that_isnt_a_rule_is_refused(old: str, new: str, message: str):
    with pytest.raises(UnreadableRule) as excinfo:
        rule_problems(_changed(old, new))
    assert str(excinfo.value) == message


def test_the_query_of_an_event_leaves_out_the_other_event_and_the_joins():
    assert event_query(GOOD, 2) == (
        '((NOT net.ip_in_range_cidr($event2.principal.ip, "10.0.0.0/8"))) AND '
        "(($event2.security_result.risk_score > 5.5 AND $event2.principal.hostname in %list.name))"
    )


def test_the_correlation_tests_check_every_rule_they_convert(monkeypatch: pytest.MonkeyPatch):
    checked: list[str] = []

    def problems(rule: str) -> list[str]:
        checked.append(rule)
        return ["broken"] if "sigma_correlated" in rule else []

    monkeypatch.setattr(correlation_helpers, "rule_problems", problems)
    [network] = new_backend().convert(collection(NETWORK), "yara_l")
    with pytest.raises(AssertionError):
        new_backend().convert(collection(LOGIN, correlation()), "yara_l")
    assert len(checked) == 2 and checked[0] == network
