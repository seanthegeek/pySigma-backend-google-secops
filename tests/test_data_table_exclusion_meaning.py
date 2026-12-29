"""That a YARA-L rule with a data table exclusion finds the events its Sigma rule describes (#195).

The conditions are every tree of up to three parts (two for the lookups of patterns and ranges), with "not" in every
place, over ordinary conditions and lookups on fields with one and with several values. Each one is either refused, or
its rule is tested on events whose fields aren't set, or hold one or several values, some of them in the table. A
condition with one such lookup is refused as "one of several ways to match" only when that is true of the Sigma rule:
it matches some event that has a value in the table.

The written rule finds an event when some copy of it, with one value of each list in each copy, meets the query lines,
and no such copy has a row of the joined table. That is what a rule grouped by the event's ID means, with
"$event1 and #table = 0".
"""

import itertools
from collections import Counter
from collections.abc import Iterator

import pytest

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule
from tests.correlation_helpers import new_backend
from tests.query_oracle import Event, Placeholders, compile_query, in_list, sigma_matches, values_of
from tests.yara_l_checker import event_query, joined_table

RULE = """
title: Lookups
logsource: {{product: nosuch}}
detection:
  host: {{principal.hostname: h}}
  value: {{'{field}': {ordinary}}}
  bad: {{'{field}|expand': '%lists.bad%'}}
  neq: {{'{field}|expand|neq': '%lists.bad%'}}
  user: {{target.user.userid|expand: '%lists.users%'}}
  other: {{'{other}|expand': '%more.bad%'}}
  condition: {condition}
"""
# For each kind of lookup: the field that holds several values, another one, the pipeline's expression, the rows of
# lists.bad and more.bad, a value for an ordinary condition, and the values an event can have in the two fields.
KINDS = {
    "text": (
        "target.file.names",
        "principal.file.names",
        "{field} in %{id} nocase",
        ["Bad", "worse"],
        "good",
        [[], ["bad"], ["good"], ["good", "bad"], ["good", "fine"]],
    ),
    "regex": (
        "target.file.names",
        "principal.file.names",
        "{field} in regex %{id}",
        ["^ba.$", "rse"],
        "good",
        [[], ["bad"], ["good"], ["good", "bad"], ["good", "fine"]],
    ),
    "cidr": (
        "target.ip",
        "principal.ip",
        "{field} in cidr %{id}",
        ["10.0.0.0/8"],
        "192.168.0.1",
        [[], ["10.0.0.1"], ["192.168.0.1"], ["192.168.0.1", "10.0.0.1"], ["192.168.0.1", "192.168.0.2"]],
    ),
}
USERS = ["root"]
PARTS = ["host", "value", "bad", "neq", "user", "other"]

ONE_OF_SEVERAL = "is only one of several ways to match"
SEVERAL = "with only one lookup in a rule"
NOTHING_ELSE = "nothing but an exclusion"
HIDDEN = "is tested on one value of"


def _trees(parts: tuple[str, ...]) -> Iterator[str]:
    """Every condition with these parts in this order, with and without "not" in front of each part and group."""
    if len(parts) == 1:
        yield from (parts[0], f"not {parts[0]}")
        return
    for split in range(1, len(parts)):
        for first, second in itertools.product(_trees(parts[:split]), _trees(parts[split:])):
            for operator in ("and", "or"):
                yield f"({first} {operator} {second})"
                yield f"not ({first} {operator} {second})"


def _conditions(largest: int) -> Iterator[tuple[tuple[str, ...], str]]:
    for count in range(1, largest + 1):
        for parts in itertools.combinations(PARTS, count):
            # The same list twice on one field is only tried with two parts.
            both = {"bad", "neq"} <= set(parts)
            if {"bad", "neq"} & set(parts) and not (count == 3 and both):
                yield from ((parts, condition) for condition in _trees(parts))


@pytest.mark.parametrize(("kind", "largest", "fewest_joined"), [("text", 3, 500), ("regex", 2, 25), ("cidr", 2, 25)])
def test_the_rule_finds_what_the_sigma_rule_describes(kind: str, largest: int, fewest_joined: int):
    field, other, expression, rows, ordinary, held = KINDS[kind]
    lists = {"lists.bad": rows, "more.bad": rows, "lists.users": USERS}
    placeholders: Placeholders = dict.fromkeys(
        ("lists.bad", "more.bad"), lambda value: in_list(value, kind, kind == "text", rows)
    )
    placeholders["lists.users"] = lambda value: value in USERS
    events: list[Event] = [
        {"principal.hostname": host, field: values, other: others, "target.user.userid": user}
        for host, values, others, user in itertools.product(["", "h"], held, held[:4], ["", "root"])
    ]
    steps = [
        QueryExpressionPlaceholderTransformation(expression="{field} in %{id}", include=["lists.users"]),
        QueryExpressionPlaceholderTransformation(expression=expression),
    ]
    backend = new_backend(ProcessingPipeline([ProcessingItem(step) for step in steps]))
    results: Counter[str] = Counter()
    for parts, condition in _conditions(largest):
        text = RULE.format(field=field, other=other, ordinary=ordinary, condition=condition)
        [rule] = SigmaCollection.from_yaml(text).rules
        assert isinstance(rule, SigmaRule)
        tree = rule.detection.parsed_condition[0].parsed
        try:
            [written] = backend.convert(SigmaCollection.from_yaml(text), "yara_l")
        except SigmaFeatureNotSupportedByBackendError as error:
            [reason] = [r for r in (ONE_OF_SEVERAL, SEVERAL, NOTHING_ELSE, HIDDEN) if r in str(error)]
            results[reason] += 1
            if reason == ONE_OF_SEVERAL and len({"bad", "neq", "other"} & set(parts)) == 1:
                is_listed = placeholders["lists.bad"]
                listed = [event for event in events if any(is_listed(str(held)) for held in values_of(field, event))]
                assert any(sigma_matches(tree, event, placeholders=placeholders) for event in listed), condition
            continue
        query = compile_query(event_query(written, 1), lists=lists)
        joined = joined_table(written)
        results["plain" if joined is None else "joined"] += 1
        for event in events:
            if joined is None:
                found = query(event)
            else:
                join, name = joined
                table = lists[f"{join.table}.{join.column}"]
                copies = list(query.copies(event, name))
                found = copies != [] and not any(
                    in_list(str(copy[name]), join.kind, join.nocase, table) for copy in copies
                )
            assert found is sigma_matches(tree, event, placeholders=placeholders), (condition, event, written)
    assert results["joined"] >= fewest_joined
    assert all(results[result] > 0 for result in ("plain", ONE_OF_SEVERAL, SEVERAL, NOTHING_ELSE, HIDDEN)), results
