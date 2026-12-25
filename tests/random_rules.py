"""Random Sigma rules on fields with one and with several values, compared with the queries they convert to (#75).

random_rule() writes a rule from the fields, modifiers and values that _item() lists, with nested "and", "or" and "not".
The fields hold one value, or are repeated, inside a repeated message, or grouped aliases.
compare_rule() converts it to one output format and tests both the rule and the query on random events with
tests/query_oracle.py. Everything comes from the caller's random.Random, so a seed always gives the same rules.
"""

import random
from collections import Counter
from collections.abc import Callable
from typing import Any

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.rule import SigmaRule
from tests.query_oracle import Aliases, Event, Scalar, compile_query, sigma_matches, values_of, zero_value

ALIASES: Aliases = {
    name: tuple(SecOpsBackend.udm_schema["GroupedFields"][name]) for name in ("ip", "user", "namespace")
}

# The values events hold for each field, other than its zero value. No two of these fields are in the same repeated
# message, whose entries the oracle doesn't keep together.
TEXTS: list[Scalar] = ["a", "A", "ab", "ba", "-a", "/a", "x"]
ADDRESSES: list[Scalar] = ["10.0.0.1", "10.0.0.2", "192.168.0.1"]
ACTIONS: list[Scalar] = ["ALLOW", "BLOCK", "ALLOW_WITH_MODIFICATION", "QUARANTINE", "FAIL", "CHALLENGE"]
PROTOCOLS: list[Scalar] = ["TCP", "UDP", "ICMP", "ICMP6"]
NUMBERS: list[Scalar] = [1, 4, 5, 6]
ONE_VALUE: dict[str, list[Scalar]] = {
    "principal.hostname": TEXTS,
    "principal.artifact.ip": ADDRESSES,
    "network.ip_protocol": PROTOCOLS,
    "target.port": NUMBERS,
    "network.is_proxy": [True],
}
SEVERAL_VALUES: dict[str, list[Scalar]] = {
    "target.file.names": TEXTS,  # repeated
    "target.ip": ADDRESSES,
    "network.dns.answers.data": TEXTS,  # inside a repeated message
    "intermediary.ip": ADDRESSES,  # both
    "principal.security_result.action": ACTIONS,
    "network.dns.questions.type": NUMBERS,
    "security_result.verdict_info.pwn": [True],
}
REPEATED_MEMBERS = frozenset(
    {
        "intermediary.ip",
        "observer.ip",
        "principal.asset.ip",
        "principal.ip",
        "src.asset.ip",
        "src.ip",
        "target.asset.ip",
        "target.ip",
        "about.user.userid",
    }
)
# Number and bool fields. What <, >= and so on, and = with a bool, mean for several values in a UDM search wasn't
# checked on a tenant, so the default format's events have at most one value for these. For several values, NOT
# net.ip_in_range_cidr(...) wasn't checked either: the evaluator assumes it means that no value is in the range.
_UNSETTLED_IN_SEARCH = ("network.dns.questions.type", "security_result.verdict_info.pwn")


def _is_text(field: str) -> bool:
    return field in ALIASES or {**ONE_VALUE, **SEVERAL_VALUES}[field] in (TEXTS, ADDRESSES)


def _item(rng: random.Random) -> tuple[str, Any]:
    """One "field|modifiers: value" of a rule."""
    field = rng.choice([*ONE_VALUE, *SEVERAL_VALUES, *SEVERAL_VALUES, *ALIASES])
    asks_if_set: list[tuple[str, Callable[[], Any]]] = [
        ("", lambda: None),
        ("", lambda: ""),
        ("|exists", lambda: rng.random() < 0.5),
    ]
    choices: list[tuple[str, Callable[[], Any]]]
    if field in ("network.is_proxy", "security_result.verdict_info.pwn"):
        choices = [("", lambda: rng.choice([True, False, "true", "false"]))]
    elif field in ("target.port", "network.dns.questions.type"):
        choices = [
            ("", lambda: rng.choice([0, 1, 5, "5", 6])),
            ("|lt", lambda: rng.choice([5, 6])),
            ("|lte", lambda: rng.choice([1, 5])),
            ("|gt", lambda: rng.choice([0, 1, 5])),
            ("|gte", lambda: rng.choice([0, 1, 5])),
        ]
    elif not _is_text(field):
        names = (
            ["tcp", "UDP", "ic*"] if field == "network.ip_protocol" else ["allow", "BLOCK", "allow*", "unknown_action"]
        )
        choices = [("", lambda: rng.choice([*names, "*"])), ("|re", lambda: rng.choice(["L", "^(TCP|FAIL)?$|P"]))]
    elif field in ("user", "namespace") or field not in ALIASES and {**ONE_VALUE, **SEVERAL_VALUES}[field] is TEXTS:
        choices = [
            ("", lambda: rng.choice(["a", "ab", "x", "a*", "*b", "?a", "*", 5])),
            ("|cased", lambda: rng.choice(["a", "A", "a*", ""])),
            ("|contains", lambda: rng.choice(["a", "b", ""])),
            ("|startswith", lambda: "a"),
            ("|windash", lambda: "-a"),
            # On an alias in a search, "^$" could mean one empty member, which the default format doesn't say.
            ("|re", lambda: rng.choice(["^a", "b$"] if field in ALIASES else ["^a", "b$", "^a?$"])),
            ("|re|i", lambda: "^a"),
        ]
    else:
        choices = [
            ("", lambda: rng.choice(["10.0.0.1", "192.168.0.1", "10.*", "*"])),
            ("|cidr", lambda: rng.choice(["10.0.0.0/8", "10.0.0.2/32", "192.168.0.0/16"])),
            ("|endswith", lambda: rng.choice([".1", ".2"])),
        ]
    modifiers, value = rng.choice([*choices, *choices, *asks_if_set])
    single = modifiers == "|exists"
    form = "one" if single else rng.choice(["one", "one", "list", "all"])
    if form == "one":
        return field + modifiers + ("|neq" if rng.random() < 0.1 and not single else ""), value()
    values = [value() for _ in range(rng.randint(2, 3))]
    if form == "list" and not modifiers and rng.random() < 0.4:
        values.insert(rng.randrange(len(values) + 1), rng.choice([None, ""]))
    return field + modifiers + ("|all" if form == "all" else ""), values


def _condition(rng: random.Random, names: list[str], depth: int) -> str:
    kind = rng.choice(["name", "not", "and", "or"]) if depth else "name"
    if kind == "name":
        return rng.choice(names)
    if kind == "not":
        return f"not ({_condition(rng, names, depth - 1)})"
    return f"({_condition(rng, names, depth - 1)}) {kind} ({_condition(rng, names, depth - 1)})"


def random_rule(rng: random.Random) -> dict[str, Any]:
    names = ["a", "b", "c"][: rng.randint(1, 3)]
    detection: dict[str, Any] = {name: dict(_item(rng) for _ in range(rng.choice([1, 1, 2]))) for name in names}
    detection["condition"] = rng.choice(["", "not "]) + f"({_condition(rng, names, 3)})"
    return {"title": "t", "logsource": {"product": "nosuch"}, "detection": detection}


def random_event(rng: random.Random, output_format: str) -> Event:
    """An event with no, one or several values for each field.

    In YARA-L a list can hold the zero value next to others: an entry of a repeated message without the field. What
    "f = ''" means for such a list in a UDM search wasn't checked on a tenant, so the default format's events have none.
    For the same reason a number and a bool field has at most one value there (_UNSETTLED_IN_SEARCH).
    """
    event: Event = {}
    for field, values in ONE_VALUE.items():
        event[field] = rng.choice([zero_value(field), *values])
    for field, values in SEVERAL_VALUES.items():
        most = 1 if output_format == "default" and field in _UNSETTLED_IN_SEARCH else 3
        zero = [zero_value(field)] if output_format == "yara_l" else []
        event[field] = [rng.choice([*zero, *values]) for _ in range(rng.randint(0, most))]
    for alias, members in ALIASES.items():
        set_members = rng.sample(members, 2)
        for member in members:
            if member in event:
                continue
            values = ADDRESSES if alias == "ip" else TEXTS
            count = rng.randint(1, 2) if member in set_members else 0
            if member in REPEATED_MEMBERS:
                event[member] = [rng.choice(values) for _ in range(count)]
            else:
                event[member] = rng.choice(values) if count else ""
    if output_format == "default":
        # A search on an alias looks at the values of all its members, and "" means that none is set (#55, U2, U3, M2).
        for alias, members in ALIASES.items():
            found: list[Scalar] = []
            for member in members:
                held = event[member]
                found += held if isinstance(held, list) else [held]
            event[alias] = [value for value in found if value != ""]
    return event


def _line(converted: str, output_format: str) -> str:
    if output_format == "default":
        return converted
    return converted.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]


def compare_rule(rule: dict[str, Any], rng: random.Random, output_format: str, events: int) -> tuple[str, int]:
    """Convert one rule and test it on random events. Returns how it went, and on how many events they differ.

    - "same": the rule and the query agree on every event;
    - "refused": the negated comparison that YARA-L can't express on a repeated field;
    - "one value for two conditions": the query has two conditions on one repeated field, joined with "and", which one
      value has to satisfy together, while different values may satisfy the Sigma rule's. That is #179, a known
      difference that #75 leaves alone. The query may miss an event that has several values for such a field, but must
      never find one the rule doesn't.

    Any other difference raises AssertionError.
    """
    collection = SigmaCollection.from_dicts([rule])
    try:
        [converted] = SecOpsBackend(secops_udm_pipeline()).convert(collection, output_format)
    except SigmaFeatureNotSupportedByBackendError as error:
        assert output_format == "yara_l" and "can't be negated in a YARA-L rule on the field" in str(error), (
            rule,
            error,
        )
        return "refused", 0
    line = _line(converted, output_format)
    query = compile_query(line)
    [parsed] = collection.rules
    assert isinstance(parsed, SigmaRule)
    tree = parsed.detection.parsed_condition[0].parsed
    known = output_format == "yara_l" and bool(query.conflicts & {*SEVERAL_VALUES, *REPEATED_MEMBERS})
    differences = 0
    for _ in range(events):
        event = random_event(rng, output_format)
        expected = sigma_matches(tree, event, ALIASES)
        if query(event) != expected:
            differences += 1
            several = any(len(values_of(field, event)) > 1 for field in query.conflicts)
            assert known and expected and several, (rule, line, event, expected)
    return ("one value for two conditions" if known else "same"), differences


def compare_many(seed: int, rules: int, output_format: str, events: int = 25) -> tuple[Counter[str], int]:
    """compare_rule() for random rules: how many went each way, and on how many events #179 made a difference."""
    rng = random.Random(seed)
    counts: Counter[str] = Counter()
    differences = 0
    for _ in range(rules):
        how, differs = compare_rule(random_rule(rng), rng, output_format, events)
        counts[how] += 1
        differences += differs
    return counts, differences
