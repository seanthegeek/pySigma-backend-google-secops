r"""The user of a new process, for a product that stores the name without its domain and the security identifier (SID)
in two fields, so far CrowdStrike Falcon (#214).

Sigma rules look for `NT AUTHORITY\SYSTEM` or a part of it. The values that stand for an account of Windows are written
out here a second time, and what a rule means is worked out in `_means` from the names that Windows shows.
"""

import random
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaValueError
from sigma.pipelines.secops import secops_crowdstrike_pipeline, secops_defender_pipeline, secops_udm_pipeline
from sigma.pipelines.secops.accounts import SYSTEM_ACCOUNTS, AccountFields
from sigma.pipelines.secops.edr import CROWDSTRIKE, DEFENDER, _edr_pipeline
from sigma.processing.conditions import DetectionItemProcessingItemAppliedCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    FieldMappingTransformation,
    ReplaceStringTransformation,
    StrictFieldMappingFailure,
    ValueListPlaceholderTransformation,
)
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule
from tests.query_oracle import Event, compile_query

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
DOCS_PAGE = Path(__file__).parent.parent / "docs" / "edr-pipelines.md"

NAME = "principal.user.userid"
SID = "principal.user.windows_sid"


def _rule(selection: Any, condition: str = "sel", product: str = "windows") -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": {"category": "process_creation", "product": product},
        "detection": {"sel": selection, "condition": condition},
    }


def _both() -> ProcessingPipeline:
    return secops_crowdstrike_pipeline() + secops_udm_pipeline(prepend_metadata=False)


def _convert(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    [query] = CheckedBackend(pipeline or _both()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return query


def _error(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format, pipeline)
    return str(error.value)


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query with {n} for the field of the name, {s} for that of the SID, and {(} and {)} where
    a YARA-L rule has parentheses and a search has none."""
    search = output_format == "default"
    event = "" if search else "$event1."
    for name, text in (("{n}", event + NAME), ("{s}", event + SID), ("{(}", "" if search else "(")):
        query = query.replace(name, text)
    query = query.replace("{)}", "" if search else ")")
    if search:
        return query
    meta = 'rule sigma_case {\n  meta:\n    rule_name = "Case"\n\n'
    return f"{meta}  events:\n    {query}\n\n  condition:\n    $event1\n}}"


# --- The values that stand for an account ---------------------------------------------------------------------------

ANY = ("S-1-5-18", "S-1-5-19", "S-1-5-20")
ACCOUNTS: dict[tuple[str, str], tuple[str, ...]] = {
    ("contains", "AUTHORI"): ANY,
    ("contains", "AUTORI"): ANY,
    ("", r"NT AUTHORITY\SYSTEM"): ("S-1-5-18",),
    ("endswith", r"\SYSTEM"): ("S-1-5-18",),
    ("endswith", r"\Système"): ("S-1-5-18",),
    ("endswith", r"\СИСТЕМА"): ("S-1-5-18",),
    ("", r"NT AUTHORITY\LOCAL SERVICE"): ("S-1-5-19",),
    ("endswith", r"\LOCAL SERVICE"): ("S-1-5-19",),
    ("", r"NT AUTHORITY\NETWORK SERVICE"): ("S-1-5-20",),
    ("endswith", r"\NETWORK SERVICE"): ("S-1-5-20",),
}


def _is(sids: tuple[str, ...]) -> str:
    return f"{{s}} = /{'|'.join(f'^{sid}$' for sid in sids)}/ nocase" if sids[1:] else f'{{s}} = "{sids[0]}" nocase'


def _is_not(sids: tuple[str, ...]) -> str:
    if len(sids) == 1:
        return f'{{s}} != "{sids[0]}" nocase'
    return f"({' AND '.join(f'{{s}} != /^{sid}$/ nocase' for sid in sids)})"


@FORMATS
@pytest.mark.parametrize("value", ACCOUNTS, ids=lambda value: "-".join(value))
def test_each_value_that_stands_for_an_account(value: tuple[str, str], output_format: str):
    modifier, text = value
    for written in (text, text.lower(), text.upper()):
        selection = {f"User|{modifier}".strip("|"): written}
        assert _convert(_rule(selection), output_format) == _expected(_is(ACCOUNTS[value]), output_format)
        assert _convert(_rule(selection, "not sel"), output_format) == _expected(
            _is_not(ACCOUNTS[value]), output_format
        )


def test_the_table_of_accounts():
    star = {"": "{}", "contains": "*{}*", "endswith": "*{}"}
    assert {star[modifier].format(text): sids for (modifier, text), sids in ACCOUNTS.items()} == SYSTEM_ACCOUNTS
    assert CROWDSTRIKE.accounts == AccountFields(name=NAME, sid=SID, categories=frozenset({"process_creation"}))
    assert DEFENDER.accounts is None


def test_the_pages_table_of_accounts():
    page = DOCS_PAGE.read_text(encoding="utf-8")
    section = page.split("\n### Users with Falcon\n")[1].split("\n#")[0]
    [table] = [part for part in section.split("\n\n") if part.startswith("| Modifier |")]
    rows: dict[tuple[str, str], tuple[str, ...]] = {}
    for line in table.splitlines()[2:]:
        modifier, values, sids = (cell.strip() for cell in line.strip("|").split(" | "))
        for value in re.findall(r"`([^`]+)`", values):
            rows[modifier.strip("`").replace("none", ""), value] = tuple(re.findall(r"`([^`]+)`", sids))
    assert rows == ACCOUNTS


# --- Each shape of a condition --------------------------------------------------------------------------------------

SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "name": ("", "root", '{n} = "root" nocase', '{n} != "root" nocase'),
    "name with a space": ("", "a b.c$", '{n} = "a b.c$" nocase', '{n} != "a b.c$" nocase'),
    # The system account's own name without a domain is a name like any other.
    "name of the system account": ("", "SYSTEM", '{n} = "SYSTEM" nocase', '{n} != "SYSTEM" nocase'),
    "escaped wildcards": ("", r"a\*b\?", r'{n} = "a*b?" nocase', r'{n} != "a*b?" nocase'),
    "number": ("", 1000, '{n} = "1000" nocase', '{n} != "1000" nocase'),
    "names": (
        "",
        ["root", "www"],
        "{n} = /^root$|^www$/ nocase",
        "({n} != /^root$/ nocase AND {n} != /^www$/ nocase)",
    ),
    "cased name": ("|cased", "Root", '{n} = "Root"', '{n} != "Root"'),
    "null": ("", None, '{n} = ""', '{n} != ""'),
    "no values": ("", [], '{n} = ""', '{n} != ""'),
    "empty text": ("", "", '{n} = "" nocase', '{n} != "" nocase'),
    "exists": ("|exists", True, '{n} != ""', '{n} = ""'),
    "does not exist": ("|exists", False, '{n} = ""', '{n} != ""'),
    "star": ("", "*", '{n} != ""', '{n} = ""'),
    "neq": ("|neq", r"NT AUTHORITY\SYSTEM", '{s} != "S-1-5-18" nocase', '{s} = "S-1-5-18" nocase'),
    "neq name": ("|neq", "root", '{n} != "root" nocase', '{n} = "root" nocase'),
    # As SigmaHQ's rules write it. Equal SIDs are written once.
    "languages": ("|contains", ["AUTHORI", "AUTORI"], _is(ANY), _is_not(ANY)),
    "names of the system account": (
        "|endswith",
        [r"\SYSTEM", r"\Système", r"\СИСТЕМА"],
        '{s} = "S-1-5-18" nocase',
        '{s} != "S-1-5-18" nocase',
    ),
    "two accounts": (
        "|endswith",
        [r"\LOCAL SERVICE", r"\SYSTEM", r"\LOCAL SERVICE"],
        "{s} = /^S-1-5-19$|^S-1-5-18$/ nocase",
        "({s} != /^S-1-5-19$/ nocase AND {s} != /^S-1-5-18$/ nocase)",
    ),
    "both fields": (
        "",
        ["root", r"NT AUTHORITY\SYSTEM", None],
        '({s} = "S-1-5-18" nocase OR ({n} = "root" nocase OR {n} = ""))',
        '{s} != "S-1-5-18" nocase AND {n} != "root" nocase AND {n} != ""',
    ),
    "both fields neq": (
        "|neq",
        ["root", r"NT AUTHORITY\SYSTEM"],
        '{s} != "S-1-5-18" nocase AND {n} != "root" nocase',
        '{(}{s} = "S-1-5-18" nocase OR {n} = "root" nocase{)}',
    ),
    "all names": (
        "|all",
        ["root", "www"],
        '{n} = "root" nocase AND {n} = "www" nocase',
        '{(}({n} != "root" nocase) OR ({n} != "www" nocase){)}',
    ),
    "all accounts": (
        "|endswith|all",
        [r"\SYSTEM", r"\LOCAL SERVICE"],
        '{s} = "S-1-5-18" nocase AND {s} = "S-1-5-19" nocase',
        '{(}({s} != "S-1-5-18" nocase) OR ({s} != "S-1-5-19" nocase){)}',
    ),
    "all with the same account": (
        "|contains|all",
        ["AUTHORI", "AUTORI"],
        _is(ANY),
        _is_not(ANY),
    ),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
def test_each_shape(shape: str, output_format: str):
    modifiers, value, *queries = SHAPES[shape]
    for condition, query in zip(("sel", "not sel"), queries, strict=True):
        assert _convert(_rule({f"User{modifiers}": value}, condition), output_format) == _expected(
            query, output_format
        ), condition


@FORMATS
def test_two_conditions_on_the_user(output_format: str):
    """Each keeps its own values."""
    rule = _rule({"User|contains": "AUTHORI", "User|endswith": r"\SYSTEM", "CommandLine": "a"})
    command = "target.process.command_line" if output_format == "default" else "$event1.target.process.command_line"
    assert _convert(rule, output_format) == _expected(
        f'{_is(ANY)} AND {{s}} = "S-1-5-18" nocase AND {command} = "a" nocase', output_format
    )


@FORMATS
@pytest.mark.parametrize("modifiers", ["", "|neq", "|all", "|all|neq"])
def test_running_the_step_twice_changes_nothing(modifiers: str, output_format: str):
    twice = _edr_pipeline(CROWDSTRIKE, "first") + _both()
    rule = _rule({f"User{modifiers}": [r"NT AUTHORITY\SYSTEM", "*AUTHORI*", "root", "a"]})
    assert _convert(rule, output_format, twice) == _convert(rule, output_format)


# --- Refused --------------------------------------------------------------------------------------------------------

REFUSED = "User can't be converted when CrowdStrike Falcon recorded the events: "
CAN = (
    "can't be looked for. The events have the name of a user without a domain, and for a system account of Windows its "
    "ID. So a rule can look for a whole name without a domain, such as root, for NT AUTHORITY\\SYSTEM, "
    "NT AUTHORITY\\LOCAL SERVICE and NT AUTHORITY\\NETWORK SERVICE, for one of these three without NT AUTHORITY with "
    "|endswith, such as \\SYSTEM, and for AUTHORI or AUTORI with |contains. With |cased, only a whole name can be used"
)


@FORMATS
@pytest.mark.parametrize(
    ("modifiers", "value", "shown"),
    [
        ("", r"CORP\alice", r"CORP\alice"),
        ("", ["root", r"CORP\alice"], r"CORP\alice"),
        ("|contains", ["AUTHORI", "TrustedInstaller"], "*TrustedInstaller*"),
        ("|contains", "root", "*root*"),
        ("|endswith", "SYSTEM", "*SYSTEM"),
        ("|contains", r"\SYSTEM", r"*\SYSTEM*"),
        ("|startswith", "NT AUTHORITY", "NT AUTHORITY*"),
        ("|startswith", "AUTHORI", "AUTHORI*"),
        ("", r"\SYSTEM", r"\SYSTEM"),
        ("", r"SYSTEM\NT AUTHORITY", r"SYSTEM\NT AUTHORITY"),
        ("", "ro?t", "ro?t"),
        ("", "?", "?"),
        ("|cased", r"NT AUTHORITY\SYSTEM", r"NT AUTHORITY\SYSTEM"),
        ("|cased|contains", "AUTHORI", "*AUTHORI*"),
    ],
)
def test_values_that_are_refused(modifiers: str, value: Any, shown: str, output_format: str):
    for condition in ("sel", "not sel"):
        for product in ("windows", "linux"):
            assert _error(_rule({f"User{modifiers}": value}, condition, product), output_format) == (
                f"{REFUSED}the value {shown!r} {CAN}"
            )


@pytest.mark.parametrize(
    ("modifiers", "value"), [("|re", "SYSTEM$"), ("|windash", "-a"), ("", True), ("|gt", 5), ("|cidr", "10.0.0.0/8")]
)
def test_other_kinds_of_values_are_refused(modifiers: str, value: Any):
    message = _error(_rule({f"User{modifiers}": value}))
    assert message.startswith(REFUSED) and message.endswith(CAN), message


def test_a_placeholder():
    """One that an earlier pipeline fills in is a value like any other."""
    rule = _rule({"User|expand": "%x%"})
    filled = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation())], vars={"x": [r"NT AUTHORITY\SYSTEM", "root"]}
    )
    assert _convert(rule, pipeline=filled + _both()) == _expected(
        '({s} = "S-1-5-18" nocase OR {n} = "root" nocase)', "default"
    )
    assert _error(rule) == (
        f"{REFUSED}what the value '%x%' looks for depends on the text of its placeholder: fill it in with a pipeline "
        "that runs before this one"
    )


def test_a_value_that_an_earlier_step_empties_in_part():
    """With skip_special the step leaves empty text parts in the value."""
    step = ProcessingPipeline([ProcessingItem(ReplaceStringTransformation("Q", "", skip_special=True))])
    rule = _rule({"User": r"Q*\SYSTEM"})
    assert _convert(rule, pipeline=step + _both()) == _expected('{s} = "S-1-5-18" nocase', "default")


def test_an_unknown_kind_of_text_is_refused():
    """A text type that a later pySigma adds may mean something else."""

    class Other(SigmaString):
        pass

    class Replace(DetectionItemTransformation):
        def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
            detection_item.value = [Other("root")]

    message = _error(_rule({"User": "a"}), pipeline=ProcessingPipeline([ProcessingItem(Replace())]) + _both())
    assert message.startswith(REFUSED) and message.endswith(CAN)


@FORMATS
def test_pysigmas_strict_mapping_step_accepts_the_user(output_format: str):
    """The step refuses a rule with a field that no mapping step recorded as mapped."""
    strict = ProcessingPipeline([ProcessingItem(StrictFieldMappingFailure())])
    rule = _rule({"User": ["root", r"NT AUTHORITY\SYSTEM"]})
    assert _convert(rule, output_format, _both() + strict) == _expected(
        '({s} = "S-1-5-18" nocase OR {n} = "root" nocase)', output_format
    )


def test_a_later_step_can_ask_whether_this_one_ran_on_a_condition():
    applied = DetectionItemProcessingItemAppliedCondition("edr")
    move = FieldMappingTransformation({NAME: "principal.hostname", SID: "principal.hostname"})
    later = ProcessingPipeline([ProcessingItem(move, detection_item_conditions=[applied])])
    pipeline = _edr_pipeline(CROWDSTRIKE, "edr") + later + secops_udm_pipeline(prepend_metadata=False)
    for value, text in (("root", "root"), (r"NT AUTHORITY\SYSTEM", "S-1-5-18")):
        assert _convert(_rule({"User": value}), pipeline=pipeline) == f'principal.hostname = "{text}" nocase'


def test_a_comparison_is_refused():
    for selection in ({"User|fieldref": "principal.hostname"}, {"principal.hostname|fieldref": "User"}):
        assert _error(_rule(selection)) == (
            "User can't be compared with another field in the category process_creation when CrowdStrike Falcon "
            "recorded the events, because they have the name of a user without a domain, and for a system account of "
            "Windows its ID"
        )


def test_other_pipelines_keep_the_value():
    udm = secops_udm_pipeline(prepend_metadata=False)
    assert _convert(_rule({"User": r"NT AUTHORITY\SYSTEM"}), pipeline=udm) == (
        r'target.user.userid = "NT AUTHORITY\\SYSTEM" nocase'
    )
    assert "can't be used" in _error(_rule({"User": "root"}), pipeline=secops_defender_pipeline() + udm)


# --- What a condition means -----------------------------------------------------------------------------------------

# The SID and the stored name of an account, and the names that Windows shows for it in some languages.
SEEN: list[tuple[str, str, list[str]]] = [
    (
        "S-1-5-18",
        "HOST$",
        [r"NT AUTHORITY\SYSTEM", r"AUTORITE NT\Système", r"NT-AUTORITÄT\SYSTEM", r"NT AUTHORITY\СИСТЕМА"],
    ),
    ("S-1-5-19", "LOCAL SERVICE", [r"NT AUTHORITY\LOCAL SERVICE", r"AUTORITE NT\SERVICE LOCAL"]),
    ("S-1-5-20", "NETWORK SERVICE", [r"NT AUTHORITY\NETWORK SERVICE", r"AUTORITE NT\SERVICE RÉSEAU"]),
    ("S-1-5-21-1-2-3-1001", "alice", [r"CORP\alice"]),
    # A user of Linux, and an event without a user.
    ("", "root", ["root"]),
    ("", "", [""]),
]


def _means(value: str | None, name: str, shown: list[str]) -> bool:
    """Whether a rule's value matches an account. A name without a domain is compared with the one in the event, and
    any other text with what Windows shows, in any of its languages."""
    if value is None or value == "*":
        return (name == "") is (value is None)
    if "\\" not in value and "*" not in value:
        return value.lower() == name.lower()
    pattern = ".*".join(re.escape(part) for part in value.split("*"))
    return any(re.fullmatch(pattern, text, re.IGNORECASE) for text in shown)


@FORMATS
def test_random_conditions(output_format: str):
    """The query finds an event exactly when the rule means its account."""
    rng = random.Random(214)
    star = {"": "{}", "contains": "*{}*", "endswith": "*{}"}
    of_accounts = [star[modifier].format(text) for modifier, text in ACCOUNTS]
    seen: Counter[tuple[str, bool]] = Counter()
    for _ in range(600):
        values: list[str | None] = [
            rng.choice([*of_accounts, *of_accounts, "root", "Alice", "HOST$", None, "*"])
            for _ in range(rng.choice([1, 2, 2, 3, 4]))
        ]
        needs_all, neq, negated = len(values) > 1 and rng.random() < 0.4, rng.random() < 0.3, rng.random() < 0.3
        field = f"User{'|all' if needs_all else ''}{'|neq' if neq else ''}"
        query = _convert(_rule({field: values}, "not sel" if negated else "sel"), output_format)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        finds = compile_query(query)
        for sid, name, shown in SEEN:
            event: Event = {SID: sid, NAME: name}
            each = [_means(value, name, shown) for value in values]
            expected = (all(each) if needs_all else any(each)) is not (neq is not negated)
            assert finds(event) is expected, (field, values, negated, event, query)
            seen["all" if needs_all else "any", expected] += 1
    assert len(seen) == 4 and min(seen.values()) > 200, seen


# --- Outside a condition --------------------------------------------------------------------------------------------


def test_the_name_in_a_rules_fields():
    listed: dict[str, Any] = _rule({"Image": "a"}) | {"fields": ["User"]}
    rules = SigmaCollection.from_dicts([listed])
    SecOpsBackend(_both()).convert(rules)
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    assert rule.fields == [NAME]


STARTED = r"""
title: Started
name: started
logsource: {category: process_creation, product: windows}
detection:
  sel: {User|contains: [AUTHORI, AUTORI]}
  condition: sel
"""


def test_a_correlation_rule_groups_by_the_name():
    rules = collection(STARTED, correlation(rules="[started]", group_by="[User]"))
    assert CheckedBackend(_both()).convert(rules, "yara_l") == [
        expected_rule(
            [_is(ANY).replace("{s}", f"$event1.{SID}"), f"$group_user = $event1.{NAME}"],
            "#event1 >= 10",
            match="$group_user over 5m",
        )
    ]


@FORMATS
@pytest.mark.parametrize(
    ("selection", "saved"),
    [
        ({"User|contains": ["AUTHORI", "AUTORI"]}, {SID: [*ANY]}),
        ({"User|endswith|neq": [r"\SYSTEM", r"\Système"], "Image": "a"}, {f"{SID}|neq": "S-1-5-18"}),
        ({"User|all": [r"NT AUTHORITY\SYSTEM", r"*\LOCAL SERVICE"]}, {f"{SID}|all": ["S-1-5-18", "S-1-5-19"]}),
        ({"User": ["root", "www"]}, {NAME: ["root", "www"]}),
        ({"User": ["root", r"NT AUTHORITY\SYSTEM"]}, [{SID: "S-1-5-18"}, {NAME: "root"}]),
        ({"User": ["root", r"NT AUTHORITY\SYSTEM"], "Image": "a"}, None),
        ({"User|all": ["*AUTHORI*", r"NT AUTHORITY\SYSTEM"]}, None),
    ],
    ids=lambda value: str(value)[:50],
)
def test_a_saved_rule_converts_to_the_same_query(selection: dict[str, Any], saved: Any, output_format: str):
    rule = _rule(selection)
    expected = _convert(rule, output_format)
    rules = SigmaCollection.from_dicts([rule])
    SecOpsBackend(_both()).convert(rules)
    [converted] = rules.rules
    assert isinstance(converted, SigmaRule)
    if saved is None:
        # A group next to another condition has no form in a Sigma rule.
        with pytest.raises(SigmaValueError):
            converted.to_dict()
        return
    saved_rule = converted.to_dict()
    in_file = saved_rule["detection"]["sel"]
    if "Image" in selection:
        saved = saved | {"target.process.file.full_path": "a"}
    assert in_file == saved
    for pipeline in (_both(), secops_udm_pipeline(prepend_metadata=False)):
        assert _convert(saved_rule, output_format, pipeline) == expected
