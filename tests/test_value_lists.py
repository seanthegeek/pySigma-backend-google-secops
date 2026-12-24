"""Each value of a value list is anchored and escaped as it is alone (#18, #28).

SecOps has no IN operator, so a list of values on a string field is written as one regular expression whose
alternatives are joined with "|", and a negated list as one != per value. Each alternative is anchored and escaped
exactly as the same value is when it stands alone: a value without a leading "*" starts with "^", one without a
trailing "*" ends with "$", and every regular expression character is escaped. So an endswith list doesn't match the
value in the middle of a longer one (#18), and a list of plain values or numbers matches only those values, with "."
as a plain dot (#28).

Lists of |cased values, an empty value on a grouped alias and numbers the backend rejects are in
tests/test_value_list_values.py.

The tests compare whole outputs in both formats, positive and negated, and check each list on sample events
(tests/query_oracle.py) against the rule and against the OR of its values written one by one.
"""

import itertools

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.types import SigmaString
from tests.pipeline_helpers import RemoveText
from tests.query_oracle import Event, compile_query, disagreements

IMG = "target.process.file.full_path"  # Image in process_creation
EVENT_ID = "metadata.product_event_type"  # EventID
EVENT_TYPE = 'metadata.event_type = "PROCESS_LAUNCH"'

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])


def _rule(sections: dict[str, dict], condition: str) -> dict:
    return {
        "title": "t",
        "status": "test",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {**sections, "condition": condition},
    }


def _collection(sections: dict[str, dict], condition: str) -> SigmaCollection:
    return SigmaCollection.from_dicts([_rule(sections, condition)])


def _convert(key: str, values: list, condition: str, output_format: str = "default") -> str:
    """Convert a freshly parsed rule, since pipelines change the rules they convert."""
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(
        _collection({"sel": {key: values}}, condition), output_format
    )
    return query


def _expected(line: str, output_format: str) -> str:
    """The whole output for a query line written with the bare UDM field names."""
    if output_format == "default":
        return f"{EVENT_TYPE} AND {line}"
    line = line.replace(IMG, "$event1." + IMG).replace(EVENT_ID, "$event1." + EVENT_ID)
    return (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        f"    $event1.{EVENT_TYPE}\n    {line}\n\n  condition:\n    $event1\n}}"
    )


# Each list shape: the field and modifiers, the values, the field's UDM name, and the pattern of each value as the
# backend writes it in a list. Joined with "|" they are the positive list's pattern; each is its own != when the
# list is negated.
SHAPES: dict[str, tuple[str, list, str, list[str]]] = {
    "plain": ("Image", ["C:\\x\\a.exe", "b.exe"], IMG, [r"^C:\\x\\a\.exe$", r"^b\.exe$"]),
    "startswith": ("Image|startswith", ["C:\\x\\", "D:\\"], IMG, [r"^C:\\x\\", r"^D:\\"]),
    "endswith": ("Image|endswith", ["\\a.exe", "\\b*.exe"], IMG, [r"\\a\.exe$", r"\\b.*\.exe$"]),
    "contains": ("Image|contains", ["a.exe", "b?c"], IMG, [r"a\.exe", "b.c"]),
    "mixed wildcards": (
        "Image",
        ["a*.exe", "*\\b.exe", "c.exe*", "?.exe"],
        IMG,
        [r"^a.*\.exe$", r"\\b\.exe$", r"^c\.exe", r"^.\.exe$"],
    ),
    "regex characters": (
        "Image",
        ["a+b", "(c)", "d|e", "x{2}", "[f]", "^g$", "h/i"],
        IMG,
        [r"^a\+b$", r"^\(c\)$", r"^d\|e$", r"^x\{2\}$", r"^\[f\]$", r"^\^g\$$", r"^h\/i$"],
    ),
    "empty string": ("Image", ["", "a.exe"], IMG, ["^$", r"^a\.exe$"]),
    "all wildcards": ("Image", ["*", "a.exe"], IMG, ["^", r"^a\.exe$"]),
    "numbers": ("EventID", [4624, 4625], EVENT_ID, ["^4624$", "^4625$"]),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
def test_each_value_of_a_list_is_anchored_and_escaped(shape: str, output_format: str):
    key, values, field, patterns = SHAPES[shape]
    positive = f"{field} = /{'|'.join(patterns)}/ nocase"
    negated = "(" + " AND ".join(f"{field} != /{pattern}/ nocase" for pattern in patterns) + ")"
    assert _convert(key, values, "sel", output_format) == _expected(positive, output_format)
    assert _convert(key, values, "not sel", output_format) == _expected(negated, output_format)


@pytest.mark.parametrize("shape", SHAPES)
def test_a_value_in_a_list_is_written_as_it_is_alone(shape: str):
    key, values, field, patterns = SHAPES[shape]
    # The list itself is made of exactly those alternatives, in order.
    assert _convert(key, values, "sel") == _expected(f"{field} = /{'|'.join(patterns)}/ nocase", "default")
    for value, pattern in zip(values, patterns, strict=True):
        alone = _convert(key, [value], "sel")
        if "|" in key or (isinstance(value, str) and ("*" in value or "?" in value)):
            # A single value with wildcards is a regular expression of its own, through the same helpers; its
            # pattern is the value's part of the list.
            assert alone == _expected(f"{field} = /{pattern}/ nocase", "default")
        else:
            # A single value without wildcards is a quoted string; the list's alternative for it is that text,
            # escaped as a regular expression and anchored at both ends.
            text = str(value)
            assert alone == _expected(f'{field} = "{text.replace(chr(92), chr(92) * 2)}" nocase', "default")
            assert pattern == _escaped(text)


def _escaped(text: str) -> str:
    """The anchored regular expression a list writes for a value without wildcards, built independently."""
    out = ""
    for character in text:
        out += "\\" + character if character in "\\.+*?^$()[]{}|/" else character
    return "^" + out + "$"


# Values that tell an anchored, escaped list from the old unanchored, unescaped one: each list value inside a longer
# value, with text before or after it, with "." standing for another character, in another case, and empty.
PATHS = [
    "C:\\x\\a.exe",
    "C:\\x\\a.exe.bak",
    "xC:\\x\\a.exe",
    "c:\\X\\A.EXE",
    "a.exe",
    "aXexe",
    "A.EXE",
    "za.exe",
    "a.exez",
    "\\a.exe",
    "\\a.exe.bak",
    "C:\\b1.exe",
    "C:\\b1.exe.txt",
    "C:\\x\\",
    "D:\\y",
    "xD:\\y",
    "abc",
    "b.exe",
    "bxc",
    "a1.exe",
    "a1.exe.old",
    "\\b.exe",
    "c.exe.old",
    "xc.exe",
    "z.exe",
    "zz.exe",
    "a+b",
    "aab",
    "(c)",
    "c",
    "d|e",
    "d",
    "x{2}",
    "xx",
    "[f]",
    "f",
    "^g$",
    "g",
    "h/i",
    "",
]
EVENT_IDS = ["4624", "4625", "14624", "46245", "4626", ""]
EVENTS: list[Event] = [
    {"metadata.event_type": "PROCESS_LAUNCH", IMG: path, EVENT_ID: event_id}
    for path, event_id in itertools.product(PATHS, EVENT_IDS)
]


def _parsed_tree(collection: SigmaCollection) -> object:
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    return rule.detection.parsed_condition[0].parsed


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("shape", SHAPES)
def test_a_list_matches_the_events_the_rule_matches(shape: str, condition: str):
    key, values, _, _ = SHAPES[shape]
    collection = _collection({"sel": {key: values}}, condition)
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(collection)
    # The conversion has mapped the field names, so the tree uses the same names as the query.
    assert list(disagreements(_parsed_tree(collection), query, EVENTS)) == []


@pytest.mark.parametrize("negated", [False, True], ids=["sel", "not sel"])
@pytest.mark.parametrize("shape", SHAPES)
def test_a_list_matches_the_events_its_values_match_one_by_one(shape: str, negated: bool):
    key, values, _, _ = SHAPES[shape]
    list_matches = compile_query(_convert(key, values, "not sel" if negated else "sel"))
    # Each value in a rule of its own, so none of them is written in a list (pySigma joins an OR of one field's
    # values into a list even across sections). The list must match an event exactly when one of them does.
    singles = [compile_query(_convert(key, [value], "sel")) for value in values]
    mismatches = [event for event in EVENTS if list_matches(event) != (any(q(event) for q in singles) != negated)]
    assert mismatches == []
    # The events tell the values apart: each value matches some event and misses another, except "*", which matches
    # every value.
    for value, single in zip(values, singles, strict=True):
        assert {single(event) for event in EVENTS} == ({True} if value == "*" else {True, False})


def _convert_after_removing_pre(values: list, condition: str, output_format: str = "default") -> str:
    pipeline = secops_udm_pipeline() + ProcessingPipeline([ProcessingItem(RemoveText())])
    [query] = SecOpsBackend(pipeline).convert(_collection({"sel": {"Image": values}}, condition), output_format)
    return query


# The values as written in the rule, and the patterns of the same values once "pre" is removed: an empty text part
# beside a "*" (at the start, at the end, or in the middle) is no text.
EMPTY_PART_CASES = {
    "leading": (["pre*", "x"], ["^", "^x$"]),
    "trailing": (["a*pre", "x"], ["^a", "^x$"]),
    "middle": (["a*pre*b", "x"], ["^a.*.*b$", "^x$"]),
}


@pytest.mark.parametrize("case", EMPTY_PART_CASES)
def test_an_empty_text_part_beside_a_wildcard_is_no_text_in_a_list(case: str):
    # "pre*" with "pre" removed is "*", which matches anything ("^"), not the empty string only ("^$").
    values, patterns = EMPTY_PART_CASES[case]
    assert SigmaString("pre*").map_str_parts(lambda text: text.replace("pre", "")).s[0] == ""
    positive = f"{IMG} = /{'|'.join(patterns)}/ nocase"
    negated = "(" + " AND ".join(f"{IMG} != /{pattern}/ nocase" for pattern in patterns) + ")"
    for output_format in ("default", "yara_l"):
        assert _convert_after_removing_pre(values, "sel", output_format) == _expected(positive, output_format)
        assert _convert_after_removing_pre(values, "not sel", output_format) == _expected(negated, output_format)


@pytest.mark.parametrize("negated", [False, True], ids=["sel", "not sel"])
@pytest.mark.parametrize("case", EMPTY_PART_CASES)
def test_a_list_with_an_empty_text_part_matches_what_its_values_match_alone(case: str, negated: bool):
    values, _ = EMPTY_PART_CASES[case]
    condition = "not sel" if negated else "sel"
    list_matches = compile_query(_convert_after_removing_pre(values, condition))
    singles = [compile_query(_convert_after_removing_pre([value], "sel")) for value in values]
    mismatches = [event for event in EVENTS if list_matches(event) != (any(q(event) for q in singles) != negated)]
    assert mismatches == []
    # The first value matches events that are not empty, which "^$" would not.
    assert any(singles[0](event) and event[IMG] != "" for event in EVENTS)
