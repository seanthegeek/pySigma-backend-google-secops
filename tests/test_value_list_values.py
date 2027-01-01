"""Each value of a value list keeps the meaning and the checks it has alone (#29, #161, #162).

- A list whose values are all |cased is written without nocase, and a list that mixes |cased and other values is
  written value by value, because one regular expression is case-sensitive or not as a whole (#29).
- On a grouped alias the empty string means that no member is set, which "^$" doesn't say, so a list that holds it is
  written value by value in both output formats (#161).
- A number that is rejected alone on a string field is rejected in a list of strings and numbers with the same error
  (#162).

The expected text is built from those rules by the helpers below, not copied from the backend's output. Outputs are
compared whole, in both formats, and the queries are checked against the rule's meaning on sample events
(tests/query_oracle.py).
"""

import itertools
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionOR
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaPlaceholderError, SigmaRuleLocation
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.rule import SigmaRule
from sigma.types import SigmaNumber
from tests.pysigma_versions import PYSIGMA_2_6_OR_NEWER
from tests.query_oracle import Event, disagreements, query_line
from tests.repeated_fields import any_value, every_value, search_text

FIELD = "target.process.command_line"  # an ordinary string field
ALIAS = "namespace"  # a grouped alias; its members in the bundled schema, in its order:
MEMBERS = ("principal.namespace", "src.namespace", "target.namespace")

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
FIELDS = pytest.mark.parametrize("field", [FIELD, ALIAS])


def _collection(detection: dict, condition: str) -> SigmaCollection:
    # The log source has no event types and no field mappings, so the output is the query and the fields are UDM names.
    return SigmaCollection.from_dicts(
        [{"title": "t", "logsource": {"product": "nosuch"}, "detection": {**detection, "condition": condition}}]
    )


def _convert(detection: dict, condition: str, output_format: str, pipeline: bool = True) -> str:
    backend = SecOpsBackend(secops_udm_pipeline()) if pipeline else SecOpsBackend()
    [query] = backend.convert(_collection(detection, condition), output_format)
    return query


def _output(query: str, output_format: str) -> str:
    """The whole output for a query, written with the field names of its format."""
    if output_format == "default":
        return query
    return (
        f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n\n  events:\n    {query_line(query)}'
        "\n\n  condition:\n    $event1\n}"
    )


def _targets(field: str, output_format: str) -> list[str]:
    """The names an exclusion on the field is written for: itself, or each member of the alias."""
    prefix = "" if output_format == "default" else "$event1."
    return [prefix + name for name in (MEMBERS if field == ALIAS else (field,))]


def _short(field: str, output_format: str) -> str | None:
    """The alias, where the format has it for "some member matches" and "some member is set": in a search (#199)."""
    return field if field == ALIAS and output_format == "default" else None


# One value of a list: its pattern in the list's regular expression, its text when it is written alone, and whether it
# is |cased.
Value = tuple[str, str, bool]


def _nocase(cased: bool) -> str:
    return "" if cased else " nocase"


def _as_list(targets: list[str], values: list[Value], short: str | None = None) -> tuple[str, str]:
    """The texts for sel and not sel when the values, all cased or none of them, are one regular expression."""
    [cased] = {cased for _, _, cased in values}
    positive = [
        f"{target} = /{'|'.join(pattern for pattern, _, _ in values)}/{_nocase(cased)}"
        for target in ([short] if short else targets)
    ]
    negated = [
        "(" + " AND ".join(f"{target} != /{pattern}/{_nocase(cased)}" for pattern, _, _ in values) + ")"
        for target in targets
    ]
    return positive[0] if len(positive) == 1 else f"({' OR '.join(positive)})", " AND ".join(negated)


def _one_by_one(targets: list[str], values: list[Value], short: str | None = None) -> tuple[str, str]:
    """The texts for sel and not sel when each value is a condition of its own."""
    positive, negated = [], []
    for _, alone, cased in values:
        equal = [f"{target} = {alone}{_nocase(cased)}" for target in targets]
        differ = [f"{target} != {alone}{_nocase(cased)}" for target in targets]
        if len(targets) == 1:
            positive += equal
            negated += differ
        elif alone == '""':
            # No member is set, or some member is.
            positive.append(f"({' AND '.join(equal)})")
            negated.append(f"{short} != {alone}{_nocase(cased)}" if short else f"({' OR '.join(differ)})")
        else:
            positive.append(f"{short} = {alone}{_nocase(cased)}" if short else f"({' OR '.join(equal)})")
            negated += differ
    return f"({' OR '.join(positive)})", " AND ".join(negated)


# The sel section, with F for the field, and its values.
ONE_LIST: dict[str, tuple[dict | list, list[Value]]] = {
    "cased": ({"F|cased": ["Abc", "Def"]}, [("^Abc$", '"Abc"', True), ("^Def$", '"Def"', True)]),
    "cased contains": ({"F|cased|contains": ["Abc", "D.f"]}, [("Abc", "", True), (r"D\.f", "", True)]),
    "cased startswith": ({"F|cased|startswith": ["Abc", "D/f"]}, [("^Abc", "", True), (r"^D\/f", "", True)]),
    "cased endswith": ({"F|cased|endswith": ["Abc", "Def"]}, [("Abc$", "", True), ("Def$", "", True)]),
    "cased wildcards": (
        {"F|cased": ["A*c", "D?f", "?*"]},
        [("^A.*c$", "", True), ("^D.f$", "", True), ("^.", "", True)],
    ),
    "cased, written as maps": (
        [{"F|cased": "Abc"}, {"F|cased|endswith": "Def"}],
        [("^Abc$", "", True), ("Def$", "", True)],
    ),
    "not cased": (
        {"F": ["Abc", "D*f", 5]},
        [("^Abc$", "", False), ("^D.*f$", "", False), ("^5$", "", False)],
    ),
}

VALUE_BY_VALUE: dict[str, tuple[list, list[Value]]] = {
    "cased first": ([{"F|cased": "Abc"}, {"F": "Def"}], [("", '"Abc"', True), ("", '"Def"', False)]),
    "cased last": ([{"F": "Def"}, {"F|cased": "Abc"}], [("", '"Def"', False), ("", '"Abc"', True)]),
    "cased contains and contains": (
        [{"F|cased|contains": "Abc"}, {"F|contains": "Def"}],
        [("", "/Abc/", True), ("", "/Def/", False)],
    ),
    "the same text, cased and not": ([{"F|cased": "Abc"}, {"F": "Abc"}], [("", '"Abc"', True), ("", '"Abc"', False)]),
    "cased and a number": ([{"F|cased": "Abc"}, {"F": 5}], [("", '"Abc"', True), ("", '"5"', False)]),
    "a number and cased": ([{"F": 5}, {"F|cased": "Abc"}], [("", '"5"', False), ("", '"Abc"', True)]),
    "cased between two others": (
        [{"F": 5}, {"F|cased|startswith": "Abc"}, {"F|endswith": "Def"}],
        [("", '"5"', False), ("", "/^Abc/", True), ("", "/Def$/", False)],
    ),
    "two cased and one not": (
        [{"F|cased": "Abc"}, {"F|cased": "Def"}, {"F": "abc"}],
        [("", '"Abc"', True), ("", '"Def"', True), ("", '"abc"', False)],
    ),
    "cased and an empty string that isn't": (
        [{"F|cased": "Abc"}, {"F": ""}],
        [("", '"Abc"', True), ("", '""', False)],
    ),
}

# Lists with an empty string: one list on an ordinary field, value by value on an alias in both formats (#161).
EMPTY: dict[str, tuple[dict | list, list[Value]]] = {
    "empty first": ({"F": ["", "b"]}, [("^$", '""', False), ("^b$", '"b"', False)]),
    "empty last": ({"F": ["b", ""]}, [("^b$", '"b"', False), ("^$", '""', False)]),
    "empty between a number and a wildcard": (
        {"F": [5, "", "a*"]},
        [("^5$", '"5"', False), ("^$", '""', False), ("^a", "/^a/", False)],
    ),
    "empty and cased": ({"F|cased": ["", "Abc"]}, [("^$", '""', True), ("^Abc$", '"Abc"', True)]),
}


def _named(section: object, field: str) -> object:
    """The section with F replaced by the field."""
    if isinstance(section, list):
        return [_named(item, field) for item in section]
    assert isinstance(section, dict)
    return {key.replace("F", field, 1): value for key, value in section.items()}


OTHER = {"principal.hostname": "h"}


def _check_under_every_condition(
    section: object, texts: tuple[str, str], output_format: str, pipeline: bool = True
) -> None:
    """Compare the whole output for sel and not sel, alone, in an AND and in an OR.

    In an OR a negated condition gets parentheses, also a negated list, which has its own already.
    """
    positive, negated = texts
    detection = {"sel": section, "other": OTHER}
    prefix = "" if output_format == "default" else "$event1."
    other = f'{prefix}principal.hostname = "h" nocase'
    for condition, query in {
        "sel": positive,
        "not sel": negated,
        "sel and other": f"{positive} AND {other}",
        "not sel and other": f"{negated} AND {other}",
        "sel or other": f"{positive} OR {other}",
        "not sel or other": f"({negated}) OR {other}",
        "not (not sel)": positive,
    }.items():
        assert _convert(detection, condition, output_format, pipeline) == _output(query, output_format), condition


@FORMATS
@FIELDS
@pytest.mark.parametrize("case", ONE_LIST)
def test_a_list_whose_values_are_all_cased_or_all_not_is_one_list(case: str, field: str, output_format: str):
    section, values = ONE_LIST[case]
    texts = _as_list(_targets(field, output_format), values, _short(field, output_format))
    _check_under_every_condition(_named(section, field), texts, output_format)


@FORMATS
@FIELDS
@pytest.mark.parametrize("case", VALUE_BY_VALUE)
def test_a_list_of_cased_and_other_values_is_written_value_by_value(case: str, field: str, output_format: str):
    section, values = VALUE_BY_VALUE[case]
    texts = _one_by_one(_targets(field, output_format), values, _short(field, output_format))
    _check_under_every_condition(_named(section, field), texts, output_format)


@FORMATS
@FIELDS
@pytest.mark.parametrize("case", EMPTY)
def test_an_empty_value_keeps_a_list_on_an_alias_only_off_the_list_writers(case: str, field: str, output_format: str):
    section, values = EMPTY[case]
    written = _one_by_one if field == ALIAS else _as_list
    texts = written(_targets(field, output_format), values, _short(field, output_format))
    _check_under_every_condition(_named(section, field), texts, output_format)


def test_one_query_of_each_kind_in_full():
    # Written out without the helpers above.
    cased = {"sel": {f"{FIELD}|cased": ["Abc", "D*f"]}}
    assert _convert(cased, "sel", "default") == "target.process.command_line = /^Abc$|^D.*f$/"
    assert _convert(cased, "not sel", "default") == (
        "(target.process.command_line != /^Abc$/ AND target.process.command_line != /^D.*f$/)"
    )
    empty = {"sel": {ALIAS: ["", "b"]}}
    assert _convert(empty, "sel", "default") == (
        '((principal.namespace = "" nocase AND src.namespace = "" nocase AND target.namespace = "" nocase) '
        'OR namespace = "b" nocase)'
    )
    assert _convert(empty, "not sel", "default") == (
        'namespace != "" nocase AND principal.namespace != "b" nocase AND src.namespace != "b" nocase '
        'AND target.namespace != "b" nocase'
    )
    # pySigma joins an OR of two sections on one field into one list.
    mixed = {"a": {f"{FIELD}|cased": "Abc"}, "b": {FIELD: "Def"}}
    assert _convert(mixed, "a or b", "default") == (
        'target.process.command_line = "Abc" OR target.process.command_line = "Def" nocase'
    )
    assert _convert(mixed, "not (a or b)", "default") == (
        'target.process.command_line != "Abc" AND target.process.command_line != "Def" nocase'
    )
    assert _convert(mixed, "b or a", "yara_l") == (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n\n  events:\n'
        '    ($event1.target.process.command_line = "Def" nocase OR $event1.target.process.command_line = "Abc")'
        "\n\n  condition:\n    $event1\n}"
    )


@pytest.mark.parametrize("alias", sorted(SecOpsBackend.udm_schema["GroupedFields"]))
def test_every_grouped_alias_of_the_schema_writes_an_empty_value_by_itself(alias: str):
    members = SecOpsBackend.udm_schema["GroupedFields"][alias]
    none_is_set = search_text(every_value(" AND ".join(f'$event1.{member} = "" nocase' for member in members)))
    none_is_b = search_text(every_value(" AND ".join(f'$event1.{member} != "b" nocase' for member in members)))
    detection = {"sel": {alias: ["", "b"]}}
    assert _convert(detection, "sel", "default") == f'(({none_is_set}) OR {alias} = "b" nocase)'
    assert _convert(detection, "not sel", "default") == f'{alias} != "" nocase AND {none_is_b}'


HASH_MEMBERS = SecOpsBackend.udm_schema["GroupedFields"]["hash"]
MD5 = "D41D8CD98F00B204E9800998ECF8427E"
SHA1 = "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"


def _hash_members(algorithm: str) -> list[str]:
    return [f"$event1.{member}" for member in HASH_MEMBERS if member.endswith("." + algorithm)]


def test_a_cased_list_of_hashes_goes_to_the_members_of_each_algorithm_without_nocase():
    cased = {"sel": {"hash|cased": [f"MD5={MD5}", SHA1]}}
    # The schema's order puts each noun's md5 before its sha1.
    texts = {
        **dict.fromkeys(_hash_members("md5"), f"^{MD5}$"),
        **dict.fromkeys(_hash_members("sha1"), f"^{SHA1}$"),
    }
    assert len(texts) == 8
    members = [name for name in (f"$event1.{member}" for member in HASH_MEMBERS) if name in texts]
    assert _convert(cased, "sel", "yara_l") == _output(
        any_value("(" + " OR ".join(f"{member} = /{texts[member]}/" for member in members) + ")"), "yara_l"
    )
    excluded = every_value(" AND ".join(f"({member} != /{texts[member]}/)" for member in members))
    assert _convert(cased, "not sel", "yara_l") == _output(excluded, "yara_l")
    assert _convert(cased, "sel", "default") == f"hash = /^{MD5}$|^{SHA1}$/"
    assert _convert(cased, "not sel", "default") == search_text(excluded)


def test_a_cased_and_another_hash_are_each_routed_by_themselves():
    mixed = {"sel": [{"hash|cased": MD5}, {"hash": f"SHA1={SHA1}"}]}
    md5 = [f'{member} = "{MD5}"' for member in _hash_members("md5")]
    sha1 = [f'{member} = "{SHA1}" nocase' for member in _hash_members("sha1")]
    assert (len(md5), len(sha1)) == (4, 4)
    assert _convert(mixed, "sel", "yara_l") == _output(
        any_value(f"(({' OR '.join(md5)}) OR ({' OR '.join(sha1)}))"), "yara_l"
    )
    assert _convert(mixed, "not sel", "yara_l") == _output(
        every_value(" AND ".join(text.replace(" = ", " != ") for text in md5 + sha1)), "yara_l"
    )


# Values that differ only in case, are empty, or are longer than a listed value.
SAMPLES = ["Abc", "abc", "ABC", "Def", "DEF", "xAbcx", "xabcx", "Abcx", "xDef", "D.f", "D/fx", "b", "B", "5", "a1", ""]
ALIAS_SAMPLES = ["Abc", "abc", "Def", "DEF", "xAbcx", "D.f", "b", "5", ""]
FIELD_EVENTS: list[Event] = [
    {FIELD: text, "principal.hostname": host} for text, host in itertools.product(SAMPLES, ("h", "x"))
]
ALIAS_EVENTS: list[Event] = [
    {**dict(zip(MEMBERS, texts, strict=True)), "principal.hostname": host}
    for texts in itertools.product(ALIAS_SAMPLES, repeat=3)
    for host in ("h", "x")
]
ALL_CASES = {**ONE_LIST, **VALUE_BY_VALUE, **EMPTY}


@pytest.mark.parametrize("condition", ["sel", "not sel", "not sel and other", "sel or other"])
@pytest.mark.parametrize(("field", "output_format"), [(FIELD, "default"), (FIELD, "yara_l"), (ALIAS, "yara_l")])
@pytest.mark.parametrize("case", ALL_CASES)
def test_the_query_matches_the_events_the_rule_matches(case: str, field: str, output_format: str, condition: str):
    # A search has the alias itself in some conditions, whose meaning over its members the oracle's query side can't
    # read; its texts are compared above.
    collection = _collection({"sel": _named(ALL_CASES[case][0], field), "other": OTHER}, condition)
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(collection, output_format)
    if output_format == "yara_l":
        query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    tree = rule.detection.parsed_condition[0].parsed
    events = ALIAS_EVENTS if field == ALIAS else FIELD_EVENTS
    assert list(disagreements(tree, query, events, {ALIAS: MEMBERS})) == []


def test_the_sample_events_tell_a_cased_list_from_one_with_nocase():
    # The check above would miss a wrong nocase if no sample differed only in case.
    collection = _collection({"sel": {f"{FIELD}|cased": ["Abc", "Def"]}}, "sel")
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(collection)
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    wrong = disagreements(rule.detection.parsed_condition[0].parsed, f"{query} nocase", FIELD_EVENTS)
    assert {str(found.event[FIELD]) for found in wrong} == {"abc", "ABC", "DEF"}


def _exponent(field: str) -> str:
    return (
        f"Value '1e-07' can't be used on the string field {field!r}: pySigma read the number as a floating-point "
        "number that Python writes in exponent form; quote it in the rule, in decimal digits, so its exact digits are "
        "used"
    )


def _inexact(field: str) -> str:
    return (
        f"Value '9007199254740992.0' can't be used on the string field {field!r}: the number is too large for pySigma "
        "to hold as a whole number, so it was read as an inexact floating-point number; quote it in the rule so its "
        "exact digits are used"
    )


BAD_NUMBERS = {"exponent": (0.0000001, _exponent), "inexact": (9007199254740993, _inexact)}

# Lists with a bad number, B: with a value that is fine, one that is written value by value on an alias or anywhere,
# and one that is rejected for another reason, on either side of the number.
LISTS_WITH_A_BAD_NUMBER: dict[str, dict | list] = {
    "number": {"F": ["B", 1]},
    "after a number": {"F": [1, "B"]},
    "string": {"F": ["abc", "B"]},
    "empty": {"F": ["", "B"]},
    "before an empty": {"F": ["B", ""]},
    "wildcard": {"F": ["*", "B"]},
    "cased": [{"F|cased": "Abc"}, {"F": "B"}],
    "line break": {"F": ["a\nb", "B"]},
    "placeholder": [{"F|expand": "%foo%"}, {"F": "B"}],
    "cased line break": [{"F|cased": "a\nb"}, {"F": "B"}],
}


def _with_number(section: object, number: float) -> object:
    if isinstance(section, list):
        return [_with_number(item, number) for item in section]
    if isinstance(section, dict):
        return {key: _with_number(value, number) for key, value in section.items()}
    return number if section == "B" else section


def _error(detection: dict, condition: str, output_format: str) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(detection, condition, output_format)
    return str(error.value)


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel", "sel and other", "not sel or other"])
@pytest.mark.parametrize("field", [FIELD, "metadata.product_event_type", "hostname", "process_id", "hash"])
@pytest.mark.parametrize("number", BAD_NUMBERS)
def test_a_number_rejected_alone_is_rejected_in_a_list_with_the_same_error(
    number: str, field: str, condition: str, output_format: str
):
    value, message = BAD_NUMBERS[number]
    assert _error({"sel": {field: value}, "other": OTHER}, condition, output_format) == message(field)
    for name, section in LISTS_WITH_A_BAD_NUMBER.items():
        detection = {"sel": _with_number(_named(section, field), value), "other": OTHER}
        assert _error(detection, condition, output_format) == message(field), name


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel", "sel and other", "not sel or other"])
@pytest.mark.parametrize("field", [FIELD, "metadata.product_event_type", "hostname", "process_id", "hash"])
@pytest.mark.parametrize("number", BAD_NUMBERS)
def test_a_bad_number_in_a_list_with_a_timestamp_part(number: str, field: str, condition: str, output_format: str):
    # Before pySigma 2.6.0, the list is one that could be written as a value list, so its numbers are checked first and
    # the number's error is given in either order. Since 2.6.0, pySigma has a list with a timestamp part written value
    # by value, so the first value that can't be written gives the error.
    value, message = BAD_NUMBERS[number]
    part, bad = {field + "|hour": 1}, {field: value}
    timestamp = "The SecOps backend doesn't support the timestamp modifier |hour"
    part_first = timestamp if PYSIGMA_2_6_OR_NEWER else message(field)
    assert _error({"sel": [part, bad], "other": OTHER}, condition, output_format) == part_first
    assert _error({"sel": [bad, part], "other": OTHER}, condition, output_format) == message(field)


def test_the_error_for_a_number_has_the_numbers_own_location():
    # pySigma fills in the rule's file for an error without a location, so the condition is built by hand here.
    good, bad = (ConditionFieldEqualsValueExpression(FIELD, SigmaNumber(number)) for number in (1, 0.0000001))
    good.source, bad.source = SigmaRuleLocation(Path("good.yml")), SigmaRuleLocation(Path("bad.yml"))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend().convert_condition(ConditionOR([good, bad]), ConversionState())
    assert error.value.source == SigmaRuleLocation(Path("bad.yml"))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend().convert_condition(bad, ConversionState())
    assert error.value.source == SigmaRuleLocation(Path("bad.yml"))


def test_a_list_with_a_value_that_isnt_a_string_or_a_number_is_written_value_by_value():
    detection = {"sel": {ALIAS: ["a", "b", None]}}
    assert _convert(detection, "sel", "default") == (
        '(namespace = "a" nocase OR namespace = "b" nocase OR '
        '(principal.namespace = "" AND src.namespace = "" AND target.namespace = ""))'
    )
    # The numbers of such a list are checked when they are written, so an earlier value's error comes first.
    line_break = (
        "Value 'a\\nb' contains the line break character U+000A, which the SecOps backend can't write into a query"
    )
    assert _error({"sel": {"hostname": [None, "a\nb", 0.0000001]}}, "sel", "default") == line_break
    assert _error({"sel": {"hostname": [None, 0.0000001, "a\nb"]}}, "sel", "default") == _exponent("hostname")


def test_an_alias_keeps_the_event_variable_it_has():
    # Without a pipeline a rule can name its own event variable, and each member gets that one, not $event1.
    [query] = SecOpsBackend().convert(_collection({"sel": {f"$e2.{ALIAS}": ["a", "b"]}}, "sel"))
    assert query == (
        "($e2.principal.namespace = /^a$|^b$/ nocase OR $e2.src.namespace = /^a$|^b$/ nocase "
        "OR $e2.target.namespace = /^a$|^b$/ nocase)"
    )


@FORMATS
def test_only_numbers_whose_digits_are_wrong_are_rejected_in_a_list(output_format: str):
    # The same digits quoted, a plain fraction and a whole number that fits are written as they are.
    patterns = [r"^0\.0000001$", "^9007199254740993$", r"^1\.5$", "^4624$"]
    texts = _as_list(_targets(FIELD, output_format), [(pattern, "", False) for pattern in patterns])
    section = {FIELD: ["0.0000001", "9007199254740993", 1.5, 4624]}
    _check_under_every_condition(section, texts, output_format)


@FORMATS
def test_a_list_of_numbers_on_a_field_the_schema_does_not_have_is_not_checked(output_format: str):
    # Without the SecOps pipeline the backend can't tell what the field holds, so no number is checked.
    field = "SomeField"
    texts = _as_list(_targets(field, output_format), [("^1e-07$", "", False), ("^5$", "", False)])
    _check_under_every_condition({field: [0.0000001, 5]}, texts, output_format, pipeline=False)


PLACEHOLDER_ERROR = "Attempt to convert unhandled placeholder 'foo' into query."


@FORMATS
@FIELDS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("values", [["%foo%", "abc"], ["abc", "%foo%"], ["", "%foo%"], ["%foo%", "%foo%", "*"]])
def test_an_unreplaced_placeholder_in_a_list_gets_pysigmas_error(
    values: list[str], condition: str, field: str, output_format: str
):
    with pytest.raises(SigmaPlaceholderError) as error:
        _convert({"sel": {f"{field}|expand": values}}, condition, output_format)
    assert str(error.value) == PLACEHOLDER_ERROR
