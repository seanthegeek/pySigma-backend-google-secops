"""Integrity level names and SIDs on `integrity_level_rid` fields become the RID numbers UDM stores (#92).

Sigma rules write `IntegrityLevel: High` or `S-1-16-12288`, and the field is a number (uint64), which the backend
writes only as a number (#96). `ConvertIntegrityLevelTransformation` looks each string up in `integrity_level_rids`.
Every expected query below is compared whole, in both output formats, with and without the metadata prefix.
"""

import re

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.mappings import integrity_level_rids
from sigma.pipelines.secops.transformations import ConvertIntegrityLevelTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaNumber, SigmaString, SigmaType
from tests.query_oracle import Event, disagreements, query_line

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
PREPEND = pytest.mark.parametrize("prepend_metadata", [True, False])
CONDITIONS = ["sel", "not sel", "other and sel", "other or not sel"]

RULE = """
title: t
status: test
logsource:
    category: {category}
    product: windows
detection:
    sel:
        {sel}
    other:
        User: alice
    condition: {condition}
"""

FIELD = "target.process.integrity_level_rid"
USER = 'target.user.userid = "alice" nocase'


def _rule(sel: str, condition: str = "sel", category: str = "process_creation") -> str:
    return RULE.format(sel=sel, condition=condition, category=category)


def _convert(
    sel: str,
    condition: str = "sel",
    output_format: str = "default",
    prepend_metadata: bool = True,
    category: str = "process_creation",
) -> str:
    rule = SigmaCollection.from_yaml(_rule(sel, condition, category))
    queries = SecOpsBackend(secops_udm_pipeline(prepend_metadata)).convert(rule, output_format)
    assert len(queries) == 1
    return queries[0]


def _expected(query: str, output_format: str, prepend_metadata: bool = True) -> str:
    if output_format == "default":
        return f'metadata.event_type = "PROCESS_LAUNCH" AND {query_line(query)}' if prepend_metadata else query
    query = query_line(re.sub(r"\b((?:target|principal)\.\w+(?:\.\w+)*)", r"$event1.\1", query))
    lines = f'    $event1.metadata.event_type = "PROCESS_LAUNCH"\n    {query}' if prepend_metadata else f"    {query}"
    return (
        f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
        f"  events:\n{lines}\n\n  condition:\n    $event1\n}}"
    )


def _under(condition: str, positive: str, negated: str) -> str:
    return {
        "sel": positive,
        "not sel": negated,
        "other and sel": f"{USER} AND {positive}",
        "other or not sel": f"{USER} OR ({negated})",
    }[condition]


def _is(number: str, field: str = FIELD) -> tuple[str, str]:
    return f"{field} = {number}", f"{field} != {number}"


NAMES = {"Untrusted": 0, "Low": 4096, "Medium": 8192, "High": 12288, "System": 16384, "Protected": 20480}
SIDS = {
    "S-1-16-0": 0,
    "S-1-16-4096": 4096,
    "S-1-16-8192": 8192,
    "S-1-16-8448": 8448,
    "S-1-16-12288": 12288,
    "S-1-16-16384": 16384,
    "S-1-16-20480": 20480,
}


def test_table_has_exactly_the_documented_rows() -> None:
    assert dict(integrity_level_rids) == {key.lower(): number for key, number in (NAMES | SIDS).items()}


def test_table_cannot_be_changed() -> None:
    with pytest.raises(TypeError):
        integrity_level_rids["x"] = 1  # pyright: ignore[reportIndexIssue]


@FORMATS
@pytest.mark.parametrize("text", [*NAMES, *SIDS, "hIgH", "HIGH", "s-1-16-12288", "UNTRUSTED"])
def test_every_name_and_sid_becomes_its_number(text: str, output_format: str) -> None:
    number = {k.lower(): v for k, v in (NAMES | SIDS).items()}[text.lower()]
    assert _convert(f"IntegrityLevel: '{text}'", "sel", output_format) == _expected(
        f"{FIELD} = {number}", output_format
    )


@FORMATS
@PREPEND
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize(
    ("sel", "positive", "negated"),
    [
        ("IntegrityLevel: High", *_is("12288")),
        ("IntegrityLevel: hIgH", *_is("12288")),
        ("IntegrityLevel: S-1-16-12288", *_is("12288")),
        ("IntegrityLevel: Untrusted", *_is("0")),
        ("IntegrityLevel: S-1-16-0", *_is("0")),
        (
            "IntegrityLevel: [System, High, S-1-16-16384]",
            f"({FIELD} = 16384 OR {FIELD} = 12288)",
            f"{FIELD} != 16384 AND {FIELD} != 12288",
        ),
        (
            "IntegrityLevel: [Untrusted, Low]",
            f"({FIELD} = 0 OR {FIELD} = 4096)",
            f"{FIELD} != 0 AND {FIELD} != 4096",
        ),
        # The same level by name and by SID is written once, in the order first seen.
        ("IntegrityLevel: [High, S-1-16-12288]", *_is("12288")),
        (
            "IntegrityLevel: [S-1-16-16384, High, System, S-1-16-12288, Medium]",
            f"({FIELD} = 16384 OR {FIELD} = 12288 OR {FIELD} = 8192)",
            f"{FIELD} != 16384 AND {FIELD} != 12288 AND {FIELD} != 8192",
        ),
        ("IntegrityLevel|all: [High, S-1-16-12288]", *_is("12288")),
        # A number or a string of digits for the same level is merged with the name too, whichever comes first.
        ("IntegrityLevel: [High, 12288]", *_is("12288")),
        ("IntegrityLevel: [High, '12288']", *_is("12288")),
        ("IntegrityLevel: [12288, High]", *_is("12288")),
        ("IntegrityLevel: ['12288', High]", *_is("12288")),
        ("IntegrityLevel: [12288, S-1-16-12288]", *_is("12288")),
        ("IntegrityLevel: [12288, '12288', 12288]", *_is("12288")),
        (
            "IntegrityLevel: [High, 12288, System, '16384', 8192]",
            f"({FIELD} = 12288 OR {FIELD} = 16384 OR {FIELD} = 8192)",
            f"{FIELD} != 12288 AND {FIELD} != 16384 AND {FIELD} != 8192",
        ),
        ("IntegrityLevel|all: [High, 12288]", *_is("12288")),
        ("IntegrityLevel|all: ['12288', S-1-16-12288]", *_is("12288")),
        (
            "IntegrityLevel|all: [High, System]",
            f"{FIELD} = 12288 AND {FIELD} = 16384",
            f"({FIELD} != 12288) OR ({FIELD} != 16384)",
        ),
    ],
)
def test_conversion(
    sel: str, positive: str, negated: str, condition: str, output_format: str, prepend_metadata: bool
) -> None:
    assert _convert(sel, condition, output_format, prepend_metadata) == _expected(
        _under(condition, positive, negated), output_format, prepend_metadata
    )


@FORMATS
@PREPEND
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize(
    ("sel", "positive", "negated"),
    [
        ("IntegrityLevel: 12288", *_is("12288")),
        ("IntegrityLevel: '12288'", *_is("12288")),
        ("IntegrityLevel: '0'", *_is("0")),
        ("IntegrityLevel: 0", *_is("0")),
        ("IntegrityLevel: null", *_is("0")),
        ("IntegrityLevel: ''", *_is("0")),
        # An empty string has no case to keep, so the cased modifier doesn't reject it.
        ("IntegrityLevel|cased: ''", *_is("0")),
        ("IntegrityLevel|exists: true", f"{FIELD} != 0", f"{FIELD} = 0"),
        ("IntegrityLevel|exists: false", *_is("0")),
        # "*" alone means that the field is set (#187).
        ("IntegrityLevel: '*'", f"{FIELD} != 0", f"{FIELD} = 0"),
        ("IntegrityLevel|cased: '*'", f"{FIELD} != 0", f"{FIELD} = 0"),
        (
            "IntegrityLevel: [High, '*']",
            f"({FIELD} = 12288 OR {FIELD} != 0)",
            f"{FIELD} != 12288 AND {FIELD} = 0",
        ),
        ("IntegrityLevel|gte: 12288", f"{FIELD} >= 12288", f"{FIELD} < 12288"),
        # Two different numbers are both kept.
        (
            "IntegrityLevel: [12288, 8192]",
            f"({FIELD} = 12288 OR {FIELD} = 8192)",
            f"{FIELD} != 12288 AND {FIELD} != 8192",
        ),
    ],
)
def test_other_values_are_left_for_the_number_writer(
    sel: str, positive: str, negated: str, condition: str, output_format: str, prepend_metadata: bool
) -> None:
    assert _convert(sel, condition, output_format, prepend_metadata) == _expected(
        _under(condition, positive, negated), output_format, prepend_metadata
    )


def _inexact(text: str) -> str:
    return (
        f"Value {text!r} can't be used on the numeric field {FIELD!r} (uint64): the number is too large for pySigma to "
        "hold as a whole number, so it was read as an inexact floating-point number; quote it in the rule so its exact "
        "digits are used"
    )


def _inexact_comparison(text: str) -> str:
    return (
        f"The comparison |lt: {text} can't be used on the numeric field {FIELD!r} (uint64): the number is too large "
        "for pySigma to hold as a whole number, so it was read as an inexact floating-point number, and a comparison "
        "accepts only an unquoted number, so the rule can't be converted with this threshold"
    )


def _too_large(text: str) -> str:
    return (
        f"Value {text!r} can't be used on the numeric field {FIELD!r} (uint64): it is larger than "
        "18446744073709551615, the largest value the field's type can hold"
    )


# A number that pySigma read inexactly (as a float) is never merged with the whole number it rounds to: merging would
# drop a value the backend rejects, and the outcome would depend on the order.
NOT_MERGED = {
    "above 2^53": ("IntegrityLevel: [9007199254740992, 9007199254740993]", _inexact("9007199254740992.0")),
    "above 2^53, reversed": ("IntegrityLevel: [9007199254740993, 9007199254740992]", _inexact("9007199254740992.0")),
    "above 2^53, all": ("IntegrityLevel|all: [9007199254740992, 9007199254740993]", _inexact("9007199254740992.0")),
    "above 2^63": ("IntegrityLevel: [10000000000000000000, 10000000000000000001]", _inexact("1e+19")),
    "comparison above 2^53": ("IntegrityLevel|lt: 9007199254740993", _inexact_comparison("9007199254740992.0")),
    "21 digits": (
        "IntegrityLevel: ['123456789012345678901', '123456789012345678901']",
        _too_large("123456789012345678901"),
    ),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", NOT_MERGED)
def test_an_inexact_or_too_large_number_is_not_merged(row: str, condition: str, output_format: str) -> None:
    sel, message = NOT_MERGED[row]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(sel, condition, output_format)
    assert str(error.value) == message


@FORMATS
@pytest.mark.parametrize(
    ("sel", "number"),
    [
        # pySigma keeps 12288.0 as the int 12288, so it is the same number as High.
        ("IntegrityLevel: [12288.0, High]", "12288"),
        ("IntegrityLevel: [High, 12288.0]", "12288"),
        # 20 digits is the longest string that is compared by value.
        ("IntegrityLevel: ['18446744073709551615', '18446744073709551615']", "18446744073709551615"),
    ],
)
def test_exact_whole_numbers_are_merged(sel: str, number: str, output_format: str) -> None:
    assert _convert(sel, "sel", output_format) == _expected(f"{FIELD} = {number}", output_format)


@FORMATS
@pytest.mark.parametrize(
    ("sel", "positive"),
    [
        ("principal.process.integrity_level_rid: System", "principal.process.integrity_level_rid = 16384"),
        ("target.process.integrity_level_rid: Low", f"{FIELD} = 4096"),
        (
            "target.process.parent_process.integrity_level_rid: High",
            "target.process.parent_process.integrity_level_rid = 12288",
        ),
        (
            "principal.process.parent_process.integrity_level_rid: [Medium, S-1-16-8192]",
            "principal.process.parent_process.integrity_level_rid = 8192",
        ),
    ],
)
def test_a_rule_can_name_the_udm_field(sel: str, positive: str, output_format: str) -> None:
    assert _convert(sel, "sel", output_format) == _expected(positive, output_format)


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
def test_negated_name_on_the_udm_field(condition: str, output_format: str) -> None:
    field = "principal.process.integrity_level_rid"
    expected = _under(condition, *_is("16384", field))
    assert _convert(f"{field}: System", condition, output_format) == _expected(expected, output_format)


def _message(value: str, field: str = FIELD) -> str:
    return (
        f"The value {value!r} can't be used on {field!r}: write an integrity level name (Untrusted, Low, Medium, "
        "High, System, Protected), a SID (S-1-16-0, S-1-16-4096, S-1-16-8192, S-1-16-8448, S-1-16-12288, "
        "S-1-16-16384, S-1-16-20480) or the RID as a number, without wildcards or the cased modifier"
    )


REJECTED = {
    "AppContainer": ("IntegrityLevel: AppContainer", _message("AppContainer")),
    "Medium Plus": ("IntegrityLevel: Medium Plus", _message("Medium Plus")),
    "unknown SID": ("IntegrityLevel: S-1-16-28672", _message("S-1-16-28672")),
    "SID with a leading zero": ("IntegrityLevel: S-1-16-012288", _message("S-1-16-012288")),
    "hex": ("IntegrityLevel: '0x3000'", _message("0x3000")),
    "leading space": ("IntegrityLevel: ' 12288'", _message(" 12288")),
    "leading zero": ("IntegrityLevel: '012288'", _message("012288")),
    "wildcard": ("IntegrityLevel: 'High*'", _message("High*")),
    "any text": ("IntegrityLevel: '?*'", _message("?*")),
    "single-character wildcard": ("IntegrityLevel: 'Hig?'", _message("Hig?")),
    "contains": ("IntegrityLevel|contains: High", _message("*High*")),
    "startswith": ("IntegrityLevel|startswith: High", _message("High*")),
    "endswith": ("IntegrityLevel|endswith: High", _message("*High")),
    "cased": ("IntegrityLevel|cased: High", _message("High")),
    "cased digits": ("IntegrityLevel|cased: '12288'", _message("12288")),
    "placeholder": ("IntegrityLevel|expand: '%x%'", _message("%x%")),
    # A long s (U+017F) lower-cases to itself and not to "s", so it doesn't spell System or Low.
    "non-ASCII": ("IntegrityLevel: 'Syſtem'", _message("Syſtem")),
    "one bad value in a list": ("IntegrityLevel: [High, 'Medium Plus', System]", _message("Medium Plus")),
    "on the UDM field": (
        "principal.process.integrity_level_rid: Medium Plus",
        _message("Medium Plus", "principal.process.integrity_level_rid"),
    ),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", REJECTED)
def test_other_strings_are_rejected(row: str, condition: str, output_format: str) -> None:
    sel, message = REJECTED[row]
    with pytest.raises(SigmaTransformationError) as error:
        _convert(sel, condition, output_format)
    assert str(error.value) == message


def test_rejection_names_the_rule_file(tmp_path) -> None:
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    rule = SigmaCollection.from_yaml(_rule("IntegrityLevel: AppContainer"), source=source)
    with pytest.raises(SigmaTransformationError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule)
    assert error.value.source == source
    assert str(error.value) == _message("AppContainer") + f" in {tmp_path / 'rule.yml'}"


def _not_numeric(described: str) -> str:
    return (
        f"{described} can't be used on the numeric field {FIELD!r} (uint64): the SecOps backend writes only "
        "numbers, strings of decimal digits, comparisons with a number, null, an empty string and exists on a numeric "
        "field"
    )


# Values that aren't strings are left alone by the transformation, so the backend gives its own clean error.
BACKEND_REJECTED = {
    "re": ("IntegrityLevel|re: '^1'", _not_numeric("A SigmaRegularExpression value")),
    "cidr": ("IntegrityLevel|cidr: 10.0.0.0/8", _not_numeric("A SigmaCIDRExpression value")),
    "boolean": ("IntegrityLevel: true", _not_numeric("A SigmaBool value")),
    "field reference": ("IntegrityLevel|fieldref: User", _not_numeric("A field reference (|fieldref)")),
    # A digit string too large for the field isn't merged or turned into a number: the backend's error reaches the rule.
    "too large": (
        "IntegrityLevel: ['99999999999999999999999', High]",
        f"Value '99999999999999999999999' can't be used on the numeric field {FIELD!r} (uint64): it is larger than "
        "18446744073709551615, the largest value the field's type can hold",
    ),
    "very long digit string": (
        f"IntegrityLevel: ['{'9' * 5000}', High]",
        f"Value '{'9' * 5000}' can't be used on the numeric field {FIELD!r} (uint64): it is larger than "
        "18446744073709551615, the largest value the field's type can hold",
    ),
    # The names inside an expansion aren't converted: pySigma expands them after this step.
    "windash": (
        "IntegrityLevel|windash: High",
        f"Value 'High' can't be used on the numeric field {FIELD!r} (uint64): write a whole number from 0 to "
        "18446744073709551615 in decimal digits, without a sign, spaces or leading zeros",
    ),
}


@FORMATS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("row", BACKEND_REJECTED)
def test_other_types_get_the_backends_error(row: str, condition: str, output_format: str) -> None:
    sel, message = BACKEND_REJECTED[row]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(sel, condition, output_format)
    assert str(error.value) == message


@FORMATS
def test_only_integrity_level_fields_are_converted(output_format: str) -> None:
    # DestinationPort is a number field too, and a name there is still an error from the number writer (#96).
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert("DestinationPort: High", "sel", output_format, category="network_connection")
    assert str(error.value) == (
        "Value 'High' can't be used on the numeric field 'target.port' (int32): write a whole number from 0 to "
        "2147483647 in decimal digits, without a sign, spaces or leading zeros"
    )


def _apply_transformation(field: str, value: str) -> list[SigmaType]:
    """Run only `ConvertIntegrityLevelTransformation` on a rule whose one condition is `field: value`."""
    rule = SigmaRule.from_yaml(
        f"title: t\nlogsource:\n    category: process_creation\ndetection:\n    sel:\n        {field}: {value}\n"
        "    condition: sel\n"
    )
    ProcessingPipeline([ProcessingItem(ConvertIntegrityLevelTransformation())]).apply(rule)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    return item.value


@pytest.mark.parametrize("field", ["integrity_level_rid", "principal.process.integrity_level_rid"])
def test_a_field_whose_last_part_is_the_name_is_converted(field: str) -> None:
    assert _apply_transformation(field, "High") == [SigmaNumber(12288)]


@pytest.mark.parametrize(
    "field",
    ["principal.process.not_integrity_level_rid", "not_integrity_level_rid", "integrity_level_rid.other"],
)
def test_a_field_that_only_ends_like_it_is_not_converted(field: str) -> None:
    # The last dot-separated part must be the whole name: an `endswith` check would convert the first two.
    value = _apply_transformation(field, "High")
    assert value == [SigmaString("High")]
    assert type(value[0]) is SigmaString


@FORMATS
def test_converting_a_fresh_copy_of_the_rule_again_gives_the_same_output(output_format: str) -> None:
    sel = "IntegrityLevel: [High, S-1-16-12288, System]"
    first = _convert(sel, "not sel", output_format)
    second = _convert(sel, "not sel", output_format)
    assert first == second == _expected(f"{FIELD} != 12288 AND {FIELD} != 16384", output_format)


def test_nothing_is_kept_in_the_rules_custom_attributes() -> None:
    collection = SigmaCollection.from_yaml(_rule("IntegrityLevel: High"))
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    before = set(rule.custom_attributes)
    SecOpsBackend(secops_udm_pipeline()).convert(collection)
    # Only `event_types`, which the event source step sets for a rule that has event types.
    assert set(rule.custom_attributes) - before == {"event_types"}


def test_yara_l_rule_in_full() -> None:
    assert _convert("IntegrityLevel: [System, High, S-1-16-16384]", "other or not sel", "yara_l") == (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    ($event1.target.user.userid = "alice" nocase OR '
        "($event1.target.process.integrity_level_rid != 16384 AND $event1.target.process.integrity_level_rid != 12288))"
        "\n\n  condition:\n    $event1\n}"
    )


# Sample events for the query oracle: one per level the tests use, with both users. The oracle's own sample table
# (SAMPLES in tests/query_oracle.py) is a product of every field's values, so adding a field there would multiply
# every other test's events; these events are built here instead.
LEVELS = [0, 4096, 8192, 12288, 16384]
EVENTS: list[Event] = [
    {"metadata.event_type": "PROCESS_LAUNCH", FIELD: level, "target.user.userid": user}
    for level in LEVELS
    for user in ("alice", "bob")
]


@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize(
    "sel",
    [
        "IntegrityLevel: High",
        "IntegrityLevel: Untrusted",
        "IntegrityLevel: [System, High, S-1-16-16384]",
        "IntegrityLevel: [High, S-1-16-12288]",
        "IntegrityLevel: [High, 12288, System]",
        "IntegrityLevel: [Low, S-1-16-4096, Medium]",
        "IntegrityLevel|all: [High, S-1-16-12288]",
        "IntegrityLevel: '12288'",
    ],
)
def test_query_matches_what_the_rule_means_on_sample_events(sel: str, condition: str) -> None:
    # The Sigma side is evaluated on the converted rule, so it holds the numbers the backend was given. That a name
    # becomes the right number is pinned by the tables above.
    collection = SigmaCollection.from_yaml(_rule(sel, condition))
    query = SecOpsBackend(secops_udm_pipeline()).convert(collection)[0]
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    tree = rule.detection.parsed_condition[0].parsed
    assert list(disagreements(tree, query, EVENTS)) == []


def _processed_rule(sel: str) -> SigmaRule:
    """A rule with `sel` as its selection, after the whole SecOps pipeline has been applied to it."""
    rule = SigmaRule.from_yaml(_rule(sel))
    secops_udm_pipeline().apply(rule)
    return rule


@pytest.mark.parametrize(
    ("sel", "expected"),
    [
        ("IntegrityLevel: High", 12288),
        ("IntegrityLevel: [System, High, S-1-16-16384]", [16384, 12288]),
        ("IntegrityLevel: [12288, 12288]", 12288),
        ("IntegrityLevel|expand: High", 12288),
        ("IntegrityLevel|expand: [High, System]", [12288, 16384]),
    ],
)
def test_a_converted_rule_can_still_be_saved_and_reloaded(sel: str, expected: int | list[int]) -> None:
    # pySigma turns off `to_dict()` for a detection item a transformation returns as a replacement, and reads
    # `original_value` when it writes one, so both have to be kept right for the converted rule to be saved.
    rule = _processed_rule(sel)
    saved = rule.to_dict()["detection"]["sel"]
    assert saved == {FIELD: expected}
    reloaded = SigmaRule.from_dict(rule.to_dict())
    item = reloaded.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    numbers = expected if isinstance(expected, list) else [expected]
    assert item.field == FIELD
    assert item.value == [SigmaNumber(number) for number in numbers]


@pytest.mark.parametrize(
    ("sel", "key", "expected"),
    [
        ("IntegrityLevel|all: [High, System]", f"{FIELD}|all", [12288, 16384]),
        ("IntegrityLevel|neq: High", f"{FIELD}|neq", 12288),
    ],
)
def test_all_and_neq_are_kept_when_a_converted_rule_is_saved(sel: str, key: str, expected: int | list[int]) -> None:
    rule = _processed_rule(sel)
    assert rule.to_dict()["detection"]["sel"] == {key: expected}
    SigmaRule.from_dict(rule.to_dict())


def test_expand_is_dropped_from_a_converted_item() -> None:
    # `expand` without a placeholder changes nothing, and pySigma rejects it on a number when a saved rule is read.
    rule = _processed_rule("IntegrityLevel|expand: High")
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    assert item.modifiers == []
    assert _convert("IntegrityLevel|expand: High") == _convert("IntegrityLevel: High")
