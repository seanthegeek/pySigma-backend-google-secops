"""`AccessMask` is `principal.process.access_mask`, and hexadecimal text becomes its number (#100).

A rule writes `AccessMask: '0x10000'`, and the field is a number (uint64), which the backend writes only as a number.
`ConvertAccessMaskTransformation` reads `0x` text on any field whose name ends in `access_mask`. Every expected query
below is compared whole, in both output formats.

Guards that pass without the change too: `test_a_field_that_only_ends_like_it_is_not_converted` (with the
transformation's own stand-in) and the integrity level and DNS record type rows of `test_the_other_name_tables`.
"""

import re
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.transformations import ConvertAccessMaskTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString, SigmaType
from tests.query_oracle import query_line

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

RULE = """
title: t
status: test
logsource:
    product: windows
    service: security
detection:
    sel:
        {sel}
    other:
        User: alice
    condition: {condition}
"""

FIELD = "principal.process.access_mask"
USER = 'user = "alice" nocase'
MAX = "18446744073709551615"


def _convert(sel: str, condition: str = "sel", output_format: str = "default") -> str:
    collection = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    return SecOpsBackend(secops_udm_pipeline(prepend_metadata=False)).convert(collection, output_format)[0]


def _expected(query: str, output_format: str) -> str:
    if output_format == "default":
        return query
    return _yara_l(query_line(re.sub(r"\b((?:target|principal)\.\w+(?:\.\w+)*)", r"$event1.\1", query)))


def _is(number: str, field: str = FIELD) -> str:
    return f"{field} = {number}"


@FORMATS
@pytest.mark.parametrize(
    ("sel", "query"),
    [
        ("AccessMask: 65536", _is("65536")),
        ("AccessMask: 0x10000", _is("65536")),
        ("AccessMask: '65536'", _is("65536")),
        ("AccessMask: '0x10000'", _is("65536")),
        ("AccessMask: '0X010000'", _is("65536")),
        ("AccessMask: '0xaBcD'", _is("43981")),
        ("AccessMask: '0x0000000000000000000000000000000001'", _is("1")),
        # 0 also matches events that have no mask, as on every numeric field.
        ("AccessMask: '0x0'", _is("0")),
        ("AccessMask: '0x000'", _is("0")),
        # Above 2^53 a number pySigma can't hold exactly is written from its digits.
        ("AccessMask: '0x20000000000001'", _is("9007199254740993")),
        ("AccessMask: '0xffffffffffffffff'", _is(MAX)),
        ("AccessMask: '0x0FFFFFFFFFFFFFFFF'", _is(MAX)),
        ("AccessMask: ['0x2', 2, '0x6']", f"({FIELD} = 2 OR {FIELD} = 6)"),
        ("AccessMask: ['0x6', 6, '6', '0X06']", _is("6")),
        ("AccessMask: ['0xffffffffffffffff', '18446744073709551615']", _is(MAX)),
        ("AccessMask|all: ['0x2', '0x6']", f"{FIELD} = 2 AND {FIELD} = 6"),
        ("AccessMask|all: ['0x6', 6]", _is("6")),
        ("AccessMask|neq: '0x10'", f"{FIELD} != 16"),
        ("AccessMask|expand: '0x10'", _is("16")),
        ("AccessMask: null", _is("0")),
        ("AccessMask: ''", _is("0")),
        ("AccessMask: '*'", f"{FIELD} != 0"),
        ("AccessMask|exists: true", f"{FIELD} != 0"),
        ("AccessMask|exists: false", _is("0")),
        ("AccessMask|gte: 16", f"{FIELD} >= 16"),
        ("AccessMask|lt: 0x10", f"({FIELD} < 16 AND {FIELD} != 0)"),
        ("principal.process.access_mask: '0x6'", _is("6")),
        ("target.process.access_mask: '0x6'", _is("6", "target.process.access_mask")),
    ],
)
def test_conversion(sel: str, query: str, output_format: str) -> None:
    assert _convert(sel, "sel", output_format) == _expected(query, output_format)


# `user` is a grouped alias, which a rule writes as its member fields.
ANY_USER = " OR ".join(
    f'{quantifier}$event1.{member} = "alice" nocase'
    for quantifier, member in [
        ("any ", "about.user.userid"),
        ("", "observer.user.userid"),
        ("", "principal.user.user_display_name"),
        ("", "principal.user.userid"),
        ("", "principal.user.windows_sid"),
        ("", "src.user.userid"),
        ("", "target.user.user_display_name"),
        ("", "target.user.userid"),
        ("", "target.user.windows_sid"),
    ]
)


def _yara_l(line: str) -> str:
    return (
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
        f"  events:\n    {line}\n\n  condition:\n    $event1\n}}"
    )


@pytest.mark.parametrize(
    ("sel", "condition", "default", "yara_l"),
    [
        ("AccessMask: '0x10'", "not sel", f"{FIELD} != 16", f"$event1.{FIELD} != 16"),
        (
            "AccessMask: ['0x2', '0x6']",
            "not sel",
            f"{FIELD} != 2 AND {FIELD} != 6",
            f"$event1.{FIELD} != 2 AND $event1.{FIELD} != 6",
        ),
        ("AccessMask|neq: '0x10'", "not sel", f"{FIELD} = 16", f"$event1.{FIELD} = 16"),
        ("AccessMask: '0x10'", "other and sel", f"{USER} AND {FIELD} = 16", f"({ANY_USER}) AND $event1.{FIELD} = 16"),
        (
            "AccessMask: ['0x2', '0x6']",
            "other and sel",
            f"{USER} AND ({FIELD} = 2 OR {FIELD} = 6)",
            f"({ANY_USER}) AND ($event1.{FIELD} = 2 OR $event1.{FIELD} = 6)",
        ),
    ],
)
def test_conversion_inside_a_condition(sel: str, condition: str, default: str, yara_l: str) -> None:
    assert _convert(sel, condition) == default
    assert _convert(sel, condition, "yara_l") == _yara_l(yara_l)


def _text_error(value: str, field: str = FIELD) -> str:
    return (
        f"The value {value} can't be used on {field!r}: write a whole access mask as a number or in hexadecimal, such "
        "as 0x10000, without wildcards or the cased modifier"
    )


def _too_large(value: str, field: str = FIELD) -> str:
    return (
        f"The value {value} can't be used on {field!r}: it is larger than {MAX}, the largest value the field can hold"
    )


LONG_HEX = "0x1" + "0" * 5000
REJECTED = {
    "no digits": ("AccessMask: '0x'", _text_error("'0x'")),
    "not hex digits": ("AccessMask: '0xZZ'", _text_error("'0xZZ'")),
    "no zero": ("AccessMask: 'x10'", _text_error("'x10'")),
    "no prefix": ("AccessMask: '1A'", _text_error("'1A'")),
    "sign": ("AccessMask: '-0x10'", _text_error("'-0x10'")),
    "plus": ("AccessMask: '+0x10'", _text_error("'+0x10'")),
    "leading space": ("AccessMask: ' 0x10'", _text_error("' 0x10'")),
    "trailing space": ("AccessMask: '0x10 '", _text_error("'0x10 '")),
    "trailing newline": ('AccessMask: "0x10\\n"', _text_error("'0x10\\n'")),
    "underscore": ("AccessMask: '0x1_0'", _text_error("'0x1_0'")),
    "leading zero": ("AccessMask: '010'", _text_error("'010'")),
    "full-width digit": ("AccessMask: '0x１'", _text_error("'0x１'")),
    "Arabic-Indic digit": ("AccessMask: '0x١'", _text_error("'0x١'")),
    "words": ("AccessMask: 'READ_CONTROL'", _text_error("'READ_CONTROL'")),
    "codes": ("AccessMask: '%%1538'", _text_error("'%%1538'")),
    "cased": ("AccessMask|cased: '0x10'", _text_error("'0x10'")),
    "cased digits": ("AccessMask|cased: '16'", _text_error("'16'")),
    "contains": ("AccessMask|contains: '0x40'", _text_error("'*0x40*'")),
    "startswith": ("AccessMask|startswith: '0x4'", _text_error("'0x4*'")),
    "endswith": ("AccessMask|endswith: '1?'", _text_error("'*1?'")),
    "placeholder": ("AccessMask|expand: '%x%'", _text_error("'%x%'")),
    "one bad value in a list": ("AccessMask: ['0x2', '0xG']", _text_error("'0xG'")),
    "on the UDM field": (
        "target.process.access_mask: '0xG'",
        _text_error("'0xG'", "target.process.access_mask"),
    ),
    "64 characters are shown in full": (f"AccessMask: '{'z' * 64}'", _text_error(repr("z" * 64))),
    "a long text is cut": (f"AccessMask: '{'z' * 5000}'", _text_error(repr("z" * 64) + "...")),
    "one above the largest": ("AccessMask: '0x10000000000000000'", _too_large("'0x10000000000000000'")),
    "one above, with leading zeros": ("AccessMask: '0x0010000000000000000'", _too_large("'0x0010000000000000000'")),
    "too large for Python to write in decimal": (
        f"AccessMask: '{LONG_HEX}'",
        _too_large(repr(LONG_HEX[:64]) + "..."),
    ),
}


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("row", REJECTED)
def test_other_strings_are_rejected(row: str, condition: str, output_format: str) -> None:
    sel, message = REJECTED[row]
    with pytest.raises(SigmaTransformationError) as error:
        _convert(sel, condition, output_format)
    assert str(error.value) == message


def test_rejection_names_the_rule_file(tmp_path: Path) -> None:
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    rule = SigmaCollection.from_yaml(RULE.format(sel="AccessMask: '0xG'", condition="sel"), source=source)
    with pytest.raises(SigmaTransformationError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule)
    assert error.value.source == source
    assert str(error.value) == _text_error("'0xG'") + f" in {tmp_path / 'rule.yml'}"


@FORMATS
def test_an_expansion_is_left_to_the_backend(output_format: str) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert("AccessMask|windash: '0x10'", "sel", output_format)
    assert str(error.value) == (
        f"Value '0x10' can't be used on the numeric field {FIELD!r} (uint64): write a whole number from 0 to {MAX} in "
        "decimal digits, without a sign, spaces or leading zeros"
    )


def _apply(field: str, value: str) -> list[SigmaType]:
    """Run only `ConvertAccessMaskTransformation` on a rule whose one condition is `field: value`."""
    rule = SigmaRule.from_yaml(
        f"title: t\nlogsource:\n    product: windows\ndetection:\n    sel:\n        {field}: {value}\n"
        "    condition: sel\n"
    )
    ProcessingPipeline([ProcessingItem(ConvertAccessMaskTransformation())]).apply(rule)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    return item.value


@pytest.mark.parametrize(
    "field",
    ["principal.process.not_access_mask", "not_access_mask", "access_mask.other"],
)
def test_a_field_that_only_ends_like_it_is_not_converted(field: str) -> None:
    value = _apply(field, "'0x10'")
    assert value == [SigmaString("0x10")]
    assert type(value[0]) is SigmaString


@FORMATS
@pytest.mark.parametrize(
    ("sel", "saved"),
    [
        ("AccessMask: '0x10000'", {FIELD: 65536}),
        ("AccessMask: ['0x2', 2, '0x6']", {FIELD: [2, 6]}),
        ("AccessMask|all: ['0x2', '0x6']", {f"{FIELD}|all": [2, 6]}),
        ("AccessMask|neq: '0x10'", {f"{FIELD}|neq": 16}),
        ("AccessMask|expand: '0x10'", {FIELD: 16}),
        # A number pySigma can't hold exactly is saved as its digits, so reading the saved rule keeps them.
        ("AccessMask: '0xffffffffffffffff'", {FIELD: MAX}),
        ("AccessMask: ['0x10', '0x20000000000001']", {FIELD: [16, "9007199254740993"]}),
    ],
)
def test_a_converted_rule_can_be_saved_and_converted_again(
    sel: str, saved: dict[str, object], output_format: str
) -> None:
    rule = SigmaRule.from_yaml(RULE.format(sel=sel, condition="sel"))
    first = SecOpsBackend(secops_udm_pipeline()).convert_rule(rule)
    assert rule.to_dict()["detection"]["sel"] == saved
    reloaded = SigmaRule.from_dict(rule.to_dict())
    again = SecOpsBackend(secops_udm_pipeline()).convert_rule(reloaded)
    assert again == first
    fresh = SigmaRule.from_yaml(RULE.format(sel=sel, condition="sel"))
    expected = SecOpsBackend(secops_udm_pipeline()).convert_rule(fresh, output_format)
    reloaded = SigmaRule.from_dict(rule.to_dict())
    assert SecOpsBackend(secops_udm_pipeline()).convert_rule(reloaded, output_format) == expected


@pytest.mark.parametrize(
    ("sel", "category", "default", "yara_l"),
    [
        (
            "IntegrityLevel: [High, S-1-16-12288]",
            "process_creation",
            "target.process.integrity_level_rid = 12288",
            "$event1.target.process.integrity_level_rid = 12288",
        ),
        (
            "record_type: [txt, 16]",
            "dns",
            "network.dns.questions.type = 16",
            "any $event1.network.dns.questions.type = 16",
        ),
    ],
)
def test_the_other_name_tables(sel: str, category: str, default: str, yara_l: str) -> None:
    rule = f"title: t\nstatus: test\nlogsource:\n    category: {category}\ndetection:\n    sel:\n        {sel}\n"
    rule += "    condition: sel\n"
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=False))
    assert backend.convert(SigmaCollection.from_yaml(rule)) == [default]
    assert backend.convert(SigmaCollection.from_yaml(rule), "yara_l") == [_yara_l(yara_l)]


def test_the_page_table_matches_the_backend() -> None:
    page = (Path(__file__).resolve().parent.parent / "docs" / "field-values.md").read_text(encoding="utf-8")
    section = page.split("\n## AccessMask\n")[1].split("\n## ")[0]
    rows = re.findall(r"^\| `(AccessMask.*?)` \| `(.*?)` \|$", section, re.MULTILINE)
    assert len(rows) == 4
    for sel, query in rows:
        assert _convert(sel.replace("\\|", "|")) == query, sel
