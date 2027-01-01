"""A string value with an empty text part converts as the same value without it (#164, #165).

pySigma's SigmaString.map_str_parts keeps a text part whose new text is "", so a pipeline step that removes "Q" turns
'Q' into the parts [""] and 'Q*MD5=<hex>' into "", *, "MD5=<hex>". DropEmptyTextTransformation removes those parts at
the start of secops_udm_pipeline() and at the start of each output format's pipeline, so a step an operator puts in
their own pipeline before secops_udm is covered, and so is one they put after it, except for the values secops_udm
converts itself (integrity levels, hash prefixes). A step added after the drop step in an output format pipeline isn't
covered. The tests compare whole outputs.
"""

from dataclasses import dataclass

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaPlaceholderError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.hashes import hash_algorithm, with_hash_algorithm
from sigma.pipelines.secops.transformations import DropEmptyTextTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations.base import DetectionItemTransformation, StringValueTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import Placeholder, SigmaExpansion, SigmaNumber, SigmaString, SpecialChars
from tests.pipeline_helpers import RemoveText
from tests.repeated_fields import any_value, every_value, search_text

RULE = """
title: t
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        {field}: {value}
    condition: {condition}
"""
MD5 = "d41d8cd98f00b204e9800998ecf8427e"
EVENT_TYPE = 'metadata.event_type = "PROCESS_LAUNCH"'
YARA_L_HEAD = (
    'rule sigma_t {\n  meta:\n    rule_name = "t"\n\n  events:\n    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
)
YARA_L_TAIL = "\n\n  condition:\n    $event1\n}"


def _convert(field: str, value: str, condition: str, output_format: str, step: str) -> str:
    """Converts the rule with an operator step that removes "Q" before secops_udm, after it or not at all."""
    operator = ProcessingPipeline([ProcessingItem(RemoveText("Q"))])
    pipeline = {
        "before": operator + secops_udm_pipeline(),
        "after": secops_udm_pipeline() + operator,
        "none": secops_udm_pipeline(),
    }[step]
    rule = RULE.format(field=field, value=value, condition=condition)
    [query] = SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule), output_format)
    return query


def _expected(text: str, output_format: str) -> str:
    return f"{EVENT_TYPE} AND {text}" if output_format == "default" else f"{YARA_L_HEAD}    {text}{YARA_L_TAIL}"


FORMATS = ("default", "yara_l")
STEPS = ("before", "after")
CONDITIONS = ("sel", "not sel")

# (field, value with Q, the same value as the rule would give it without Q)
EMPTY_VALUE_CASES = {
    "enum": ("network.ip_protocol", "'Q'", "''"),
    "enum list": ("network.ip_protocol", "['Q', TCP]", "['', TCP]"),
    "numeric": ("target.port", "'Q'", "''"),
    "numeric list": ("target.port", "['Q', 80]", "['', 80]"),
    "bool": ("network.is_proxy", "'Q'", "''"),
    "bool list": ("network.is_proxy", "['Q', true]", "['', true]"),
    "grouped alias": ("hostname", "'Q'", "''"),
    "grouped alias list": ("hostname", "['Q', abc]", "['', abc]"),
    "string": ("CommandLine", "'Q'", "''"),
}


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("case", EMPTY_VALUE_CASES)
def test_a_value_the_step_empties_converts_as_the_empty_value(case: str, step: str, condition: str, output_format: str):
    field, with_q, without_q = EMPTY_VALUE_CASES[case]
    assert _convert(field, with_q, condition, output_format, step) == _convert(
        field, without_q, condition, output_format, "none"
    )


# The whole text each empty value gives, so a pair of outputs that are wrong in the same way can't pass.
EMPTY_VALUE_TEXT = {
    # field: the text for "sel", the text for "not sel" (YARA-L puts $event1. in front of each)
    "network.ip_protocol": (
        'network.ip_protocol = "UNKNOWN_IP_PROTOCOL"',
        'network.ip_protocol != "UNKNOWN_IP_PROTOCOL"',
    ),
    "target.port": ("target.port = 0", "target.port != 0"),
    "network.is_proxy": ("network.is_proxy = false", "network.is_proxy = true"),
}


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("field", EMPTY_VALUE_TEXT)
def test_the_empty_value_gives_the_documented_text(field: str, step: str, output_format: str):
    positive, negated = EMPTY_VALUE_TEXT[field]
    prefix = "" if output_format == "default" else "$event1."
    assert _convert(field, "'Q'", "sel", output_format, step) == _expected(prefix + positive, output_format)
    assert _convert(field, "'Q'", "not sel", output_format, step) == _expected(prefix + negated, output_format)


@pytest.mark.parametrize("step", STEPS)
def test_a_grouped_alias_with_an_empty_value_is_every_member(step: str):
    members = SecOpsBackend.udm_schema["GroupedFields"]["hostname"]
    positive = every_value("(" + " AND ".join(f'$event1.{m} = "" nocase' for m in members) + ")")
    negated = any_value("(" + " OR ".join(f'$event1.{m} != "" nocase' for m in members) + ")")
    assert _convert("hostname", "'Q'", "sel", "yara_l", step) == _expected(positive, "yara_l")
    assert _convert("hostname", "'Q'", "not sel", "yara_l", step) == _expected(negated, "yara_l")
    assert _convert("hostname", "'Q'", "sel", "default", step) == _expected(search_text(positive), "default")
    assert _convert("hostname", "'Q'", "not sel", "default", step) == _expected('hostname != "" nocase', "default")


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("condition", CONDITIONS)
def test_an_empty_integrity_level_converts_as_the_empty_value(condition: str, output_format: str):
    # Only a step before secops_udm can matter: the integrity level step reads the value before a later step runs.
    assert _convert("IntegrityLevel", "'Q'", condition, output_format, "before") == _convert(
        "IntegrityLevel", "''", condition, output_format, "none"
    )
    operator = "=" if condition == "sel" else "!="
    prefix = "" if output_format == "default" else "$event1."
    assert _convert("IntegrityLevel", "'Q'", condition, output_format, "before") == _expected(
        f"{prefix}target.process.integrity_level_rid {operator} 0", output_format
    )


# Lists whose emptied value isn't the first: the field, the list, and the text for "sel" and for "not sel". {p} is
# $event1. in YARA-L and nothing in the default format.
LATER_VALUE_TEXT = {
    "enum": (
        "network.ip_protocol",
        "[TCP, 'Q']",
        '{p}network.ip_protocol = "TCP" OR {p}network.ip_protocol = "UNKNOWN_IP_PROTOCOL"',
        '{p}network.ip_protocol != "TCP" AND {p}network.ip_protocol != "UNKNOWN_IP_PROTOCOL"',
    ),
    "numeric": (
        "target.port",
        "[80, 'Q']",
        "{p}target.port = 80 OR {p}target.port = 0",
        "{p}target.port != 80 AND {p}target.port != 0",
    ),
    "bool": (
        "network.is_proxy",
        "[true, 'Q']",
        "{p}network.is_proxy = true OR {p}network.is_proxy = false",
        "{p}network.is_proxy = false AND {p}network.is_proxy = true",
    ),
    "integrity level": (
        "IntegrityLevel",
        "[System, 'Q']",
        "{p}target.process.integrity_level_rid = 16384 OR {p}target.process.integrity_level_rid = 0",
        "{p}target.process.integrity_level_rid != 16384 AND {p}target.process.integrity_level_rid != 0",
    ),
}
# secops_udm converts an integrity level itself, so only a step before it can matter.
LATER_VALUE_CASES = [
    (case, step) for case in LATER_VALUE_TEXT for step in STEPS if (case, step) != ("integrity level", "after")
]


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize(("case", "step"), LATER_VALUE_CASES)
def test_an_emptied_value_after_another_value_of_a_list(case: str, step: str, condition: str, output_format: str):
    field, value, positive, negated = LATER_VALUE_TEXT[case]
    text = (positive if condition == "sel" else negated).format(p="" if output_format == "default" else "$event1.")
    if condition == "sel":
        text = f"({text})"  # an OR next to the event type
    assert _convert(field, value, condition, output_format, step) == _expected(text, output_format)


HASH_CASES = {
    "md5 after a removed prefix text": (f"'Q*MD5={MD5}'", f"'*MD5={MD5}'"),
    "imphash": (f"'IMPHASH=Q*{MD5}'", f"'IMPHASH=*{MD5}'"),
    "sha1 prefix": (f"'Q*SHA1={MD5}'", f"'*SHA1={MD5}'"),
    "a list": (f"['Q*MD5={MD5}', 'Q*{MD5}']", f"['*MD5={MD5}', '*{MD5}']"),
}


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("case", HASH_CASES)
def test_the_hash_prefix_is_removed_after_an_empty_part(case: str, condition: str, output_format: str):
    with_q, without_q = HASH_CASES[case]
    converted = _convert("Hashes", with_q, condition, output_format, "before")
    assert converted == _convert("Hashes", without_q, condition, output_format, "none")
    assert "MD5=" not in converted
    assert "SHA1=" not in converted
    assert "IMPHASH=" not in converted


def test_an_md5_value_after_an_empty_part_is_the_same_text_as_without_the_part():
    assert _convert("Hashes", f"'Q*MD5={MD5}'", "sel", "default", "before") == _expected(
        f"hash = /{MD5}$/ nocase", "default"
    )
    assert _convert("Hashes", f"'IMPHASH=Q*{MD5}'", "sel", "default", "before") == _expected(
        f"target.process.file.file_metadata.pe.import_hash = /{MD5}$/ nocase", "default"
    )


def test_an_md5_value_with_an_empty_part_after_another_value_of_a_list():
    value = f"['Q*abc', 'Q*MD5={MD5}']"
    assert _convert("Hashes", value, "sel", "default", "before") == _expected(f"hash = /abc$|{MD5}$/ nocase", "default")
    # In YARA-L the value recorded as MD5 goes only to the md5 members, and "*abc" goes to every member.
    members = SecOpsBackend.udm_schema["GroupedFields"]["hash"]
    patterns = {member: f"/abc$|{MD5}$/" if member.endswith(".md5") else "/abc$/" for member in members}
    text = any_value(" OR ".join(f"$event1.{member} = {pattern} nocase" for member, pattern in patterns.items()))
    assert _convert("Hashes", value, "sel", "yara_l", "before") == _expected(f"({text})", "yara_l")


class _EmptyTheSlashForm(DetectionItemTransformation):
    """Empties the text "/a" inside an expansion, which pySigma's own string steps leave alone before 2.6.0."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        for expansion in detection_item.value:
            assert isinstance(expansion, SigmaExpansion)
            for value in expansion.values:
                _string(value).s = ["" if part == "/a" else part for part in _string(value).s]


@pytest.mark.parametrize("step", STEPS)
def test_an_emptied_value_after_another_value_of_an_expansion(step: str):
    # |windash gives '-a' five forms: with "-", "/", an en dash, an em dash and a horizontal bar. The step empties the
    # second. An empty value of a grouped alias means that no member is set, so it is joined with AND.
    operator = ProcessingPipeline([ProcessingItem(_EmptyTheSlashForm())])
    pipeline = operator + secops_udm_pipeline() if step == "before" else secops_udm_pipeline() + operator
    rule = RULE.format(field="hostname|windash", value="'-a'", condition="sel")
    [query] = SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule), "yara_l")
    members = SecOpsBackend.udm_schema["GroupedFields"]["hostname"]
    forms = [
        "(" + joined_with.join(f'$event1.{member} = "{text}" nocase' for member in members) + ")"
        for text, joined_with in (
            ("-a", " OR "),
            ("", " AND "),
            ("\N{EN DASH}a", " OR "),
            ("\N{EM DASH}a", " OR "),
            ("\N{HORIZONTAL BAR}a", " OR "),
        )
    ]
    forms = [every_value(form) if number == 1 else any_value(form) for number, form in enumerate(forms)]
    assert query == _expected("(" + " OR ".join(forms) + ")", "yara_l")


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_hash_value_with_nothing_left_after_its_prefix_is_still_an_error(output_format: str):
    # The same error as 'MD5=' alone: the empty part isn't something to search for.
    for value in ("'Q*MD5='", "'MD5=Q'"):
        with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="has nothing after its algorithm prefix"):
            _convert("Hashes", value, "sel", output_format, "before")


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_cased_value_keeps_its_modifier(output_format: str):
    # 'Q*abc' leaves an empty part before the "*". The copy without it is still a |cased value: no nocase is written.
    prefix = "" if output_format == "default" else "$event1."
    assert _convert("CommandLine|cased", "'Q*abc'", "sel", output_format, "before") == _expected(
        f"{prefix}target.process.command_line = /abc$/", output_format
    )


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_placeholder_is_kept(output_format: str):
    # The placeholder stays, so pySigma's own error for an unreplaced placeholder is still the result.
    with pytest.raises(SigmaPlaceholderError, match="placeholder"):
        _convert("CommandLine|expand", "'Q%name%'", "sel", output_format, "before")


# Values that have empty parts once "Q" is removed, on string fields and a grouped alias. Each conversion is compared
# with the conversion of the same value written without "Q", which never had an empty part.
MATRIX_VALUES = (
    "'Q'",
    "'Q*'",
    "'*Q'",
    "'a*Q*b'",
    "['Q', 'Q*x']",
    "['*Q', abc]",
)
MATRIX_FIELDS = (
    "CommandLine",
    "CommandLine|contains",
    "CommandLine|startswith",
    "CommandLine|endswith",
    "Image",
    "hostname",
)


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("field", MATRIX_FIELDS)
@pytest.mark.parametrize("value", MATRIX_VALUES)
def test_a_value_with_empty_parts_converts_as_the_value_without_them(
    value: str, field: str, step: str, condition: str, output_format: str
):
    assert _convert(field, value, condition, output_format, step) == _convert(
        field, value.replace("Q", ""), condition, output_format, "none"
    )


# The transformation on its own.


def _item(rule_text: str) -> tuple[SigmaRule, SigmaDetectionItem]:
    rule = SigmaRule.from_yaml(rule_text)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    return rule, item


def _string(value: object) -> SigmaString:
    assert isinstance(value, SigmaString)
    return value


def _apply(rule: SigmaRule) -> None:
    DropEmptyTextTransformation().apply(rule)


def test_a_value_without_an_empty_part_is_the_same_object():
    rule, item = _item(RULE.format(field="CommandLine", value="['abc*', 5]", condition="sel"))
    before = list(item.value)
    original = item.original_value
    _apply(rule)
    assert all(new is old for new, old in zip(item.value, before, strict=True))
    assert item.original_value is original


def test_empty_parts_are_removed_and_the_neighbors_merged():
    rule, item = _item(RULE.format(field="CommandLine", value="'a*b'", condition="sel"))
    value = _string(item.value[0])
    value.s = ["a", "", "", SpecialChars.WILDCARD_MULTI, "", "b", "c"]
    _apply(rule)
    assert _string(item.value[0]).s == ["a", SpecialChars.WILDCARD_MULTI, "bc"]
    assert item.value[0] is not value
    assert value.s == ["a", "", "", SpecialChars.WILDCARD_MULTI, "", "b", "c"]  # the original value is not changed


def test_a_value_made_only_of_empty_parts_has_no_parts():
    rule, item = _item(RULE.format(field="CommandLine", value="'a'", condition="sel"))
    _string(item.value[0]).s = ["", ""]
    _apply(rule)
    assert _string(item.value[0]).s == []


def test_the_recorded_hash_algorithm_and_the_type_survive():
    rule, item = _item(RULE.format(field="CommandLine|cased", value="'a'", condition="sel"))
    value = with_hash_algorithm(_string(item.value[0]), "md5")
    value.s = ["", "abc"]
    item.value = [value]
    _apply(rule)
    assert type(item.value[0]) is type(value)
    assert hash_algorithm(item.value[0]) == "md5"
    assert _string(item.value[0]).s == ["abc"]


def test_values_inside_an_expansion_are_cleaned_and_other_types_are_left_alone():
    rule, item = _item(RULE.format(field="CommandLine|windash", value="'a -b'", condition="sel"))
    [expansion] = item.value
    assert isinstance(expansion, SigmaExpansion)
    _string(expansion.values[0]).s = ["", "a ", "", "-b"]
    plain = expansion.values[1]
    number = SigmaNumber(5)
    expansion.values.append(number)
    _apply(rule)
    [cleaned] = item.value
    assert isinstance(cleaned, SigmaExpansion)
    assert _string(cleaned.values[0]).s == ["a -b"]
    assert cleaned.values[1] is plain
    assert cleaned.values[-1] is number
    assert _string(expansion.values[0]).s == ["", "a ", "", "-b"]  # the original expansion is not changed


def _empty_every_value_in_place(item: SigmaDetectionItem) -> None:
    """Puts an empty part in front of each string value in place, as an operator's own step might."""
    for value in item.value:
        for inner in value.values if isinstance(value, SigmaExpansion) else [value]:
            _string(inner).s = ["", *_string(inner).s]


@pytest.mark.parametrize(
    ("field", "value"),
    [("CommandLine|windash", "a -b"), ("CommandLine|base64offset|contains", "abc"), ("CommandLine|base64", "abc")],
)
def test_to_dict_gives_the_value_as_the_rule_wrote_it(field: str, value: str):
    # to_dict() writes the modifiers next to the values from before they were applied, not the expanded or encoded ones.
    rule, item = _item(RULE.format(field=field, value=f"'{value}'", condition="sel"))
    _empty_every_value_in_place(item)
    _apply(rule)
    assert rule.to_dict()["detection"] == {"sel": {field: value}, "condition": "sel"}


def test_an_empty_part_in_the_original_value_is_removed_too():
    rule, item = _item(RULE.format(field="CommandLine|base64", value="'abc'", condition="sel"))
    _empty_every_value_in_place(item)
    assert item.original_value is not None
    original = _string(item.original_value[0])
    original.s = ["", "ab", "", "c"]
    _apply(rule)
    assert [_string(value).s for value in item.original_value] == [["abc"]]
    assert original.s == ["", "ab", "", "c"]  # the earlier original value is not changed


class _EmptyPartInTheSecondValue(DetectionItemTransformation):
    """Puts an empty part into the second value in place, between its backslash and its wildcard."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        second = _string(detection_item.value[1])
        second.s = [second.s[0], "", *second.s[1:]]


def test_to_dict_after_a_conversion_keeps_a_list_whose_second_value_had_an_empty_part():
    # The second value is a literal backslash and then a wildcard. With an empty part left between them, to_dict()
    # would not escape the backslash, and 'def\*' read again is a literal "*".
    operator = ProcessingPipeline([ProcessingItem(_EmptyPartInTheSecondValue())])
    rule = SigmaRule.from_yaml(RULE.format(field="CommandLine", value=r"['abc', 'def\\*']", condition="sel"))
    [query] = SecOpsBackend(operator + secops_udm_pipeline()).convert_rule(rule)
    assert query == _expected(r"target.process.command_line = /^abc$|^def\\/ nocase", "default")
    assert rule.to_dict()["detection"] == {
        "sel": {"target.process.command_line": ["abc", r"def\\*"]},
        "condition": "sel",
    }


def test_only_an_item_with_an_empty_part_is_marked_as_processed():
    rule = SigmaRule.from_yaml(RULE.format(field="CommandLine", value="'a'\n        Image: 'b'", condition="sel"))
    cleaned, untouched = rule.detection.detections["sel"].detection_items
    assert isinstance(cleaned, SigmaDetectionItem)
    assert isinstance(untouched, SigmaDetectionItem)
    _string(cleaned.value[0]).s = ["", "a"]
    secops_udm_pipeline().items[0].apply(rule)
    assert cleaned.was_processed_by("secops_drop_empty_text")
    assert not untouched.was_processed_by("secops_drop_empty_text")


def test_original_value_is_kept_in_step_and_to_plain_still_works():
    rule, item = _item(RULE.format(field="CommandLine", value="'a'", condition="sel"))
    _string(item.value[0]).s = ["", "a", ""]
    _apply(rule)
    assert _string(item.value[0]).s == ["a"]
    assert item.original_value == item.value
    assert item.to_plain() == {"CommandLine": "a"}


def test_an_item_that_can_no_longer_be_converted_to_plain_stays_that_way():
    rule, item = _item(RULE.format(field="CommandLine", value="'a'", condition="sel"))
    _string(item.value[0]).s = ["", "a"]
    item.disable_conversion_to_plain()
    _apply(rule)
    assert _string(item.value[0]).s == ["a"]
    assert item.original_value is None


def test_a_placeholder_part_is_kept():
    rule, item = _item(RULE.format(field="CommandLine|expand", value="'%name%'", condition="sel"))
    _string(item.value[0]).s = ["", Placeholder("name"), ""]
    _apply(rule)
    assert _string(item.value[0]).s == [Placeholder("name")]


@dataclass
class _EmptyInPlace(StringValueTransformation):
    """Empties the text "Q" in place, so the value keeps the plain attributes an earlier step recorded on it."""

    def apply_string_value(self, field, val: SigmaString):
        val.s = ["" if part == "Q" else part for part in val.s]
        return val


def test_a_recorded_hash_algorithm_still_routes_the_value_after_a_later_step_empties_a_part():
    # The hash step records MD5 on the value; the later step leaves an empty part after it; the end of the pipeline
    # drops the part with a copy that keeps the record, so YARA-L writes the value on the MD5 members only.
    pipeline = secops_udm_pipeline() + ProcessingPipeline([ProcessingItem(_EmptyInPlace())])
    rule = RULE.format(field="Hashes", value=f"'MD5={MD5}*Q'", condition="sel")
    [query] = SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule), "yara_l")
    members = [f"$event1.{m}" for m in SecOpsBackend.udm_schema["GroupedFields"]["hash"] if m.endswith(".md5")]
    assert 0 < len(members) < len(SecOpsBackend.udm_schema["GroupedFields"]["hash"])
    text = any_value("(" + " OR ".join(f"{member} = /^{MD5}/ nocase" for member in members) + ")")
    assert query == _expected(text, "yara_l")
