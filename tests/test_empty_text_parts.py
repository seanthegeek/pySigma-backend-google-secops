"""A string value with an empty text part converts as the same value without it (#164, #165).

pySigma's SigmaString.map_str_parts keeps a text part whose new text is "", so a pipeline step that removes "Q" turns
'Q' into the parts [""] and 'Q*MD5=<hex>' into "", *, "MD5=<hex>". DropEmptyTextTransformation removes those parts at
the start of secops_udm_pipeline() and at the start of each output format's pipeline, so a step an operator puts
before secops_udm and one they put after it are both covered. The tests compare whole outputs.
"""

from dataclasses import dataclass

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.hashes import hash_algorithm, with_hash_algorithm
from sigma.pipelines.secops.transformations import DropEmptyTextTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations.base import StringValueTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import Placeholder, SigmaExpansion, SigmaNumber, SigmaString, SpecialChars
from tests.pipeline_helpers import RemoveText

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


def _convert(
    field: str, value: str, condition: str, output_format: str, step: str, removed: str | None = "Q", flat: bool = True
) -> str:
    """Converts the rule with an operator step removing `removed` before secops_udm, after it or not at all."""
    operator = ProcessingPipeline([ProcessingItem(RemoveText(removed or ""))])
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
    # field, "sel" text, "not sel" text, in YARA-L when different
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
def test_a_grouped_alias_with_an_empty_value_is_every_member_in_yara_l(step: str):
    members = SecOpsBackend.udm_schema["GroupedFields"]["hostname"]
    positive = "(" + " AND ".join(f'$event1.{m} = "" nocase' for m in members) + ")"
    negated = "(" + " OR ".join(f'$event1.{m} != "" nocase' for m in members) + ")"
    assert _convert("hostname", "'Q'", "sel", "yara_l", step) == _expected(positive, "yara_l")
    assert _convert("hostname", "'Q'", "not sel", "yara_l", step) == _expected(negated, "yara_l")
    assert _convert("hostname", "'Q'", "sel", "default", step) == _expected('hostname = "" nocase', "default")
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


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_hash_value_with_nothing_left_after_its_prefix_is_still_an_error(output_format: str):
    # The same error as 'MD5=' alone: the empty part isn't something to search for.
    for value in ("'Q*MD5='", "'MD5=Q'"):
        with pytest.raises(Exception, match="has nothing after its algorithm prefix") as raised:
            _convert("Hashes", value, "sel", output_format, "before")
        assert type(raised.value).__name__ == "SigmaFeatureNotSupportedByBackendError"


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_cased_value_keeps_its_modifier(output_format: str):
    # CommandLine|cased: 'Q' leaves one empty part: the value is the empty string, and the modifier stays case-sensitive.
    cased = _convert("CommandLine|cased", "'Q*abc'", "sel", output_format, "before")
    assert cased == _convert("CommandLine|cased", "'*abc'", "sel", output_format, "none")
    assert "nocase" not in cased


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_placeholder_is_kept(output_format: str):
    # The placeholder stays, so pySigma's own error for an unreplaced placeholder is still the result.
    with pytest.raises(Exception, match="placeholder") as raised:
        _convert("CommandLine|expand", "'Q%name%'", "sel", output_format, "before")
    assert type(raised.value).__name__ == "SigmaPlaceholderError"


# A reduced version of the matrix used to choose where the step goes: each conversion with an operator step that
# leaves empty parts is compared with the same conversion of a value that never had them.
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
    text = "(" + " OR ".join(f"{member} = /^{MD5}/ nocase" for member in members) + ")"
    assert query == _expected(text, "yara_l")
