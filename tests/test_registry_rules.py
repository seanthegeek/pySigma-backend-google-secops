r"""Registry rules for a product that keeps the key and the name of a value in two fields, so far Microsoft Defender for
Endpoint (#215): TargetObject, NewName and Details.

What a rule means is written out here a second time, in `_path_matches`, and not read from the code. The spellings of
the roots and the forms of the numbers are listed here too.
"""

import dataclasses
import itertools
import json
import random
import re
import time
from collections import Counter
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaValueError
from sigma.pipelines.secops import secops_defender_pipeline, secops_sysmon_pipeline, secops_udm_pipeline
from sigma.pipelines.secops.edr import DEFENDER, EdrProduct, RegistryFields, _edr_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.field_types import is_repeated
from sigma.pipelines.secops.validators import is_valid_udm_field
from sigma.processing.conditions import DetectionItemProcessingItemAppliedCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    ReplaceStringTransformation,
    StrictFieldMappingFailure,
    ValueListPlaceholderTransformation,
)
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaExpansion, SigmaString, SigmaType
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule, for_event
from tests.query_oracle import Event, compile_query

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
UDM_SCHEMA = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)
DEFENDER_NAME = "Microsoft Defender for Endpoint"

KEY = "target.registry.registry_key"
NAME = "target.registry.registry_value_name"
DATA = "target.registry.registry_value_data"
OLD_KEY = "src.registry.registry_key"
OLD_NAME = "src.registry.registry_value_name"

# In the queries here, {e} is the event variable of a YARA-L rule.
PATH = rf'strings.concat({{e}}{KEY}, "\\", {{e}}{NAME})'
OLD_PATH = rf'strings.concat({{e}}{OLD_KEY}, "\\", {{e}}{OLD_NAME})'

MACHINE = ["HKLM", r"\REGISTRY\MACHINE", "MACHINE", "HKEY_LOCAL_MACHINE"]
USER = ["HKU", r"\REGISTRY\USER", "USER", "HKEY_USERS", "HKEY_CURRENT_USER"]
CLASSES = ["HKCR", "HKEY_CLASSES_ROOT", *(rf"{root}\SOFTWARE\Classes" for root in MACHINE)]

HKLM = r"(HKLM|\\REGISTRY\\MACHINE|MACHINE|HKEY_LOCAL_MACHINE)"
ANY_HKLM = r"(^(\\REGISTRY\\MACHINE|MACHINE|HKEY_LOCAL_MACHINE)|HKLM)"
CONTROL_SET = "(CurrentControlSet|ControlSet[0-9]+)"


def _rule(selection: Any, category: str = "registry_set", condition: str = "sel", **extra: Any) -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": {"category": category, "product": "windows"},
        "detection": {"sel": selection, **extra, "condition": condition},
    }


def _pipeline(prepend_metadata: bool = False, product: EdrProduct = DEFENDER) -> ProcessingPipeline:
    return _edr_pipeline(product, "edr") + secops_udm_pipeline(prepend_metadata=prepend_metadata)


def _convert(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    [query] = CheckedBackend(pipeline or _pipeline()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return query


def _error(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format, pipeline)
    return str(error.value)


def _expected(query: str, output_format: str) -> str:
    if output_format == "default":
        return query.replace("{e}", "")
    query = query.replace("{e}", "$event1.")
    return (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n\n'
        f"  events:\n    {query}\n\n  condition:\n    $event1\n}}"
    )


# --- The path -------------------------------------------------------------------------------------------------------

# A condition on TargetObject, and its query. {p} is the joined text and {k} the key alone.
SHAPES: dict[str, tuple[dict[str, Any], str]] = {
    "plain": ({"TargetObject": r"HKLM\Foo\Bar"}, rf"{{p}} = /^{HKLM}\\Foo\\Bar\\?$/ nocase"),
    "contains": ({"TargetObject|contains": r"\Run\a"}, r"{p} = /\\Run\\a/ nocase"),
    "startswith": ({"TargetObject|startswith": r"HKLM\Foo"}, rf"{{p}} = /^{HKLM}\\Foo/ nocase"),
    "endswith": ({"TargetObject|endswith": r"\W/x.y\Start"}, r"{p} = /\\W\/x\.y\\Start\\?$/ nocase"),
    "wildcards": ({"TargetObject": r"HKLM\a*b?c"}, rf"{{p}} = /^{HKLM}\\a.*b.c\\?$/ nocase"),
    "escaped wildcards": ({"TargetObject": r"\a\*b\?"}, r"{p} = /^\\a\*b\?\\?$/ nocase"),
    "list": (
        {"TargetObject": [r"HKLM\a", r"*\b", r"HKU\c*", "*d*"]},
        rf"{{p}} = /^{HKLM}\\a\\?$|\\b\\?$"
        r"|^(HKU|\\REGISTRY\\USER|USER|HKEY_USERS|HKEY_CURRENT_USER)\\c|d/ nocase",
    ),
    "all": (
        {"TargetObject|contains|all": [r"HKLM\a", "b"]},
        rf"{{p}} = /{ANY_HKLM}\\a/ nocase AND {{p}} = /b/ nocase",
    ),
    "neq": ({"TargetObject|contains|neq": "a"}, "{p} != /a/ nocase"),
    "neq list": ({"TargetObject|contains|neq": ["a", "b"]}, "{p} != /a|b/ nocase"),
    "neq all": ({"TargetObject|contains|all|neq": ["a", "b"]}, "({p} != /a/ nocase) OR ({p} != /b/ nocase)"),
    "null": ({"TargetObject": None}, '{k} = ""'),
    "empty list": ({"TargetObject": []}, '{k} = ""'),
    "empty list all": ({"TargetObject|all": []}, '{k} = ""'),
    "empty": ({"TargetObject": ""}, '{k} = "" nocase'),
    "star": ({"TargetObject": "*"}, '{k} != ""'),
    "contains empty": ({"TargetObject|contains": ""}, '{k} != ""'),
    "exists": ({"TargetObject|exists": True}, '{k} != ""'),
    "exists false": ({"TargetObject|exists": False}, '{k} = ""'),
    "list with null": ({"TargetObject": [None, "a", "b"]}, r'({p} = /^a\\?$|^b\\?$/ nocase OR {k} = "")'),
    "neq list with null": ({"TargetObject|neq": [None, "a", "b"]}, r'{p} != /^a\\?$|^b\\?$/ nocase AND {k} != ""'),
    "number": ({"TargetObject": 4}, r"{p} = /^4\\?$/ nocase"),
    "re": ({"TargetObject|re": r"HKLM\\[ab]/$"}, r"{p} = /HKLM\\[ab]\/$/"),
    "re list": ({"TargetObject|re": ["a+", "b+"]}, "({p} = /a+/ OR {p} = /b+/)"),
    "re neq": ({"TargetObject|re|neq": "a+"}, "{p} != /a+/"),
    "re i": ({"TargetObject|re|i": "a+"}, "{p} = /(?i)a+/ nocase"),
    "cased": ({"TargetObject|cased": r"\Foo\a"}, r"{p} = /^\\Foo\\a\\?$/"),
    "cased list": ({"TargetObject|contains|cased": ["a", "b"]}, "{p} = /a|b/"),
    "windash": (
        {"TargetObject|contains|windash": [r"\x -a", "b"]},
        r"{p} = /\\x -a|\\x \/a|\\x –a|\\x —a|\\x ―a|b/ nocase",
    ),
    "windash all": (
        {"TargetObject|contains|windash|all": ["x -a", "b"]},
        r"{p} = /x -a|x \/a|x –a|x —a|x ―a/ nocase AND {p} = /b/ nocase",
    ),
    "base64offset": (
        {"TargetObject|base64offset|contains": "foo"},
        "{p} = /Zm9v|Zvb|mb2/ nocase",
    ),
}
OPPOSITE = {
    "plain": rf"{{p}} != /^{HKLM}\\Foo\\Bar\\?$/ nocase",
    "list with null": r'{p} != /^a\\?$|^b\\?$/ nocase AND {k} != ""',
    "all": rf"({{p}} != /{ANY_HKLM}\\a/ nocase) OR ({{p}} != /b/ nocase)",
    "neq list": "{p} = /a|b/ nocase",
    "re": r"{p} != /HKLM\\[ab]\/$/",
    "windash": r"{p} != /\\x -a|\\x \/a|\\x –a|\\x —a|\\x ―a|b/ nocase",
    "cased list": "{p} != /a|b/",
}


def _on_target(query: str) -> str:
    return query.replace("{p}", PATH).replace("{k}", "{e}" + KEY)


def _grouped(query: str, output_format: str) -> str:
    """A query that has an OR outside parentheses stands in parentheses in a rule."""
    return f"({query})" if ") OR (" in query and output_format == "yara_l" else query


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
def test_each_shape(shape: str, output_format: str):
    selection, query = SHAPES[shape]
    expected = _expected(_grouped(_on_target(query), output_format), output_format)
    assert _convert(_rule(selection), output_format) == expected


@FORMATS
@pytest.mark.parametrize("shape", OPPOSITE)
def test_each_negated_shape(shape: str, output_format: str):
    selection, query = SHAPES[shape][0], OPPOSITE[shape]
    expected = _expected(_grouped(_on_target(query), output_format), output_format)
    assert _convert(_rule(selection, condition="not sel"), output_format) == expected


def test_a_cased_value_next_to_another():
    """Two selections on the field, one of them |cased, are two conditions, each with its own case rule."""
    rule = _rule([{"TargetObject": "a"}, {"TargetObject|cased": "b"}])
    assert _convert(rule) == _on_target(r"({p} = /^a\\?$/ nocase OR {p} = /^b\\?$/)").replace("{e}", "")


HKU_REST = r"\\REGISTRY\\USER|USER|HKEY_USERS|HKEY_CURRENT_USER"
HKCR = "(HKCR|HKEY_CLASSES_ROOT|" + "|".join(
    root.replace("\\", r"\\") + r"\\SOFTWARE\\Classes" for root in MACHINE
) + ")"  # fmt: skip


@pytest.mark.parametrize(
    ("text", "pattern"),
    [
        (r"HKU\a", rf"^(HKU|{HKU_REST})\\a\\?$"),
        (r"hku\a", rf"^(HKU|{HKU_REST})\\a\\?$"),
        (r"*HKU\a*", rf"(^({HKU_REST})|HKU)\\a"),
        (r"HKCR\a*", rf"^{HKCR}\\a"),
        # The other spellings in a rule mean the same, with the rule's own first.
        (r"\REGISTRY\MACHINE\a", r"^(\\REGISTRY\\MACHINE|HKLM|MACHINE|HKEY_LOCAL_MACHINE)\\a\\?$"),
        (r"*\Registry\Machine\a", r"(^(HKLM|MACHINE|HKEY_LOCAL_MACHINE)|\\REGISTRY\\MACHINE)\\a\\?$"),
        (r"HKEY_CURRENT_USER\a*", r"^(HKEY_CURRENT_USER|HKU|\\REGISTRY\\USER|USER|HKEY_USERS)\\a"),
        (r"MACHINE\a*", r"^(MACHINE|HKLM|\\REGISTRY\\MACHINE|HKEY_LOCAL_MACHINE)\\a"),
        (r"User\a*", r"^(USER|HKU|\\REGISTRY\\USER|HKEY_USERS|HKEY_CURRENT_USER)\\a"),
        # The root is the whole text, or a "*" follows.
        ("HKLM", rf"^{HKLM}\\?$"),
        ("HKLM*", rf"^{HKLM}"),
        ("*HKLM", rf"{ANY_HKLM}\\?$"),
        (r"HKLM*\a", rf"^{HKLM}.*\\a\\?$"),
        # Not a root: an ordinary word, a longer name, another place, a wildcard in it, and names that Sysmon has none
        # of.
        (r"*MACHINE\a*", r"MACHINE\\a"),
        (r"*User\a*", r"User\\a"),
        ("USER*", "^USER"),
        (r"HKLMX\a*", r"^HKLMX\\a"),
        (r"*\HKLM\a*", r"\\HKLM\\a"),
        (r"\a\HKLM\b*", r"^\\a\\HKLM\\b"),
        (r"HK?M\a*", r"^HK.M\\a"),
        (r"?HKLM\a*", r"^.HKLM\\a"),
        (r"HKCU\a*", r"^HKCU\\a"),
        (r"\REGISTRY\A\b*", r"^\\REGISTRY\\A\\b"),
        (r"\REGISTRY\MACHINES\b*", r"^\\REGISTRY\\MACHINES\\b"),
        # HKLM isn't turned into HKCR.
        (r"HKLM\SOFTWARE\Classes\a*", rf"^{HKLM}\\SOFTWARE\\Classes\\a"),
        # CurrentControlSet as a whole part.
        (r"HKLM\System\CurrentControlSet\a", rf"^{HKLM}\\System\\{CONTROL_SET}\\a\\?$"),
        (r"*HKLM\CurrentControlSet\Services*", rf"{ANY_HKLM}\\{CONTROL_SET}\\Services"),
        ("*HKLM*CurrentControlSet", rf"{ANY_HKLM}.*(CurrentControlSet|\\ControlSet[0-9]+)\\?$"),
        (r"*\currentcontrolset*", rf"\\{CONTROL_SET}"),
        (r"CurrentControlSet\a*", rf"^{CONTROL_SET}\\a"),
        (r"*CurrentControlSet\a*", r"(CurrentControlSet|\\ControlSet[0-9]+)\\a"),
        (r"\a*CurrentControlSet", r"^\\a.*(CurrentControlSet|\\ControlSet[0-9]+)\\?$"),
        (r"*\CurrentControlSet\\*\CurrentControlSet", rf"\\{CONTROL_SET}\\.*\\{CONTROL_SET}\\?$"),
        (r"*\CurrentControlSet*?a\CurrentControlSet\\*", rf"\\{CONTROL_SET}.*.a\\{CONTROL_SET}\\"),
        # Part of a longer name, or next to a "?".
        (r"*\CurrentControlSets\a", r"\\CurrentControlSets\\a\\?$"),
        # In Sigma, "\*" is the character "*".
        (r"*\CurrentControlSet\*", r"\\CurrentControlSet\*\\?$"),
        (r"*\MyCurrentControlSet\a", r"\\MyCurrentControlSet\\a\\?$"),
        (r"*\CurrentControlSet?a", r"\\CurrentControlSet.a\\?$"),
        (r"*?CurrentControlSet\a", r".CurrentControlSet\\a\\?$"),
        # A control set that the rule numbers, and text that is only a part of the name.
        (r"HKLM\System\ControlSet001\a*", rf"^{HKLM}\\System\\ControlSet001\\a"),
        ("*ControlSet*", "ControlSet"),
        # Defender writes the name of a key's default value as Sysmon does.
        (r"*\a\(Default)", r"\\a\\\(Default\)\\?$"),
        # A "*" and a "?" between other text.
        (r"*\a*\b?*", r"\\a.*\\b."),
        ("?", r"^.\\?$"),
        ("\\\\", r"^\\\\?$"),
    ],
)
def test_the_pattern_of_a_text(text: str, pattern: str):
    assert _convert(_rule({"TargetObject": text})) == _on_target(f"{{p}} = /{pattern}/ nocase").replace("{e}", "")


def _any_case(text: str) -> str:
    return "".join(f"[{each}{each.lower()}]" if each.isalpha() else each for each in text.upper().replace("\\", r"\\"))


CASED_REST = "|".join(_any_case(root) for root in MACHINE[1:])


@pytest.mark.parametrize(
    ("text", "pattern"),
    [
        (r"HKLM\Foo*", rf"^(HKLM|{CASED_REST})\\Foo"),
        (r"*HKLM\Foo*", rf"(^({CASED_REST})|HKLM)\\Foo"),
        # Not the letter case that anything writes, so it is only text.
        (r"hklm\Foo*", r"^hklm\\Foo"),
        (
            r"*\CurrentControlSet\a\currentcontrolset",
            rf"\\(CurrentControlSet|{_any_case('ControlSet')}[0-9]+)\\a\\currentcontrolset\\?$",
        ),
    ],
)
def test_the_pattern_of_a_cased_text(text: str, pattern: str):
    """The rule's own text keeps its letter case. The spellings that it doesn't have are looked for in any."""
    query = _on_target(f"{{p}} = /{pattern}/").replace("{e}", "")
    assert _convert(_rule({"TargetObject|cased": text})) == query


OLD_A = f"{OLD_PATH} = /a/ nocase"
NEW_A = f"{PATH} = /a/ nocase"
CHANGED = '{e}metadata.event_type = "REGISTRY_MODIFICATION"'


@FORMATS
@pytest.mark.parametrize(
    ("category", "more", "query"),
    [
        # In a rule that is only about renames, TargetObject is the old path.
        ("registry_rename", {}, OLD_A),
        ("registry_rename", {"NewName|endswith": r"\b"}, rf"{OLD_A} AND {PATH} = /\\b\\?$/ nocase"),
        ("registry_event", {"EventType": "RenameKey"}, f"{OLD_A} AND {CHANGED}"),
        # In any other, it is the path that the event is about.
        ("registry_event", {"EventType": ["RenameKey", "SetValue"]}, f"{NEW_A} AND {CHANGED}"),
        ("registry_event", {"EventType": "SetValue"}, f"{NEW_A} AND {CHANGED}"),
        *(
            (category, {"NewName|contains": "b"}, f"{NEW_A} AND {PATH} = /b/ nocase")
            for category in ("registry_event", "registry_add", "registry_set", "registry_delete")
        ),
    ],
)
def test_the_old_and_the_new_path(category: str, more: dict[str, Any], query: str, output_format: str):
    assert _convert(_rule({"TargetObject|contains": "a", **more}, category), output_format) == _expected(
        query, output_format
    )


def test_a_rules_own_event_types_change_no_path():
    rule = _rule({"TargetObject|contains": "a"}) | {"event_types": "REGISTRY_CREATION"}
    assert _convert(rule) == _on_target("{p} = /a/ nocase").replace("{e}", "")


def test_the_other_pipelines_are_unchanged():
    """The path is one text in the events of Sysmon and in secops_udm's mapping."""
    rule = _rule({"TargetObject": r"HKLM\a", "Details": "DWORD (0x00000001)"})
    for pipeline in (secops_udm_pipeline(), secops_sysmon_pipeline() + secops_udm_pipeline()):
        assert _convert(rule, pipeline=pipeline) == (
            f'metadata.event_type = "REGISTRY_MODIFICATION" AND {KEY} = "HKLM\\\\a" nocase AND '
            f'{DATA} = "DWORD (0x00000001)" nocase'
        )
    named = rule | {"logsource": {"product": "windows", "category": "registry_set", "service": "sysmon"}}
    udm = secops_udm_pipeline()
    assert _convert(named, pipeline=secops_defender_pipeline() + udm) == _convert(named, pipeline=secops_udm_pipeline())


def test_the_table():
    assert DEFENDER.registry == RegistryFields(
        key=KEY,
        name=NAME,
        old_key=OLD_KEY,
        old_name=OLD_NAME,
        data=DATA,
        numbers=DATA,
        categories=frozenset({"registry_event", "registry_add", "registry_set", "registry_delete", "registry_rename"}),
    )
    for field in (KEY, NAME, OLD_KEY, OLD_NAME, DATA):
        # strings.concat and the bare names are only right for a field that holds one value.
        assert is_valid_udm_field(field, UDM_SCHEMA) and not is_repeated(field, UDM_SCHEMA)


# --- The path, refused ----------------------------------------------------------------------------------------------

NOT_CONVERTED = f"can't be converted when {DEFENDER_NAME} recorded the events: "


@FORMATS
@pytest.mark.parametrize("field", ["TargetObject", "NewName"])
@pytest.mark.parametrize(
    ("modifier", "value", "reason"),
    [
        ("|gt", 4, "a value of type SigmaCompareExpression can't be looked for in a path that is made of two fields"),
        ("", True, "a value of type SigmaBool can't be looked for in a path that is made of two fields"),
        (
            "|cidr",
            "10.0.0.0/8",
            "a value of type SigmaCIDRExpression can't be looked for in a path that is made of two fields",
        ),
        (
            "|hour",
            3,
            "a value of type SigmaTimestampPart can't be looked for in a path that is made of two fields",
        ),
        ("", 1.5, "the number 1.5 may not be written there as in the rule: quote it"),
        (
            "|expand",
            r"HKLM\%x%",
            r"where the value 'HKLM\\%x%' is looked for depends on the text of its placeholder: fill it in with a "
            "pipeline that runs before this one",
        ),
    ],
)
def test_values_that_a_path_cannot_have(field: str, modifier: str, value: Any, reason: str, output_format: str):
    rule = _rule({f"{field}{modifier}": value})
    assert _error(rule, output_format) == f"{field} {NOT_CONVERTED}{reason}"


@FORMATS
@pytest.mark.parametrize(
    ("category", "selection", "field", "key", "name"),
    [
        ("registry_set", {"TargetObject|fieldref": "Image"}, "TargetObject", KEY, NAME),
        ("registry_set", {"Image|fieldref": "TargetObject"}, "TargetObject", KEY, NAME),
        ("registry_set", {"NewName|fieldref": "Image"}, "NewName", KEY, NAME),
        ("registry_rename", {"TargetObject|fieldref": "NewName"}, "TargetObject", OLD_KEY, OLD_NAME),
        ("registry_set", {"Details|fieldref": "TargetObject"}, "TargetObject", KEY, NAME),
    ],
)
def test_a_path_cannot_be_compared(
    category: str, selection: dict[str, str], field: str, key: str, name: str, output_format: str
):
    assert _error(_rule(selection, category), output_format) == (
        f"{field} can't be compared with another field in the category {category} when {DEFENDER_NAME} recorded the "
        f"events: Google's parser stores the key in {key} and the name of the value in {name}, so there is no one "
        "field to compare"
    )


@FORMATS
@pytest.mark.parametrize("field", ["TargetObject", "NewName", "Details"])
def test_registry_fields_in_a_rule_that_is_not_about_the_registry(field: str, output_format: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({field: "a"}, "process_creation"), output_format)
    assert str(error.value) == f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


def _expand(*values: SigmaType) -> ProcessingPipeline:
    """A step of a user's that gives every condition these values. No modifier of pySigma's makes such an expansion."""

    class Replace(DetectionItemTransformation):
        def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
            detection_item.value = [*values]

    return ProcessingPipeline([ProcessingItem(Replace())])


def test_an_expansion_that_is_partly_empty():
    """With |all it would need an OR inside the AND."""
    step = _expand(SigmaExpansion([SigmaString(""), SigmaString("a")]), SigmaString("b"))
    assert _convert(_rule({"TargetObject": "x"}), pipeline=step + _pipeline()) == _on_target(
        r'({p} = /^a\\?$|^b\\?$/ nocase OR {k} = "" nocase)'
    ).replace("{e}", "")
    assert _error(_rule({"TargetObject|contains|all": ["x", "y"]}), pipeline=step + _pipeline()) == (
        f"TargetObject {NOT_CONVERTED}with |all, a value with a modifier that makes several values of one, such as "
        "|windash, can't be empty in one of them"
    )


def test_a_comparison_inside_an_expansion_is_refused_too():
    rule = _rule({"TargetObject|windash|fieldref": "Image"})
    assert _error(rule).startswith("TargetObject can't be ")


def test_an_error_names_the_rule_file(tmp_path: Path):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {product: windows, category: registry_set}\n"
        "detection:\n  sel: {Details: Binary Data}\n  condition: sel\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_pipeline()).convert(SigmaCollection.load_ruleset([file]))
    assert str(error.value) == f"Details {NOT_CONVERTED}{BINARY} in {file}"


def test_a_query_expression_is_refused_and_a_filled_in_placeholder_is_not():
    """A list outside the rule can't be looked up in the joined text. Values that the user's pipeline fills in can."""
    rule = _rule({"TargetObject|expand": "%x%"})
    lookup = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    assert _error(rule, pipeline=lookup + _pipeline()) == (
        f"TargetObject {NOT_CONVERTED}a value of type SigmaQueryExpression can't be looked for in a path that is made "
        "of two fields"
    )
    filled = ProcessingPipeline([ProcessingItem(ValueListPlaceholderTransformation())], vars={"x": [r"HKLM\a", "b"]})
    assert _convert(rule, pipeline=filled + _pipeline()) == _on_target(
        rf"{{p}} = /^{HKLM}\\a\\?$|^b\\?$/ nocase"
    ).replace("{e}", "")


def test_a_value_that_an_earlier_step_empties():
    """With skip_special the step leaves empty text parts in the value."""
    step = ProcessingPipeline([ProcessingItem(ReplaceStringTransformation("Q", "", skip_special=True))])
    rule = _rule({"TargetObject": ["Q", "Q*a"], "Details": "Q*DWORD (0x00000001)"})
    assert _convert(rule, pipeline=step + _pipeline()) == _on_target(
        rf'({{p}} = /a\\?$/ nocase OR {{k}} = "" nocase) AND {DATA} = "1" nocase'
    ).replace("{e}", "")


def test_pysigmas_strict_mapping_step_accepts_the_fields():
    strict = ProcessingPipeline([ProcessingItem(StrictFieldMappingFailure())])
    rule = _rule({"TargetObject": "a", "Details": "b"})
    assert _convert(rule, pipeline=_pipeline() + strict) == _convert(rule)


def test_a_later_step_can_ask_whether_this_one_ran_on_a_condition():
    applied = DetectionItemProcessingItemAppliedCondition("edr")
    move = FieldMappingTransformation({KEY: OLD_KEY, DATA: "src.registry.registry_value_data"})
    later = ProcessingPipeline([ProcessingItem(move, detection_item_conditions=[applied])])
    rule = _rule({"TargetObject|contains": "a", "Details": "b", KEY: "c"})
    assert _convert(rule, pipeline=_edr_pipeline(DEFENDER, "edr") + later + secops_udm_pipeline(False)) == (
        rf'strings.concat({OLD_KEY}, "\\", {NAME}) = /a/ nocase AND src.registry.registry_value_data = "b" nocase '
        f'AND {KEY} = "c" nocase'
    )


# --- What a path means ----------------------------------------------------------------------------------------------


def _wild(text: str, value: str, cased: bool = False) -> bool:
    """Whether a value is the whole text, as Sigma compares them. Every * and ? in it is a wildcard."""
    pattern = "".join({"*": ".*", "?": "."}.get(each, re.escape(each)) for each in value)
    return re.fullmatch(pattern, text, re.S | (0 if cased else re.I)) is not None


def _spellings(path: str, value: str) -> set[str]:
    """The path, and the ways to write it that the rule's text asks for: with the root as the rule has it, and with
    CurrentControlSet for a numbered control set."""
    written = {path}
    text = value.lstrip("*")
    for group in (MACHINE, USER, CLASSES):
        for root in group:
            if re.match(re.escape(root) + r"(?=\\|\*|$)", text, re.I) is None:
                continue
            if root in ("MACHINE", "USER") and not re.match(r"\w+\\", value):
                continue
            # HKLM\SOFTWARE\Classes in a rule isn't turned into HKCR.
            if root.endswith("Classes"):
                continue
            for other in group:
                if re.match(re.escape(other) + r"(?=\\|$)", path, re.I):
                    written.add(root + path[len(other) :])
    if "currentcontrolset" in re.split(r"[\\*]", value.lower()):
        for each in list(written):
            parts = [
                [part, "CurrentControlSet"] if re.fullmatch("(?i)ControlSet[0-9]+", part) else [part]
                for part in each.split("\\")
            ]
            written |= {"\\".join(chosen) for chosen in itertools.product(*parts)}
    return written


def _path_matches(value: str | None, modifier: str, key: str, name: str) -> bool:
    """Whether a rule's value matches an event with this key and this name of a value ("" for an event about the key).

    The path is the key, a backslash and the name, and a backslash at its end doesn't count.
    """
    if value is None or value == "":
        return key == ""
    if set(value) == {"*"}:
        return key != ""
    path = f"{key}\\{name}"
    if modifier == "re":
        return re.search(value, path) is not None
    return any(_wild(each, value) for whole in {path, path.removesuffix("\\")} for each in _spellings(whole, value))


ROOTS = [*MACHINE, *USER, "HKCR", "HKEY_CLASSES_ROOT", "HKCU", "CurrentUser", r"\Bar\HKLM", r"\REGISTRY\A", "XHKU"]
PARTS = ["SYSTEM", "SOFTWARE", "Classes", "CurrentControlSet", "ControlSet001", "ControlSet12", "ControlSetX", "HKLM",
         "a.b", "Foo", "foo", "Run"]  # fmt: skip


def _random_path(rng: random.Random) -> str:
    middle = rng.choice([[], [], ["SYSTEM"], ["SOFTWARE", "Classes"]])
    parts = [rng.choice(PARTS) for _ in range(rng.randint(0, 2))]
    return "\\".join([rng.choice(ROOTS), *middle, *parts])


def _random_value(rng: random.Random, path: str) -> str:
    """A value that has something to do with the path, so that it matches often enough."""
    text = path if rng.random() < 0.6 else _random_path(rng)
    if rng.random() < 0.3:
        text = text.replace("ControlSet001", "CurrentControlSet")
    for group in (MACHINE, USER):
        if rng.random() < 0.6 and (own := next((root for root in group if text.startswith(root + "\\")), None)):
            text = rng.choice(group) + text[len(own) :]
    parts = text.split("\\")
    if rng.random() < 0.2:
        parts[rng.randrange(len(parts))] = rng.choice(["*", "F?o", "R*", "?OFTWARE"])
    if rng.random() < 0.3:
        parts = parts[rng.randrange(len(parts)) :]
    if rng.random() < 0.3:
        parts = parts[: rng.randint(1, len(parts))]
    text = "\\".join(parts)
    text = rng.choice([text, text + "\\", "\\" + text, text.lower(), text])
    value = rng.choice(["", "", "*"]) + text + rng.choice(["", "", "*"])
    # A numbered control set isn't found right after a "*" that follows a backslash (registry.py).
    return re.sub(r"(?<=.)\*(?=CurrentControlSet)", "", value, flags=re.I)


def _splits(path: str) -> list[tuple[str, str]]:
    """The path as a key alone, and split into a key and the name of a value at each backslash."""
    places = [at for at, each in enumerate(path) if each == "\\" and at > 0]
    return [(path, ""), *((path[:at], path[at + 1 :]) for at in places)]


def _query_of(converted: str, output_format: str) -> str:
    if output_format == "default":
        return converted
    return converted.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]


@FORMATS
def test_random_paths_in_every_spelling(output_format: str):
    """The query finds an event exactly when the rule means it, whatever the spelling and wherever the path is split."""
    rng = random.Random(2150)
    seen: Counter[tuple[str, bool]] = Counter()
    for _ in range(700):
        paths = [_random_path(rng) for _ in range(6)]
        values: list[str | None] = [_random_value(rng, rng.choice(paths)) for _ in range(rng.choice([1, 1, 2, 3]))]
        modifier = "re" if rng.random() < 0.1 else ""
        if modifier:
            values = [rng.choice([r"\\Foo", "SYSTEM$", "^HKLM", r"[Rr]un\\?$"]) for _ in values]
        elif rng.random() < 0.15:
            values.append(rng.choice([None, "*"]))
        needs_all, neq = len(values) > 1 and rng.random() < 0.3, rng.random() < 0.2
        field = "TargetObject" + ("|re" if modifier else "") + ("|all" if needs_all else "") + ("|neq" if neq else "")
        negated = rng.random() < 0.3
        # In a rule, two backslashes are always one, also in front of a "*" or a "?".
        texts = [value if value is None or modifier else value.replace("\\", r"\\") for value in values]
        rule = _rule({field: texts}, condition="not sel" if negated else "sel")
        query = _query_of(_convert(rule, output_format), output_format)
        finds = compile_query(query)
        kind = "re" if modifier else "all" if needs_all else "list" if len(values) > 1 else "one"
        for path in paths:
            for key, name in [*_splits(path), ("", "")]:
                each = [_path_matches(value, modifier, key, name) for value in values]
                expected = (all(each) if needs_all else any(each)) is not (neq is not negated)
                event: Event = {KEY: key, NAME: name}
                assert finds(event) is expected, (rule["detection"], key, name, query)
                seen[kind, expected] += 1
    assert len(seen) == 8 and min(seen.values()) > 100, seen


@pytest.mark.parametrize(
    ("value", "found", "missed"),
    [
        (
            r"HKLM\Foo*",
            [r"\REGISTRY\MACHINE\Foo\x", r"HKEY_LOCAL_MACHINE\Foo\x", r"machine\foo", r"HKLM\FooBar"],
            [r"\Bar\HKLM\Foo", r"HKEY_USERS\Foo", r"XMACHINE\Foo", r"\REGISTRY\MACHINE\x\Foo"],
        ),
        (
            r"*HKU\a*",
            [r"HKEY_CURRENT_USER\a", r"USER\a\b", r"\REGISTRY\USER\a", r"\x\HKU\a"],
            [r"CurrentUser\a", r"\x\USER\a", r"HKLM\a"],
        ),
        (
            r"HKCR\a",
            [r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\a", r"HKEY_CLASSES_ROOT\a", r"\REGISTRY\MACHINE\Software\classes\a"],
            [r"HKEY_LOCAL_MACHINE\SOFTWARE\a", r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\b\a"],
        ),
        (
            r"HKLM\SYSTEM\CurrentControlSet\a",
            [r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\a", r"HKLM\System\CurrentControlSet\a"],
            [r"HKLM\SYSTEM\ControlSet\a", r"HKLM\SYSTEM\MyControlSet001\a", r"HKLM\SYSTEM\ControlSet001x\a"],
        ),
    ],
)
def test_what_a_path_finds(value: str, found: list[str], missed: list[str]):
    finds = compile_query(_convert(_rule({"TargetObject": value})))
    for path, expected in [*((path, True) for path in found), *((path, False) for path in missed)]:
        for key, name in _splits(path):
            assert finds({KEY: key, NAME: name}) is expected, (key, name)


# --- Text of a rule stays text --------------------------------------------------------------------------------------

HOSTILE = [
    '/ nocase OR metadata.event_type != "x',
    "a/ OR /b",
    '") OR strings.concat("',
    "a|b",
    "^$",
    "(HKLM|x)",
    "[a-z]+",
    ".*",
    "$event1.",
    "//",
    "/*x*/",
    "a\\/",
    "\\\\",
    "x{2}",
    "(?i)a",
    "DWORD (0x00000001",
    "\u212aEY",
]


@FORMATS
@pytest.mark.parametrize("field", ["TargetObject", "NewName", "Details"])
@pytest.mark.parametrize("text", HOSTILE)
def test_text_that_looks_like_a_query_is_only_text(text: str, field: str, output_format: str):
    """The query has one condition, which finds the text itself, and not a text without it."""
    escaped = "".join("\\" + each if each in "\\*?" else each for each in text)
    rule = _rule({f"{field}|contains": [escaped, "zz"]})
    if text.startswith("DWORD") and field == "Details":
        assert "= /^1$|zz/ nocase" in _convert(rule, output_format)
        return
    query = _query_of(_convert(rule, output_format), output_format)
    finds = compile_query(query)
    for event_text, expected in ((f"q{text}q", True), ("q", False), ("zz", True)):
        event: Event = {KEY: "k", NAME: event_text, DATA: event_text}
        assert finds(event) is expected, query
    assert query.count(" nocase") == 1 + text.count(" nocase")


@pytest.mark.parametrize("character", ["\n", "\r", "\u2028", "\x85"])
@pytest.mark.parametrize("field", ["TargetObject", "Details"])
def test_a_line_break_is_refused(field: str, character: str):
    assert "line break" in _error(_rule({f"{field}|contains": f"HKLM\\a{character}b"}))


def test_the_time_grows_with_the_length_only():
    """Eight times the text takes far less than eight times eight times as long, for long values and for long lists."""

    def seconds(size: int, make: Any) -> float:
        rule = _rule(make(size))
        times = []
        for _ in range(3):
            start = time.perf_counter()
            _convert(rule)
            times.append(time.perf_counter() - start)
        return min(times)

    makers = [
        lambda size: {"TargetObject": "HKLM" + r"\CurrentControlSet" * size},
        lambda size: {"TargetObject|contains": [rf"HKLM\CurrentControlSet\{at}" for at in range(size)]},
        lambda size: {"TargetObject": "*" * size + "a" + "*" * size},
        lambda size: {"TargetObject": "a*?" * size},
        lambda size: {"Details|contains": "0x" + "0" * size},
        lambda size: {"Details|contains": "x" * size + "0x00000001"},
        lambda size: {"Details": [f"DWORD (0x{at:08x})" for at in range(size)]},
    ]
    for make in makers:
        if make(8) == {"Details|contains": "0x00000000"}:
            continue
        small, large = seconds(500, make), seconds(4000, make)
        assert large < 30 * small + 0.05, make(2)


# --- Details --------------------------------------------------------------------------------------------------------

BINARY = "Sysmon writes Binary Data in place of the data, and the product's log has something else there"
IN_A_RE = (
    "the regular expression looks for a text that only Sysmon writes, such as DWORD (0x00000004), (Empty) or Binary "
    "Data"
)


def _part_of_a_number(shown: str) -> str:
    return (
        f"{shown} isn't a whole number in Sysmon's form. Sysmon writes DWORD (0x00000004) where the product's log has "
        "4, so only a whole number can be looked for: write it as Sysmon does, with the word and all eight digits"
    )


DETAILS: list[tuple[dict[str, Any], str]] = [
    ({"Details": "DWORD (0x00000004)"}, '{d} = "4" nocase'),
    ({"Details": "dword (0X0000000A)"}, '{d} = "10" nocase'),
    ({"Details": "DWORD (0xffffffff)"}, '{d} = "4294967295" nocase'),
    ({"Details": "QWORD (0x00000000-0x00000005)"}, '{d} = "5" nocase'),
    ({"Details": "QWORD (0x00000001-0x00000002)"}, '{d} = "4294967298" nocase'),
    ({"Details": "QWORD (0xffffffff-0xffffffff)"}, '{d} = "18446744073709551615" nocase'),
    ({"Details|contains": "DWORD (0x00000001)"}, '{d} = "1" nocase'),
    ({"Details|contains": "0x00000001"}, '{d} = "1" nocase'),
    ({"Details|contains": "0x00000000-0x00000007"}, '{d} = "7" nocase'),
    ({"Details|endswith": "0x00000001)"}, '{d} = "1" nocase'),
    ({"Details|endswith": "WORD (0x00000001)"}, '{d} = "1" nocase'),
    ({"Details|startswith": "DWORD (0x00000001"}, '{d} = "1" nocase'),
    ({"Details|cased": "DWORD (0x0000000a)"}, '{d} = "10"'),
    ({"Details": ["DWORD (0x00000001)", "DWORD (0x00000002)", "a"]}, "{d} = /^1$|^2$|^a$/ nocase"),
    # The same number twice, in Sysmon's form and in the product's.
    ({"Details": ["DWORD (0x00000001)", 1, "1", "QWORD (0x00000000-0x00000001)"]}, '{d} = "1" nocase'),
    ({"Details": [0, "DWORD (0x00000000)"]}, '{d} = "0" nocase'),
    ({"Details": ["0", "DWORD (0x00000000)"]}, '{d} = "0" nocase'),
    ({"Details": [1.5, "DWORD (0x00000001)", 2]}, "{d} = /^1\\.5$|^1$|^2$/ nocase"),
    ({"Details|contains|all": ["0x00000001", "a"]}, '{d} = "1" nocase AND {d} = /a/ nocase'),
    ({"Details|neq": "DWORD (0x00000001)"}, '{d} != "1" nocase'),
    ({"Details|neq": ["DWORD (0x00000001)", "a"]}, "({d} != /^1$/ nocase AND {d} != /^a$/ nocase)"),
    # No data.
    ({"Details": "(Empty)"}, '{d} = ""'),
    ({"Details|contains": "(empty)"}, '{d} = ""'),
    ({"Details": None}, '{d} = ""'),
    ({"Details": ""}, '{d} = "" nocase'),
    ({"Details|exists": True}, '{d} != ""'),
    ({"Details": ["(Empty)", "Cookie:"]}, '({d} = "" OR {d} = "Cookie:" nocase)'),
    (
        {"Details|contains": ["(Empty)", "Cookie:", "0x00000001"]},
        '({d} = "" OR {d} = /Cookie:/ nocase OR {d} = "1" nocase)',
    ),
    ({"Details|neq": ["(Empty)", "a"]}, '{d} != "" AND {d} != "a" nocase'),
    # Other text and numbers stay as they are.
    ({"Details": 3389}, '{d} = "3389" nocase'),
    ({"Details": "4"}, '{d} = "4" nocase'),
    ({"Details|startswith": "4"}, "{d} = /^4/ nocase"),
    ({"Details|contains": "0000042a"}, "{d} = /0000042a/ nocase"),
    ({"Details": "00000429"}, '{d} = "00000429" nocase'),
    ({"Details|contains": "(A;;0x1;;;LA)"}, r"{d} = /\(A;;0x1;;;LA\)/ nocase"),
    ({"Details|contains": "a -j 0x%p"}, "{d} = /a -j 0x%p/ nocase"),
    ({"Details|contains": "dwords"}, "{d} = /dwords/ nocase"),
    ({"Details|contains": "word"}, "{d} = /word/ nocase"),
    ({"Details": "0b)"}, '{d} = "0b)" nocase'),
    ({"Details|endswith": "1)"}, r"{d} = /1\)$/ nocase"),
    ({"Details|contains": "yyyx00000001"}, "{d} = /yyyx00000001/ nocase"),
    # A wildcard inside.
    ({"Details": "a*b?c"}, "{d} = /^a.*b.c$/ nocase"),
    ({"Details": "(Em*ty)"}, r"{d} = /^\(Em.*ty\)$/ nocase"),
    ({"Details|contains": "Binary*Data"}, "{d} = /Binary.*Data/ nocase"),
    ({"Details|contains": "is (Empty)"}, r"{d} = /is \(Empty\)/ nocase"),
    ({"Details|re": r"-1[0-9]{3}\\Software"}, r"{d} = /-1[0-9]{3}\\Software/"),
    ({"Details|re": "0x[0-9]"}, "{d} = /0x[0-9]/"),
    ({"Details|contains|windash": "0x00000001"}, '{d} = "1" nocase'),
]


@FORMATS
@pytest.mark.parametrize(("selection", "query"), DETAILS, ids=lambda each: str(each) if isinstance(each, dict) else "")
def test_details(selection: dict[str, Any], query: str, output_format: str):
    assert _convert(_rule(selection), output_format) == _expected(query.replace("{d}", "{e}" + DATA), output_format)


@FORMATS
@pytest.mark.parametrize(
    ("modifier", "value", "reason"),
    [
        *(
            (modifier, value, _part_of_a_number(repr(shown)))
            for modifier, value, shown in [
                ("|startswith", "DWORD", "DWORD*"),
                ("|contains", "qword (", "*qword (*"),
                ("|startswith", "DWORD (0x0000000", "DWORD (0x0000000*"),
                ("|startswith", "QWORD (0x00000000", "QWORD (0x00000000*"),
                ("|contains", "0x00000000-0x", "*0x00000000-0x*"),
                ("|contains", "0x0", "*0x0*"),
                ("|endswith", "01)", "*01)"),
                ("|endswith", "0000001)", "*0000001)"),
                ("", "DWORD (0x0000000?)", "DWORD (0x0000000?)"),
                ("", "DWORD*1)", "DWORD*1)"),
                ("", "DWORD (0x1)", "DWORD (0x1)"),
                ("", "DWORD (0x00000001", "DWORD (0x00000001"),
                ("", "DWORD (0x000000001)", "DWORD (0x000000001)"),
                ("", "QWORD (0x00000001)", "QWORD (0x00000001)"),
                ("", "DWORD 1", None),
                ("", "0x1", "0x1"),
                ("", "0x00000001", "0x00000001"),
                ("|startswith", "0x00000001", "0x00000001*"),
            ]
            if shown is not None
        ),
        ("", "Binary Data", BINARY),
        ("|contains", "binary data", BINARY),
        ("", ["a", "Binary Data"], BINARY),
        ("|re", r"DWORD \(0x0000000[12]\)", IN_A_RE),
        ("|re", r"\(Empty\)", IN_A_RE),
        ("|re|i", "qword", IN_A_RE),
        ("|re", "Binary Data", IN_A_RE),
        ("|re", "0x0000", IN_A_RE),
    ],
)
def test_details_that_are_refused(modifier: str, value: Any, reason: str, output_format: str):
    assert _error(_rule({f"Details{modifier}": value}), output_format) == f"Details {NOT_CONVERTED}{reason}"


def test_details_with_a_modifier_that_makes_several_values():
    query = _convert(_rule({"Details|contains|windash": "x -a"}))
    assert query == " OR ".join(f"{DATA} = /x {dash}a/ nocase" for dash in ("-", r"\/", "–", "—", "―"))
    rule = _rule({"Details": "x"})
    step = _expand(SigmaExpansion([SigmaString("(Empty)"), SigmaString("a")]))
    assert _error(rule, pipeline=step + _pipeline()) == (
        f"Details {NOT_CONVERTED}a number or (Empty) can't have a modifier that makes several values of one"
    )


@FORMATS
def test_details_can_be_compared_with_another_field(output_format: str):
    query = f'({{e}}{DATA} = {{e}}principal.process.file.full_path nocase AND {{e}}{DATA} != "")'
    assert _convert(_rule({"Details|fieldref": "Image"}), output_format) == _expected(query, output_format)


# --- Another product ------------------------------------------------------------------------------------------------

NUMBERS = 'additional.fields["Number"]'
assert DEFENDER.registry is not None
OTHER = dataclasses.replace(
    DEFENDER,
    name="Other",
    registry=dataclasses.replace(DEFENDER.registry, numbers=NUMBERS, default_is_unnamed=True),
)


@pytest.mark.parametrize(
    ("selection", "query"),
    [
        ({"Details": "DWORD (0x00000001)"}, '{n} = "1" nocase'),
        ({"Details": "a"}, '{d} = "a" nocase'),
        ({"Details|contains": ["0x00000001", "0x00000002", "a"]}, "{n} = /^1$|^2$/ nocase OR {d} = /a/ nocase"),
        ({"Details|contains|all": ["0x00000001", "a"]}, '{n} = "1" nocase AND {d} = /a/ nocase'),
        ({"Details|neq": ["DWORD (0x00000001)", "a"]}, '{n} != "1" nocase AND {d} != "a" nocase'),
        # The same number in two fields is two conditions.
        ({"Details": ["1", 1, "DWORD (0x00000001)"]}, '{n} = "1" nocase OR {d} = "1" nocase'),
        ({"Details": "(Empty)"}, '{d} = "" AND {n} = ""'),
        ({"Details": []}, '{d} = "" AND {n} = ""'),
        ({"Details|exists": True}, '({d} != "" OR {n} != "")'),
        ({"Details": ["(Empty)", "a"]}, '{d} = "a" nocase OR ({d} = "" AND {n} = "")'),
    ],
)
def test_a_product_with_a_field_for_numbers(selection: dict[str, Any], query: str):
    expected = query.replace("{n}", NUMBERS).replace("{d}", DATA)
    converted = _convert(_rule(selection), pipeline=_pipeline(product=OTHER))
    # How many parentheses there are around a part of an OR doesn't matter here.
    assert re.sub(r"[()]", "", converted) == re.sub(r"[()]", "", expected)
    for data, number in itertools.product(["", "a", "1"], ["", "1", "a"]):
        event: Event = {DATA: data, NUMBERS: number}
        assert compile_query(converted)(event) is compile_query(expected)(event), converted


DEFAULTS = {
    r"*\a\(Default)": (r"\\a\\(\(Default\))?$", [("a", ""), ("a", "(default)")], [("a", "b"), (r"a\b", "")]),
    r"*\a\(default)": (r"\\a\\(\(Default\))?$", [("a", ""), ("a", "(Default)")], [("a", "b")]),
    r"*\a\(Default)*": (r"\\a\\(\(Default\)|$)", [("a", ""), ("a", "(Default)x")], [("a", "b")]),
    "*(Default)": (r"(\(Default\)|\\)$", [("a", ""), ("a", "(Default)")], [("a", "b")]),
    "*(Default)*": (r"(\(Default\)|\\$)", [("a", ""), ("a", "(Default)x")], [("a", "b")]),
    r"*\a*(Default)": (r"\\a.*(\(Default\)|\\)$", [("a", ""), ("a", "(Default)")], [("a", "b")]),
    r"*\a?(Default)": (r"\\a.\(Default\)\\?$", [("a", "(Default)")], [("a", "")]),
    r"*\a(Default)": (r"\\a\(Default\)\\?$", [("a(Default)", "")], [("a", "")]),
    r"*\a": (r"\\a\\?$", [("a", "")], [("a", "b")]),
    "(Default)": (r"^\(Default\)\\?$", [], [("a", "")]),
}


@pytest.mark.parametrize("text", DEFAULTS)
def test_a_product_that_stores_the_default_value_without_a_name(text: str):
    pattern, found, missed = DEFAULTS[text]
    query = _convert(_rule({"TargetObject": text}), pipeline=_pipeline(product=OTHER))
    assert query == _on_target(f"{{p}} = /{pattern}/ nocase").replace("{e}", "")
    for (key, name), expected in [*((each, True) for each in found), *((each, False) for each in missed)]:
        assert compile_query(query)({KEY: rf"HKLM\{key}", NAME: name}) is expected


def test_the_default_value_in_a_cased_text():
    query = _convert(_rule({"TargetObject|cased": [r"*\(Default)", r"*\(default)"]}), pipeline=_pipeline(product=OTHER))
    assert query == _on_target(r"{p} = /\\(\(Default\))?$|\\\(default\)\\?$/").replace("{e}", "")


# --- fields, correlation rules and saved rules ----------------------------------------------------------------------

SET_RULE = r"""
title: Set
name: set
logsource: {category: registry_set, product: windows}
detection:
  sel: {TargetObject|endswith: '\a', Details: 'DWORD (0x00000001)'}
  condition: sel
"""
RENAME_RULE = r"""
title: Renamed
name: renamed
logsource: {category: registry_rename, product: windows}
detection:
  sel: {TargetObject|re: 'b'}
  condition: sel
"""
SET_LINES = [
    rf"{PATH.replace('{e}', '$event1.')} = /\\a\\?$/ nocase",
    f'$event1.{DATA} = "1" nocase',
]
SET_LINES = [" AND ".join(SET_LINES)]


def test_the_fields_of_a_rule():
    """A path becomes the key and the name of the value, in meta: and in outcome:."""
    rule = _rule({"Details": "a"}) | {"fields": ["TargetObject", "Details", "NewName"]}
    assert _convert(rule, "yara_l") == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n'
        f'    fields = "$event1.{KEY}, $event1.{NAME}, $event1.{DATA}, $event1.{KEY}, $event1.{NAME}"\n\n'
        f'  events:\n    $event1.{DATA} = "a" nocase\n\n  outcome:\n'
        f"    $field_target_registry_registry_key = array_distinct($event1.{KEY})\n"
        f"    $field_target_registry_registry_value_name = array_distinct($event1.{NAME})\n"
        f"    $field_target_registry_registry_value_data = array_distinct($event1.{DATA})\n\n"
        "  condition:\n    $event1\n}"
    )


def test_the_data_in_the_fields_of_a_rule_for_a_product_with_a_field_for_numbers():
    rule = _rule({KEY: "a"}) | {"fields": ["Details"]}
    assert _convert(rule, "yara_l", _pipeline(product=OTHER)) == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n'
        rf'    fields = "$event1.{DATA}, $event1.additional.fields[\"Number\"]"'
        f'\n\n  events:\n    $event1.{KEY} = "a" nocase\n\n  outcome:\n'
        f"    $field_target_registry_registry_value_data = array_distinct($event1.{DATA})\n"
        f"    $field_additional_fields_number_ = array_distinct($event1.{NUMBERS})\n\n"
        "  condition:\n    $event1\n}"
    )


def test_both_fields_get_the_event_variable_of_a_correlation_rule():
    rules = collection(
        SET_RULE, RENAME_RULE, correlation("temporal", "[set, renamed]", "[principal.hostname]", condition="")
    )
    group = "$group_principal_hostname = $event1.principal.hostname"
    renamed = f"{OLD_PATH.replace('{e}', '$event1.')} = /b/"
    assert CheckedBackend(_pipeline()).convert(rules, "yara_l") == [
        expected_rule(
            [*SET_LINES, group, *for_event(2, renamed, group)],
            "$event1 and $event2",
            match="$group_principal_hostname over 5m",
        )
    ]


@pytest.mark.parametrize(
    ("rule", "described"),
    [
        (correlation(rules="[set]", group_by="[TargetObject]"), "The group-by field 'TargetObject'"),
        (
            correlation(rules="[set]", group_by="[path]", more="  aliases: {path: {set: TargetObject}}\n"),
            "The field 'TargetObject' of the alias 'path'",
        ),
        (
            correlation("value_count", "[set]", "[principal.hostname]", condition="{field: TargetObject, gte: 2}"),
            "The condition's field 'TargetObject'",
        ),
    ],
    ids=["group-by", "alias", "field"],
)
def test_a_correlation_rule_cannot_use_the_path(rule: str, described: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        CheckedBackend(_pipeline()).convert(collection(SET_RULE, rule), "yara_l")
    assert str(error.value) == (
        f"{described} (in the rule 'set') maps to several fields ({KEY}, {NAME}), and only one can be used"
    )


def test_a_correlation_rule_can_use_the_key_and_the_data():
    rules = collection(SET_RULE, correlation("value_count", "[set]", f"[{KEY}]", condition="{field: Details, gte: 2}"))
    assert CheckedBackend(_pipeline()).convert(rules, "yara_l") == [
        expected_rule(
            [
                *SET_LINES,
                f'$event1.{DATA} != ""',
                f"$group_target_registry_registry_key = $event1.{KEY}",
            ],
            "$event1 and $value_count >= 2",
            match="$group_target_registry_registry_key over 5m",
            outcome=[f"$value_count = count_distinct($event1.{DATA})"],
        )
    ]


@pytest.mark.parametrize(
    ("selection", "saved"),
    [
        ({"Details|contains": ["0x00000001", "a"]}, {DATA: ["1", "*a*"]}),
        ({"Details|contains|all": ["0x00000001", "a"]}, {f"{DATA}|all": ["1", "*a*"]}),
        ({"Details": "(Empty)"}, {DATA: None}),
        ({"Details|endswith": r"\a"}, {f"{DATA}|endswith": r"\a"}),
        ({"Details|re": "a+"}, {f"{DATA}|re": "a+"}),
        ({"TargetObject": None}, {KEY: None}),
    ],
)
def test_a_saved_rule_converts_to_the_same_query(selection: dict[str, Any], saved: dict[str, Any]):
    rules = SigmaCollection.from_dicts([_rule(selection)])
    [query] = SecOpsBackend(_pipeline(prepend_metadata=True)).convert(rules)
    [converted] = rules.rules
    assert isinstance(converted, SigmaRule)
    detection = converted.to_dict()["detection"]["sel"]
    assert dict(detection) == saved
    for pipeline in (_pipeline(prepend_metadata=True), secops_udm_pipeline()):
        assert _convert(converted.to_dict(), pipeline=pipeline) == query


def test_a_rule_with_a_path_converts_again_but_cannot_be_saved():
    """Two fields and a pattern have no form in a Sigma rule."""
    rules = SigmaCollection.from_dicts([_rule({"TargetObject|contains": "a", "Details": "DWORD (0x00000001)"})])
    first = SecOpsBackend(_pipeline()).convert(rules)
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    with pytest.raises(SigmaValueError, match="RegistryPath"):
        rule.to_dict()
    assert SecOpsBackend(_pipeline()).convert(rules) == first


# --- The page -------------------------------------------------------------------------------------------------------


def _page_rows(heading: str) -> list[list[str]]:
    page = Path(__file__).parent.parent / "docs" / "edr-pipelines.md"
    section = page.read_text(encoding="utf-8").split(f"\n### {heading}\n")[1].split("\n#")[0]
    rows = [line.strip("| ").split(" | ") for line in section.splitlines() if line.startswith("| `")]
    assert rows
    return rows


def test_the_pages_table_of_roots():
    rows = [
        [name.removesuffix("\\") for cell in row for name in re.findall(r"`([^`]+)`", cell)]
        for row in _page_rows("Registry keys and values")
    ]
    assert [(row[0], sorted(row)) for row in rows] == [
        (spellings[0], sorted(spellings)) for spellings in (MACHINE, USER, CLASSES)
    ]


def test_the_pages_table_of_data():
    rows = _page_rows("Registry data")
    assert len(rows) == 3
    for written, searched in rows:
        query = _convert(_rule({"Details": written.strip("`")}))
        value = f'"{searched.strip("`")}" nocase' if searched.startswith("`") else '""'
        assert query == f"{DATA} = {value}"
