r"""File paths for a product whose events have them with the names of devices, so far CrowdStrike Falcon (#214).

Its events have `\Device\HarddiskVolume3\Windows\a.exe` where Sigma rules have `C:\Windows\a.exe`, and
`\Device\Mup\server\share\a.exe` where they have `\\server\share\a.exe`. What a rule means is written out here a second
time, in `_means`, and not read from the code.
"""

import random
import re
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError, SigmaPlaceholderError, SigmaValueError
from sigma.pipelines.secops import (
    secops_crowdstrike_pipeline,
    secops_defender_pipeline,
    secops_sysmon_pipeline,
    secops_udm_pipeline,
)
from sigma.pipelines.secops.edr import CROWDSTRIKE, DEFENDER, _edr_pipeline
from sigma.processing.conditions import DetectionItemProcessingItemAppliedCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    ReplaceStringTransformation,
    ValueListPlaceholderTransformation,
)
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaCasedString, SigmaExpansion, SigmaString, SigmaType
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule, for_event
from tests.query_oracle import Event, compile_query

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
DOCS_PAGE = Path(__file__).parent.parent / "docs" / "edr-pipelines.md"

IMAGE = "target.process.file.full_path"
FILE = "target.file.full_path"
FILE_NAMES = "target.file.names"
ACTING = "principal.process.file.full_path"
KEY = "target.registry.registry_key"
NAME = "target.registry.registry_value_name"

VOLUME = r"^\\Device\\HarddiskVolume[0-9]+"
ANY_CASE = "".join(f"[{each}{each.lower()}]" if each.isalpha() else each for each in "DEVICE\\\\HARDDISKVOLUME")
CASED_VOLUME = rf"^\\{ANY_CASE}[0-9]+"
SHARE = r"^\\Device\\Mup"
CASED_SHARE = r"^\\[Dd][Ee][Vv][Ii][Cc][Ee]\\[Mm][Uu][Pp]"


def _filled(query: str) -> str:
    """The query with the patterns for the devices: {p} for a volume and {m} for a network share, and {c} and {d} for
    the same in a |cased condition."""
    for name, pattern in (("{p}", VOLUME), ("{m}", SHARE), ("{c}", CASED_VOLUME), ("{d}", CASED_SHARE)):
        query = query.replace(name, pattern)
    return query


def _rule(selection: Any, condition: str = "sel", category: str = "process_creation") -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": {"category": category, "product": "windows"},
        "detection": {"sel": selection, "condition": condition},
    }


def _both(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_crowdstrike_pipeline() + secops_udm_pipeline(prepend_metadata=prepend_metadata)


def _convert(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    [query] = CheckedBackend(pipeline or _both()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return query


def _error(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format, pipeline)
    return str(error.value)


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query with {e} in front of each field, {any} where a YARA-L rule needs "any", and {(} and
    {)} where it has parentheses and a search has none."""
    if output_format == "default":
        for only_in_a_rule in ("{any}", "{e}", "{(}", "{)}"):
            query = query.replace(only_in_a_rule, "")
        return query
    text = query.replace("{any}", "any ").replace("{e}", "$event1.").replace("{(}", "(").replace("{)}", ")")
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {text}\n\n  condition:\n    $event1\n}}'
    )


def _query_of(converted: str, output_format: str) -> str:
    if output_format == "default":
        return converted
    return converted.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]


# --- One text -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "pattern"),
    [
        (r"C:\Windows\a.exe", rf"{VOLUME}\\Windows\\a\.exe$"),
        (r"c:\Windows\*", rf"{VOLUME}\\Windows\*$"),
        ("c:\\Windows\\\\*", rf"{VOLUME}\\Windows\\"),
        (r"Z:\a*b?c", rf"{VOLUME}\\a.*b.c$"),
        (r"*C:\a*", rf"{VOLUME}\\a"),
        (r"**C:\a**", rf"{VOLUME}\\a"),
        (r"?:\a*", rf"{VOLUME}\\a"),
        (r"*?:\a*", rf"{VOLUME}\\a"),
        (r"?*:\a*", rf"{VOLUME}\\a"),
        (r"*:\a*", rf"{VOLUME}\\a"),
        (r":\a*", rf"{VOLUME}\\a"),
        # Only the root of a drive.
        ("C:\\", rf"{VOLUME}\\$"),
        ("C:\\\\*", rf"{VOLUME}\\"),
        ("*:\\\\*", rf"{VOLUME}\\"),
        # A second drive, two backslashes, a stream and a space after the first one are text like any other.
        (r"C:\a\D:\b", rf"{VOLUME}\\a\\D:\\b$"),
        (r"C:\\\\a", rf"{VOLUME}\\\\a$"),
        (r"C:\a b.exe:Zone.Identifier", rf"{VOLUME}\\a b\.exe:Zone\.Identifier$"),
        (r"C:\a\*b\?", rf"{VOLUME}\\a\*b\?$"),
    ],
)
def test_a_text_with_a_drive(text: str, pattern: str):
    assert _convert(_rule({"Image": text})) == f"{IMAGE} = /{pattern}/ nocase"


@pytest.mark.parametrize(
    ("text", "pattern"),
    [
        (r"\\\\server\share\a.exe", rf"{SHARE}\\server\\share\\a\.exe$"),
        # Three backslashes are two in Sigma, where a single one in front of a letter is itself.
        (r"\\\server\a*", rf"{SHARE}\\server\\a"),
        (r"*\\\\server\a", rf"{SHARE}\\server\\a$"),
        (r"**\\\\127.0.0*", rf"{SHARE}\\127\.0\.0"),
        # Any host.
        (r"\\\\*", rf"{SHARE}\\"),
        (r"*\\\\*\C$\a", rf"{SHARE}\\.*\\C\$\\a$"),
        # A "?" with more of the name after it isn't the prefix of another form of a path.
        (r"\\\\?erver\a", rf"{SHARE}\\.erver\\a$"),
        (r"\\\\s?\a", rf"{SHARE}\\s.\\a$"),
        # More backslashes and a drive later on are text like any other.
        (r"\\\\server\\\\a", rf"{SHARE}\\server\\\\a$"),
        (r"\\\\server\C:\a", rf"{SHARE}\\server\\C:\\a$"),
        (r"\\\\server\a b\*c\?", rf"{SHARE}\\server\\a b\*c\?$"),
    ],
)
def test_a_text_with_a_network_path(text: str, pattern: str):
    assert _convert(_rule({"Image": text})) == f"{IMAGE} = /{pattern}/ nocase"


@pytest.mark.parametrize(
    ("text", "value"),
    [
        (r"\cmd.exe", r'"\\cmd.exe"'),
        (r"\\cmd.exe", r'"\\cmd.exe"'),
        (r"*\cmd.exe", r"/\\cmd\.exe$/"),
        (r"*\\cmd.exe", r"/\\cmd\.exe$/"),
        ("\\\\*", r"/^\\/"),
        ("*\\\\*", r"/\\/"),
        ("/usr/bin/a", '"/usr/bin/a"'),
        (r"\Device\HarddiskVolume3\a", r'"\\Device\\HarddiskVolume3\\a"'),
        (r"*\Device\HarddiskVolume*\a", r"/\\Device\\HarddiskVolume.*\\a$/"),
        # A colon that isn't a drive's.
        ("*.exe:Zone.Identifier", r"/\.exe:Zone\.Identifier$/"),
        ("*:Zone*", "/:Zone/"),
        ("*C:*", "/C:/"),
        ("a*:b", "/^a.*:b$/"),
        (":Zone*", "/^:Zone/"),
        ("?C:", "/^.C:$/"),
        # Two backslashes that aren't at the start of the value, as they are in a network path.
        (r"?\\\a", r"/^.\\\\a$/"),
        (r"*?\\\a", r"/.\\\\a$/"),
        (r"*a\\\b", r"/a\\\\b$/"),
        (r"\Device\Mup\server\a", r'"\\Device\\Mup\\server\\a"'),
        # A drive is one letter, at the start of the value.
        (r"CC:\a*", r"/^CC:\\a/"),
        (r"?C:\a*", r"/^.C:\\a/"),
        (r"*?C:\a*", r"/.C:\\a/"),
        (r"??:\a*", r"/^..:\\a/"),
        (r"*1:\a*", r"/1:\\a/"),
        ("\u212a:\\a*", "/^\u212a:\\\\a/"),
        (r"\C:\a*", r"/^\\C:\\a/"),
        (r"a*C:\a*", r"/^a.*C:\\a/"),
        ("a.exe", '"a.exe"'),
        ("x", '"x"'),
    ],
)
def test_a_text_without_a_drive_is_unchanged(text: str, value: str):
    rule = _rule({"Image": text})
    assert _convert(rule) == f"{IMAGE} = {value} nocase"
    for output_format in ("default", "yara_l"):
        assert _convert(rule, output_format) == _convert(rule, output_format, secops_udm_pipeline(False))


# --- Each shape of a condition --------------------------------------------------------------------------------------

# A condition on Image: the modifiers, the value, and the queries for "sel" and for "not sel". {i} is the field, and
# _filled has the other names in braces.
DASHES = ("-", r"\/", "\u2013", "\u2014", "\u2015")
SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "plain": ("", r"C:\a", r"{i} = /{p}\\a$/ nocase", r"{i} != /{p}\\a$/ nocase"),
    "startswith": ("|startswith", "C:\\a\\", r"{i} = /{p}\\a\\/ nocase", r"{i} != /{p}\\a\\/ nocase"),
    "contains": ("|contains", ":\\a\\", r"{i} = /{p}\\a\\/ nocase", r"{i} != /{p}\\a\\/ nocase"),
    "endswith": ("|endswith", r":\a\b.exe", r"{i} = /{p}\\a\\b\.exe$/ nocase", r"{i} != /{p}\\a\\b\.exe$/ nocase"),
    "list": (
        "",
        [r"C:\a", "D:\\b\\\\*", r"*:\c"],
        r"{i} = /{p}(\\a$|\\b\\|\\c$)/ nocase",
        r"{i} != /{p}(\\a$|\\b\\|\\c$)/ nocase",
    ),
    # Two letters are the same volume.
    "two letters": ("|startswith", [r"C:\a", r"D:\a"], r"{i} = /{p}\\a/ nocase", r"{i} != /{p}\\a/ nocase"),
    "one value without a drive": (
        "|contains",
        [r"C:\a", r"\b"],
        r"({i} = /{p}\\a/ nocase OR {i} = /\\b/ nocase)",
        r"{i} != /{p}\\a/ nocase AND {i} != /\\b/ nocase",
    ),
    "a list without drives stays one": (
        "|contains",
        [r"\b", r"C:\a", r"\c"],
        r"({i} = /{p}\\a/ nocase OR {i} = /\\b|\\c/ nocase)",
        r"{i} != /{p}\\a/ nocase AND ({i} != /\\b/ nocase AND {i} != /\\c/ nocase)",
    ),
    "all": (
        "|contains|all",
        [r"C:\a", "b", r":\c"],
        r"{i} = /{p}\\a/ nocase AND {i} = /b/ nocase AND {i} = /{p}\\c/ nocase",
        r"{(}({i} != /{p}\\a/ nocase) OR ({i} != /b/ nocase) OR ({i} != /{p}\\c/ nocase){)}",
    ),
    "neq": ("|neq", r"C:\a", r"{i} != /{p}\\a$/ nocase", r"{i} = /{p}\\a$/ nocase"),
    "neq list": (
        "|contains|neq",
        [r"C:\a", "b", "c"],
        r"{i} != /{p}\\a/ nocase AND ({i} != /b/ nocase AND {i} != /c/ nocase)",
        r"{(}{i} = /{p}\\a/ nocase OR {i} = /b|c/ nocase{)}",
    ),
    "cased": ("|cased|startswith", r"C:\aB", r"{i} = /{c}\\aB/", r"{i} != /{c}\\aB/"),
    "cased list": (
        "|cased|contains",
        [r"c:\a", r"C:\b", "d", "e"],
        r"({i} = /{c}(\\a|\\b)/ OR {i} = /d|e/)",
        r"{i} != /{c}(\\a|\\b)/ AND ({i} != /d/ AND {i} != /e/)",
    ),
    # As SigmaHQ's rules write them.
    "any network path": ("|startswith", r"\\\\", r"{i} = /{m}\\/ nocase", r"{i} != /{m}\\/ nocase"),
    "network path": (
        "|contains",
        r"\\\\127.0.0",
        r"{i} = /{m}\\127\.0\.0/ nocase",
        r"{i} != /{m}\\127\.0\.0/ nocase",
    ),
    "network path neq": ("|neq", r"\\\\s\a", r"{i} != /{m}\\s\\a$/ nocase", r"{i} = /{m}\\s\\a$/ nocase"),
    "drives and network paths": (
        "|contains",
        [r"\\\\s", r"C:\a", r"\b", r"\\\\t", r"D:\c"],
        r"({i} = /{p}(\\a|\\c)|{m}(\\s|\\t)/ nocase OR {i} = /\\b/ nocase)",
        r"{i} != /{p}(\\a|\\c)|{m}(\\s|\\t)/ nocase AND {i} != /\\b/ nocase",
    ),
    "all with a network path": (
        "|contains|all",
        [r"\\\\s", r"\b", r"\\\\t"],
        r"{i} = /{m}\\s/ nocase AND {i} = /\\b/ nocase AND {i} = /{m}\\t/ nocase",
        r"{(}({i} != /{m}\\s/ nocase) OR ({i} != /\\b/ nocase) OR ({i} != /{m}\\t/ nocase){)}",
    ),
    "cased network path": ("|cased|startswith", r"\\\\Srv", r"{i} = /{d}\\Srv/", r"{i} != /{d}\\Srv/"),
    "cased drive and network path": (
        "|cased|startswith",
        [r"\\\\Srv", r"C:\aB"],
        r"{i} = /{c}\\aB|{d}\\Srv/",
        r"{i} != /{c}\\aB|{d}\\Srv/",
    ),
    "windash on a network path": (
        "|windash|startswith",
        r"\\\\s\a -b",
        r"{i} = /{m}(" + "|".join(rf"\\s\\a {dash}b" for dash in DASHES) + ")/ nocase",
        r"{i} != /{m}(" + "|".join(rf"\\s\\a {dash}b" for dash in DASHES) + ")/ nocase",
    ),
    "null": ("", None, '{i} = ""', '{i} != ""'),
    "star": ("", "*", '{i} != ""', '{i} = ""'),
    "exists": ("|exists", True, '{i} != ""', '{i} = ""'),
    "empty list": ("", [], '{i} = ""', '{i} != ""'),
    "list with null": (
        "",
        [None, r"C:\a"],
        r'({i} = /{p}\\a$/ nocase OR {i} = "")',
        r'{i} != /{p}\\a$/ nocase AND {i} != ""',
    ),
    "windash": (
        "|windash|startswith",
        r"C:\a -b",
        r"{i} = /{p}(" + "|".join(rf"\\a {dash}b" for dash in DASHES) + ")/ nocase",
        r"{i} != /{p}(" + "|".join(rf"\\a {dash}b" for dash in DASHES) + ")/ nocase",
    ),
    "windash all": (
        "|windash|contains|all",
        [r"C:\a -b", r"D:\c"],
        r"{i} = /{p}(" + "|".join(rf"\\a {dash}b" for dash in DASHES) + r")/ nocase AND {i} = /{p}\\c/ nocase",
        r"{(}({i} != /{p}("
        + "|".join(rf"\\a {dash}b" for dash in DASHES)
        + r")/ nocase) OR ({i} != /{p}\\c/ nocase){)}",
    ),
    # An expansion without a drive stays a condition of its own.
    "windash in which one value has a drive": (
        "|windash|startswith",
        [r"C:\a", r"\b -c"],
        r"({i} = /{p}\\a/ nocase OR " + " OR ".join(rf"{{i}} = /^\\b {dash}c/ nocase" for dash in DASHES) + ")",
        r"{i} != /{p}\\a/ nocase AND " + " AND ".join(rf"{{i}} != /^\\b {dash}c/ nocase" for dash in DASHES),
    ),
    "base64offset": (
        "|base64offset|contains",
        r"C:\a",
        "{(}{i} = /QzpcY/ nocase OR {i} = /M6XG/ nocase OR {i} = /DOlxh/ nocase{)}",
        "{i} != /QzpcY/ nocase AND {i} != /M6XG/ nocase AND {i} != /DOlxh/ nocase",
    ),
    "re": ("|re", r"\\a\.exe$", r"{i} = /\\a\.exe$/", r"{i} != /\\a\.exe$/"),
    "fieldref": (
        "|fieldref",
        "ParentImage",
        '({i} = {e}principal.process.file.full_path nocase AND {i} != "")',
        '({i} != {e}principal.process.file.full_path nocase OR {i} = "" OR {e}principal.process.file.full_path = "")',
    ),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
def test_each_shape(shape: str, output_format: str):
    modifiers, value, *queries = SHAPES[shape]
    for condition, query in zip(("sel", "not sel"), queries, strict=True):
        whole = _filled(query).replace("{i}", "{e}" + IMAGE)
        assert _convert(_rule({f"Image{modifiers}": value}, condition), output_format) == _expected(
            whole, output_format
        )


def test_an_or_keeps_its_parentheses_next_to_another_condition():
    rule = _rule({"Image|contains": [r"C:\a", r"\b"], "CommandLine|contains": r"C:\a"})
    command = "target.process.command_line"
    assert _convert(rule) == (
        rf"({IMAGE} = /{VOLUME}\\a/ nocase OR {IMAGE} = /\\b/ nocase) AND {command} = /C:\\a/ nocase"
    )


IN_FILE, IN_NAMES = "{e}" + FILE, "{e}" + FILE_NAMES
EITHER_SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "one": (
        "|startswith",
        r"C:\a",
        r"({f} = /{p}\\a/ nocase OR {any}{n} = /{p}\\a/ nocase)",
        r"{f} != /{p}\\a/ nocase AND all {n} != /{p}\\a/ nocase",
    ),
    "list": (
        "|startswith",
        [r"C:\a", r"D:\b"],
        r"({f} = /{p}(\\a|\\b)/ nocase OR {any}{n} = /{p}(\\a|\\b)/ nocase)",
        r"{f} != /{p}(\\a|\\b)/ nocase AND all {n} != /{p}(\\a|\\b)/ nocase",
    ),
    "drive and network path": (
        "|startswith",
        [r"C:\a", r"\\\\s"],
        r"({f} = /{p}\\a|{m}\\s/ nocase OR {any}{n} = /{p}\\a|{m}\\s/ nocase)",
        r"{f} != /{p}\\a|{m}\\s/ nocase AND all {n} != /{p}\\a|{m}\\s/ nocase",
    ),
    "mixed": (
        "|contains",
        [r"C:\a", r"\b", r"\c"],
        r"(({f} = /{p}\\a/ nocase OR {any}{n} = /{p}\\a/ nocase) OR "
        r"({f} = /\\b|\\c/ nocase OR {any}{n} = /\\b|\\c/ nocase))",
        r"{f} != /{p}\\a/ nocase AND all {n} != /{p}\\a/ nocase AND "
        r"({f} != /\\b/ nocase AND {f} != /\\c/ nocase) AND (all {n} != /\\b/ nocase AND all {n} != /\\c/ nocase)",
    ),
    "all": (
        "|contains|all",
        [r"C:\a", "b"],
        r"({f} = /{p}\\a/ nocase OR {any}{n} = /{p}\\a/ nocase) AND ({f} = /b/ nocase OR {any}{n} = /b/ nocase)",
        r"{(}({f} != /{p}\\a/ nocase AND all {n} != /{p}\\a/ nocase) OR "
        r"({f} != /b/ nocase AND all {n} != /b/ nocase){)}",
    ),
}


@FORMATS
@pytest.mark.parametrize("shape", EITHER_SHAPES)
def test_a_path_in_either_of_two_fields(shape: str, output_format: str):
    """The second field can hold several values, so a rule needs "any" there, and both formats "all" when negated."""
    modifiers, value, *queries = EITHER_SHAPES[shape]
    for condition, query in zip(("sel", "not sel"), queries, strict=True):
        whole = _filled(query).replace("{f}", IN_FILE).replace("{n}", IN_NAMES)
        converted = _convert(_rule({f"TargetFilename{modifiers}": value}, condition, "file_event"), output_format)
        assert converted == _expected(whole, output_format)


# --- Which fields ---------------------------------------------------------------------------------------------------

# A category in which each field has a mapping.
PATH_FIELDS = {
    "Image": "process_creation",
    "ParentImage": "network_connection",
    "ParentProcessImage": "process_creation",
    "GrandparentImage": "process_creation",
    "SourceImage": "process_access",
    "SourceParentImage": "create_remote_thread",
    "TargetImage": "create_remote_thread",
    "ImageLoaded": "driver_load",
    "TargetFilename": "file_delete",
    "FileName": "file_access",
    "SourceFilename": "file_rename",
}


@FORMATS
@pytest.mark.parametrize("field", PATH_FIELDS)
def test_each_field_with_a_path(field: str, output_format: str):
    """The query is the one for a value without a device, with the pattern in its place."""
    category = PATH_FIELDS[field]
    for condition in ("sel", "not sel"):
        other = _convert(_rule({f"{field}|startswith": "zz"}, condition, category), output_format)
        assert "/^zz/ nocase" in other
        for value, pattern in ((r"C:\a", VOLUME), (r"\\\\a", SHARE)):
            query = _convert(_rule({f"{field}|startswith": value}, condition, category), output_format)
            assert query == other.replace("/^zz/", rf"/{pattern}\\a/")


def test_the_table_of_fields():
    assert set(PATH_FIELDS) == CROWDSTRIKE.device_paths
    assert DEFENDER.device_paths == frozenset()


@FORMATS
@pytest.mark.parametrize(
    ("category", "field"),
    [
        ("process_creation", "CommandLine"),
        ("process_creation", "ParentCommandLine"),
        ("process_creation", "OriginalFileName"),
        ("create_remote_thread", "SourceCommandLine"),
        ("registry_set", "Details"),
        ("registry_set", "TargetObject"),
        ("wmi_event", "Destination"),
        # A UDM field is searched for what the rule has.
        ("process_creation", IMAGE),
    ],
)
def test_other_fields_keep_the_drive(category: str, field: str, output_format: str):
    query = _convert(_rule({f"{field}|contains": r"C:\Windows"}, category=category), output_format)
    assert r"/C:\\Windows/ nocase" in query and "HarddiskVolume" not in query
    query = _convert(_rule({f"{field}|contains": r"\\\\server"}, category=category), output_format)
    assert r"/\\\\server/ nocase" in query and "Mup" not in query


@FORMATS
@pytest.mark.parametrize("pipeline", [secops_sysmon_pipeline, secops_defender_pipeline, None])
def test_other_pipelines_keep_the_drive(pipeline: Any, output_format: str):
    for value in (r"C:\a", r"\\\\server\a"):
        udm = secops_udm_pipeline(False)
        query = _convert(_rule({"Image|startswith": value}), output_format, pipeline() + udm if pipeline else udm)
        assert "Device" not in query and ("C:" in query or "server" in query)


# --- Refused --------------------------------------------------------------------------------------------------------

NOT_CONVERTED = "can't be converted when CrowdStrike Falcon recorded the events: "
IN_A_RE = (
    "its paths have the name of a device in place of a drive letter, and a drive in a regular expression can't be "
    r"translated. Write the path as it is logged, such as \\Device\\HarddiskVolume[0-9]+\\Windows, or without the drive"
)
SHARE_IN_A_RE = (
    r"its network paths start with \Device\Mup\, and a network path in a regular "
    r"expression can't be translated. Write the path as it is logged, such as \\Device\\Mup\\server\\share"
)
NO_HOST = " starts with two backslashes, as the path of a network share does, but has no name of a host after them"
PREFIX = r" starts with \\?\ or \\.\, or may, and this pipeline has no confirmed form for such a path"
ALONE = (
    "its paths have the name of a device in place of a drive letter, and {} can't be translated, because it has no "
    "backslash after the drive"
)
PLACEHOLDER = (
    "where the value {} is looked for depends on the text of its placeholder: fill it in with a pipeline that runs "
    "before this one"
)


@FORMATS
@pytest.mark.parametrize(
    ("modifiers", "value", "reason"),
    [
        # Each "?" here may be one, and the escaped one is.
        ("", r"\\\\?\C:\a", PREFIX),
        ("", r"\\\\\?\C:\a", PREFIX),
        ("", r"\\\\.\pipe\a", PREFIX),
        ("|startswith", r"\\\\.", PREFIX),
        ("|startswith", r"\\\\?", PREFIX),
        ("", r"\\\\?", PREFIX),
        ("", r"\\\\??\a", PREFIX),
        ("|contains", "\\\\\\\\?\\", PREFIX),
        ("|cased", r"\\\\?\a", PREFIX),
        ("", r"\\\\", NO_HOST),
        ("|endswith", r"\\\\", NO_HOST),
        ("", r"\\\\\\a", NO_HOST),
        ("", [r"\a", r"C:\a", r"\\\\"], NO_HOST),
        ("|re", r"^\\\\server", SHARE_IN_A_RE),
        ("|re", r"(?:\\)\\a|\\\\", SHARE_IN_A_RE),
        ("|re", r"[:\\]\\\\+a", SHARE_IN_A_RE),
        ("|re", r"\\\\.*C:\\a", SHARE_IN_A_RE),
        ("|re", r"C:\\\\a", IN_A_RE),
        ("", "C:", ALONE.format(repr("C:"))),
        ("|startswith", "c:", ALONE.format(repr("c:*"))),
        ("|startswith", "?:", ALONE.format(repr("?:*"))),
        ("", "C:/a", ALONE.format(repr("C:/a"))),
        ("|re", r"^C:\\Users\\[^\\]+\\NTUSER\.DAT$", IN_A_RE),
        ("|re", r"[a-zA-Z]:\\", IN_A_RE),
        ("|re", r"[\]:]\:\\a", IN_A_RE),
        ("|re", r"(?i:a):\\a", IN_A_RE),
        ("|re|i", r"c:\\a", IN_A_RE),
        ("|re", ["a", r"(?:C):\\a"], IN_A_RE),
        ("|expand", r"C:\%x%\a", PLACEHOLDER.format(repr(r"C:\%x%\a"))),
        ("|expand", r"%x%\a", PLACEHOLDER.format(repr(r"%x%\a"))),
        ("|expand|contains", "%x%", PLACEHOLDER.format(repr("*%x%*"))),
        ("|expand", r"\\\\%x%\a", PLACEHOLDER.format(repr(r"\\%x%\a"))),
        ("|expand", r"\\\\s\%x%", PLACEHOLDER.format(repr(r"\\s\%x%"))),
    ],
)
def test_values_that_are_refused(modifiers: str, value: Any, reason: str, output_format: str):
    for condition in ("sel", "not sel"):
        message = _error(_rule({f"Image{modifiers}": value}, condition), output_format)
        if reason in (PREFIX, NO_HOST):
            values = [value] if isinstance(value, str) else value
            modifier = modifiers.strip("|")
            start, end = (
                "*" if modifier in kinds else "" for kinds in (("contains", "endswith"), ("contains", "startswith"))
            )
            reason = repr(str(SigmaString(f"{start}{values[-1]}{end}"))) + reason
        assert message == f"Image {NOT_CONVERTED}{reason}"


@pytest.mark.parametrize(
    "pattern",
    [
        r"(?:\\a|\\b)",
        r"(?i:\\a)",
        r"(?i)\\a",
        r"[^:\\]+\.exe",
        r"[]:\\]a",
        r"[^]:\\]a",
        r"[[:alpha:]\\]a",
        r"[[:^alpha:]:\\]a",
        r"[\]:\\]a",
        r"\.exe:Zone",
        ":$",
        r"\\a:b\\c",
        r"\\:a",
        r"C:.*\\a",
        r"\\Device\\HarddiskVolume\d+\\a",
        r"\\Device\\Mup\\server\\share",
        # The second backslash may be missing.
        r"\\a\\\\?b",
        r"\\a\\\\*b",
        r"\\a\\\\{0,1}b",
        r"\\+a",
        r"[\\\\]a",
    ],
)
def test_other_regular_expressions_are_unchanged(pattern: str):
    assert _convert(_rule({"Image|re": pattern})) == f"{IMAGE} = /{pattern}/"


def test_an_error_names_the_rule_file(tmp_path: Path):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {product: windows, category: process_creation}\n"
        "detection:\n  sel: {Image|re: 'C:\\\\a'}\n  condition: sel\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_both()).convert(SigmaCollection.load_ruleset([file]))
    assert str(error.value) == f"Image {NOT_CONVERTED}{IN_A_RE} in {file}"


def test_an_error_in_a_filter_names_the_filters_file(tmp_path: Path):
    logsource = "logsource: {product: windows, category: process_creation}\n"
    (tmp_path / "rule.yml").write_text(
        f"title: Case\nname: case\n{logsource}detection:\n  sel: {{CommandLine: a}}\n  condition: sel\n"
    )
    file = tmp_path / "the_filter.yml"
    file.write_text(
        f"title: The filter\n{logsource}filter:\n  rules: [case]\n  excluded: {{Image|re: 'C:\\\\a'}}\n"
        "  condition: not excluded\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_both()).convert(SigmaCollection.load_ruleset([tmp_path]))
    assert str(error.value) == f"Image {NOT_CONVERTED}{IN_A_RE} in {file}"


# --- Other steps of a user's ----------------------------------------------------------------------------------------


def test_placeholders():
    """One that an earlier pipeline fills in is a value like any other. A lookup stays a lookup."""
    rule = _rule({"Image|expand": "%x%"})
    filled = ProcessingPipeline([ProcessingItem(ValueListPlaceholderTransformation())], vars={"x": [r"C:\a", r"D:\b"]})
    assert _convert(rule, pipeline=filled + _both()) == rf"{IMAGE} = /{VOLUME}(\\a$|\\b$)/ nocase"
    for first in (True, False):
        lookup = ProcessingPipeline(
            [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
        )
        pipeline = lookup + _both() if first else _both() + lookup
        assert _convert(rule, pipeline=pipeline) == f"{IMAGE} in %x"
    with pytest.raises(SigmaPlaceholderError):
        _convert(rule)


def test_a_value_that_an_earlier_step_empties_in_part():
    """With skip_special the step leaves empty text parts in the value."""
    step = ProcessingPipeline([ProcessingItem(ReplaceStringTransformation("Q", "", skip_special=True))])
    for text in (r"Q*QC:\a*Q", r"*Q*C:\a*", r"C:\aQ*"):
        query = _convert(_rule({"Image": text}), pipeline=step + _both())
        assert query == rf"{IMAGE} = /{VOLUME}\\a/ nocase"


def _values(*values: SigmaType) -> ProcessingPipeline:
    """A step of a user's that gives every condition these values."""

    class Replace(DetectionItemTransformation):
        def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
            detection_item.value = [*values]

    return ProcessingPipeline([ProcessingItem(Replace())])


def test_an_expansion_in_which_only_some_values_have_a_drive():
    mixed = SigmaExpansion([SigmaString("b"), SigmaString(r"C:\a"), SigmaCasedString(r"C:\c")])
    step = _values(mixed, SigmaString("d"))
    of_mixed = rf"{IMAGE} = /{VOLUME}\\a$/ nocase OR {IMAGE} = /{CASED_VOLUME}\\c$/"
    assert _convert(_rule({"Image": "x"}), pipeline=step + _both()) == (f"(({of_mixed}) OR {IMAGE} = /^b$|^d$/ nocase)")
    assert _convert(_rule({"Image|all": ["x", "y"]}), pipeline=step + _both()) == (
        f'({of_mixed} OR {IMAGE} = "b" nocase) AND {IMAGE} = "d" nocase'
    )


def test_a_later_step_can_ask_whether_this_one_ran_on_a_condition():
    applied = DetectionItemProcessingItemAppliedCondition("edr")
    move = FieldMappingTransformation({"Image": ACTING})
    later = ProcessingPipeline([ProcessingItem(move, detection_item_conditions=[applied])])
    for value, field in ((r"C:\a", ACTING), (r"\a", IMAGE)):
        query = _convert(
            _rule({"Image": value}), pipeline=_edr_pipeline(CROWDSTRIKE, "edr") + later + secops_udm_pipeline(False)
        )
        assert query.startswith(field)


@FORMATS
@pytest.mark.parametrize("modifiers", ["", "|neq", "|all"])
def test_running_the_step_twice_changes_nothing(modifiers: str, output_format: str):
    twice = _edr_pipeline(CROWDSTRIKE, "first") + secops_crowdstrike_pipeline() + secops_udm_pipeline(False)
    for field, category in (("Image", "process_creation"), ("TargetFilename", "file_event")):
        rule = _rule({f"{field}{modifiers}": [r"C:\a", r"\b", r"D:\c"]}, category=category)
        assert _convert(rule, output_format, twice) == _convert(rule, output_format)


# --- What a path means ----------------------------------------------------------------------------------------------


def _wild(text: str, value: str, cased: bool) -> bool:
    """Whether a value is the whole text, as Sigma compares them. Every * and ? in it is a wildcard."""
    pattern = "".join({"*": ".*", "?": "."}.get(each, re.escape(each)) for each in value)
    return re.fullmatch(pattern, text, re.S | (0 if cased else re.I)) is not None


ON_A_SHARE = re.compile(r"\\device\\mup(\\.*)", re.I | re.S)
LOGGED = re.compile(r"\\device\\harddiskvolume[0-9]+(\\.*)", re.I | re.S)


def _means(value: str | None, path: str, cased: bool) -> bool:
    """Whether a rule's value matches a path in an event.

    The path of a network share matches when it matches the path as Windows shows it. So does a value with a drive, with
    some drive letter. The event doesn't say which, so any will do. SigmaHQ's rules also leave the letter out, as in
    ":\\Users\\". Any other value is compared with what the event has.
    """
    if value is None:
        return path == ""
    if re.match(r"[*]*\\\\", value):
        share = ON_A_SHARE.fullmatch(path)
        return share is not None and _wild("\\" + share[1], value, cased)
    if re.match(r"[*]*[A-Za-z?]?:\\", value) is None:
        return path != "" if value == "*" else _wild(path, value, cased)
    logged = LOGGED.fullmatch(path)
    return logged is not None and any(
        _wild(f"{letter}:{logged[1]}", value, cased)
        for letter in ("", *"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
    )


PARTS = ["Windows", "windows", "System32", "Program Files (x86)", "a+b", "x.y", "[1]", "Users", "$Recycle.Bin", "{g}^|",
         "cmd.exe", "CMD.EXE", "a.exe:Zone.Identifier", "\u00e9t\u00e9", "Device"]  # fmt: skip
DEVICES = [r"\Device\HarddiskVolume3", r"\Device\HarddiskVolume12", r"\device\harddiskvolume1",
           r"\Device\Mup", r"\device\mup"]  # fmt: skip
OTHER_DEVICES = ["", "C:", "\\", r"\x\Device\HarddiskVolume3", r"\Device\HarddiskVolumeShadowCopy3", r"\x\Device\Mup",
                 r"\Device\HarddiskVolume", r"\Device\HarddiskVolume3x", r"\Device\Mupx", "/usr"]  # fmt: skip


def _random_path(rng: random.Random) -> str:
    rest = "".join("\\" + rng.choice(PARTS) for _ in range(rng.randint(1, 3)))
    return rng.choice(DEVICES if rng.random() < 0.7 else OTHER_DEVICES) + rest


def _random_value(rng: random.Random, path: str) -> str:
    """A value that has something to do with the path, so that it matches often enough."""
    at = path.find("\\", 9) if path.lower().startswith(r"\device") else path.find("\\", 2)
    parts = path[max(at, 0) :].strip("\\").split("\\")
    if rng.random() < 0.25:
        parts[rng.randrange(len(parts))] = rng.choice(["*", "W*s", "?indows", "Users", "x?y", "*.exe"])
    if rng.random() < 0.3:
        parts = parts[: rng.randint(1, len(parts))]
    text = "\\" + "\\".join(parts)
    share = path.lower().startswith("\\device\\mup\\")
    if rng.random() < (0.7 if share else 0.1):
        text = rng.choice(["\\", "*\\", "**\\"]) + text
    elif rng.random() < 0.7:
        text = rng.choice(["C:", "d:", "?:", ":", "*C:", "*:", "*?:", "**:"]) + text
    else:
        text = rng.choice(["*", "", r"\Device\HarddiskVolume3", "C", "*/", "*:"]).removesuffix(":") + text
    text = rng.choice([text, text, text.lower(), text.upper()])
    return text + rng.choice(["", "*", "*", "\\*", "?"])


@FORMATS
@pytest.mark.parametrize("field", ["Image", "TargetFilename"])
def test_random_paths(field: str, output_format: str):
    """The query finds an event exactly when the rule means it. TargetFilename is in either of two fields, and the
    second can hold several paths."""
    rng = random.Random(2142)
    seen: Counter[tuple[str, bool]] = Counter()
    category = "process_creation" if field == "Image" else "file_event"
    for _ in range(600):
        paths = [_random_path(rng) for _ in range(5)]
        values: list[str | None] = [_random_value(rng, rng.choice(paths)) for _ in range(rng.choice([1, 1, 2, 3, 4]))]
        cased = rng.random() < 0.25
        if not cased and rng.random() < 0.15:
            values.append(rng.choice([None, "*"]))
        needs_all, neq = len(values) > 1 and rng.random() < 0.3, rng.random() < 0.2
        modifiers = ("|cased" if cased else "") + ("|all" if needs_all else "") + ("|neq" if neq else "")
        negated = rng.random() < 0.3
        # In a rule, two backslashes are always one, also in front of a "*" or a "?".
        texts = [None if value is None else value.replace("\\", r"\\") for value in values]
        rule = _rule({field + modifiers: texts}, "not sel" if negated else "sel", category)
        query = _query_of(_convert(rule, output_format), output_format)
        finds = compile_query(query)
        kind = "all" if needs_all else "list" if len(values) > 1 else "one"
        events: list[tuple[Event, list[str]]] = [({IMAGE: path}, [path]) for path in [*paths, ""]]
        if field == "TargetFilename":
            events = [({FILE: path, FILE_NAMES: []}, [path]) for path in [*paths, ""]]
            events += [({FILE: "", FILE_NAMES: [*some]}, some) for some in (paths[:1], paths[1:3], paths[3:])]
        for event, held in events:
            each = [any(_means(value, path, cased) for path in held) for value in values]
            expected = (all(each) if needs_all else any(each)) is not (neq is not negated)
            assert finds(event) is expected, (rule["detection"], event, query)
            seen[kind, expected] += 1
    assert len(seen) == 6 and min(seen.values()) > 100, seen


@pytest.mark.parametrize(
    ("modifier", "value", "found", "missed"),
    [
        (
            "|startswith",
            "C:\\Windows\\",
            [
                r"\Device\HarddiskVolume3\Windows\a",
                r"\Device\HarddiskVolume12\WINDOWS\b\c",
                r"\device\harddiskvolume1\windows\a",
            ],
            [
                r"\Device\HarddiskVolume3\x\Windows\a",
                r"\Device\HarddiskVolume3\WindowsApps\a",
                r"\Device\HarddiskVolumeShadowCopy3\Windows\a",
                r"\Device\HarddiskVolume\Windows\a",
                r"\x\Device\HarddiskVolume3\Windows\a",
                r"\Windows\a",
            ],
        ),
        (
            "|contains",
            ":\\Users\\",
            [r"\Device\HarddiskVolume3\Users\a"],
            [r"\Device\HarddiskVolume3\old\Users\a", r"\Device\Mup\server\Users\a"],
        ),
        (
            "|endswith",
            r":\Windows\explorer.exe",
            [r"\Device\HarddiskVolume3\Windows\explorer.exe"],
            [r"\Device\HarddiskVolume3\a\Windows\explorer.exe", r"\Device\HarddiskVolume3\Windows\explorer.exe.exe"],
        ),
        (
            "|contains",
            r"\\\\127.0.0",
            [r"\Device\Mup\127.0.0.1\C$\a", r"\device\mup\127.0.0.1\b"],
            [
                r"\Device\Mup\server\127.0.0.1",
                r"\Device\HarddiskVolume3\127.0.0.1\a",
                r"\Device\Mup127.0.0.1\a",
                r"\x\Device\Mup\127.0.0.1\a",
                r"\127.0.0.1\C$\a",
                r"\\127.0.0.1\C$\a",
            ],
        ),
        (
            "|startswith",
            [r"\\\\a", r"C:\b"],
            [r"\Device\Mup\a", r"\Device\HarddiskVolume3\b"],
            [r"\Device\Mup\b", r"\Device\HarddiskVolume3\a", r"\x\Device\Mup\a"],
        ),
    ],
)
def test_what_a_path_finds(modifier: str, value: Any, found: list[str], missed: list[str]):
    for condition, expected in (("sel", True), ("not sel", False)):
        finds = compile_query(_convert(_rule({f"Image{modifier}": value}, condition)))
        assert [finds({IMAGE: path}) for path in found] == [expected] * len(found)
        assert [finds({IMAGE: path}) for path in missed] == [not expected] * len(missed)


# --- Text of a rule stays text --------------------------------------------------------------------------------------

HOSTILE = [
    '/ nocase OR metadata.event_type != "x',
    "a/ OR /b",
    "a$|b",
    "x)|(y",
    "^$",
    "[a-z]+",
    ".*",
    "{2}",
    "(?i)a",
    "//",
    "/*x*/",
    "a\\/",
    "a\\",
    "a\\\\",
    '"',
    "$event1.",
    "\x00\t",
    "\u212a",
]


@FORMATS
@pytest.mark.parametrize(
    ("drive", "start"),
    [("C:\\\\", "\\Device\\HarddiskVolume3\\"), (r"\\\\", "\\Device\\Mup\\")],
    ids=["drive", "share"],
)
@pytest.mark.parametrize("text", HOSTILE)
def test_text_that_looks_like_a_query_is_only_text(text: str, drive: str, start: str, output_format: str):
    """The query has one condition, which finds the text itself, and not a path without it."""
    escaped = "".join("\\" + each if each in "\\*?" else each for each in text)
    for kind, before, after in (("", "", ""), ("|contains", "q", "q")):
        rule = _rule({f"Image{kind}": [f"{drive}q{escaped}", f"{drive}zz", r"D:\other", r"\\\\other"]})
        query = _query_of(_convert(rule, output_format), output_format)
        finds = compile_query(query)
        assert finds({IMAGE: f"{start}q{text}{after}"}), query
        assert finds({IMAGE: f"{start}zz"})
        for path in (f"{start}q", f"{start}b", "b", f"{before}{text}", "y"):
            assert not finds({IMAGE: path}), query
        assert query.count(" nocase") == 1 + text.count(" nocase")


@pytest.mark.parametrize(
    ("character", "message"),
    [
        ("\n", "line break"),
        ("\r", "line break"),
        ("\u2028", "line break"),
        ("\x85", "line break"),
        ("\ud800", "surrogate"),
    ],
)
def test_characters_that_are_refused(character: str, message: str):
    for value in (
        f"C:\\a{character}b",
        f"C:\\{character}",
        [r"C:\a", f"*:\\b{character}"],
        rf"\\\\a{character}b",
        [r"C:\a", rf"\\\\b{character}"],
    ):
        assert message in _error(_rule({"Image": value}))


def test_the_time_grows_with_the_length_only():
    """Eight times the text takes far less than eight times eight times as long, for long values and for long lists."""

    def seconds(size: int, make: Callable[[int], dict[str, Any]]) -> float:
        rule = _rule(make(size))
        times = []
        for _ in range(3):
            start = time.perf_counter()
            try:
                _convert(rule)
            except SigmaError:
                assert "%x%" in rule["detection"]["sel"].get("Image|expand", "")
            times.append(time.perf_counter() - start)
        return min(times)

    makers: list[Callable[[int], dict[str, Any]]] = [
        lambda size: {"Image": r"C:\a" * size},
        lambda size: {"Image": "*" * size + r"C:\a" + "*" * size},
        lambda size: {"Image": r"C:\a" + "a*?" * size},
        lambda size: {"Image|startswith": [rf"C:\{at}" for at in range(size)]},
        lambda size: {"Image|contains": [rf"{'C:' if at % 2 else ''}\{at}" for at in range(size)]},
        lambda size: {"Image|contains|all": [rf"C:\{at}" for at in range(size)]},
        lambda size: {"Image": r"\\\\a" * size},
        lambda size: {"Image": "*" * size + r"\\\\a" + "*" * size},
        lambda size: {"Image|startswith": [rf"\\\\{at}" for at in range(size)]},
        lambda size: {"Image|re": r"\\\\?" * size},
        lambda size: {"Image|re": "(?:a)" * size},
        lambda size: {"Image|re": "[:a]" * size},
        lambda size: {"Image|re": "a" + "[[:alpha:]:]" * size},
        lambda size: {"Image|expand": "C:\\" + "%x%" * size},
    ]
    for make in makers:
        small, large = seconds(500, make), seconds(4000, make)
        assert large < 30 * small + 0.05, make(2)


# --- Correlation rules and saved rules ------------------------------------------------------------------------------

STARTED = r"""
title: Started
name: started
logsource: {category: process_creation, product: windows}
detection:
  sel: {Image|startswith: 'C:\Users\'}
  condition: sel
"""
WRITTEN = r"""
title: Written
name: written
logsource: {category: file_event, product: windows}
detection:
  sel: {TargetFilename|startswith: ['C:\a\', 'D:\b\']}
  other: {Image: 'C:\c.exe'}
  condition: sel and not other
"""


def test_a_correlation_rule():
    rules = collection(
        STARTED, WRITTEN, correlation("temporal", "[started, written]", "[principal.hostname]", condition="")
    )
    group = "$group_principal_hostname = $event1.principal.hostname"
    pattern = rf"/{VOLUME}(\\a\\|\\b\\)/ nocase"
    written = (
        f"($event1.{FILE} = {pattern} OR any $event1.{FILE_NAMES} = {pattern}) AND "
        rf"$event1.{ACTING} != /{VOLUME}\\c\.exe$/ nocase"
    )
    assert CheckedBackend(_both()).convert(rules, "yara_l") == [
        expected_rule(
            [rf"$event1.{IMAGE} = /{VOLUME}\\Users\\/ nocase", group, *for_event(2, written, group)],
            "$event1 and $event2",
            match="$group_principal_hostname over 5m",
        )
    ]


@pytest.mark.parametrize("field", ["Image", "TargetFilename"])
def test_a_rule_with_a_device_converts_again_but_cannot_be_saved(field: str):
    category = "process_creation" if field == "Image" else "file_event"
    for values in (r"C:\a", [r"C:\a", r"\b"], [r"C:\a", r"D:\b"], r"\\\\a", [r"\\\\a", r"\b"]):
        rules = SigmaCollection.from_dicts([_rule({field: values}, category=category)])
        first = SecOpsBackend(_both()).convert(rules)
        [rule] = rules.rules
        assert isinstance(rule, SigmaRule)
        with pytest.raises(SigmaValueError):
            rule.to_dict()
        assert SecOpsBackend(_both()).convert(rules) == first


def test_a_rule_without_a_drive_can_be_saved():
    rules = SigmaCollection.from_dicts([_rule({"Image|endswith": [r"\a", r"\b"]})])
    SecOpsBackend(_both()).convert(rules)
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    assert rule.to_dict()["detection"]["sel"] == {f"{IMAGE}|endswith": [r"\a", r"\b"]}


# --- The page -------------------------------------------------------------------------------------------------------


def _section() -> str:
    page = DOCS_PAGE.read_text(encoding="utf-8")
    return page.split("\n### File paths with Falcon\n")[1].split("\n#")[0]


def test_the_pages_table_of_paths():
    """Each example's pattern is in the query for it."""
    rows = [re.findall(r"`([^`]+)`", line) for line in _section().splitlines() if line.startswith(("| `", "| none"))]
    assert len(rows) == 8
    for *modifiers, value, searched in rows:
        assert _convert(_rule({"|".join(["Image", *modifiers]): value})) == f"{IMAGE} = {searched}"


def test_the_pages_list_of_fields():
    [line] = [part for part in _section().split("\n\n") if part.startswith("The fields with a path are")]
    assert sorted(re.findall(r"`(\w+)`", line)) == sorted(PATH_FIELDS)
