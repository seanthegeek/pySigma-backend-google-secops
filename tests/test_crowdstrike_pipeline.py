"""The pipeline for CrowdStrike Falcon's events (#214).

The expected fields, names of events and reasons are written out here and not read from the code. They follow Google's
CS_EDR page (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cs-edr) and what was checked on real
events. What every EDR pipeline does, such as which rules it changes, is in `test_edr_pipelines.py`. Registry paths are
in `test_registry_rules.py`, file paths in `test_device_paths.py`, and the user of a new process in `test_accounts.py`.
"""

import json
import random
import re
from collections import Counter
from importlib import resources
from itertools import product
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError, SigmaValueError
from sigma.pipelines.secops import (
    secops_crowdstrike_pipeline,
    secops_defender_pipeline,
    secops_sysmon_pipeline,
    secops_udm_pipeline,
)
from sigma.pipelines.secops.edr import (
    CROWDSTRIKE,
    DEFENDER,
    EdrFieldMappingTransformation,
    IsEndpointRuleCondition,
    _edr_pipeline,
)
from sigma.pipelines.secops.validators import is_valid_udm_field
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    QueryExpressionPlaceholderTransformation,
    ValueListPlaceholderTransformation,
)
from sigma.rule import SigmaRule
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule, for_event
from tests.query_oracle import Event, compile_query, sigma_matches
from tests.test_taxonomy_fields import SYSMON_EVENTS, SYSMON_VALUES

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
DOCS_PAGE = Path(__file__).parent.parent / "docs" / "edr-pipelines.md"
UDM_SCHEMA = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)

ACTING = "principal.process.file.full_path"
ACTING_COMMAND = "principal.process.command_line"
ACTING_ID = "principal.process.pid"
ITS_PARENT = "principal.process.parent_process.file.full_path"
ITS_PARENTS_COMMAND = "principal.process.parent_process.command_line"
TARGET = "target.process.file.full_path"
FILE = "target.file.full_path"
FILE_NAMES = "target.file.names"
VERSION = "target.process.file.exif_info"
HASH_MEMBERS = UDM_SCHEMA["GroupedFields"]["hash"]
LOGON = 'additional.fields["AuthenticationId"]'
IMPORT_HASH = "target.process.file.pe_file.imphash"
DRIVERS_IMPORT_HASH = "target.file.pe_file.imphash"
SYSMON_IMPORT_HASH = "target.process.file.file_metadata.pe.import_hash"
KEY = "target.registry.registry_key"
NAME = "target.registry.registry_value_name"
PATH = f'strings.concat({{e}}{KEY}, "\\\\", {{e}}{NAME})'
TEXT = 'additional.fields["RegStringValue"]'
NUMBER = 'additional.fields["RegNumericValue"]'

FILES = ["file_event", "file_delete", "file_change", "file_rename", "file_access", "file_executable_detected"]
REGISTRY = ["registry_event", "registry_add", "registry_set", "registry_delete", "registry_rename"]
TWO_PROCESSES = ["create_remote_thread", "process_access"]
NOT_LOGGED = ["pipe_created", "create_stream_hash", "raw_access_thread", "process_tampering", "registry_rename"]
CATEGORIES = list(
    dict.fromkeys(
        ["process_creation", *FILES, *REGISTRY, "network_connection", "dns_query", "image_load", "driver_load"]
        + [*TWO_PROCESSES, "wmi_event", *NOT_LOGGED]
    )
)


def _all_but(*categories: str) -> list[str]:
    return [category for category in CATEGORIES if category not in categories]


def _rule(category: str, selection: Any, condition: str = "sel", **extra: Any) -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": {"category": category, "product": "windows"},
        "detection": {"sel": selection, "condition": condition, **extra},
    }


def _not_refused(rule: dict[str, Any]) -> dict[str, Any]:
    """The rule, with event types of its own in a category whose rules are otherwise refused as a whole."""
    return rule | {"event_types": "FILE_CREATION"} if rule["logsource"]["category"] in NOT_LOGGED else rule


def _udm(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_udm_pipeline(prepend_metadata=prepend_metadata)


def _both(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_crowdstrike_pipeline() + _udm(prepend_metadata)


def _convert(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    [converted] = CheckedBackend(pipeline or _both()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return converted


def _error(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format, pipeline)
    return str(error.value)


def _expected(query: str, output_format: str, *metadata: str) -> str:
    """The whole output for a query written with {e} in front of each field name, and {any} in front of that where a
    YARA-L rule needs "any". metadata has the conditions in front of the query, written the same way."""
    lines = [*metadata, query]
    if output_format == "default":
        return " AND ".join(lines).replace("{any}", "").replace("{e}", "")
    text = "\n    ".join(lines).replace("{any}", "any ").replace("{e}", "$event1.")
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {text}\n\n  condition:\n    $event1\n}}'
    )


# --- The fields that are stored elsewhere ---------------------------------------------------------------------------

STORED_ROWS: list[tuple[list[str], str, str]] = [
    (["process_creation"], "IntegrityLevel", 'additional.fields["integrity_level"]'),
    (["process_creation"], "LogonId", LOGON),
    (["image_load"], "OriginalFileName", f"{VERSION}.original_file"),
    (["image_load"], "Description", f"{VERSION}.file_description"),
    (["image_load"], "Product", f"{VERSION}.product"),
    (["image_load"], "Company", f"{VERSION}.company"),
    (["file_executable_detected"], "Image", ACTING),
    (["file_executable_detected"], "CommandLine", ACTING_COMMAND),
    (_all_but("process_creation", "driver_load"), "ParentImage", ITS_PARENT),
    (_all_but("process_creation", "driver_load"), "ParentCommandLine", ITS_PARENTS_COMMAND),
    (_all_but("process_creation", "driver_load", *TWO_PROCESSES), "ProcessId", ACTING_ID),
    (TWO_PROCESSES, "SourceProcessId", ACTING_ID),
    (TWO_PROCESSES, "TargetProcessId", "target.process.pid"),
    (["create_remote_thread"], "SourceCommandLine", ACTING_COMMAND),
    (["create_remote_thread"], "SourceParentImage", ITS_PARENT),
    (["create_remote_thread"], "TargetParentProcessId", "target.process.parent_process.pid"),
    (_all_but("driver_load"), "imphash", IMPORT_HASH),
    (_all_but("driver_load"), "Imphash", IMPORT_HASH),
]
STORED = [(category, field, udm) for categories, field, udm in STORED_ROWS for category in categories]
# Fields that the events have in either of two, or in both. The second may be one that can hold several values.
EITHER_ROWS: list[tuple[list[str], str, str, str]] = [
    (FILES, "TargetFilename", FILE, FILE_NAMES),
    (["file_access"], "FileName", FILE, FILE_NAMES),
    (["file_rename"], "SourceFilename", "src.file.full_path", "src.file.names"),
    (
        ["file_event", "file_executable_detected", "driver_load"],
        "OriginalFileName",
        "target.file.exif_info.original_file",
        "principal.file.names",
    ),
    (["driver_load"], "ImageLoaded", ACTING, TARGET),
    (["driver_load"], "imphash", IMPORT_HASH, DRIVERS_IMPORT_HASH),
    (["driver_load"], "Imphash", IMPORT_HASH, DRIVERS_IMPORT_HASH),
    (["dns_query"], "QueryName", "network.dns.questions.name", "target.hostname"),
    (
        ["wmi_event"],
        "Destination",
        'additional.fields["WmiConsumerCommandLine"]',
        "about.process.command_line",
    ),
]
EITHER = [(category, field, one, other) for categories, field, one, other in EITHER_ROWS for category in categories]
REPEATED = {FILE_NAMES, "src.file.names", "principal.file.names", "network.dns.questions.name"} | {
    "about.process.command_line"
}


# The user of a new process, by its name or by its ID. What a condition on it looks for is in test_accounts.py.
USER = ("process_creation", "User", "principal.user.userid", "principal.user.windows_sid")


def _f(field: str) -> str:
    """A field name for _expected, where the condition isn't negated."""
    return ("{any}" if field in REPEATED else "") + "{e}" + field


def _not(field: str) -> str:
    """The same where it is, and where it asks whether nothing is set."""
    return ("all " if field in REPEATED else "") + "{e}" + field


@FORMATS
@pytest.mark.parametrize("row", STORED, ids=lambda row: f"{row[0]}-{row[1]}")
def test_each_stored_field(row: tuple[str, str, str], output_format: str):
    category, field, udm = row
    for negated, operator in ((False, "="), (True, "!=")):
        rule = _not_refused(_rule(category, {field: "7"}, "not sel" if negated else "sel"))
        assert _convert(rule, output_format) == _expected(f'{{e}}{udm} {operator} "7" nocase', output_format)


@FORMATS
@pytest.mark.parametrize("row", EITHER, ids=lambda row: f"{row[0]}-{row[1]}")
def test_each_field_in_either_of_two(row: tuple[str, str, str, str], output_format: str):
    category, field, one, other = row
    assert _convert(_rule(category, {field: "a"}), output_format) == _expected(
        f'({_f(one)} = "a" nocase OR {_f(other)} = "a" nocase)', output_format
    )
    assert _convert(_rule(category, {field: "a"}, "not sel"), output_format) == _expected(
        f'{_not(one)} != "a" nocase AND {_not(other)} != "a" nocase', output_format
    )


ONE, OTHER = _f(FILE), _f(FILE_NAMES)
NOT_ONE, NOT_OTHER = _not(FILE), _not(FILE_NAMES)
EITHER_SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "list": (
        "",
        ["a.exe", "b.exe"],
        "sel",
        rf"({ONE} = /^a\.exe$|^b\.exe$/ nocase OR {OTHER} = /^a\.exe$|^b\.exe$/ nocase)",
    ),
    "neq list": (
        "|neq",
        ["a", "b"],
        "sel",
        f"({NOT_ONE} != /^a$/ nocase AND {NOT_ONE} != /^b$/ nocase)"
        f" AND ({NOT_OTHER} != /^a$/ nocase AND {NOT_OTHER} != /^b$/ nocase)",
    ),
    "contains all": (
        "|contains|all",
        ["a", "b"],
        "sel",
        f"({ONE} = /a/ nocase OR {OTHER} = /a/ nocase) AND ({ONE} = /b/ nocase OR {OTHER} = /b/ nocase)",
    ),
    "cased": ("|cased|endswith", "\\a.exe", "sel", rf"({ONE} = /\\a\.exe$/ OR {OTHER} = /\\a\.exe$/)"),
    "re": ("|re", "a+", "sel", f"({ONE} = /a+/ OR {OTHER} = /a+/)"),
    "null": ("", None, "sel", f'{NOT_ONE} = "" AND {NOT_OTHER} = ""'),
    "exists": ("|exists", True, "sel", f'({ONE} != "" OR {OTHER} != "")'),
}


@FORMATS
@pytest.mark.parametrize("shape", EITHER_SHAPES)
def test_a_file_path_with_each_shape(shape: str, output_format: str):
    modifier, value, condition, query = EITHER_SHAPES[shape]
    rule = _rule("file_event", {f"TargetFilename{modifier}": value}, condition)
    assert _convert(rule, output_format) == _expected(query, output_format)


@FORMATS
def test_random_conditions_on_a_file_path(output_format: str):
    """The query finds an event exactly when the rule matches the path, in whichever field the parser stored it."""
    rng = random.Random(214)
    paths = ["\\Device\\a.exe", "\\Device\\b.exe", "\\device\\A.EXE", ""]
    seen: Counter[tuple[bool, str]] = Counter()
    for _ in range(300):
        kind = rng.choice(["", "|contains", "|endswith", "|cased", "|re"])
        texts = ["[ab]\\.", "exe$"] if kind == "|re" else [*paths[:3], "a", "a.exe", "*b*", "\\*\\?.exe"]
        values: list[str | None] = [rng.choice(texts) for _ in range(rng.randint(1, 3))]
        if not kind and rng.random() < 0.3:
            values.append(None)
        linking = rng.choice(["", "|all"]) if len(values) > 1 else ""
        selection = {f"TargetFilename{kind}{linking}{rng.choice(['', '|neq'])}": values}
        rule = _rule("file_event", selection, rng.choice(["sel", "not sel"]))
        query = _convert(rule, output_format)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        finds = compile_query(query)
        [parsed] = SigmaCollection.from_dicts([rule]).rules
        assert isinstance(parsed, SigmaRule)
        tree = parsed.detection.parsed_condition[0].parsed
        for path in paths:
            expected = sigma_matches(tree, {"TargetFilename": path})
            stored: dict[str, Event] = {
                "old": {FILE: path, FILE_NAMES: []},
                "new": {FILE: "", FILE_NAMES: [path] if path else []},
            }
            for version, event in stored.items():
                assert finds(event) is expected, (selection, event, query)
                seen[expected, version] += 1
    assert len(seen) == 4 and min(seen.values()) > 200, seen


@pytest.mark.parametrize("row", EITHER_ROWS, ids=lambda row: row[1])
def test_a_field_in_either_of_two_cannot_be_compared(row: tuple[list[str], str, str, str]):
    [category, *_], field, one, other = row
    stored = f"Google's parser stores it in {one} or in {other}, depending on the event"
    if field in ("imphash", "Imphash"):
        stored = f"they can have it in {one} and in {other}"
    for selection in ({f"{field}|fieldref": "principal.hostname"}, {"principal.hostname|fieldref": field}):
        assert _error(_rule(category, selection)) == (
            f"{field} can't be compared with another field in the category {category} when CrowdStrike Falcon recorded "
            f"the events: {stored}, so there is no one field to compare"
        )


def test_the_stored_table():
    rows = [(category, row) for row in CROWDSTRIKE.stored for category in row.categories]
    in_code = [(category, row.sigma, row.udm) for category, row in rows if row.or_udm is None]
    assert CROWDSTRIKE.import_hash is not None
    in_either = {(category, row.sigma) for category, row in rows if row.or_udm}
    hashes = [
        (category, field, CROWDSTRIKE.import_hash)
        for category in CATEGORIES
        for field in ("imphash", "Imphash")
        if (category, field) not in in_either
    ]
    assert sorted([*in_code, *hashes]) == sorted(STORED)
    assert sorted((category, row.sigma, row.udm, row.or_udm) for category, row in rows if row.or_udm) == sorted(EITHER)
    for _, _, *udm in [*STORED, *EITHER]:
        assert all(is_valid_udm_field(field, UDM_SCHEMA) for field in udm)


@FORMATS
def test_integrity_levels_stay_text(output_format: str):
    rule = _rule("process_creation", {"IntegrityLevel": ["High", "S-1-16-16384"]})
    assert _convert(rule, output_format) == _expected(
        '{e}additional.fields["integrity_level"] = /^High$|^S-1-16-16384$/ nocase', output_format
    )


# --- Logon IDs ------------------------------------------------------------------------------------------------------

IS = "{e}" + LOGON
LARGEST = 2**64 - 1
# The numbers that CrowdStrike's event dictionary names, in the forms that a rule can have them in, and what is
# searched.
NAMED_LOGON_IDS: dict[str, tuple[list[str | int], str]] = {
    "INVALID_LUID": (["0x0", "0X0", "0", 0], "/^INVALID_LUID$|^0$/"),
    "NETWORK_SERVICE": (["0x3e4", "0X3E4", "996", 996], "/^NETWORK_SERVICE$|^996$/"),
    "LOCAL_SERVICE": (["0x3e5", "0X3E5", "997", 997], "/^LOCAL_SERVICE$|^997$/"),
    "SYSTEM": (["0x3e7", "0X3E7", "999", 999], "/^SYSTEM$|^999$/"),
}
LOGON_IDS: dict[str, tuple[dict[str, Any], str, str]] = {
    "not system": ({"LogonId": "0x3e7"}, "not sel", f"({IS} != /^SYSTEM$/ nocase AND {IS} != /^999$/ nocase)"),
    "neq system": ({"LogonId|neq": "0x3e7"}, "sel", f"({IS} != /^SYSTEM$/ nocase AND {IS} != /^999$/ nocase)"),
    "not zero": ({"LogonId": 0}, "not sel", f"({IS} != /^INVALID_LUID$/ nocase AND {IS} != /^0$/ nocase)"),
    "not network service": (
        {"LogonId": "0x3e4"},
        "not sel",
        f"({IS} != /^NETWORK_SERVICE$/ nocase AND {IS} != /^996$/ nocase)",
    ),
    "neq local service": (
        {"LogonId|neq": 997},
        "sel",
        f"({IS} != /^LOCAL_SERVICE$/ nocase AND {IS} != /^997$/ nocase)",
    ),
    "leading zeros": (
        {"LogonId": "0x" + "0" * 5000 + "3e4"},
        "sel",
        f"{IS} = /^NETWORK_SERVICE$|^996$/ nocase",
    ),
    "no name in hex": ({"LogonId": "0x3e7a1"}, "sel", f'{IS} = "255905" nocase'),
    "no name in decimal": ({"LogonId": "255905"}, "sel", f'{IS} = "255905" nocase'),
    "no name as a number": ({"LogonId": 255905}, "sel", f'{IS} = "255905" nocase'),
    "not one without a name": ({"LogonId": "0x3e7a1"}, "not sel", f'{IS} != "255905" nocase'),
    # The numbers next to the ones with a name.
    "995": ({"LogonId": 995}, "sel", f'{IS} = "995" nocase'),
    "998": ({"LogonId": "0x3e6"}, "sel", f'{IS} = "998" nocase'),
    "1000": ({"LogonId": "0x3e8"}, "sel", f'{IS} = "1000" nocase'),
    "largest": ({"LogonId": "0xffffffffffffffff"}, "sel", f'{IS} = "{LARGEST}" nocase'),
    "largest in decimal": ({"LogonId": str(LARGEST)}, "sel", f'{IS} = "{LARGEST}" nocase'),
    "above 2^53": ({"LogonId": str(2**53)}, "sel", f'{IS} = "{2**53}" nocase'),
    "list": (
        {"LogonId": ["0x3e7", "0x3e4", 996, 5, "997", 0]},
        "sel",
        f"{IS} = /^SYSTEM$|^999$|^NETWORK_SERVICE$|^996$|^5$|^LOCAL_SERVICE$|^997$|^INVALID_LUID$|^0$/ nocase",
    ),
    "not a list": (
        {"LogonId": ["0x3e4", 5]},
        "not sel",
        f"({IS} != /^NETWORK_SERVICE$/ nocase AND {IS} != /^996$/ nocase AND {IS} != /^5$/ nocase)",
    ),
    "list with null": (
        {"LogonId": ["5", None]},
        "sel",
        f'({IS} = "5" nocase OR {IS} = "")',
    ),
    "all": (
        {"LogonId|all": ["0x3e7", "0x3e4"]},
        "sel",
        f"{IS} = /^SYSTEM$|^999$/ nocase AND {IS} = /^NETWORK_SERVICE$|^996$/ nocase",
    ),
    "all without a name": (
        {"LogonId|all": ["0x6", "5"]},
        "sel",
        f'{IS} = "6" nocase AND {IS} = "5" nocase',
    ),
    "all neq": (
        {"LogonId|all|neq": ["0x3e7", "0x6"]},
        "sel",
        f'((({IS} != /^SYSTEM$/ nocase AND {IS} != /^999$/ nocase)) OR ({IS} != "6" nocase))',
    ),
    # Text that isn't a number is looked for as it is written.
    "text": ({"LogonId": "null"}, "sel", f'{IS} = "null" nocase'),
    "not text": ({"LogonId": "null"}, "not sel", f'{IS} != "null" nocase'),
    "text next to a number": ({"LogonId": ["0x6", "a", "a-1"]}, "sel", f"{IS} = /^6$|^a$|^a-1$/ nocase"),
    "the name of the system account": ({"LogonId": "system"}, "sel", f'{IS} = "system" nocase'),
    "null": ({"LogonId": None}, "sel", f'{IS} = ""'),
    "empty text": ({"LogonId": ""}, "sel", f'{IS} = "" nocase'),
    "no values": ({"LogonId": []}, "sel", f'{IS} = ""'),
    "exists": ({"LogonId|exists": True}, "sel", f'{IS} != ""'),
    "star": ({"LogonId": "*"}, "sel", f'{IS} != ""'),
}


@FORMATS
@pytest.mark.parametrize("name", NAMED_LOGON_IDS)
def test_logon_ids_with_a_name(name: str, output_format: str):
    values, pattern = NAMED_LOGON_IDS[name]
    for value in values:
        query = _convert(_rule("process_creation", {"LogonId": value}), output_format)
        assert query == _expected(f"{IS} = {pattern} nocase", output_format), value


@FORMATS
@pytest.mark.parametrize("case", LOGON_IDS)
def test_logon_ids(case: str, output_format: str):
    selection, condition, query = LOGON_IDS[case]
    assert _convert(_rule("process_creation", selection, condition), output_format) == _expected(query, output_format)


WRITE_A_LOGON_ID = (
    "Write a whole logon ID of at most 64 bits as a number or in hexadecimal, such as 0x3e7, without wildcards or a "
    "modifier that changes the value"
)


@pytest.mark.parametrize(
    ("selection", "shown"),
    [
        ({"LogonId|contains": "null"}, "'*null*' isn't a logon ID. "),
        ({"LogonId|cased": "null"}, "'null' isn't a logon ID. "),
        ({"LogonId": "-1"}, "'-1' isn't a logon ID. "),
        ({"LogonId": " 0x3e7"}, "' 0x3e7' isn't a logon ID. "),
        ({"LogonId": "3e7"}, "'3e7' isn't a logon ID. "),
        ({"LogonId": "0999"}, "'0999' isn't a logon ID. "),
        ({"LogonId": "0x"}, "'0x' isn't a logon ID. "),
        ({"LogonId": "0x3e7 "}, "'0x3e7 ' isn't a logon ID. "),
        ({"LogonId": "٩٩٩"}, "'٩٩٩' isn't a logon ID. "),
        ({"LogonId|contains": "3e7"}, "'*3e7*' isn't a logon ID. "),
        ({"LogonId": "0x3e?"}, "'0x3e?' isn't a logon ID. "),
        ({"LogonId": ["a", "0x3e4", "0x"]}, "'0x' isn't a logon ID. "),
        ({"LogonId": str(LARGEST + 1)}, f"'{LARGEST + 1}' isn't a logon ID. "),
        ({"LogonId": "9" * 5000}, f"'{'9' * 64}'... isn't a logon ID. "),
        ({"LogonId": "0x1" + "0" * 16}, "'0x10000000000000000' isn't a logon ID. "),
        ({"LogonId": "0x" + "f" * 5000}, f"'0x{'f' * 62}'... isn't a logon ID. "),
        ({"LogonId|cased": "0x3e7"}, "'0x3e7' isn't a logon ID. "),
        ({"LogonId": -1}, ""),
        ({"LogonId": 9.5}, ""),
        ({"LogonId": 2**70}, ""),
        ({"LogonId": 10**300}, ""),
        ({"LogonId": True}, ""),
        ({"LogonId|re": "9+"}, ""),
        ({"LogonId|gt": 5}, ""),
        ({"LogonId|windash": "-1"}, ""),
    ],
    ids=lambda value: str(value)[:30],
)
def test_logon_ids_that_cannot_be_read(selection: dict[str, Any], shown: str):
    for condition in ("sel", "not sel"):
        assert _error(_rule("process_creation", selection, condition)) == (
            f"LogonId can't be converted when CrowdStrike Falcon recorded the events: {shown}{WRITE_A_LOGON_ID}"
        )


def test_a_logon_id_cannot_be_compared():
    for selection in ({"LogonId|fieldref": "principal.hostname"}, {"principal.hostname|fieldref": "LogonId"}):
        assert _error(_rule("process_creation", selection)) == (
            "LogonId can't be compared with another field in the category process_creation when CrowdStrike Falcon "
            "recorded the events, because its values are converted for these events"
        )


def test_random_conditions_on_logon_ids():
    """The query finds an event exactly when the rule matches the number that the event stands for."""
    rng = random.Random(214)
    written = {
        999: ["SYSTEM", "999"],
        997: ["LOCAL_SERVICE", "997"],
        996: ["NETWORK_SERVICE", "996"],
        0: ["INVALID_LUID", "0"],
        5: ["5"],
    }
    seen: Counter[bool] = Counter()
    for _ in range(200):
        numbers = [rng.choice(list(written)) for _ in range(rng.randint(1, 3))]
        linking = rng.choice(["", "|all"]) if len(numbers) > 1 else ""
        negated = rng.random() < 0.5
        values = [rng.choice([number, str(number), hex(number)]) for number in numbers]
        condition = rng.choice(["sel", "not sel"])
        query = _convert(_rule("process_creation", {f"LogonId{linking}{'|neq' if negated else ''}": values}, condition))
        for number, texts in written.items():
            matches = (all if linking else any)(number == each for each in numbers)
            expected = matches is not (negated is not (condition == "not sel"))
            for text in texts:
                assert compile_query(query)({LOGON: text}) is expected, (values, linking, negated, condition, query)
                seen[expected] += 1
    assert min(seen.values()) > 100, seen


# --- Import hashes --------------------------------------------------------------------------------------------------

HASHES: dict[str, tuple[dict[str, Any], str, str]] = {
    "imphash": ({"imphash": "aa"}, "sel", '{i} = "aa" nocase'),
    "imphash list": ({"Imphash": ["aa", "bb"]}, "sel", "{i} = /^aa$|^bb$/ nocase"),
    "imphash with a prefix": ({"Imphash": "IMPHASH=aa"}, "sel", '{i} = "aa" nocase'),
    "imphash with the other prefix": ({"Imphash": "IMPHASH|aa"}, "sel", '{i} = "aa" nocase'),
    "imphash pattern": ({"imphash|re": "a+"}, "sel", "{i} = /a+/"),
    "imphash null": ({"imphash": None}, "sel", '{i} = ""'),
    "hashes": ({"Hashes": "IMPHASH=aa"}, "sel", '{i} = "aa" nocase'),
    "hashes contains": ({"Hashes|contains": ["IMPHASH=aa", "IMPHASH=bb"]}, "sel", "{i} = /aa|bb/ nocase"),
    "hashes cased": ({"Hashes|cased": "IMPHASH=aA"}, "sel", '{i} = "aA"'),
    "not hashes": ({"Hashes": "IMPHASH=aa"}, "not sel", '{i} != "aa" nocase'),
    "a direct condition": ({IMPORT_HASH: "IMPHASH=aa"}, "sel", '{i} = "aa" nocase'),
    "Sysmon's field": ({SYSMON_IMPORT_HASH: "IMPHASH=aa"}, "sel", f'{{e}}{SYSMON_IMPORT_HASH} = "aa" nocase'),
}


@FORMATS
@pytest.mark.parametrize("case", HASHES)
def test_import_hashes(case: str, output_format: str):
    selection, condition, query = HASHES[case]
    expected = _expected(query.replace("{i}", "{e}" + IMPORT_HASH), output_format)
    assert _convert(_rule("process_creation", selection, condition), output_format) == expected


@pytest.mark.parametrize(
    ("selection", "query"),
    [
        ({"Hashes": ["MD5=aa", "IMPHASH=bb"]}, '(hash = "aa" nocase OR {i} = "bb" nocase)'),
        ({"Hashes|contains|all": ["MD5=aa", "IMPHASH=bb"]}, "hash = /aa/ nocase AND {i} = /bb/ nocase"),
    ],
)
def test_import_hashes_next_to_others(selection: dict[str, Any], query: str):
    rule = _rule("image_load", selection)
    assert _convert(rule) == query.replace("{i}", IMPORT_HASH)
    assert f"any $event1.{IMPORT_HASH}" not in _convert(rule, "yara_l")
    assert f"$event1.{IMPORT_HASH} = " in _convert(rule, "yara_l")


@pytest.mark.parametrize(
    ("selection", "message"),
    [
        (
            {"imphash": "MD5=aa"},
            f"The hash value 'MD5=aa' names the algorithm 'MD5', but its field, {IMPORT_HASH}, holds only import "
            "hashes (IMPHASH)",
        ),
        (
            {"Hashes": "FOO=aa"},
            "The hash value 'FOO=aa' names the algorithm 'FOO', which the SecOps backend can't search for: UDM keeps "
            f"MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in {IMPORT_HASH}",
        ),
        (
            {"Imphash": "IMPHASH="},
            "The hash value 'IMPHASH=' has nothing after its algorithm prefix, so it can't be searched for",
        ),
    ],
)
def test_the_errors_about_import_hashes_name_falcons_field(selection: dict[str, Any], message: str):
    assert _error(_rule("process_creation", selection)) == message


def test_a_sha512_prefix_on_falcons_field():
    message = _error(_rule("process_creation", {"imphash": "SHA512=aa"}))
    assert message.startswith(
        f"The hash value 'SHA512=aa' names the algorithm 'SHA512', but its field, {IMPORT_HASH}, holds only import "
        "hashes (IMPHASH). "
    )


@FORMATS
@pytest.mark.parametrize("other", [secops_sysmon_pipeline, secops_defender_pipeline, None])
def test_other_pipelines_keep_their_import_hash_field(other: Any, output_format: str):
    pipeline = other() + _udm() if other else _udm()
    rule = _rule("process_creation", {"Hashes": "IMPHASH=aa"})
    assert _convert(rule, output_format, pipeline) == _expected(
        f'{{e}}{SYSMON_IMPORT_HASH} = "aa" nocase', output_format
    )
    # Falcon's field is an ordinary one there, so nothing is read or refused.
    for value in ("IMPHASH=aa", "MD5=aa", "FOO=aa", "a|b"):
        direct = _rule("process_creation", {IMPORT_HASH: value})
        assert _convert(direct, output_format, pipeline) == _expected(
            f'{{e}}{IMPORT_HASH} = "{value}" nocase', output_format
        )


def test_the_import_hash_field_of_an_earlier_pipeline_does_not_stay():
    """One rule object, first only with Falcon's pipeline, which leaves the value for secops_udm, and then with
    Defender's, which has no field of its own for import hashes."""
    rules = SigmaCollection.from_dicts([_rule("process_creation", {"Hashes": "IMPHASH=aa"})])
    assert SecOpsBackend(secops_crowdstrike_pipeline()).convert(rules) == ['Hashes = "IMPHASH=aa" nocase']
    assert SecOpsBackend(secops_defender_pipeline() + _udm()).convert(rules) == [f'{SYSMON_IMPORT_HASH} = "aa" nocase']


def test_a_rule_file_cannot_choose_the_import_hash_field():
    """pySigma puts every unknown key of a rule file into custom_attributes."""
    rule = _rule("process_creation", {"Hashes": "IMPHASH=aa"})
    rule |= {"_secops_import_hash_fields": ["principal.hostname"]}
    assert _convert(rule) == f'{IMPORT_HASH} = "aa" nocase'
    assert _convert(rule, pipeline=_udm()) == f'{SYSMON_IMPORT_HASH} = "aa" nocase'


def test_one_backend_with_rules_of_both_kinds():
    """A rule that names its recorder isn't Falcon's, and the field of the rule before it doesn't stay."""
    falcon = _rule("process_creation", {"Hashes": "IMPHASH=aa"})
    named = _rule("process_creation", {"Hashes": "IMPHASH=aa"})
    named["logsource"]["service"] = "sysmon"
    rules = SigmaCollection.from_dicts([falcon, named, falcon])
    assert SecOpsBackend(_both()).convert(rules) == [
        f'{field} = "aa" nocase' for field in (IMPORT_HASH, SYSMON_IMPORT_HASH, IMPORT_HASH)
    ]


# In a driver_load rule an import hash is searched in both fields.
IN_PROCESS, IN_FILE = "{e}" + IMPORT_HASH, "{e}" + DRIVERS_IMPORT_HASH
MD5_MEMBERS = ["about.file.md5", "principal.process.file.md5", "target.file.md5", "target.process.file.md5"]


def _md5(text: str, output_format: str) -> str:
    """A positive condition on an MD5 digest. A YARA-L rule has no grouped field, and about can hold several values."""
    if output_format == "default":
        return f"hash = {text} nocase"
    first, *others = MD5_MEMBERS
    parts = [f"{{any}}{{e}}{first} = {text} nocase", *(f"{{e}}{member} = {text} nocase" for member in others)]
    return f"({' OR '.join(parts)})"


def _not_md5(text: str) -> str:
    first, *others = MD5_MEMBERS
    return " AND ".join(
        [f"all {{e}}{first} != {text} nocase", *(f"{{e}}{member} != {text} nocase" for member in others)]
    )


EITHER_AA = f'({IN_PROCESS} = "aa" nocase OR {IN_FILE} = "aa" nocase)'
NEITHER_AA = f'{IN_PROCESS} != "aa" nocase AND {IN_FILE} != "aa" nocase'
NEITHER_SET = f'{IN_PROCESS} = "" AND {IN_FILE} = ""'
# {md5 ...} stands for _md5 and {not md5 ...} for _not_md5. {(} and {)} are parentheses that only a YARA-L rule has.
DRIVER_HASHES: dict[str, tuple[dict[str, Any], str, str]] = {
    "imphash": ({"imphash": "aa"}, "sel", EITHER_AA),
    "Imphash with a prefix": ({"Imphash": "IMPHASH=aa"}, "sel", EITHER_AA),
    "imphash with the other prefix": ({"imphash": "IMPHASH|aa"}, "sel", EITHER_AA),
    "imphash re": ({"imphash|re": "a+"}, "sel", f"({IN_PROCESS} = /a+/ OR {IN_FILE} = /a+/)"),
    "imphash null": ({"imphash": None}, "sel", NEITHER_SET),
    "imphash exists": ({"imphash|exists": True}, "sel", f'({IN_PROCESS} != "" OR {IN_FILE} != "")'),
    "imphash does not exist": ({"Imphash|exists": False}, "sel", NEITHER_SET),
    "imphash or null": (
        {"imphash": ["IMPHASH=aa", None]},
        "sel",
        f'({IN_PROCESS} = "aa" nocase OR {IN_FILE} = "aa" nocase OR ({NEITHER_SET}))',
    ),
    "imphash contains all": (
        {"imphash|contains|all": ["aa", "bb"]},
        "sel",
        f"({IN_PROCESS} = /aa/ nocase OR {IN_FILE} = /aa/ nocase)"
        f" AND ({IN_PROCESS} = /bb/ nocase OR {IN_FILE} = /bb/ nocase)",
    ),
    "hashes": ({"Hashes": "IMPHASH=aa"}, "sel", EITHER_AA),
    "not hashes": ({"Hashes": "IMPHASH=aa"}, "not sel", NEITHER_AA),
    "hashes neq": ({"Hashes|neq": "IMPHASH=aa"}, "sel", NEITHER_AA),
    "not hashes neq": ({"Hashes|neq": "IMPHASH=aa"}, "not sel", "{(}" + EITHER_AA[1:-1] + "{)}"),
    "hashes contains": (
        {"Hashes|contains": ["IMPHASH=aa", "IMPHASH=bb"]},
        "sel",
        f"({IN_PROCESS} = /aa|bb/ nocase OR {IN_FILE} = /aa|bb/ nocase)",
    ),
    "hashes wildcard": (
        {"Hashes": "*IMPHASH=a?*b"},
        "sel",
        f"({IN_PROCESS} = /a..*b$/ nocase OR {IN_FILE} = /a..*b$/ nocase)",
    ),
    "hashes cased": ({"Hashes|cased": "IMPHASH=aA"}, "sel", f'({IN_PROCESS} = "aA" OR {IN_FILE} = "aA")'),
    "hashes contains all": (
        {"Hashes|contains|all": ["IMPHASH=aa", "IMPHASH=bb"]},
        "sel",
        f"({IN_PROCESS} = /aa/ nocase OR {IN_FILE} = /aa/ nocase)"
        f" AND ({IN_PROCESS} = /bb/ nocase OR {IN_FILE} = /bb/ nocase)",
    ),
    "mixed": (
        {"Hashes": ["IMPHASH=aa", "MD5=bb"]},
        "sel",
        f'({{md5 "bb"}} OR {IN_PROCESS} = "aa" nocase OR {IN_FILE} = "aa" nocase)',
    ),
    "not mixed": ({"Hashes": ["MD5=bb", "IMPHASH=aa"]}, "not sel", f'{{not md5 "bb"}} AND {NEITHER_AA}'),
    "mixed neq": ({"Hashes|neq": ["MD5=bb", "IMPHASH=aa"]}, "sel", f'{{not md5 "bb"}} AND {NEITHER_AA}'),
    "mixed all": (
        {"Hashes|contains|all": ["MD5=bb", "IMPHASH=aa"]},
        "sel",
        f"{{md5 /bb/}} AND ({IN_PROCESS} = /aa/ nocase OR {IN_FILE} = /aa/ nocase)",
    ),
    "mixed all with two": (
        {"Hashes|contains|all": ["MD5=bb", "IMPHASH=aa", "IMPHASH=cc"]},
        "sel",
        f"{{md5 /bb/}} AND ({IN_PROCESS} = /aa/ nocase OR {IN_FILE} = /aa/ nocase)"
        f" AND ({IN_PROCESS} = /cc/ nocase OR {IN_FILE} = /cc/ nocase)",
    ),
    "mixed next to another condition": (
        {"Hashes": ["MD5=bb", "IMPHASH=aa"], "principal.hostname": "h"},
        "sel",
        f'({{md5 "bb"}} OR {IN_PROCESS} = "aa" nocase OR {IN_FILE} = "aa" nocase)'
        ' AND {e}principal.hostname = "h" nocase',
    ),
    "not next to another condition": (
        {"Hashes": "IMPHASH=aa", "principal.hostname": "h"},
        "not sel",
        f'{{(}}({NEITHER_AA}) OR ({{e}}principal.hostname != "h" nocase){{)}}',
    ),
    "only other hashes": ({"Hashes": "MD5=bb"}, "sel", '{md5 "bb"}'),
    # A rule that names a UDM field asks about that one only.
    "a direct condition": ({IMPORT_HASH: "IMPHASH=aa"}, "sel", f'{IN_PROCESS} = "aa" nocase'),
    "a direct condition on the other": ({DRIVERS_IMPORT_HASH: "IMPHASH=aa"}, "sel", f'{IN_FILE} = "aa" nocase'),
}


@FORMATS
@pytest.mark.parametrize("case", DRIVER_HASHES)
def test_import_hashes_of_a_driver(case: str, output_format: str):
    selection, condition, query = DRIVER_HASHES[case]
    query = re.sub(r"\{md5 (.+?)\}", lambda found: _md5(found[1], output_format), query)
    query = re.sub(r"\{not md5 (.+?)\}", lambda found: _not_md5(found[1]), query)
    for mark, parenthesis in (("{(}", "("), ("{)}", ")")):
        query = query.replace(mark, parenthesis if output_format == "yara_l" else "")
    rule = _rule("driver_load", selection, condition)
    expected = _expected(query, output_format)
    assert _convert(rule, output_format) == expected
    # Running both pipelines twice changes nothing.
    assert _convert(rule, output_format, _both() + _both()) == expected
    # A rule's own event types don't change the fields.
    assert _convert(rule | {"event_types": "PROCESS_MODULE_LOAD"}, output_format) == expected


@FORMATS
@pytest.mark.parametrize("field", ["Hashes", "imphash"])
def test_a_placeholder_for_the_import_hash_of_a_driver(field: str, output_format: str):
    rule = _rule("driver_load", {f"{field}|expand": "IMPHASH=%known%"}, "not sel")
    lookup = QueryExpressionPlaceholderTransformation(expression="{field} in %{id}", mapping={"known": "known.text"})
    fill_in = ValueListPlaceholderTransformation()
    filled = ProcessingPipeline(items=[ProcessingItem(fill_in)], vars={"known": ["aa"]})
    for pipeline in (filled + _both(), _both() + filled):
        assert _convert(rule, output_format, pipeline) == _expected(NEITHER_AA, output_format)
    looked_up = _convert(rule, output_format, _both() + ProcessingPipeline(items=[ProcessingItem(lookup)]))
    assert looked_up == _expected(
        f"(NOT {IN_PROCESS} in %known.text) AND (NOT {IN_FILE} in %known.text)", output_format
    )


@FORMATS
def test_random_import_hashes_of_a_driver(output_format: str):
    """The query finds an event exactly when the rule matches it, whichever of the two fields has the import hash."""
    rng = random.Random(214)
    members = {name: [] if name.startswith("about.") else "" for name in HASH_MEMBERS}
    # A digest of one algorithm is never a part of one of another.
    digests = {"MD5": ["a1", "a2"], "SHA1": ["b1", "b2"], "IMPHASH": ["c1", "c2", "C1"]}
    seen: Counter[tuple[bool, str]] = Counter()
    for _ in range(400):
        kind = rng.choice(["", "", "|contains", "|cased", "|startswith"])
        algorithms = rng.choice([["IMPHASH"], ["IMPHASH", "MD5"], ["IMPHASH", "MD5", "SHA1"]])
        values: list[str | None] = []
        for _ in range(rng.randint(1, 4)):
            algorithm = rng.choice(algorithms)
            digest = rng.choice(digests[algorithm])
            values.append(
                f"{algorithm}={digest[: rng.choice([1, 2])] if kind in ('|contains', '|startswith') else digest}"
            )
        linking = rng.choice(["", "|all"]) if len(values) > 1 else ""
        selection: dict[str, Any] = {f"Hashes{kind}{linking}{rng.choice(['', '|neq'])}": values}
        if rng.random() < 0.4:
            more = [rng.choice(["c1", "c2", "c*", None]) for _ in range(rng.randint(1, 2))]
            all_of = "|all" if len(more) > 1 and rng.random() < 0.5 else ""
            selection[f"{rng.choice(['imphash', 'Imphash'])}{all_of}{rng.choice(['', '|neq'])}"] = more
        if rng.random() < 0.4:
            selection["principal.hostname"] = "h"
        rule = _rule("driver_load", selection, rng.choice(["sel", "not sel"]))
        query = _convert(rule, output_format)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        finds = compile_query(query)
        [parsed] = SigmaCollection.from_dicts([rule]).rules
        assert isinstance(parsed, SigmaRule)
        tree = parsed.detection.parsed_condition[0].parsed
        for md5, sha1, import_hash, host in product(["a1", "a2"], ["b1", ""], ["c1", "c2", "C1", ""], ["h", "x"]):
            logged = {"MD5": md5, "SHA1": sha1, "IMPHASH": import_hash}
            sigma_event: Event = {
                "Hashes": [f"{name}={digest}" for name, digest in logged.items() if digest],
                "imphash": import_hash,
                "Imphash": import_hash,
                "principal.hostname": host,
            }
            expected = sigma_matches(tree, sigma_event)
            for where in ("first", "second", "both"):
                event: Event = members | {
                    "target.process.file.md5": md5,
                    "target.file.sha1": sha1,
                    # What a search for the grouped field looks at.
                    "hash": [digest for digest in (md5, sha1) if digest],
                    IMPORT_HASH: import_hash if where != "second" else "",
                    DRIVERS_IMPORT_HASH: import_hash if where != "first" else "",
                    "principal.hostname": host,
                }
                assert finds(event) is expected, (rule["detection"], event, query)
                seen[expected, where] += 1
    assert len(seen) == 6 and min(seen.values()) > 1000, seen


def test_the_error_about_the_import_hashes_of_a_driver_names_both_fields():
    assert _error(_rule("driver_load", {"Hashes": "FOO=aa"})) == (
        "The hash value 'FOO=aa' names the algorithm 'FOO', which the SecOps backend can't search for: UDM keeps MD5, "
        f"SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in {IMPORT_HASH} and in "
        f"{DRIVERS_IMPORT_HASH}"
    )


@FORMATS
@pytest.mark.parametrize("other", [secops_sysmon_pipeline, secops_defender_pipeline, None])
def test_other_pipelines_search_one_field_for_the_import_hash_of_a_driver(other: Any, output_format: str):
    pipeline = other() + _udm() if other else _udm()
    assert _convert(_rule("driver_load", {"Hashes": "IMPHASH=aa"}), output_format, pipeline) == _expected(
        f'{{e}}{SYSMON_IMPORT_HASH} = "aa" nocase', output_format
    )
    # The driver's field is an ordinary one there, so nothing is read or refused.
    direct = _rule("driver_load", {DRIVERS_IMPORT_HASH: "FOO=aa"})
    assert _convert(direct, output_format, pipeline) == _expected(f'{IN_FILE} = "FOO=aa" nocase', output_format)


def test_the_import_hash_of_a_driver_in_a_rules_fields():
    rule: dict[str, Any] = _rule("driver_load", HOST) | {"fields": ["Imphash", "Hashes"]}
    rules = SigmaCollection.from_dicts([rule])
    SecOpsBackend(_both()).convert(rules)
    [converted] = rules.rules
    assert isinstance(converted, SigmaRule)
    assert converted.fields == [IMPORT_HASH, DRIVERS_IMPORT_HASH, "hash"]


@FORMATS
@pytest.mark.parametrize(
    ("selection", "saved"),
    [
        ({"Hashes": "IMPHASH=aa"}, [{IMPORT_HASH: "aa"}, {DRIVERS_IMPORT_HASH: "aa"}]),
        (
            {"Hashes|contains": ["MD5=bb", "IMPHASH=aa"]},
            [{"hash|contains": "*MD5=bb*"}, {f"{IMPORT_HASH}|contains": "*aa*"}]
            + [{f"{DRIVERS_IMPORT_HASH}|contains": "*aa*"}],
        ),
        (
            {"Hashes|neq": ["MD5=bb", "IMPHASH=aa"]},
            {"hash|neq": "MD5=bb", f"{IMPORT_HASH}|neq": "aa", f"{DRIVERS_IMPORT_HASH}|neq": "aa"},
        ),
        ({"Hashes|contains|all": ["MD5=bb", "IMPHASH=aa"]}, None),
        ({"Hashes": "IMPHASH=aa", "principal.hostname": "h"}, None),
    ],
    ids=["import hash", "mixed", "mixed neq", "mixed all", "next to another"],
)
def test_a_saved_rule_about_the_import_hash_of_a_driver(selection: dict[str, Any], saved: Any, output_format: str):
    rule = _rule("driver_load", selection)
    rules = SigmaCollection.from_dicts([rule])
    SecOpsBackend(_both()).convert(rules)
    [converted] = rules.rules
    assert isinstance(converted, SigmaRule)
    if saved is None:
        with pytest.raises(SigmaValueError):
            converted.to_dict()
        return
    saved_rule = converted.to_dict()
    assert saved_rule["detection"]["sel"] == ([saved] if isinstance(saved, dict) else saved)
    assert _convert(saved_rule, output_format) == _convert(rule, output_format)


# --- Registry rules -------------------------------------------------------------------------------------------------

HKLM = r"(HKLM|\\REGISTRY\\MACHINE|MACHINE|HKEY_LOCAL_MACHINE)"
REGISTRY_RULES: dict[str, tuple[dict[str, Any], str, str]] = {
    "path": ({"TargetObject": r"HKLM\a\b"}, "sel", rf"{PATH} = /^{HKLM}\\a\\b\\?$/ nocase"),
    "not path": ({"TargetObject|endswith": r"\a"}, "not sel", rf"{PATH} != /\\a\\?$/ nocase"),
    "default value": ({"TargetObject|endswith": r"\a\(Default)"}, "sel", rf"{PATH} = /\\a\\(\(Default\))?$/ nocase"),
    "text": ({"Details": "a"}, "sel", f'{{e}}{TEXT} = "a" nocase'),
    "DWORD": ({"Details": "DWORD (0x00000004)"}, "sel", f'{{e}}{NUMBER} = "4" nocase'),
    "not DWORD": ({"Details": "DWORD (0x00000004)"}, "not sel", f'{{e}}{NUMBER} != "4" nocase'),
    "plain number": ({"Details": 1}, "sel", f'{{e}}{TEXT} = "1" nocase'),
    "plain number as text": ({"Details": "1"}, "sel", f'{{e}}{TEXT} = "1" nocase'),
    "both": (
        {"Details": ["DWORD (0x00000001)", "a"]},
        "sel",
        f'({{e}}{NUMBER} = "1" nocase OR {{e}}{TEXT} = "a" nocase)',
    ),
    "both neq": (
        {"Details|neq": ["DWORD (0x00000001)", "a"]},
        "sel",
        f'{{e}}{NUMBER} != "1" nocase AND {{e}}{TEXT} != "a" nocase',
    ),
    "no data": ({"Details": "(Empty)"}, "sel", f'{{e}}{TEXT} = "" AND {{e}}{NUMBER} = ""'),
}


@FORMATS
@pytest.mark.parametrize("case", REGISTRY_RULES)
def test_registry_rules(case: str, output_format: str):
    selection, condition, query = REGISTRY_RULES[case]
    assert _convert(_rule("registry_set", selection, condition), output_format) == _expected(query, output_format)


def test_a_path_as_falcon_writes_it():
    event: Event = {KEY: r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Foo", NAME: "Start"}
    for text, expected in {
        r"HKLM\System\CurrentControlSet\Services\Foo\Start": True,
        r"HKLM\System\CurrentControlSet\Services\\*\Start": True,
        r"*\Services\Foo\Start": True,
        r"HKU\System\CurrentControlSet\Services\Foo\Start": False,
        r"HKLM\System\CurrentControlSet\Services\Foo": False,
    }.items():
        assert compile_query(_convert(_rule("registry_set", {"TargetObject": text})))(event) is expected, text


NO_RENAMES = "this pipeline has no confirmed event for a renamed registry key"


@pytest.mark.parametrize("selection", [{"EventType": "RenameKey"}, {"EventType": "RenameKey", "TargetObject": "a"}])
def test_a_rule_that_is_only_about_renames_is_refused(selection: dict[str, Any]):
    rule = _rule("registry_event", selection)
    assert _error(rule) == (
        "A rule about renamed registry keys can't be converted when CrowdStrike Falcon recorded the events: "
        + NO_RENAMES
    )
    # With event types of its own it isn't, but there is no field for the old name.
    own = rule | {"event_types": "REGISTRY_MODIFICATION"}
    if "TargetObject" in selection:
        assert _error(own) == _message("registry_event", "TargetObject", NO_RENAMES)
    else:
        assert _convert(own) == 'metadata.event_type = "REGISTRY_MODIFICATION"'
    # Defender logs renames.
    defender = secops_defender_pipeline() + _udm()
    assert _convert(rule, pipeline=defender).startswith('metadata.event_type = "REGISTRY_MODIFICATION"')


def test_a_rule_about_renames_and_other_events_is_converted():
    rule = _rule("registry_event", {"EventType": ["SetValue", "RenameKey"], "TargetObject|endswith": "a"})
    assert _convert(rule) == (
        rf'metadata.event_type = "REGISTRY_MODIFICATION" AND {PATH.replace("{e}", "")} = /a\\?$/ nocase'
    )


# --- The events -----------------------------------------------------------------------------------------------------

EVENTS: dict[str, tuple[list[str], list[str]]] = {
    "process_creation": (["PROCESS_LAUNCH"], []),
    "file_event": (["FILE_CREATION"], []),
    "file_delete": (["FILE_DELETION"], []),
    "file_change": ([], ["FileTimestampsModified"]),
    "file_rename": ([], ["NewExecutableRenamed", "FileRenameInfo"]),
    "file_access": ([], ["FileOpenInfo", "ClassifiedSensitiveFileAccess"]),
    "file_executable_detected": ([], ["NewExecutableWritten", "PeFileWritten"]),
    "registry_add": (["REGISTRY_CREATION"], []),
    "registry_delete": (["REGISTRY_DELETION"], []),
    "registry_set": (["REGISTRY_MODIFICATION"], []),
    "registry_event": (["REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"], []),
    "network_connection": (["NETWORK_CONNECTION"], []),
    "dns_query": (["NETWORK_DNS"], []),
    "image_load": (["PROCESS_MODULE_LOAD"], []),
    "driver_load": ([], ["DriverLoad"]),
    "create_remote_thread": ([], ["InjectedThread"]),
    "process_access": (
        [],
        [
            "PrivilegedProcessHandle",
            "SuspiciousPrivilegedProcessHandle",
            "PrivilegedProcessHandleFromUnsignedModule",
            "LsassHandleFromUnsignedModule",
            "FalconProcessHandleOpDetectInfo",
        ],
    ),
    "wmi_event": ([], ["WmiFilterConsumerBindingEtw"]),
}
NOT_LOGGED_REASONS = {
    "pipe_created": "this pipeline has no confirmed event for a new named pipe",
    "create_stream_hash": "this pipeline has no confirmed event with the content or the hash of a stream",
    "raw_access_thread": "this pipeline has no confirmed fields for the values that Sysmon logs",
    "process_tampering": "this pipeline has no confirmed fields for the values that Sysmon logs",
    "registry_rename": NO_RENAMES,
}


def _one_of(field: str, names: list[str]) -> str:
    text = " OR ".join(f'{{e}}{field} = "{name}"' for name in sorted(names))
    return f"({text})" if len(names) > 1 else text


def _metadata(category: str) -> str:
    event_types, names = EVENTS[category]
    return _one_of("metadata.event_type", event_types) if event_types else _names(names)


def _names(names: list[str]) -> str:
    return _one_of("metadata.product_event_type", names)


HOST = {"principal.hostname": "h"}
ON_HOST = '{e}principal.hostname = "h" nocase'


@FORMATS
@pytest.mark.parametrize("product_name", ["windows", "linux", None])
@pytest.mark.parametrize("category", EVENTS)
def test_the_events_of_each_category(category: str, product_name: str | None, output_format: str):
    rule = _rule(category, HOST)
    rule["logsource"] = {"category": category} | ({"product": product_name} if product_name else {})
    assert _convert(rule, output_format, _both(True)) == _expected(ON_HOST, output_format, _metadata(category))
    assert _convert(rule, output_format) == _expected(ON_HOST, output_format)


@FORMATS
@pytest.mark.parametrize("category", CATEGORIES)
def test_a_rules_own_event_types_win(category: str, output_format: str):
    rule = _rule(category, HOST) | {"event_types": "PROCESS_OPEN"}
    expected = _expected(ON_HOST, output_format, '{e}metadata.event_type = "PROCESS_OPEN"')
    assert _convert(rule, output_format, _both(True)) == expected


@FORMATS
@pytest.mark.parametrize("prepend_metadata", [True, False])
@pytest.mark.parametrize("category", NOT_LOGGED)
def test_a_category_without_events_is_refused(category: str, prepend_metadata: bool, output_format: str):
    assert _error(_rule(category, HOST), output_format, _both(prepend_metadata)) == (
        f"A rule in the category {category} can't be converted when CrowdStrike Falcon recorded the events: "
        f"{NOT_LOGGED_REASONS[category]}"
    )


def test_the_table_of_events():
    rows = [(category, row) for row in CROWDSTRIKE.events for category in row.categories]
    assert {category: (sorted(row.event_types), sorted(row.names)) for category, row in rows} == {
        category: (event_types, sorted(names)) for category, (event_types, names) in EVENTS.items()
    }
    not_logged = [(category, row.reason) for row in CROWDSTRIKE.not_logged for category in row.categories]
    assert sorted(not_logged) == sorted(NOT_LOGGED_REASONS.items())
    assert CROWDSTRIKE.event_name_field == "metadata.product_event_type"
    # Each category has one row, in one of the two tables.
    assert sorted([category for category, _ in rows] + [category for category, _ in not_logged]) == sorted(CATEGORIES)
    assert CROWDSTRIKE.categories == DEFENDER.categories == frozenset(CATEGORIES)


@pytest.mark.parametrize("category", ["process_creation", "driver_load"])
def test_a_saved_rule_finds_the_same_events(category: str):
    """Names without types aren't saved, and the same pipelines add them again."""
    rules = SigmaCollection.from_dicts([_rule(category, HOST)])
    first = SecOpsBackend(_both(True)).convert(rules)
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    saved = rule.to_dict()
    assert saved.get("event_types") == (["PROCESS_LAUNCH"] if category == "process_creation" else None)
    assert [_convert(saved, pipeline=_both(True))] == first
    assert SecOpsBackend(_both(True)).convert(rules) == first


# --- The fields a condition can't use -------------------------------------------------------------------------------

NO_FIELD = "this pipeline has no confirmed field for it in these events"
OTHER_FORM = "this pipeline has no confirmed field that has it in the form Sigma rules use"
GUIDS = ["ProcessGuid", "ParentProcessGuid", "SourceProcessGuid", "SourceProcessGUID", "TargetProcessGuid"]
GUIDS += ["TargetProcessGUID"]
REFUSED: list[tuple[list[str], list[str], str]] = [
    (["User"], _all_but("process_creation"), NO_FIELD),
    (["ParentUser", "SourceUser", "TargetUser"], CATEGORIES, NO_FIELD),
    (["CurrentDirectory", "LogonGuid", "TerminalSessionId"], ["process_creation"], NO_FIELD),
    (["FileVersion"], ["process_creation", "image_load"], NO_FIELD),
    (["IntegrityLevel", "LogonId"], _all_but("process_creation"), NO_FIELD),
    (GUIDS, CATEGORIES, "these GUIDs are made by Sysmon. Falcon has its own IDs of processes"),
    (["Provider_Name"], CATEGORIES, NO_FIELD),
    (
        ["EventID"],
        CATEGORIES,
        "Falcon tells its events apart by name, such as ProcessRollup2. Google's parser stores the name in "
        "metadata.product_event_type",
    ),
    (
        ["Image", "CommandLine", "ProcessId", "ParentImage", "ParentCommandLine"],
        ["driver_load"],
        "Google's parser for Falcon stores the driver where other events have the program that acts",
    ),
    (["Description", "Product", "Company"], ["driver_load"], NO_FIELD),
    (["Signed", "Signature", "SignatureStatus"], ["image_load", "driver_load"], OTHER_FORM),
    (
        ["SourceIsIpv6", "DestinationIsIpv6"],
        ["network_connection"],
        "Falcon logs a connection over IPv6 as a NetworkConnectIP6 event, and Google's parser stores that name in "
        "metadata.product_event_type",
    ),
    (["SourcePortName", "DestinationPortName"], ["network_connection"], NO_FIELD),
    (["QueryStatus"], ["dns_query"], NO_FIELD),
    (["CreationUtcTime", "PreviousCreationUtcTime"], FILES, OTHER_FORM),
    (["IsExecutable", "Archived"], ["file_delete"], NO_FIELD),
    (["NewName"], REGISTRY, NO_RENAMES),
    (
        ["GrantedAccess", "CallTrace"],
        ["process_access"],
        "the events about process handles that were checked don't have it",
    ),
    (["SourceThreadId"], ["process_access"], NO_FIELD),
    (["StartModule", "StartAddress", "StartFunction", "NewThreadId"], ["create_remote_thread"], OTHER_FORM),
    (
        ["Operation", "EventNamespace", "Name", "Query", "Type", "Consumer", "Filter"],
        ["wmi_event"],
        OTHER_FORM,
    ),
]
REFUSED_ROWS = [
    (category, field, reason) for fields, categories, reason in REFUSED for category in categories for field in fields
]


def _message(category: str, field: str, reason: str) -> str:
    return (
        f"{field} can't be used in a condition in the category {category} when CrowdStrike Falcon recorded the events: "
        f"{reason}"
    )


def test_the_refused_table():
    in_code = [
        (category, field, row.reason)
        for row in CROWDSTRIKE.refused
        for category in row.categories
        for field in row.sigma
    ]
    assert sorted(in_code) == sorted(REFUSED_ROWS)


def test_every_field_has_one_row_for_a_category():
    rows = [(category, field) for category, field, *_ in [*STORED, *EITHER, *REFUSED_ROWS]]
    assert len(rows) == len(set(rows))


@pytest.mark.parametrize("row", REFUSED_ROWS, ids=lambda row: f"{row[0]}-{row[1]}")
def test_each_refused_field(row: tuple[str, str, str]):
    category, field, _ = row
    for selection in ({field: "a"}, {f"{field}|exists": False}, {"principal.hostname|fieldref": field}):
        assert _error(_not_refused(_rule(category, selection))) == _message(*row)


# The fields that Sigma's taxonomy gives a category and for which neither table has a row, because secops_udm's mapping
# is right for Falcon.
KEPT: dict[str, dict[str, str]] = {
    "process_creation": {
        "ProcessId": "target.process.pid",
        "Image": TARGET,
        "Description": f"{VERSION}.file_description",
        "Product": f"{VERSION}.product",
        "Company": f"{VERSION}.company",
        "OriginalFileName": f"{VERSION}.original_file",
        "CommandLine": "target.process.command_line",
        "Hashes": "hash",
        "ParentProcessId": ACTING_ID,
        "ParentImage": ACTING,
        "ParentCommandLine": ACTING_COMMAND,
    },
    "file_event": {"Image": ACTING},
    "file_change": {"Image": ACTING},
    "file_delete": {"Image": ACTING, "Hashes": "hash"},
    "file_executable_detected": {"Hashes": "hash"},
    "network_connection": {
        "Image": ACTING,
        "Protocol": "network.ip_protocol",
        "Initiated": "network.direction",
        "SourceIp": "principal.ip",
        "SourceHostname": "principal.hostname",
        "SourcePort": "principal.port",
        "DestinationIp": "target.ip",
        "DestinationHostname": "target.hostname",
        "DestinationPort": "target.port",
    },
    "dns_query": {"Image": ACTING, "QueryResults": "network.dns.answers.data"},
    "driver_load": {"Hashes": "hash"},
    "image_load": {"Image": ACTING, "ImageLoaded": TARGET, "Hashes": "hash"},
    "create_remote_thread": {"SourceImage": ACTING, "TargetImage": TARGET},
    "process_access": {"SourceImage": ACTING, "TargetImage": TARGET},
    "registry_add": {"Image": ACTING, "EventType": "metadata.event_type"},
    "registry_delete": {"Image": ACTING, "EventType": "metadata.event_type"},
    "registry_set": {"Image": ACTING, "EventType": "metadata.event_type"},
    "registry_event": {"Image": ACTING, "EventType": "metadata.event_type"},
}
# Sysmon's event for each category.
EVENT_IDS: dict[str, list[int]] = {
    "process_creation": [1],
    "file_change": [2],
    "network_connection": [3],
    "driver_load": [6],
    "image_load": [7],
    "create_remote_thread": [8],
    "process_access": [10],
    "file_event": [11],
    "registry_add": [12],
    "registry_delete": [12],
    "registry_set": [13],
    "registry_event": [12, 13],
    "wmi_event": [19, 20, 21],
    "dns_query": [22],
    "file_delete": [23],
    "file_executable_detected": [29],
}
# The time of the event and the name of the rule in Sysmon's configuration, which secops_udm refuses. EventType is the
# kind of WMI event there.
NO_ROW = {"UtcTime", "RuleName"}


@pytest.mark.parametrize("category", EVENT_IDS)
def test_every_field_of_sigmas_taxonomy_has_an_answer(category: str):
    fields = {field for event_id in EVENT_IDS[category] for field in SYSMON_EVENTS[event_id].split()} - NO_ROW
    if category == "wmi_event":
        fields -= {"EventType"}
    with_row = {field for row_category, field, *_ in [*STORED, *EITHER, *REFUSED_ROWS] if row_category == category}
    if category in REGISTRY:
        with_row |= {"TargetObject", "Details"}
    if category == USER[0]:
        with_row |= {USER[1]}
    assert fields - with_row == set(KEPT.get(category, {}))
    for field, udm in KEPT.get(category, {}).items():
        value = "true" if field == "Initiated" else SYSMON_VALUES.get(field, "a")
        assert _convert(_rule(category, {field: value})).startswith(f"{udm} = "), field


def test_a_refused_field_outside_a_condition():
    """It gets the name that secops_udm gives it, or stays."""
    rule: dict[str, Any] = _rule("process_creation", HOST) | {
        "fields": ["ParentUser", "EventID", "LogonId", "Image", "imphash"]
    }
    fields = ["principal.user.userid", "metadata.product_event_type", LOGON, TARGET, IMPORT_HASH]
    rules = SigmaCollection.from_dicts([rule])
    SecOpsBackend(_both()).convert(rules)
    [converted] = rules.rules
    assert isinstance(converted, SigmaRule)
    assert converted.fields == fields


# --- Which rules, and the pipeline itself ---------------------------------------------------------------------------


@FORMATS
@pytest.mark.parametrize(
    "logsource",
    [
        {"category": "process_creation", "service": "sysmon", "product": "windows"},
        {"service": "security", "product": "windows"},
        {"category": "firewall"},
        {"category": "process_termination", "product": "windows"},
        {"product": "github", "service": "audit"},
    ],
    ids=lambda logsource: "-".join(logsource.values()),
)
def test_other_rules_are_unchanged(logsource: dict[str, str], output_format: str):
    selection = {"Hashes": "IMPHASH=aa", "User": "a", "target.hostname": "h"}
    rule = _rule("x", selection) | {"logsource": logsource}

    def outcome(pipeline: ProcessingPipeline) -> str:
        try:
            return _convert(rule, output_format, pipeline)
        except SigmaError as error:
            return str(error)

    assert outcome(_both(True)) == outcome(_udm(True))


def test_the_pipeline_itself():
    pipeline = secops_crowdstrike_pipeline()
    assert (pipeline.name, pipeline.priority) == ("Google SecOps CrowdStrike Falcon Pipeline", 10)
    assert set(pipeline.allowed_backends) == {"secops"}
    [item] = pipeline.items
    assert isinstance(item.transformation, EdrFieldMappingTransformation)
    assert item.rule_conditions == [IsEndpointRuleCondition(CROWDSTRIKE.categories)]
    assert item.identifier == "secops_crowdstrike_field_mappings"
    assert secops_crowdstrike_pipeline().items[0].transformation is not item.transformation


@FORMATS
@pytest.mark.parametrize("category", EVENTS)
def test_running_the_step_twice_changes_nothing(category: str, output_format: str):
    selection = {"imphash": "aa"}
    selection |= {"LogonId": "0x3e7"} if category == "process_creation" else {}
    selection |= {"TargetFilename": "f"} if category in FILES else {}
    rule = _rule(category, selection)
    twice = _edr_pipeline(CROWDSTRIKE, "first") + secops_crowdstrike_pipeline() + _udm(True)
    assert _convert(rule, output_format, twice) == _convert(rule, output_format, _both(True))


# --- Correlation rules and saved rules ------------------------------------------------------------------------------

WRITTEN_RULE = """
title: Written
name: written
logsource: {category: file_event, product: windows}
detection:
  sel: {TargetFilename|endswith: '.dll'}
  condition: sel
"""
DRIVER_RULE = """
title: Driver
name: driver
logsource: {category: driver_load, product: windows}
detection:
  sel: {Hashes: 'IMPHASH=aa'}
  condition: sel
"""
DRIVER = f'($event1.{IMPORT_HASH} = "aa" nocase OR $event1.{DRIVERS_IMPORT_HASH} = "aa" nocase)'
WRITTEN = rf"($event1.{FILE} = /\.dll$/ nocase OR any $event1.{FILE_NAMES} = /\.dll$/ nocase)"


@pytest.mark.parametrize("prepend_metadata", [True, False])
def test_a_temporal_correlation_rule(prepend_metadata: bool):
    """One of its rules has an event type and the other the name of an event without a type."""
    rules = collection(
        WRITTEN_RULE, DRIVER_RULE, correlation("temporal", "[written, driver]", "[principal.hostname]", condition="")
    )
    group = "$group_principal_hostname = $event1.principal.hostname"
    written, driver = (
        (['$event1.metadata.event_type = "FILE_CREATION"'], ['$event1.metadata.product_event_type = "DriverLoad"'])
        if prepend_metadata
        else ([], [])
    )
    assert CheckedBackend(_both(prepend_metadata)).convert(rules, "yara_l") == [
        expected_rule(
            [*written, WRITTEN, group, *for_event(2, *driver, DRIVER, group)],
            "$event1 and $event2",
            match="$group_principal_hostname over 5m",
        )
    ]


@pytest.mark.parametrize(
    ("rule", "described"),
    [
        (correlation(rules="[written]", group_by="[TargetFilename]"), "The group-by field 'TargetFilename'"),
        (
            correlation("value_count", "[written]", "[Image]", condition="{field: TargetFilename, gte: 2}"),
            "The condition's field 'TargetFilename'",
        ),
    ],
    ids=["group-by", "field"],
)
def test_a_correlation_rule_cannot_use_a_file_path(rule: str, described: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        CheckedBackend(_both()).convert(collection(WRITTEN_RULE, rule), "yara_l")
    assert str(error.value) == (
        f"{described} (in the rule 'written') maps to several fields ({FILE}, {FILE_NAMES}), and only one can be used"
    )


@pytest.mark.parametrize(
    ("rule", "described"),
    [
        (correlation(rules="[driver]", group_by="[imphash]"), "The group-by field 'imphash'"),
        (
            correlation("value_count", "[driver]", "[principal.hostname]", condition="{field: Imphash, gte: 2}"),
            "The condition's field 'Imphash'",
        ),
    ],
    ids=["group-by", "field"],
)
def test_a_correlation_rule_cannot_use_the_import_hash_of_a_driver(rule: str, described: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        CheckedBackend(_both()).convert(collection(DRIVER_RULE, rule), "yara_l")
    assert str(error.value) == (
        f"{described} (in the rule 'driver') maps to several fields ({IMPORT_HASH}, {DRIVERS_IMPORT_HASH}), and only "
        "one can be used"
    )


def test_a_correlation_rule_grouped_by_fields_with_a_row():
    rules = collection(WRITTEN_RULE, correlation(rules="[written]", group_by="[ParentImage]"))
    assert CheckedBackend(_both()).convert(rules, "yara_l") == [
        expected_rule(
            [WRITTEN, f"$group_parentimage = $event1.{ITS_PARENT}"],
            "#event1 >= 10",
            match="$group_parentimage over 5m",
        )
    ]


@FORMATS
@pytest.mark.parametrize(
    ("selection", "saved"),
    [
        ({"LogonId": ["0x3e7", "0x3e4"]}, {LOGON: ["SYSTEM", "999", "NETWORK_SERVICE", "996"]}),
        ({"LogonId|neq": "0x3e7"}, {f"{LOGON}|neq": ["SYSTEM", "999"]}),
        ({"LogonId|all": ["0x6", "5"]}, {f"{LOGON}|all": ["6", "5"]}),
        ({"LogonId|all": ["0x3e7", "5"]}, [{LOGON: ["SYSTEM", "999"]}, {LOGON: "5"}]),
        ({"Hashes": "IMPHASH=aa", "IntegrityLevel": "High"}, None),
    ],
    ids=lambda value: str(value)[:40],
)
def test_a_saved_rule_converts_to_the_same_query(selection: dict[str, Any], saved: Any, output_format: str):
    rule = _rule("process_creation", selection)
    expected = _convert(rule, output_format)
    rules = SigmaCollection.from_dicts([rule])
    SecOpsBackend(_both()).convert(rules)
    [converted] = rules.rules
    assert isinstance(converted, SigmaRule)
    if isinstance(saved, list):
        # Groups joined with AND have no form in a Sigma rule.
        with pytest.raises(SigmaValueError):
            converted.to_dict()
        return
    saved_rule = converted.to_dict()
    if saved is not None:
        assert saved_rule["detection"]["sel"] == saved
    for pipeline in (_both(), _udm()):
        assert _convert(saved_rule, output_format, pipeline) == expected


# --- The page -------------------------------------------------------------------------------------------------------


def _section(heading: str) -> str:
    return DOCS_PAGE.read_text(encoding="utf-8").split(f"\n### {heading}\n")[1].split("\n#")[0]


def _table(heading: str, header: str) -> list[list[str]]:
    """The rows of the table in a section of the page whose first cell is header."""
    [table] = [part for part in _section(heading).split("\n\n") if part.startswith(f"| {header} |")]
    return [[cell.strip() for cell in re.split(r" \|(?= )", line.strip("|"))] for line in table.splitlines()[2:]]


def _in_code_marks(cell: str) -> list[str]:
    return re.findall(r"`([^`]+)`", cell)


def _categories(cell: str) -> list[str]:
    named = _in_code_marks(cell)
    marked = ", ".join(f"`{name}`" for name in named)
    if cell.startswith("all"):
        assert cell == ("all but " + marked if named else "all")
        return _all_but(*named)
    assert cell == marked
    return named


def test_the_pages_table_of_stored_fields():
    rows = [
        (category, field, *_in_code_marks(udm))
        for fields, categories, udm, _ in _table("Falcon fields stored elsewhere", "Sigma field")
        for category, field in product(_categories(categories), _in_code_marks(fields))
    ]
    assert sorted(rows) == sorted([*STORED, *EITHER, USER])


def test_the_pages_table_of_logon_ids():
    rows = _table("Falcon fields stored elsewhere", "`LogonId` in the rule")
    assert len(rows) == 6
    for values, searched in rows:
        texts = _in_code_marks(searched)
        pattern = "|".join(f"^{text}$" for text in texts)
        query = f"= /{pattern}/ nocase" if len(texts) > 1 else f'= "{texts[0]}" nocase'
        for value in _in_code_marks(values):
            assert _convert(_rule("process_creation", {"LogonId": value})) == f"{LOGON} {query}"


def test_the_pages_table_of_refused_fields():
    rows = [
        (category, field, reason.replace("`", ""))
        for fields, categories, reason in _table("Fields refused for Falcon", "Sigma field")
        for category, field in product(_categories(categories), _in_code_marks(fields))
    ]
    assert sorted(rows) == sorted(
        (category, field, reason[0].upper() + reason[1:]) for category, field, reason in REFUSED_ROWS
    )


def test_the_pages_table_of_events():
    rows = {
        category: (_in_code_marks(event_types), _in_code_marks(names))
        for categories, event_types, names in _table("Falcon events that a rule searches", "Category")
        for category in _categories(categories)
    }
    assert rows == EVENTS


def test_the_pages_list_of_refused_categories():
    found = re.findall(r"^- \*\*(.+?):\*\* (.+?)\.$", _section("Categories refused for Falcon"), re.M)
    rows = [(category, reason) for categories, reason in found for category in _categories(categories)]
    assert sorted(rows) == sorted(NOT_LOGGED_REASONS.items())


def test_the_pages_table_of_registry_data():
    rows = _table("Registry rules with Falcon", "`Details` in the rule")
    assert len(rows) == 4
    for written, searched, field in rows:
        [value] = _in_code_marks(written)
        query = _convert(_rule("registry_set", {"Details": value}))
        if field == "both":
            assert query == f'{TEXT} = "" AND {NUMBER} = ""'
        else:
            assert query == f'{_in_code_marks(field)[0]} = "{_in_code_marks(searched)[0]}" nocase'
