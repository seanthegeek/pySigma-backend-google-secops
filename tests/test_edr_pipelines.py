"""The pipelines for endpoint detection and response (EDR) products, so far Microsoft Defender for Endpoint's (#215).

The expected fields and reasons are written out here from Google's MICROSOFT_DEFENDER_ENDPOINT page
(https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint) and not read from
the code.
"""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from importlib import resources
from itertools import product
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_defender_pipeline, secops_udm_pipeline
from sigma.pipelines.secops.edr import DEFENDER, EdrFieldMappingTransformation, IsEndpointRuleCondition
from sigma.pipelines.secops.validators import is_valid_udm_field
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.resolver import ProcessingPipelineResolver
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaRule
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
DOCS_PAGE = Path(__file__).parent.parent / "docs" / "edr-pipelines.md"
UDM_SCHEMA = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)

LEVEL = 'target.resource.attribute.labels["process_integrity_level"]'
STARTED = "target.file.full_path"
ACTING = "principal.process.file.full_path"
ACTING_COMMAND = "principal.process.command_line"

# The categories whose events Defender logs, and those for which it has no event of its own.
REGISTRY = ["registry_event", "registry_add", "registry_set", "registry_delete"]
NOT_A_NEW_PROCESS = [
    "file_event",
    "file_change",
    "file_rename",
    "file_delete",
    "file_access",
    "create_stream_hash",
    *REGISTRY,
    "network_connection",
    "dns_query",
    "image_load",
    "driver_load",
    "pipe_created",
    "create_remote_thread",
    "process_access",
    "wmi_event",
]
LOGGED = ["process_creation", *NOT_A_NEW_PROCESS]
NOT_LOGGED = ["raw_access_thread", "process_tampering", "file_executable_detected"]


def _rule(category: str, selection: Any, condition: str = "sel", **extra: Any) -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": {"category": category, "product": "windows"},
        "detection": {"sel": selection, "condition": condition, **extra},
    }


def _udm(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_udm_pipeline(prepend_metadata=prepend_metadata)


def _both(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_defender_pipeline() + _udm(prepend_metadata)


def _convert(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    [converted] = SecOpsBackend(pipeline or _both()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return converted


def _error(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format, pipeline)
    return str(error.value)


def _outcome(rule: dict[str, Any], output_format: str, pipeline: ProcessingPipeline) -> str:
    """The query, or the error."""
    try:
        return _convert(rule, output_format, pipeline)
    except SigmaError as error:
        return f"{type(error).__name__}: {error}"


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query written with {e} in front of each field name."""
    if output_format == "default":
        return query.replace("{e}", "")
    line = query.replace("{e}", "$event1.")
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {line}\n\n  condition:\n    $event1\n}}'
    )


# --- The fields that are stored elsewhere ---------------------------------------------------------------------------

STORED: list[tuple[str, str, str]] = [
    ("process_creation", "Image", STARTED),
    ("process_creation", "IntegrityLevel", LEVEL),
    ("create_remote_thread", "SourceCommandLine", ACTING_COMMAND),
    ("image_load", "ProcessId", "principal.process.pid"),
    ("file_rename", "SourceFilename", "src.file.full_path"),
    ("file_access", "FileName", STARTED),
    ("network_connection", "DestinationHostname", "target.url"),
]

# The modifier, the value, the condition, and the query with {f} for the field.
SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "value": ("", "a.exe", "sel", '{f} = "a.exe" nocase'),
    "not": ("", "a.exe", "not sel", '{f} != "a.exe" nocase'),
    "neq": ("|neq", "a.exe", "sel", '{f} != "a.exe" nocase'),
    "list": ("", ["a.exe", "b.exe"], "sel", r"{f} = /^a\.exe$|^b\.exe$/ nocase"),
    "not list": ("", ["a", "b"], "not sel", "({f} != /^a$/ nocase AND {f} != /^b$/ nocase)"),
    "contains": ("|contains", "a", "sel", "{f} = /a/ nocase"),
    "contains all": ("|contains|all", ["a", "b"], "sel", "{f} = /a/ nocase AND {f} = /b/ nocase"),
    "cased": ("|cased|endswith", "\\a.exe", "sel", r"{f} = /\\a\.exe$/"),
    "re": ("|re", "a+", "sel", "{f} = /a+/"),
    "number": ("", 7, "sel", '{f} = "7" nocase'),
    "null": ("", None, "sel", '{f} = ""'),
    "exists": ("|exists", True, "sel", '{f} != ""'),
    "star": ("", "*", "sel", '{f} != ""'),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("row", STORED, ids=lambda row: f"{row[0]}-{row[1]}")
def test_each_stored_field_with_each_shape(row: tuple[str, str, str], shape: str, output_format: str):
    category, field, udm = row
    modifier, value, condition, query = SHAPES[shape]
    output = _convert(_rule(category, {f"{field}{modifier}": value}, condition), output_format)
    assert output == _expected(query.replace("{f}", "{e}" + udm), output_format)


def test_the_stored_table():
    assert sorted((category, row.sigma, row.udm) for row in DEFENDER.stored for category in row.categories) == sorted(
        STORED
    )


@pytest.mark.parametrize("row", STORED, ids=lambda row: f"{row[0]}-{row[1]}")
def test_every_stored_field_is_a_udm_field_that_secops_udm_does_not_give(row: tuple[str, str, str]):
    category, field, udm = row
    assert is_valid_udm_field(udm, UDM_SCHEMA)
    alone = _outcome(_rule(category, {field: "Low"}), "default", _udm())
    assert not alone.startswith(f"{udm} ")
    assert _convert(_rule(category, {field: "Low"})) == f'{udm} = "Low" nocase'


@FORMATS
@pytest.mark.parametrize(
    ("category", "udm"),
    [
        ("process_creation", "target.process.command_line"),
        ("file_event", ACTING_COMMAND),
        ("registry_set", ACTING_COMMAND),
        ("network_connection", ACTING_COMMAND),
        ("dns_query", ACTING_COMMAND),
        ("image_load", ACTING_COMMAND),
        ("pipe_created", ACTING_COMMAND),
    ],
)
def test_command_lines_are_where_secops_udm_maps_them(category: str, udm: str, output_format: str):
    """Defender's table has no row for CommandLine, because secops_udm already maps it to where the page stores it."""
    expected = _expected(f'{{e}}{udm} = "a" nocase', output_format)
    assert _convert(_rule(category, {"CommandLine": "a"}), output_format) == expected


@FORMATS
def test_integrity_levels_stay_text(output_format: str):
    """secops_udm turns names and SIDs into numbers, but the label has the name."""
    levels = ["High", "S-1-16-16384", "System"]
    rule = _rule("process_creation", {"IntegrityLevel": levels})
    assert _convert(rule, output_format) == _expected(
        f"{{e}}{LEVEL} = /^High$|^S-1-16-16384$|^System$/ nocase", output_format
    )
    assert _convert(rule, pipeline=_udm()) == (
        "(target.process.integrity_level_rid = 12288 OR target.process.integrity_level_rid = 16384)"
    )


# An example of a query for each category whose events Defender logs, with the event type filter: the selection, the
# filter, and the query.
FILTERED: dict[str, tuple[dict[str, str], list[str], str]] = {
    "process_creation": ({"Image": "a"}, ["PROCESS_LAUNCH"], f'{STARTED} = "a" nocase'),
    "file_event": (
        {"TargetFilename": "f", "CommandLine": "c"},
        ["FILE_CREATION"],
        f'{STARTED} = "f" nocase AND {ACTING_COMMAND} = "c" nocase',
    ),
    "file_change": ({"Image": "a"}, ["FILE_MODIFICATION"], f'{ACTING} = "a" nocase'),
    "file_rename": ({"SourceFilename": "a"}, ["FILE_MOVE"], 'src.file.full_path = "a" nocase'),
    "file_delete": ({"TargetFilename": "a"}, ["FILE_DELETION"], f'{STARTED} = "a" nocase'),
    "file_access": ({"FileName": "a"}, ["FILE_READ"], f'{STARTED} = "a" nocase'),
    "create_stream_hash": ({"Image": "a"}, ["FILE_CREATION"], f'{ACTING} = "a" nocase'),
    "registry_event": (
        {"Image": "a"},
        ["REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"],
        f'{ACTING} = "a" nocase',
    ),
    "registry_add": ({"Image": "a"}, ["REGISTRY_CREATION"], f'{ACTING} = "a" nocase'),
    "registry_set": ({"Image": "a"}, ["REGISTRY_MODIFICATION"], f'{ACTING} = "a" nocase'),
    "registry_delete": ({"Image": "a"}, ["REGISTRY_DELETION"], f'{ACTING} = "a" nocase'),
    "network_connection": ({"DestinationHostname": "a"}, ["NETWORK_CONNECTION"], 'target.url = "a" nocase'),
    "dns_query": ({"QueryResults": "a"}, ["NETWORK_DNS"], 'network.dns.answers.data = "a" nocase'),
    "image_load": ({"Image": "a"}, ["PROCESS_MODULE_LOAD"], f'{ACTING} = "a" nocase'),
    "driver_load": ({"ImageLoaded": "a"}, ["PROCESS_MODULE_LOAD"], 'target.process.file.full_path = "a" nocase'),
    "pipe_created": ({"Image": "a"}, ["PROCESS_UNCATEGORIZED"], f'{ACTING} = "a" nocase'),
    "create_remote_thread": (
        {"SourceCommandLine": "a"},
        ["PROCESS_INJECTION", "PROCESS_MODULE_LOAD"],
        f'{ACTING_COMMAND} = "a" nocase',
    ),
    "process_access": ({"SourceImage": "a"}, ["PROCESS_OPEN"], f'{ACTING} = "a" nocase'),
    "wmi_event": ({"ComputerName": "a"}, ["USER_RESOURCE_ACCESS"], 'hostname = "a" nocase'),
}


@pytest.mark.parametrize("category", LOGGED)
def test_the_event_type_filter_stays(category: str):
    selection, types, query = FILTERED[category]
    filters = " OR ".join(f'metadata.event_type = "{name}"' for name in types)
    filters = f"({filters})" if len(types) > 1 else filters
    assert _convert(_rule(category, selection), pipeline=_both(prepend_metadata=True)) == f"{filters} AND {query}"


# Fields that Sysmon logs for a remote thread, and others that rules might have.
@pytest.mark.parametrize(
    "field",
    ["SourceImage", "TargetImage", "SourceCommandLine", "Image", "CommandLine", "ComputerName", "SourceProcessId"]
    + ["User", "SourceUser", "TargetUser", "ProcessId", "ProcessGuid", "StartModule", "EventID", "Hashes"],
)
def test_a_remote_thread_rule_can_choose_the_event_type_of_defenders_events(field: str):
    """The page recommends it, so it must not change the rest of the query: a rule's own event types also choose its
    field mappings."""
    rule = _rule("create_remote_thread", {field: "1"})
    own = rule | {"event_types": "PROCESS_UNCATEGORIZED"}
    assert _outcome(own, "default", _both()) == _outcome(rule, "default", _both())


def test_the_filter_of_a_remote_thread_rule_with_its_own_event_type():
    rule = _rule("create_remote_thread", {"SourceImage": "a"}) | {"event_types": "PROCESS_UNCATEGORIZED"}
    expected = f'metadata.event_type = "PROCESS_UNCATEGORIZED" AND {ACTING} = "a" nocase'
    assert _convert(rule, pipeline=_both(prepend_metadata=True)) == expected


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_new_program_file_can_be_found_with_a_file_event_rule(output_format: str):
    """The page recommends it in place of a file_executable_detected rule."""
    rule = _rule("file_event", {"target.file.file_type": "FILE_TYPE_PE_EXE", "TargetFilename": "a"})
    query = f'{{e}}target.file.file_type = "FILE_TYPE_PE_EXE" AND {{e}}{STARTED} = "a" nocase'
    assert _convert(rule, output_format) == _expected(query, output_format)


@FORMATS
def test_two_fields_are_compared(output_format: str):
    # Image is mapped on both sides of |fieldref.
    rule = _rule("process_creation", {"Image|fieldref": "ParentImage", "CommandLine|fieldref": "Image"})
    command = "target.process.command_line"
    assert _convert(rule, output_format) == _expected(
        f'({{e}}{STARTED} = {{e}}{ACTING} nocase AND {{e}}{STARTED} != "") '
        f'AND ({{e}}{command} = {{e}}{STARTED} nocase AND {{e}}{command} != "")',
        output_format,
    )


@FORMATS
def test_fields_in_nested_lists_of_maps(output_format: str):
    rule = _rule("process_creation", [{"Image": "a", "CommandLine": "c"}, {"Image": "b"}], "sel and not other")
    rule["detection"]["other"] = {"Image|endswith": "\\d"}
    query = (
        f'(({{e}}{STARTED} = "a" nocase AND {{e}}target.process.command_line = "c" nocase) OR '
        f'{{e}}{STARTED} = "b" nocase) AND {{e}}{STARTED} != /\\\\d$/ nocase'
    )
    assert _convert(rule, output_format) == _expected(query, output_format)


# --- The fields that are refused ------------------------------------------------------------------------------------

TWO_FIELDS = (
    "Google's parser for Defender stores the domain and the name in two fields, principal.administrative_domain and "
    "principal.user.userid"
)
PARENT_NAME = (
    "Defender logs the file name of the parent process, usually without its path. Google's parser stores it in "
    "principal.process.parent_process.file.names"
)
NO_FIELD = "Google's page for the Defender parser has no field of its own for it"
NO_EVENT = "Defender logs no such event"
ACTING_ID = (
    "Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of the process in "
    'additional.fields["InitiatingProcessUniqueId"]'
)
NOT_FOR_A_LOADED_FILE = "Defender doesn't log it for a loaded file"

# The fields, the categories and the reason.
REFUSED: list[tuple[list[str], list[str], str]] = [
    (["User"], NOT_A_NEW_PROCESS, TWO_FIELDS),
    (["ParentUser"], ["process_creation"], TWO_FIELDS),
    (["SourceUser"], ["process_access"], TWO_FIELDS),
    (
        ["User"],
        ["process_creation"],
        "Google's parser for Defender stores the domain and the name in two fields, target.administrative_domain and "
        "target.user.userid",
    ),
    (
        ["CurrentDirectory"],
        ["process_creation"],
        "Defender is known to log it only for Linux and macOS processes, and Google's parser stores it in "
        'additional.fields["ProcessCurrentWorkingDirectory"]',
    ),
    (
        ["LogonId"],
        ["process_creation"],
        "Defender logs a decimal number, such as 999, where Sigma rules have 0x3e7. Google's parser stores it in "
        "network.session_id",
    ),
    (
        ["FileVersion"],
        ["process_creation"],
        "Defender logs the version of the product instead, which can differ. Google's parser stores it in "
        'additional.fields["process_version_info_product_version"]',
    ),
    (
        ["ProcessGuid"],
        ["process_creation"],
        "Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of a process in "
        'additional.fields["ProcessUniqueId"]',
    ),
    (["ParentProcessGuid"], ["process_creation"], ACTING_ID),
    (["ProcessGuid"], ["image_load"], ACTING_ID),
    (["Provider_Name"], LOGGED, "Defender's events don't come from a Windows event provider"),
    (
        ["EventID"],
        LOGGED,
        "Defender's events have no event ID. Google's parser stores the kind of event, such as FileCreated, in "
        "security_result.summary",
    ),
    (["imphash", "Imphash"], LOGGED, "Defender doesn't log import hashes"),
    (["ParentImage"], NOT_A_NEW_PROCESS, PARENT_NAME),
    (["SourceParentImage"], ["create_remote_thread"], PARENT_NAME),
    (
        ["ParentCommandLine"],
        NOT_A_NEW_PROCESS,
        "Defender doesn't log the command line of the parent process for these events",
    ),
    (
        ["TargetObject", "NewName"],
        REGISTRY,
        "Google's parser for Defender stores the key in target.registry.registry_key and the name of the value in "
        "target.registry.registry_value_name, and Defender writes HKEY_LOCAL_MACHINE where Sigma rules have HKLM",
    ),
    (
        ["Details"],
        REGISTRY,
        "Defender logs a number as 1, where Sigma rules have DWORD (0x00000001). Google's parser stores the data in "
        "target.registry.registry_value_data",
    ),
    (
        ["Initiated"],
        ["network_connection"],
        "Google's page for the Defender parser gives a direction only for some connection events, and not for "
        "ConnectionSuccess. The kind of connection is in security_result.summary",
    ),
    (["SourceIsIpv6"], ["network_connection"], NO_FIELD),
    (
        ["QueryName"],
        ["dns_query"],
        "Google's parser for Defender stores the name in a DnsQueryRequest or DnsQueryResponse event, in "
        "target.hostname, only when the event names no device",
    ),
    (
        ["Image"],
        ["dns_query"],
        "Google's page for the Defender parser gives two fields for it, principal.process.file.full_path and "
        "intermediary.process.file.full_path",
    ),
    (
        ["Signed", "SignatureStatus", "Signature", "OriginalFileName", "Description", "Product", "Company"],
        ["image_load"],
        NOT_FOR_A_LOADED_FILE,
    ),
    (
        ["PipeName"],
        ["pipe_created"],
        "Defender writes \\Device\\NamedPipe in front of the name. Google's parser stores it in target.file.full_path",
    ),
    (
        ["StartModule", "StartAddress", "StartFunction", "TargetParentProcessId"],
        ["create_remote_thread"],
        NO_FIELD,
    ),
    (
        ["GrantedAccess"],
        ["process_access"],
        "Defender logs the access that was asked for, as a decimal number, such as 5136 for 0x1410. Google's parser "
        'stores it in additional.fields["DesiredAccess"]',
    ),
    (["CallTrace"], ["process_access"], NO_FIELD),
    (
        ["TargetFilename"],
        ["create_stream_hash"],
        "Google's parser for Defender stores the file in target.file.full_path and the name of the stream in "
        'additional.fields["FileStreamName"], where Sigma rules have both in one text',
    ),
    (["Contents"], ["create_stream_hash"], NO_FIELD),
    (["Hash"], ["create_stream_hash"], "Sigma rules look for an import hash here, and Defender doesn't log one"),
    (
        ["Destination"],
        ["wmi_event"],
        "Google's parser for Defender stores the WMI consumer in additional.fields[\"Consumer\"], and it isn't "
        "documented whether that has the command that Sigma rules look for here",
    ),
    (["Image", "Device"], ["raw_access_thread"], NO_EVENT),
    (["Image", "Type"], ["process_tampering"], NO_EVENT),
    (
        ["TargetFilename"],
        ["file_executable_detected"],
        "Defender has no separate event for a new program file. It logs a FileCreated event, and Google's parser sets "
        "target.file.file_type to FILE_TYPE_PE_EXE",
    ),
]
REFUSED_ROWS = [
    (category, field, reason) for fields, categories, reason in REFUSED for category in categories for field in fields
]


def _message(category: str, field: str, reason: str) -> str:
    return (
        f"{field} can't be used in a condition in the category {category} when Microsoft Defender for Endpoint "
        f"recorded the events: {reason}"
    )


def test_the_refused_table():
    in_code = [
        (category, field, row.reason) for row in DEFENDER.refused for category in row.categories for field in row.sigma
    ]
    assert sorted(in_code) == sorted(REFUSED_ROWS)


def test_every_field_has_one_row_for_a_category():
    rows = [(category, field) for category, field, _ in STORED + REFUSED_ROWS]
    assert len(rows) == len(set(rows))


@FORMATS
@pytest.mark.parametrize("row", REFUSED_ROWS, ids=lambda row: f"{row[0]}-{row[1]}")
def test_each_refused_field(row: tuple[str, str, str], output_format: str):
    category, field, _ = row
    assert _error(_rule(category, {field: "a"}), output_format) == _message(*row)


@FORMATS
@pytest.mark.parametrize(
    ("modifier", "value", "condition"),
    [
        ("", ["a", "b"], "sel"),
        ("", "a", "not sel"),
        ("|neq", "a", "sel"),
        ("|contains|all", ["a", "b"], "sel"),
        ("|re", "a+", "sel"),
        ("|windash", "-a", "sel"),
        ("|expand", "%users%", "sel"),
        ("|fieldref", "CommandLine", "sel"),
        ("", None, "sel"),
        ("", "", "sel"),
        ("|exists", True, "sel"),
        ("|exists", False, "sel"),
        ("", "a", "other or sel"),
    ],
)
def test_a_refused_field_with_any_value(modifier: str, value: Any, condition: str, output_format: str):
    [reason] = [reason for category, field, reason in REFUSED_ROWS if (category, field) == ("process_creation", "User")]
    rule = _rule("process_creation", {f"User{modifier}": value}, condition, other=[{"Image": "i"}, {"Image": "j"}])
    assert _error(rule, output_format) == _message("process_creation", "User", reason)
    nested = _rule("process_creation", [{"Image": "i"}, {"Image": "j", f"User{modifier}": value}], "sel")
    assert _error(nested, output_format) == _message("process_creation", "User", reason)


@FORMATS
@pytest.mark.parametrize("value", ["User", ["ParentImage", "User"]])
def test_a_comparison_with_a_refused_field(value: Any, output_format: str):
    [reason] = [reason for category, field, reason in REFUSED_ROWS if (category, field) == ("process_creation", "User")]
    rule = _rule("process_creation", {"Image|fieldref": value})
    assert _error(rule, output_format) == _message("process_creation", "User", reason)


def test_an_import_hash_in_hashes_is_not_refused():
    # The field is where secops_udm maps it, and only the page says that Defender has no import hash.
    rule = _rule("process_creation", {"Hashes|contains": ["MD5=aa", "IMPHASH=bb"]})
    assert _convert(rule) == _convert(rule, pipeline=_udm())
    assert _convert(rule) == "(hash = /aa/ nocase OR target.process.file.file_metadata.pe.import_hash = /bb/ nocase)"


def test_an_earlier_pipeline_can_map_a_refused_field():
    own = ProcessingPipeline([ProcessingItem(FieldMappingTransformation({"User": "target.user.userid"}))], priority=5)
    rule = _rule("process_creation", {"User": "SYSTEM"})
    assert _convert(rule, pipeline=own + _both()) == 'target.user.userid = "SYSTEM" nocase'


def test_an_error_names_the_rule_file_and_is_collected(tmp_path: Path):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {product: windows, category: process_access}\n"
        "detection:\n  sel: {CallTrace: a}\n  condition: sel\n"
    )
    message = f"{_message('process_access', 'CallTrace', NO_FIELD)} in {file}"
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_both()).convert(SigmaCollection.load_ruleset([file]))
    assert str(error.value) == message
    backend = SecOpsBackend(_both(), collect_errors=True)
    assert backend.convert(SigmaCollection.load_ruleset([file])) == []
    assert [str(error) for _, error in backend.errors] == [message]


def test_an_error_in_a_filter_names_the_filters_file(tmp_path: Path):
    logsource = "logsource: {product: windows, category: process_creation}\n"
    (tmp_path / "rule.yml").write_text(
        f"title: Case\nname: case\n{logsource}detection:\n  sel: {{Image: i}}\n  condition: sel\n"
    )
    file = tmp_path / "the_filter.yml"
    file.write_text(
        f"title: The filter\n{logsource}filter:\n  rules: [case]\n  excluded: {{imphash: a}}\n"
        "  condition: not excluded\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_both()).convert(SigmaCollection.load_ruleset([tmp_path]))
    reason = "Defender doesn't log import hashes"
    assert str(error.value) == f"{_message('process_creation', 'imphash', reason)} in {file}"


# --- Which rules ----------------------------------------------------------------------------------------------------


def test_the_categories():
    assert DEFENDER.categories == {*LOGGED, *NOT_LOGGED}


@pytest.mark.parametrize("product_name", ["windows", "linux", "macos", None])
def test_every_operating_system_and_a_rule_without_a_product(product_name: str | None):
    rule = _rule("process_creation", {"Image": "a"})
    rule["logsource"] = {"category": "process_creation"} | ({"product": product_name} if product_name else {})
    assert _convert(rule) == f'{STARTED} = "a" nocase'


ALL_FIELDS = {field: "Low" for _, field, _ in STORED + REFUSED_ROWS}


@FORMATS
@pytest.mark.parametrize(
    "logsource",
    [
        {"category": "process_creation", "product": "windows", "service": "sysmon"},
        {"category": "process_creation", "product": "linux", "service": "sysmon"},
        {"category": "process_creation", "product": "windows", "service": "security"},
        {"category": "file_event", "product": "paloalto", "service": "globalprotect"},
        # Products in PRODUCT_SOURCES, also where the entry there is for one service.
        {"category": "process_creation", "product": "github"},
        {"category": "network_connection", "product": "fortigate"},
        {"category": "network_connection", "product": "cisco"},
        # No category, or one that isn't in the table.
        {"product": "windows"},
        {"service": "sysmon", "product": "windows"},
        {"category": "registry_rename", "product": "windows"},
        {"category": "process_termination", "product": "windows"},
        {"category": "ps_script", "product": "windows"},
        {"category": "proxy"},
    ],
    ids=lambda logsource: "-".join(logsource.values()),
)
def test_other_rules_are_unchanged(logsource: dict[str, str], output_format: str):
    converted = 0
    for field, value in ALL_FIELDS.items():
        rule = _rule("", {field: value})
        rule["logsource"] = logsource
        rule["fields"] = [field]
        alone = _outcome(rule, output_format, _udm(prepend_metadata=True))
        assert _outcome(rule, output_format, _both(prepend_metadata=True)) == alone
        converted += not alone.startswith("Sigma")
    assert converted > 3


@FORMATS
@pytest.mark.parametrize("category", [*LOGGED, *NOT_LOGGED])
def test_a_field_without_a_row_is_unchanged(category: str, output_format: str):
    rows = {field for each, field, _ in STORED + REFUSED_ROWS if each == category}
    for field in sorted({*ALL_FIELDS, "SourceImage", "DestinationPort", "md5"} - rows):
        rule = _rule(category, {field: 5 if field == "DestinationPort" else "Low"})
        assert _outcome(rule, output_format, _both(True)) == _outcome(rule, output_format, _udm(True))


# --- The pipelines together -----------------------------------------------------------------------------------------


@FORMATS
@pytest.mark.parametrize(
    "names",
    [
        ["secops_defender", "secops_udm"],
        ["secops_udm", "secops_defender"],
        ["secops_defender", "secops_defender", "secops_udm"],
        ["secops_udm", "secops_defender", "secops_udm"],
    ],
    ids="+".join,
)
def test_the_order_and_repeats_of_the_pipelines_change_nothing(names: list[str], output_format: str):
    resolver = ProcessingPipelineResolver(
        {"secops_udm": secops_udm_pipeline, "secops_defender": secops_defender_pipeline}
    )
    # Both would write the event type, so listing secops_udm twice would write it twice.
    backend = SecOpsBackend(resolver.resolve(names, "secops"), prepend_metadata=False)
    rule = _rule("process_creation", {"Image": "a", "IntegrityLevel": "High"})
    [converted] = backend.convert(SigmaCollection.from_dicts([rule]), output_format)
    assert converted == _expected(f'{{e}}{STARTED} = "a" nocase AND {{e}}{LEVEL} = "High" nocase', output_format)


def test_secops_udm_first_in_python_is_too_late():
    """Adding the pipelines with + keeps their order, unlike a resolver, which sorts them by priority."""
    rule = _rule("process_creation", {"Image": "a"})
    assert _convert(rule, pipeline=_udm() + secops_defender_pipeline()) == 'target.process.file.full_path = "a" nocase'


@pytest.mark.parametrize("category", [*LOGGED, *NOT_LOGGED])
def test_running_the_step_twice_changes_nothing(category: str):
    fields = [field for each, field, _ in STORED if each == category] or ["Hashes"]
    rule = SigmaRule.from_dict(_rule(category, dict.fromkeys(fields, "Low")) | {"fields": [*ALL_FIELDS]})
    pipeline = secops_defender_pipeline()
    pipeline.apply(rule)
    once = rule.to_dict()
    pipeline.apply(rule)
    assert rule.to_dict() == once


def test_no_udm_field_has_a_row_of_its_own():
    """Why running the step twice changes nothing."""
    assert not {udm for _, _, udm in STORED} & set(ALL_FIELDS)
    assert not any(is_valid_udm_field(field, UDM_SCHEMA) for field in ALL_FIELDS)


def test_the_pipeline_itself():
    pipeline = secops_defender_pipeline()
    assert (pipeline.name, pipeline.priority) == ("Google SecOps Microsoft Defender for Endpoint Pipeline", 10)
    assert set(pipeline.allowed_backends) == {"secops"}
    assert pipeline.priority < secops_udm_pipeline().priority
    [item] = pipeline.items
    assert isinstance(item.transformation, EdrFieldMappingTransformation)
    assert item.rule_conditions == [IsEndpointRuleCondition(DEFENDER.categories)]
    assert item.identifier == "secops_defender_field_mappings"
    # Each call makes a new step, because the step keeps the mapping of the rule it is working on.
    assert secops_defender_pipeline().items[0].transformation is not item.transformation


def test_one_backend_with_rules_of_several_categories():
    rules = [_rule(category, {"Image": "a"}) for category in ("process_creation", "file_event", "process_creation")]
    assert SecOpsBackend(_both()).convert(SigmaCollection.from_dicts(rules)) == [
        f'{field} = "a" nocase' for field in (STARTED, ACTING, STARTED)
    ]


def test_a_field_refused_in_one_rule_is_mapped_in_the_next():
    rules = [_rule(category, {"ParentImage": "a"}) for category in ("file_event", "process_creation")]
    backend = SecOpsBackend(_both(), collect_errors=True)
    assert backend.convert(SigmaCollection.from_dicts(rules)) == [f'{ACTING} = "a" nocase']
    assert len(backend.errors) == 1


def test_each_thread_with_its_own_pipelines():
    def convert_often(row: tuple[str, str, str]) -> set[str]:
        return {_convert(_rule(row[0], {row[1]: "a"})) for _ in range(25)}

    with ThreadPoolExecutor(len(STORED)) as executor:
        assert list(executor.map(convert_often, STORED)) == [{f'{udm} = "a" nocase'} for _, _, udm in STORED]


# --- fields and correlation rules -----------------------------------------------------------------------------------


def test_the_fields_of_a_rule():
    """A refused field that is only listed isn't an error. secops_udm maps it, or it stays as it is."""
    rule = _rule("process_creation", {"CommandLine": "c"})
    rule["fields"] = ["Image", "IntegrityLevel", "User", "LogonId", "CurrentDirectory"]
    fields = (
        f"$event1.{STARTED}, $event1.{LEVEL}, $event1.target.user.userid, $event1.LogonId, $event1.CurrentDirectory"
    )
    assert _convert(rule, "yara_l") == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n    fields = "' + fields.replace('"', '\\"') + '"\n\n'
        '  events:\n    $event1.target.process.command_line = "c" nocase\n\n'
        "  outcome:\n"
        f"    $field_target_file_full_path = array_distinct($event1.{STARTED})\n"
        "    $field_target_resource_attribute_labels_process_integrity_level_ = "
        f"array_distinct($event1.{LEVEL})\n"
        "    $field_target_user_userid = array_distinct($event1.target.user.userid)\n\n"
        "  condition:\n    $event1\n}"
    )


PROCESS_RULE = """
title: Process
name: process
logsource: {category: process_creation, product: windows}
detection:
  sel: {Image|endswith: '\\a.exe'}
  condition: sel
"""
NETWORK_RULE = """
title: Network
name: network
logsource: {category: network_connection, product: windows}
detection:
  sel: {DestinationHostname: h}
  condition: sel
"""
PROCESS_LINES = ['$event1.metadata.event_type = "PROCESS_LAUNCH"', rf"$event1.{STARTED} = /\\a\.exe$/ nocase"]


def test_a_correlation_rule_grouped_by_and_counting_stored_fields():
    rules = collection(
        PROCESS_RULE,
        correlation("value_count", "[process]", group_by="[Image]", condition="{field: IntegrityLevel, gte: 2}"),
    )
    assert CheckedBackend(_both(prepend_metadata=True)).convert(rules, "yara_l") == [
        expected_rule(
            [*PROCESS_LINES, f'$event1.{LEVEL} != ""', f"$group_image = $event1.{STARTED}"],
            "$event1 and $value_count >= 2",
            match="$group_image over 5m",
            outcome=[f"$value_count = count_distinct($event1.{LEVEL})"],
        )
    ]


def test_a_group_by_field_is_looked_up_for_the_category_of_each_rule():
    """Image is the started program in one rule and the acting one in the other."""
    rules = collection(
        PROCESS_RULE, NETWORK_RULE, correlation("temporal", "[process, network]", "[Image]", condition="")
    )
    [converted] = CheckedBackend(_both(prepend_metadata=True)).convert(rules, "yara_l")
    assert converted == expected_rule(
        [
            *PROCESS_LINES,
            f"$group_image = $event1.{STARTED}",
            '$event2.metadata.event_type = "NETWORK_CONNECTION"',
            '$event2.target.url = "h" nocase',
            f"$group_image = $event2.{ACTING}",
        ],
        "$event1 and $event2",
        match="$group_image over 5m",
    )


def test_a_correlation_rule_grouped_by_a_refused_field():
    """It isn't in a condition, so it is what secops_udm maps it to, as in a rule's fields."""
    rules = collection(PROCESS_RULE, correlation(rules="[process]", group_by="[User]"))
    assert CheckedBackend(_both(prepend_metadata=True)).convert(rules, "yara_l") == [
        expected_rule(
            [*PROCESS_LINES, "$group_user = $event1.target.user.userid"],
            "#event1 >= 10",
            match="$group_user over 5m",
        )
    ]


# --- Saved rules ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize(
    ("category", "selection", "saved"),
    [
        (
            "process_creation",
            {"Image|endswith": ["\\a?\\*", "\\b"], "IntegrityLevel": ["High", "S-1-16-12288"], "Hashes": "MD5=ab"},
            {f"{STARTED}|endswith": ["\\a?\\*", "\\b"], LEVEL: ["High", "S-1-16-12288"], "hash": "MD5=ab"},
        ),
        (
            "process_creation",
            {"Image|contains|all": ["a", "b"], "IntegrityLevel": None},
            {f"{STARTED}|contains|all": ["a", "b"], LEVEL: None},
        ),
        (
            "image_load",
            {"ProcessId": 5, "CommandLine|re": "a+"},
            {"principal.process.pid": 5, f"{ACTING_COMMAND}|re": "a+"},
        ),
        (
            "network_connection",
            [{"DestinationHostname|exists": True}, {"CommandLine|cased": "a"}],
            [{"target.url|exists": True}, {f"{ACTING_COMMAND}|cased": "a"}],
        ),
    ],
)
def test_a_saved_rule_converts_to_the_same_query(category: str, selection: Any, saved: Any, condition: str):
    rule = _rule(category, selection, condition)
    expected = {name: _convert(rule, name, _both(True)) for name in ("default", "yara_l")}
    rules = SigmaCollection.from_dicts([rule])
    assert SecOpsBackend(_both(True)).convert(rules) == [expected["default"]]
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    saved_rule = converted.to_dict()
    assert saved_rule["detection"] == {"sel": saved, "condition": condition}
    for output_format, query in expected.items():
        assert _convert(saved_rule, output_format, _both(True)) == query
        assert _convert(saved_rule, output_format, _udm(True)) == query
    # The same rule object converted again.
    assert SecOpsBackend(_both(True)).convert(rules, "yara_l") == [expected["yara_l"]]


# --- The page -------------------------------------------------------------------------------------------------------


def _table(heading: str) -> list[list[str]]:
    section = DOCS_PAGE.read_text(encoding="utf-8").split(f"\n### {heading}\n")[1].split("\n#")[0]
    rows = [line.strip("|").split(" | ") for line in section.splitlines() if line.startswith("| `")]
    assert len(rows) == section.count("\n| `") > 0
    return [[cell.strip() for cell in row] for row in rows]


def _names(cell: str) -> list[str]:
    return re.findall(r"`([^`]+)`", cell)


def _categories(cell: str) -> list[str]:
    named = _names(cell)
    if cell.startswith("all"):
        assert cell == "all" + "".join(f" but `{name}`" for name in named)
        return [name for name in LOGGED if name not in named]
    assert cell == ", ".join(f"`{name}`" for name in named)
    return named


def test_the_pages_table_of_stored_fields():
    rows = [
        (category, *_names(field), alone, *_names(udm))
        for field, categories, alone, udm in _table("Stored elsewhere")
        for category in _categories(categories)
    ]
    assert sorted((category, field, udm) for category, field, _, udm in rows) == sorted(STORED)
    for category, field, alone, _ in rows:
        found = _outcome(_rule(category, {field: "a" if field != "IntegrityLevel" else "Low"}), "default", _udm())
        assert alone == ("an error" if found.startswith("InvalidUDMFieldError") else f"`{found.split(' = ')[0]}`")


def test_the_pages_table_of_refused_fields():
    rows = [
        (category, field, reason.replace("`", ""))
        for fields, categories, reason in _table("Refused in a condition")
        for category, field in product(_categories(categories), _names(fields))
    ]
    assert sorted(rows) == sorted(REFUSED_ROWS)


def test_the_pages_lists_of_categories():
    text = DOCS_PAGE.read_text(encoding="utf-8")
    [logged] = re.findall(r"\n- Defender logs events for (.+?)\.\n", text, re.S)
    [not_logged] = re.findall(r"\n- It has no event of its own for (.+?)\.", text, re.S)
    assert (sorted(_names(logged)), sorted(_names(not_logged))) == (sorted(LOGGED), sorted(NOT_LOGGED))
