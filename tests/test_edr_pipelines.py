"""The pipelines for endpoint detection and response (EDR) products: what they share, and Microsoft Defender for
Endpoint's (#215). CrowdStrike Falcon's own tables are in `test_crowdstrike_pipeline.py`.

The expected fields and reasons are written out here from Google's MICROSOFT_DEFENDER_ENDPOINT page
(https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint) and not read from
the code.
"""

import dataclasses
import json
import random
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from importlib import resources
from itertools import product
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import (
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaTransformationError,
    SigmaValueError,
)
from sigma.pipelines.secops import secops_defender_pipeline, secops_udm_pipeline
from sigma.pipelines.secops.edr import (
    DEFENDER,
    EdrFieldMappingTransformation,
    EdrProduct,
    IsEndpointRuleCondition,
    LoggedEvents,
    _edr_pipeline,
)
from sigma.pipelines.secops.validators import is_valid_udm_field
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.resolver import ProcessingPipelineResolver
from sigma.processing.transformations import (
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    ReplaceStringTransformation,
    StrictFieldMappingFailure,
)
from sigma.processing.transformations.base import DetectionItemTransformation, PreprocessingTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule, for_event
from tests.query_oracle import Event, compile_query, sigma_matches

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
DOCS_PAGE = Path(__file__).parent.parent / "docs" / "edr-pipelines.md"
UDM_SCHEMA = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)

LEVEL = 'target.resource.attribute.labels["process_integrity_level"]'
STARTED = "target.file.full_path"
# Where the page puts the path of a program that was started through WMI.
STARTED_BY_WMI = "target.process.file.full_path"
ACTING = "principal.process.file.full_path"
ACTING_COMMAND = "principal.process.command_line"

# The categories whose events Defender logs, and those for which it has no event of its own.
REGISTRY = ["registry_event", "registry_add", "registry_set", "registry_delete", "registry_rename"]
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
CATEGORIES = [*LOGGED, *NOT_LOGGED]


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


def _image(condition: str) -> str:
    """A condition on the program of a new process, which is in one of two fields. {f} stands for the field."""
    return f"({condition.replace('{f}', '{e}' + STARTED)} OR {condition.replace('{f}', '{e}' + STARTED_BY_WMI)})"


def _image_is(text: str) -> str:
    return _image(f'{{f}} = "{text}" nocase')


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

# The field that is stored in one of two, which has tests of its own.
STORED_IN_EITHER = [("process_creation", "Image", STARTED, STARTED_BY_WMI)]
STORED: list[tuple[str, str, str]] = [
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
    rows = [(category, row) for row in DEFENDER.stored for category in row.categories]
    assert sorted((category, row.sigma, row.udm) for category, row in rows if row.or_udm is None) == sorted(STORED)
    assert [(category, row.sigma, row.udm, row.or_udm) for category, row in rows if row.or_udm] == STORED_IN_EITHER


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
    """Defender's table has no row for CommandLine. secops_udm maps it to the acting program in file, network, DNS,
    registry, pipe and image load rules, which is where the page stores it. It doesn't in create_remote_thread,
    process_access, driver_load and wmi_event rules."""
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


# An example of a query for each category whose events Defender logs, with the conditions in front of it: the selection,
# the event types, Defender's name for the event where the types aren't enough, and the query.
FILTERED: dict[str, tuple[dict[str, str], list[str], str | None, str]] = {
    "process_creation": ({"Image": "a"}, ["PROCESS_LAUNCH"], None, _image_is("a")),
    "file_event": (
        {"TargetFilename": "f", "CommandLine": "c"},
        ["FILE_CREATION"],
        None,
        f'{{e}}{STARTED} = "f" nocase AND {{e}}{ACTING_COMMAND} = "c" nocase',
    ),
    "file_change": ({"Image": "a"}, ["FILE_MODIFICATION"], None, f'{{e}}{ACTING} = "a" nocase'),
    "file_rename": ({"SourceFilename": "a"}, ["FILE_MOVE"], None, '{e}src.file.full_path = "a" nocase'),
    "file_delete": ({"TargetFilename": "a"}, ["FILE_DELETION"], None, f'{{e}}{STARTED} = "a" nocase'),
    "file_access": ({"FileName": "a"}, ["FILE_READ"], None, f'{{e}}{STARTED} = "a" nocase'),
    "create_stream_hash": ({"Image": "a"}, ["FILE_CREATION"], None, f'{{e}}{ACTING} = "a" nocase'),
    "registry_event": (
        {"Image": "a"},
        ["REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"],
        None,
        f'{{e}}{ACTING} = "a" nocase',
    ),
    "registry_add": ({"Image": "a"}, ["REGISTRY_CREATION"], None, f'{{e}}{ACTING} = "a" nocase'),
    "registry_set": ({"Image": "a"}, ["REGISTRY_MODIFICATION"], None, f'{{e}}{ACTING} = "a" nocase'),
    "registry_delete": ({"Image": "a"}, ["REGISTRY_DELETION"], None, f'{{e}}{ACTING} = "a" nocase'),
    "registry_rename": ({"Image": "a"}, ["REGISTRY_MODIFICATION"], None, f'{{e}}{ACTING} = "a" nocase'),
    "network_connection": ({"DestinationHostname": "a"}, ["NETWORK_CONNECTION"], None, '{e}target.url = "a" nocase'),
    "dns_query": ({"record_type": "A"}, ["NETWORK_DNS"], None, "{any}{e}network.dns.questions.type = 1"),
    "image_load": ({"Image": "a"}, ["PROCESS_MODULE_LOAD"], None, f'{{e}}{ACTING} = "a" nocase'),
    "driver_load": ({"ImageLoaded": "a"}, ["PROCESS_MODULE_LOAD"], None, f'{{e}}{STARTED_BY_WMI} = "a" nocase'),
    "pipe_created": ({"Image": "a"}, ["PROCESS_UNCATEGORIZED"], "NamedPipeEvent", f'{{e}}{ACTING} = "a" nocase'),
    "create_remote_thread": (
        {"SourceCommandLine": "a"},
        ["PROCESS_UNCATEGORIZED"],
        "CreateRemoteThreadApiCall",
        f'{{e}}{ACTING_COMMAND} = "a" nocase',
    ),
    "process_access": ({"SourceImage": "a"}, ["PROCESS_OPEN"], None, f'{{e}}{ACTING} = "a" nocase'),
    "wmi_event": (
        {"principal.hostname": "a"},
        ["PROCESS_UNCATEGORIZED"],
        "WmiBindEventFilterToConsumer",
        '{e}principal.hostname = "a" nocase',
    ),
}
WITH_NAMES = [category for category, (_, _, name, _) in FILTERED.items() if name]


def _types(*event_types: str) -> str:
    text = " OR ".join(f'{{e}}metadata.event_type = "{name}"' for name in event_types)
    return f"({text})" if len(event_types) > 1 else text


def _event_name(name: str) -> str:
    return f'{{any}}{{e}}security_result.summary = "{name}"'


def _metadata(category: str) -> list[str]:
    _, event_types, name, _ = FILTERED[category]
    return [*([_event_name(name)] if name else []), _types(*event_types)]


@FORMATS
@pytest.mark.parametrize("product_name", ["windows", "linux", "macos", None])
@pytest.mark.parametrize("category", LOGGED)
def test_the_events_of_each_category(category: str, product_name: str | None, output_format: str):
    """The rule searches Defender's event types, on every operating system, and not those secops_udm gives it."""
    selection, _, _, query = FILTERED[category]
    rule = _rule(category, selection)
    rule["logsource"] = {"category": category} | ({"product": product_name} if product_name else {})
    expected = _expected(query, output_format, *_metadata(category))
    assert _convert(rule, output_format, _both(prepend_metadata=True)) == expected
    assert _convert(rule, output_format) == _expected(query, output_format)


@FORMATS
@pytest.mark.parametrize("category", CATEGORIES)
def test_a_rules_own_event_types_win(category: str, output_format: str):
    """It gets those types alone, without Defender's name for the event, and no category is refused."""
    rule = _rule(category, {"principal.hostname|re": "a+"}) | {"event_types": ["PROCESS_OPEN", "GENERIC_EVENT"]}
    expected = _expected("{e}principal.hostname = /a+/", output_format, _types("GENERIC_EVENT", "PROCESS_OPEN"))
    assert _convert(rule, output_format, _both(prepend_metadata=True)) == expected


def test_an_event_types_key_without_a_value_is_no_choice():
    rule = _rule("pipe_created", {"Image": "a"}) | {"event_types": None}
    expected = _expected(f'{{e}}{ACTING} = "a" nocase', "default", *_metadata("pipe_created"))
    assert _convert(rule, pipeline=_both(prepend_metadata=True)) == expected
    with pytest.raises(SigmaFeatureNotSupportedByBackendError):
        _convert(_rule("process_tampering", {"Image": "a"}) | {"event_types": None})


# Fields that Sysmon logs for a remote thread, and others that rules might have.
@pytest.mark.parametrize(
    "field",
    ["SourceImage", "TargetImage", "SourceCommandLine", "Image", "CommandLine", "ComputerName", "SourceProcessId"]
    + ["User", "SourceUser", "TargetUser", "ProcessId", "ProcessGuid", "StartModule", "EventID", "Hashes"],
)
def test_defenders_event_type_as_a_rules_own_changes_no_field(field: str):
    """A rule's own event types also choose its field mappings."""
    rule = _rule("create_remote_thread", {field: "1"})
    own = rule | {"event_types": "PROCESS_UNCATEGORIZED"}
    assert _outcome(own, "default", _both()) == _outcome(rule, "default", _both())


@FORMATS
def test_a_rule_file_cannot_choose_the_events_by_the_names_of_the_attributes(output_format: str):
    """pySigma puts every unknown key of a rule file into custom_attributes."""
    rule = _rule("pipe_created", {"Image": "a"})
    fake = {"event_types": ["PROCESS_OPEN"], "names": {"field": "metadata.log_type", "names": ["X"]}}
    keys = ["_secops_recorded_events", "_secops_event_source", "_secops_own_event_types"]
    for pipeline in (_both, _udm):
        assert _convert(rule | dict.fromkeys(keys, fake), output_format, pipeline(True)) == _convert(
            rule, output_format, pipeline(True)
        )


NOT_LOGGED_REASONS = {
    "raw_access_thread": "Defender logs no such event",
    "process_tampering": "Defender logs no such event",
    "file_executable_detected": (
        "Defender has no separate event for a new program file. It logs a FileCreated event, and Google's parser sets "
        "target.file.file_type to FILE_TYPE_PE_EXE, which a file_event rule can search for"
    ),
}


def _refused_rule(category: str) -> str:
    return (
        f"A rule in the category {category} can't be converted when Microsoft Defender for Endpoint recorded the "
        f"events: {NOT_LOGGED_REASONS[category]}"
    )


@FORMATS
@pytest.mark.parametrize("prepend_metadata", [True, False])
@pytest.mark.parametrize("field", ["Image", "CommandLine", "User"])
@pytest.mark.parametrize("category", NOT_LOGGED)
def test_a_category_without_events_is_refused(category: str, field: str, prepend_metadata: bool, output_format: str):
    rule = _rule(category, {field: "a"})
    assert _error(rule, output_format, _both(prepend_metadata)) == _refused_rule(category)


def test_a_refused_category_names_the_rule_file_and_is_collected(tmp_path: Path):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {category: process_tampering}\n"
        "detection:\n  sel: {Image: a}\n  condition: sel\n---\n"
        "title: Case\nlogsource: {category: file_event}\ndetection:\n  sel: {Image: a}\n  condition: sel\n"
    )
    backend = SecOpsBackend(_both(), collect_errors=True)
    assert backend.convert(SigmaCollection.load_ruleset([file])) == [f'{ACTING} = "a" nocase']
    assert [str(error) for _, error in backend.errors] == [f"{_refused_rule('process_tampering')} in {file}"]


def test_the_table_of_events():
    rows = [(category, row) for row in DEFENDER.events for category in row.categories]
    assert sorted((category, sorted(row.event_types), row.names) for category, row in rows) == sorted(
        (category, event_types, (name,) if name else ()) for category, (_, event_types, name, _) in FILTERED.items()
    )
    not_logged = [(category, row.reason) for row in DEFENDER.not_logged for category in row.categories]
    assert sorted(not_logged) == sorted(NOT_LOGGED_REASONS.items())
    assert DEFENDER.event_name_field == "security_result.summary"
    # Each category has one row, in one of the two tables.
    assert sorted([category for category, _ in rows] + [category for category, _ in not_logged]) == sorted(CATEGORIES)


def _other_product(*names: str) -> ProcessingPipeline:
    """The pipeline of another product, whose names of events are where most parsers put them."""
    events = LoggedEvents(frozenset({"process_creation"}), frozenset({"PROCESS_LAUNCH"}), names)
    other = EdrProduct("Other", frozenset({"process_creation"}), (), (), (events,))
    return _edr_pipeline(other, "other") + _udm(prepend_metadata=True)


@FORMATS
def test_a_product_with_several_names_in_the_usual_field(output_format: str):
    kinds = '({e}metadata.product_event_type = "Launch_2" OR {e}metadata.product_event_type = "ProcessRollup")'
    rule = _rule("process_creation", {"CommandLine": "a"})
    assert _convert(rule, output_format, _other_product("ProcessRollup", "Launch_2")) == _expected(
        '{e}target.process.command_line = "a" nocase', output_format, kinds, _types("PROCESS_LAUNCH")
    )


@FORMATS
@pytest.mark.parametrize("name", ["", "a b", 'a" OR b = "', "a\n", "\u00e4"])
def test_a_name_of_an_event_that_isnt_a_plain_name_is_refused(name: str, output_format: str):
    with pytest.raises(SigmaTransformationError) as error:
        _convert(_rule("process_creation", {"CommandLine": "a"}), output_format, _other_product(name))
    assert str(error.value) == f"Invalid kind of product log: {name!r}"


@FORMATS
def test_the_error_about_a_name_in_defenders_field(output_format: str):
    events = LoggedEvents(frozenset({"process_creation"}), frozenset({"PROCESS_LAUNCH"}), ("a b",))
    other = dataclasses.replace(DEFENDER, stored=(), refused=(), events=(events,), registry=None)
    with pytest.raises(SigmaTransformationError) as error:
        _convert(_rule("process_creation", {"CommandLine": "a"}), output_format, _edr_pipeline(other, "o") + _udm(True))
    assert str(error.value) == "Invalid name of a product's event: 'a b'"


@pytest.mark.parametrize("category", LOGGED)
def test_the_same_rule_object_converted_again(category: str):
    selection, _, _, query = FILTERED[category]
    rules = SigmaCollection.from_dicts([_rule(category, selection)])
    # The second pipeline is secops_udm alone: the rule's fields are Defender's by then, and its events stay so too.
    for pipeline, output_format in ((_both, "default"), (_both, "default"), (_udm, "default"), (_both, "yara_l")):
        assert SecOpsBackend(pipeline(True)).convert(rules, output_format) == [
            _expected(query, output_format, *_metadata(category))
        ]


@pytest.mark.parametrize("category", WITH_NAMES)
def test_a_rule_that_secops_udm_converted_first(category: str):
    """The events are those of the pipeline that runs, although the fields can't be mapped again."""
    rules = SigmaCollection.from_dicts([_rule(category, {"principal.hostname": "a"})])
    [alone] = SecOpsBackend(_udm(True)).convert(rules)
    assert "security_result.summary" not in alone
    assert SecOpsBackend(_both(True)).convert(rules) == [
        _expected('{e}principal.hostname = "a" nocase', "default", *_metadata(category))
    ]


@pytest.mark.parametrize("category", NOT_A_NEW_PROCESS)
def test_what_a_saved_rule_says_about_its_events(category: str):
    """The event types alone would lose Defender's name for the event, so they aren't saved then. The same pipelines
    find both again."""
    selection, event_types, name, query = FILTERED[category]
    rules = SigmaCollection.from_dicts([_rule(category, selection)])
    SecOpsBackend(_both(True)).convert(rules)
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    saved = rule.to_dict()
    assert saved.get("event_types") == (None if name else event_types)
    for output_format in ("default", "yara_l"):
        assert _convert(saved, output_format, _both(True)) == _expected(query, output_format, *_metadata(category))


def test_a_saved_rule_keeps_its_own_event_types():
    rules = SigmaCollection.from_dicts(
        [_rule("pipe_created", {"principal.hostname": "a"}) | {"event_types": "PROCESS_OPEN"}]
    )
    [query] = SecOpsBackend(_both(True)).convert(rules)
    assert query == 'metadata.event_type = "PROCESS_OPEN" AND principal.hostname = "a" nocase'
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    assert _convert(rule.to_dict(), pipeline=_both(True)) == query


def test_a_data_table_exclusion_next_to_the_name_of_an_event():
    """The name is in a list that the exclusion looks through too, which works only because of its "any"."""
    lists = QueryExpressionPlaceholderTransformation(expression="{field} in %{id}", mapping={"known": "known.text"})
    rule = _rule("pipe_created", {"Image": "a"}, "sel and not known")
    rule["detection"]["known"] = {"security_result.description|expand": "%known%"}
    pipeline = ProcessingPipeline([ProcessingItem(lists)], priority=5) + _both(True)
    assert CheckedBackend(pipeline).convert(SigmaCollection.from_dicts([rule]), "yara_l") == [
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n\n  events:\n'
        '    any $event1.security_result.summary = "NamedPipeEvent"\n'
        '    $event1.metadata.event_type = "PROCESS_UNCATEGORIZED"\n'
        f'    $event1.{ACTING} = "a" nocase\n'
        "    $event_id = $event1.metadata.id\n"
        "    $listed = $event1.security_result.description\n"
        "    $listed = %known.text\n\n"
        "  match:\n    $event_id over 5m\n\n"
        "  condition:\n    $event1 and #known = 0\n}"
    ]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_new_program_file_can_be_found_with_a_file_event_rule(output_format: str):
    """The page recommends it in place of a file_executable_detected rule."""
    rule = _rule("file_event", {"target.file.file_type": "FILE_TYPE_PE_EXE", "TargetFilename": "a"})
    query = f'{{e}}target.file.file_type = "FILE_TYPE_PE_EXE" AND {{e}}{STARTED} = "a" nocase'
    assert _convert(rule, output_format) == _expected(query, output_format)


@FORMATS
def test_two_fields_are_compared(output_format: str):
    # DestinationHostname is mapped on both sides of |fieldref.
    rule = _rule(
        "network_connection",
        {"DestinationHostname|fieldref": "Image", "CommandLine|fieldref": "DestinationHostname"},
    )
    assert _convert(rule, output_format) == _expected(
        f'({{e}}target.url = {{e}}{ACTING} nocase AND {{e}}target.url != "") '
        f'AND ({{e}}{ACTING_COMMAND} = {{e}}target.url nocase AND {{e}}{ACTING_COMMAND} != "")',
        output_format,
    )


@FORMATS
def test_fields_in_nested_lists_of_maps(output_format: str):
    rule = _rule("process_creation", [{"Image": "a", "CommandLine": "c"}, {"Image": "b"}], "sel and not other")
    rule["detection"]["other"] = {"Image|endswith": "\\d"}
    query = (
        f'(({_image_is("a")} AND {{e}}target.process.command_line = "c" nocase) OR '
        f"{_image_is('b')}) AND "
        f"{{e}}{STARTED} != /\\\\d$/ nocase AND {{e}}{STARTED_BY_WMI} != /\\\\d$/ nocase"
    )
    assert _convert(rule, output_format) == _expected(query, output_format)


# --- A field that is stored in one of two ---------------------------------------------------------------------------

ONE = "{e}" + STARTED
OTHER = "{e}" + STARTED_BY_WMI
UNSET = f'{ONE} = "" AND {OTHER} = ""'
SET = f'({ONE} != "" OR {OTHER} != "")'
# The opposite of UNSET, as the backend writes it.
NOT_UNSET = f'({ONE} != "") OR ({OTHER} != "")'
LIST = r"{f} = /^a\.exe$|^b\.exe$/ nocase"
DASHES = " OR ".join(f'{{f}} = "x {dash}a" nocase' for dash in ("-", "/", "–", "—", "―"))

# The modifiers, the value, the condition and the query.
EITHER_SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "value": ("", "a.exe", "sel", _image_is("a.exe")),
    "not": ("", "a.exe", "not sel", f'{ONE} != "a.exe" nocase AND {OTHER} != "a.exe" nocase'),
    "neq": ("|neq", "a.exe", "sel", f'{ONE} != "a.exe" nocase AND {OTHER} != "a.exe" nocase'),
    "not neq": ("|neq", "a.exe", "not sel", _image_is("a.exe")[1:-1]),
    "list": ("", ["a.exe", "b.exe"], "sel", _image(LIST)),
    "not list": (
        "",
        ["a", "b"],
        "not sel",
        f"({ONE} != /^a$/ nocase AND {ONE} != /^b$/ nocase) AND ({OTHER} != /^a$/ nocase AND {OTHER} != /^b$/ nocase)",
    ),
    "contains": ("|contains", "a", "sel", _image("{f} = /a/ nocase")),
    "contains all": (
        "|contains|all",
        ["a", "b"],
        "sel",
        f"{_image('{f} = /a/ nocase')} AND {_image('{f} = /b/ nocase')}",
    ),
    "contains all neq": (
        "|contains|all|neq",
        ["a", "b"],
        "sel",
        f"(({ONE} != /a/ nocase AND {OTHER} != /a/ nocase) OR ({ONE} != /b/ nocase AND {OTHER} != /b/ nocase))",
    ),
    "cased": ("|cased|endswith", "\\a.exe", "sel", _image(r"{f} = /\\a\.exe$/")),
    "re": ("|re", "a+", "sel", _image("{f} = /a+/")),
    "windash": ("|windash", "x -a", "sel", f"({DASHES.replace('{f}', ONE)} OR {DASHES.replace('{f}', OTHER)})"),
    "number": ("", 7, "sel", _image_is("7")),
    "null": ("", None, "sel", UNSET),
    "not null": ("", None, "not sel", NOT_UNSET),
    "neq null": ("|neq", None, "sel", f"({NOT_UNSET})"),
    "empty text": ("", "", "sel", f'{ONE} = "" nocase AND {OTHER} = "" nocase'),
    "empty text with windash": ("|windash", "", "sel", f'{ONE} = "" nocase AND {OTHER} = "" nocase'),
    "no values": ("", [], "sel", UNSET),
    "exists": ("|exists", True, "sel", SET),
    "not exists": ("|exists", True, "not sel", UNSET),
    "exists false": ("|exists", False, "sel", UNSET),
    "star": ("", "*", "sel", SET),
    "contains nothing": ("|contains", "", "sel", SET),
    "all null": (
        "|all",
        [None, ""],
        "sel",
        f'{ONE} = "" AND {ONE} = "" nocase AND {OTHER} = "" AND {OTHER} = "" nocase',
    ),
    "list with null": (
        "",
        [None, "a.exe", "b.exe"],
        "sel",
        f"({LIST.replace('{f}', ONE)} OR {LIST.replace('{f}', OTHER)} OR ({UNSET}))",
    ),
    "not list with null": (
        "",
        [None, "a"],
        "not sel",
        f'{ONE} != "a" nocase AND {OTHER} != "a" nocase AND ({NOT_UNSET})',
    ),
    "neq list with null": (
        "|neq",
        [None, "a"],
        "sel",
        f'{ONE} != "a" nocase AND {OTHER} != "a" nocase AND ({NOT_UNSET})',
    ),
}
# The shapes whose whole query is an OR without parentheses, which a YARA-L rule has parentheses around.
WITH_BARE_OR = ["not neq", "not null"]
# The shapes that pySigma can't save, because they become several groups joined with AND.
NOT_SAVED = ["contains all", "neq list with null"]


@FORMATS
@pytest.mark.parametrize("shape", EITHER_SHAPES)
def test_a_field_in_either_of_two_with_each_shape(shape: str, output_format: str):
    modifiers, value, condition, query = EITHER_SHAPES[shape]
    rule = _rule("process_creation", {f"Image{modifiers}": value}, condition)
    if output_format == "yara_l" and shape in WITH_BARE_OR:
        query = f"({query})"
    assert _convert(rule, output_format) == _expected(query, output_format)


def test_the_two_fields():
    """The first isn't where secops_udm maps it, and the second is."""
    for category, field, udm, other in STORED_IN_EITHER:
        assert is_valid_udm_field(udm, UDM_SCHEMA) and is_valid_udm_field(other, UDM_SCHEMA)
        assert _convert(_rule(category, {field: "a"}), pipeline=_udm()) == f'{other} = "a" nocase' != udm


@FORMATS
@pytest.mark.parametrize(
    "selection",
    [
        {"Image|fieldref": "ParentImage"},
        {"ParentImage|fieldref": "Image"},
        {"ParentImage|fieldref": ["CommandLine", "Image"]},
        {"ParentImage|cased|fieldref|neq": "Image"},
    ],
    ids=str,
)
def test_a_field_in_either_of_two_cannot_be_compared(selection: dict[str, Any], output_format: str):
    assert _error(_rule("process_creation", selection), output_format) == (
        "Image can't be compared with another field in the category process_creation when Microsoft Defender for "
        "Endpoint recorded the events: Google's parser stores it in target.file.full_path or in "
        "target.process.file.full_path, depending on the event, so there is no one field to compare"
    )


@pytest.mark.parametrize("category", NOT_A_NEW_PROCESS)
def test_image_is_one_field_in_every_other_category(category: str):
    if category != "dns_query":  # refused there
        assert _convert(_rule(category, {"Image": "a"})).count("=") == 1


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("shape", EITHER_SHAPES)
def test_a_saved_rule_with_a_field_in_either_of_two(shape: str, condition: str):
    """It converts to the same query, or can't be saved.

    The rules here have one selection with one condition on the field. When the condition is in a list of maps, the
    query of the saved rule can have fewer redundant parentheses, with the same meaning."""
    modifiers, value, _, _ = EITHER_SHAPES[shape]
    rule = _rule("process_creation", {f"Image{modifiers}": value}, condition)
    rules = SigmaCollection.from_dicts([rule])
    [query] = SecOpsBackend(_both(True)).convert(rules)
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    # The same rule object converted again.
    assert SecOpsBackend(_both(True)).convert(rules) == [query]
    if shape in NOT_SAVED:
        with pytest.raises(SigmaValueError, match="links several sub-detections with AND"):
            converted.to_dict()
        return
    for pipeline in (_both(True), _udm(True)):
        assert _convert(converted.to_dict(), pipeline=pipeline) == query


@pytest.mark.parametrize(
    ("selection", "message"),
    [
        ({"Image": "a", "CommandLine": "c"}, "contains detections and detection items"),
        ({"Image|startswith": "a", "Image|endswith": "b"}, "links several sub-detections with AND"),
    ],
    ids=str,
)
def test_a_condition_on_two_fields_next_to_another_cannot_be_saved(selection: dict[str, str], message: str):
    rules = SigmaCollection.from_dicts([_rule("process_creation", selection)])
    SecOpsBackend(_both()).convert(rules)
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    with pytest.raises(SigmaValueError, match=message):
        converted.to_dict()


def test_saving_a_list_of_maps_can_lose_redundant_parentheses():
    rules = SigmaCollection.from_dicts([_rule("process_creation", [{"Image": "a"}, {"CommandLine": "c"}])])
    [query] = SecOpsBackend(_both()).convert(rules)
    command = 'target.process.command_line = "c" nocase'
    image = _image_is("a").replace("{e}", "")
    assert query == f"({image} OR {command})"
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    assert _convert(converted.to_dict()) == f"({image[1:-1]} OR {command})"


def test_the_error_of_a_rule_that_cannot_be_saved_names_its_file(tmp_path: Path):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {product: windows, category: process_creation}\n"
        "detection:\n  sel: {Image|contains|all: [a, b]}\n  condition: sel\n"
    )
    rule = SigmaCollection.load_ruleset([tmp_path]).rules[0]
    assert isinstance(rule, SigmaRule)
    # Not converted, because pySigma fills in the file when the backend reads the condition.
    secops_defender_pipeline().apply(rule)
    with pytest.raises(SigmaValueError) as error:
        rule.to_dict()
    assert str(error.value).endswith(f" in {file}")


def _step(transformation: PreprocessingTransformation) -> ProcessingPipeline:
    return ProcessingPipeline(items=[ProcessingItem(transformation)])


@FORMATS
def test_pysigmas_strict_mapping_step_accepts_a_field_in_either_of_two(output_format: str):
    """The step refuses a rule with a field that no mapping step recorded as mapped."""
    rule = _rule("process_creation", {"Image": "a", "IntegrityLevel": "High"})
    assert _convert(rule, output_format, _both() + _step(StrictFieldMappingFailure())) == _expected(
        f'{_image_is("a")} AND {{e}}{LEVEL} = "High" nocase', output_format
    )


@FORMATS
def test_a_value_that_an_earlier_step_empties_asks_whether_neither_field_is_set(output_format: str):
    """With skip_special the step leaves an empty text part in the value, so the value isn't without parts."""
    pipeline = _step(ReplaceStringTransformation("Q", "", skip_special=True)) + _both()
    query = f'{ONE} = "" nocase AND {OTHER} = "" nocase'
    assert _convert(_rule("process_creation", {"Image": "Q"}), output_format, pipeline) == _expected(
        query, output_format
    )


class _AddValue(DetectionItemTransformation):
    """Adds a value without changing original_value, which to_dict() saves."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        detection_item.value = [*detection_item.value, SigmaString("b")]


def test_a_rule_whose_values_an_earlier_step_added_to_converts_but_cannot_be_saved():
    rules = SigmaCollection.from_dicts([_rule("process_creation", {"Image": "a"})])
    expected = _expected(_image("{f} = /^a$|^b$/ nocase"), "default")
    assert SecOpsBackend(_step(_AddValue()) + _both()).convert(rules) == [expected]
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    with pytest.raises(SigmaValueError, match="not in sync with original value"):
        converted.to_dict()


PATHS = ["C:\\a.exe", "C:\\b.exe", "c:\\A.EXE", "D:\\x -a", ""]


def _random_selection(rng: random.Random) -> dict[str, Any]:
    kind = rng.choice(["", "", "|contains", "|startswith", "|endswith", "|cased", "|re", "|windash", "|exists"])
    if kind == "|exists":
        return {"Image|exists": rng.random() < 0.5}
    texts = ["[ab]", "exe$"] if kind == "|re" else [*PATHS, "*", "*a*", "C:", "exe", "a.exe", "?:\\\\a*"]
    values: list[str | None] = [rng.choice(texts) for _ in range(rng.randint(1, 3))]
    if not kind and rng.random() < 0.3:
        values.append(None)
    linking = rng.choice(["", "|all"]) if len(values) > 1 else ""
    return {f"Image{kind}{linking}{rng.choice(['', '|neq'])}": values}


@FORMATS
def test_random_conditions_on_a_field_in_either_of_two(output_format: str):
    """The query finds an event exactly when the rule matches it, whichever field has the path, and when neither has.

    The last event has another path in each field. A value then matches when it matches either of them, which is what
    the oracle takes a name that stands for several fields to mean.
    """
    rng = random.Random(215)
    seen: Counter[tuple[bool, bool, bool]] = Counter()
    for _ in range(800):
        selections = {name: _random_selection(rng) for name in ("sel", "second")}
        condition = rng.choice(
            ["sel", "not sel", "sel and not second", "sel or not second", "not (sel and second)", "not (sel or second)"]
        )
        rule = _rule("process_creation", selections["sel"], condition, second=selections["second"])
        query = _convert(rule, output_format)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        finds = compile_query(query)
        [parsed] = SigmaCollection.from_dicts([rule]).rules
        assert isinstance(parsed, SigmaRule)
        tree = parsed.detection.parsed_condition[0].parsed
        for path in PATHS:
            for one, other in ((path, ""), ("", path)):
                event: Event = {"Image": path, STARTED: one, STARTED_BY_WMI: other}
                expected = sigma_matches(tree, event)
                assert finds(event) is expected, (rule["detection"], event, query)
                seen[expected, one != "", other != ""] += 1
        both: Event = {STARTED: rng.choice(PATHS[:-1]), STARTED_BY_WMI: rng.choice(PATHS[:-1])}
        expected = sigma_matches(tree, both, {"Image": (STARTED, STARTED_BY_WMI)})
        assert finds(both) is expected, (rule["detection"], both, query)
        seen[expected, True, True] += 1
    # Each kind of event was often found and often not.
    assert len(seen) == 8 and min(seen.values()) > 100, seen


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
ACTING_ID = (
    "Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of the process in "
    'additional.fields["InitiatingProcessUniqueId"]'
)
NOT_FOR_A_LOADED_FILE = "Defender doesn't log it for a loaded file"

# The fields, the categories and the reason.
REFUSED: list[tuple[list[str], list[str], str]] = [
    (["User"], [*NOT_A_NEW_PROCESS, *NOT_LOGGED], TWO_FIELDS),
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
    (["Provider_Name"], CATEGORIES, "Defender's events don't come from a Windows event provider"),
    (
        ["EventID"],
        CATEGORIES,
        "Defender's events have no event ID. Google's parser stores the kind of event, such as FileCreated, in "
        "security_result.summary",
    ),
    (["imphash", "Imphash"], CATEGORIES, "Defender doesn't log import hashes"),
    (["ParentImage"], [*NOT_A_NEW_PROCESS, *NOT_LOGGED], PARENT_NAME),
    (["SourceParentImage"], ["create_remote_thread"], PARENT_NAME),
    (
        ["ParentCommandLine"],
        [*NOT_A_NEW_PROCESS, *NOT_LOGGED],
        "Defender doesn't log the command line of the parent process for these events",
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
    assert _error(_not_refused(_rule(category, {field: "a"})), output_format) == _message(*row)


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
    assert DEFENDER.categories == {*CATEGORIES}


@pytest.mark.parametrize("product_name", ["windows", "linux", "macos", None])
def test_every_operating_system_and_a_rule_without_a_product(product_name: str | None):
    rule = _rule("process_creation", {"Image": "a"})
    rule["logsource"] = {"category": "process_creation"} | ({"product": product_name} if product_name else {})
    assert _convert(rule) == _image_is("a").replace("{e}", "")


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
@pytest.mark.parametrize("category", CATEGORIES)
def test_a_field_without_a_row_is_unchanged(category: str, output_format: str):
    rows = {row[1] for row in [*STORED, *STORED_IN_EITHER, *REFUSED_ROWS] if row[0] == category}
    for field in sorted({*ALL_FIELDS, "SourceImage", "DestinationPort", "md5"} - rows):
        rule = _not_refused(_rule(category, {field: 5 if field == "DestinationPort" else "Low"}))
        assert _outcome(rule, output_format, _both()) == _outcome(rule, output_format, _udm())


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
    assert converted == _expected(f'{_image_is("a")} AND {{e}}{LEVEL} = "High" nocase', output_format)


def test_secops_udm_first_in_python_is_too_late():
    """Adding the pipelines with + keeps their order, unlike a resolver, which sorts them by priority."""
    rule = _rule("process_creation", {"Image": "a"})
    assert _convert(rule, pipeline=_udm() + secops_defender_pipeline()) == 'target.process.file.full_path = "a" nocase'


@pytest.mark.parametrize("category", CATEGORIES)
def test_running_the_step_twice_changes_nothing(category: str):
    fields = [row[1] for row in [*STORED, *STORED_IN_EITHER] if row[0] == category] or ["Hashes"]
    rule = SigmaRule.from_dict(_not_refused(_rule(category, dict.fromkeys(fields, "Low"))) | {"fields": [*ALL_FIELDS]})
    pipeline = secops_defender_pipeline()
    pipeline.apply(rule)
    # A rule with a field in either of two and another one can't be saved, so the detection is compared too.
    once = (list(rule.fields), repr(rule.detection))
    pipeline.apply(rule)
    assert (rule.fields, repr(rule.detection)) == once


def test_no_udm_field_has_a_row_of_its_own():
    """Why running the step twice changes nothing."""
    assert not {udm for row in [*STORED, *STORED_IN_EITHER] for udm in row[2:]} & set(ALL_FIELDS)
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
    started = _expected(_image_is("a"), "default")
    assert SecOpsBackend(_both()).convert(SigmaCollection.from_dicts(rules)) == [
        started,
        f'{ACTING} = "a" nocase',
        started,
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
    """A field in either of two becomes both. A refused field that is only listed isn't an error: secops_udm maps it,
    or it stays as it is."""
    rule = _rule("process_creation", {"CommandLine": "c"})
    rule["fields"] = ["Image", "IntegrityLevel", "User", "LogonId", "CurrentDirectory"]
    fields = (
        f"$event1.{STARTED}, $event1.{STARTED_BY_WMI}, $event1.{LEVEL}, $event1.target.user.userid, $event1.LogonId, "
        "$event1.CurrentDirectory"
    )
    assert _convert(rule, "yara_l") == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n    fields = "' + fields.replace('"', '\\"') + '"\n\n'
        '  events:\n    $event1.target.process.command_line = "c" nocase\n\n'
        "  outcome:\n"
        f"    $field_target_file_full_path = array_distinct($event1.{STARTED})\n"
        f"    $field_target_process_file_full_path = array_distinct($event1.{STARTED_BY_WMI})\n"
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
IMAGE_LOAD_RULE = """
title: Loaded
name: loaded
logsource: {category: image_load, product: windows}
detection:
  sel: {ImageLoaded: d}
  condition: sel
"""
PROCESS_LINES = [
    '$event1.metadata.event_type = "PROCESS_LAUNCH"',
    _image(r"{f} = /\\a\.exe$/ nocase").replace("{e}", "$event1."),
]


def test_a_correlation_rule_counting_a_stored_field():
    rules = collection(
        PROCESS_RULE,
        correlation("value_count", "[process]", group_by="[CommandLine]", condition="{field: IntegrityLevel, gte: 2}"),
    )
    assert CheckedBackend(_both(prepend_metadata=True)).convert(rules, "yara_l") == [
        expected_rule(
            [
                *PROCESS_LINES,
                f'$event1.{LEVEL} != ""',
                "$group_commandline = $event1.target.process.command_line",
            ],
            "$event1 and $value_count >= 2",
            match="$group_commandline over 5m",
            outcome=[f"$value_count = count_distinct($event1.{LEVEL})"],
        )
    ]


PIPE_RULE = """
title: Pipe
name: pipe
logsource: {category: pipe_created, product: windows}
detection:
  sel: {Image: p}
  condition: sel
"""
THREAD_RULE = """
title: Thread
name: thread
logsource: {category: create_remote_thread, product: windows}
detection:
  sel: {SourceImage: t}
  condition: sel
"""
PIPE_NAME = 'any $event1.security_result.summary = "NamedPipeEvent"'
THREAD_NAME = 'any $event1.security_result.summary = "CreateRemoteThreadApiCall"'
OTHER_PROCESS_EVENT = '$event1.metadata.event_type = "PROCESS_UNCATEGORIZED"'


@pytest.mark.parametrize("prepend_metadata", [True, False])
def test_the_names_of_events_in_a_temporal_correlation_rule(prepend_metadata: bool):
    rules = collection(
        PIPE_RULE, THREAD_RULE, correlation("temporal", "[pipe, thread]", "[principal.hostname]", condition="")
    )
    group = "$group_principal_hostname = $event1.principal.hostname"
    names = [[PIPE_NAME, OTHER_PROCESS_EVENT], [THREAD_NAME, OTHER_PROCESS_EVENT]] if prepend_metadata else [[], []]
    assert CheckedBackend(_both(prepend_metadata)).convert(rules, "yara_l") == [
        expected_rule(
            [
                *names[0],
                f'$event1.{ACTING} = "p" nocase',
                group,
                *for_event(2, *names[1], f'$event1.{ACTING} = "t" nocase', group),
            ],
            "$event1 and $event2",
            match="$group_principal_hostname over 5m",
        )
    ]


def test_the_names_of_events_in_a_correlation_rule_with_one_event():
    rules = collection(PIPE_RULE, THREAD_RULE, correlation(rules="[pipe, thread]", group_by="[principal.hostname]"))
    pipe, thread = (
        f'(({name}) AND ({OTHER_PROCESS_EVENT}) AND ($event1.{ACTING} = "{program}" nocase))'
        for name, program in ((PIPE_NAME, "p"), (THREAD_NAME, "t"))
    )
    assert CheckedBackend(_both(True)).convert(rules, "yara_l") == [
        expected_rule(
            [f"({pipe} OR {thread})", "$group_principal_hostname = $event1.principal.hostname"],
            "#event1 >= 10",
            match="$group_principal_hostname over 5m",
        )
    ]


def test_a_group_by_field_is_looked_up_for_the_category_of_each_rule():
    """ProcessId is the started program in one rule and the acting one in the other."""
    rules = collection(
        PROCESS_RULE, IMAGE_LOAD_RULE, correlation("temporal", "[process, loaded]", "[ProcessId]", condition="")
    )
    [converted] = CheckedBackend(_both(prepend_metadata=True)).convert(rules, "yara_l")
    assert converted == expected_rule(
        [
            *PROCESS_LINES,
            "$group_processid = $event1.target.process.pid",
            '$event2.metadata.event_type = "PROCESS_MODULE_LOAD"',
            f'$event2.{STARTED_BY_WMI} = "d" nocase',
            "$group_processid = $event2.principal.process.pid",
        ],
        "$event1 and $event2",
        match="$group_processid over 5m",
    )


@pytest.mark.parametrize(
    ("rule", "described"),
    [
        (correlation(rules="[process]", group_by="[Image]"), "The group-by field 'Image'"),
        (
            correlation(rules="[process]", group_by="[started]", more="  aliases: {started: {process: Image}}\n"),
            "The field 'Image' of the alias 'started'",
        ),
        (
            correlation("value_count", "[process]", "[CommandLine]", condition="{field: Image, gte: 2}"),
            "The condition's field 'Image'",
        ),
        (
            correlation("temporal", "[process, loaded]", "[Image]", condition=""),
            "The group-by field 'Image'",
        ),
    ],
    ids=["group-by", "alias", "field", "temporal"],
)
def test_a_correlation_rule_cannot_use_a_field_in_either_of_two(rule: str, described: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        CheckedBackend(_both()).convert(collection(PROCESS_RULE, IMAGE_LOAD_RULE, rule), "yara_l")
    assert str(error.value) == (
        f"{described} (in the rule 'process') maps to several fields ({STARTED}, {STARTED_BY_WMI}), and only one can "
        "be used"
    )


def test_a_correlation_rule_can_group_by_one_of_the_two_fields():
    """Its own fields get both, and outcome has the one that isn't in match already."""
    rules = collection(PROCESS_RULE, correlation(rules="[process]", group_by=f"[{STARTED}]", extra="fields: [Image]\n"))
    assert CheckedBackend(_both(prepend_metadata=True)).convert(rules, "yara_l") == [
        expected_rule(
            [*PROCESS_LINES, f"$group_target_file_full_path = $event1.{STARTED}"],
            "#event1 >= 10",
            match="$group_target_file_full_path over 5m",
            outcome=[f"$field_target_process_file_full_path = array_distinct($event1.{STARTED_BY_WMI})"],
            meta=[f'fields = "$event1.{STARTED}, $event1.{STARTED_BY_WMI}"'],
        )
    ]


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
            {
                "CommandLine|endswith": ["\\a?\\*", "\\b"],
                "IntegrityLevel": ["High", "S-1-16-12288"],
                "Hashes": "MD5=ab",
            },
            {
                "target.process.command_line|endswith": ["\\a?\\*", "\\b"],
                LEVEL: ["High", "S-1-16-12288"],
                "hash": "MD5=ab",
            },
        ),
        (
            "process_creation",
            {"CommandLine|contains|all": ["a", "b"], "IntegrityLevel": None},
            {"target.process.command_line|contains|all": ["a", "b"], LEVEL: None},
        ),
        (
            "process_creation",
            {"Image|endswith": ["\\a?\\*", "\\b"]},
            [{f"{field}|endswith": ["\\a?\\*", "\\b"]} for field in (STARTED, STARTED_BY_WMI)],
        ),
        (
            "process_creation",
            {"Image|exists": False},
            [{f"{STARTED}|exists": False, f"{STARTED_BY_WMI}|exists": False}],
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
        return [name for name in CATEGORIES if name not in named]
    assert cell == ", ".join(f"`{name}`" for name in named)
    return named


def test_the_pages_table_of_stored_fields():
    rows = [
        (category, *_names(field), alone, _names(udm))
        for field, categories, alone, udm in _table("Stored elsewhere")
        for category in _categories(categories)
    ]
    assert sorted((category, field, *udm) for category, field, _, udm in rows) == sorted([*STORED, *STORED_IN_EITHER])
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


def test_the_pages_table_of_events():
    rows = [
        (category, _names(event_types), _names(name))
        for categories, event_types, name in _table("Which events a rule searches")
        for category in _categories(categories)
    ]
    assert sorted(rows) == sorted(
        (category, event_types, [name] if name else []) for category, (_, event_types, name, _) in FILTERED.items()
    )


def test_the_pages_list_of_refused_categories():
    section = DOCS_PAGE.read_text(encoding="utf-8").split("\n### Refused as a whole\n")[1].split("\n#")[0]
    found = re.findall(r"^- \*\*(.+?):\*\* (.+?)\.$(?=\n[-\n])", section, re.S | re.M)
    assert len(found) == section.count("\n- ") > 0
    rows = [
        (category, " ".join(reason.replace("`", "").split()))
        for categories, reason in found
        for category in _categories(categories)
    ]
    assert sorted(rows) == sorted(NOT_LOGGED_REASONS.items())
