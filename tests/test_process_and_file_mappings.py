"""Where the program, the file and the file's name go in process, image load and file rules, and the refusal of
CurrentDirectory (#109). Where `CommandLine` goes in file, network, registry and image load rules (#224)."""

from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from tests.correlation_helpers import (
    collection,
    convert,
    correlation,
    expected_rule,
    new_backend,
)

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

PROCESS = {"category": "process_creation", "product": "windows"}
IMAGE_LOAD = {"category": "image_load", "product": "windows"}
FILE = {"category": "file_event", "product": "windows"}
DRIVER = {"category": "driver_load", "product": "windows"}
SYSMON = {"service": "sysmon", "product": "windows"}
NETWORK = {"category": "network_connection", "product": "windows"}
REGISTRY = {"category": "registry_set", "product": "windows"}
UNKNOWN = {"product": "nosuch"}

PROCESS_ORIGINAL = "target.process.file.exif_info.original_file"
FILE_ORIGINAL = "target.file.exif_info.original_file"
TARGET_FILE = "target.file.full_path"
PROGRAM = "principal.process.file.full_path"
STARTED = "target.process.file.full_path"
ACTING_COMMAND = "principal.process.command_line"
STARTED_COMMAND = "target.process.command_line"

WHY = (
    ": SecOps has no single field for a process's working directory, because Google's parsers store it in different "
    "places. If Sysmon for Windows recorded the events, add the secops_sysmon pipeline (-p secops_sysmon). Otherwise "
    "write the UDM field your parser fills in the rule, or map CurrentDirectory to it in a processing pipeline of your "
    "own that runs before secops_udm"
)
REFUSED = f"Field 'CurrentDirectory' isn't a UDM field, and the secops_udm pipeline didn't map it to one{WHY}"


def _rules(logsource: dict[str, str], selection: Any, condition: str = "sel", **extra: Any) -> SigmaCollection:
    detection = {"sel": selection, "condition": condition, **extra}
    rule: dict[str, Any] = {"title": "Case", "logsource": logsource, "detection": detection}
    return SigmaCollection.from_dicts([rule])


def _convert(
    rules: SigmaCollection, output_format: str, prepend_metadata: bool = False, *before: ProcessingPipeline
) -> str:
    pipeline = secops_udm_pipeline(prepend_metadata=prepend_metadata)
    for item in before:
        pipeline = item + pipeline
    [converted] = SecOpsBackend(pipeline).convert(rules, output_format)
    return converted


def _yara_l(line: str) -> str:
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {line}\n\n  condition:\n    $event1\n}}'
    )


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query written with {e} in front of each field name."""
    if output_format == "default":
        return query.replace("{e}", "")
    return _yara_l(query.replace("{e}", "$event1."))


# The log source, the Sigma field and the UDM field.
ROWS = {
    "process OriginalFileName": (PROCESS, "OriginalFileName", PROCESS_ORIGINAL),
    "image load OriginalFileName": (IMAGE_LOAD, "OriginalFileName", FILE_ORIGINAL),
    "file OriginalFileName": (FILE, "OriginalFileName", FILE_ORIGINAL),
    "file TargetFilename": (FILE, "TargetFilename", TARGET_FILE),
    "file Image": (FILE, "Image", PROGRAM),
    "image load Image": (IMAGE_LOAD, "Image", PROGRAM),
    "image load CommandLine": (IMAGE_LOAD, "CommandLine", ACTING_COMMAND),
    "file CommandLine": (FILE, "CommandLine", ACTING_COMMAND),
    "network CommandLine": (NETWORK, "CommandLine", ACTING_COMMAND),
    "registry CommandLine": (REGISTRY, "CommandLine", ACTING_COMMAND),
}

# The modifier, the value, whether the condition is negated, and the query with {f} for the field.
SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "value": ("", "a.exe", "sel", '{f} = "a.exe" nocase'),
    "not": ("", "a.exe", "not sel", '{f} != "a.exe" nocase'),
    "list": ("", ["a.exe", "b.exe"], "sel", r"{f} = /^a\.exe$|^b\.exe$/ nocase"),
    "not list": ("", ["a.exe", "b.exe"], "not sel", r"({f} != /^a\.exe$/ nocase AND {f} != /^b\.exe$/ nocase)"),
    "endswith": ("|endswith", "\\a.exe", "sel", r"{f} = /\\a\.exe$/ nocase"),
    "wildcard": ("", "a*.exe", "not sel", r"{f} != /^a.*\.exe$/ nocase"),
    "star": ("", "*", "sel", '{f} != ""'),
    "null": ("", None, "sel", '{f} = ""'),
    "not null": ("", None, "not sel", '{f} != ""'),
    "exists": ("|exists", True, "sel", '{f} != ""'),
    "not exists": ("|exists", True, "not sel", '{f} = ""'),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("row", ROWS)
def test_each_field_with_each_shape(row: str, shape: str, output_format: str):
    logsource, field, udm = ROWS[row]
    modifier, value, condition, query = SHAPES[shape]
    output = _convert(_rules(logsource, {f"{field}{modifier}": value}, condition), output_format)
    assert output == _expected(query.replace("{f}", "{e}" + udm), output_format)


@FORMATS
@pytest.mark.parametrize(
    "logsource, types",
    [(PROCESS, "PROCESS_LAUNCH"), (IMAGE_LOAD, "PROCESS_MODULE_LOAD"), (FILE, "FILE_CREATION")],
)
def test_the_event_type_is_unchanged(logsource: dict[str, str], types: str, output_format: str):
    output = _convert(_rules(logsource, {"Image": "a.exe"}), output_format, prepend_metadata=True)
    field = STARTED if logsource == PROCESS else PROGRAM
    if output_format == "default":
        assert output == f'metadata.event_type = "{types}" AND {field} = "a.exe" nocase'
    else:
        assert output == _yara_l(f'$event1.metadata.event_type = "{types}"\n    $event1.{field} = "a.exe" nocase')


# --- What an image load rule keeps, and what is unchanged -----------------------------------------------------------


@FORMATS
def test_an_image_load_rule_keeps_the_process_mappings(output_format: str):
    selection = {
        "Image": "a",
        "CommandLine": "b",
        "User": "u",
        "ProcessId": 1,
        "ParentImage": "p",
        "IntegrityLevel": "High",
    }
    assert _convert(_rules(IMAGE_LOAD, selection), output_format) == _expected(
        f'{{e}}{PROGRAM} = "a" nocase AND {{e}}{ACTING_COMMAND} = "b" nocase '
        'AND {e}target.user.userid = "u" nocase AND {e}target.process.pid = "1" nocase '
        f'AND {{e}}{PROGRAM} = "p" nocase AND {{e}}target.process.integrity_level_rid = 12288',
        output_format,
    )


@pytest.mark.parametrize(
    "logsource, selection, query",
    [
        # A driver load rule has the process group, so OriginalFileName follows the process rules.
        (DRIVER, {"Image": "a"}, f'{STARTED} = "a" nocase'),
        (DRIVER, {"OriginalFileName": "a"}, f'{PROCESS_ORIGINAL} = "a" nocase'),
        (PROCESS, {"Image": "a"}, f'{STARTED} = "a" nocase'),
        (DRIVER, {"CommandLine": "a"}, f'{STARTED_COMMAND} = "a" nocase'),
        (PROCESS, {"CommandLine": "a"}, f'{STARTED_COMMAND} = "a" nocase'),
        ({"category": "process_access", "product": "windows"}, {"CommandLine": "a"}, f'{STARTED_COMMAND} = "a" nocase'),
        (
            {"category": "create_remote_thread", "product": "windows"},
            {"CommandLine": "a"},
            f'{STARTED_COMMAND} = "a" nocase',
        ),
    ],
)
def test_other_process_group_rules(logsource: dict[str, str], selection: dict[str, str], query: str):
    assert _convert(_rules(logsource, selection), "default") == query


def test_a_rule_in_none_of_the_groups_has_only_the_common_mappings():
    query = _convert(_rules(UNKNOWN, {"Image": "a"}), "default")
    assert query == 'file_path = "a" nocase'
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rules(UNKNOWN, {"OriginalFileName": "a"}), "default")
    assert str(error.value) == (
        "Field 'OriginalFileName' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
    )


# --- The command line of the program that acted (#224) --------------------------------------------------------------


@pytest.mark.parametrize(
    "category",
    [
        "image_load",
        "network_connection",
        "dns_query",
        "dns",
        "firewall",
        "proxy",
        "webserver",
        "file_event",
        "file_change",
        "file_rename",
        "file_delete",
        "file_access",
        "create_stream_hash",
        "pipe_created",
        "registry_add",
        "registry_delete",
        "registry_set",
        "registry_event",
        "registry_rename",
    ],
)
def test_every_category_of_the_changed_groups(category: str):
    logsource = {"category": category, "product": "windows"}
    assert _convert(_rules(logsource, {"CommandLine": "a"}), "default") == f'{ACTING_COMMAND} = "a" nocase'


@FORMATS
@pytest.mark.parametrize(
    "event_ids, command_line, program",
    [([1, 11], ACTING_COMMAND, PROGRAM), ([1, 13], STARTED_COMMAND, STARTED)],
    ids=["process and file", "process and registry"],
)
def test_a_command_line_where_two_groups_merge(
    event_ids: list[int], command_line: str, program: str, output_format: str
):
    rules = _rules(SYSMON, {"EventID": event_ids, "CommandLine": "c", "Image": "i"})
    first, second = event_ids
    assert _convert(rules, output_format) == _expected(
        f'{{e}}metadata.product_event_type = /^{first}$|^{second}$/ nocase AND {{e}}{command_line} = "c" nocase '
        f'AND {{e}}{program} = "i" nocase',
        output_format,
    )


@FORMATS
@pytest.mark.parametrize(
    "event_types, command_line",
    [
        (["PROCESS_LAUNCH"], STARTED_COMMAND),
        (["FILE_CREATION"], ACTING_COMMAND),
        (["PROCESS_LAUNCH", "FILE_CREATION"], ACTING_COMMAND),
        (["PROCESS_LAUNCH", "NETWORK_CONNECTION"], ACTING_COMMAND),
        (["PROCESS_LAUNCH", "REGISTRY_MODIFICATION"], STARTED_COMMAND),
    ],
    ids=["process", "file", "process and file", "process and network", "process and registry"],
)
def test_a_command_line_in_a_rule_with_its_own_event_types(
    event_types: list[str], command_line: str, output_format: str
):
    rule: dict[str, Any] = {
        "title": "Case",
        "logsource": {"product": "windows"},
        "event_types": event_types,
        "detection": {"sel": {"CommandLine": "c"}, "condition": "sel"},
    }
    rules = SigmaCollection.from_dicts([rule])
    assert _convert(rules, output_format) == _expected(f'{{e}}{command_line} = "c" nocase', output_format)


@FORMATS
def test_parent_command_line_is_unchanged(output_format: str):
    for logsource in (IMAGE_LOAD, PROCESS):
        assert _convert(_rules(logsource, {"ParentCommandLine": "a"}), output_format) == _expected(
            f'{{e}}{ACTING_COMMAND} = "a" nocase', output_format
        )
    for logsource in (FILE, NETWORK, REGISTRY):
        with pytest.raises(InvalidUDMFieldError):
            _convert(_rules(logsource, {"ParentCommandLine": "a"}), output_format)


@FORMATS
def test_an_exclusion_on_the_loading_programs_command_line(output_format: str):
    selection = {"ImageLoaded|endswith": "\\dbghelp.dll"}
    excluded = {"Image|endswith": "\\svchost.exe", "CommandLine|endswith": ["-k a", "-k b"]}
    rules = _rules(IMAGE_LOAD, selection, "sel and not filter", filter=excluded)
    assert _convert(rules, output_format) == _expected(
        f"{{e}}{STARTED} = /\\\\dbghelp\\.dll$/ nocase AND (({{e}}{PROGRAM} != /\\\\svchost\\.exe$/ nocase) OR "
        f"(({{e}}{ACTING_COMMAND} != /-k a$/ nocase AND {{e}}{ACTING_COMMAND} != /-k b$/ nocase)))",
        output_format,
    )


# --- Rules where event IDs choose the group -------------------------------------------------------------------------


def _sysmon_query(event_id: int, program: str, original: str) -> str:
    return (
        f'{{e}}metadata.product_event_type = "{event_id}" nocase AND {{e}}{program} = "a" nocase '
        f'AND {{e}}{original} = "b" nocase'
    )


@FORMATS
@pytest.mark.parametrize(
    "event_id, program, original",
    [(1, STARTED, PROCESS_ORIGINAL), (7, PROGRAM, FILE_ORIGINAL), (11, PROGRAM, FILE_ORIGINAL)],
)
@pytest.mark.parametrize("logsource", [SYSMON, {"service": "sysmon"}], ids=["windows", "no product"])
def test_sysmon_event_ids(logsource: dict[str, str], event_id: int, program: str, original: str, output_format: str):
    if logsource == SYSMON and event_id == 1:
        original = "src.file.full_path"  # The rule names Sysmon for Windows (tests/test_sysmon_pipeline.py).
    selection = {"EventID": event_id, "Image": "a", "OriginalFileName": "b"}
    assert _convert(_rules(logsource, selection), output_format) == _expected(
        _sysmon_query(event_id, program, original), output_format
    )


@pytest.mark.parametrize(
    "logsource, rules",
    [
        # Both IDs: the rule isn't only about image loads.
        (SYSMON, ({"EventID": [1, 7], "Image": "a"}, "sel", {})),
        # The condition doesn't require event ID 7.
        (SYSMON, ({"EventID": 7, "Image": "a"}, "sel or other", {"other": {"CommandLine": "x"}})),
        # Not Sysmon: event ID 7 of another log.
        ({"service": "system", "product": "windows"}, ({"EventID": 7, "Image": "a"}, "sel", {})),
        # The category chose the group.
        ({**SYSMON, "category": "process_creation"}, ({"EventID": 7, "Image": "a"}, "sel", {})),
    ],
    ids=["both", "not required", "system log", "category"],
)
def test_event_id_7_that_is_not_an_image_load_rule(logsource: dict[str, str], rules: tuple[Any, str, dict]):
    selection, condition, extra = rules
    query = _convert(_rules(logsource, selection, condition, **extra), "default")
    assert f'{STARTED} = "a" nocase' in query
    assert PROGRAM not in query


def test_a_rule_with_its_own_event_types_is_an_image_load_rule_by_category():
    rule: dict[str, Any] = {
        "title": "Case",
        "logsource": IMAGE_LOAD,
        "event_types": "PROCESS_MODULE_LOAD",
        "detection": {"sel": {"Image": "a"}, "condition": "sel"},
    }
    rules = SigmaCollection.from_dicts([rule])
    assert _convert(rules, "default", prepend_metadata=True) == (
        f'metadata.event_type = "PROCESS_MODULE_LOAD" AND {PROGRAM} = "a" nocase'
    )


def test_a_saved_image_load_rule_converts_to_the_same_query():
    rules = _rules(IMAGE_LOAD, {"Image": "a", "OriginalFileName": "b"})
    first = _convert(rules, "default", prepend_metadata=True)
    saved = SigmaCollection.from_dicts([rules.rules[0].to_dict()])
    assert _convert(saved, "default", prepend_metadata=True) == first
    assert first == (
        f'metadata.event_type = "PROCESS_MODULE_LOAD" AND {PROGRAM} = "a" nocase AND {FILE_ORIGINAL} = "b" nocase'
    )


# --- Comparing two fields, which the old repeated fields refused ----------------------------------------------------


@FORMATS
@pytest.mark.parametrize(
    "logsource, selection, first, second",
    [
        (FILE, {"TargetFilename|fieldref": "Image"}, TARGET_FILE, PROGRAM),
        (FILE, {"OriginalFileName|fieldref": "TargetFilename"}, FILE_ORIGINAL, TARGET_FILE),
        (PROCESS, {"OriginalFileName|fieldref": "Image"}, PROCESS_ORIGINAL, STARTED),
        (IMAGE_LOAD, {"OriginalFileName|fieldref": "Image"}, FILE_ORIGINAL, PROGRAM),
        (IMAGE_LOAD, {"CommandLine|fieldref": "Image"}, ACTING_COMMAND, PROGRAM),
    ],
    ids=["file target", "file name", "process", "image load", "command line"],
)
def test_fieldref(logsource: dict[str, str], selection: dict[str, str], first: str, second: str, output_format: str):
    assert _convert(_rules(logsource, selection), output_format) == _expected(
        f'({{e}}{first} = {{e}}{second} nocase AND {{e}}{first} != "")', output_format
    )
    assert _convert(_rules(logsource, selection, "not sel"), output_format) == _expected(
        f'({{e}}{first} != {{e}}{second} nocase OR {{e}}{first} = "" OR {{e}}{second} = "")', output_format
    )


# --- CurrentDirectory -----------------------------------------------------------------------------------------------


@FORMATS
@pytest.mark.parametrize(
    "logsource, selection, condition",
    [
        (PROCESS, {"CurrentDirectory": "a"}, "sel"),
        (PROCESS, {"CurrentDirectory|contains": ["a", "b"]}, "not sel"),
        (PROCESS, {"CurrentDirectory": None}, "sel"),
        (PROCESS, {"Image|fieldref": "CurrentDirectory"}, "sel"),
        (PROCESS, {"CurrentDirectory|fieldref": "Image"}, "not sel"),
        (IMAGE_LOAD, {"CurrentDirectory": "a"}, "sel"),
        (FILE, {"CurrentDirectory": "a"}, "sel"),
        ({"service": "sysmon"}, {"EventID": 1, "CurrentDirectory": "a"}, "sel"),
        (UNKNOWN, {"CurrentDirectory": "a"}, "sel"),
    ],
)
def test_current_directory_is_refused(
    logsource: dict[str, str], selection: dict[str, Any], condition: str, output_format: str
):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rules(logsource, selection, condition), output_format)
    assert str(error.value) == REFUSED


def test_sigma_cli_can_skip_a_refused_rule():
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=False), collect_errors=True)
    refused: dict[str, Any] = {"title": "a", "logsource": PROCESS}
    refused["detection"] = {"sel": {"CurrentDirectory": "a"}, "condition": "sel"}
    converted: dict[str, Any] = {"title": "b", "logsource": PROCESS}
    converted["detection"] = {"sel": {"CommandLine": "b"}, "condition": "sel"}
    rules = SigmaCollection.from_dicts([refused, converted])
    assert backend.convert(rules) == ['target.process.command_line = "b" nocase']
    assert [str(error) for _, error in backend.errors] == [REFUSED]


@FORMATS
def test_a_udm_field_written_in_the_rule_is_unaffected(output_format: str):
    selection = {'additional.fields["current_directory"]': "a"}
    assert _convert(_rules(PROCESS, selection), output_format) == _expected(
        '{e}additional.fields["current_directory"] = "a" nocase', output_format
    )


@FORMATS
def test_an_earlier_pipeline_of_the_operators_can_map_it(output_format: str):
    mapping: dict[str | None, str | list[str]] = {"CurrentDirectory": 'additional.fields["current_directory"]'}
    before = ProcessingPipeline([ProcessingItem(FieldMappingTransformation(mapping))], priority=10)
    output = _convert(_rules(PROCESS, {"CurrentDirectory": "a"}), output_format, False, before)
    assert output == _expected('{e}additional.fields["current_directory"] = "a" nocase', output_format)


def test_a_rules_field_list_keeps_the_name():
    rule: dict[str, Any] = {
        "title": "Case",
        "logsource": PROCESS,
        "fields": ["CurrentDirectory", "OriginalFileName"],
        "detection": {"sel": {"CommandLine": "a"}, "condition": "sel"},
    }
    rules = SigmaCollection.from_dicts([rule])
    assert _convert(rules, "yara_l") == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n'
        f'    fields = "$event1.CurrentDirectory, $event1.{PROCESS_ORIGINAL}"\n\n'
        '  events:\n    $event1.target.process.command_line = "a" nocase\n\n'
        f"  outcome:\n    $field_{PROCESS_ORIGINAL.replace('.', '_')} = array_distinct($event1.{PROCESS_ORIGINAL})\n\n"
        "  condition:\n    $event1\n}"
    )


# --- Correlation rules ----------------------------------------------------------------------------------------------


def _base(logsource: dict[str, str], selection: str) -> str:
    category = logsource["category"]
    return f"""
title: Base
name: base
logsource: {{category: {category}, product: windows}}
detection:
  sel: {selection}
  condition: sel
"""


@pytest.mark.parametrize(
    "logsource, types, selection, query, name, udm",
    [
        (FILE, "FILE_CREATION", "{TargetFilename: a}", f'{TARGET_FILE} = "a" nocase', "TargetFilename", TARGET_FILE),
        (FILE, "FILE_CREATION", "{TargetFilename: a}", f'{TARGET_FILE} = "a" nocase', "Image", PROGRAM),
        (
            PROCESS,
            "PROCESS_LAUNCH",
            "{CommandLine: a}",
            'target.process.command_line = "a" nocase',
            "OriginalFileName",
            PROCESS_ORIGINAL,
        ),
        (IMAGE_LOAD, "PROCESS_MODULE_LOAD", "{Image: a}", f'{PROGRAM} = "a" nocase', "OriginalFileName", FILE_ORIGINAL),
    ],
    ids=["TargetFilename", "file Image", "process OriginalFileName", "image load OriginalFileName"],
)
def test_a_correlation_rule_grouped_by_a_field(
    logsource: dict[str, str], types: str, selection: str, query: str, name: str, udm: str
):
    variable = f"$group_{name.lower()}"
    assert convert(_base(logsource, selection), correlation(rules="[base]", group_by=f"[{name}]")) == [
        expected_rule(
            [f'$event1.metadata.event_type = "{types}"', f"$event1.{query}", f"{variable} = $event1.{udm}"],
            "#event1 >= 10",
            match=f"{variable} over 5m",
        )
    ]


@pytest.mark.parametrize(
    "rule, described",
    [
        (correlation(rules="[base]", group_by="[CurrentDirectory]"), "The group-by field 'CurrentDirectory'"),
        (
            correlation("value_count", "[base]", condition="{field: CurrentDirectory, gte: 2}"),
            "The condition's field 'CurrentDirectory'",
        ),
    ],
    ids=["group-by", "condition field"],
)
def test_a_correlation_rule_using_current_directory_is_refused(rule: str, described: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        new_backend().convert(collection(_base(PROCESS, "{CommandLine: a}"), rule), "yara_l")
    assert str(error.value).startswith(f"{described}")
    assert str(error.value).endswith(f"isn't a UDM field, and the pipeline didn't map it to one{WHY}")


def test_a_correlation_rule_with_current_directory_in_a_base_rule_is_refused():
    with pytest.raises(InvalidUDMFieldError) as error:
        new_backend().convert(
            collection(_base(PROCESS, "{CurrentDirectory: a}"), correlation(rules="[base]")), "yara_l"
        )
    assert str(error.value) == REFUSED


def test_the_image_load_group_goes_only_in_front_of_the_process_group():
    # The event IDs are in a section whose name doesn't start with `sel`, so they choose no group.
    detection = {"img": {"EventID": 7, "Image": "a"}, "condition": "img"}
    rule: dict[str, Any] = {"title": "Case", "logsource": SYSMON, "detection": detection}
    rules = SigmaCollection.from_dicts([rule])
    assert _convert(rules, "default") == 'metadata.product_event_type = "7" nocase AND file_path = "a" nocase'
