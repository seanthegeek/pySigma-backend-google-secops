"""The secops_sysmon pipeline, and the same step in secops_udm for rules that name Sysmon (#109).

The expected fields are written out here from Google's WINDOWS_SYSMON page
(https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) and not read from the code.
"""

import random
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
import yaml

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaValueError
from sigma.pipelines.secops import (
    secops_crowdstrike_pipeline,
    secops_defender_pipeline,
    secops_sysmon_pipeline,
    secops_udm_pipeline,
)
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.resolver import ProcessingPipelineResolver
from sigma.processing.transformations import (
    QueryExpressionPlaceholderTransformation,
    ValueListPlaceholderTransformation,
)
from sigma.rule import SigmaRule
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule
from tests.pipeline_helpers import RemoveText
from tests.query_oracle import Event, compile_query, sigma_matches

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

DOMAIN = "principal.administrative_domain"
NAME = "principal.user.userid"
DIRECTORY = 'additional.fields["current_directory"]'
INITIATED = 'additional.fields["Initiated"]'
PARENT_USER = 'additional.fields["ParentUser"]'

PROCESS = {"category": "process_creation", "product": "windows"}
IMAGE_LOAD = {"category": "image_load", "product": "windows"}
NETWORK = {"category": "network_connection", "product": "windows"}
DNS = {"category": "dns_query", "product": "windows"}
FILE = {"category": "file_event", "product": "windows"}
REGISTRY = {"category": "registry_set", "product": "windows"}
PIPE = {"category": "pipe_created", "product": "windows"}
CLIPBOARD = {"category": "clipboard_capture", "product": "windows"}
SYSMON = {"service": "sysmon", "product": "windows"}

STORED = "Google's parser for Sysmon stores the domain and the name of DOMAIN\\name in two fields"
NOT_COMPARED = f"User can't be compared with another field: {STORED}, and no field holds the whole"


def _rule(logsource: dict[str, str], selection: Any, condition: str = "sel", **extra: Any) -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": logsource,
        "detection": {"sel": selection, "condition": condition, **extra},
    }


def _both(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_sysmon_pipeline() + secops_udm_pipeline(prepend_metadata=prepend_metadata)


def _convert(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    [converted] = SecOpsBackend(pipeline or _both()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return converted


def _listing(fields: list[str], query: str, outcome: str = "") -> str:
    """The whole YARA-L rule for a rule that lists fields."""
    names = ", ".join(f"$event1.{field}" for field in fields).replace('"', '\\"')
    section = f"  outcome:\n{outcome}\n" if outcome else ""
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n    fields = "{names}"\n\n'
        f"  events:\n    {query}\n\n{section}  condition:\n    $event1\n}}"
    )


def _expected(query: str, output_format: str, bare_or: bool = False) -> str:
    """The whole output for a query written with {e} in front of each field name. A YARA-L rule has parentheses around a
    query with an OR outside parentheses (`bare_or`)."""
    if output_format == "default":
        return query.replace("{e}", "")
    line = f"({query})" if bare_or else query
    line = line.replace("{e}", "$event1.")
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {line}\n\n  condition:\n    $event1\n}}'
    )


def _error(rule: dict[str, Any], output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format, pipeline)
    return str(error.value)


# --- The fields that only get another name --------------------------------------------------------------------------

# The log source, the Sigma field and the UDM field.
ROWS = {
    "OriginalFileName": (PROCESS, "OriginalFileName", "src.file.full_path"),
    "CurrentDirectory": (PROCESS, "CurrentDirectory", DIRECTORY),
    "Initiated": (NETWORK, "Initiated", INITIATED),
    "ParentUser": (PROCESS, "ParentUser", PARENT_USER),
    "pipe Image": (PIPE, "Image", "target.process.file.full_path"),
}

# The modifier, the value, the condition, and the query with {f} for the field.
SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "value": ("", "a.exe", "sel", '{f} = "a.exe" nocase'),
    "not": ("", "a.exe", "not sel", '{f} != "a.exe" nocase'),
    "neq": ("|neq", "a.exe", "sel", '{f} != "a.exe" nocase'),
    "list": ("", ["a.exe", "b.exe"], "sel", r"{f} = /^a\.exe$|^b\.exe$/ nocase"),
    "contains all": ("|contains|all", ["a", "b"], "sel", "{f} = /a/ nocase AND {f} = /b/ nocase"),
    "cased": ("|cased|endswith", "\\a.exe", "sel", r"{f} = /\\a\.exe$/"),
    "re": ("|re", "a+", "sel", "{f} = /a+/"),
    "null": ("", None, "sel", '{f} = ""'),
    "exists": ("|exists", True, "sel", '{f} != ""'),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("row", ROWS)
def test_each_renamed_field_with_each_shape(row: str, shape: str, output_format: str):
    logsource, field, udm = ROWS[row]
    modifier, value, condition, query = SHAPES[shape]
    output = _convert(_rule(logsource, {f"{field}{modifier}": value}, condition), output_format)
    assert output == _expected(query.replace("{f}", "{e}" + udm), output_format)


@FORMATS
@pytest.mark.parametrize(
    ("value", "query"),
    [
        (True, '= "true" nocase'),
        (False, '= "false" nocase'),
        ("true", '= "true" nocase'),
        ("False", '= "False" nocase'),
        ([True, "false"], "= /^true$|^false$/ nocase"),
    ],
)
def test_initiated_is_text(value: Any, query: str, output_format: str):
    output = _convert(_rule(NETWORK, {"Initiated": value}), output_format)
    assert output == _expected(f"{{e}}{INITIATED} {query}", output_format)


def test_a_negated_boolean():
    assert _convert(_rule(NETWORK, {"Initiated": False}, "not sel")) == f'{INITIATED} != "false" nocase'


@FORMATS
@pytest.mark.parametrize(
    ("logsource", "field", "udm"),
    [
        # The page says nothing about OriginalFileName for an image load.
        (IMAGE_LOAD, "OriginalFileName", "target.file.exif_info.original_file"),
        (PROCESS, "Image", "target.process.file.full_path"),
        (FILE, "Image", "principal.process.file.full_path"),
        (PROCESS, "CommandLine", "target.process.command_line"),
    ],
)
def test_other_fields_and_events_keep_their_mapping(
    logsource: dict[str, str], field: str, udm: str, output_format: str
):
    rule = _rule(logsource, {field: "a"})
    assert _convert(rule, output_format) == _expected(f'{{e}}{udm} = "a" nocase', output_format)


QUERY_STATUS = (
    "QueryStatus can't be used in a condition: Google's parser for Sysmon stores it inside a sentence. To search for a "
    "status, write the sentence in the rule: security_result.summary: 'QueryStatus: 0'"
)


@FORMATS
@pytest.mark.parametrize(
    "selection",
    [{"QueryStatus": 0}, {"QueryStatus|neq": "9003"}, {"QueryStatus": None}, {"QueryName|fieldref": "QueryStatus"}],
)
def test_query_status_is_refused(selection: dict[str, Any], output_format: str):
    assert _error(_rule(DNS, selection), output_format) == QUERY_STATUS


def test_the_query_that_the_query_status_error_suggests_converts():
    rule = _rule(DNS, {"security_result.summary": "QueryStatus: 0"})
    assert _convert(rule) == 'security_result.summary = "QueryStatus: 0" nocase'
    assert _convert(rule, "yara_l") == _expected('any {e}security_result.summary = "QueryStatus: 0" nocase', "yara_l")


# --- Which rules ----------------------------------------------------------------------------------------------------

SELECTION: dict[str, Any] = {"User": "D\\n", "ParentUser": "p"}
CHANGED = f'{DOMAIN} = "D" nocase AND {NAME} = "n" nocase AND {PARENT_USER} = "p" nocase'

SYSMON_CATEGORIES = [
    "process_creation",
    "file_change",
    "network_connection",
    "sysmon_status",
    "process_termination",
    "driver_load",
    "image_load",
    "create_remote_thread",
    "raw_access_thread",
    "process_access",
    "file_event",
    "registry_add",
    "registry_delete",
    "registry_event",
    "registry_set",
    "registry_rename",
    "create_stream_hash",
    "pipe_created",
    "wmi_event",
    "dns_query",
    "file_delete",
    "process_tampering",
    "file_delete_detected",
    "sysmon_error",
]


@pytest.mark.parametrize("category", SYSMON_CATEGORIES)
def test_windows_rules_in_the_categories_sysmon_records(category: str):
    logsource = {"category": category, "product": "windows"}
    assert _convert(_rule(logsource, SELECTION)) == CHANGED
    assert _convert(_rule({**logsource, "service": "sysmon"}, SELECTION)) == CHANGED


@FORMATS
@pytest.mark.parametrize(
    "logsource",
    [
        {**PROCESS, "service": "security"},
        {"category": "process_creation", "product": "linux"},
        {"category": "process_creation", "product": "macos"},
        {"category": "process_creation"},
        {"category": "process_creation", "product": "linux", "service": "sysmon"},
        {"service": "sysmon"},
        {"service": "security", "product": "windows"},
        {"product": "windows"},
        # An event source of Windows itself records these two, not Sysmon.
        {"category": "file_access", "product": "windows"},
        {"category": "file_rename", "product": "windows"},
        {"category": "ps_script", "product": "windows"},
        {"product": "nosuch"},
    ],
    ids=lambda logsource: "-".join(logsource.values()),
)
def test_other_rules_are_unchanged(logsource: dict[str, str], output_format: str):
    rule = _rule(
        logsource,
        {"User|re": "a", "Image": "i", "EventID": 1, "Provider_Name": "x", "Hashes": "MD5=ab"},
    )
    rule["fields"] = ["User", "CurrentDirectory", "OriginalFileName", "Initiated", "QueryStatus"]
    # A regular expression on User would be an error if the step ran.
    with_sysmon = _convert(rule, output_format, _both(prepend_metadata=True))
    assert with_sysmon == _convert(rule, output_format, secops_udm_pipeline())


def test_current_directory_needs_a_known_product():
    rule = _rule(PROCESS, {"CurrentDirectory": "a"})
    with pytest.raises(InvalidUDMFieldError, match=r"add the secops_sysmon pipeline \(-p secops_sysmon\)"):
        _convert(rule, pipeline=secops_udm_pipeline())
    assert _convert(rule) == f'{DIRECTORY} = "a" nocase'


@FORMATS
@pytest.mark.parametrize(
    "logsource", [{**PROCESS, "service": "sysmon"}, SYSMON], ids=["with a category", "without a category"]
)
def test_secops_udm_alone_changes_rules_that_name_sysmon(logsource: dict[str, str], output_format: str):
    rule = _rule(logsource, {**SELECTION, "CurrentDirectory": "c"})
    expected = _expected(
        f'{{e}}{DOMAIN} = "D" nocase AND {{e}}{NAME} = "n" nocase AND {{e}}{PARENT_USER} = "p" nocase '
        f'AND {{e}}{DIRECTORY} = "c" nocase',
        output_format,
    )
    assert _convert(rule, output_format, secops_udm_pipeline(prepend_metadata=False)) == expected
    assert _convert(rule, output_format) == expected


def test_secops_udm_alone_leaves_other_windows_rules_alone():
    rule = _rule(PROCESS, SELECTION)
    query = _convert(rule, pipeline=secops_udm_pipeline(prepend_metadata=False))
    assert query == 'target.user.userid = "D\\\\n" nocase AND principal.user.userid = "p" nocase'


SYSMON_ORIGINAL = "src.file.full_path"
PROCESS_ORIGINAL = "target.process.file.exif_info.original_file"
FILE_ORIGINAL = "target.file.exif_info.original_file"
STARTED = "target.process.file.full_path"
ACTING = "principal.process.file.full_path"


@pytest.mark.parametrize(
    ("logsource", "event_ids", "condition", "image", "original"),
    [
        (SYSMON, 1, "sel and other", STARTED, SYSMON_ORIGINAL),
        (SYSMON, 7, "sel and other", ACTING, FILE_ORIGINAL),
        # The condition may match an image load too, whose file name is somewhere else.
        (SYSMON, [1, 7], "sel and other", STARTED, PROCESS_ORIGINAL),
        (SYSMON, 1, "sel or other", STARTED, PROCESS_ORIGINAL),
        (SYSMON, 17, "sel and other", STARTED, FILE_ORIGINAL),
        (SYSMON, [17, 18], "sel and other", STARTED, FILE_ORIGINAL),
        (SYSMON, [11, 17], "sel and other", ACTING, FILE_ORIGINAL),
        (SYSMON, 17, "sel or other", ACTING, FILE_ORIGINAL),
        # The category decides, when it is one of Sysmon's.
        ({**SYSMON, "category": "process_creation"}, 17, "sel and other", STARTED, SYSMON_ORIGINAL),
        ({**SYSMON, "category": "image_load"}, 1, "sel and other", ACTING, FILE_ORIGINAL),
        # Any other category says nothing about the event.
        ({**SYSMON, "category": "nosuch"}, 1, "sel and other", STARTED, SYSMON_ORIGINAL),
    ],
)
def test_event_ids_choose_the_fields(
    logsource: dict[str, str], event_ids: Any, condition: str, image: str, original: str
):
    rule = _rule(logsource, {"EventID": event_ids, "Image": "i"}, condition, other={"OriginalFileName": "o"})
    ids = f'"{event_ids}"' if isinstance(event_ids, int) else "/" + "|".join(f"^{each}$" for each in event_ids) + "/"
    selected = f'metadata.product_event_type = {ids} nocase AND {image} = "i" nocase'
    if condition == "sel or other":
        selected = f"({selected})"
    operator = "OR" if condition == "sel or other" else "AND"
    query = _convert(rule, pipeline=secops_udm_pipeline(prepend_metadata=False))
    assert query == f'{selected} {operator} {original} = "o" nocase'


# --- The pipelines together -----------------------------------------------------------------------------------------


def _resolver() -> ProcessingPipelineResolver:
    return ProcessingPipelineResolver({"secops_udm": secops_udm_pipeline, "secops_sysmon": secops_sysmon_pipeline})


FULL_SELECTION: dict[str, Any] = {
    "User|contains": ["AUTHORI", "AUTORI"],
    "OriginalFileName": "a.exe",
    "Image|endswith": "\\b.exe",
    "Hashes": ["MD5=aa", "IMPHASH=bb"],
    "IntegrityLevel": "High",
}
FULL_QUERY = (
    f"({{e}}{DOMAIN} = /AUTHORI|AUTORI/ nocase OR {{e}}{NAME} = /AUTHORI|AUTORI/ nocase) "
    'AND {e}src.file.full_path = "a.exe" nocase AND {e}target.process.file.full_path = /\\\\b\\.exe$/ nocase'
)


@FORMATS
@pytest.mark.parametrize("logsource", [PROCESS, {**PROCESS, "service": "sysmon"}], ids=["category", "service"])
@pytest.mark.parametrize(
    "names",
    [
        ["secops_sysmon", "secops_udm"],
        ["secops_udm", "secops_sysmon"],
        ["secops_sysmon", "secops_sysmon", "secops_udm"],
        ["secops_udm", "secops_sysmon", "secops_udm"],
    ],
    ids="+".join,
)
def test_the_order_and_repeats_of_the_pipelines_change_nothing(
    names: list[str], logsource: dict[str, str], output_format: str
):
    selection = {name: FULL_SELECTION[name] for name in ("User|contains", "OriginalFileName", "Image|endswith")}
    # Both pipelines write the event type, so listing secops_udm twice would write it twice.
    backend = SecOpsBackend(_resolver().resolve(names, "secops"), prepend_metadata=False)
    [converted] = backend.convert(SigmaCollection.from_dicts([_rule(logsource, selection)]), output_format)
    assert converted == _expected(FULL_QUERY, output_format)


@FORMATS
def test_a_rule_that_names_sysmon_is_the_same_with_and_without_the_pipeline(output_format: str):
    rule = _rule({**PROCESS, "service": "sysmon"}, FULL_SELECTION)
    alone = _convert(rule, output_format, secops_udm_pipeline(prepend_metadata=False))
    assert _convert(rule, output_format) == alone
    if output_format == "default":
        assert alone == (
            FULL_QUERY.replace("{e}", "") + ' AND (hash = "aa" nocase OR '
            'target.process.file.file_metadata.pe.import_hash = "bb" nocase) '
            "AND target.process.integrity_level_rid = 12288"
        )


def test_sigma_cli_finds_every_pipeline():
    plugins = InstalledSigmaPlugins.autodiscover(include_backends=False, include_validators=False)
    found = {name: pipeline for name, pipeline in plugins.pipelines.items() if name.startswith("secops")}
    assert found == {
        "secops_udm": secops_udm_pipeline,
        "secops_sysmon": secops_sysmon_pipeline,
        "secops_defender": secops_defender_pipeline,
        "secops_crowdstrike": secops_crowdstrike_pipeline,
    }


def test_the_pipeline_itself():
    pipeline = secops_sysmon_pipeline()
    assert (pipeline.name, pipeline.priority) == ("Google SecOps Sysmon Pipeline", 10)
    assert set(pipeline.allowed_backends) == {"secops"}
    # In front of the other pipeline, without relying on the order of the names.
    assert pipeline.priority < secops_udm_pipeline().priority


def test_an_earlier_step_can_leave_empty_text():
    """An empty text part an operator's step left in a value doesn't change how the value is split."""
    before = ProcessingPipeline([ProcessingItem(RemoveText("Q"))], priority=5)
    rule = _rule(PROCESS, {"User": ["Q*AB*Q", "Q*\\n"]})
    assert _convert(rule, pipeline=before + _both()) == (f"({DOMAIN} = /AB/ nocase OR {NAME} = /AB|^n$/ nocase)")


def test_each_thread_with_its_own_pipelines():
    """Rules for which the step builds different mappings, converted at the same time."""
    rules = {
        f'{STARTED} = "a" nocase': _rule(PIPE, {"Image": "a"}),
        f'{ACTING} = "a" nocase': _rule(FILE, {"Image": "a"}),
        f'{SYSMON_ORIGINAL} = "a" nocase': _rule(PROCESS, {"OriginalFileName": "a"}),
        f'{FILE_ORIGINAL} = "a" nocase': _rule(IMAGE_LOAD, {"OriginalFileName": "a"}),
    }

    def convert_often(expected: str) -> set[str]:
        return {_convert(rules[expected]) for _ in range(25)}

    with ThreadPoolExecutor(len(rules)) as executor:
        assert list(executor.map(convert_often, rules)) == [{expected} for expected in rules]


# --- User -----------------------------------------------------------------------------------------------------------

# The part of the detection after "User", the query, and the query under `not`. D and N stand for the two fields.
USER_SHAPES: dict[str, tuple[str, Any, str, str | None]] = {
    "domain and name": (
        "",
        "NT AUTHORITY\\SYSTEM",
        'D = "NT AUTHORITY" nocase AND N = "SYSTEM" nocase',
        '(D != "NT AUTHORITY" nocase) OR (N != "SYSTEM" nocase)',
    ),
    "domain and part of the name": ("", "A\\\\s*c", 'D = "A" nocase AND N = /^s.*c$/ nocase', None),
    "part of the domain and the name": (
        "|endswith",
        "RITY\\SYSTEM",
        'D = /RITY$/ nocase AND N = "SYSTEM" nocase',
        None,
    ),
    "parts of both": ("|contains", "RITY\\SYS", "D = /RITY$/ nocase AND N = /^SYS/ nocase", None),
    "one character": ("", "?A\\b?", "D = /^.A$/ nocase AND N = /^b.$/ nocase", None),
    "an escaped wildcard": ("", "A\\\\b\\*\\?", 'D = "A" nocase AND N = "b*?" nocase', None),
    "the name after a backslash": ("|endswith", "\\SYSTEM", 'N = "SYSTEM" nocase', 'N != "SYSTEM" nocase'),
    "the domain before a backslash": ("|startswith", "CORP\\", 'D = "CORP" nocase', 'D != "CORP" nocase'),
    "any name": ("", "CORP\\\\*", 'D = "CORP" nocase', 'D != "CORP" nocase'),
    "any domain": ("", "*\\n", 'N = "n" nocase', 'N != "n" nocase'),
    "only a backslash": ("|contains", "\\", 'D != ""', 'D = ""'),
    "a name": ("", "SYSTEM", 'N = "SYSTEM" nocase', 'N != "SYSTEM" nocase'),
    "endswith": ("|endswith", "TEM", "N = /TEM$/ nocase", "N != /TEM$/ nocase"),
    "startswith": ("|startswith", "NT", "D = /^NT/ nocase", "D != /^NT/ nocase"),
    "contains": (
        "|contains",
        "AUTHORI",
        "(D = /AUTHORI/ nocase OR N = /AUTHORI/ nocase)",
        "D != /AUTHORI/ nocase AND N != /AUTHORI/ nocase",
    ),
    "two stars": ("", "**a**", "(D = /a/ nocase OR N = /a/ nocase)", None),
    "null": ("", None, 'N = ""', 'N != ""'),
    "empty": ("", "", 'N = "" nocase', 'N != "" nocase'),
    "star": ("", "*", 'N != ""', 'N = ""'),
    "exists": ("|exists", True, 'N != ""', 'N = ""'),
    "not exists": ("|exists", False, 'N = ""', 'N != ""'),
    "cased": ("|cased", "A\\b", 'D = "A" AND N = "b"', '(D != "A") OR (N != "b")'),
    "cased contains": ("|cased|contains", "a", "(D = /a/ OR N = /a/)", "D != /a/ AND N != /a/"),
    "names": ("", ["a", "b"], "N = /^a$|^b$/ nocase", "(N != /^a$/ nocase AND N != /^b$/ nocase)"),
    "the unset users of SigmaHQ": ("", ["", "-"], "N = /^$|^-$/ nocase", None),
    "null in a list": ("", [None, "a\\b"], '(N = "" OR (D = "a" nocase AND N = "b" nocase))', None),
    "contains list": (
        "|contains",
        ["AUTHORI", "AUTORI"],
        "(D = /AUTHORI|AUTORI/ nocase OR N = /AUTHORI|AUTORI/ nocase)",
        "(D != /AUTHORI/ nocase AND D != /AUTORI/ nocase) AND (N != /AUTHORI/ nocase AND N != /AUTORI/ nocase)",
    ),
    "endswith list": ("|endswith", ["\\a", "\\b"], "N = /^a$|^b$/ nocase", None),
    "users": (
        "",
        ["A\\b", "C\\d"],
        '((D = "A" nocase AND N = "b" nocase) OR (D = "C" nocase AND N = "d" nocase))',
        '((D != "A" nocase) OR (N != "b" nocase)) AND ((D != "C" nocase) OR (N != "d" nocase))',
    ),
    "mixed list": (
        "",
        ["A\\b", "*c*", "d", "e*"],
        '(D = /c|^e/ nocase OR N = /c|^d$/ nocase OR (D = "A" nocase AND N = "b" nocase))',
        None,
    ),
    "contains all": (
        "|contains|all",
        ["SERVICE R", "SEAU"],
        "(D = /SERVICE R/ nocase OR N = /SERVICE R/ nocase) AND (D = /SEAU/ nocase OR N = /SEAU/ nocase)",
        "(D != /SERVICE R/ nocase AND N != /SERVICE R/ nocase) OR (D != /SEAU/ nocase AND N != /SEAU/ nocase)",
    ),
    "startswith and endswith all": (
        "|all",
        ["A*", "*\\b", "*b"],
        'D = /^A/ nocase AND N = "b" nocase AND N = /b$/ nocase',
        None,
    ),
    "neq": (
        "|neq",
        "A\\b",
        '((D != "A" nocase) OR (N != "b" nocase))',
        'D = "A" nocase AND N = "b" nocase',
    ),
    "contains neq": (
        "|contains|neq",
        ["a", "b"],
        "(D != /a/ nocase AND D != /b/ nocase) AND (N != /a/ nocase AND N != /b/ nocase)",
        None,
    ),
    "neq list": (
        "|neq",
        ["A\\b", "c"],
        'N != "c" nocase AND ((D != "A" nocase) OR (N != "b" nocase))',
        None,
    ),
}

# The shapes whose query under `not` has an OR outside parentheses.
BARE_OR_UNDER_NOT = {"domain and name", "cased", "contains all"}


def _user_query(query: str) -> str:
    """The query with {e} and the field names in place of D and N."""
    return re.sub(r"\b([DN])(?= !?=)", lambda match: "{e}" + {"D": DOMAIN, "N": NAME}[match[1]], query)


@FORMATS
@pytest.mark.parametrize("shape", USER_SHAPES)
def test_user_shapes(shape: str, output_format: str):
    modifiers, value, query, negated = USER_SHAPES[shape]
    bare_or = shape in BARE_OR_UNDER_NOT
    rule = _rule(PROCESS, {f"User{modifiers}": value})
    assert _convert(rule, output_format) == _expected(_user_query(query), output_format)
    if negated:
        rule = _rule(PROCESS, {f"User{modifiers}": value}, "not sel")
        assert _convert(rule, output_format) == _expected(_user_query(negated), output_format, bare_or)


@FORMATS
@pytest.mark.parametrize(
    ("condition", "query"),
    [
        ("1 of se*", '(D = "A" nocase AND N = "b" nocase) OR (D = /c/ nocase OR N = /c/ nocase)'),
        ("all of se*", 'D = "A" nocase AND N = "b" nocase AND (D = /c/ nocase OR N = /c/ nocase)'),
        (
            "sel and not second",
            'D = "A" nocase AND N = "b" nocase AND D != /c/ nocase AND N != /c/ nocase',
        ),
        (
            "not 1 of se*",
            '((D != "A" nocase) OR (N != "b" nocase)) AND D != /c/ nocase AND N != /c/ nocase',
        ),
    ],
)
def test_user_in_several_sections(condition: str, query: str, output_format: str):
    rule = _rule(PROCESS, {"User": "A\\b"}, condition, second={"User|contains": "c"})
    assert _convert(rule, output_format) == _expected(_user_query(query), output_format, condition == "1 of se*")


@FORMATS
def test_user_next_to_other_fields_and_in_a_list_of_maps(output_format: str):
    rule = _rule(PROCESS, [{"User|contains": "a", "Image": "i"}, {"User|endswith": "\\b"}])
    query = f'(((D = /a/ nocase OR N = /a/ nocase) AND {{e}}{STARTED} = "i" nocase) OR N = "b" nocase)'
    assert _convert(rule, output_format) == _expected(_user_query(query), output_format)


ONLY_TEXT = "only text, null and |exists can be split between them"


@FORMATS
@pytest.mark.parametrize(
    ("modifiers", "value", "shown", "reason"),
    [
        ("|re", "SYS.*", "a regular expression", ONLY_TEXT),
        ("", 500, "a value of type SigmaNumber", ONLY_TEXT),
        ("|gt", 500, "a value of type SigmaCompareExpression", ONLY_TEXT),
        ("", True, "a value of type SigmaBool", ONLY_TEXT),
        ("|cidr", "10.0.0.0/8", "a value of type SigmaCIDRExpression", ONLY_TEXT),
        ("|windash", "-a", "a value of type SigmaExpansion", ONLY_TEXT),
        ("|base64offset|contains", "abc", "a value of type SigmaExpansion", ONLY_TEXT),
        (
            "|expand",
            "%users%",
            "the value '%users%'",
            "a placeholder can't be split between them. Replace it in a pipeline that runs before this one",
        ),
        (
            "",
            "NT*SYSTEM",
            "the value 'NT*SYSTEM'",
            "a wildcard inside its text could stand for the backslash. Write the backslash in the value",
        ),
        (
            "|contains",
            "NT?SYS",
            "the value '*NT?SYS*'",
            "a wildcard inside its text could stand for the backslash. Write the backslash in the value",
        ),
        (
            "",
            "SYSTEM?",
            "the value 'SYSTEM?'",
            "a wildcard inside its text could stand for the backslash. Write the backslash in the value",
        ),
        (
            "",
            "a\\b\\c",
            "the value 'a\\\\b\\\\c'",
            "a value with more than one backslash can't be split between them",
        ),
        (
            "",
            "\\SYSTEM",
            "the value '\\\\SYSTEM'",
            "the value has nothing before its backslash. To search for the name alone, add |endswith",
        ),
        (
            "",
            "CORP\\",
            "the value 'CORP\\\\'",
            "the value has nothing after its backslash. To search for the domain alone, add |startswith",
        ),
        (
            "|endswith",
            "\\",
            "the value '*\\\\'",
            "the value has nothing after its backslash. To search for the domain alone, add |startswith",
        ),
    ],
)
def test_refused_user_values(modifiers: str, value: Any, shown: str, reason: str, output_format: str):
    message = f"User has {shown}, but {STORED}, and {reason}"
    assert _error(_rule(PROCESS, {f"User{modifiers}": value}), output_format) == message
    # One such value in a list refuses the rule, also under `not` and when the values before it are fine.
    rule = _rule(PROCESS, {"Image": "i"}, "sel and not other", other={f"User{modifiers}": [value, value]})
    assert _error(rule, output_format) == message


@FORMATS
@pytest.mark.parametrize(
    "selection",
    [{"User|fieldref": "ParentUser"}, {"ParentUser|fieldref": "User"}, {"User|fieldref": "User"}],
)
def test_user_is_not_compared_with_a_field(selection: dict[str, str], output_format: str):
    assert _error(_rule(PROCESS, selection), output_format) == NOT_COMPARED


@FORMATS
def test_other_sysmon_fields_can_be_compared(output_format: str):
    rule = _rule(PROCESS, {"OriginalFileName|fieldref": "Image", "Image|fieldref": "CurrentDirectory"})
    assert _convert(rule, output_format) == _expected(
        f'({{e}}{SYSMON_ORIGINAL} = {{e}}{STARTED} nocase AND {{e}}{SYSMON_ORIGINAL} != "") '
        f'AND ({{e}}{STARTED} = {{e}}{DIRECTORY} nocase AND {{e}}{STARTED} != "")',
        output_format,
    )


def test_a_rule_that_compares_two_users():
    """The detection of SigmaHQ's proc_creation_win_susp_cross_user_process_spawn.yml, shortened."""
    rule = _rule(
        PROCESS,
        {"User|fieldref": "ParentUser"},
        "not sel and not 1 of filter_*",
        filter_null={"User": None},
        filter_empty={"ParentUser": ["", "-"]},
    )
    # secops_udm alone keeps the fields whole, and can compare them.
    assert _convert(rule, pipeline=secops_udm_pipeline(prepend_metadata=False)) == (
        f'(target.user.userid != {NAME} nocase OR target.user.userid = "" OR {NAME} = "") '
        f'AND target.user.userid != "" AND ({NAME} != /^$/ nocase AND {NAME} != /^-$/ nocase)'
    )
    assert _error(rule) == NOT_COMPARED
    backend = SecOpsBackend(_both(), collect_errors=True)
    rules = SigmaCollection.from_dicts([rule, _rule(PROCESS, {"User": "a"})])
    assert backend.convert(rules) == [f'{NAME} = "a" nocase']
    assert [str(error) for _, error in backend.errors] == [NOT_COMPARED]


def test_an_error_names_the_rule_file(tmp_path: Any):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {product: windows, category: dns_query}\n"
        "detection:\n  sel: {QueryStatus: 0}\n  condition: sel\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_both()).convert(SigmaCollection.load_ruleset([file]))
    assert str(error.value) == f"{QUERY_STATUS} in {file}"


@pytest.mark.parametrize(
    ("item", "message"),
    [
        (
            "User: a\\b\\c",
            f"User has the value 'a\\\\b\\\\c', but {STORED}, and a value with more than one backslash can't "
            "be split between them",
        ),
        ("User|fieldref: ParentUser", NOT_COMPARED),
        ("QueryStatus: 0", QUERY_STATUS),
    ],
)
def test_an_error_in_a_filter_names_the_filters_file(tmp_path: Any, item: str, message: str):
    logsource = "logsource: {product: windows, category: process_creation}\n"
    (tmp_path / "rule.yml").write_text(
        f"title: Case\nname: case\n{logsource}detection:\n  sel: {{Image: i}}\n  condition: sel\n"
    )
    file = tmp_path / "the_filter.yml"
    file.write_text(
        f"title: The filter\n{logsource}filter:\n  rules: [case]\n  excluded:\n    {item}\n  condition: not excluded\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_both()).convert(SigmaCollection.load_ruleset([tmp_path]))
    assert str(error.value) == f"{message} in {file}"


@pytest.mark.parametrize(
    ("condition", "named_file"),
    [
        pytest.param("Image: i", "the_filter.yml", id="without EventID"),
        pytest.param("EventID: 1", "rule.yml", id="with EventID"),
    ],
)
def test_only_a_rule_with_an_event_id_is_parsed_before_the_filter_is_checked(
    tmp_path: Any, condition: str, named_file: str
):
    """Parsing a rule's condition gives every item, a filter's too, the location of the rule. So the step parses it only
    when it has to read `EventID`, and otherwise the error names the file with the mistake."""
    logsource = "logsource: {product: windows, service: sysmon}\n"
    (tmp_path / "rule.yml").write_text(
        f"title: Case\nname: case\n{logsource}event_types: [PROCESS_LAUNCH]\n"
        f"detection:\n  sel: {{{condition}}}\n  condition: sel\n"
    )
    (tmp_path / "the_filter.yml").write_text(
        f"title: The filter\n{logsource}filter:\n  rules: [case]\n"
        "  excluded:\n    User|re: x\n  condition: not excluded\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_both()).convert(SigmaCollection.load_ruleset([tmp_path]))
    assert str(error.value).startswith("User has a regular expression, but Google's parser for Sysmon stores")
    assert str(error.value).endswith(f" in {tmp_path / named_file}")


CLIPBOARD_USER = (
    "User can't be used in a condition: Google's parser for Sysmon doesn't store the user name of a clipboard event "
    f"(event ID 24), only its domain, in {DOMAIN}"
)


def test_the_user_of_a_clipboard_event_is_refused():
    assert _error(_rule(CLIPBOARD, {"User": "a"})) == CLIPBOARD_USER
    rule = _rule(SYSMON, {"EventID": 24, "User": None})
    assert _error(rule, pipeline=secops_udm_pipeline()) == CLIPBOARD_USER
    # Such a rule may list it, and the other events have a user.
    listed = _rule(CLIPBOARD, {"Image": "i"})
    listed["fields"] = ["User"]
    assert _convert(listed, "yara_l") == _convert(listed, "yara_l", secops_udm_pipeline(prepend_metadata=False))
    assert _convert(_rule(SYSMON, {"EventID": [1, 24], "User": "a"})) == (
        f'metadata.product_event_type = /^1$|^24$/ nocase AND {NAME} = "a" nocase'
    )


DOCS_PAGE = Path(__file__).parent.parent / "docs" / "sysmon.md"


def test_the_examples_on_the_docs_page():
    """Every row of the table under "How `User` is split" is what the converter writes."""
    section = DOCS_PAGE.read_text(encoding="utf-8").split("## How `User` is split")[1].split("\n## ")[0]
    rows = [re.findall(r"`([^`]+)`", line) for line in section.splitlines() if line.startswith("| `")]
    assert len(rows) == section.count("\n| `") > 5
    for item, query in rows:
        [(field, value)] = yaml.safe_load(item.replace("\\|", "|")).items()
        assert _convert(_rule(PROCESS, {field: value})) == query
    [negated] = re.findall(r"`not` with the first row is\n  `([^`]+)`", section)
    assert _convert(_rule(PROCESS, {"User": "NT AUTHORITY\\SYSTEM"}, "not sel")) == negated


def test_secops_udm_first_in_python_is_too_late():
    """Adding the pipelines with + keeps their order, unlike a resolver, which sorts them by priority."""
    pipeline = secops_udm_pipeline(prepend_metadata=False) + secops_sysmon_pipeline()
    assert _convert(_rule(PROCESS, {"ParentUser": "a"}), pipeline=pipeline) == f'{NAME} = "a" nocase'


# --- Placeholders ---------------------------------------------------------------------------------------------------


def test_a_placeholder_replaced_in_time_is_split():
    values = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation())], vars={"users": ["A\\b", "c"]}, priority=5
    )
    rule = _rule(PROCESS, {"User|expand": "%users%"})
    query = _user_query('(N = "c" nocase OR (D = "A" nocase AND N = "b" nocase))')
    assert _convert(rule, pipeline=values + _both()) == _expected(query, "default")
    assert _error(rule, pipeline=_both() + values) == (
        f"User has the value '%users%', but {STORED}, and a placeholder can't be split between them. Replace it in a "
        "pipeline that runs before this one"
    )


def test_a_lookup_on_user_is_refused():
    lookup = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    rule = _rule(PROCESS, {"User|expand": "%users%"})
    message = f"User has a value of type SigmaQueryExpression, but {STORED}, and {ONLY_TEXT}"
    assert _error(rule, pipeline=lookup + _both()) == message


# --- fields and correlation rules -----------------------------------------------------------------------------------


def test_the_fields_of_a_rule():
    rule = _rule(PROCESS, {"CommandLine": "c"})
    rule["fields"] = ["User", "ParentUser", "CurrentDirectory", "OriginalFileName", "Image"]
    names = [NAME, PARENT_USER, DIRECTORY, SYSMON_ORIGINAL, STARTED]
    outcome = "".join(
        f"    $field_{variable} = array_distinct($event1.{name})\n"
        for name, variable in zip(
            names,
            [
                "principal_user_userid",
                "additional_fields_parentuser_",
                "additional_fields_current_directory_",
                "src_file_full_path",
                "target_process_file_full_path",
            ],
            strict=True,
        )
    )
    query = '$event1.target.process.command_line = "c" nocase'
    assert _convert(rule, "yara_l") == _listing(names, query, outcome)


def test_query_status_in_the_fields_of_a_rule():
    rule = _rule(DNS, {"QueryName": "q"})
    rule["fields"] = ["QueryStatus"]
    assert _convert(rule, "yara_l") == _listing(
        ["security_result.summary"],
        'any $event1.network.dns.questions.name = "q" nocase',
        "    $field_security_result_summary = array_distinct($event1.security_result.summary)\n",
    )


BASE = """
title: Base
name: base
logsource: {{{logsource}, product: windows}}
detection:
  sel: {{User|endswith: '\\SYSTEM'}}
  condition: sel
"""


@pytest.mark.parametrize(
    ("logsource", "both", "types"),
    [
        ("category: process_creation", True, '$event1.metadata.event_type = "PROCESS_LAUNCH"'),
        ("category: process_creation, service: sysmon", False, '$event1.metadata.event_type = "PROCESS_LAUNCH"'),
    ],
)
def test_a_correlation_rule_grouped_by_user(logsource: str, both: bool, types: str):
    pipeline = _both(prepend_metadata=True) if both else secops_udm_pipeline()
    rules = collection(BASE.format(logsource=logsource), correlation(rules="[base]", group_by="[User]"))
    assert CheckedBackend(pipeline).convert(rules, "yara_l") == [
        expected_rule(
            [types, f'$event1.{NAME} = "SYSTEM" nocase', f"$group_user = $event1.{NAME}"],
            "#event1 >= 10",
            match="$group_user over 5m",
        )
    ]


def test_a_correlation_rule_counting_directories():
    rules = collection(
        BASE.format(logsource="category: process_creation"),
        correlation("value_count", "[base]", group_by="[ParentUser]", condition="{field: CurrentDirectory, gte: 2}"),
    )
    assert CheckedBackend(_both()).convert(rules, "yara_l") == [
        expected_rule(
            [
                f'$event1.{NAME} = "SYSTEM" nocase',
                f'$event1.{DIRECTORY} != ""',
                f"$group_parentuser = $event1.{PARENT_USER}",
            ],
            "$event1 and $value_count >= 2",
            match="$group_parentuser over 5m",
            outcome=[f"$value_count = count_distinct($event1.{DIRECTORY})"],
        )
    ]


# --- Saved rules ----------------------------------------------------------------------------------------------------

SAVED: dict[str, tuple[dict[str, Any], Any]] = {
    "domain and name": ({"User": "A\\b"}, [{DOMAIN: "A", NAME: "b"}]),
    "contains": ({"User|contains": ["a", "c\\"]}, [{DOMAIN: ["*a*", "*c"]}, {NAME: "*a*"}]),
    "users": ({"User": ["A\\b", "C\\d*"]}, [{DOMAIN: "A", NAME: "b"}, {DOMAIN: "C", NAME: "d*"}]),
    "lists and a user": (
        {"User": ["A\\b", "*c*", "d"]},
        [{DOMAIN: "*c*"}, {NAME: ["*c*", "d"]}, {DOMAIN: "A", NAME: "b"}],
    ),
    "one field": ({"User|endswith": "\\a?\\*", "Image": "i"}, {NAME: "a?\\*", STARTED: "i"}),
    "one field, unchanged": ({"User|endswith": "a", "Image": "i"}, {f"{NAME}|endswith": "a", STARTED: "i"}),
    "all": ({"User|all": ["*\\*b", "*b*\\c*"]}, [{DOMAIN: "*b*", f"{NAME}|all": ["*\\*b", "c*"]}]),
    "cased neq": (
        {"User|cased|contains|neq": "a"},
        [{f"{DOMAIN}|cased|neq": "*a*", f"{NAME}|cased|neq": "*a*"}],
    ),
    "null": ({"User": None}, {NAME: None}),
    "exists": ({"User|exists": False}, {f"{NAME}|exists": False}),
    "a user is set": ({"User|contains": "\\"}, {DOMAIN: "*"}),
    "renamed": (
        {"Initiated": [True, "false"], "CurrentDirectory|contains": "c", "OriginalFileName": "o"},
        {INITIATED: ["true", "false"], f"{DIRECTORY}|contains": "c", SYSMON_ORIGINAL: "o"},
    ),
}


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("case", SAVED)
def test_a_saved_rule_converts_to_the_same_query(case: str, condition: str):
    selection, saved = SAVED[case]
    rule = _rule(PROCESS, selection, condition)
    expected = {name: _convert(rule, name, _both(prepend_metadata=True)) for name in ("default", "yara_l")}
    rules = SigmaCollection.from_dicts([rule])
    assert SecOpsBackend(_both(prepend_metadata=True)).convert(rules) == [expected["default"]]
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    saved_rule = converted.to_dict()
    assert saved_rule["detection"] == {"sel": saved, "condition": condition}
    for output_format, query in expected.items():
        assert _convert(saved_rule, output_format, _both(prepend_metadata=True)) == query
        assert _convert(saved_rule, output_format, secops_udm_pipeline()) == query
    # The same rule object converted again.
    assert SecOpsBackend(_both(prepend_metadata=True)).convert(rules, "yara_l") == [expected["yara_l"]]


@pytest.mark.parametrize(
    "selection",
    [
        {"User": "A\\b", "Image": "i"},
        {"User|contains": "a", "Image": "i"},
        {"User|contains|all": ["a", "b"]},
        # The hash step has the same limit.
        {"Hashes": ["MD5=aa", "IMPHASH=bb"], "Image": "i"},
    ],
)
def test_a_split_condition_that_pysigma_cannot_save(selection: dict[str, Any]):
    rules = SigmaCollection.from_dicts([_rule(PROCESS, selection)])
    SecOpsBackend(_both()).convert(rules)
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    with pytest.raises(SigmaValueError, match="Can't convert detection into plain value"):
        converted.to_dict()


# --- User compared with the rule on random users --------------------------------------------------------------------


def _event(user: str) -> Event:
    """The user as Sysmon writes it, and the two fields Google's parser fills from it. Without a backslash there is no
    domain."""
    domain, _, name = user.rpartition("\\")
    return {"User": user, DOMAIN: domain, NAME: name}


def _matches(rule: dict[str, Any], user: str, output_format: str) -> tuple[bool, bool]:
    """Whether the rule matches the user by the Sigma specification, and whether the query finds the event."""
    query = _convert(rule, output_format)
    if output_format == "yara_l":
        query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
    [parsed] = SigmaCollection.from_dicts([rule]).rules
    assert isinstance(parsed, SigmaRule)
    event = _event(user)
    return sigma_matches(parsed.detection.parsed_condition[0].parsed, event), compile_query(query)(event)


NAMES = ["a", "ab", "A", "ba", "a b", "b$", "a*b", "a?", "b.c"]


def _random_user(rng: random.Random) -> str:
    return "\\".join(rng.choice(NAMES) for _ in range(rng.choice([1, 2, 2, 2])))


def _random_value(rng: random.Random, escaped: list[str]) -> tuple[str, bool]:
    """A value that the step can split, and whether its meaning depends on every user having a domain."""

    def side() -> str:
        text = rng.choice(escaped)
        return rng.choice([text, text, "*", text + "*", "*" + text, text[:1] + "*" + text[-1:], "?" + text])

    kind = rng.choice(["both", "both", "both", "contains", "endswith", "startswith", "star"])
    if kind == "both":
        domain = side()
        # Two backslashes, because one in front of a wildcard would make it a plain character.
        return f"{domain}\\\\{side()}", domain == "*"
    text = rng.choice(escaped)
    if kind == "star":
        return rng.choice(["*", ""]), False
    return {"contains": f"*{text}*", "endswith": f"*{text}", "startswith": f"{text}*"}[kind], kind == "startswith"


def _random_condition(rng: random.Random, names: list[str], depth: int) -> str:
    kind = rng.choice(["name", "not", "and", "or"]) if depth else "name"
    if kind == "name":
        return rng.choice([*names, "1 of se*", "all of se*"])
    if kind == "not":
        return f"not ({_random_condition(rng, names, depth - 1)})"
    first, second = (_random_condition(rng, names, depth - 1) for _ in range(2))
    return f"({first}) {kind} ({second})"


def _random_rule(rng: random.Random) -> tuple[dict[str, Any], bool]:
    escaped = [name.replace("*", "\\*").replace("?", "\\?") for name in NAMES]
    needs_domain = False
    sections: dict[str, Any] = {}
    for section in ("sel", "second", "se3")[: rng.randint(1, 3)]:
        values: list[str | None] = []
        for _ in range(rng.randint(1, 4)):
            value, needs = _random_value(rng, escaped)
            values.append(value)
            needs_domain = needs_domain or needs
        modifiers = "".join(modifier for modifier in ("|cased", "|all", "|neq") if rng.random() < 0.3)
        if "cased" not in modifiers and rng.random() < 0.2:
            values.append(None)
        sections[section] = {f"User{modifiers}": values}
    condition = _random_condition(rng, list(sections), 3)
    selection = sections.pop("sel")
    return _rule(PROCESS, selection, condition, **sections), needs_domain


@FORMATS
def test_random_rules_on_random_users(output_format: str):
    """The query finds a user exactly when the rule matches the whole DOMAIN\\name, also under `not`.

    The rules leave out text without a wildcard or backslash. A user without a domain is left out for a rule with
    `text*` or `*\\name`. What happens in those cases is in test_where_the_query_differs_from_the_rule.
    """
    rng = random.Random(109)
    seen: Counter[tuple[bool, bool]] = Counter()
    for _ in range(600):
        rule, needs_domain = _random_rule(rng)
        for user in {_random_user(rng) for _ in range(12)} | {""}:
            if user and "\\" not in user and needs_domain:
                continue
            expected, found = _matches(rule, user, output_format)
            assert found is expected, (rule["detection"], user, _convert(rule, output_format))
            seen[expected, "\\" in user] += 1
    # Every kind of case came up often.
    assert len(seen) == 4 and min(seen.values()) > 200, seen


@FORMATS
@pytest.mark.parametrize(
    ("selection", "user", "rule_matches"),
    [
        # Text alone is read as the name, and no DOMAIN\name equals it.
        ({"User": "SYSTEM"}, "NT AUTHORITY\\SYSTEM", False),
        # A user without a domain has no backslash. The query can't see that, because it leaves the domain out.
        ({"User|endswith": "\\SYSTEM"}, "SYSTEM", False),
        # Its start is in the name, and the query looks for the start in the domain.
        ({"User|startswith": "SYS"}, "SYSTEM", True),
    ],
)
def test_where_the_query_differs_from_the_rule(
    selection: dict[str, str], user: str, rule_matches: bool, output_format: str
):
    assert _matches(_rule(PROCESS, selection), user, output_format) == (rule_matches, not rule_matches)
    assert _matches(_rule(PROCESS, selection, "not sel"), user, output_format) == (not rule_matches, rule_matches)
