"""The other fields of Sysmon's events, and the prefix of the process GUIDs (#236).

The rows and the lists of events are written out here from Google's WINDOWS_SYSMON page
(https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) and not read from the code.
"""

import random
from collections import Counter
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_sysmon_pipeline, secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    QueryExpressionPlaceholderTransformation,
    ValueListPlaceholderTransformation,
)
from sigma.rule import SigmaRule
from tests.query_oracle import Event, compile_query, sigma_matches

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

SYSMON = {"service": "sysmon", "product": "windows"}
PRINCIPAL_GUID = "principal.process.product_specific_process_id"
TARGET_GUID = "target.process.product_specific_process_id"


def _label(name: str) -> str:
    return f'target.resource.attribute.labels["{name}"]'


def _extra(name: str) -> str:
    return f'additional.fields["{name}"]'


# The field, the events the page's row is about (one of them, when it is about several) and the UDM field.
ROWS: list[tuple[str, int, str]] = [
    ("RuleName", 1, "security_result.rule_name"),
    ("RuleName", 29, "security_result.rule_name"),
    ("SourceUser", 8, "principal.user.userid"),
    ("SourceUser", 10, "principal.user.userid"),
    ("TargetUser", 8, "target.user.userid"),
    ("TargetUser", 10, "target.user.userid"),
    ("LogonId", 1, "principal.network.session_id"),
    ("LogonGuid", 1, _extra("LogonGuid")),
    ("TerminalSessionId", 1, _extra("TerminalSessionId")),
    ("SourcePortName", 3, _extra("SourcePortName")),
    ("DestinationPortName", 3, _extra("DestinationPortName")),
    ("SourceIsIpv6", 3, _extra("SourceIsIpv6")),
    ("DestinationIsIpv6", 3, _extra("DestinationIsIpv6")),
    ("SchemaVersion", 4, _extra("SchemaVersion")),
    ("NewThreadId", 8, _extra("NewThreadId")),
    *(("ProcessGuid", event, PRINCIPAL_GUID) for event in (2, 3, 5, 7, 9, 11, 12, 13, 14, 15, 22, 23, 26)),
    *(("ProcessGuid", event, TARGET_GUID) for event in (1, 17, 18, 24, 25)),
    ("ParentProcessGuid", 1, PRINCIPAL_GUID),
    ("SourceProcessGuid", 8, PRINCIPAL_GUID),
    ("SourceProcessGUID", 10, PRINCIPAL_GUID),
    ("TargetProcessGuid", 8, TARGET_GUID),
    ("TargetProcessGUID", 10, TARGET_GUID),
    ("SourceProcessId", 8, "principal.process.pid"),
    ("TargetProcessId", 8, "target.process.pid"),
    ("TargetProcessId", 10, "target.process.pid"),
    ("ProcessId", 7, "principal.process.pid"),
    ("ProcessId", 24, "principal.process.pid"),
    ("ProcessId", 25, "principal.process.pid"),
    ("ProcessId", 1, "target.process.pid"),
    ("TargetFilename", 2, "target.file.full_path"),
    ("TargetFilename", 26, "target.file.full_path"),
    ("CreationUtcTime", 2, _label("CreationUtcTime")),
    ("CreationUtcTime", 15, _label("CreationUtcTime")),
    ("CreationUtcTime", 11, "target.resource.name"),
    ("PreviousCreationUtcTime", 2, _label("PreviousCreationUtcTime")),
    ("Archived", 23, _label("Archived")),
    ("Archived", 24, _label("Archived")),
    ("IsExecutable", 23, _label("IsExecutable")),
    ("IsExecutable", 26, _label("IsExecutable")),
    ("State", 4, "target.resource.name"),
    ("Device", 9, "target.file.full_path"),
    ("EventNamespace", 19, "target.file.full_path"),
    ("Name", 19, "target.application"),
    ("Name", 20, _label("Name")),
    ("Query", 19, "target.resource.name"),
    ("Type", 20, _label("Type")),
    ("Type", 25, _extra("Type")),
    ("Destination", 20, "target.resource.name"),
    ("Consumer", 21, _label("Consumer")),
    ("Filter", 21, "target.resource.name"),
    ("Operation", 19, _label("Operation")),
    ("Operation", 21, _label("Operation")),
    ("ID", 255, "security_result.summary"),
    ("Description", 255, "security_result.description"),
]
# These can hold several values, so YARA-L looks at them with `any`.
REPEATED = ("security_result.",)


def _rule(selection: Any, logsource: dict[str, str] = SYSMON, condition: str = "sel") -> dict[str, Any]:
    return {"title": "Case", "logsource": logsource, "detection": {"sel": selection, "condition": condition}}


def _both() -> Any:
    return secops_sysmon_pipeline() + secops_udm_pipeline(prepend_metadata=False)


def _convert(rule: dict[str, Any], output_format: str = "default", pipeline: Any = None) -> str:
    [query] = SecOpsBackend(pipeline or _both()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return query


def _yara_l(line: str) -> str:
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {line}\n\n  condition:\n    $event1\n}}'
    )


@FORMATS
@pytest.mark.parametrize(("field", "event", "udm"), ROWS, ids=[f"{field}-{event}" for field, event, _ in ROWS])
def test_each_row(field: str, event: int, udm: str, output_format: str) -> None:
    value = "4" if field.endswith("ProcessId") else "a"
    text = f"SYSMON:{value}" if field.endswith(("Guid", "GUID")) and field != "LogonGuid" else value
    query = _convert(_rule({"EventID": event, field: value}), output_format)
    event_line = f'metadata.product_event_type = "{event}" nocase'
    if output_format == "default":
        assert query == f'{event_line} AND {udm} = "{text}" nocase'
    else:
        word = "any " if udm.startswith(REPEATED) else ""
        assert query == _yara_l(f'$event1.{event_line} AND {word}$event1.{udm} = "{text}" nocase')


@pytest.mark.parametrize("field", ["SourceIsIpv6", "DestinationIsIpv6"])
def test_a_boolean_becomes_text(field: str) -> None:
    query = _convert(_rule({field: True}))
    assert query == f'{_extra(field)} = "true" nocase'


@pytest.mark.parametrize("field", ["Archived", "IsExecutable"])
def test_a_boolean_on_a_label_becomes_text(field: str) -> None:
    query = _convert(_rule({"EventID": 23, field: False}))
    assert query == f'metadata.product_event_type = "23" nocase AND {_label(field)} = "false" nocase'


@FORMATS
def test_hash_is_read_like_hashes(output_format: str) -> None:
    rule = _rule({"Hash|startswith": "SHA1=ab"}, {"category": "create_stream_hash", "product": "windows"})
    assert _convert(rule, output_format) == _convert(
        _rule({"Hashes|startswith": "SHA1=ab"}, {"category": "create_stream_hash", "product": "windows"}), output_format
    )
    if output_format == "default":
        assert _convert(rule) == "hash = /^ab/ nocase"


def test_hash_outside_the_events_of_the_page_is_refused() -> None:
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({"EventID": 27, "Hash": "SHA1=ab"}))
    assert error.value.field == "Hash"


# --- Refusals -------------------------------------------------------------------------------------------------------

SPANNING_GUID = (
    "ProcessGuid can't be used in a condition: Google's parser for Sysmon stores it in "
    f"{PRINCIPAL_GUID} for EventIDs 2, 3, 5, 7, 9, 11 to 15, 22, 23 and 26, and in {TARGET_GUID} for EventIDs 1, 17, "
    "18, 24 and 25, and this rule isn't limited to the events of one of these two lists"
)


@pytest.mark.parametrize(
    "selection",
    [{"ProcessGuid": "a"}, {"EventID": [1, 3], "ProcessGuid": "a"}, {"EventID": 27, "ProcessGuid|contains": "a"}],
)
def test_a_process_guid_of_events_that_store_it_in_two_places(selection: dict[str, Any]) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(_rule(selection))
    assert str(error.value) == SPANNING_GUID


@pytest.mark.parametrize(
    ("selection", "message"),
    [
        (
            {"EventID": 10, "SourceProcessGuid": "a"},
            "SourceProcessGuid can't be used in a condition: Google's parser for Sysmon stores it in "
            f"{PRINCIPAL_GUID} for EventID 8 only, and this rule isn't limited to that event. Sysmon writes "
            "SourceProcessGuid in EventID 8 and SourceProcessGUID in EventID 10",
        ),
        (
            {"EventID": 3, "ParentProcessGuid": "a"},
            "ParentProcessGuid can't be used in a condition: Google's parser for Sysmon stores it in "
            f"{PRINCIPAL_GUID} for EventID 1 only, and this rule isn't limited to that event",
        ),
    ],
)
def test_a_guid_of_another_event(selection: dict[str, Any], message: str) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(_rule(selection))
    assert str(error.value) == message


@FORMATS
@pytest.mark.parametrize(
    "selection",
    [
        {"RuleName": None},
        {"RuleName": ""},
        {"RuleName|exists": False},
        {"RuleName|contains": ""},
        {"RuleName": "*"},
        {"RuleName": ["a", None]},
        {"RuleName|neq": None},
    ],
)
def test_whether_a_rule_name_is_set(selection: dict[str, Any], output_format: str) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(_rule(selection), output_format)
    assert str(error.value) == (
        "RuleName can't be asked whether it is set: Google's parser for Sysmon also writes EventID: and the number in "
        "security_result.rule_name"
    )


def test_whether_the_id_of_an_error_is_set() -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(_rule({"EventID": 255, "ID|exists": True}))
    assert str(error.value) == (
        "ID can't be asked whether it is set: Google's parser for Sysmon also fills security_result.summary from the "
        "Category field"
    )


@pytest.mark.parametrize(
    ("first", "second"), [("ProcessGuid", "LogonGuid"), ("LogonGuid", "ProcessGuid"), ("ProcessGuid", "Image")]
)
def test_a_guid_is_compared_only_with_a_guid(first: str, second: str) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(_rule({"EventID": 1, f"{first}|fieldref": second}))
    assert str(error.value) == (
        "ProcessGuid can only be compared with another process GUID: Google's parser for Sysmon stores it with SYSMON: "
        "in front"
    )


@FORMATS
@pytest.mark.parametrize("other", ["ParentProcessGuid", PRINCIPAL_GUID])
def test_two_guids_can_be_compared(other: str, output_format: str) -> None:
    query = _convert(_rule({"EventID": 1, "ProcessGuid|fieldref": other}), output_format)
    body = f'{{e}}{TARGET_GUID} = {{e}}{PRINCIPAL_GUID} nocase AND {{e}}{TARGET_GUID} != ""'
    event = '{e}metadata.product_event_type = "1" nocase AND '
    if output_format == "default":
        assert query == event.replace("{e}", "") + f"({body.replace('{e}', '')})"
    else:
        assert query == _yara_l(f"{event}({body})".replace("{e}", "$event1."))


@pytest.mark.parametrize(
    "field", ["ClientInfo", "Configuration", "ConfigurationFileHash", "Contents", "Session", "SourceThreadId"]
)
def test_a_field_the_page_does_not_place(field: str) -> None:
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({field: "a"}))
    assert error.value.reason is not None and "Google's" in error.value.reason
    assert f"or map {field} to it" in error.value.reason


def test_secops_udm_alone_says_that_secops_sysmon_maps_a_guid() -> None:
    rule = _rule({"ProcessGuid": "a"}, {"category": "file_event", "product": "windows"})
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(rule, pipeline=secops_udm_pipeline(prepend_metadata=False))
    assert str(error.value) == (
        "Field 'ProcessGuid' isn't a UDM field, and the secops_udm pipeline didn't map it to one: "
        "secops_udm maps it to no field in this rule, and Google's parser for Sysmon stores it in "
        f"{PRINCIPAL_GUID} or {TARGET_GUID} "
        "for Sysmon's events 1 to 3, 5, 7, 9, 11 to 15, 17, 18 and 22 to 26. If Sysmon for Windows recorded the "
        "events, add the secops_sysmon pipeline (-p secops_sysmon), which maps it in rules about those events. "
        "Otherwise write the UDM field your parser fills in the rule, or map ProcessGuid to it in a processing "
        "pipeline of your own that runs before secops_udm"
    )


def test_a_rule_that_names_no_sysmon_keeps_the_plain_message() -> None:
    rule = _rule({"RuleName": "a"}, {"service": "system", "product": "windows"})
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(rule, pipeline=secops_udm_pipeline(prepend_metadata=False))
    assert str(error.value) == "Field 'RuleName' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


def test_secops_udm_maps_them_in_a_rule_that_names_sysmon() -> None:
    rule = _rule({"EventID": 3, "ProcessGuid": "a", "SourcePortName": "b"})
    assert _convert(rule, pipeline=secops_udm_pipeline(prepend_metadata=False)) == (
        f'metadata.product_event_type = "3" nocase AND {PRINCIPAL_GUID} = "SYSMON:a" nocase AND '
        f'{_extra("SourcePortName")} = "b" nocase'
    )


def test_a_security_rule_keeps_its_logon_guid() -> None:
    rule = _rule({"EventID": 4624, "LogonGuid": "a"}, {"service": "security", "product": "windows"})
    assert _convert(rule) == (
        'metadata.product_event_type = "4624" nocase AND principal.user.product_object_id = "a" nocase'
    )


# --- The prefix of a process GUID -----------------------------------------------------------------------------------

PROCESS = {"category": "process_creation", "product": "windows"}

# The modifier, the value and the whole query, with {f} for the field.
SHAPES: dict[str, tuple[str, Any, str]] = {
    "exact": ("", "{Ab-1}", '{f} = "SYSMON:{Ab-1}" nocase'),
    "startswith": ("|startswith", "{Ab", r"{f} = /^SYSMON:\{Ab/ nocase"),
    "endswith": ("|endswith", "1}", r"{f} = /1\}$/ nocase"),
    "contains": ("|contains", "Ab", "{f} = /Ab/ nocase"),
    "prefixed": ("", "SYSMON:{a}", '{f} = "SYSMON:{a}" nocase'),
    "prefixed in lower case": ("", "sysmon:{a}", '{f} = "sysmon:{a}" nocase'),
    "cased": ("|cased", "{Ab}", '{f} = "SYSMON:{Ab}"'),
    "wildcards": ("", "{a*b}", r"{f} = /^SYSMON:\{a.*b\}$/ nocase"),
    "one character": ("", "?ab}", r"{f} = /^SYSMON:.ab\}$/ nocase"),
    "regular expression": ("|re", "a.*b", "{f} = /a.*b/"),
    "null": ("", None, '{f} = ""'),
    "exists": ("|exists", True, '{f} != ""'),
    "star": ("", "*", '{f} != ""'),
    "empty": ("", "", '{f} = "" nocase'),
    "number": ("", 5, '{f} = "5" nocase'),
    "windash": ("|windash", "{a-b}", '{f} = "SYSMON:{a-b}" nocase'),
    "base64": ("|base64", "abc", '{f} = "YWJj" nocase'),
    "list": ("", ["{a}", "*b", "c*"], r"{f} = /^SYSMON:\{a\}$|b$|^SYSMON:c/ nocase"),
    "all": ("|contains|all", ["a", "b"], "{f} = /a/ nocase AND {f} = /b/ nocase"),
    "neq": (
        "|neq",
        ["{a}", "{b}"],
        r"({f} != /^SYSMON:\{a\}$/ nocase AND {f} != /^SYSMON:\{b\}$/ nocase)",
    ),
    "startswith neq": ("|startswith|neq", "{a", r"{f} != /^SYSMON:\{a/ nocase"),
}


@pytest.mark.parametrize("shape", SHAPES)
def test_each_guid_shape(shape: str) -> None:
    modifier, value, query = SHAPES[shape]
    rule = _rule({f"ProcessGuid{modifier}": value}, PROCESS)
    assert _convert(rule) == query.replace("{f}", TARGET_GUID)


@pytest.mark.parametrize("shape", [shape for shape in SHAPES if shape not in ("list", "neq")])
def test_a_saved_rule_has_the_prefix(shape: str) -> None:
    modifier, value, query = SHAPES[shape]
    rules = SigmaCollection.from_dicts([_rule({f"ProcessGuid{modifier}": value}, PROCESS)])
    expected = [query.replace("{f}", TARGET_GUID)]
    assert SecOpsBackend(_both()).convert(rules) == expected
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    saved = converted.to_dict()
    for pipeline in (_both(), secops_udm_pipeline(prepend_metadata=False)):
        assert [_convert(saved, pipeline=pipeline)] == expected
    # The same rule object again, with both steps.
    assert SecOpsBackend(_both()).convert(rules) == expected


@pytest.mark.parametrize("modifier", ["|startswith", "|neq", "|contains|all"])
def test_a_saved_list_has_the_prefix(modifier: str) -> None:
    rules = SigmaCollection.from_dicts([_rule({f"ProcessGuid{modifier}": ["{a", "{b"]}, PROCESS)])
    [query] = SecOpsBackend(_both()).convert(rules)
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    assert _convert(converted.to_dict()) == query


def test_a_udm_field_in_the_rule_gets_no_prefix() -> None:
    assert _convert(_rule({TARGET_GUID: "{a}"}, PROCESS)) == f'{TARGET_GUID} = "{{a}}" nocase'


def test_the_logon_guid_gets_no_prefix() -> None:
    assert _convert(_rule({"LogonGuid": "{a}"}, PROCESS)) == f'{_extra("LogonGuid")} = "{{a}}" nocase'


def test_a_placeholder_at_the_start_of_a_value_gets_no_prefix() -> None:
    """A data table gives the whole value, so it has to hold the prefix itself."""
    lookup = ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))]
    )
    rule = _rule({"ProcessGuid|expand": "%guids%"}, PROCESS)
    assert _convert(rule, pipeline=_both() + lookup) == f"{TARGET_GUID} in %guids"


def test_the_values_of_a_placeholder_replaced_first_get_the_prefix() -> None:
    replace = ProcessingPipeline(
        [ProcessingItem(ValueListPlaceholderTransformation())], vars={"guids": ["{a}", "SYSMON:{b}"]}
    )
    rule = _rule({"ProcessGuid|expand": "%guids%"}, PROCESS)
    assert _convert(rule, pipeline=replace + _both()) == (
        rf"{TARGET_GUID} = /^SYSMON:\{{a\}}$|^SYSMON:\{{b\}}$/ nocase"
    )


# --- GUID conditions compared with the rule on random events --------------------------------------------------------

GUIDS = ["", "{1a}", "{1A}", "{b2}", "{1a-b2}", "{2-1a}"]
VALUES = ["{1a}", "{1a", "1a}", "1a", "{", "}", "b2", "{1A-b2}", "{*}", "{?a}", "1*2", ""]
MODIFIERS = ["", "|startswith", "|endswith", "|contains"]


def _random_item(rng: random.Random) -> dict[str, Any]:
    modifier = rng.choice(MODIFIERS)
    cased = "|cased" if rng.random() < 0.3 else ""
    values: list[str] = [rng.choice(VALUES) for _ in range(rng.choice([1, 1, 2, 3]))]
    if modifier:
        values = [value or "{" for value in values]
    every = "|all" if len(values) > 1 and rng.random() < 0.3 else ""
    negated = "|neq" if rng.random() < 0.25 else ""
    return {f"ProcessGuid{modifier}{cased}{every}{negated}": values}


def _random_condition(rng: random.Random, depth: int) -> str:
    kind = rng.choice(["name", "not", "and", "or"]) if depth else "name"
    if kind == "name":
        return rng.choice(["sel", "second"])
    if kind == "not":
        return f"not ({_random_condition(rng, depth - 1)})"
    first, second = (_random_condition(rng, depth - 1) for _ in range(2))
    return f"({first}) {kind} ({second})"


@FORMATS
def test_random_guid_conditions_on_random_events(output_format: str) -> None:
    """The query on the stored GUID, with SYSMON: in front, finds an event exactly when the rule matches the GUID."""
    rng = random.Random(236)
    events: list[Event] = [{"ProcessGuid": guid, TARGET_GUID: f"SYSMON:{guid}" if guid else ""} for guid in GUIDS]
    seen: Counter[bool] = Counter()
    for _ in range(500):
        detection = {"sel": _random_item(rng), "second": _random_item(rng), "condition": _random_condition(rng, 3)}
        rule = {"title": "Case", "logsource": PROCESS, "detection": detection}
        query = _convert(rule, output_format)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        [parsed] = SigmaCollection.from_dicts([rule]).rules
        assert isinstance(parsed, SigmaRule)
        matches = compile_query(query)
        for event in events:
            expected = sigma_matches(parsed.detection.parsed_condition[0].parsed, event)
            assert matches(event) is expected, (detection, event, query)
            seen[expected] += 1
    assert min(seen[True], seen[False]) > 500, seen
