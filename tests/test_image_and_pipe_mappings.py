"""The image load, thread, pipe and file description fields (#108).

The expected UDM fields and messages are written out here from Google's parser pages
(https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/, windows-sysmon and microsoft-defender-endpoint)
and not read from the code.
"""

import copy
import re
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_sysmon_pipeline, secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

STARTED = "target.process.file.full_path"
ACTING = "principal.process.file.full_path"
SOFTWARE = "target.asset.software"
EXIF = "target.process.file.exif_info"
SIGNED = 'target.resource.attribute.labels["Signed"]'

IMAGE_LOAD = {"category": "image_load", "product": "windows"}
DRIVER_LOAD = {"category": "driver_load", "product": "windows"}
ACCESS = {"category": "process_access", "product": "windows"}
THREAD = {"category": "create_remote_thread", "product": "windows"}
PROCESS = {"category": "process_creation", "product": "windows"}
PIPE = {"category": "pipe_created", "product": "windows"}
SYSMON = {"service": "sysmon", "product": "windows"}


def _rule(logsource: dict[str, str], selection: Any, condition: str = "sel", **extra: Any) -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": logsource,
        "detection": {"sel": selection, "condition": condition, **extra},
    }


def _udm(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_udm_pipeline(prepend_metadata=prepend_metadata)


def _both(prepend_metadata: bool = False) -> ProcessingPipeline:
    return secops_sysmon_pipeline() + secops_udm_pipeline(prepend_metadata=prepend_metadata)


def _convert(rule: Any, output_format: str = "default", pipeline: ProcessingPipeline | None = None) -> str:
    [converted] = SecOpsBackend(pipeline or _udm()).convert(SigmaCollection.from_dicts([rule]), output_format)
    return converted


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query written with {e} in front of each field, and `any ` where only YARA-L has it."""
    if output_format == "default":
        return re.sub(r"\bany ", "", query.replace("{e}", ""))
    text = query.replace("{e}", "$event1.")
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {text}\n\n  condition:\n    $event1\n}}'
    )


def _error(rule: Any, pipeline: ProcessingPipeline | None = None, output_format: str = "default") -> str:
    with pytest.raises((SigmaFeatureNotSupportedByBackendError, InvalidUDMFieldError)) as error:
        _convert(rule, output_format, pipeline)
    return str(error.value)


# --- Fields that secops_udm maps ------------------------------------------------------------------------------------

UDM_ROWS = {
    "ImageLoaded in an image load": (IMAGE_LOAD, "ImageLoaded", STARTED),
    "ImageLoaded in a driver load": (DRIVER_LOAD, "ImageLoaded", STARTED),
    "SourceImage in a process access": (ACCESS, "SourceImage", ACTING),
    "TargetImage in a process access": (ACCESS, "TargetImage", STARTED),
    "SourceImage in a remote thread": (THREAD, "SourceImage", ACTING),
    "TargetImage in a remote thread": (THREAD, "TargetImage", STARTED),
    "Description": (PROCESS, "Description", f"{EXIF}.file_description"),
    "Product": (PROCESS, "Product", f"{EXIF}.product"),
    "Company": (PROCESS, "Company", f"{EXIF}.company"),
    "Company on Linux": ({"category": "process_creation", "product": "linux"}, "Company", f"{EXIF}.company"),
}

SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "value": ("", "a", "sel", '{e}{f} = "a" nocase'),
    "not": ("", "a", "not sel", '{e}{f} != "a" nocase'),
    "list": ("", ["a", "b"], "sel", "{e}{f} = /^a$|^b$/ nocase"),
    "null": ("", None, "sel", '{e}{f} = ""'),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("row", UDM_ROWS)
def test_secops_udm_maps_each_field(row: str, shape: str, output_format: str):
    logsource, field, udm = UDM_ROWS[row]
    modifier, value, condition, query = SHAPES[shape]
    output = _convert(_rule(logsource, {f"{field}{modifier}": value}, condition), output_format)
    assert output == _expected(query.replace("{f}", udm), output_format)


@FORMATS
def test_the_new_fields_can_be_compared(output_format: str):
    rule = _rule(ACCESS, {"SourceImage|fieldref": "TargetImage"})
    query = f'({{e}}{ACTING} = {{e}}{STARTED} nocase AND {{e}}{ACTING} != "")'
    assert _convert(rule, output_format) == _expected(query, output_format)


def test_an_image_load_rule_keeps_the_program_in_image():
    rule = _rule(IMAGE_LOAD, {"Image": "i", "ImageLoaded": "l"})
    assert _convert(rule) == f'{ACTING} = "i" nocase AND {STARTED} = "l" nocase'


def test_a_rule_with_its_own_process_event_type_gets_the_process_creation_fields():
    rule = _rule(PROCESS, {"Company": "c"})
    rule["event_types"] = "PROCESS_LAUNCH"
    assert _convert(rule) == f'{EXIF}.company = "c" nocase'


def test_a_rule_without_the_process_mappings_has_no_process_creation_mappings():
    # The rule's own event type gives it the file mappings only.
    rule = _rule(PROCESS, {"Company": "c"})
    rule["event_types"] = "FILE_CREATION"
    assert _error(rule) == _in_this_rule("Company")


# --- What secops_udm refuses ----------------------------------------------------------------------------------------

PLAIN = "Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
OWN_PIPELINE = (
    "Otherwise write the UDM field your parser fills in the rule, or map {field} to it in a processing pipeline of your "
    "own that runs before secops_udm"
)


def _sysmon_reason(field: str, udm: str, events: str | None = None) -> str:
    where = f" for Sysmon's {events}" if events else ""
    only = ", which maps it in rules about those events" if events else ""
    return (
        f"{PLAIN.format(field=field)}: secops_udm maps it to no field, and Google's parser for Sysmon stores it in "
        f"{udm}{where}. If Sysmon for Windows recorded the events, add the secops_sysmon pipeline (-p secops_sysmon)"
        f"{only}. {OWN_PIPELINE.format(field=field)}"
    )


def _in_this_rule(field: str) -> str:
    """The reason of a field that secops_udm maps in some rules, for a rule about events that Sysmon records."""
    creations = "process creations and image loads (EventIDs 1 and 7)"
    udm, events = {
        "Description": (
            f"{SOFTWARE}.description or security_result.description",
            "process creations, image loads and errors (EventIDs 1, 7 and 255)",
        ),
        "Product": (f"{SOFTWARE}.name", creations),
        "Company": (f"{SOFTWARE}.vendor_name", creations),
    }[field]
    return _sysmon_reason(field, udm, events).replace("maps it to no field", "maps it to no field in this rule")


LOADS = "driver and image loads (EventIDs 6 and 7)"
PIPE_NAME = (
    f"{PLAIN.format(field='PipeName')}: SecOps has no single field for a pipe's name, because Google's parsers store it "
    "in different places. If Sysmon for Windows recorded the events, add the secops_sysmon pipeline "
    "(-p secops_sysmon), which maps it in rules about pipes (EventIDs 17 and 18). "
    f"{OWN_PIPELINE.format(field='PipeName')}"
)
GRANTED = (
    "Google's parser for Sysmon doesn't store the access mask. It writes the name of a right, such as PROCESS_VM_READ, "
    "in target.resource.name, and only when the mask is one of the few values its page lists, such as 0x0010. So a "
    "query for a mask such as 0x1410 would find nothing. If another program recorded the events, write the UDM field "
    "its parser fills in the rule, or map GrantedAccess to it in a processing pipeline of your own that runs before "
    "secops_udm (and before secops_sysmon, if you use it)"
)

REFUSED = {
    "PipeName": (PIPE, PIPE_NAME),
    "Signed": (IMAGE_LOAD, _sysmon_reason("Signed", SIGNED, LOADS)),
    "SignatureStatus": (
        DRIVER_LOAD,
        _sysmon_reason("SignatureStatus", 'target.resource.attribute.labels["SignatureStatus"]', LOADS),
    ),
    "Signature": (IMAGE_LOAD, _sysmon_reason("Signature", 'target.resource.attribute.labels["Signature"]', LOADS)),
    "CallTrace": (ACCESS, _sysmon_reason("CallTrace", 'additional.fields["CallTrace"]')),
    "StartModule": (THREAD, _sysmon_reason("StartModule", 'additional.fields["StartModule"]')),
    "StartFunction": (THREAD, _sysmon_reason("StartFunction", 'additional.fields["StartFunction"]')),
    "StartAddress": (THREAD, _sysmon_reason("StartAddress", 'additional.fields["StartAddress"]')),
    "FileVersion": (
        PROCESS,
        _sysmon_reason("FileVersion", f"{SOFTWARE}.version", "process creations and image loads (EventIDs 1 and 7)"),
    ),
    "GrantedAccess": (ACCESS, f"{PLAIN.format(field='GrantedAccess')}: {GRANTED}"),
    "LogonId": (PROCESS, _sysmon_reason("LogonId", "principal.network.session_id")),
    "LogonGuid": (
        PROCESS,
        _sysmon_reason("LogonGuid", 'additional.fields["LogonGuid"]').replace(
            "maps it to no field", "maps it to no field in this rule"
        ),
    ),
    "TerminalSessionId": (PROCESS, _sysmon_reason("TerminalSessionId", 'additional.fields["TerminalSessionId"]')),
    "UtcTime": (
        PROCESS,
        f"{PLAIN.format(field='UtcTime')}: It is part of the event's time, which SecOps keeps in "
        "metadata.event_timestamp, and the backend can't write a condition on a time. Leave it out of the rule, and "
        "choose the time range where you run the search or the rule",
    ),
}


@FORMATS
@pytest.mark.parametrize("field", REFUSED)
def test_secops_udm_refuses_each_field(field: str, output_format: str):
    logsource, message = REFUSED[field]
    assert _error(_rule(logsource, {field: "a"}), output_format=output_format) == message


@pytest.mark.parametrize(
    ("field", "udm"), [("Description", "description"), ("Product", "name"), ("Company", "vendor_name")]
)
def test_an_image_load_rule_says_why_the_file_description_is_refused(field: str, udm: str):
    assert _error(_rule(IMAGE_LOAD, {field: "a"})) == (
        f"{PLAIN.format(field=field)}: secops_udm maps {field} only in process creation rules. For a loaded file, "
        f"Google's parser for Sysmon stores it in {SOFTWARE}.{udm}. If Sysmon for Windows recorded the events, add the "
        f"secops_sysmon pipeline (-p secops_sysmon). {OWN_PIPELINE.format(field=field)}"
    )


@pytest.mark.parametrize("field", ["Description", "Product", "Company"])
@pytest.mark.parametrize(
    "logsource",
    [
        {"service": "system", "product": "windows"},
        {"category": "antivirus"},
        {"category": "file_event", "product": "linux"},
    ],
    ids=lambda logsource: "-".join(logsource.values()),
)
def test_other_rules_keep_the_plain_message(logsource: dict[str, str], field: str):
    assert _error(_rule(logsource, {field: "a"})) == PLAIN.format(field=field)


@pytest.mark.parametrize("field", ["Description", "Product", "Company"])
@pytest.mark.parametrize("category", ["sysmon_error", "driver_load", "file_event"])
def test_rules_about_other_events_of_sysmon_say_where_it_is_stored(category: str, field: str):
    assert _error(_rule({"category": category, "product": "windows"}, {field: "a"})) == _in_this_rule(field)


@FORMATS
def test_signature_in_a_driver_load_rule_says_why(output_format: str):
    message = _error(_rule(DRIVER_LOAD, {"Signature": "a"}), output_format=output_format)
    assert message == REFUSED["Signature"][1]


@pytest.mark.parametrize(
    "logsource",
    [
        {"category": "antivirus"},
        {"service": "system", "product": "windows"},
        {"category": "process_creation", "product": "linux"},
    ],
    ids=lambda logsource: "-".join(logsource.values()),
)
def test_signature_keeps_the_plain_message_elsewhere(logsource: dict[str, str]):
    assert _error(_rule(logsource, {"Signature": "a"})) == PLAIN.format(field="Signature")


@pytest.mark.parametrize("logsource", [ACCESS, PROCESS], ids=lambda logsource: logsource["category"])
def test_signature_in_rules_about_other_events_of_sysmon(logsource: dict[str, str]):
    assert _error(_rule(logsource, {"Signature": "a"})) == REFUSED["Signature"][1]


@pytest.mark.parametrize("field", ["Product", "Signature"])
def test_a_field_named_by_fieldref_gets_the_reason_of_the_rule(field: str):
    logsource = IMAGE_LOAD
    assert _error(_rule(logsource, {"Image|fieldref": field})) == _error(_rule(logsource, {field: "a"}))
    assert _error(_rule(logsource, {"Image|fieldref": field})) != PLAIN.format(field=field)


@pytest.mark.parametrize("logsource", [IMAGE_LOAD, DRIVER_LOAD], ids=["image load", "driver load"])
def test_the_load_reasons_are_not_kept_for_the_next_rule(logsource: dict[str, str]):
    backend = SecOpsBackend(_udm(), collect_errors=True)
    rules = [_rule(logsource, {"Signature": "a"}), _rule({"category": "antivirus"}, {"Signature": "a"})]
    backend.convert(SigmaCollection.from_dicts(rules))
    assert [str(error) for _, error in backend.errors][1] == PLAIN.format(field="Signature")


def test_the_image_load_reason_is_not_kept_for_the_next_rule():
    backend = SecOpsBackend(_udm(), collect_errors=True)
    rules = [_rule(IMAGE_LOAD, {"Product": "a"}), _rule({"service": "system", "product": "windows"}, {"Product": "a"})]
    backend.convert(SigmaCollection.from_dicts(rules))
    assert [str(error) for _, error in backend.errors][1] == PLAIN.format(field="Product")


def test_the_error_survives_a_copy():
    error = InvalidUDMFieldError("Product", reason="because")
    assert str(copy.copy(error)) == f"{PLAIN.format(field='Product')}: because"


@pytest.mark.parametrize("pipeline", [_udm(), _both()], ids=["secops_udm", "with secops_sysmon"])
def test_granted_access_is_refused_in_both_pipelines(pipeline: ProcessingPipeline):
    message = _error(_rule(ACCESS, {"GrantedAccess": "0x1410"}), pipeline)
    assert message.endswith(GRANTED)


def test_granted_access_in_a_sysmon_rule():
    assert _error(_rule(ACCESS, {"GrantedAccess": "0x1410"}), _both()) == (
        f"GrantedAccess can't be used in a condition: {GRANTED}"
    )


# --- What secops_sysmon maps ----------------------------------------------------------------------------------------

SYSMON_ROWS = {
    "ImageLoaded of a driver": (DRIVER_LOAD, "ImageLoaded", ACTING, ""),
    "ImageLoaded of an image": (IMAGE_LOAD, "ImageLoaded", STARTED, ""),
    "Description": (PROCESS, "Description", f"{SOFTWARE}.description", "repeated"),
    "Product": (PROCESS, "Product", f"{SOFTWARE}.name", "repeated"),
    "Company": (IMAGE_LOAD, "Company", f"{SOFTWARE}.vendor_name", "repeated"),
    "FileVersion": (IMAGE_LOAD, "FileVersion", f"{SOFTWARE}.version", "repeated"),
    "PipeName": (PIPE, "PipeName", "target.resource.name", ""),
    "Signed": (IMAGE_LOAD, "Signed", SIGNED, ""),
    "Signature": (DRIVER_LOAD, "Signature", 'target.resource.attribute.labels["Signature"]', ""),
    "SignatureStatus": (DRIVER_LOAD, "SignatureStatus", 'target.resource.attribute.labels["SignatureStatus"]', ""),
    "CallTrace": (ACCESS, "CallTrace", 'additional.fields["CallTrace"]', ""),
    "StartModule": (THREAD, "StartModule", 'additional.fields["StartModule"]', ""),
    "StartFunction": (THREAD, "StartFunction", 'additional.fields["StartFunction"]', ""),
    "StartAddress": (THREAD, "StartAddress", 'additional.fields["StartAddress"]', ""),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("row", SYSMON_ROWS)
def test_secops_sysmon_maps_each_field(row: str, shape: str, output_format: str):
    logsource, field, udm, repeated = SYSMON_ROWS[row]
    modifier, value, condition, query = SHAPES[shape]
    query = query.replace("{f}", udm)
    if repeated:
        # "Set" and "not set" are about the whole list, so `null` is `all` whether or not the rule negates it.
        word = "all " if shape in ("not", "null") else "any "
        query = word + query
    output = _convert(_rule(logsource, {f"{field}{modifier}": value}, condition), output_format, _both())
    assert output == _expected(query, output_format)


IMAGE_LOADED_REFUSED = (
    "ImageLoaded can't be used in a condition: Google's parser for Sysmon stores it in "
    "principal.process.file.full_path for a driver load (EventID 6) and in target.process.file.full_path for an image "
    "load (EventID 7), and this rule isn't limited to one of the two"
)


# The events of each field's row on Google's page, and the field the page gives for them.
ROW_EVENTS = {
    "ImageLoaded": ((6,), ACTING),
    "Description": ((1, 7), f"{SOFTWARE}.description"),
    "Product": ((1, 7), f"{SOFTWARE}.name"),
    "Company": ((1, 7), f"{SOFTWARE}.vendor_name"),
    "FileVersion": ((1, 7), f"{SOFTWARE}.version"),
    "PipeName": ((17, 18), "target.resource.name"),
    "Signed": ((6, 7), SIGNED),
    "Signature": ((6, 7), 'target.resource.attribute.labels["Signature"]'),
    "SignatureStatus": ((6, 7), 'target.resource.attribute.labels["SignatureStatus"]'),
}
ANY_EVENT_ROWS = ["CallTrace", "StartModule", "StartFunction", "StartAddress"]


@pytest.mark.parametrize(
    ("field", "event_id", "udm"),
    [(field, event_id, udm) for field, (event_ids, udm) in ROW_EVENTS.items() for event_id in event_ids],
)
def test_each_row_applies_to_each_of_its_events(field: str, event_id: int, udm: str):
    rule = _rule(SYSMON, {"EventID": event_id, field: "a"})
    assert (
        _convert(rule, pipeline=_both()) == f'metadata.product_event_type = "{event_id}" nocase AND {udm} = "a" nocase'
    )


# The numbers of Sysmon's events: 1 to 29, and 255 for an error.
SYSMON_EVENT_IDS = [*range(1, 30), 255]


@pytest.mark.parametrize("field", ROW_EVENTS)
def test_each_row_applies_to_no_other_event(field: str):
    event_ids, _ = ROW_EVENTS[field]
    others = [event_id for event_id in SYSMON_EVENT_IDS if event_id not in event_ids]
    assert len(others) == len(SYSMON_EVENT_IDS) - len(event_ids)
    for event_id in others:
        rule = _rule(SYSMON, {"EventID": event_id, field: "a"})
        if (field, event_id) == ("ImageLoaded", 7):
            # secops_udm maps an image load's file.
            assert _convert(rule, pipeline=_both()) == (
                f'metadata.product_event_type = "7" nocase AND {STARTED} = "a" nocase'
            )
        elif (field, event_id) == ("Description", 255):
            # An error event has a row of its own.
            assert _convert(rule, pipeline=_both()) == (
                'metadata.product_event_type = "255" nocase AND security_result.description = "a" nocase'
            )
        else:
            with pytest.raises(
                SigmaFeatureNotSupportedByBackendError if field == "ImageLoaded" else InvalidUDMFieldError
            ):
                _convert(rule, pipeline=_both())


@pytest.mark.parametrize("event_id", [1, 3, 10, None])
@pytest.mark.parametrize("field", ANY_EVENT_ROWS)
def test_the_rows_without_an_event_apply_to_every_sysmon_rule(field: str, event_id: int | None):
    selection: dict[str, Any] = {field: "a"}
    prefix = ""
    if event_id is not None:
        selection = {"EventID": event_id, **selection}
        prefix = f'metadata.product_event_type = "{event_id}" nocase AND '
    output = _convert(_rule(SYSMON, selection), pipeline=_both())
    assert output == f'{prefix}additional.fields["{field}"] = "a" nocase'


def _two_events(field: str, udm: str, events: str) -> str:
    """The message once the step for Sysmon's fields ran. It doesn't say to add secops_sysmon."""
    return (
        f"{PLAIN.format(field=field)}: Google's parser for Sysmon stores it in {udm} for EventIDs {events} only, and "
        "this rule isn't limited to those events. To use the field, limit the rule to them, with a condition on "
        "EventID or a category that has no other events"
    )


# What a rule about one of the row's events and about another event gets.
PARTLY = {
    "ImageLoaded": IMAGE_LOADED_REFUSED,
    "Description": (
        f"{PLAIN.format(field='Description')}: Google's parser for Sysmon stores it in {SOFTWARE}.description for "
        "EventIDs 1 and 7 and in security_result.description for EventID 255, and this rule isn't limited to the "
        "events of one of these. To use the field, limit the rule to the events of one, with a condition on "
        "EventID or a category that has no other events. For errors, use category: sysmon_error, not EventID: 255, "
        "because the parser stores that ID as Error - [255]"
    ),
    "Product": _two_events("Product", f"{SOFTWARE}.name", "1 and 7"),
    "Company": _two_events("Company", f"{SOFTWARE}.vendor_name", "1 and 7"),
    "FileVersion": _two_events("FileVersion", f"{SOFTWARE}.version", "1 and 7"),
    "PipeName": _two_events("PipeName", "target.resource.name", "17 and 18"),
    "Signed": _two_events("Signed", SIGNED, "6 and 7"),
    "Signature": _two_events("Signature", 'target.resource.attribute.labels["Signature"]', "6 and 7"),
    "SignatureStatus": _two_events("SignatureStatus", 'target.resource.attribute.labels["SignatureStatus"]', "6 and 7"),
}


@pytest.mark.parametrize("field", PARTLY)
def test_each_row_with_events_refuses_a_rule_partly_about_them(field: str):
    event_ids = [ROW_EVENTS[field][0][0], 10]
    assert _error(_rule(SYSMON, {"EventID": event_ids, field: "a"}), _both()) == PARTLY[field]


@pytest.mark.parametrize(
    ("logsource", "event_ids", "field", "udm"),
    [
        (SYSMON, 6, "ImageLoaded", ACTING),
        (SYSMON, 7, "ImageLoaded", STARTED),
        ({**SYSMON, "category": "driver_load"}, 7, "ImageLoaded", ACTING),
        (SYSMON, 7, "Signed", SIGNED),
        (SYSMON, [6, 7], "Signed", SIGNED),
        (SYSMON, [1, 7], "Company", f"{SOFTWARE}.vendor_name"),
        (SYSMON, [17, 18], "PipeName", "target.resource.name"),
        (SYSMON, [1, 6], "CallTrace", 'additional.fields["CallTrace"]'),
    ],
)
def test_event_ids_choose_the_fields_without_the_sysmon_pipeline(
    logsource: dict[str, str], event_ids: Any, field: str, udm: str
):
    rule = _rule(logsource, {"EventID": event_ids, field: "a"})
    ids = f'"{event_ids}"' if isinstance(event_ids, int) else "/" + "|".join(f"^{each}$" for each in event_ids) + "/"
    assert _convert(rule) == f'metadata.product_event_type = {ids} nocase AND {udm} = "a" nocase'


@pytest.mark.parametrize(
    "rule",
    [
        _rule(SYSMON, {"EventID": [6, 7], "ImageLoaded": "a"}),
        _rule(SYSMON, {"EventID": 1, "ImageLoaded": "a"}),
        _rule(SYSMON, {"ImageLoaded": "a"}),
        _rule(SYSMON, {"EventID": 6, "ImageLoaded": "a"}, "sel or other", other={"Image": "i"}),
        _rule(SYSMON, {"EventID": 7, "Image|fieldref": "ImageLoaded"}, "sel or other", other={"Image": "i"}),
    ],
    ids=["6 and 7", "another event", "no event", "6 or anything", "fieldref"],
)
@pytest.mark.parametrize("pipeline", [_udm(), _both()], ids=["secops_udm", "with secops_sysmon"])
def test_image_loaded_is_refused_when_the_rule_is_not_about_one_kind_of_load(
    rule: dict[str, Any], pipeline: ProcessingPipeline
):
    assert _error(rule, pipeline) == IMAGE_LOADED_REFUSED


@pytest.mark.parametrize(
    ("event_ids", "field"),
    [([1, 10], "Description"), ([1, 6], "Signed"), ([11, 17], "PipeName"), ([1, 6], "FileVersion"), (1, "Signature")],
)
def test_a_rule_only_partly_about_a_rows_events_is_refused(event_ids: Any, field: str):
    rule = _rule(SYSMON, {"EventID": event_ids, field: "a"})
    assert _error(rule, _both()) == PARTLY[field]
    # secops_udm runs the same step on a rule that names Sysmon.
    assert _error(rule) == PARTLY[field]


@pytest.mark.parametrize("field", ["Signature", "PipeName", "ImageLoaded", "Signed"])
def test_secops_sysmon_leaves_other_programs_rules_alone(field: str):
    rule = _rule({"category": "antivirus"}, {field: "a"})
    assert _error(rule, _both()) == _error(rule)


@FORMATS
def test_signed_is_text(output_format: str):
    rule = _rule(IMAGE_LOAD, {"Signed": True}, "not sel")
    output = _convert(rule, output_format, _both())
    assert output == _expected(f'{{e}}{SIGNED} != "true" nocase', output_format)


@FORMATS
def test_a_saved_rule_with_signed_converts_to_the_same_query(output_format: str):
    rule = _rule(IMAGE_LOAD, {"Signed": [True, False]})
    query = _convert(rule, output_format, _both())
    # A rule converted to YARA-L can't be saved and converted again, so it is saved after a default conversion.
    rules = SigmaCollection.from_dicts([rule])
    SecOpsBackend(_both()).convert(rules)
    converted = rules.rules[0]
    assert isinstance(converted, SigmaRule)
    saved = converted.to_dict()
    assert saved["detection"] == {"sel": {SIGNED: ["true", "false"]}, "condition": "sel"}
    assert _convert(saved, output_format, _both()) == query
    assert _convert(saved, output_format) == query


def test_running_the_sysmon_step_twice_changes_nothing():
    rule = _rule(IMAGE_LOAD, {"Signed": True, "Company": "c", "ImageLoaded": "a"})
    twice = secops_sysmon_pipeline() + secops_sysmon_pipeline() + _udm()
    assert _convert(rule, pipeline=twice) == _convert(rule, pipeline=_both())


# --- Lists of fields and correlation rules --------------------------------------------------------------------------


def test_the_fields_of_a_rule():
    rule = _rule(IMAGE_LOAD, {"Image": "i"})
    rule["fields"] = ["ImageLoaded", "Signed"]
    assert _convert(rule, "yara_l", _both()) == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n'
        f'    fields = "$event1.{STARTED}, $event1.target.resource.attribute.labels[\\"Signed\\"]"\n\n'
        f'  events:\n    $event1.{ACTING} = "i" nocase\n\n'
        f"  outcome:\n    $field_target_process_file_full_path = array_distinct($event1.{STARTED})\n"
        f"    $field_target_resource_attribute_labels_signed_ = array_distinct($event1.{SIGNED})\n\n"
        "  condition:\n    $event1\n}"
    )


BASE = """
title: Base
name: base
logsource: {{category: {category}, product: windows}}
detection:
  sel: {{{field}: a}}
  condition: sel
"""


@pytest.mark.parametrize(
    ("category", "both", "field", "udm", "event_type"),
    [
        ("process_access", False, "SourceImage", ACTING, "PROCESS_OPEN"),
        ("process_creation", False, "Company", f"{EXIF}.company", "PROCESS_LAUNCH"),
        ("image_load", True, "Signed", SIGNED, "PROCESS_MODULE_LOAD"),
    ],
)
def test_a_correlation_rule_grouped_by_a_new_field(category: str, both: bool, field: str, udm: str, event_type: str):
    pipeline = _both(prepend_metadata=True) if both else _udm(prepend_metadata=True)
    rules = collection(BASE.format(category=category, field=field), correlation(rules="[base]", group_by=f"[{field}]"))
    name = f"$group_{field.lower()}"
    assert CheckedBackend(pipeline).convert(rules, "yara_l") == [
        expected_rule(
            [f'$event1.metadata.event_type = "{event_type}"', f'$event1.{udm} = "a" nocase', f"{name} = $event1.{udm}"],
            "#event1 >= 10",
            match=f"{name} over 5m",
        )
    ]


def test_a_correlation_rule_cannot_group_by_a_refused_field():
    rules = collection(
        BASE.format(category="process_creation", field="CommandLine"),
        correlation(rules="[base]", group_by="[PipeName]"),
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(_udm()).convert(rules, "yara_l")
    reason = PIPE_NAME.removeprefix(PLAIN.format(field="PipeName"))
    assert str(error.value) == (
        f"The group-by field 'PipeName' (in the rule 'base') isn't a UDM field, and the pipeline didn't map it to one"
        f"{reason}"
    )
