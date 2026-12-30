"""The Sigma fields that Google's parser for Sysmon stores in other UDM fields than `secops_udm` maps them to (#109).

`secops_udm` maps a field to where Google's parsers agree. The WINDOWS_SYSMON page
(https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon, read 2026-12-28, last updated
2026-12-21) differs for the fields in `SYSMON_FIELDS`, and only those are handled here, as are the prefix of the
process GUIDs (`_GUID_FIELDS`) and the fields a condition can't use. The quotes below are from its table "Field mapping
reference: WINDOWS_SYSMON". None of this has been checked on real Sysmon events.

`sysmon_items()` makes the one pipeline step that does it. Two pipelines have that step, and only the rules it runs on
differ, so they can't drift apart:

- `secops_sysmon_pipeline()`, which the user adds when Sysmon recorded the events, for every rule that Sysmon's events
  can match;
- `secops_udm_pipeline()`, for the rules that name Sysmon themselves (`service: sysmon`).

Running the step again changes nothing. It leaves a name from the table as it is only where the row isn't about the
rule's events, or for `User` in a rule about clipboard changes, and it does the same the next time. A process GUID
that already starts with `SYSMON:` gets no second prefix.
"""

import copy
from dataclasses import dataclass
from typing import Any

from sigma.conditions import ConditionAND, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation
from sigma.modifiers import (
    SigmaAllModifier,
    SigmaBase64Modifier,
    SigmaBase64OffsetModifier,
    SigmaCaseSensitiveModifier,
    SigmaModifier,
    SigmaNegateModifier,
)
from sigma.processing.conditions import RuleProcessingCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import (
    Placeholder,
    SigmaBool,
    SigmaCasedString,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaString,
    SigmaType,
    SpecialChars,
)

from .event_types import is_sysmon_rule, sysmon_event_ids
from .mappings import GRANTED_ACCESS_REASON
from .transformations import (
    SYSMON_STEP_REASONS,
    _describe_value,
    _is_only_stars,
    _shown,
    _string_of,
    _without_empty_text,
)

USER_DOMAIN_FIELD = "principal.administrative_domain"
USER_NAME_FIELD = "principal.user.userid"


@dataclass(frozen=True)
class SysmonField:
    """Where Google's parser stores a Sysmon field.

    `sigma` is the field's name in a rule and `udm` the UDM field. `event_ids` are the Sysmon events this is about, or
    `None` for every event that has the field. When it isn't `None`, the row applies only to a rule whose events are all
    among them.

    `not_in` are events that don't have the field and for which the page has nothing in the UDM field, not even another
    Sysmon field. A rule about both kinds of event can use the row too, because the field isn't set in either form.
    """

    sigma: str
    udm: str
    event_ids: frozenset[str] | None = None
    not_in: frozenset[str] = frozenset()

    def applies_to(self, event_ids: frozenset[str]) -> bool:
        """Whether the row can be used in a rule about these events, of which an empty set means any."""
        if self.event_ids is None:
            return True
        return bool(event_ids & self.event_ids) and event_ids <= self.event_ids | self.not_in


# Some rows need more than a new name: a condition on `User` is split between two UDM fields (`_split_user`), one on
# `QueryStatus` is refused (`_refused_fields`), a process GUID gets a prefix (`_GUID_FIELDS`), and `RuleName` and `ID`
# can't be asked whether they are set (`_UNSET_REASONS`). The UDM fields given here for `User` and `QueryStatus` are
# used where a rule only lists the field: in its `fields`, and in a correlation rule's `group-by`, aliases and `field`.
#
# The same field can have more than one row, for different events. A field with no row for a rule's events is left to
# `secops_udm`, except a process GUID, which is refused (`_refused_fields`). If `secops_udm` doesn't map it either, the
# error says for which events it is mapped (`_other_events_reason`).
SYSMON_FIELDS: tuple[SysmonField, ...] = (
    # "If the EventID log field value is equal to 1 then, OriginalFileName log field is mapped to the src.file.full_path
    # UDM field." The page doesn't say where it is for an image load, so `secops_udm` maps it there.
    SysmonField("OriginalFileName", "src.file.full_path", frozenset({"1"})),
    # "If the EventID log field value contain one of the following values: 1 5 17 18 24 25 then, Image log field is
    # mapped to the target.process.file.full_path UDM field." Pipes are 17 and 18. `secops_udm` gives them the mappings
    # of file events, whose Image is in `principal`.
    SysmonField("Image", "target.process.file.full_path", frozenset({"17", "18"})),
    # "If the EventID log field value is equal to 1 then, CurrentDirectory log field is mapped to the
    # additional.fields.current_directory UDM field." The page gives no field for other events, so a rule about one
    # that tests CurrentDirectory is looked for in the same place.
    SysmonField("CurrentDirectory", 'additional.fields["current_directory"]'),
    # "additional.fields[Initiated]". The page sets `network.direction`, where `secops_udm` maps Initiated, to OUTBOUND
    # for every network connection.
    SysmonField("Initiated", 'additional.fields["Initiated"]'),
    # "additional.fields[ParentUser]"
    SysmonField("ParentUser", 'additional.fields["ParentUser"]'),
    # "The principal_user_userid and principal_administrative_domain fields are extracted from User log field using the
    # Grok pattern." The first goes to `principal.user.userid` and the second to `principal.administrative_domain`.
    SysmonField("User", USER_NAME_FIELD),
    # "If the EventID log field value is equal to 22 then, the security_result.summary UDM field is set to QueryStatus:
    # %{QueryStatus}."
    SysmonField("QueryStatus", "security_result.summary"),
    # The rows below were read on 2026-12-28 (#108).
    # "If the EventID log field value is equal to 6 then, ImageLoaded log field is mapped to the
    # principal.process.file.full_path UDM field." For event 7 it is where `secops_udm` maps it, in `target`.
    SysmonField("ImageLoaded", "principal.process.file.full_path", frozenset({"6"})),
    # "If the EventID log field value contain one of the following values: 1 7 and if the Description log field value is
    # not equal to - then, Description log field is mapped to the target.asset.software.description UDM field." The
    # Product, Company and FileVersion rows say the same of target.asset.software.name, vendor_name and version.
    SysmonField("Description", "target.asset.software.description", frozenset({"1", "7"})),
    SysmonField("Product", "target.asset.software.name", frozenset({"1", "7"})),
    SysmonField("Company", "target.asset.software.vendor_name", frozenset({"1", "7"})),
    SysmonField("FileVersion", "target.asset.software.version", frozenset({"1", "7"})),
    # "If the EventID log field value contain one of the following values: 17 18 then, PipeName log field is mapped to
    # the target.resource.name UDM field."
    SysmonField("PipeName", "target.resource.name", frozenset({"17", "18"})),
    # "If the EventID log field value contain one of the following values: 6 7 then, Signature log field is mapped to
    # the target.resource.attribute.labels UDM field.", with `target.resource.attribute.labels[Signature]` as the field.
    # The SignatureStatus and Signed rows say the same.
    SysmonField("Signed", 'target.resource.attribute.labels["Signed"]', frozenset({"6", "7"})),
    SysmonField("Signature", 'target.resource.attribute.labels["Signature"]', frozenset({"6", "7"})),
    SysmonField("SignatureStatus", 'target.resource.attribute.labels["SignatureStatus"]', frozenset({"6", "7"})),
    # "additional.fields[CallTrace]", "additional.fields[StartModule]", "additional.fields[StartFunction]" and
    # "additional.fields[StartAddress]", with no condition on the event.
    SysmonField("CallTrace", 'additional.fields["CallTrace"]'),
    SysmonField("StartModule", 'additional.fields["StartModule"]'),
    SysmonField("StartFunction", 'additional.fields["StartFunction"]'),
    SysmonField("StartAddress", 'additional.fields["StartAddress"]'),
    # The rows below were read on 2026-12-29 (#236). The first ones have no condition on the event:
    # "security_result.rule_name", "principal.user.userid" (SourceUser), "target.user.userid" (TargetUser),
    # "principal.network.session_id" (LogonId), "additional.fields[LogonGuid]", "additional.fields[TerminalSessionId]",
    # "additional.fields[SourcePortName]", "additional.fields[DestinationPortName]", "additional.fields[SourceIsIpv6]",
    # "additional.fields[DestinationIsIpv6]", "additional.fields[SchemaVersion]" and "additional.fields[NewThreadId]".
    SysmonField("RuleName", "security_result.rule_name"),
    SysmonField("SourceUser", "principal.user.userid"),
    SysmonField("TargetUser", "target.user.userid"),
    SysmonField("LogonId", "principal.network.session_id"),
    SysmonField("LogonGuid", 'additional.fields["LogonGuid"]'),
    SysmonField("TerminalSessionId", 'additional.fields["TerminalSessionId"]'),
    SysmonField("SourcePortName", 'additional.fields["SourcePortName"]'),
    SysmonField("DestinationPortName", 'additional.fields["DestinationPortName"]'),
    SysmonField("SourceIsIpv6", 'additional.fields["SourceIsIpv6"]'),
    SysmonField("DestinationIsIpv6", 'additional.fields["DestinationIsIpv6"]'),
    SysmonField("SchemaVersion", 'additional.fields["SchemaVersion"]'),
    SysmonField("NewThreadId", 'additional.fields["NewThreadId"]'),
    # "If the EventID log field value contain one of the following values: 2 3 5 7 9 11 12 13 14 15 22 23 26 then,
    # principal.process.product_specific_process_id UDM field is set to SYSMON:%{ProcessGuid}." and "... 1 17 18 24 25
    # then, the target.process.product_specific_process_id UDM field is set to SYSMON:%{ProcessGuid}."
    SysmonField(
        "ProcessGuid",
        "principal.process.product_specific_process_id",
        frozenset({"2", "3", "5", "7", "9", "11", "12", "13", "14", "15", "22", "23", "26"}),
    ),
    SysmonField("ProcessGuid", "target.process.product_specific_process_id", frozenset({"1", "17", "18", "24", "25"})),
    # "If the EventID log field value is equal to 1 then, principal.process.product_specific_process_id UDM field is set
    # to SYSMON:%{ParentProcessGuid}." The SourceProcessGuid row says the same of event 8, the SourceProcessGUID row of
    # event 10, and the TargetProcessGuid and TargetProcessGUID rows of the same events for
    # target.process.product_specific_process_id. The two spellings are those of the two events.
    SysmonField("ParentProcessGuid", "principal.process.product_specific_process_id", frozenset({"1"})),
    SysmonField("SourceProcessGuid", "principal.process.product_specific_process_id", frozenset({"8"})),
    SysmonField("SourceProcessGUID", "principal.process.product_specific_process_id", frozenset({"10"})),
    SysmonField("TargetProcessGuid", "target.process.product_specific_process_id", frozenset({"8"})),
    SysmonField("TargetProcessGUID", "target.process.product_specific_process_id", frozenset({"10"})),
    # "If the EventID log field value is equal to 8 then, SourceProcessId log field is mapped to the
    # principal.process.pid UDM field.", and for TargetProcessId "... contain one of the following values: 8 10 then,
    # ... target.process.pid". The page has no row for SourceProcessId in event 10.
    SysmonField("SourceProcessId", "principal.process.pid", frozenset({"8"})),
    SysmonField("TargetProcessId", "target.process.pid", frozenset({"8", "10"})),
    # "If the EventID log field value contain one of the following values: 2 3 7 9 11 12 13 14 15 22 23 24 25 26 and if
    # the ExecutionProcessID log field value is not empty then, ExecutionProcessID log field is mapped to the
    # principal.process.pid UDM field. Else ProcessId log field is mapped to the principal.process.pid UDM field." Only
    # the events for which `secops_udm` gives target.process.pid in some rules, by the category or the event ID, have a
    # row. For events 1 and 5, the page has target.process.pid too, and for 12 to 14 `secops_udm` gives
    # principal.process.pid, as the page does. Events 6, 8, 10 and 19 to 21 have no ProcessId. For the others,
    # `secops_udm` gives the grouped field process_id, which covers both fields.
    SysmonField("ProcessId", "principal.process.pid", frozenset({"7", "24", "25"})),
    # "If the EventID log field value contain one of the following values: 2 11 15 23 26 then, TargetFilename log field
    # is mapped to the target.file.full_path UDM field."
    SysmonField("TargetFilename", "target.file.full_path", frozenset({"2", "11", "15", "23", "26"})),
    # "The KV filter is used to extract the MD5 from the Hashe log field. If the EventID log field value contain one of
    # the following values: 1 6 7 15 16 23 24 26 then, MD5 extracted field is mapped to the target.process.file.md5 UDM
    # field.", with rows for SHA1, SHA256 and the import hash. `hash` covers those fields, and the step for hash values
    # reads the algorithm, as it does for `Hashes`.
    SysmonField("Hash", "hash", frozenset({"1", "6", "7", "15", "16", "23", "24", "26"})),
    # The ConfigurationFileHash rows have the same words and the same events, of which only 16 has the field. Event 4,
    # the other one in `category: sysmon_status`, isn't in the list, so its hash fields are empty.
    SysmonField("ConfigurationFileHash", "hash", frozenset({"16"}), not_in=frozenset({"4"})),
    # "If the EventID log field value is equal to 2 then, PreviousCreationUtcTime log field is mapped to the
    # target.resource.attribute.labels UDM field.", with `target.resource.attribute.labels.key[PreviousCreationUtcTime]`
    # as the field. The CreationUtcTime rows say "... contain one of the following values: 2 15" for the label and
    # "... is equal to 11 then, CreationUtcTime log field is mapped to the target.resource.name UDM field." The time is
    # stored as text, which a Sigma rule compares as text too.
    SysmonField("CreationUtcTime", 'target.resource.attribute.labels["CreationUtcTime"]', frozenset({"2", "15"})),
    SysmonField("CreationUtcTime", "target.resource.name", frozenset({"11"})),
    SysmonField(
        "PreviousCreationUtcTime", 'target.resource.attribute.labels["PreviousCreationUtcTime"]', frozenset({"2"})
    ),
    # "... contain one of the following values: 23 24 then, Archived log field is mapped to the
    # target.resource.attribute.labels UDM field." and "... 23 26 then, IsExecutable log field ...".
    SysmonField("Archived", 'target.resource.attribute.labels["Archived"]', frozenset({"23", "24"})),
    SysmonField("IsExecutable", 'target.resource.attribute.labels["IsExecutable"]', frozenset({"23", "26"})),
    # "If the EventID log field value is equal to 4 then, State log field is mapped to the target.resource.name UDM
    # field." The Version row says the same of metadata.product_version, and the Device row of event 9 and
    # target.file.full_path. The page has nothing in the first two UDM fields for event 16, the other one in
    # `category: sysmon_status`.
    SysmonField("State", "target.resource.name", frozenset({"4"}), not_in=frozenset({"16"})),
    SysmonField("Version", "metadata.product_version", frozenset({"4"}), not_in=frozenset({"16"})),
    SysmonField("Device", "target.file.full_path", frozenset({"9"})),
    # WMI events. "If the EventID log field value is equal to 19 then, ... mapped to" target.file.full_path
    # (EventNamespace), target.application (Name) and target.resource.name (Query). For event 20: the labels Name and
    # Type, and target.resource.name (Destination). For event 21: the label Consumer and target.resource.name (Filter).
    # "... contain one of the following values: 19 20 21 then, Operation log field is mapped to the
    # target.resource.attribute.labels UDM field."
    SysmonField("EventNamespace", "target.file.full_path", frozenset({"19"})),
    SysmonField("Name", "target.application", frozenset({"19"})),
    SysmonField("Name", 'target.resource.attribute.labels["Name"]', frozenset({"20"})),
    SysmonField("Query", "target.resource.name", frozenset({"19"})),
    SysmonField("Type", 'target.resource.attribute.labels["Type"]', frozenset({"20"})),
    SysmonField("Destination", "target.resource.name", frozenset({"20"})),
    SysmonField("Consumer", 'target.resource.attribute.labels["Consumer"]', frozenset({"21"})),
    SysmonField("Filter", "target.resource.name", frozenset({"21"})),
    SysmonField("Operation", 'target.resource.attribute.labels["Operation"]', frozenset({"19", "20", "21"})),
    # "If the EventID log field value is equal to 25 then, Type log field is mapped to the additional.fields UDM field."
    SysmonField("Type", 'additional.fields["Type"]', frozenset({"25"})),
    # "If the EventID log field value is equal to 255 then, ID log field is mapped to the security_result.summary UDM
    # field." and "If the EventID log field value is equal to 255 and if the Description log field value is not equal to
    # - then, Description log field is mapped to the security_result.description UDM field."
    SysmonField("ID", "security_result.summary", frozenset({"255"})),
    SysmonField("Description", "security_result.description", frozenset({"255"})),
)

# The fields whose boolean values become text, because the parser stores them in a map.
_TEXT_BOOLEAN_FIELDS = frozenset(
    {"Initiated", "Signed", "SourceIsIpv6", "DestinationIsIpv6", "Archived", "IsExecutable"}
)

# Google's parser stores a process GUID as `SYSMON:` and the GUID, so a condition on it gets the prefix
# (`_with_guid_prefix`).
_GUID_PREFIX = "SYSMON:"
_GUID_FIELDS = frozenset(
    {
        "ProcessGuid",
        "ParentProcessGuid",
        "SourceProcessGuid",
        "SourceProcessGUID",
        "TargetProcessGuid",
        "TargetProcessGUID",
    }
)
# The UDM field name that all of them have, for a comparison with a UDM field written in the rule.
_GUID_UDM_NAME = ".product_specific_process_id"

_PROCESS_GUID_REASON = (
    "Google's parser for Sysmon stores it in principal.process.product_specific_process_id for EventIDs 2, 3, 5, 7, 9, "
    "11 to 15, 22, 23 and 26, and in target.process.product_specific_process_id for EventIDs 1, 17, 18, 24 and 25, and "
    "this rule isn't limited to the events of one of these two lists"
)


def _other_guid_reason(udm: str, events: str, note: str = "") -> str:
    return (
        f"Google's parser for Sysmon stores it in {udm} for {events} only, and this rule isn't limited to that "
        f"event{note}"
    )


_SPELLING = ". Sysmon writes {0}Guid in EventID 8 and {0}GUID in EventID 10"
_GUID_REASONS = {
    "ProcessGuid": _PROCESS_GUID_REASON,
    "ParentProcessGuid": _other_guid_reason("principal.process.product_specific_process_id", "EventID 1"),
    "SourceProcessGuid": _other_guid_reason(
        "principal.process.product_specific_process_id", "EventID 8", _SPELLING.format("SourceProcess")
    ),
    "SourceProcessGUID": _other_guid_reason(
        "principal.process.product_specific_process_id", "EventID 10", _SPELLING.format("SourceProcess")
    ),
    "TargetProcessGuid": _other_guid_reason(
        "target.process.product_specific_process_id", "EventID 8", _SPELLING.format("TargetProcess")
    ),
    "TargetProcessGUID": _other_guid_reason(
        "target.process.product_specific_process_id", "EventID 10", _SPELLING.format("TargetProcess")
    ),
}

# The parser writes other text in the same UDM field, so a question about whether the field is set can't be asked.
_UNSET_REASONS = {
    "RuleName": "Google's parser for Sysmon also writes EventID: and the number in security_result.rule_name",
    "ID": "Google's parser for Sysmon also fills security_result.summary from the Category field",
}

_QUERY_STATUS_REASON = (
    "Google's parser for Sysmon stores it inside a sentence. To search for a status, write the sentence in the rule: "
    "security_result.summary: 'QueryStatus: 0'"
)
# "If the EventID log field value is not equal to 24 and if the principal_user_userid log field value is not empty and
# the User log field value is not empty then, principal_user_userid extracted field is mapped to the
# principal.user.userid UDM field." For event 24, a clipboard change, the page fills that field from ClientInfo.
_CLIPBOARD_USER_REASON = (
    "Google's parser for Sysmon doesn't store the user name of a clipboard event (event ID 24), only its domain, in "
    f"{USER_DOMAIN_FIELD}"
)
_CLIPBOARD_EVENT_ID = "24"

# Sysmon has `ImageLoaded` in driver loads (6) and image loads (7), which the page stores in different fields. A rule
# that isn't limited to one of them can't be written with either.
_IMAGE_LOADED_REASON = (
    "Google's parser for Sysmon stores it in principal.process.file.full_path for a driver load (EventID 6) and in "
    "target.process.file.full_path for an image load (EventID 7), and this rule isn't limited to one of the two"
)
_IMAGE_LOAD_EVENT_IDS = ({"6"}, {"7"})

_SPLIT = "Google's parser for Sysmon stores the domain and the name of DOMAIN\\name in two fields"


def _rows_for(event_ids: frozenset[str]) -> list[SysmonField]:
    """The rows of `SYSMON_FIELDS` that apply to a rule about these Sysmon events."""
    return [row for row in SYSMON_FIELDS if row.applies_to(event_ids)]


def _listed(event_ids: frozenset[str]) -> str:
    ids = sorted(event_ids, key=int)
    return f"EventID {ids[0]}" if len(ids) == 1 else f"EventIDs {', '.join(ids[:-1])} and {ids[-1]}"


# How to limit a rule to errors. The WINDOWS_SYSMON page's `EventID` row, read 2026-12-30: "If the EventID log field
# value is equal to 255 then, the metadata.product_event_type UDM field is set to Error - [255]. Else EventID log field
# is mapped to the metadata.product_event_type UDM field".
_ERROR_EVENT_ID = "255"
_ERROR_EVENTS = "category: sysmon_error, not EventID: 255, because the parser stores that ID as Error - [255]"


def _other_events_reason(rows: list[SysmonField]) -> str:
    """Why a field isn't mapped in a rule about events that none of its rows is about."""
    places = [
        f"{'the grouped field hash' if row.udm == 'hash' else row.udm} for {_listed(row.event_ids)}"
        for row in rows
        if row.event_ids is not None
    ]
    if len(places) == 1:
        [events] = [row.event_ids for row in rows if row.event_ids is not None]
        those, them = ("that event", "it") if len(events) == 1 else ("those events", "them")
        where, limited = f"{places[0]} only", f"limited to {those}. To use the field, limit the rule to {them}"
    else:
        where = f"{', '.join(places[:-1])} and in {places[-1]}"
        limited = "limited to the events of one of these. To use the field, limit the rule to the events of one"
    how = "with a condition on EventID or a category that has no other events"
    if any(row.event_ids == {_ERROR_EVENT_ID} for row in rows):
        how = f"with {_ERROR_EVENTS}" if len(rows) == 1 else f"{how}. For errors, use {_ERROR_EVENTS}"
    return f"Google's parser for Sysmon stores it in {where}, and this rule isn't {limited}, {how}"


def _unmapped_reasons(event_ids: frozenset[str]) -> dict[str, str]:
    """The reason for each field of `SYSMON_FIELDS` that has no row for a rule about these Sysmon events. It is shown
    only when `secops_udm` doesn't map the field either."""
    mapped = {row.sigma for row in _rows_for(event_ids)}
    rows: dict[str, list[SysmonField]] = {}
    for row in SYSMON_FIELDS:
        if row.sigma not in mapped:
            rows.setdefault(row.sigma, []).append(row)
    return {field: _other_events_reason(of_field) for field, of_field in rows.items()}


def _with_guid_prefix(value: SigmaType) -> SigmaType:
    """The value with `SYSMON:` in front, as Google's parser stores a process GUID, or the value itself.

    A value that starts with a `*` wildcard (|contains and |endswith) stays as it is, because it already matches after
    the prefix. So do one that starts with `SYSMON:` in any case, an empty one, `*` alone and one that starts with a
    placeholder, which a later step or a data table gives its whole text. A regular expression, a number and `null` stay
    too. The parts of the value are used as they are, so wildcards, escapes and |cased are kept.
    """
    if isinstance(value, SigmaExpansion):
        values = [_with_guid_prefix(inner) for inner in value.values]
        if all(new is old for new, old in zip(values, value.values, strict=True)):
            return value
        expansion = copy.copy(value)
        expansion.values = values
        return expansion
    # Exact types: a string type that a later pySigma adds may mean something else.
    if type(value) not in (SigmaString, SigmaCasedString):
        return value
    text = _without_empty_text(value)
    assert isinstance(text, SigmaString)
    if not text.s or text.s[0] == SpecialChars.WILDCARD_MULTI or isinstance(text.s[0], Placeholder):
        return value
    if isinstance(text.s[0], str) and text.s[0].upper().startswith(_GUID_PREFIX):
        return value
    return _string_of(text, [_GUID_PREFIX, *text.s])


def _prefix_guids(item: SigmaDetectionItem) -> None:
    """Put the prefix on an item's values, also in what `to_dict()` saves, because a saved rule has the UDM field."""
    # A base64 value is the encoded text, which a prefix can't be put in front of.
    if any(issubclass(modifier, SigmaBase64Modifier | SigmaBase64OffsetModifier) for modifier in item.modifiers):
        return
    values = [_with_guid_prefix(value) for value in item.value]
    changed = [new is not old for new, old in zip(values, item.value, strict=True)]
    if not any(changed):
        return
    # Changed in the same list, because pySigma stops saving an item whose list a mapping step replaced.
    item.value[:] = values
    # `original_value` holds the values before the modifiers, which `to_plain()` saves. An item that an earlier step
    # marked as not convertible (None) stays that way.
    if item.original_value is not None:
        if len(item.original_value) == len(changed):
            item.original_value = [
                _with_guid_prefix(original) if was_changed else original
                for original, was_changed in zip(item.original_value, changed, strict=True)
            ]
        else:
            # An earlier step added or removed values and left `original_value` alone.
            item.original_value = list(values)


def _refused_fields(event_ids: frozenset[str]) -> dict[str, str]:
    """The fields a condition can't use in a rule about these Sysmon events, and why."""
    refused = {"QueryStatus": _QUERY_STATUS_REASON, "GrantedAccess": GRANTED_ACCESS_REASON}
    mapped = {row.sigma for row in _rows_for(event_ids)}
    refused.update((field, reason) for field, reason in _GUID_REASONS.items() if field not in mapped)
    if event_ids not in _IMAGE_LOAD_EVENT_IDS:
        refused["ImageLoaded"] = _IMAGE_LOADED_REASON
    if event_ids == {_CLIPBOARD_EVENT_ID}:
        refused["User"] = _CLIPBOARD_USER_REASON
    return refused


@dataclass(frozen=True)
class _UserCondition:
    """What one value of `User` asks of the two UDM fields.

    `domain` is the value for `USER_DOMAIN_FIELD` and `name` the one for `USER_NAME_FIELD`; `None` asks nothing of that
    field. When both are given, both must match, or with `either` at least one.
    """

    domain: SigmaType | None = None
    name: SigmaType | None = None
    either: bool = False


def _user_error(
    value: SigmaType, reason: str, source: SigmaRuleLocation | None
) -> SigmaFeatureNotSupportedByBackendError:
    shown = f"the value {_shown(value.to_plain())}" if isinstance(value, SigmaString) else _describe_value(value)
    return SigmaFeatureNotSupportedByBackendError(f"User has {shown}, but {_SPLIT}, and {reason}", source=source)


def _user_condition(value: SigmaType, source: SigmaRuleLocation | None) -> _UserCondition:
    """Split one value of `User`, which Sysmon writes as DOMAIN\\name, between the domain and the name, or raise.

    A Windows domain or user name holds no backslash. So a backslash in the value can only stand for the one between
    the two, and the text around it is what each of them must match. Without a backslash in the value:

    - text with a * in front (|endswith) matches the end of the user, which is the name;
    - text with a * after it (|startswith) matches its start, which is the domain;
    - text with both (|contains) can be in either;
    - text alone is read as a name. No DOMAIN\\name equals it, so the rule means a user that Sysmon wrote without a
      domain, or its author meant the name.

    Anything else that asks only whether the field is set is about the name. The parts of the value are used as they
    are, so wildcards, escapes and |cased are kept.
    """
    if isinstance(value, SigmaNull | SigmaExists):
        return _UserCondition(name=value)
    # Exact types: a string type that a later pySigma adds may mean something else.
    if type(value) not in (SigmaString, SigmaCasedString):
        raise _user_error(value, "only text, null and |exists can be split between them", source)
    value = _without_empty_text(value)
    assert isinstance(value, SigmaString)
    if any(isinstance(part, Placeholder) for part in value.s):
        reason = "a placeholder can't be split between them. Replace it in a pipeline that runs before this one"
        raise _user_error(value, reason, source)
    if not value.s or _is_only_stars(value):
        return _UserCondition(name=value)
    backslashes = sum(part.count("\\") for part in value.s if isinstance(part, str))
    if backslashes > 1:
        raise _user_error(value, "a value with more than one backslash can't be split between them", source)
    if backslashes == 1:
        return _split_at_backslash(value, source)
    start, end = 0, len(value.s)
    while value.s[start] == SpecialChars.WILDCARD_MULTI:
        start += 1
    while value.s[end - 1] == SpecialChars.WILDCARD_MULTI:
        end -= 1
    if any(isinstance(part, SpecialChars) for part in value.s[start:end]):
        reason = "a wildcard inside its text could stand for the backslash. Write the backslash in the value"
        raise _user_error(value, reason, source)
    if start > 0 and end < len(value.s):
        return _UserCondition(value, value, either=True)
    return _UserCondition(domain=value) if end < len(value.s) else _UserCondition(name=value)


def _split_at_backslash(value: SigmaString, source: SigmaRuleLocation | None) -> _UserCondition:
    """Split a value with one backslash.

    A side of only * matches anything, so it is left out. When both are, the value asks for a user with a domain. An
    empty side, as in `\\SYSTEM`, is refused: Sysmon writes no such user, so the condition could only match nothing,
    and an empty text in the query would find users without a domain instead.
    """
    before: list[str | SpecialChars | Placeholder] = []
    after: list[str | SpecialChars | Placeholder] = []
    side = before
    for part in value.s:
        if isinstance(part, str) and "\\" in part:
            left, _, right = part.partition("\\")
            before += [left] if left else []
            after += [right] if right else []
            side = after
        else:
            side.append(part)
    if not before:
        reason = "the value has nothing before its backslash. To search for the name alone, add |endswith"
        raise _user_error(value, reason, source)
    if not after:
        reason = "the value has nothing after its backslash. To search for the domain alone, add |startswith"
        raise _user_error(value, reason, source)
    domain, name = _string_of(value, before), _string_of(value, after)
    if _is_only_stars(name):
        return _UserCondition(domain=domain)
    return _UserCondition(name=name) if _is_only_stars(domain) else _UserCondition(domain, name)


# The modifiers a split value keeps when the rule is saved. The others, such as |contains, are already in the value as
# wildcards, and |contains would add a * where the value was cut.
_KEPT_MODIFIERS = (SigmaCaseSensitiveModifier, SigmaAllModifier, SigmaNegateModifier)


def _item_with(item: SigmaDetectionItem, field: str, values: list[SigmaType]) -> SigmaDetectionItem:
    """A copy of an item with another field and values, which keeps its negation and how its values are joined."""
    modifiers: list[type[SigmaModifier[Any, Any]]] = [
        modifier
        for modifier in item.modifiers
        if modifier in _KEPT_MODIFIERS and (len(values) > 1 or modifier is not SigmaAllModifier)
    ]
    # auto_modifiers=False: the values already carry the item's modifiers, which mustn't be applied twice.
    return SigmaDetectionItem(
        field,
        modifiers,
        values,
        value_linking=item.value_linking,
        negated=item.negated,
        source=item.source,
        auto_modifiers=False,
        policy=item.policy,
    )


def _split_user(item: SigmaDetectionItem) -> SigmaDetectionItem | SigmaDetection:
    """The conditions on the two UDM fields that mean the same as an item on `User`.

    An item whose values are all about one field stays one item. Otherwise each field gets one item with all the values
    that can be in one list without changing the meaning, and each other value a group of its own:

    - in a plain list, where any value may match, a value that either field may match goes in both lists, and one that
      needs both fields is a group joined with AND;
    - with |all, a value that needs both fields goes in both lists, and one that either may match is a group joined
      with OR.

    A negated item (|neq) is the opposite of the whole. Each new item is negated, and AND and OR change places between
    them, because NOT (a OR b) is (NOT a) AND (NOT b).
    """
    conditions = [_user_condition(value, item.source) for value in item.value]
    any_value = item.value_linking is not ConditionAND

    def in_list(condition: _UserCondition) -> bool:
        return condition.domain is None or condition.name is None or condition.either is any_value

    domains = [each.domain for each in conditions if each.domain is not None and in_list(each)]
    names = [each.name for each in conditions if each.name is not None and in_list(each)]
    groups = [each for each in conditions if not in_list(each)]
    if not domains and not groups:
        return _item_on(item, USER_NAME_FIELD, names)
    if not names and not groups:
        return _item_on(item, USER_DOMAIN_FIELD, domains)

    def joined(items: list[SigmaDetectionItem | SigmaDetection], any_of: bool) -> SigmaDetection:
        return SigmaDetection(items, item.source, ConditionOR if any_of is not item.negated else ConditionAND)

    parts: list[SigmaDetectionItem | SigmaDetection] = [
        _item_with(item, field, values)
        for field, values in ((USER_DOMAIN_FIELD, domains), (USER_NAME_FIELD, names))
        if values
    ]
    if not groups:
        return joined(parts, any_value)
    # pySigma can't save a detection that holds both items and groups, so each item is a group too.
    parts = [SigmaDetection([part]) for part in parts if isinstance(part, SigmaDetectionItem)]
    for group in groups:
        assert group.domain is not None and group.name is not None  # in_list() is true for any other
        parts.append(
            joined(
                [
                    _item_with(item, USER_DOMAIN_FIELD, [group.domain]),
                    _item_with(item, USER_NAME_FIELD, [group.name]),
                ],
                group.either,
            )
        )
    return joined(parts, any_value)


def _item_on(item: SigmaDetectionItem, field: str, values: list[SigmaType]) -> SigmaDetectionItem:
    """The item on another field, changed in place, because pySigma can't save an item that a step replaces."""
    if any(new is not old for new, old in zip(values, item.value, strict=True)):
        new = _item_with(item, field, values)
        item.modifiers, item.value, item.original_value = new.modifiers, new.value, new.original_value
    item.field = field
    return item


class SysmonFieldMappingTransformation(FieldMappingTransformation):
    """Maps the fields in `SYSMON_FIELDS`, splits conditions on `User`, and refuses those that can't be written.

    The mapping is built for each rule, because some rows are only about some Sysmon events (`sysmon_event_ids`). The
    fields that `|fieldref` refers to are mapped too, but `User` can't be compared with another field, because no UDM
    field holds the whole of it. A boolean on one of the fields in `_TEXT_BOOLEAN_FIELDS` becomes the text "true" or
    "false", because `additional.fields` and labels hold text. A process GUID gets the prefix that the parser stores it
    with, and it can only be compared with another process GUID. `RuleName` and `ID` can't be asked whether they are
    set.
    """

    def __init__(self):
        super().__init__({})
        self._refused: dict[str, str] = {}

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        # Only a SigmaRule gets here: IsSysmonRuleCondition is false for a correlation rule.
        event_ids = sysmon_event_ids(rule) if isinstance(rule, SigmaRule) else frozenset[str]()
        self._refused = _refused_fields(event_ids)
        self.mapping = {row.sigma: row.udm for row in _rows_for(event_ids)}
        if "User" in self._refused:
            # The name field holds another user in these events, so a rule's `fields` don't get it either.
            del self.mapping["User"]
        if self._pipeline is not None:
            self._pipeline.state[SYSMON_STEP_REASONS] = _unmapped_reasons(event_ids)
        super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | SigmaDetectionItem | None:
        source = detection_item.source
        referenced = [value.field for value in detection_item.value if isinstance(value, SigmaFieldReference)]
        for field in (detection_item.field, *referenced):
            if field is not None and (reason := self._refused.get(field)):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"{field} can't be used in a condition: {reason}", source=source
                )
        if "User" in referenced or (referenced and detection_item.field == "User"):
            raise SigmaFeatureNotSupportedByBackendError(
                f"User can't be compared with another field: {_SPLIT}, and no field holds the whole", source=source
            )
        for value in detection_item.value:
            if detection_item.field in _UNSET_REASONS and (
                isinstance(value, SigmaNull | SigmaExists)
                or (isinstance(value, SigmaString) and (not value.s or _is_only_stars(value)))
            ):
                field = detection_item.field
                raise SigmaFeatureNotSupportedByBackendError(
                    f"{field} can't be asked whether it is set: {_UNSET_REASONS[field]}", source=source
                )
        for field in referenced:
            _check_guid_comparison(detection_item.field, field, source)
        if detection_item.field in _GUID_FIELDS:
            _prefix_guids(detection_item)
        if detection_item.field == "User":
            split = _split_user(detection_item)
            if split is not detection_item:
                return split
            self.processing_item_applied(detection_item)
            return None
        if detection_item.field in _TEXT_BOOLEAN_FIELDS and detection_item.field in self.mapping:
            # Changed in the same list, because pySigma stops saving an item whose list a mapping step replaced.
            for values in (detection_item.value, detection_item.original_value or []):
                values[:] = [_bool_as_text(value) for value in values]
        return super().apply_detection_item(detection_item)


def _check_guid_comparison(field: str | None, other: str, source: SigmaRuleLocation | None) -> None:
    """A process GUID is stored with a prefix, so it can only be compared with another process GUID."""
    is_guid = [name is not None and (name in _GUID_FIELDS or name.endswith(_GUID_UDM_NAME)) for name in (field, other)]
    if is_guid[0] != is_guid[1] and (field in _GUID_FIELDS or other in _GUID_FIELDS):
        guid = field if field in _GUID_FIELDS else other
        raise SigmaFeatureNotSupportedByBackendError(
            f"{guid} can only be compared with another process GUID: Google's parser for Sysmon stores it with "
            f"{_GUID_PREFIX} in front",
            source=source,
        )


def _bool_as_text(value: SigmaType) -> SigmaType:
    return SigmaString("true" if value.boolean else "false") if isinstance(value, SigmaBool) else value


@dataclass
class IsSysmonRuleCondition(RuleProcessingCondition):
    """True for a rule about events that Sysmon records (`is_sysmon_rule`, which also says what `named` means)."""

    named: bool

    def match(self, rule: SigmaRule | SigmaCorrelationRule) -> bool:
        return isinstance(rule, SigmaRule) and is_sysmon_rule(rule, self.named)


def sysmon_items(named: bool) -> list[ProcessingItem]:
    """The steps for Sysmon's fields, new ones at each call. They must run before `secops_udm`'s field mapping.

    With `named` they run only on rules that name Sysmon.
    """
    return [
        ProcessingItem(
            identifier="secops_sysmon_field_mappings",
            transformation=SysmonFieldMappingTransformation(),
            rule_conditions=[IsSysmonRuleCondition(named)],
        )
    ]


def secops_sysmon_pipeline() -> ProcessingPipeline:
    """The pipeline to add to `secops_udm_pipeline()` when Sysmon for Windows recorded the events."""
    return ProcessingPipeline(
        name="Google SecOps Sysmon Pipeline",
        priority=10,
        items=sysmon_items(named=False),
        allowed_backends=frozenset({"secops"}),
    )
