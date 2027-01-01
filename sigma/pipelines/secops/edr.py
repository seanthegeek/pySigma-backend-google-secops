"""Pipelines for endpoint detection and response (EDR) products whose parsers store some fields in other UDM fields than
`secops_udm` maps them to (#215).

Sigma's endpoint rules, such as `category: process_creation`, don't say which product recorded the events, so the user
says so by adding that product's pipeline in front of `secops_udm`. Each product has one table (`EdrProduct`), which
holds only what differs: the fields that Google's page for its parser stores elsewhere, those that a condition can't
use, with the reason, the fields of registry events, the UDM event types of the product's events, and the categories for
which it has no event. One step (`EdrFieldMappingTransformation`) does the work for every table.

A parser may store one field in either of two UDM fields, depending on the event. A condition on such a field searches
both (`StoredField.or_udm`). The path in a registry event is in two fields at once, the key and the name of the value,
and a condition on it searches both as one text (`RegistryFields`). `registry.py` says what such a condition looks for,
and what one on the data of a registry value does.

The event types replace the ones `secops_udm` gives a rule, and where they have other events too, the rule also gets a
condition on the product's own name for the event. `secops_udm` writes both. A rule with its own `event_types` gets
neither. A pipeline adds no condition on the log type. Running its step again changes nothing, because no table has a
row for a UDM field.
"""

import dataclasses
from collections.abc import Iterable
from dataclasses import dataclass

from sigma.conditions import ConditionAND, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.modifiers import (
    SigmaAllModifier,
    SigmaContainsModifier,
    SigmaEndswithModifier,
    SigmaModifier,
    SigmaStartswithModifier,
)
from sigma.processing.conditions import RuleProcessingCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import (
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaString,
    SigmaType,
)

from .event_types import (
    EventNameField,
    EventNames,
    RecordedEvents,
    is_registry_rename_rule,
    names_recorder,
    record_events_of_recorder,
)
from .firewall import _asks_if_set
from .registry import PathReader, RegistryPath, read_data
from .transformations import _without_empty_text, own_event_types

_WILDCARD_MODIFIERS: tuple[type[SigmaModifier], ...] = (
    SigmaContainsModifier,
    SigmaStartswithModifier,
    SigmaEndswithModifier,
)


@dataclass(frozen=True)
class StoredField:
    """A Sigma field that the product's parser stores in `udm`, in rules of these Sigma categories.

    With `or_udm` the parser stores it in one of the two, depending on the event, so a condition searches both
    (`_in_either_field`).
    """

    sigma: str
    udm: str
    categories: frozenset[str]
    or_udm: str | None = None


@dataclass(frozen=True)
class RefusedFields:
    """Sigma fields that a condition can't use in rules of these Sigma categories, and why. The reason is the end of an
    error message."""

    sigma: tuple[str, ...]
    reason: str
    categories: frozenset[str]


@dataclass(frozen=True)
class RegistryFields:
    """Where the product's parser stores what Sigma's registry rules look for, in rules of these Sigma categories.

    `key` and `name` hold the path (`TargetObject`, and `NewName` after a rename), and `old_key` and `old_name` the path
    before a rename (`TargetObject` in a rule that is only about renames). `data` holds the data of the value
    (`Details`), and `numbers` the data when it is a number, as decimal digits. It can be the same field. With
    `default_is_unnamed`, the default value of a key has an empty name, where Sysmon writes "(Default)".
    """

    key: str
    name: str
    old_key: str
    old_name: str
    data: str
    numbers: str
    categories: frozenset[str]
    default_is_unnamed: bool = False


@dataclass(frozen=True)
class LoggedEvents:
    """The events the product logs for these Sigma categories.

    `event_types` are the UDM event types that Google's page gives them. When the page gives a type to many other events
    too, `names` has the product's own names of the events, and a rule also searches for those.
    """

    categories: frozenset[str]
    event_types: frozenset[str]
    names: tuple[str, ...] = ()


@dataclass(frozen=True)
class NotLogged:
    """Sigma categories for which the product has no event of its own, so their rules are refused, and why. The reason
    is the end of an error message."""

    categories: frozenset[str]
    reason: str


@dataclass(frozen=True)
class EdrProduct:
    """What is different about one product.

    `categories` are the Sigma categories its pipeline applies to. Each has one row in `events` or in `not_logged`. A
    field has at most one row for each category. `event_name_field` is the UDM field that has the product's own name of
    an event.
    """

    name: str
    categories: frozenset[str]
    stored: tuple[StoredField, ...]
    refused: tuple[RefusedFields, ...]
    events: tuple[LoggedEvents, ...]
    not_logged: tuple[NotLogged, ...] = ()
    event_name_field: EventNameField = "metadata.product_event_type"
    registry: RegistryFields | None = None


def _in(*categories: str) -> frozenset[str]:
    return frozenset(categories)


# ---------------------------------------------------------------------------------------------------------------------
# Microsoft Defender for Endpoint (#215)
# ---------------------------------------------------------------------------------------------------------------------

# The quotes are from the page of the MICROSOFT_DEFENDER_ENDPOINT parser
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint, last updated
# 2026-12-24, read 2026-12-28), as "Log field | UDM mapping | Logic". It has a table for each of Defender's own tables,
# such as DeviceProcessEvents, and the comments name the one. What Defender logs is from Microsoft's page for the same
# table (https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table and so on, read
# 2026-12-28). None of this has been checked on real Defender events.
#
# The process that acts (Microsoft's InitiatingProcess...) is in `principal`, in every table.

# The categories for which Defender logs events, and those for which it has no event of their own. The page and
# Microsoft's name none for reading a raw disk or for a changed process image. A new program file is an ordinary
# FileCreated event, and only its file type tells it apart (see `file_executable_detected` below).
_LOGGED = _in(
    "process_creation",
    "file_event",
    "file_change",
    "file_rename",
    "file_delete",
    "file_access",
    "create_stream_hash",
    "registry_event",
    "registry_add",
    "registry_set",
    "registry_delete",
    "registry_rename",
    "network_connection",
    "dns_query",
    "image_load",
    "driver_load",
    "pipe_created",
    "create_remote_thread",
    "process_access",
    "wmi_event",
)
_NOT_LOGGED = _in("raw_access_thread", "process_tampering", "file_executable_detected")
_ALL = _LOGGED | _NOT_LOGGED
_NOT_A_NEW_PROCESS = _ALL - {"process_creation"}
_REGISTRY = _in("registry_event", "registry_add", "registry_set", "registry_delete", "registry_rename")

_PRINCIPAL_USER = (
    "Google's parser for Defender stores the domain and the name in two fields, principal.administrative_domain and "
    "principal.user.userid"
)
_PARENT_FILE_NAME = (
    "Defender logs the file name of the parent process, usually without its path. Google's parser stores it in "
    "principal.process.parent_process.file.names"
)
# The page keeps the whole text of a table's AdditionalFields column, which may hold these values, in one field:
# "properties.AdditionalFields | additional.fields[additional_fields] |".
_NO_FIELD = "Google's page for the Defender parser has no field of its own for it"
_ACTING_PROCESS_ID = (
    "Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of the process in "
    'additional.fields["InitiatingProcessUniqueId"]'
)

DEFENDER = EdrProduct(
    name="Microsoft Defender for Endpoint",
    categories=_ALL,
    stored=(
        # DeviceProcessEvents: "properties.FolderPath | target.file.full_path | If the properties.FolderPath log field
        # value matches the regular expression pattern the properties.FileName log field value, then the
        # properties.FolderPath log field is mapped to the target.file.full_path UDM field. Otherwise, the
        # target.file.full_path set to %{properties.FolderPath}/%{properties.FileName}." The other columns about the new
        # process are in `target.process`. DeviceEvents has `target.process.file.full_path` instead for a list of action
        # types, among them ProcessCreatedUsingWmiQuery, which is also a PROCESS_LAUNCH event.
        StoredField("Image", "target.file.full_path", _in("process_creation"), or_udm="target.process.file.full_path"),
        # DeviceProcessEvents: "properties.ProcessIntegrityLevel |
        # target.resource.attribute.labels[process_integrity_level] |". The value is a name, such as High.
        StoredField(
            "IntegrityLevel",
            'target.resource.attribute.labels["process_integrity_level"]',
            _in("process_creation"),
        ),
        # DeviceEvents, which has CreateRemoteThreadApiCall: "properties.InitiatingProcessCommandLine |
        # principal.process.command_line |". `CommandLine` needs no row: the tables for file, network, DNS, registry,
        # pipe and image load events have the same one, and `secops_udm` maps it there in rules of those categories
        # (#224). In `create_remote_thread`, `process_access`, `driver_load` and `wmi_event` rules it doesn't.
        StoredField("SourceCommandLine", "principal.process.command_line", _in("create_remote_thread")),
        # DeviceImageLoadEvents: "properties.InitiatingProcessId | principal.process.pid |".
        StoredField("ProcessId", "principal.process.pid", _in("image_load")),
        # DeviceFileEvents: "properties.PreviousFolderPath | src.file.full_path | If the properties.PreviousFolderPath
        # log field value matches the regular expression pattern the properties.PreviousFileName log field value, then
        # the properties.PreviousFolderPath log field is mapped to the src.file.full_path UDM field. Otherwise,
        # src.file.full_path set to the %{properties.PreviousFolderPath}/%{properties.PreviousFileName}."
        StoredField("SourceFilename", "src.file.full_path", _in("file_rename")),
        # DeviceEvents: "properties.FolderPath | target.file.full_path | If the properties.ActionType log field contains
        # one of the following values: [...] Otherwise, if the properties.FolderPath log field value matches the regular
        # expression pattern the properties.FileName log field value , then properties.FolderPath log field is mapped to
        # the target.file.full_path UDM field". SensitiveFileRead, the only action type of FILE_READ, isn't in the list.
        # Rules in this category have the path in FileName.
        StoredField("FileName", "target.file.full_path", _in("file_access")),
        # DeviceNetworkEvents: "properties.RemoteUrl | target.url |". Microsoft: "URL or fully qualified domain name
        # (FQDN) that was being connected to".
        StoredField("DestinationHostname", "target.url", _in("network_connection")),
    ),
    refused=(
        # The acting process: "properties.InitiatingProcessAccountDomain | principal.administrative_domain |" and
        # "properties.InitiatingProcessAccountName | principal.user.userid |". That process is the parent of a new
        # process. Two tables have conditions. DeviceFileEvents stores RequestAccountDomain and RequestAccountName there
        # when the event has no account of the acting process, and DeviceEvents stores the domain in
        # `target.administrative_domain` for RemoteWmiOperation and ProcessCreatedUsingWmiQuery.
        RefusedFields(("User",), _PRINCIPAL_USER, _NOT_A_NEW_PROCESS),
        RefusedFields(("ParentUser",), _PRINCIPAL_USER, _in("process_creation")),
        RefusedFields(("SourceUser",), _PRINCIPAL_USER, _in("process_access")),
        # DeviceProcessEvents: "properties.AccountDomain | target.administrative_domain |" and
        # "properties.AccountName | target.user.userid |".
        RefusedFields(
            ("User",),
            "Google's parser for Defender stores the domain and the name in two fields, target.administrative_domain "
            "and target.user.userid",
            _in("process_creation"),
        ),
        # DeviceProcessEvents: "properties.AdditionalFields.ProcessCurrentWorkingDirectory |
        # additional.fields[ProcessCurrentWorkingDirectory] |". Microsoft's pages don't describe it. The published
        # samples of Defender's logs that were looked at have it only for Linux and macOS processes.
        RefusedFields(
            ("CurrentDirectory",),
            "Defender is known to log it only for Linux and macOS processes, and Google's parser stores it in "
            'additional.fields["ProcessCurrentWorkingDirectory"]',
            _in("process_creation"),
        ),
        # DeviceProcessEvents: "properties.LogonId | network.session_id |". Microsoft gives the type long, and Sysmon
        # writes hexadecimal text.
        RefusedFields(
            ("LogonId",),
            "Defender logs a decimal number, such as 999, where Sigma rules have 0x3e7. Google's parser stores it in "
            "network.session_id",
            _in("process_creation"),
        ),
        # DeviceProcessEvents: "properties.ProcessVersionInfoProductVersion |
        # additional.fields[process_version_info_product_version] |".
        RefusedFields(
            ("FileVersion",),
            "Defender logs the version of the product instead, which can differ. Google's parser stores it in "
            'additional.fields["process_version_info_product_version"]',
            _in("process_creation"),
        ),
        # DeviceProcessEvents: "properties.ProcessUniqueId | additional.fields[ProcessUniqueId] |". Microsoft: "this is
        # equal to the Process Start Key in Windows devices".
        RefusedFields(
            ("ProcessGuid",),
            "Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of a process in "
            'additional.fields["ProcessUniqueId"]',
            _in("process_creation"),
        ),
        # DeviceProcessEvents and DeviceImageLoadEvents: "properties.InitiatingProcessUniqueId |
        # additional.fields[InitiatingProcessUniqueId] |". The parser's change log of 2025-05-13 says that both IDs were
        # removed from `product_specific_process_id`, where `secops_udm` looks for them.
        RefusedFields(("ParentProcessGuid",), _ACTING_PROCESS_ID, _in("process_creation")),
        RefusedFields(("ProcessGuid",), _ACTING_PROCESS_ID, _in("image_load")),
        # "Common Fields for UDM Event Model": "| metadata.product_name | The metadata.product_name UDM field is set to
        # Microsoft Defender for Endpoint."
        RefusedFields(
            ("Provider_Name",),
            "Defender's events don't come from a Windows event provider",
            _ALL,
        ),
        # "Common Fields for UDM Event Model": "category | metadata.product_event_type |", such as
        # AdvancedHunting-DeviceEvents, and "properties.ActionType | security_result.summary |".
        RefusedFields(
            ("EventID",),
            "Defender's events have no event ID. Google's parser stores the kind of event, such as FileCreated, in "
            "security_result.summary",
            _ALL,
        ),
        # No page has an import hash.
        RefusedFields(("imphash", "Imphash"), "Defender doesn't log import hashes", _ALL),
        # All tables: "properties.InitiatingProcessParentFileName | principal.process.parent_process.file.names |".
        # Microsoft: "Name of the parent process that spawned the process responsible for the event", and for
        # DeviceEvents "Name or full path". In a process creation the acting process is the parent, whose path and
        # command line are where `secops_udm` maps them.
        RefusedFields(("ParentImage",), _PARENT_FILE_NAME, _NOT_A_NEW_PROCESS),
        RefusedFields(("SourceParentImage",), _PARENT_FILE_NAME, _in("create_remote_thread")),
        RefusedFields(
            ("ParentCommandLine",),
            "Defender doesn't log the command line of the parent process for these events",
            _NOT_A_NEW_PROCESS,
        ),
        # DeviceNetworkEvents has a row for `network.direction` only for most of the action types whose names end with
        # Inspected (not NetworkSignatureInspected), ConnectionAttempt and ConnectionAcknowledged, such as
        # "ConnectionAttempt |
        # properties.AdditionalFields.direction | network.direction | If the properties.AdditionalFields.direction log
        # field value is equal to In, then the network.direction UDM field is set to INBOUND. [...]"
        RefusedFields(
            ("Initiated",),
            "Google's page for the Defender parser gives a direction only for some connection events, and not for "
            "ConnectionSuccess. The kind of connection is in security_result.summary",
            _in("network_connection"),
        ),
        RefusedFields(("SourceIsIpv6",), _NO_FIELD, _in("network_connection")),
        # DeviceEvents: "properties.AdditionalFields.DnsQueryString | target.hostname | If the properties.DeviceName log
        # field value is empty and the properties.RemoteDeviceName log field value is empty, then the
        # properties.AdditionalFields.DnsQueryString log field is mapped to the target.hostname UDM field." Its action
        # types with the event type NETWORK_DNS are DnsQueryRequest and DnsQueryResponse. DeviceNetworkEvents has
        # "DnsConnectionInspected | properties.AdditionalFields.query | network.dns.questions.name |", but its events
        # have the type NETWORK_CONNECTION, which the filter of a `dns_query` rule leaves out.
        RefusedFields(
            ("QueryName",),
            "Google's parser for Defender stores the name in a DnsQueryRequest or DnsQueryResponse event, in "
            "target.hostname, only when the event names no device",
            _in("dns_query"),
        ),
        # DeviceEvents has two rows that disagree: "properties.InitiatingProcessFolderPath |
        # principal.process.file.full_path | [...]", without a condition on the event, and
        # "properties.InitiatingProcessFolderPath, properties.InitiatingProcessFileName |
        # intermediary.process.file.full_path | [...] if the properties.ActionType log field value contains one of the
        # following values: DnsQueryResponse DnsQueryRequest then [...]"
        RefusedFields(
            ("Image",),
            "Google's page for the Defender parser gives two fields for it, principal.process.file.full_path and "
            "intermediary.process.file.full_path",
            _in("dns_query"),
        ),
        # Microsoft's page for DeviceImageLoadEvents has none of these for the loaded file. Its version information
        # (InitiatingProcessVersionInfo...) is about the program that loads it.
        RefusedFields(
            ("Signed", "SignatureStatus", "Signature", "OriginalFileName", "Description", "Product", "Company"),
            "Defender doesn't log it for a loaded file",
            _in("image_load"),
        ),
        # DeviceEvents: "properties.AdditionalFields.PipeName | target.file.full_path | If the properties.ActionType log
        # field value is equal to NamedPipeEvent, then the properties.AdditionalFields.PipeName log field is mapped to
        # the target.file.full_path UDM field." The prefix is in published samples of Defender's logs.
        RefusedFields(
            ("PipeName",),
            "Defender writes \\Device\\NamedPipe in front of the name. Google's parser stores it in "
            "target.file.full_path",
            _in("pipe_created"),
        ),
        # DeviceEvents has no row for any of them.
        RefusedFields(
            ("StartModule", "StartAddress", "StartFunction", "TargetParentProcessId"),
            _NO_FIELD,
            _in("create_remote_thread"),
        ),
        # `TargetImage` stays where `secops_udm` maps it, `target.process.file.full_path`, which DeviceEvents has for
        # OpenProcessApiCall. DeviceProcessEvents also gives an ActionType that matches "(?i)OpenProcess" the type
        # PROCESS_OPEN, and stores its path in `target.file.full_path`.
        #
        # DeviceEvents: "properties.AdditionalFields.DesiredAccess | additional.fields[DesiredAccess] |". The form of
        # the number is from published samples of Defender's logs.
        RefusedFields(
            ("GrantedAccess",),
            "Defender logs the access that was asked for, as a decimal number, such as 5136 for 0x1410. Google's "
            'parser stores it in additional.fields["DesiredAccess"]',
            _in("process_access"),
        ),
        RefusedFields(("CallTrace",), _NO_FIELD, _in("process_access")),
        # DeviceFileEvents: "properties.AdditionalFields.FileStreamName | additional.fields[FileStreamName] |", and
        # `properties.FolderPath` in `target.file.full_path`.
        RefusedFields(
            ("TargetFilename",),
            "Google's parser for Defender stores the file in target.file.full_path and the name of the stream in "
            'additional.fields["FileStreamName"], where Sigma rules have both in one text',
            _in("create_stream_hash"),
        ),
        RefusedFields(("Contents",), _NO_FIELD, _in("create_stream_hash")),
        RefusedFields(
            ("Hash",),
            "Sigma rules look for an import hash here, and Defender doesn't log one",
            _in("create_stream_hash"),
        ),
        # DeviceEvents: "properties.AdditionalFields.Consumer | additional.fields[Consumer] |".
        RefusedFields(
            ("Destination",),
            "Google's parser for Defender stores the WMI consumer in additional.fields[\"Consumer\"], and it isn't "
            "documented whether that has the command that Sigma rules look for here",
            _in("wmi_event"),
        ),
    ),
    # "Common Fields for UDM Event Model": "properties.ActionType | security_result.summary |".
    event_name_field="security_result.summary",
    # DeviceEvents has its types in a table of its own, "DeviceEvents Event Identifier to Event Type", quoted here as
    # "Event Identifier | Event Type". The page also has a table of the types that changed, "UDM Mapping Delta", and the
    # types here are the new ones.
    events=(
        # DeviceProcessEvents: "properties.ActionType | metadata.event_type | If the properties.ActionType log field
        # value matches the regular expression pattern (?i)ProcessCreated, then the metadata.event_type UDM field is set
        # to PROCESS_LAUNCH. [...]" DeviceEvents: "ProcessCreatedUsingWmiQuery | PROCESS_LAUNCH".
        LoggedEvents(_in("process_creation"), _in("PROCESS_LAUNCH")),
        # DeviceFileEvents: "properties.ActionType | metadata.event_type | If the properties.ActionType log field value
        # is equal to FileCreated, then the metadata.event_type UDM field is set to FILE_CREATION. Otherwise, if the
        # properties.ActionType log field value is equal to FileDeleted, then the metadata.event_type UDM field is set
        # to FILE_DELETION. Otherwise, if the properties.ActionType log field value is equal to FileModified, then the
        # metadata.event_type UDM field is set to FILE_MODIFICATION. Otherwise, if the properties.ActionType log field
        # value is equal to FileRenamed, then the metadata.event_type UDM field is set to FILE_MOVE."
        LoggedEvents(_in("file_event"), _in("FILE_CREATION")),
        LoggedEvents(_in("file_delete"), _in("FILE_DELETION")),
        LoggedEvents(_in("file_rename"), _in("FILE_MOVE")),
        # The page has the name of a stream among the fields of DeviceFileEvents, but doesn't say which events have it.
        # Sigma's category is about the creation of a stream, so the type is that of FileCreated.
        LoggedEvents(_in("create_stream_hash"), _in("FILE_CREATION")),
        # DeviceEvents: "FileTimestampModificationEvent | FILE_MODIFICATION". FileModified has the same type (above).
        LoggedEvents(_in("file_change"), _in("FILE_MODIFICATION")),
        # DeviceEvents: "SensitiveFileRead | FILE_READ".
        LoggedEvents(_in("file_access"), _in("FILE_READ")),
        # DeviceRegistryEvents: "properties.ActionType | metadata.event_type | If the properties.ActionType log field
        # value matches the regular expression pattern (?i)RegistryKeyCreated, then the metadata.event_type UDM field is
        # set to REGISTRY_CREATION. Otherwise, [...] (?i)RegistryKeyDeleted, [...] REGISTRY_DELETION. Otherwise, [...]
        # (?i)RegistryKeyRenamed, [...] REGISTRY_MODIFICATION. Otherwise, [...] (?i)RegistryValueDeleted, [...]
        # REGISTRY_DELETION. Otherwise, [...] (?i)RegistryValueSet, [...] REGISTRY_MODIFICATION. Otherwise, the
        # metadata.event_type UDM field is set to REGISTRY_UNCATEGORIZED." The page names no event with that last type.
        LoggedEvents(_in("registry_add"), _in("REGISTRY_CREATION")),
        LoggedEvents(_in("registry_delete"), _in("REGISTRY_DELETION")),
        LoggedEvents(_in("registry_set", "registry_rename"), _in("REGISTRY_MODIFICATION")),
        LoggedEvents(_in("registry_event"), _in("REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION")),
        # DeviceNetworkEvents: "| metadata.event_type | The metadata.event_type UDM field is set to NETWORK_CONNECTION."
        LoggedEvents(_in("network_connection"), _in("NETWORK_CONNECTION")),
        # DeviceEvents: "DnsQueryRequest | NETWORK_DNS" and "DnsQueryResponse | NETWORK_DNS".
        LoggedEvents(_in("dns_query"), _in("NETWORK_DNS")),
        # DeviceImageLoadEvents: "properties.ActionType | metadata.event_type | If the properties.ActionType log field
        # value is equal to ImageLoaded, then the metadata.event_type UDM field is set to PROCESS_MODULE_LOAD."
        # DeviceEvents: "DriverLoad | PROCESS_MODULE_LOAD".
        LoggedEvents(_in("image_load", "driver_load"), _in("PROCESS_MODULE_LOAD")),
        # DeviceEvents: "OpenProcessApiCall | PROCESS_OPEN". DeviceProcessEvents: "[...] Otherwise, if the
        # properties.ActionType log field value matches the regular expression pattern (?i)OpenProcess, then the
        # metadata.event_type UDM field is set to PROCESS_OPEN."
        LoggedEvents(_in("process_access"), _in("PROCESS_OPEN")),
        # DeviceEvents gives PROCESS_UNCATEGORIZED to more than 20 action types.
        # "CreateRemoteThreadApiCall | PROCESS_UNCATEGORIZED"
        LoggedEvents(_in("create_remote_thread"), _in("PROCESS_UNCATEGORIZED"), ("CreateRemoteThreadApiCall",)),
        # "NamedPipeEvent | PROCESS_UNCATEGORIZED"
        LoggedEvents(_in("pipe_created"), _in("PROCESS_UNCATEGORIZED"), ("NamedPipeEvent",)),
        # "WmiBindEventFilterToConsumer | PROCESS_UNCATEGORIZED"
        LoggedEvents(_in("wmi_event"), _in("PROCESS_UNCATEGORIZED"), ("WmiBindEventFilterToConsumer",)),
    ),
    not_logged=(
        NotLogged(_in("raw_access_thread", "process_tampering"), "Defender logs no such event"),
        # DeviceFileEvents: FileCreated above, and "properties.AdditionalFields.FileType | target.file.file_type | If
        # the properties.AdditionalFields.FileType log field value is equal to PortableExecutable, then the
        # target.file.file_type UDM field is set to FILE_TYPE_PE_EXE."
        NotLogged(
            _in("file_executable_detected"),
            "Defender has no separate event for a new program file. It logs a FileCreated event, and Google's parser "
            "sets target.file.file_type to FILE_TYPE_PE_EXE, which a file_event rule can search for",
        ),
    ),
    # DeviceRegistryEvents: "properties.RegistryKey | target.registry.registry_key |", "properties.RegistryValueName |
    # target.registry.registry_value_name |", "properties.PreviousRegistryKey | src.registry.registry_key |",
    # "properties.PreviousRegistryValueName | src.registry.registry_value_name |" and "properties.RegistryValueData |
    # target.registry.registry_value_data |". The type of the data has its own row, "properties.RegistryValueType |
    # additional.fields[registry_value_type] |", so a number is looked for in the field of the data.
    #
    # How Defender writes keys and numbers is from published samples of its logs and from Microsoft's sample queries:
    # HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\..., HKEY_CURRENT_USER\S-1-5-21-..., and 1 for a DWORD. No sample of a
    # QWORD was found, so that it is written as a decimal number too is an assumption.
    registry=RegistryFields(
        key="target.registry.registry_key",
        name="target.registry.registry_value_name",
        old_key="src.registry.registry_key",
        old_name="src.registry.registry_value_name",
        data="target.registry.registry_value_data",
        numbers="target.registry.registry_value_data",
        categories=_REGISTRY,
    ),
)


def _asks_if_unset(value: SigmaType) -> bool:
    """Whether a value matches only a field that isn't set: null, an empty string or |exists: false."""
    if isinstance(value, SigmaExpansion):
        return all(_asks_if_unset(each) for each in value.values)
    value = _without_empty_text(value)
    return (
        isinstance(value, SigmaNull)
        or (isinstance(value, SigmaString) and not value.s)
        or (isinstance(value, SigmaExists) and not value.exists)
    )


def _in_either_field(item: SigmaDetectionItem, fields: Iterable[str]) -> SigmaDetection:
    """The conditions on several UDM fields that mean the same as an item on a field that is stored in one of them.

    A value matches when it matches in any of the fields, but the field isn't set only when none of them is. pySigma's
    own mapping to several fields joins such a condition with OR, which is wrong for that (since 2.6.0 it joins only
    those of a `|neq` item with AND).

    Each UDM field gets one item with all the values that can be in one list without changing the meaning: in a plain
    list the ordinary values, and with |all those that ask whether the field isn't set. Each other value becomes a group
    with one item for each UDM field. A negated item (|neq) is the opposite of the whole: each new item is negated, and
    AND and OR change places between them, as in `_split_user` (sysmon.py).

    A |re pattern that also matches the empty string finds every event, because one of the fields is always empty. No
    SigmaHQ rule has one on such a field.
    """
    values: list[SigmaType] = item.value or [SigmaNull()]
    # What to_dict() saves. A step of the user's that added or removed values without changing original_value leaves no
    # way to tell which value each came from, and then the rule can't be saved.
    originals = item.original_value if item.value else values
    if originals is not None and len(originals) != len(values):
        originals = None
    any_value = item.value_linking is not ConditionAND

    def on(field: str, positions: list[int]) -> SigmaDetectionItem:
        modifiers = [each for each in item.modifiers if len(positions) > 1 or each is not SigmaAllModifier]
        # auto_modifiers=False: the values already carry the item's modifiers, which mustn't be applied twice.
        new = dataclasses.replace(
            item, field=field, modifiers=modifiers, value=[values[at] for at in positions], auto_modifiers=False
        )
        new.original_value = None if originals is None else [originals[at] for at in positions]
        return new

    def joined(parts: list[SigmaDetectionItem | SigmaDetection], any_of: bool) -> SigmaDetection:
        return SigmaDetection(parts, item.source, ConditionOR if any_of is not item.negated else ConditionAND)

    in_one_list: list[int] = []
    apart: list[int] = []
    for at, value in enumerate(values):
        (in_one_list if _asks_if_unset(value) is not any_value else apart).append(at)
    parts: list[SigmaDetectionItem | SigmaDetection] = [on(field, in_one_list) for field in fields if in_one_list]
    groups = [joined([on(field, [at]) for field in fields], not any_value) for at in apart]
    if not groups:
        return joined(parts, any_value)
    if not parts and len(groups) == 1:
        return groups[0]
    # pySigma can't save a detection that holds both items and groups, so each item is a group too.
    return joined([*(SigmaDetection([part]) for part in parts), *groups], any_value)


def _without_repeated_numbers(read: list[tuple[SigmaType, bool]], numbers_apart: bool) -> list[tuple[SigmaType, bool]]:
    """What `read_data` gave, without a number that is already in the list, whether the rule has it in Sysmon's form, as
    a number or as text. With `numbers_apart` the product stores numbers in a field of their own. Then one that was in
    Sysmon's form is looked for in another field than the others, so it isn't the same condition."""
    seen: set[tuple[str, bool]] = set()
    kept: list[tuple[SigmaType, bool]] = []
    for value, is_number in read:
        if is_number or (isinstance(value, SigmaString | SigmaNumber) and str(value).isdecimal()):
            condition = (str(value), is_number and numbers_apart)
            if condition in seen:
                continue
            seen.add(condition)
        kept.append((value, is_number))
    return kept


def _data_and_numbers(
    item: SigmaDetectionItem, values: list[SigmaType], are_numbers: list[bool], registry: RegistryFields
) -> SigmaDetection:
    """The conditions on the data of a registry value when the product stores a number in a field of its own.

    `values` are the item's, already read by `read_data`. A number is looked for in the field of the numbers, and other
    text in that of the data. A value that asks whether there is data is about both.
    """
    any_value = item.value_linking is not ConditionAND
    data: list[SigmaType] = []
    numbers: list[SigmaType] = []
    both: list[SigmaType] = []
    for value, is_number in zip(values, are_numbers, strict=True):
        (numbers if is_number else both if _asks_if_set(value) else data).append(value)

    def on(field: str, some: list[SigmaType]) -> SigmaDetectionItem:
        modifiers = [each for each in item.modifiers if len(some) > 1 or each is not SigmaAllModifier]
        new = dataclasses.replace(item, field=field, modifiers=modifiers, value=some, auto_modifiers=False)
        new.original_value = some.copy()
        return new

    parts: list[SigmaDetectionItem | SigmaDetection] = [
        SigmaDetection([on(field, some)])
        for field, some in ((registry.numbers, numbers), (registry.data, data))
        if some
    ]
    if both:
        parts.append(_in_either_field(on(registry.data, both), (registry.data, registry.numbers)))
    return SigmaDetection(parts, item.source, ConditionOR if any_value is not item.negated else ConditionAND)


class EdrFieldMappingTransformation(FieldMappingTransformation):
    """Maps the fields that a product's parser stores elsewhere, refuses conditions on those in `refused`, and records
    which of the product's events a rule is about.

    All are chosen for each rule by its category. `SetRuleEventSourceTransformation` uses the recorded events in place
    of the event types from the log source. A rule in a category in `not_logged` is refused as a whole. A rule with its
    own `event_types` says itself which events it is about, so nothing is recorded for it, and its category isn't
    refused. The fields that `|fieldref` refers to are treated as the fields of conditions are.

    A field that is stored in either of two UDM fields is searched in both, and can't be compared with another field. In
    a rule's `fields` it becomes both names, so a correlation rule that groups by it or counts its values is an error:
    the correlation code finds two names where it needs one. The same is true of a registry path (`TargetObject` and
    `NewName`), whose condition becomes one on both fields together (`registry.py`).

    A refused field that the rule only lists in its `fields` isn't an error. It stays as it is, and `secops_udm` maps it
    if it can, as it does with the refused fields of `sysmon.py` that have no UDM field there. The same happens to one
    in a correlation rule's `group-by`, aliases or `field`, because their names are looked up through a base rule's
    `fields`.
    """

    def __init__(self, product: EdrProduct):
        super().__init__({})
        self._product = product
        self._category = ""
        self._refused: dict[str, str] = {}
        self._registry: RegistryFields | None = None
        self._paths: dict[str, tuple[str, str]] = {}

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        # Only a SigmaRule gets here: IsEndpointRuleCondition is false for a correlation rule.
        self._category = (rule.logsource.category or "") if isinstance(rule, SigmaRule) else ""
        if isinstance(rule, SigmaRule) and own_event_types(rule) is None:
            self._choose_events(rule)
        self.mapping = {
            row.sigma: row.udm if row.or_udm is None else [row.udm, row.or_udm]
            for row in self._product.stored
            if self._category in row.categories
        }
        self._refused = {
            field: row.reason
            for row in self._product.refused
            if self._category in row.categories
            for field in row.sigma
        }
        self._choose_registry_fields(rule)
        super().apply(rule)

    def _choose_registry_fields(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        registry = self._product.registry
        self._registry = registry if registry is not None and self._category in registry.categories else None
        self._paths = {}
        if self._registry is None:
            return
        new = (self._registry.key, self._registry.name)
        old = (self._registry.old_key, self._registry.old_name)
        renames = isinstance(rule, SigmaRule) and is_registry_rename_rule(rule)
        self._paths = {"TargetObject": old if renames else new, "NewName": new}
        self.mapping |= {field: list(path) for field, path in self._paths.items()}
        data, numbers = self._registry.data, self._registry.numbers
        self.mapping["Details"] = data if data == numbers else [data, numbers]

    def _choose_events(self, rule: SigmaRule) -> None:
        for refused in self._product.not_logged:
            if self._category in refused.categories:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"A rule in the category {self._category} can't be converted when {self._product.name} recorded "
                    f"the events: {refused.reason}",
                    source=rule.source,
                )
        for row in self._product.events:
            if self._category in row.categories:
                names = EventNames(self._product.event_name_field, row.names) if row.names else None
                record_events_of_recorder(rule, RecordedEvents(row.event_types, names))

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | SigmaDetectionItem | None:
        referenced = [value.field for value in detection_item.value if isinstance(value, SigmaFieldReference)]
        self._check((detection_item.field, *referenced), detection_item)
        if referenced:
            self._check_comparison((detection_item.field, *referenced), detection_item)
        field = detection_item.field
        udm = self.mapping.get(field)
        if self._registry is not None and field is not None and (field in self._paths or field == "Details"):
            self._record_mapping(field, udm)
            if field in self._paths:
                return self._read_path(detection_item, field, *self._paths[field])
            return self._read_details(detection_item, self._registry)
        if isinstance(udm, list):
            self._record_mapping(field, udm)
            return _in_either_field(detection_item, udm)
        return super().apply_detection_item(detection_item)

    def _record_mapping(self, field: str | None, udm: str | list[str] | None) -> None:
        """As pySigma's own mapping does. Its strict_field_mapping_failure step refuses a field without this."""
        if self._pipeline is not None and udm is not None:
            self._pipeline.field_mappings.add_mapping(field, udm)

    def _subject(self, field: str) -> str:
        """The start of an error message about the value of a field."""
        return f"{field} can't be converted when {self._product.name} recorded the events"

    def _read_path(self, item: SigmaDetectionItem, field: str, key: str, name: str) -> None:
        """Change a condition on a registry path into one on the key and the name of the value together."""
        default_is_unnamed = self._registry is not None and self._registry.default_is_unnamed
        reader = PathReader(self._subject(field), name, default_is_unnamed, item.source)
        old = item.value
        item.field = key
        item.value = reader.read(old, any_value=item.value_linking is not ConditionAND)
        if any(isinstance(value, RegistryPath) for value in item.value):
            # What to_dict() saves, so that it raises an error for a RegistryPath.
            item.original_value = item.value.copy()
        self.processing_item_applied(item)

    def _read_details(self, item: SigmaDetectionItem, registry: RegistryFields) -> SigmaDetection | None:
        """Change a condition on the data of a registry value into one on what the product stores."""
        # pySigma reads an empty list as null, but not once its values are split between two fields.
        old = item.value or [SigmaNull()]
        read = [read_data(value, self._subject("Details"), item.source) for value in old]
        values = [value for value, _ in read]
        if any(new is not before for new, before in zip(values, old, strict=True)):
            # A list may have a number in Sysmon's form and also as the product writes it.
            read = _without_repeated_numbers(read, numbers_apart=registry.numbers != registry.data)
            values = [value for value, _ in read]
            # What to_dict() saves. The new values already have the item's wildcards, and a number must not get them
            # when the saved rule is read.
            item.original_value = values.copy()
            item.modifiers = [each for each in item.modifiers if each not in _WILDCARD_MODIFIERS]
        if registry.numbers != registry.data:
            return _data_and_numbers(item, values, [is_number for _, is_number in read], registry)
        item.field = registry.data
        item.value = values
        self.processing_item_applied(item)
        return None

    def _check(self, fields: Iterable[str | None], detection_item: SigmaDetectionItem) -> None:
        for field in fields:
            if field is not None and (reason := self._refused.get(field)):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"{field} can't be used in a condition in the category {self._category} when {self._product.name} "
                    f"recorded the events: {reason}",
                    source=detection_item.source,
                )

    def _check_comparison(self, fields: Iterable[str | None], detection_item: SigmaDetectionItem) -> None:
        for field in fields:
            if field in self._paths:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"{field} can't be compared with another field in the category {self._category} when "
                    f"{self._product.name} recorded the events: Google's parser stores the key in "
                    f"{self._paths[field][0]} and the name of the value in {self._paths[field][1]}, so there is no one "
                    "field to compare",
                    source=detection_item.source,
                )
            if isinstance(udm := self.mapping.get(field), list):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"{field} can't be compared with another field in the category {self._category} when "
                    f"{self._product.name} recorded the events: Google's parser stores it in {' or in '.join(udm)}, "
                    "depending on the event, so there is no one field to compare",
                    source=detection_item.source,
                )


@dataclass
class IsEndpointRuleCondition(RuleProcessingCondition):
    """True for a rule in one of these categories whose log source doesn't say what recorded the events
    (`names_recorder`)."""

    categories: frozenset[str]

    def match(self, rule: SigmaRule | SigmaCorrelationRule) -> bool:
        return isinstance(rule, SigmaRule) and rule.logsource.category in self.categories and not names_recorder(rule)


def _edr_pipeline(product: EdrProduct, identifier: str) -> ProcessingPipeline:
    return ProcessingPipeline(
        name=f"Google SecOps {product.name} Pipeline",
        priority=10,
        items=[
            ProcessingItem(
                identifier=identifier,
                transformation=EdrFieldMappingTransformation(product),
                rule_conditions=[IsEndpointRuleCondition(product.categories)],
            )
        ],
        allowed_backends=frozenset({"secops"}),
    )


def secops_defender_pipeline() -> ProcessingPipeline:
    """The pipeline to add to `secops_udm_pipeline()` when Microsoft Defender for Endpoint recorded the events."""
    return _edr_pipeline(DEFENDER, "secops_defender_field_mappings")
