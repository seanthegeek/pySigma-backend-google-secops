"""Pipelines for endpoint detection and response (EDR) products whose parsers store some fields in other UDM fields than
`secops_udm` maps them to (#215).

Sigma's endpoint rules, such as `category: process_creation`, don't say which product recorded the events, so the user
says so by adding that product's pipeline in front of `secops_udm`. Each product has one table (`EdrProduct`), which
holds only the fields that differ: those that Google's page for its parser stores elsewhere, and those that a condition
can't use, with the reason. One step (`EdrFieldMappingTransformation`) does the work for every table.

A parser may store one field in either of two UDM fields, depending on the event. A condition on such a field searches
both (`StoredField.or_udm`).

A pipeline changes no event type filter and adds no condition on the log type. Running its step again changes nothing,
because no table has a row for a UDM field.
"""

import dataclasses
from collections.abc import Iterable
from dataclasses import dataclass

from sigma.conditions import ConditionAND, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.modifiers import SigmaAllModifier
from sigma.processing.conditions import RuleProcessingCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaExists, SigmaExpansion, SigmaFieldReference, SigmaNull, SigmaString, SigmaType

from .event_types import names_recorder
from .transformations import _without_empty_text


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
class EdrProduct:
    """What is different about one product. `categories` are the Sigma categories its pipeline applies to. A field has
    at most one row for each category."""

    name: str
    categories: frozenset[str]
    stored: tuple[StoredField, ...]
    refused: tuple[RefusedFields, ...]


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
_NOT_A_NEW_PROCESS = _LOGGED - {"process_creation"}
_REGISTRY = _in("registry_event", "registry_add", "registry_set", "registry_delete")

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
_NO_EVENT = "Defender logs no such event"

DEFENDER = EdrProduct(
    name="Microsoft Defender for Endpoint",
    categories=_LOGGED | _NOT_LOGGED,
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
            _LOGGED,
        ),
        # "Common Fields for UDM Event Model": "category | metadata.product_event_type |", such as
        # AdvancedHunting-DeviceEvents, and "properties.ActionType | security_result.summary |".
        RefusedFields(
            ("EventID",),
            "Defender's events have no event ID. Google's parser stores the kind of event, such as FileCreated, in "
            "security_result.summary",
            _LOGGED,
        ),
        # No page has an import hash.
        RefusedFields(("imphash", "Imphash"), "Defender doesn't log import hashes", _LOGGED),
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
        # DeviceRegistryEvents: "properties.RegistryKey | target.registry.registry_key |",
        # "properties.RegistryValueName | target.registry.registry_value_name |" and "properties.RegistryValueData |
        # target.registry.registry_value_data |". How Defender writes keys and numbers is from published samples of its
        # logs and from Microsoft's sample queries. `NewName` is the new `TargetObject` after a rename.
        RefusedFields(
            ("TargetObject", "NewName"),
            "Google's parser for Defender stores the key in target.registry.registry_key and the name of the value in "
            "target.registry.registry_value_name, and Defender writes HKEY_LOCAL_MACHINE where Sigma rules have HKLM",
            _REGISTRY,
        ),
        RefusedFields(
            ("Details",),
            "Defender logs a number as 1, where Sigma rules have DWORD (0x00000001). Google's parser stores the data "
            "in target.registry.registry_value_data",
            _REGISTRY,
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
        RefusedFields(("Image", "Device"), _NO_EVENT, _in("raw_access_thread")),
        RefusedFields(("Image", "Type"), _NO_EVENT, _in("process_tampering")),
        # DeviceFileEvents: "If the properties.ActionType log field value is equal to FileCreated, then the
        # metadata.event_type UDM field is set to FILE_CREATION." and "properties.AdditionalFields.FileType |
        # target.file.file_type | If the properties.AdditionalFields.FileType log field value is equal to
        # PortableExecutable, then the target.file.file_type UDM field is set to FILE_TYPE_PE_EXE."
        RefusedFields(
            ("TargetFilename",),
            "Defender has no separate event for a new program file. It logs a FileCreated event, and Google's parser "
            "sets target.file.file_type to FILE_TYPE_PE_EXE",
            _in("file_executable_detected"),
        ),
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


class EdrFieldMappingTransformation(FieldMappingTransformation):
    """Maps the fields that a product's parser stores elsewhere, and refuses conditions on those in `refused`.

    Both are chosen for each rule by its category. The fields that `|fieldref` refers to are treated as the fields of
    conditions are.

    A field that is stored in either of two UDM fields is searched in both, and can't be compared with another field. In
    a rule's `fields` it becomes both names, so a correlation rule that groups by it or counts its values is an error:
    the correlation code finds two names where it needs one.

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

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        # Only a SigmaRule gets here: IsEndpointRuleCondition is false for a correlation rule.
        self._category = (rule.logsource.category or "") if isinstance(rule, SigmaRule) else ""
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
        super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | SigmaDetectionItem | None:
        referenced = [value.field for value in detection_item.value if isinstance(value, SigmaFieldReference)]
        self._check((detection_item.field, *referenced), detection_item)
        if referenced:
            self._check_comparison((detection_item.field, *referenced), detection_item)
        udm = self.mapping.get(detection_item.field)
        if isinstance(udm, list):
            # As pySigma's own mapping does. Its strict_field_mapping_failure step refuses a field without this.
            if self._pipeline is not None:
                self._pipeline.field_mappings.add_mapping(detection_item.field, udm)
            return _in_either_field(detection_item, udm)
        return super().apply_detection_item(detection_item)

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
