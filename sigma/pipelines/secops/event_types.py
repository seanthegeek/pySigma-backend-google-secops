"""Which UDM event types a Sigma rule's query is filtered on, which groups of field mappings it uses, and which log
types and kind of log it searches.

The first two are separate decisions, made by separate code from separate tables, so that a change to one can't change
the other:

- **The filter.** The pipeline writes `metadata.event_type = ...` in front of the query of a rule that has event
  types and joins it to the rest with AND, so the filter must name the event type that Google's parser stores for the
  events the rule is about. Otherwise the query matches nothing. `resolve_event_types` decides it from tables that
  follow Google's parser documentation:

  - Sysmon log sources (the Sigma categories that the taxonomy maps to Sysmon event IDs, and `service: sysmon`) follow
    the WINDOWS_SYSMON parser, "Field mapping reference: Event Identifier to Event Type":
    https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon
  - Built-in Windows channels (the services in `CHANNEL_PROVIDERS`) follow the WINEVTLOG parser, "Field mapping
    reference: device event field to UDM field by EventID", which gives types by provider (the Windows component
    that wrote the event) and event ID:
    https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog
    `winevtlog_event_types.json`, generated from that page by `utils/get_winevtlog_event_types.py`, holds its rows.
    The provider is the one the rule's condition pins in `Provider_Name`, or else the channel's usual provider (#57).

  Both pages were read as last updated on 2026-12-01. Where these tables give no type for a rule, it gets no filter
  (an empty set), and the rest of the query selects the events.

- **The field mappings.** A field group is a key of `get_field_mappings()` in `mappings.py`: the Sigma-to-UDM field
  mappings used for the rule besides the common ones. `resolve_field_groups` chooses them as this fork's `main` did
  before this module (the same lookup as AttackIQ's 1.0.0, with the groups merged in sorted order, #3), from the
  `*_FIELD_GROUPS` tables below, which are 1.0.0's tables. It changes that choice only where an issue requires it:
  #51 (a name is only looked up among names of its own kind, and `firewall`, `proxy` and `webserver` are categories,
  not services), #20 (event IDs inside a list of maps are read when the rule has no others), #68 and #69
  (`category: registry_rename` is known, and a registry rename rule gets the `registry_rename` group in front of its
  others; which rules those are is under "Registry renames" in `docs/field-mappings.md`), #109 (an image load
  rule gets the `image_load` group in front of the `process` group), #108 (a process creation rule gets the
  `process_creation` group in front of the `process` group), #210 (a firewall rule that names no product in
  `PRODUCT_SOURCES` gets the `firewall` group in front of the `network` group), #227, #228 and #229 (the same for DNS,
  proxy and web server rules, with the groups `dns`, `proxy` and `webserver`), #232 (a `service: netflow` rule whose
  log source isn't in `PRODUCT_SOURCES` gets the `netflow` group), #236 (the same for a `category: network` rule with
  `service: connection` or `service: dns`, with the groups `network_connections` and `network_dns`) and #127 (a rule
  whose log source is in `PRODUCT_SOURCES` gets that product's group in front of all others). The filter decision never
  removes field mappings.
  `tests/test_event_sources_1_0_0.py` checks both against a copy of 1.0.0's tables.

`resolve_event_source` returns both. A rule's own top-level `event_types` value replaces them (see
`SetRuleEventSourceTransformation` in `transformations.py`, which also puts the groups of `add_front_groups` in front).

The log types are a third decision, which nothing in a rule but `product` and `service` changes: `log_types` reads them
from `PRODUCT_SOURCES` for the `metadata.log_type = ...` condition (#114). For Zeek, the same table gives the kind of
log for the `metadata.product_event_type = ...` condition (`product_event_types`, #129).

Google's parser for an endpoint detection and response (EDR) product gives some events other types than these tables.
The pipeline of such a product (`edr.py`) records the types for a rule with `record_events_of_recorder`, and
`SetRuleEventSourceTransformation` uses them in place of the ones `resolve_event_types` gives (#215). The field groups
stay.
"""

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from importlib import resources
from types import MappingProxyType
from typing import Literal

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import NoPlainConversionMixin, SigmaNumber, SigmaString, SigmaType

# The UDM fields in which a parser puts the name that a product itself gives to an event.
EventNameField = Literal["metadata.product_event_type", "security_result.summary"]


@dataclass(frozen=True)
class EventNames:
    """The names that a product itself gives to events, any one of which a rule looks for, and the UDM field that has
    them. They tell events apart that have the same UDM event type."""

    field: EventNameField
    names: tuple[str, ...]


@dataclass(frozen=True)
class RecordedEvents:
    """The events of one product that a rule is about: their UDM event types and, where those have other events too,
    their names (#215)."""

    event_types: frozenset[str]
    names: EventNames | None = None


@dataclass(frozen=True)
class EventSource:
    """The UDM event types for a rule's filter and the field groups for its field mappings, decided separately.

    An empty `event_types` means no `metadata.event_type` filter is written. `field_groups` are keys of
    `get_field_mappings()`, usually one. When there are several, their mappings are merged, and where two map the same
    field differently, the earlier group in the tuple wins. An empty tuple means only the common mappings apply.

    `event_names` are written as one more condition next to the filter. Only the pipeline of an EDR product gives them.
    """

    event_types: frozenset[str]
    field_groups: tuple[str, ...]
    event_names: EventNames | None = None


# Names of the plain Python attributes of a rule that hold its `EventSource`, and the `RecordedEvents` that the pipeline
# of an EDR product chose. They aren't custom attributes, because pySigma puts every unknown top-level key of the rule
# file into `custom_attributes`, so a rule could set a custom attribute of these names itself.
_EVENT_SOURCE_ATTRIBUTE = "_secops_event_source"
_RECORDED_EVENTS_ATTRIBUTE = "_secops_recorded_events"


def event_source_of(rule: SigmaRule | SigmaCorrelationRule) -> EventSource | None:
    """The `EventSource` that `SetRuleEventSourceTransformation` recorded for a rule, or `None`."""
    source: object = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
    return source if isinstance(source, EventSource) else None


def record_events_of_recorder(rule: SigmaRule, events: RecordedEvents) -> None:
    """Record the events that the product whose pipeline runs has for a rule (#215)."""
    setattr(rule, _RECORDED_EVENTS_ATTRIBUTE, events)


def events_of_recorder(rule: SigmaRule | SigmaCorrelationRule) -> RecordedEvents | None:
    """What `record_events_of_recorder` recorded for a rule, or `None`."""
    events: object = getattr(rule, _RECORDED_EVENTS_ATTRIBUTE, None)
    return events if isinstance(events, RecordedEvents) else None


def _types(*event_types: str) -> frozenset[str]:
    return frozenset(event_types)


NO_TYPES: frozenset[str] = frozenset()

# ---------------------------------------------------------------------------------------------------------------------
# The filter: event types from Google's parser tables.
# ---------------------------------------------------------------------------------------------------------------------

# Sysmon event IDs, from Google's WINDOWS_SYSMON page, "Field mapping reference: Event Identifier to Event Type"
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon). Each comment quotes the
# row as "Event Identifier | Event Type".
#
# Row 12 is left out, because it can't be read as written: "If the Message log field value matches the regular
# expression pattern CreateKey|CreateValue then, the metadata.event_type UDM field is set to REGISTRY_CREATION. Else
# if the Message log field value matches the regular expression pattern DeleteKey|DeleteValue then, the
# target.resource.name UDM field is set to REGISTRY_DELETION. Else, the target.resource.name UDM field is set to
# REGISTRY_MODIFICATION." The last two sentences name `target.resource.name`, not `metadata.event_type`. A rule
# filtering on Sysmon event ID 12 therefore gets no filter. The registry categories below read the row as meaning
# `metadata.event_type` throughout.
SYSMON_EVENT_IDS: dict[str, frozenset[str]] = {
    "1": _types("PROCESS_LAUNCH"),  # 1 | PROCESS_LAUNCH
    "2": _types("FILE_MODIFICATION"),  # 2 | FILE_MODIFICATION
    "3": _types("NETWORK_CONNECTION"),  # 3 | NETWORK_CONNECTION
    "4": _types("SETTING_MODIFICATION"),  # 4 | SETTING_MODIFICATION
    "5": _types("PROCESS_TERMINATION"),  # 5 | PROCESS_TERMINATION
    "6": _types("PROCESS_MODULE_LOAD"),  # 6 | PROCESS_MODULE_LOAD
    "7": _types("PROCESS_MODULE_LOAD"),  # 7 | PROCESS_MODULE_LOAD
    "8": _types("PROCESS_MODULE_LOAD"),  # 8 | PROCESS_MODULE_LOAD
    "9": _types("FILE_READ"),  # 9 | FILE_READ
    "10": _types("PROCESS_OPEN"),  # 10 | PROCESS_OPEN
    "11": _types("FILE_CREATION"),  # 11 | FILE_CREATION
    "13": _types("REGISTRY_MODIFICATION"),  # 13 | REGISTRY_MODIFICATION
    "14": _types("REGISTRY_MODIFICATION"),  # 14 | REGISTRY_MODIFICATION
    "15": _types("FILE_CREATION"),  # 15 | FILE_CREATION
    "16": _types("SETTING_MODIFICATION"),  # 16 | SETTING_MODIFICATION
    "17": _types("PROCESS_UNCATEGORIZED"),  # 17 | PROCESS_UNCATEGORIZED
    "18": _types("PROCESS_UNCATEGORIZED"),  # 18 | PROCESS_UNCATEGORIZED
    "19": _types("USER_RESOURCE_ACCESS"),  # 19 | USER_RESOURCE_ACCESS
    "20": _types("USER_RESOURCE_ACCESS"),  # 20 | USER_RESOURCE_ACCESS
    "21": _types("USER_RESOURCE_ACCESS"),  # 21 | USER_RESOURCE_ACCESS
    "22": _types("NETWORK_DNS"),  # 22 | NETWORK_DNS
    "23": _types("FILE_DELETION"),  # 23 | FILE_DELETION
    "24": _types("RESOURCE_READ"),  # 24 | RESOURCE_READ
    "25": _types("PROCESS_LAUNCH"),  # 25 | PROCESS_LAUNCH
    "26": _types("FILE_DELETION"),  # 26 | FILE_DELETION
    "255": _types("SERVICE_UNSPECIFIED"),  # 255 | SERVICE_UNSPECIFIED
}

# The Sysmon event IDs of each Windows category, from the Sigma taxonomy's Windows "Category" table
# (https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md). `file_access`
# and `file_rename` have none: the taxonomy gives them to the ETW provider Microsoft-Windows-Kernel-File.
CATEGORY_SYSMON_EVENT_IDS: dict[str, tuple[str, ...]] = {
    "process_creation": ("1",),
    "file_change": ("2",),
    "network_connection": ("3",),
    "sysmon_status": ("4", "16"),
    "process_termination": ("5",),
    "driver_load": ("6",),
    "image_load": ("7",),
    "create_remote_thread": ("8",),
    "raw_access_thread": ("9",),
    "process_access": ("10",),
    "file_event": ("11",),
    "registry_add": ("12",),
    "registry_delete": ("12",),
    "registry_event": ("12", "13", "14"),
    "registry_set": ("13",),
    "registry_rename": ("14",),
    "create_stream_hash": ("15",),
    "pipe_created": ("17", "18"),
    "wmi_event": ("19", "20", "21"),
    "dns_query": ("22",),
    "file_delete": ("23",),
    "clipboard_capture": ("24",),
    "process_tampering": ("25",),
    "file_delete_detected": ("26",),
    "sysmon_error": ("255",),
    "file_access": (),
    "file_rename": (),
}


def _sysmon(category: str, *extra: str) -> frozenset[str]:
    """The types of a category's Sysmon event IDs (row 12 has none), plus `extra`."""
    documented = (SYSMON_EVENT_IDS.get(event_id, NO_TYPES) for event_id in CATEGORY_SYSMON_EVENT_IDS[category])
    return frozenset().union(*documented) | frozenset(extra)


# Windows categories, by the Sysmon event IDs above.
WINDOWS_CATEGORIES: dict[str, frozenset[str]] = {
    "process_creation": _sysmon("process_creation"),
    "file_change": _sysmon("file_change"),
    "network_connection": _sysmon("network_connection"),
    "sysmon_status": _sysmon("sysmon_status"),
    "process_termination": _sysmon("process_termination"),
    "driver_load": _sysmon("driver_load"),
    "image_load": _sysmon("image_load"),
    # Google's row says PROCESS_MODULE_LOAD; PROCESS_INJECTION ("Process injecting into another process" in the UDM
    # enum) is what a CreateRemoteThread event is, and what this category had before, so both are written. A
    # `service: sysmon` rule for event ID 8 gets only PROCESS_MODULE_LOAD, because it follows Google's row alone.
    "create_remote_thread": _sysmon("create_remote_thread", "PROCESS_INJECTION"),
    "raw_access_thread": _sysmon("raw_access_thread"),
    "process_access": _sysmon("process_access"),
    "file_event": _sysmon("file_event"),
    # Sysmon event ID 12 (row 12 above, read as setting metadata.event_type in all three sentences): CreateKey and
    # CreateValue give REGISTRY_CREATION, DeleteKey and DeleteValue give REGISTRY_DELETION, anything else
    # REGISTRY_MODIFICATION.
    "registry_add": _sysmon("registry_add", "REGISTRY_CREATION"),
    "registry_delete": _sysmon("registry_delete", "REGISTRY_DELETION"),
    "registry_event": _sysmon("registry_event", "REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"),
    "registry_set": _sysmon("registry_set"),
    "registry_rename": _sysmon("registry_rename"),
    "create_stream_hash": _sysmon("create_stream_hash"),
    "pipe_created": _sysmon("pipe_created"),
    "wmi_event": _sysmon("wmi_event"),
    "dns_query": _sysmon("dns_query"),
    "file_delete": _sysmon("file_delete"),
    "clipboard_capture": _sysmon("clipboard_capture"),
    "process_tampering": _sysmon("process_tampering"),
    "file_delete_detected": _sysmon("file_delete_detected"),
    "sysmon_error": _sysmon("sysmon_error"),
    # Neither parser page covers the ETW provider; these keep 1.0.0's types.
    "file_access": _types("FILE_READ"),
    "file_rename": _types("FILE_MOVE"),
}

# Categories for any product other than Windows (and for a rule with no product), and the four product-independent
# categories of the taxonomy's "Other" table (dns, firewall, proxy, webserver), which apply to Windows too. No Google
# parser table covers these; the types are 1.0.0's, except where noted.
#
# Windows-only categories (maintainer's decision on #63): Sysmon for Linux (https://github.com/microsoft/SysmonForLinux)
# exists, but only for the taxonomy's process_creation, network_connection and file_event categories (the taxonomy's
# Linux "Category" table, Sysmon event IDs 1, 3 and 11). Its source also emits ProcessTerminate (5), ProcessAccess (10)
# and FileDelete (23), so process_termination, process_access and file_delete keep 1.0.0's types. Every other category
# here comes only from a Sysmon event that Sysmon for Linux doesn't have: file creation time changes (2), driver loads
# (6), image loads (7), CreateRemoteThread (8), the registry (12-14), alternate data streams (15), named pipes (17,
# 18) and DNS queries (22). On any product other than Windows, including none, they get no filter; their field mappings
# are unchanged.
#
# Network flow logs (#232): firewall rules, `service: netflow` rules and rules with `category: network` and
# `service: connection` (#236) also search NETWORK_FLOW. Google's parser page
# for Azure NSG Flow (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-nsg-flow, last
# updated 2026-12-21, read 2026-12-29) says of `udm.metadata.event_type`: "Set to NETWORK_FLOW if both principal and
# target entities are identified, or for all inner flow tuple events."
_NETWORK_TRAFFIC = _types("NETWORK_CONNECTION", "NETWORK_FLOW")
GENERIC_CATEGORIES: dict[str, frozenset[str]] = {
    # Not from a parser table: the type the backend has always used for process creation on other products.
    "process_creation": _types("PROCESS_LAUNCH"),
    "process_access": _types("PROCESS_OPEN"),
    "process_termination": _types("PROCESS_TERMINATION"),
    "network_connection": _types("NETWORK_CONNECTION"),
    # Linux and macOS file events: the taxonomy maps Linux file_event to Sysmon for Linux event 11, but no Google page
    # that was checked documents its type, so no filter is written.
    "file_event": NO_TYPES,
    "file_delete": _types("FILE_DELETION"),
    # The taxonomy gives these to a Windows ETW provider, not Sysmon; they keep 1.0.0's types.
    "file_access": _types("FILE_READ"),
    "file_rename": _types("FILE_MOVE"),
    # Windows-only (see above).
    "image_load": NO_TYPES,
    "driver_load": NO_TYPES,
    "dns_query": NO_TYPES,
    "file_change": NO_TYPES,
    "create_stream_hash": NO_TYPES,
    "registry_add": NO_TYPES,
    "registry_delete": NO_TYPES,
    "registry_set": NO_TYPES,
    "registry_event": NO_TYPES,
    "create_remote_thread": NO_TYPES,
    "pipe_created": NO_TYPES,
    "dns": _types("NETWORK_DNS"),
    "firewall": _NETWORK_TRAFFIC,
    "proxy": _types("NETWORK_HTTP"),
    # Web server rules are also about what load balancers and similar products in front of a server log (#229), and
    # Google's parsers give such events either type. The Cloudflare page (read 2026-12-29, under
    # https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/) has "NETWORK_CONNECTION" for an event
    # "if the EgressIP and SourceIP fields are not empty or the OriginIP and SourceIP fields are not empty", and the
    # change log of the F5 BIG-IP LTM parser names "event_type USER_LOGIN and NETWORK_CONNECTION" (2023-03-14).
    "webserver": _types("NETWORK_HTTP", "NETWORK_CONNECTION"),
}

NETWORK_CATEGORY_SERVICES: dict[str, tuple[frozenset[str], str]] = {
    "connection": (_NETWORK_TRAFFIC, "network_connections"),
    "dns": (_types("NETWORK_DNS"), "network_dns"),
}
"""The event types and the field group for `category: network`, by service (#236). Sigma's taxonomy names the fields of
such rules under "Network category". The category with any other service, or with none, gets nothing from this table."""

# Services, for any product. A Windows service whose rule pins event IDs that are all in its log's table here uses
# those instead.
#
# `powershell` isn't here: 1.0.0 gave it PROCESS_LAUNCH, but Google's WINEVTLOG parser gives that only to event IDs
# 4103, 4104 and 24577 under "Provider: Microsoft-Windows-PowerShell", and other types to the provider's other event
# IDs. A `powershell` rule on Windows gets the types of the event IDs it pins, as every channel in `CHANNEL_PROVIDERS`
# does; one that pins none, or one Google doesn't document, gets no filter, and so does a `powershell` rule on any
# other product (#57). Its field mappings are 1.0.0's (`SERVICE_FIELD_GROUPS`).
SERVICES: dict[str, frozenset[str]] = {
    "dns": _types("NETWORK_DNS"),
    "netflow": _NETWORK_TRAFFIC,  # #232, see above.
    # The taxonomy's "Product Folder" table lists `service: apache` (Apache error.log). It and `nginx` used to get
    # NETWORK_HTTP only because the service name was looked up in the product table (#51); kept as they were.
    "apache": _types("NETWORK_HTTP"),
    "nginx": _types("NETWORK_HTTP"),
    # 1.0.0 gave `wmi` PROCESS_LAUNCH, which Google's parser never gives the WMI-Activity log (#51). A `wmi` rule on
    # Windows gets the types of the event IDs it pins (`CHANNEL_PROVIDERS`, #57); without them, no filter.
    "wmi": NO_TYPES,
}

PRODUCTS: dict[str, frozenset[str]] = {
    "apache": _types("NETWORK_HTTP"),
    "nginx": _types("NETWORK_HTTP"),
    "mysql": _types("RESOURCE_READ"),
    "postgresql": _types("RESOURCE_READ"),
}

# The Sigma field that holds the event's provider, and the UDM field it maps to (`mappings.py`). A rule can name the
# UDM field directly, so both count when `_winevtlog_provider` looks for a provider the rule mentions.
PROVIDER_FIELD = "Provider_Name"
PROVIDER_FIELD_NAMES: frozenset[str] = frozenset({PROVIDER_FIELD, "metadata.product_name"})

# The built-in Windows channels whose event types come from Google's WINEVTLOG page, by Sigma service name (the
# taxonomy's Windows service table), with the provider that writes each channel's events, in lower case as
# `WINEVTLOG_EVENT_TYPES` keys it. `None` means many providers write the channel and reuse the same event IDs, so a rule
# must pin `Provider_Name` to get a filter. The sources, all on Microsoft Learn:
#
# - security: the event XML of event 4624 shows `<Provider Name="Microsoft-Windows-Security-Auditing" .../>` with
#   `<Channel>Security</Channel>`
#   (https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624).
#   Other providers write to it too: the Windows Event Forwarding guide's baseline query selects
#   `Provider[@Name='Microsoft-Windows-Eventlog']` events from the Security channel
#   (https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection),
#   so a rule that pins another provider uses that provider's rows.
# - powershell: about_Logging says the log "is named Microsoft-Windows-PowerShell" and that Script Block Logging writes
#   event 4104 to "Microsoft-Windows-PowerShell/Operational"
#   (https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1).
# - powershell-classic: Get-WinEvent's example 12 reads an archived "Windows PowerShell.evtx" and shows
#   "ProviderName: PowerShell" for its events 400, 403 and 600
#   (https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1).
# - taskscheduler: the Windows Event Forwarding guide's baseline query selects
#   `Provider[@Name='Microsoft-Windows-TaskScheduler']` events 106, 141 and 142 from
#   "Microsoft-Windows-TaskScheduler/Operational" (same page as above).
# - wmi and dns-client: Microsoft's channel names "Microsoft-Windows-WMI-Activity/Operational" (the event shown in
#   https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/wmi-activity-event-5858-logged-with-resultcode-0x80041032)
#   and "Microsoft-Windows-DNS-Client/Operational" (the Windows Event Forwarding guide's suspect query), read by
#   Microsoft's convention that a provider names its channels "providername/channeltype"
#   (https://learn.microsoft.com/en-us/windows/win32/wes/defining-channels). Neither page names the provider itself.
#   (The Sigma taxonomy spells the DNS channel "Microsoft-Windows-DNS Client Events/Operational".)
# - system and application: many providers write to these, for example Service Control Manager and
#   Microsoft-Windows-Kernel-General to System, and Application Error to Application (the Windows Event Forwarding
#   guide's baseline query).
CHANNEL_PROVIDERS: dict[str, str | None] = {
    "security": "microsoft-windows-security-auditing",
    "powershell": "microsoft-windows-powershell",
    "powershell-classic": "powershell",
    "taskscheduler": "microsoft-windows-taskscheduler",
    "wmi": "microsoft-windows-wmi-activity",
    "dns-client": "microsoft-windows-dns-client",
    "system": None,
    "application": None,
}


def _load_winevtlog_event_types() -> dict[str, dict[str, frozenset[str]]]:
    """Read `winevtlog_event_types.json` into provider (lower case) -> event ID -> event types.

    The provider names and the `skipped` reasons in the file are text copied from Google's page. Only the lower-case
    names are used, and only as keys to look up a rule's provider; none of that text is written into a query. Each
    type is checked against the UDM enum when it is used (`SetRuleEventSourceTransformation`).
    """
    data = json.loads(
        resources.files("sigma.pipelines.secops").joinpath("winevtlog_event_types.json").read_text(encoding="utf-8")
    )
    return {
        provider: {event_id: frozenset(event_types) for event_id, event_types in entry["event_ids"].items()}
        for provider, entry in data["providers"].items()
    }


# Event types by provider and event ID, from Google's WINEVTLOG page, "Field mapping reference: device event field to
# UDM field by EventID" (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog), as
# generated into `winevtlog_event_types.json`. Providers are keyed by their names in lower case. An entry lists every
# type the page names for the pair, including conditional types and a fallback type the parser uses when fields are
# missing. Pairs the generator couldn't read cleanly are left out (the file's `skipped` list), so they get no filter.
WINEVTLOG_EVENT_TYPES: dict[str, dict[str, frozenset[str]]] = _load_winevtlog_event_types()

# ---------------------------------------------------------------------------------------------------------------------
# The log types and the kind of log: a rule that names a product searches only that product's logs.
# ---------------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ProductSource:
    """What a rule that names a product gets: the log types its query is limited to, and the field group with the
    mappings of that product's parser, a key of `get_field_mappings()`.

    `product_event_type` is for a product that has several kinds of log in one log type. The rule's query is limited to
    the events with this value in `metadata.product_event_type`, and it gets no event type filter from its log source.
    """

    field_group: str
    log_types: tuple[str, ...]
    product_event_type: str | None = None


# The kinds of Zeek log that have field mappings (#129), named as Sigma's `service` and as Zeek names them.
_ZEEK_LOGS = ("conn", "dce_rpc", "dns", "http", "kerberos", "rdp", "smb_files", "x509")


PRODUCT_SOURCES: Mapping[tuple[str, str | None], ProductSource] = MappingProxyType(
    {
        # "GitHub | SaaS Application | GITHUB"
        ("github", None): ProductSource("github", ("GITHUB",)),
        # "OneLogin | SSO | ONELOGIN_SSO"
        ("onelogin", "onelogin.events"): ProductSource("onelogin", ("ONELOGIN_SSO",)),
        # "Duo Auth | Authentication | DUO_AUTH"
        ("cisco", "duo"): ProductSource("cisco_duo", ("DUO_AUTH",)),
        # "FortiGate | FIREWALL | FORTINET_FIREWALL"
        ("fortigate", "event"): ProductSource("fortigate", ("FORTINET_FIREWALL",)),
        # "Okta | Identity and Access Management | OKTA"
        ("okta", "okta"): ProductSource("okta", ("OKTA",)),
        # "Azure AD Directory Audit | Audit | AZURE_AD_AUDIT"
        ("azure", "auditlogs"): ProductSource("entra_audit", ("AZURE_AD_AUDIT",)),
        # "Azure AD | LDAP | AZURE_AD" and "Azure AD Sign-In | Misc Windows Specific | AZURE_AD_SIGNIN"
        ("azure", "signinlogs"): ProductSource("entra_signin", ("AZURE_AD", "AZURE_AD_SIGNIN")),
        # "Zeek JSON | DNS | BRO_JSON". The list has two more default parsers for Zeek logs, "Zeek TSV | Format
        # Specific | BRO_TSV" and "Corelight | NDR | CORELIGHT". For about half of the mapped fields, their pages give
        # another UDM field or none. Google's page for BRO_JSON doesn't say that metadata.product_event_type holds the
        # kind of log: that is checked on real events, but not for rdp.
        **{("zeek", log): ProductSource(f"zeek_{log}", ("BRO_JSON",), log) for log in _ZEEK_LOGS},
    }
)
"""The log sources whose rules search only one product's logs (#114, #127), by Sigma product and service. A key with the
service `None` covers every service of the product, and rules with no service. This is the only place that says which
log sources do. Each comment quotes the row of Google's list of default parsers as "Vendor / Product | Category | Log
type" (https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/supported-default-parsers, read 2026-12-28;
the Okta, Microsoft Entra ID and Zeek rows 2026-12-29).

The field group of each entry holds the fields of its parser (`add_product_group`). Operating systems aren't here:
`product: windows` or `linux` doesn't name the program that recorded the event."""


def product_source(rule: SigmaRule | SigmaCorrelationRule) -> ProductSource | None:
    """The entry of `PRODUCT_SOURCES` for a rule's log source, or `None`. This is the only place that chooses one. The
    product and service must be written letter for letter. A correlation rule has no log source, so it has none."""
    if isinstance(rule, SigmaCorrelationRule) or rule.logsource.product is None:
        return None
    product = rule.logsource.product
    return PRODUCT_SOURCES.get((product, rule.logsource.service)) or PRODUCT_SOURCES.get((product, None))


def log_types(rule: SigmaRule | SigmaCorrelationRule) -> tuple[str, ...]:
    """The log types a rule's query is limited to, or none (see `product_source`)."""
    source = product_source(rule)
    return source.log_types if source else ()


def product_event_types(rule: SigmaRule | SigmaCorrelationRule) -> tuple[str, ...]:
    """The kind of log a rule's query is limited to, as a tuple of one name, or none (see `ProductSource`)."""
    source = product_source(rule)
    return (source.product_event_type,) if source and source.product_event_type else ()


# ---------------------------------------------------------------------------------------------------------------------
# The field mappings: 1.0.0's choice, with the changes listed at the top of this module.
# ---------------------------------------------------------------------------------------------------------------------

# The field group of each category, service, product and event ID that 1.0.0 knew: the group of the event type it
# gave each one (comments). `None` means 1.0.0 knew the name but its type has no group, so only the common mappings
# apply; a known name still ends the search, as in 1.0.0. `registry_rename` is the one name here that 1.0.0 didn't know.
CATEGORY_FIELD_GROUPS: dict[str, str | None] = {
    "process_creation": "process",  # PROCESS_LAUNCH
    "process_access": "process",  # PROCESS_OPEN
    "process_termination": "process",  # PROCESS_TERMINATION
    "image_load": "process",  # PROCESS_MODULE_LOAD
    "file_event": "file",  # FILE_UNCATEGORIZED
    "file_change": "file",  # FILE_MODIFICATION
    "file_rename": "file",  # FILE_MOVE
    "file_delete": "file",  # FILE_DELETION
    "file_access": "file",  # FILE_READ
    "registry_add": "registry",  # REGISTRY_CREATION
    "registry_delete": "registry",  # REGISTRY_DELETION
    "registry_set": "registry",  # REGISTRY_MODIFICATION
    "registry_event": "registry",  # REGISTRY_UNCATEGORIZED
    "registry_rename": "registry",  # Not in 1.0.0 (#68).
    "network_connection": "network",  # NETWORK_CONNECTION
    "dns_query": "network",  # NETWORK_DNS
    "create_remote_thread": "process",  # PROCESS_INJECTION
    "driver_load": "process",  # PROCESS_MODULE_LOAD
    "create_stream_hash": "file",  # FILE_CREATION
    "pipe_created": "file",  # FILE_CREATION
    # 1.0.0 had these in its service table and found them for categories only through its merged lookup (#51). The
    # taxonomy has them as categories, so they are categories here, with the same groups.
    "dns": "network",  # NETWORK_DNS
    "firewall": "network",  # NETWORK_CONNECTION
    "proxy": "network",  # NETWORK_HTTP
    "webserver": "network",  # NETWORK_HTTP
}
SERVICE_FIELD_GROUPS: dict[str, str | None] = {
    "dns": "network",  # NETWORK_DNS
    "wmi": "process",  # PROCESS_LAUNCH
    "powershell": "process",  # PROCESS_LAUNCH
    # 1.0.0 found these for services only in its product table (#51); kept as services, with the same group.
    "apache": "network",  # NETWORK_HTTP
    "nginx": "network",  # NETWORK_HTTP
}
PRODUCT_FIELD_GROUPS: dict[str, str | None] = {
    "apache": "network",  # NETWORK_HTTP
    "nginx": "network",  # NETWORK_HTTP
    "mysql": None,  # RESOURCE_READ
    "postgresql": None,  # RESOURCE_READ
}
# 1.0.0's one event-ID table, for every log (Sysmon's numbers and the Security log's mixed).
EVENT_ID_FIELD_GROUPS: dict[str, str | None] = {
    "1": "process",  # PROCESS_LAUNCH
    "3": "network",  # NETWORK_CONNECTION
    "4": "common",  # STATUS_UNCATEGORIZED
    "5": "process",  # PROCESS_TERMINATION
    "6": "process",  # PROCESS_MODULE_LOAD
    "7": "process",  # PROCESS_MODULE_LOAD
    "8": "process",  # PROCESS_INJECTION
    "9": "file",  # FILE_READ
    "10": "process",  # PROCESS_OPEN
    "11": "file",  # FILE_CREATION
    "12": "registry",  # REGISTRY_UNCATEGORIZED
    "13": "registry",  # REGISTRY_UNCATEGORIZED
    "14": "registry",  # REGISTRY_UNCATEGORIZED
    "15": "file",  # FILE_CREATION
    "16": "common",  # STATUS_UPDATE
    "17": "file",  # FILE_CREATION
    "18": "file",  # FILE_OPEN
    "19": "process",  # PROCESS_LAUNCH
    "20": "process",  # PROCESS_LAUNCH
    "21": "process",  # PROCESS_LAUNCH
    "22": "network",  # NETWORK_DNS
    "23": "file",  # FILE_DELETION
    "24": "process",  # PROCESS_UNCATEGORIZED
    "25": "process",  # PROCESS_TAMPERING
    "26": "file",  # FILE_DELETION
    "4624": "authentication",  # USER_LOGIN
    "4625": "authentication",  # USER_LOGIN
    "4688": "process",  # PROCESS_LAUNCH
    "4663": None,  # FILE_ACCESS
    "5156": "network",  # NETWORK_CONNECTION
    "4656": None,  # FILE_ACCESS
    "4660": None,  # FILE_DELETE
    "4657": None,  # REGISTRY_CHANGE
    "4697": None,  # SERVICE_INSTALL
    "4720": "authentication",  # USER_CREATION
    "4728": None,  # GROUP_MEMBER_ADD
    "4732": None,  # GROUP_MEMBER_ADD
    "4756": None,  # GROUP_MEMBER_ADD
}

# The field group for each event type, used for a rule's own `event_types` value, which names types rather than a log
# source. Types not listed have no group of their own. 1.0.0's table, without its PROCESS_TAMPERING, which isn't a UDM
# event type (#31).
EVENT_TYPE_FIELD_GROUPS: dict[str, str] = {
    "PROCESS_LAUNCH": "process",
    "PROCESS_TERMINATION": "process",
    "PROCESS_OPEN": "process",
    "PROCESS_MODULE_LOAD": "process",
    "PROCESS_INJECTION": "process",
    "PROCESS_UNCATEGORIZED": "process",
    "FILE_CREATION": "file",
    "FILE_DELETION": "file",
    "FILE_MODIFICATION": "file",
    "FILE_READ": "file",
    "FILE_COPY": "file",
    "FILE_OPEN": "file",
    "FILE_MOVE": "file",
    "FILE_SYNC": "file",
    "FILE_UNCATEGORIZED": "file",
    "NETWORK_CONNECTION": "network",
    "NETWORK_FLOW": "network",
    "NETWORK_FTP": "network",
    "NETWORK_DHCP": "network",
    "NETWORK_DNS": "network",
    "NETWORK_HTTP": "network",
    "NETWORK_SMTP": "network",
    "NETWORK_UNCATEGORIZED": "network",
    "REGISTRY_CREATION": "registry",
    "REGISTRY_MODIFICATION": "registry",
    "REGISTRY_DELETION": "registry",
    "REGISTRY_UNCATEGORIZED": "registry",
    "USER_LOGIN": "authentication",
    "USER_LOGOUT": "authentication",
    "USER_CREATION": "authentication",
    "USER_CHANGE_PASSWORD": "authentication",
    "USER_CHANGE_PERMISSIONS": "authentication",
    "USER_UNCATEGORIZED": "authentication",
    "GENERIC_EVENT": "common",
    "STATUS_UNCATEGORIZED": "common",
    "STATUS_HEARTBEAT": "common",
    "STATUS_STARTUP": "common",
    "STATUS_SHUTDOWN": "common",
    "STATUS_UPDATE": "common",
}

# The order in which the field groups of several event IDs win where they map the same field differently. `main`
# merged them by sorting the IDs' event types by name and letting the first win (#3; 1.0.0 merged them in set order,
# so its result depended on Python's string hashing). 1.0.0's event-ID types for each group start with the same word
# (FILE_, NETWORK_, PROCESS_, REGISTRY_, STATUS_ for the common mappings, USER_ for authentication), so sorting the
# types orders the groups as below.
FIELD_GROUP_PRECEDENCE: tuple[str, ...] = ("file", "network", "process", "registry", "common", "authentication")


def _ordered(field_groups: set[str]) -> tuple[str, ...]:
    return tuple(sorted(field_groups, key=FIELD_GROUP_PRECEDENCE.index))


def field_groups_for_event_types(event_types: frozenset[str] | set[str]) -> tuple[str, ...]:
    """The field groups for a rule's own `event_types`, in sorted order of the types, so the alphabetically first
    type's mappings win where two disagree (#3)."""
    groups = [EVENT_TYPE_FIELD_GROUPS[name] for name in sorted(event_types) if name in EVENT_TYPE_FIELD_GROUPS]
    return tuple(dict.fromkeys(groups))


# ---------------------------------------------------------------------------------------------------------------------
# Which event IDs a rule requires, for the filter.
# ---------------------------------------------------------------------------------------------------------------------


def _plain_value(value: object, ascii_only: bool) -> str | None:
    """The value as text when it is a plain equality match (a number, or a string without wildcards or placeholders),
    otherwise `None`. Strings are case-folded, because the backend compares strings without regard to case
    (`nocase`). With `ascii_only`, a string with any character outside ASCII gives `None`, checked before case-folding.

    Only the exact classes count, not subclasses: `SigmaTimestampPart` (from `|hour`, `|minute` and the like) is a
    `SigmaNumber` that compares a part of the timestamp, and `SigmaCasedString` (`|cased`) compares with regard to
    case."""
    if type(value) is SigmaNumber:
        return str(value.number)
    if type(value) is SigmaString and not value.contains_special() and not value.contains_placeholder():
        text = value.to_plain(regex=True)
        if ascii_only and not text.isascii():
            return None
        return text.casefold()
    return None


def _pinned_in(node: object, field: str, ascii_only: bool) -> frozenset[str] | None:
    """The values `field` must have for the condition tree `node` to match, or `None` if it doesn't pin the field."""
    if isinstance(node, ConditionOR):
        branches = [_pinned_in(arg, field, ascii_only) for arg in node.args]
        if not branches or any(branch is None for branch in branches):
            return None
        return frozenset().union(*(branch for branch in branches if branch is not None))
    if isinstance(node, ConditionAND):
        branches = [
            branch for branch in (_pinned_in(arg, field, ascii_only) for arg in node.args) if branch is not None
        ]
        if not branches:
            return None
        return frozenset.intersection(*branches)
    if isinstance(node, ConditionNOT):
        return None
    if isinstance(node, ConditionFieldEqualsValueExpression) and node.field == field:
        value = _plain_value(node.value, ascii_only)
        return None if value is None else frozenset({value})
    return None


def pinned_values(rule: SigmaRule, field: str, *, ascii_only: bool = False) -> frozenset[str] | None:
    """Return the values `field` must have for the rule to match, as text, or `None` if the rule doesn't pin them.

    It walks the parsed condition (pySigma's `SigmaCondition.parse()`, which works on a copy of the parse tree and
    builds new condition objects, so the rule's detections are not changed; it does set each detection item's
    `parent`, which the backend's own parse sets again when it converts the rule):

    - an OR pins the field only if every branch does, to the union of their values;
    - an AND pins it to the values all its pinning branches share (an empty set if they share none);
    - a NOT pins nothing, and neither does anything but a plain equality match: a number, or a string without
      wildcards or placeholders (compared without regard to case, and returned case-folded). Modifiers such as
      `|contains` add wildcards, and `|re` or `|cidr` give other types.

    A rule with several conditions pins the field only if each of them does, to the union of their values. Section
    names don't matter, and a list of maps, `1 of`, `all of` and `|all` are all covered, because pySigma expands
    them into OR and AND before this walks the tree.

    With `ascii_only`, a string value with any character outside ASCII pins nothing. Case-folding maps some such
    characters to ASCII letters (the Kelvin sign U+212A to `k`, the long s U+017F to `s`), so without this a value
    that differs from a name could be read as that name.
    """
    per_condition = [_pinned_in(condition.parse(), field, ascii_only) for condition in rule.detection.parsed_condition]
    if not per_condition or any(values is None for values in per_condition):
        return None
    return frozenset().union(*(values for values in per_condition if values is not None))


def _mentions_field(detection: SigmaDetection, field_names: frozenset[str]) -> bool:
    """Whether any item of the section, at any depth of a list of maps, tests one of `field_names`."""
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            if _mentions_field(item, field_names):
                return True
        elif item.field in field_names:
            return True
    return False


def _winevtlog_provider(rule: SigmaRule, service: str) -> str | None:
    """The provider (in lower case, as `WINEVTLOG_EVENT_TYPES` keys it) whose rows give a Windows channel rule's types,
    or `None` for no filter. One of three cases applies:

    1. The condition pins `Provider_Name` to exactly one value (`pinned_values`, ASCII only): that provider, on any
       channel in `CHANNEL_PROVIDERS`.
    2. No section of the rule mentions `Provider_Name` or `metadata.product_name` at all: the channel's provider from
       `CHANNEL_PROVIDERS`, which is `None` for System and Application.
    3. Anything else gives `None`: two or more providers; a value that isn't a plain match, such as one with
       `|contains`; a provider in only one branch of an OR, under `not`, or in a section the condition doesn't use;
       an AND of different providers; a value with characters outside ASCII; or `metadata.product_name` written in
       place of `Provider_Name`.
    """
    if service not in CHANNEL_PROVIDERS:
        return None
    providers = pinned_values(rule, PROVIDER_FIELD, ascii_only=True)
    if providers is not None:
        return next(iter(providers)) if len(providers) == 1 else None
    if any(_mentions_field(detection, PROVIDER_FIELD_NAMES) for detection in rule.detection.detections.values()):
        return None
    return CHANNEL_PROVIDERS[service]


def _event_types_from_event_ids(rule: SigmaRule, service: str) -> frozenset[str] | None:
    """The types for a Windows service from the event IDs the rule pins, when its log has a table here and every one
    of them is in it; otherwise `None`.

    This is the one lookup for every Windows log: Sysmon's IDs in `SYSMON_EVENT_IDS`, and for a channel in
    `CHANNEL_PROVIDERS`, the rows in `WINEVTLOG_EVENT_TYPES` of the provider `_winevtlog_provider` chooses."""
    table: dict[str, frozenset[str]] | None
    if service == "sysmon":
        table = SYSMON_EVENT_IDS
    else:
        provider = _winevtlog_provider(rule, service)
        table = None if provider is None else WINEVTLOG_EVENT_TYPES.get(provider)
    if table is None:
        return None
    event_ids = pinned_values(rule, "EventID")
    if event_ids and all(event_id in table for event_id in event_ids):
        return frozenset().union(*(table[event_id] for event_id in event_ids))
    return None


def resolve_event_types(rule: SigmaRule) -> frozenset[str]:
    """Return the event types for a rule's `metadata.event_type` filter, or an empty set for no filter.

    The lookups are kept apart by kind (a category name is only looked up among categories, and so on), in this
    order: a Windows category, a generic category, `category: network` with a service in `NETWORK_CATEGORY_SERVICES`, a
    Windows service by the event IDs its condition pins, the service, the product.

    Event IDs are read only for `product: windows` with `service: sysmon` (Google's WINDOWS_SYSMON table) or a
    service in `CHANNEL_PROVIDERS` (its WINEVTLOG rows, for the provider `_winevtlog_provider` chooses). Event IDs on
    any other log, with `product: windows` and no service, or with `service: sysmon` and no product, give no type,
    where 1.0.0 looked them up in Sysmon's numbering whatever the log (#46). If a pinned ID has no row in its log's
    table (#47), the condition doesn't pin event IDs (#56), or no single provider can be chosen (#57), the event IDs
    give nothing, and the service and product are looked up instead.

    A rule that is limited to one kind of a product's logs (`product_event_types`) gets no type, because one kind can
    have events of more than one type (#129). This is checked on real events, although Google's page for BRO_JSON
    names one type for each kind. The parser's change log (2026-10-13) also describes DNS and HTTP events "failing
    validation and falling back to GENERIC_EVENT"
    (https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/bro-json-changelog).
    """
    if product_event_types(rule):
        return NO_TYPES
    logsource = rule.logsource
    category, service, product = logsource.category, logsource.service, logsource.product
    if product == "windows" and category in WINDOWS_CATEGORIES:
        return WINDOWS_CATEGORIES[category]
    if category in GENERIC_CATEGORIES:
        return GENERIC_CATEGORIES[category]
    if category == "network" and service in NETWORK_CATEGORY_SERVICES:
        return NETWORK_CATEGORY_SERVICES[service][0]
    if (
        product == "windows"
        and service is not None
        and (from_event_ids := _event_types_from_event_ids(rule, service)) is not None
    ):
        return from_event_ids
    if service in SERVICES:
        return SERVICES[service]
    if product in PRODUCTS:
        return PRODUCTS[product]
    return NO_TYPES


# ---------------------------------------------------------------------------------------------------------------------
# Which event IDs a rule names, for the field mappings: 1.0.0's search.
# ---------------------------------------------------------------------------------------------------------------------


def _known_event_ids(item: SigmaDetectionItem) -> list[str]:
    """The values of an `EventID` item that are in `EVENT_ID_FIELD_GROUPS`, written as 1.0.0 wrote them
    (`str(value.to_plain())`). A value with no plain form (1.0.0 raised an error for it) is skipped."""
    if item.field != "EventID":
        return []
    values: list[SigmaType] = list(item.value)
    return [
        text
        for value in values
        if not isinstance(value, NoPlainConversionMixin) and (text := str(value.to_plain())) in EVENT_ID_FIELD_GROUPS
    ]


def _first_known_event_ids(detection: SigmaDetection) -> list[str]:
    """1.0.0's search of one section: the known IDs of the first top-level `EventID` item that has any."""
    for item in detection.detection_items:
        if isinstance(item, SigmaDetectionItem) and (known := _known_event_ids(item)):
            return known
    return []


def _nested_known_event_ids(detection: SigmaDetection) -> list[str]:
    """The same search in every map of a list of maps, at any depth (#20)."""
    found: list[str] = []
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            found += _first_known_event_ids(item) + _nested_known_event_ids(item)
    return found


def _mapping_event_ids(rule: SigmaRule) -> list[str]:
    """The event IDs 1.0.0 took field mappings from: in each section whose name starts with `sel`, the first top-level
    `EventID` item with a known value. 1.0.0 ignored the condition and the other sections, and so does this, so that
    the field mappings don't change. If that finds none, the `EventID` items inside lists of maps in those sections
    count (#20), which 1.0.0 skipped."""
    selections = [detection for name, detection in rule.detection.detections.items() if name.startswith("sel")]
    found = [event_id for detection in selections for event_id in _first_known_event_ids(detection)]
    if not found:
        found = [event_id for detection in selections for event_id in _nested_known_event_ids(detection)]
    return found


def _requires_only(rule: SigmaRule, field: str, value: str, *, ascii_only: bool = False) -> bool:
    """Whether the rule's condition requires `field` to be `value` and nothing else (`pinned_values`). The condition is
    read only when a section mentions the field."""
    if not any(_mentions_field(detection, frozenset({field})) for detection in rule.detection.detections.values()):
        return False
    return pinned_values(rule, field, ascii_only=ascii_only) == {value}


def names_recorder(rule: SigmaRule) -> bool:
    """Whether a rule's log source says which product or log recorded its events, so that the pipeline of an EDR product
    must leave it alone (#215).

    A service always does: it names a log, such as Sysmon's (`sysmon`), the Windows Security log (`security`) or a
    product's (SigmaHQ has a `file_event` rule with `product: paloalto` and `service: globalprotect`). So does a
    product in `PRODUCT_SOURCES`, whatever service its entry there has. Any other product is taken for an operating
    system, which says nothing about the recorder.
    """
    logsource = rule.logsource
    return logsource.service is not None or any(product == logsource.product for product, _ in PRODUCT_SOURCES)


def is_sysmon_rule(rule: SigmaRule, named: bool) -> bool:
    """Whether a rule is about events that Sysmon for Windows records (#109).

    With `named`, only a rule that names Sysmon counts: `product: windows` with `service: sysmon`. Without it, so does a
    `product: windows` rule with no service whose category has Sysmon event IDs in `CATEGORY_SYSMON_EVENT_IDS`, such as
    `process_creation`. Another program can record those events too, so the user has to say that it was Sysmon.
    """
    logsource = rule.logsource
    if logsource.product != "windows":
        return False
    if logsource.service == "sysmon":
        return True
    return not named and logsource.service is None and bool(CATEGORY_SYSMON_EVENT_IDS.get(logsource.category or ""))


def sysmon_event_ids(rule: SigmaRule) -> frozenset[str]:
    """The IDs of the Sysmon events a Sysmon rule (`is_sysmon_rule`) is about, or an empty set when it doesn't say.

    They are those of its category in `CATEGORY_SYSMON_EVENT_IDS`. For a category that has none there, or no category,
    they are the IDs its condition requires (`pinned_values`). For a category that has several, such as `wmi_event`,
    they are those of the category that the condition requires (#236), or all when it requires none. The condition is
    read only when a section mentions `EventID`.
    """
    of_category = frozenset(CATEGORY_SYSMON_EVENT_IDS.get(rule.logsource.category or "", ()))
    if len(of_category) == 1 or not any(
        _mentions_field(detection, frozenset({"EventID"})) for detection in rule.detection.detections.values()
    ):
        return of_category
    required = pinned_values(rule, "EventID") or frozenset()
    return (of_category & required or of_category) if of_category else required


def is_registry_rename_rule(rule: SigmaRule) -> bool:
    """Whether a rule about the registry is only about renames: its category is `registry_rename`, or its condition
    requires `EventID: 14` and no other ID, or `EventType: RenameKey` and no other type, in plain values as
    `pinned_values` reads them (#68, #69). In such a rule `TargetObject` is the old name."""
    return (
        rule.logsource.category == "registry_rename"
        or _requires_only(rule, "EventID", "14")
        or _requires_only(rule, "EventType", "renamekey", ascii_only=True)
    )


def add_registry_rename_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the `registry_rename` group in front of `field_groups` when they include `registry` and the rule is a
    registry rename rule (`is_registry_rename_rule`). The first group wins, so `TargetObject`, the old name of a
    rename, maps to `src.registry.registry_key`."""
    if "registry" in field_groups and is_registry_rename_rule(rule):
        return ("registry_rename", *field_groups)
    return field_groups


def add_image_load_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the `image_load` group in front of `field_groups` when they include `process` and the rule is an image load
    rule: its category is `image_load`, or it is a `service: sysmon` rule whose category chooses no group and whose
    condition requires `EventID: 7` and no other ID (#109)."""
    logsource = rule.logsource
    if "process" in field_groups and (
        logsource.category == "image_load"
        or (
            logsource.service == "sysmon"
            and logsource.category not in CATEGORY_FIELD_GROUPS
            and _requires_only(rule, "EventID", "7")
        )
    ):
        return ("image_load", *field_groups)
    return field_groups


def add_process_creation_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the `process_creation` group in front of `field_groups` when they include `process` and the rule's category
    is `process_creation` (#108)."""
    if "process" in field_groups and rule.logsource.category == "process_creation":
        return ("process_creation", *field_groups)
    return field_groups


def add_firewall_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the `firewall` group in front of `field_groups` when they include `network`, the rule's category is
    `firewall` and `PRODUCT_SOURCES` doesn't have its log source (#210). This is the only place that decides which rules
    are read as generic firewall rules. A product's own log can use the same names for something else: in FortiGate's
    event logs, `action` can be what an administrator did."""
    if "network" in field_groups and rule.logsource.category == "firewall" and product_source(rule) is None:
        return ("firewall", *field_groups)
    return field_groups


def add_web_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the `dns`, `proxy` or `webserver` group in front of `field_groups` when they include `network`, the rule's
    category has that name and `PRODUCT_SOURCES` doesn't have its log source (#227, #228, #229). This is the only place
    that decides which rules are read as generic DNS, proxy and web server rules."""
    category = rule.logsource.category
    if "network" in field_groups and category in ("dns", "proxy", "webserver") and product_source(rule) is None:
        return (category, *field_groups)
    return field_groups


def add_netflow_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the `netflow` group in front of `field_groups` when the rule's service is `netflow` and `PRODUCT_SOURCES`
    doesn't have its log source (#232). This is the only place that decides which rules have the group."""
    if rule.logsource.service == "netflow" and product_source(rule) is None:
        return ("netflow", *field_groups)
    return field_groups


def add_network_category_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the group in `NETWORK_CATEGORY_SERVICES` in front of `field_groups` for a rule with `category: network` and
    one of its services, when `PRODUCT_SOURCES` doesn't have the rule's log source (#236). This is the only place that
    decides which rules have the groups."""
    category, service = rule.logsource.category, rule.logsource.service
    if category == "network" and service in NETWORK_CATEGORY_SERVICES and product_source(rule) is None:
        return (NETWORK_CATEGORY_SERVICES[service][1], *field_groups)
    return field_groups


def add_product_group(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Put the group of the rule's product in front of `field_groups` when `PRODUCT_SOURCES` has the rule's log source
    (#127)."""
    source = product_source(rule)
    if source:
        return (source.field_group, *field_groups)
    return field_groups


def add_front_groups(rule: SigmaRule, field_groups: tuple[str, ...]) -> tuple[str, ...]:
    """Add the groups that go in front of others: `registry_rename`, `image_load`, `process_creation`, `firewall`,
    `dns`, `proxy`, `webserver`, `netflow`, `network_connections` and `network_dns`, and in front of them all the group
    of the product the rule names (`add_product_group`)."""
    for add_group in (
        add_registry_rename_group,
        add_image_load_group,
        add_process_creation_group,
        add_firewall_group,
        add_web_group,
        add_netflow_group,
        add_network_category_group,
        add_product_group,
    ):
        field_groups = add_group(rule, field_groups)
    return field_groups


def resolve_field_groups(rule: SigmaRule) -> tuple[str, ...]:
    """Return the field groups for a rule's field mappings: those of `_log_source_field_groups`, with the groups of
    `add_front_groups` in front."""
    return add_front_groups(rule, _log_source_field_groups(rule))


def _log_source_field_groups(rule: SigmaRule) -> tuple[str, ...]:
    """The field groups from the log source or the event IDs, chosen as 1.0.0 chose them, with the changes listed at
    the top of this module.

    The log source's category, service and product are looked up in that order, each among names of its own kind
    (#51). If none is known, the event IDs that `_mapping_event_ids` finds give the groups, merged in
    `FIELD_GROUP_PRECEDENCE` order. This doesn't depend on the filter: a rule whose event IDs give no filter still gets
    their field mappings.
    """
    logsource = rule.logsource
    for name, table in (
        (logsource.category, CATEGORY_FIELD_GROUPS),
        (logsource.service, SERVICE_FIELD_GROUPS),
        (logsource.product, PRODUCT_FIELD_GROUPS),
    ):
        if name is not None and name in table:
            field_group = table[name]
            return (field_group,) if field_group else ()
    groups = {EVENT_ID_FIELD_GROUPS[event_id] for event_id in _mapping_event_ids(rule)}
    return _ordered({group for group in groups if group is not None})


def resolve_event_source(rule: SigmaRule) -> EventSource:
    """The rule's filter types and its field groups, each decided on its own."""
    return EventSource(resolve_event_types(rule), resolve_field_groups(rule))


def all_event_type_entries() -> Iterator[tuple[str, frozenset[str]]]:
    """Yield every entry of the event-type tables with a label naming the table and key."""
    for name, table in (
        ("SYSMON_EVENT_IDS", SYSMON_EVENT_IDS),
        ("WINDOWS_CATEGORIES", WINDOWS_CATEGORIES),
        ("GENERIC_CATEGORIES", GENERIC_CATEGORIES),
        ("SERVICES", SERVICES),
        ("PRODUCTS", PRODUCTS),
    ):
        for key, event_types in table.items():
            yield f"{name}[{key!r}]", event_types
    for service, (event_types, _) in NETWORK_CATEGORY_SERVICES.items():
        yield f"NETWORK_CATEGORY_SERVICES[{service!r}]", event_types
    for provider, event_ids in WINEVTLOG_EVENT_TYPES.items():
        for event_id, event_types in event_ids.items():
            yield f"WINEVTLOG_EVENT_TYPES[{provider!r}][{event_id!r}]", event_types


def all_field_group_entries() -> Iterator[tuple[str, str | None]]:
    """Yield every entry of the field-group tables with a label naming the table and key."""
    for name, table in (
        ("CATEGORY_FIELD_GROUPS", CATEGORY_FIELD_GROUPS),
        ("SERVICE_FIELD_GROUPS", SERVICE_FIELD_GROUPS),
        ("PRODUCT_FIELD_GROUPS", PRODUCT_FIELD_GROUPS),
        ("EVENT_ID_FIELD_GROUPS", EVENT_ID_FIELD_GROUPS),
        ("EVENT_TYPE_FIELD_GROUPS", EVENT_TYPE_FIELD_GROUPS),
    ):
        for key, field_group in table.items():
            yield f"{name}[{key!r}]", field_group
    for service, (_, field_group) in NETWORK_CATEGORY_SERVICES.items():
        yield f"NETWORK_CATEGORY_SERVICES[{service!r}]", field_group
