"""Every log source and event-ID combination resolves to `main`'s field mappings and event types, except for the
intended changes listed in `intended_change`, each with its issue or decision. Where a change is allowed, the test
still asserts what the result must be: `main`'s field mappings where only the event types may change; no event types,
so no filter, with `main`'s field mappings where `main` gave a type that must no longer be written (#73); and the new
types and field mappings where #51 or #20 changes both.

`main` here is this fork's `main` before `event_types.py`: AttackIQ 1.0.0's lookup and tables, with the field groups
of several event types merged in sorted order (#3; 1.0.0 merged them in set order, so its result depended on Python's
string hashing). The tables are read from `tests/files/event_types_1_0_0.json`, a copy of the dictionaries in 1.0.0's
`sigma/pipelines/secops/utils.py`, and the lookup is rewritten here from `main`'s code:

- the log source's category, then service, then product, each looked up in one table merged from all three kinds;
- only if that gave nothing, in each section whose name starts with `sel`, the first top-level `EventID` item with a
  value in the event-ID table (one table for every log), whatever the condition says;
- the field mappings of each type's field group, merged with the alphabetically first type winning.

The field mappings are compared as the rule sees them: the type's mappings over the common ones. Both sides take
those mappings from today's `mappings.py`, so this checks which field group is chosen, not what a group contains. A
change to a group's fields, such as `record_type`, `answers` and `answer` in `network` (#98), is checked elsewhere
(`tests/test_dns_record_types.py`).

A registry rename rule maps `TargetObject` to `src.registry.registry_key` (#69), and `category: registry_rename` has
the registry mappings (#68). An image load rule maps `Image` and `OriginalFileName` with the `image_load` group (#109).
A rule with `category: firewall` maps the firewall fields with the `firewall` group (#210), unless its product has
mappings of its own. In the same way a rule with `category: dns`, `proxy` or `webserver` has the group with that name
(#227, #228, #229), and a web server rule has the event type NETWORK_CONNECTION besides NETWORK_HTTP (#229).
A process creation rule maps `Description`, `Product` and `Company` with the `process_creation` group (#108). All are
listed below and written out by hand.

The last test pins the content of the groups #109 changed against `main`'s, written out by hand, so that any other
change to them fails.

Where Google's WINEVTLOG page gives a type that 1.0.0 didn't have or named wrongly (#57, #31), the expected types
come from `GOOGLE_WINEVTLOG_TYPES`, written out here from the page rather than read from `winevtlog_event_types.json`.
"""

import dataclasses
import itertools
import json
import random
from dataclasses import dataclass
from pathlib import Path

import pytest

from sigma.pipelines.secops.event_types import EventSource, resolve_event_source
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.rule import SigmaRule

OLD = json.loads((Path(__file__).parent / "files" / "event_types_1_0_0.json").read_text(encoding="utf-8"))
OLD_MERGED: dict[str, str] = {**OLD["categories"], **OLD["services"], **OLD["products"]}
PRODUCTS = ["windows", "linux", "macos", None]
WINDOWS_SERVICES_WITH_EVENT_IDS = ["sysmon", "security", "system", "application", "bits-client", None]
# Event IDs 1.0.0 didn't know, on Sysmon and on the Security log.
UNKNOWN_EVENT_IDS = ["2", "27", "255", "4672", "4689", "99999"]

# 1.0.0's one event-ID table mixed Sysmon's numbers (below 1000) with the Security log's.
SYSMON_NUMBERED = {event_id for event_id in OLD["event_ids"] if int(event_id) < 1000}
SECURITY_NUMBERED = set(OLD["event_ids"]) - SYSMON_NUMBERED


@dataclass(frozen=True)
class Combination:
    product: str | None = None
    category: str | None = None
    service: str | None = None
    event_ids: tuple[str, ...] = ()
    # "selection": one section `sel` with the EventIDs; "or_other": `selection or other`, where `other` doesn't test
    # EventID; "list_of_maps": `sel` as a list of maps, one EventID in each; "not_filter": `selection and not filter`,
    # where only `filter`, a section main didn't search, tests EventID.
    shape: str = "selection"
    # A `Provider_Name` value written beside the EventIDs (only with event IDs and the "selection" shape).
    provider: str | None = None

    def rule(self) -> SigmaRule:
        logsource = {
            key: value
            for key, value in (("product", self.product), ("category", self.category), ("service", self.service))
            if value is not None
        }
        ids = [int(event_id) for event_id in self.event_ids]
        if not ids:
            detection: dict[str, object] = {"sel": {"x": "y"}, "condition": "sel"}
        elif self.shape == "selection":
            selection: dict[str, object] = {"EventID": ids}
            if self.provider is not None:
                selection = {"Provider_Name": self.provider, **selection}
            detection = {"sel": selection, "condition": "sel"}
        elif self.shape == "or_other":
            detection = {"selection": {"EventID": ids}, "other": {"x": "y"}, "condition": "selection or other"}
        elif self.shape == "list_of_maps":
            detection = {"sel": [{"EventID": event_id} for event_id in ids], "condition": "sel"}
        else:
            detection = {"selection": {"x": "y"}, "filter": {"EventID": ids}, "condition": "selection and not filter"}
        return SigmaRule.from_dict({"title": "t", "logsource": logsource, "detection": detection})

    def __str__(self) -> str:
        return (
            f"product={self.product} category={self.category} service={self.service}"
            f" EventID={','.join(self.event_ids)} {self.shape}"
            + ("" if self.provider is None else f" Provider_Name={self.provider}")
        )


def _effective_mapping(field_groups: list[str]) -> dict[str, str]:
    """The common mappings, overlaid by the field groups' merged mappings (the first group wins)."""
    all_mappings = get_field_mappings()
    mapping: dict[str, str] = dict(all_mappings["common"])
    for field_group in reversed(field_groups):
        mapping.update(all_mappings[field_group])
    return mapping


def main_resolution(combination: Combination) -> tuple[frozenset[str], dict[str, str]]:
    """`main`'s event types and field mappings for a combination."""
    found = (
        OLD_MERGED.get(combination.category or "")
        or OLD_MERGED.get(combination.service or "")
        or OLD_MERGED.get(combination.product or "")
    )
    if found:
        event_types = frozenset({found})
    elif combination.shape in ("list_of_maps", "not_filter"):
        # main read only top-level items of sections whose names start with `sel`.
        event_types = frozenset()
    else:
        event_types = frozenset(
            OLD["event_ids"][event_id] for event_id in combination.event_ids if event_id in OLD["event_ids"]
        )
    groups = [
        OLD["event_type_field_groups"][name] for name in sorted(event_types) if name in OLD["event_type_field_groups"]
    ]
    return event_types, _effective_mapping(groups)


def new_resolution(combination: Combination) -> tuple[frozenset[str], dict[str, str]]:
    source = resolve_event_source(combination.rule())
    return source.event_types, _effective_mapping(list(source.field_groups))


# #48: Windows categories whose types now follow Google's WINDOWS_SYSMON table.
SYSMON_CATEGORIES_WITH_NEW_TYPES = {"file_event", "registry_event", "create_remote_thread", "pipe_created"}
# Maintainer's decision on #63: categories whose only Sysmon source is a Windows-only event get no type on other
# products. Sysmon for Linux exists, but only for the taxonomy's process_creation, network_connection and file_event.
WINDOWS_ONLY_CATEGORIES = {
    "image_load",
    "driver_load",
    "dns_query",
    "file_change",
    "create_stream_hash",
    "registry_add",
    "registry_delete",
    "registry_set",
    "registry_event",
    "create_remote_thread",
    "pipe_created",
}
# #48: Sysmon event IDs whose type in Google's WINDOWS_SYSMON table differs from 1.0.0's (12 has no usable row, so no
# type), and Sysmon event IDs in Google's table that 1.0.0 didn't know. The other Sysmon IDs 1.0.0 knew (1, 3, 5, 6,
# 7, 9, 10, 11, 15, 22, 23 and 26) keep their types.
SYSMON_IDS_WITH_NEW_TYPES = {"4", "8", "12", "13", "14", "16", "17", "18", "19", "20", "21", "24", "25"}
SYSMON_IDS_NEW_IN_GOOGLE = {"2", "255"}
# #31: Security event IDs that 1.0.0 gave names outside the UDM enum.
SECURITY_IDS_WITH_CORRECTED_NAMES = {"4656", "4657", "4660", "4663", "4697", "4728", "4732", "4756"}
# #51: names 1.0.0 had in its service table that the Sigma taxonomy has as categories. As categories they keep their
# types and mappings, and each gets mappings of its own (#210, #227, #228, #229). `firewall` also gets NETWORK_FLOW
# (#232), and `webserver` NETWORK_CONNECTION (#229). As services they lose them, except `dns`.
MOVED_TO_CATEGORIES = {"dns", "firewall", "proxy", "webserver"}
# 1.0.0 matched `service: apache` and `service: nginx` in its product table (#51). They are kept as services.
KEPT_AS_SERVICES = {"apache", "nginx"}

# #57: types from Google's WINEVTLOG page ("Field mapping reference: device event field to UDM field by EventID",
# https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog, last updated 2026-12-01), for the
# providers and event IDs the combinations use, by provider as the page spells it. Each comment quotes the page.
SECURITY_AUDITING = "Microsoft-Windows-Security-Auditing"
GOOGLE_WINEVTLOG_TYPES: dict[str, dict[str, set[str]]] = {
    SECURITY_AUDITING: {
        "4624": {"USER_LOGIN"},  # metadata.event_type = USER_LOGIN
        "4625": {"USER_LOGIN"},  # metadata.event_type = USER_LOGIN
        "4656": {"USER_RESOURCE_ACCESS"},  # metadata.event_type = USER_RESOURCE_ACCESS
        "4657": {"REGISTRY_MODIFICATION"},  # metadata.event_type = REGISTRY_MODIFICATION
        "4660": {"USER_RESOURCE_DELETION"},  # metadata.event_type = USER_RESOURCE_DELETION
        # metadata.event_type = FILE_OPEN (ObjectType = File, SymbolicLink), REGISTRY_UNCATEGORIZED (ObjectType =
        # Key), PROCESS_OPEN (ObjectType = Process), USER_RESOURCE_ACCESS (ObjectType = Event)
        "4663": {"FILE_OPEN", "REGISTRY_UNCATEGORIZED", "PROCESS_OPEN", "USER_RESOURCE_ACCESS"},
        "4672": {"USER_LOGIN"},  # metadata.event_type = USER_LOGIN
        "4688": {"PROCESS_LAUNCH"},  # metadata.event_type = PROCESS_LAUNCH
        "4689": {"PROCESS_TERMINATION"},  # metadata.event_type = PROCESS_TERMINATION
        "4697": {"SERVICE_UNSPECIFIED"},  # metadata.event_type = SERVICE_UNSPECIFIED
        "4720": {"USER_CREATION"},  # metadata.event_type = USER_CREATION
        "4728": {"GROUP_MODIFICATION"},  # metadata.event_type = GROUP_MODIFICATION
        "4732": {"GROUP_MODIFICATION"},  # metadata.event_type = GROUP_MODIFICATION
        "4756": {"GROUP_MODIFICATION"},  # metadata.event_type = GROUP_MODIFICATION
        "5156": {"NETWORK_CONNECTION"},  # metadata.event_type = NETWORK_CONNECTION
    },
    "Microsoft-Windows-Eventlog": {
        "1102": {"SYSTEM_AUDIT_LOG_WIPE"},  # metadata.event_type = SYSTEM_AUDIT_LOG_WIPE
    },
    "Service Control Manager": {
        "7045": {"SERVICE_CREATION"},  # metadata.event_type = SERVICE_CREATION
        # If the param2 log field value is equal to stopped, then the metadata.event_type UDM field is set to
        # SERVICE_STOP. Else, if ... start, ... SERVICE_START. Else, if ... running, ... SERVICE_UNSPECIFIED.
        "7036": {"SERVICE_STOP", "SERVICE_START", "SERVICE_UNSPECIFIED"},
    },
    "Microsoft-Windows-HAL": {
        "16": {"SYSTEM_AUDIT_LOG_UNCATEGORIZED"},  # metadata.event_type = SYSTEM_AUDIT_LOG_UNCATEGORIZED
    },
    "Microsoft-Windows-Kernel-General": {
        "16": {"REGISTRY_MODIFICATION"},  # metadata.event_type = REGISTRY_MODIFICATION
    },
    "Microsoft-Windows-WindowsUpdateClient": {
        "16": {"STATUS_UPDATE"},  # metadata.event_type = STATUS_UPDATE
    },
    "Application Error": {
        "1000": {"STATUS_UPDATE"},  # metadata.event_type = STATUS_UPDATE
    },
    "Microsoft-Windows-PowerShell": {
        "4104": {"PROCESS_LAUNCH"},  # metadata.event_type = PROCESS_LAUNCH
        "4105": {"SERVICE_START"},  # metadata.event_type = SERVICE_START
    },
}
# Security event IDs that 1.0.0 didn't know and Google's page documents.
SECURITY_IDS_NEW_IN_GOOGLE = set(GOOGLE_WINEVTLOG_TYPES[SECURITY_AUDITING]) - set(OLD["event_ids"])
# Providers written beside event IDs on System and Application (#57), with the IDs of each that the combinations use.
# A pair the page doesn't document (16 under Service Control Manager) gives no filter.
PROVIDER_EVENT_IDS: dict[str, dict[str, list[str]]] = {
    "system": {
        "Service Control Manager": ["7045", "7036", "16"],
        "Microsoft-Windows-HAL": ["16"],
        "Microsoft-Windows-Kernel-General": ["16"],
        "Microsoft-Windows-WindowsUpdateClient": ["16"],
    },
    "application": {"Application Error": ["1000", "16"]},
    "security": {"Microsoft-Windows-Eventlog": ["1102", "4624"], SECURITY_AUDITING: ["4624", "4672"]},
}

EXACT, TYPES_ONLY, TYPES_AND_MAPPINGS = "exact", "types only", "types and mappings"
# `main` gave one or more types, and now there must be none, so no filter. The field mappings are main's.
NO_FILTER = "no filter"
# The types are Google's WINEVTLOG types for the provider and event IDs (`google_types`), whether or not they differ
# from main's, and the field mappings are main's.
GOOGLE_TYPES = "Google's types"


def google_types(combination: Combination) -> frozenset[str]:
    """The types Google's page gives a Windows channel combination (#57): its provider's types for every event ID, or
    none when the page doesn't document one of them. The provider is the one written beside the IDs, or else the
    channel's: Microsoft-Windows-Security-Auditing for `security`, Microsoft-Windows-PowerShell for `powershell`, and
    none for System and Application. Only `product: windows` has these channels."""
    if combination.product != "windows":
        return frozenset()
    channel_providers = {"security": SECURITY_AUDITING, "powershell": "Microsoft-Windows-PowerShell"}
    provider = combination.provider or channel_providers.get(combination.service or "")
    documented = GOOGLE_WINEVTLOG_TYPES.get(provider or "", {})
    if not combination.event_ids or not all(event_id in documented for event_id in combination.event_ids):
        return frozenset()
    return frozenset().union(*(documented[event_id] for event_id in combination.event_ids))


def _matched_by_another_kind(combination: Combination) -> bool:
    """main found the log source's type only because a name of one kind matched a table of another kind (#51), and
    the name isn't one this change keeps."""
    for name, kind, own_table in (
        (combination.category, "category", OLD["categories"]),
        (combination.service, "service", OLD["services"]),
        (combination.product, "product", OLD["products"]),
    ):
        if name is not None and name in OLD_MERGED:
            if name in own_table:
                return False
            if kind == "category" and name in MOVED_TO_CATEGORIES:
                return False
            return not (kind == "service" and name in KEPT_AS_SERVICES)
    return False


def _sysmon_table_change(event_ids: set[str]) -> tuple[str, str]:
    """#48: the change for Sysmon event IDs whose types follow Google's WINDOWS_SYSMON table."""
    if "12" in event_ids:
        return NO_FILTER, "#48: Google's WINDOWS_SYSMON table has no usable row for Sysmon event ID 12, so no filter"
    return TYPES_ONLY, "#48: Sysmon event IDs get Google's WINDOWS_SYSMON types"


def intended_change(combination: Combination) -> tuple[str, str]:
    """What may differ from `main` for this combination (`EXACT`, `TYPES_ONLY`, `NO_FILTER`, `TYPES_AND_MAPPINGS` or
    `GOOGLE_TYPES`), and why."""
    product, category, service = combination.product, combination.category, combination.service
    event_ids = set(combination.event_ids)
    if _matched_by_another_kind(combination):
        return TYPES_AND_MAPPINGS, "#51: a name is only looked up among names of its own kind"
    if service in MOVED_TO_CATEGORIES - {"dns"} and category is None:
        return TYPES_AND_MAPPINGS, "#51: firewall, proxy and webserver are categories, not services"
    if category is not None and category in OLD_MERGED:
        if category == "file_event" and product != "windows":
            return NO_FILTER, "decision: file_event on products other than Windows gets no type"
        if category in WINDOWS_ONLY_CATEGORIES and product != "windows":
            return NO_FILTER, "decision on #63: Windows-only categories get no type on other products"
        if category in SYSMON_CATEGORIES_WITH_NEW_TYPES:
            return TYPES_ONLY, "#48: Sysmon categories get Google's WINDOWS_SYSMON types"
        if category == "webserver":
            return TYPES_ONLY, "#229: web server rules also search NETWORK_CONNECTION events"
        if category == "firewall":
            return TYPES_ONLY, "#232: firewall rules search NETWORK_FLOW too"
        return EXACT, ""
    if service == "wmi" and category is None:
        return NO_FILTER, "#51: wmi no longer gets PROCESS_LAUNCH"
    if service == "powershell" and category is None:
        return GOOGLE_TYPES, "#57: powershell gets Google's types for its event IDs instead of PROCESS_LAUNCH"
    if service is not None and service in OLD_MERGED or not event_ids:
        return EXACT, ""
    if combination.shape == "not_filter":
        return EXACT, ""
    if product == "windows" and combination.shape == "selection":
        if combination.provider is not None:
            return GOOGLE_TYPES, "#57: the provider written beside the event IDs chooses Google's types"
        if service == "security" and event_ids & SECURITY_IDS_NEW_IN_GOOGLE:
            return GOOGLE_TYPES, "#57: Security event IDs 1.0.0 didn't know get Google's WINEVTLOG types"
    if not event_ids & set(OLD["event_ids"]):
        # main knew none of the IDs, so it gave no type and no field mappings, and neither do the new tables, unless
        # they are Sysmon IDs that only Google's table has, all required by the condition on their own log.
        if (
            product == "windows"
            and service == "sysmon"
            and event_ids <= SYSMON_IDS_NEW_IN_GOOGLE
            and combination.shape != "or_other"
        ):
            return TYPES_ONLY, "#48: Sysmon event IDs 1.0.0 didn't know get Google's WINDOWS_SYSMON types"
        return EXACT, ""
    if combination.shape == "list_of_maps":
        return TYPES_AND_MAPPINGS, "#20: event IDs inside a list of maps are read when there are no others"
    if combination.shape == "or_other":
        return NO_FILTER, "#56: event IDs give a type only when the condition requires them"
    if not event_ids <= set(OLD["event_ids"]):
        # 2 and 255 are in Google's table, so with Sysmon IDs 1.0.0 knew they are all looked up in it.
        if product == "windows" and service == "sysmon" and event_ids <= SYSMON_NUMBERED | SYSMON_IDS_NEW_IN_GOOGLE:
            return _sysmon_table_change(event_ids)
        return NO_FILTER, "#47: an event ID that isn't in its log's table here means no filter"
    on_its_own_log = product == "windows" and (
        (service == "sysmon" and event_ids <= SYSMON_NUMBERED)
        or (service == "security" and event_ids <= SECURITY_NUMBERED)
    )
    if not on_its_own_log:
        return NO_FILTER, "#46: event IDs are read only on the log they belong to (Sysmon or a Windows channel)"
    if service == "sysmon":
        if event_ids & SYSMON_IDS_WITH_NEW_TYPES:
            return _sysmon_table_change(event_ids)
        return EXACT, ""
    if event_ids & SECURITY_IDS_WITH_CORRECTED_NAMES:
        return GOOGLE_TYPES, "#31: corrected Security names, from Google's WINEVTLOG rows"
    return EXACT, ""


# #69: where `TargetObject`, a rename's old name, goes in a registry rename rule.
RENAME_MAPPING = {"TargetObject": "src.registry.registry_key"}


def requires_only_event_14(combination: Combination) -> bool:
    """#69: the combination's condition requires `EventID: 14` and no other ID. A list of maps with the one ID is such a
    condition; `selection or other` and `selection and not filter` don't require it."""
    return combination.event_ids == ("14",) and combination.shape in ("selection", "list_of_maps")


# #109 and #224: the fields an image load rule maps differently from the other process rules.
IMAGE_LOAD_MAPPING = {
    "CommandLine": "principal.process.command_line",
    "Image": "principal.process.file.full_path",
    "OriginalFileName": "target.file.exif_info.original_file",
}


def is_image_load(combination: Combination) -> bool:
    """#109: the category is `image_load`, or the event IDs choose the groups of a Sysmon rule whose condition requires
    `EventID: 7` and no other ID."""
    return combination.category == "image_load" or (
        combination.service == "sysmon"
        and combination.category not in OLD_MERGED
        and combination.event_ids == ("7",)
        and combination.shape in ("selection", "list_of_maps")
    )


# #108: the fields a process creation rule maps besides those of the `process` group.
PROCESS_CREATION_MAPPING = {
    "Description": "target.process.file.exif_info.file_description",
    "Product": "target.process.file.exif_info.product",
    "Company": "target.process.file.exif_info.company",
}


# #127: the fields a rule with `product: github` maps besides those of its other groups.
GITHUB_MAPPING = {
    "action": "metadata.product_event_type",
    "actor": "principal.user.userid",
    "actor_ip": "principal.ip",
    "actor_location.country_code": "principal.location.country_or_region",
    "user": "target.user.userid",
    "org": "target.administrative_domain",
    "repo": "target.resource.name",
    "user_agent": "network.http.user_agent",
    "oauth_application": "principal.application",
    "hashed_token": "network.session_id",
}


# #210: the fields a firewall rule maps besides those of the `network` group.
FIREWALL_MAPPING = {
    "src_ip": "principal.ip",
    "src_port": "principal.port",
    "dst_ip": "target.ip",
    "dst_port": "target.port",
    "action": "security_result.action",
    "blocked": "security_result.action",
}

# #227, #228, #229, #235, #236: the fields a DNS, proxy or web server rule maps besides those of the `network` group.
WEB_MAPPINGS = {
    "dns": {"query": "network.dns.questions.name"},
    "proxy": {
        "c-uri": "target.url",
        "cs-uri": "target.url",
        "c-uri-extension": "target.url",
        "c-uri-query": "target.url",
        "cs-uri-query": "target.url",
        "c-uri-stem": "target.url",
        "cs-uri-stem": "target.url",
        "c-useragent": "network.http.user_agent",
        "cs-method": "network.http.method",
        "cs-host": "target.hostname",
        "r-dns": "target.hostname",
        "sc-status": "network.http.response_code",
        "cs-referrer": "network.http.referral_url",
        "cs-bytes": "network.sent_bytes",
        "sc-bytes": "network.received_bytes",
        "src_ip": "principal.ip",
        "c-ip": "principal.ip",
        "dst_ip": "target.ip",
    },
    "webserver": {
        "cs-uri": "target.url",
        "cs-uri-query": "target.url",
        "cs-uri-stem": "target.url",
        "cs-method": "network.http.method",
        "sc-status": "network.http.response_code",
        "cs-user-agent": "network.http.user_agent",
        "cs-referer": "network.http.referral_url",
        "cs-username": "principal.user.userid",
        "c-ip": "principal.ip",
        "s-ip": "target.ip",
        "s-port": "target.port",
        "s-computername": "target.hostname",
        "s-sitename": "target.application",
    },
}


def expected_mapping(combination: Combination, mapping_before: dict[str, str]) -> dict[str, str]:
    """The field mappings the combination must get, from those it would get without #69, #108, #109, #127,
    #210, #227, #228, #229, #235 and #236."""
    if combination.product == "github":
        mapping_before = {**mapping_before, **GITHUB_MAPPING}
    elif combination.category == "firewall":
        return {**mapping_before, **FIREWALL_MAPPING}
    elif combination.category in WEB_MAPPINGS:
        return {**mapping_before, **WEB_MAPPINGS[combination.category]}
    if requires_only_event_14(combination):
        return {**mapping_before, **RENAME_MAPPING}
    if is_image_load(combination):
        return {**mapping_before, **IMAGE_LOAD_MAPPING}
    if combination.category == "process_creation":
        return {**mapping_before, **PROCESS_CREATION_MAPPING}
    return mapping_before


def _combinations() -> list[Combination]:
    combinations: list[Combination] = []
    for name in sorted(set(OLD_MERGED)):
        for product in PRODUCTS:
            combinations.append(Combination(product=product, category=name))
            combinations.append(Combination(product=product, service=name))
        combinations.append(Combination(product=name))
    for event_id in OLD["event_ids"]:
        for service in WINDOWS_SERVICES_WITH_EVENT_IDS:
            combinations.append(Combination(product="windows", service=service, event_ids=(event_id,)))
        combinations.append(Combination(product="windows", category="ps_script", event_ids=(event_id,)))
        combinations.append(Combination(service="sysmon", event_ids=(event_id,)))
        for product in ("linux", "x"):
            combinations.append(Combination(product=product, event_ids=(event_id,)))
    # Pairs of event IDs on their own log, whose field groups main merged.
    for service, numbered in (("sysmon", SYSMON_NUMBERED), ("security", SECURITY_NUMBERED)):
        for pair in itertools.combinations(sorted(numbered, key=int), 2):
            combinations.append(Combination(product="windows", service=service, event_ids=pair))
    # Pairs of one Sysmon-numbered and one Security-numbered ID on the Security log: their field groups include every
    # group paired with `authentication` and `common` (event ID 4 with 4624, for example), so the order in which main
    # merged them is checked for those groups too.
    for sysmon_id in sorted(SYSMON_NUMBERED, key=int):
        for security_id in sorted(SECURITY_NUMBERED, key=int):
            combinations.append(Combination(product="windows", service="security", event_ids=(sysmon_id, security_id)))
    # Event IDs main didn't know, alone and with known ones (#47), in an OR with an unpinned branch (#56), and in a
    # list of maps (#20).
    for service, numbered in (("sysmon", SYSMON_NUMBERED), ("security", SECURITY_NUMBERED)):
        for unknown in UNKNOWN_EVENT_IDS:
            combinations.append(Combination(product="windows", service=service, event_ids=(unknown,)))
            for known in sorted(numbered, key=int):
                combinations.append(Combination(product="windows", service=service, event_ids=(known, unknown)))
        for known in sorted(numbered, key=int):
            for shape in ("or_other", "list_of_maps", "not_filter"):
                combinations.append(Combination(product="windows", service=service, event_ids=(known,), shape=shape))
    # A seeded random sample of event-ID sets of size 1 to 4, on several logs and in each shape.
    sample = random.Random(20261202)
    pool = sorted(set(OLD["event_ids"]) | set(UNKNOWN_EVENT_IDS), key=int)
    logs = [("windows", "sysmon"), ("windows", "security"), ("windows", "system"), (None, "sysmon"), ("linux", None)]
    for _ in range(300):
        product, service = sample.choice(logs)
        ids = tuple(sorted(sample.sample(pool, sample.randint(1, 4)), key=int))
        shape = sample.choice(["selection", "selection", "or_other", "list_of_maps", "not_filter"])
        combinations.append(Combination(product=product, service=service, event_ids=ids, shape=shape))
    # #57: providers written beside the event IDs, on System, Application and Security, alone and in pairs of IDs, and
    # the same IDs without a provider.
    for service, providers in PROVIDER_EVENT_IDS.items():
        for provider, event_ids in providers.items():
            for count in (1, 2):
                for ids in itertools.combinations(event_ids, count):
                    combinations.append(Combination(product="windows", service=service, event_ids=ids))
                    combinations.append(
                        Combination(product="windows", service=service, event_ids=ids, provider=provider)
                    )
    # #57: powershell event IDs Google documents, one it doesn't (4106), and the same on another product.
    for product in ("windows", "linux"):
        for ids in (("4104",), ("4105",), ("4106",), ("4104", "4105"), ("4104", "4106")):
            combinations.append(Combination(product=product, service="powershell", event_ids=ids))
    # The five shapes the second Mythos review reproduced on 4df7d78.
    combinations += [
        Combination(product="windows", service="security", event_ids=("4688", "4689")),
        Combination(product="windows", service="sysmon", event_ids=("1", "27")),
        Combination(product="windows", service="security", event_ids=("4624", "4672")),
        Combination(product="windows", service="security", event_ids=("4688",), shape="or_other"),
        Combination(service="sysmon", event_ids=("1",)),
    ]
    # #127: a product with field mappings of its own, alone and with other names that choose a group.
    combinations += [
        Combination(product="github"),
        Combination(product="github", category="process_creation"),
        Combination(product="github", category="firewall"),
        Combination(product="github", category="dns"),
        Combination(product="github", category="proxy"),
        Combination(product="github", category="webserver"),
        # #210: a product without them.
        Combination(product="cisco", category="firewall"),
        Combination(product="cisco", category="firewall", service="asa"),
        Combination(product="github", service="nginx"),
    ]
    return list(dict.fromkeys(combinations))


COMBINATIONS = _combinations()


@pytest.mark.parametrize("combination", COMBINATIONS, ids=str)
def test_resolution_matches_main_except_intended_changes(combination):
    main_types, main_mapping = main_resolution(combination)
    new_types, new_mapping = new_resolution(combination)
    allowed, reason = intended_change(combination)
    if allowed == EXACT:
        assert (new_types, new_mapping) == (main_types, expected_mapping(combination, main_mapping))
    elif allowed == TYPES_ONLY:
        assert new_mapping == expected_mapping(combination, main_mapping)
        assert new_types != main_types
        if reason.startswith("#232"):
            assert new_types == {"NETWORK_CONNECTION", "NETWORK_FLOW"}
    elif allowed == NO_FILTER:
        # #73: exactly no types, where main gave some, so a wrong type fails here.
        assert new_types == frozenset()
        assert main_types
        assert new_mapping == expected_mapping(combination, main_mapping)
    elif allowed == GOOGLE_TYPES:
        # #57: Google's types, which may equal main's (4624 and 4672 both give USER_LOGIN), and main's mappings.
        assert new_mapping == expected_mapping(combination, main_mapping)
        assert new_types == google_types(combination)
    elif reason.startswith("#51"):
        # Each name in these combinations is one 1.0.0 knew only as another kind (or a service that is now only a
        # category), and the other names are products it didn't know, so nothing matches: no type, no field groups.
        assert resolve_event_source(combination.rule()) == EventSource(frozenset(), ())
        assert (new_types, new_mapping) != (main_types, main_mapping)
    else:
        # #20: the event IDs in the list of maps count as if they were written at the top level of the section: main's
        # field mappings for that rule, and the same types as the new code gives it. A few of these still equal main's
        # result, by coincidence: their known IDs give only the common mappings (event ID 4, or IDs whose 1.0.0 type
        # had no field group), which main used anyway, and no filter, because they aren't on their own log. They stay
        # here because #20's lookup is what gives their result, which the two assertions pin down.
        assert reason.startswith("#20")
        top_level = dataclasses.replace(combination, shape="selection")
        assert new_mapping == expected_mapping(combination, main_resolution(top_level)[1])
        assert new_types == new_resolution(top_level)[0]


def test_allow_list_counts():
    # How many combinations must match main exactly, may change their types only, must get no types with main's
    # mappings, may change their mappings too, or must get exactly Google's WINEVTLOG types with main's mappings.
    # A change to the allow-list or the combinations changes these on purpose.
    counts = {EXACT: 0, TYPES_ONLY: 0, NO_FILTER: 0, TYPES_AND_MAPPINGS: 0, GOOGLE_TYPES: 0}
    for combination in COMBINATIONS:
        counts[intended_change(combination)[0]] += 1
    assert counts == EXPECTED_COUNTS
    # #69: how many combinations get the rename mapping, whichever way their types may change.
    assert sum(requires_only_event_14(combination) for combination in COMBINATIONS) == EXPECTED_RENAME_ONLY
    # #109: how many combinations get the image load mappings.
    assert sum(is_image_load(combination) for combination in COMBINATIONS) == EXPECTED_IMAGE_LOAD


EXPECTED_RENAME_ONLY = 11
EXPECTED_IMAGE_LOAD = 7


EXPECTED_COUNTS = {EXACT: 278, TYPES_ONLY: 290, NO_FILTER: 1045, TYPES_AND_MAPPINGS: 251, GOOGLE_TYPES: 138}


@pytest.mark.parametrize("name", sorted(MOVED_TO_CATEGORIES))
def test_categories_moved_from_the_service_table_keep_their_1_0_0_results_and_two_get_more(name):
    """Firewall rules also search NETWORK_FLOW (#232), and web server rules NETWORK_CONNECTION (#229)."""
    added = {"firewall": {"NETWORK_FLOW"}, "webserver": {"NETWORK_CONNECTION"}}.get(name, set())
    for product in PRODUCTS:
        combination = Combination(product=product, category=name)
        assert intended_change(combination)[0] == (TYPES_ONLY if added else EXACT)
        main_types, main_mapping = main_resolution(combination)
        assert new_resolution(combination) == (main_types | added, expected_mapping(combination, main_mapping))


@pytest.mark.parametrize("product", PRODUCTS)
def test_the_registry_rename_category_is_new(product):
    # #68: 1.0.0 didn't know the category, so it gave no type and only the common mappings. It now has the registry
    # mappings, with `TargetObject` in `src` (#69).
    combination = Combination(product=product, category="registry_rename")
    common = dict(get_field_mappings()["common"])
    assert main_resolution(combination) == (frozenset(), common)
    types, mapping = new_resolution(combination)
    assert types == (frozenset({"REGISTRY_MODIFICATION"}) if product == "windows" else frozenset())
    assert mapping == {
        **common,
        "TargetObject": "src.registry.registry_key",
        "Details": "target.registry.registry_value_data",
        "EventType": "metadata.event_type",
        "CommandLine": "principal.process.command_line",
        "Image": "principal.process.file.full_path",
        "ProcessId": "principal.process.pid",
        "User": "principal.user.userid",
        "ObjectName": "target.registry.registry_key",
        "ObjectValueName": "target.registry.registry_value_name",
        "NewName": "target.registry.registry_key",
    }


# The groups that #109 changed, as `main` had them before it (91e9cd3).
MAIN_PROCESS_GROUP = {
    "CommandLine": "target.process.command_line",
    "CurrentDirectory": "target.process.file.full_path",
    "Image": "target.process.file.full_path",
    "GrandparentCommandLine": "principal.process.parent_process.command_line",
    "OriginalFileName": "target.process.file.names",
    "ParentImage": "principal.process.file.full_path",
    "ParentCommandLine": "principal.process.command_line",
    "ProcessGuid": "target.process.product_specific_process_id",
    "ProcessId": "target.process.pid",
    "ParentProcessImage": "principal.process.file.full_path",
    "ParentProcessCommandLine": "principal.process.command_line",
    "ParentProcessId": "principal.process.pid",
    "ParentProcessGuid": "principal.process.product_specific_process_id",
    "ParentUser": "principal.user.userid",
    "IntegrityLevel": "target.process.integrity_level_rid",
    "User": "target.user.userid",
}
MAIN_FILE_GROUP = {
    "TargetFilename": "target.file.names",
    "Image": "target.process.file.full_path",
    "ObjectName": "target.file.full_path",
    "OldName": "target.file.names",
    "NewName": "target.file.names",
    "OriginalFileName": "target.file.names",
}


def test_the_groups_changed_by_108_109_and_224_change_only_as_listed():
    mappings = get_field_mappings()
    process = {name: field for name, field in MAIN_PROCESS_GROUP.items() if name != "CurrentDirectory"}
    assert mappings["process"] == {
        **process,
        "OriginalFileName": "target.process.file.exif_info.original_file",
        "ImageLoaded": "target.process.file.full_path",
        "SourceImage": "principal.process.file.full_path",
        "TargetImage": "target.process.file.full_path",
    }
    assert mappings["process_creation"] == PROCESS_CREATION_MAPPING
    assert mappings["file"] == {
        **MAIN_FILE_GROUP,
        "TargetFilename": "target.file.full_path",
        "Image": "principal.process.file.full_path",
        "OriginalFileName": "target.file.exif_info.original_file",
        "CommandLine": "principal.process.command_line",
    }
    assert mappings["image_load"] == IMAGE_LOAD_MAPPING
