"""Regression tests for the event types chosen from Google's parser tables: #20, #31, #32, #46, #47, #48, #51, #56,
#57.

Every test compares whole outputs in both output formats.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import event_types, secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.transformations import EventTypeFieldMappingTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.rule import SigmaRule
from tests.query_oracle import query_line
from tests.repeated_fields import any_value
from tests.test_event_sources import UNDOCUMENTED_EVENT_ID

HOST = "        principal.hostname: h"


def _rule(logsource: str, detection: str, condition: str = "selection") -> str:
    return f"title: t\nstatus: test\nlogsource: {logsource}\ndetection:\n{detection}\n    condition: {condition}\n"


def _windows_service(service: str) -> str:
    return f"{{product: windows, service: {service}}}"


def _category(category: str, product: str = "windows") -> str:
    return f"{{product: {product}, category: {category}}}"


def _event_id(event_ids: str) -> str:
    return f"    selection:\n        EventID: {event_ids}\n{HOST}"


def _any_member(alias: str, text: str) -> str:
    """A grouped alias compared with a quoted text in YARA-L: the comparison on each member, joined with OR (#145)."""
    members = SecOpsBackend.udm_schema["GroupedFields"][alias]
    return any_value("(" + " OR ".join(f'$event1.{member} = "{text}" nocase' for member in members) + ")")


def _expected(event_types: list[str], query: str, yara_l_query: str) -> dict[str, list[str]]:
    """The whole output in both formats: `query` with the given event types in front, or alone when there are none.

    Several event types are in parentheses; the query is in them when its text has an OR outside them (#102).
    """
    default = " OR ".join(f'metadata.event_type = "{name}"' for name in event_types)
    yara_l = " OR ".join(f'$event1.metadata.event_type = "{name}"' for name in event_types)
    if len(event_types) > 1:
        default, yara_l = f"({default})", f"({yara_l})"
    events = (f"    {yara_l}\n" if event_types else "") + f"    {query_line(yara_l_query)}"
    return {
        "default": [f"{default} AND {query_line(query)}" if event_types else query],
        "yara_l": [
            f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n{events}'
            "\n\n  condition:\n    $event1\n}"
        ],
    }


def _convert(rule: str, output_format: str) -> list[str]:
    return SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), output_format)


def _host_query(event_id: str) -> tuple[str, str]:
    """The query for an EventID and a host. A single ID is a quoted string, as on every string field (#84); a
    value starting with "/" is the regular expression a list of IDs becomes, written as it is."""
    value = event_id if event_id.startswith("/") else f'"{event_id}" nocase'
    return (
        f'metadata.product_event_type = {value} AND principal.hostname = "h" nocase',
        f'$event1.metadata.product_event_type = {value} AND $event1.principal.hostname = "h" nocase',
    )


def _provider_event_id(provider: str, event_ids: str) -> str:
    """A `selection` that pins `Provider_Name` and `EventID`, with a host."""
    return f'    selection:\n        Provider_Name: "{provider}"\n        EventID: {event_ids}\n{HOST}'


def _provider_host_query(provider: str, event_id: str) -> tuple[str, str]:
    return (
        f'metadata.product_name = "{provider}" nocase AND metadata.product_event_type = "{event_id}" nocase'
        ' AND principal.hostname = "h" nocase',
        f'$event1.metadata.product_name = "{provider}" nocase'
        f' AND $event1.metadata.product_event_type = "{event_id}" nocase'
        ' AND $event1.principal.hostname = "h" nocase',
    )


CASES = {
    # #20: an EventID inside a list of maps counts, so the process field mappings apply.
    "20-list-of-maps": (
        _rule(
            _windows_service("security"),
            "    selection:\n        - EventID: 4688\n          CommandLine: a.exe\n"
            "        - EventID: 4688\n          CommandLine: b.exe",
        ),
        _expected(
            ["PROCESS_LAUNCH"],
            '((metadata.product_event_type = "4688" nocase AND target.process.command_line = "a.exe" nocase)'
            ' OR (metadata.product_event_type = "4688" nocase AND target.process.command_line = "b.exe" nocase))',
            '(($event1.metadata.product_event_type = "4688" nocase'
            ' AND $event1.target.process.command_line = "a.exe" nocase)'
            ' OR ($event1.metadata.product_event_type = "4688" nocase'
            ' AND $event1.target.process.command_line = "b.exe" nocase))',
        ),
    ),
    # #31: the names Google's WINEVTLOG parser stores, not names outside the UDM enum.
    "31-4697": (
        _rule(_windows_service("security"), _event_id("4697")),
        _expected(["SERVICE_UNSPECIFIED"], *_host_query("4697")),
    ),
    "31-4728": (
        _rule(_windows_service("security"), _event_id("4728")),
        _expected(["GROUP_MODIFICATION"], *_host_query("4728")),
    ),
    "31-4657": (
        _rule(_windows_service("security"), _event_id("4657")),
        _expected(["REGISTRY_MODIFICATION"], *_host_query("4657")),
    ),
    "31-4656": (
        _rule(_windows_service("security"), _event_id("4656")),
        _expected(["USER_RESOURCE_ACCESS"], *_host_query("4656")),
    ),
    "31-4660": (
        _rule(_windows_service("security"), _event_id("4660")),
        _expected(["USER_RESOURCE_DELETION"], *_host_query("4660")),
    ),
    "31-4663": (
        _rule(_windows_service("security"), _event_id("4663")),
        _expected(
            ["FILE_OPEN", "PROCESS_OPEN", "REGISTRY_UNCATEGORIZED", "USER_RESOURCE_ACCESS"], *_host_query("4663")
        ),
    ),
    # #46: event IDs of other logs aren't looked up in Sysmon's numbering.
    "46-application-1": (_rule(_windows_service("application"), _event_id("1")), _expected([], *_host_query("1"))),
    "46-system-16": (_rule(_windows_service("system"), _event_id("16")), _expected([], *_host_query("16"))),
    "46-rpc-firewall-3": (
        _rule("{product: rpc_firewall, category: application}", _event_id("3")),
        _expected([], *_host_query("3")),
    ),
    # #47: one ID that isn't in the table means no filter; all IDs in the table means their types.
    "47-partly-known": (
        _rule(_windows_service("security"), _event_id(f"[4624, {UNDOCUMENTED_EVENT_ID}]")),
        _expected([], *_host_query(f"/^4624$|^{UNDOCUMENTED_EVENT_ID}$/ nocase")),
    ),
    "47-all-known": (
        _rule(_windows_service("security"), _event_id("[4624, 4625]")),
        _expected(["USER_LOGIN"], *_host_query("/^4624$|^4625$/ nocase")),
    ),
    # #48: Sysmon log sources get the types Google's WINDOWS_SYSMON parser stores.
    "48-file_event": (
        _rule(_category("file_event"), "    selection:\n        TargetFilename: a.txt"),
        _expected(
            ["FILE_CREATION"],
            'target.file.full_path = "a.txt" nocase',
            '$event1.target.file.full_path = "a.txt" nocase',
        ),
    ),
    "48-registry_event": (
        _rule(_category("registry_event"), "    selection:\n        TargetObject: k"),
        _expected(
            ["REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"],
            'target.registry.registry_key = "k" nocase',
            '$event1.target.registry.registry_key = "k" nocase',
        ),
    ),
    "48-pipe_created": (
        _rule(_category("pipe_created"), "    selection:\n        Image: a.exe"),
        _expected(
            ["PROCESS_UNCATEGORIZED"],
            'principal.process.file.full_path = "a.exe" nocase',
            '$event1.principal.process.file.full_path = "a.exe" nocase',
        ),
    ),
    "48-create_remote_thread": (
        _rule(_category("create_remote_thread"), "    selection:\n        Image: a.exe"),
        _expected(
            ["PROCESS_INJECTION", "PROCESS_MODULE_LOAD"],
            'target.process.file.full_path = "a.exe" nocase',
            '$event1.target.process.file.full_path = "a.exe" nocase',
        ),
    ),
    "48-wmi_event-19": (
        _rule(_category("wmi_event"), _event_id("19")),
        _expected(["USER_RESOURCE_ACCESS"], *_host_query("19")),
    ),
    "48-sysmon-16": (
        _rule(_windows_service("sysmon"), _event_id("16")),
        _expected(["SETTING_MODIFICATION"], *_host_query("16")),
    ),
    "48-linux-file_event": (
        _rule(_category("file_event", "linux"), "    selection:\n        TargetFilename: a.txt"),
        _expected([], 'target.file.full_path = "a.txt" nocase', '$event1.target.file.full_path = "a.txt" nocase'),
    ),
    # #51: wmi isn't PROCESS_LAUNCH, and category, service and product names are looked up separately. (A wmi rule
    # that pins an event ID gets that ID's type: see the #57 cases.)
    "51-wmi": (
        _rule(_windows_service("wmi"), f"    selection:\n{HOST}"),
        _expected([], 'principal.hostname = "h" nocase', '$event1.principal.hostname = "h" nocase'),
    ),
    "51-service-named-like-a-category": (
        _rule("{product: x, service: process_creation}", f"    selection:\n{HOST}"),
        _expected([], 'principal.hostname = "h" nocase', '$event1.principal.hostname = "h" nocase'),
    ),
    "51-product-named-like-a-service": (
        _rule("{product: dns}", f"    selection:\n{HOST}"),
        _expected([], 'principal.hostname = "h" nocase', '$event1.principal.hostname = "h" nocase'),
    ),
    "51-category-dns": (
        _rule("{category: dns}", f"    selection:\n{HOST}"),
        _expected(["NETWORK_DNS"], 'principal.hostname = "h" nocase', '$event1.principal.hostname = "h" nocase'),
    ),
    # #56: an OR branch without the event ID, or a negated section, gives no filter.
    "56-or-branch": (
        _rule(
            _windows_service("security"),
            f"    selection:\n        EventID: 4624\n    other:\n{HOST}",
            "selection or other",
        ),
        _expected(
            [],
            'metadata.product_event_type = "4624" nocase OR principal.hostname = "h" nocase',
            '$event1.metadata.product_event_type = "4624" nocase OR $event1.principal.hostname = "h" nocase',
        ),
    ),
    "56-negated-sel-section": (
        _rule(
            _windows_service("security"),
            f"    selection:\n{HOST}\n    selfilter:\n        EventID: 4624",
            "selection and not selfilter",
        ),
        _expected(
            [],
            'principal.hostname = "h" nocase AND metadata.product_event_type != "4624" nocase',
            '$event1.principal.hostname = "h" nocase AND $event1.metadata.product_event_type != "4624" nocase',
        ),
    ),
    # The type of an event ID the condition requires is used whatever the section is called.
    "56-pinned-in-a-section-not-named-sel": (
        _rule(
            _windows_service("security"),
            f"    event_id:\n        EventID: 4697\n    selection:\n{HOST}",
            "event_id and selection",
        ),
        _expected(["SERVICE_UNSPECIFIED"], *_host_query("4697")),
    ),
    # The same event ID on four logs: only Sysmon's table here has event ID 1.
    "same-id-sysmon": (
        _rule(_windows_service("sysmon"), _event_id("1")),
        _expected(["PROCESS_LAUNCH"], *_host_query("1")),
    ),
    "same-id-security": (_rule(_windows_service("security"), _event_id("1")), _expected([], *_host_query("1"))),
    "same-id-system": (_rule(_windows_service("system"), _event_id("1")), _expected([], *_host_query("1"))),
    "same-id-application": (_rule(_windows_service("application"), _event_id("1")), _expected([], *_host_query("1"))),
    # A changed type keeps its field group: pipe_created's type is now PROCESS_UNCATEGORIZED, but TargetFilename is
    # still mapped with the file mappings (the process mappings have no TargetFilename).
    "group-kept-pipe_created": (
        _rule(_category("pipe_created"), "    selection:\n        TargetFilename: a.txt"),
        _expected(
            ["PROCESS_UNCATEGORIZED"],
            'target.file.full_path = "a.txt" nocase',
            '$event1.target.file.full_path = "a.txt" nocase',
        ),
    ),
    # Sysmon event ID 12 gets no type (Google's row is unreadable) but keeps the registry mappings it had in 1.0.0, so
    # TargetObject is still mapped.
    "sysmon-12-keeps-registry-mappings": (
        _rule(_windows_service("sysmon"), "    selection:\n        EventID: 12\n        TargetObject: k"),
        _expected(
            [],
            'metadata.product_event_type = "12" nocase AND target.registry.registry_key = "k" nocase',
            '$event1.metadata.product_event_type = "12" nocase AND $event1.target.registry.registry_key = "k" nocase',
        ),
    ),
    # Sysmon 1 (process mappings) and 3 (network mappings): merged in main's sorted order (#3), so CommandLine, which
    # only the process mappings have, is mapped, and Image takes the network mapping, which wins. Same output as main.
    "sysmon-1-3-commandline": (
        _rule(_windows_service("sysmon"), "    selection:\n        EventID: [1, 3]\n        CommandLine: x"),
        _expected(
            ["NETWORK_CONNECTION", "PROCESS_LAUNCH"],
            'metadata.product_event_type = /^1$|^3$/ nocase AND target.process.command_line = "x" nocase',
            "$event1.metadata.product_event_type = /^1$|^3$/ nocase"
            ' AND $event1.target.process.command_line = "x" nocase',
        ),
    ),
    "sysmon-1-3-image": (
        _rule(_windows_service("sysmon"), "    selection:\n        EventID: [1, 3]\n        Image: a.exe"),
        _expected(
            ["NETWORK_CONNECTION", "PROCESS_LAUNCH"],
            'metadata.product_event_type = /^1$|^3$/ nocase AND principal.process.file.full_path = "a.exe" nocase',
            "$event1.metadata.product_event_type = /^1$|^3$/ nocase"
            ' AND $event1.principal.process.file.full_path = "a.exe" nocase',
        ),
    ),
    # powershell on another product has no filter (#57) but keeps 1.0.0's process mappings. Kept from 1.0.0: apache
    # as a Windows service, file_access on another product.
    "linux-powershell": (
        _rule("{product: linux, service: powershell}", "    selection:\n        CommandLine: x"),
        _expected(
            [],
            'target.process.command_line = "x" nocase',
            '$event1.target.process.command_line = "x" nocase',
        ),
    ),
    "windows-service-apache": (
        _rule(_windows_service("apache"), "    selection:\n        DestinationIp: 1.2.3.4"),
        _expected(["NETWORK_HTTP"], 'target.ip = "1.2.3.4" nocase', 'any $event1.target.ip = "1.2.3.4" nocase'),
    ),
    "linux-file_access": (
        _rule(_category("file_access", "linux"), "    selection:\n        TargetFilename: a"),
        _expected(["FILE_READ"], 'target.file.full_path = "a" nocase', '$event1.target.file.full_path = "a" nocase'),
    ),
    # The filter decision never removes field mappings: these drop the filter (#47, #56, #46) but keep the query body
    # main wrote. Reproduced by the second Mythos review on 4df7d78; the first is Copilot's thread on 295154a.
    "partly-known-security-keeps-process-mappings": (
        _rule(
            _windows_service("security"),
            f"    selection:\n        EventID: [4688, {UNDOCUMENTED_EVENT_ID}]\n        CommandLine: x",
        ),
        _expected(
            [],
            f"metadata.product_event_type = /^4688$|^{UNDOCUMENTED_EVENT_ID}$/ nocase"
            ' AND target.process.command_line = "x" nocase',
            f"$event1.metadata.product_event_type = /^4688$|^{UNDOCUMENTED_EVENT_ID}$/ nocase"
            ' AND $event1.target.process.command_line = "x" nocase',
        ),
    ),
    "partly-known-sysmon-keeps-process-mappings": (
        _rule(_windows_service("sysmon"), "    selection:\n        EventID: [1, 27]\n        Image: a.exe"),
        _expected(
            [],
            'metadata.product_event_type = /^1$|^27$/ nocase AND target.process.file.full_path = "a.exe" nocase',
            "$event1.metadata.product_event_type = /^1$|^27$/ nocase"
            ' AND $event1.target.process.file.full_path = "a.exe" nocase',
        ),
    ),
    "partly-known-security-keeps-authentication-mappings": (
        _rule(
            _windows_service("security"),
            f"    selection:\n        EventID: [4624, {UNDOCUMENTED_EVENT_ID}]\n        IpAddress: 1.2.3.4"
            "\n        WorkstationName: w",
        ),
        _expected(
            [],
            f"metadata.product_event_type = /^4624$|^{UNDOCUMENTED_EVENT_ID}$/ nocase"
            ' AND principal.ip = "1.2.3.4" nocase AND principal.hostname = "w" nocase',
            f"$event1.metadata.product_event_type = /^4624$|^{UNDOCUMENTED_EVENT_ID}$/ nocase"
            ' AND any $event1.principal.ip = "1.2.3.4" nocase AND $event1.principal.hostname = "w" nocase',
        ),
    ),
    "or-branch-keeps-process-mappings": (
        _rule(
            _windows_service("security"),
            f"    selection:\n        EventID: 4688\n        CommandLine: x\n    other:\n{HOST}",
            "selection or other",
        ),
        _expected(
            [],
            '(metadata.product_event_type = "4688" nocase AND target.process.command_line = "x" nocase)'
            ' OR principal.hostname = "h" nocase',
            '($event1.metadata.product_event_type = "4688" nocase AND $event1.target.process.command_line = "x" nocase)'
            ' OR $event1.principal.hostname = "h" nocase',
        ),
    ),
    "sysmon-without-product-keeps-process-mappings": (
        _rule("{service: sysmon}", "    selection:\n        EventID: 1\n        CommandLine: x"),
        _expected(
            [],
            'metadata.product_event_type = "1" nocase AND target.process.command_line = "x" nocase',
            '$event1.metadata.product_event_type = "1" nocase AND $event1.target.process.command_line = "x" nocase',
        ),
    ),
    # A `service: sysmon` rule for event ID 8 follows Google's row alone; the create_remote_thread category adds
    # PROCESS_INJECTION.
    "sysmon-8": (
        _rule(_windows_service("sysmon"), _event_id("8")),
        _expected(["PROCESS_MODULE_LOAD"], *_host_query("8")),
    ),
    # An EventID with no plain form, in a `sel...` section of a rule whose log source names nothing the field-mapping
    # lookup knows, raised SigmaValueError on main. It can't name an event type, so it is skipped.
    **{
        f"no-plain-form-event-id-{name}": (
            _rule(logsource, "    selection:\n        EventID|re: '^4624$'\n" + HOST),
            _expected(
                [],
                'metadata.product_event_type = /^4624$/ AND principal.hostname = "h" nocase',
                '$event1.metadata.product_event_type = /^4624$/ AND $event1.principal.hostname = "h" nocase',
            ),
        )
        for name, logsource in (
            ("windows-security", _windows_service("security")),
            ("windows", "{product: windows}"),
            ("linux-auditd", "{product: linux, service: auditd}"),
        )
    },
    # Event IDs 4 (common mappings) and 4624 (authentication mappings), whose groups map SubjectUserName and IpAddress
    # differently: the common mappings win, as on main, which sorted STATUS_UNCATEGORIZED before USER_LOGIN.
    "common-mappings-before-authentication": (
        _rule(
            _windows_service("security"),
            "    selection:\n        EventID: [4, 4624]\n        SubjectUserName: s\n        IpAddress: 1.2.3.4",
        ),
        _expected(
            [],
            'metadata.product_event_type = /^4$|^4624$/ nocase AND principal.user.userid = "s" nocase'
            ' AND ip = "1.2.3.4" nocase',
            '$event1.metadata.product_event_type = /^4$|^4624$/ nocase AND $event1.principal.user.userid = "s" nocase'
            f" AND {_any_member('ip', '1.2.3.4')}",
        ),
    ),
    # Only the first top-level EventID item with a known value in a section counts for the field mappings, as on main:
    # 4688 gives the process mappings, and 4624 in the second item would have added the authentication mappings,
    # which map IpAddress to principal.ip instead of the common mappings' ip. No filter: the condition requires both
    # IDs at once, which no event has.
    "first-event-id-item-only": (
        _rule(
            _windows_service("security"),
            "    selection:\n        EventID: 4688\n        EventID|all: [4624]\n        IpAddress: 1.2.3.4",
        ),
        _expected(
            [],
            'metadata.product_event_type = "4688" nocase AND metadata.product_event_type = "4624" nocase'
            ' AND ip = "1.2.3.4" nocase',
            '$event1.metadata.product_event_type = "4688" nocase'
            ' AND $event1.metadata.product_event_type = "4624" nocase'
            f" AND {_any_member('ip', '1.2.3.4')}",
        ),
    ),
    # Windows-only categories (maintainer's decision on #63): no filter on other products or with no product; the
    # field mappings are main's.
    "linux-registry_set": (
        _rule(_category("registry_set", "linux"), "    selection:\n        TargetObject: k"),
        _expected([], 'target.registry.registry_key = "k" nocase', '$event1.target.registry.registry_key = "k" nocase'),
    ),
    "no-product-pipe_created": (
        _rule("{category: pipe_created}", "    selection:\n        Image: a.exe"),
        _expected(
            [],
            'principal.process.file.full_path = "a.exe" nocase',
            '$event1.principal.process.file.full_path = "a.exe" nocase',
        ),
    ),
    "linux-create_remote_thread": (
        _rule(_category("create_remote_thread", "linux"), "    selection:\n        Image: a.exe"),
        _expected(
            [],
            'target.process.file.full_path = "a.exe" nocase',
            '$event1.target.process.file.full_path = "a.exe" nocase',
        ),
    ),
    # #57: Windows channels get Google's WINEVTLOG types by provider and event ID. #57's example: 7045 under Service
    # Control Manager on System, and the same rule without a provider, which gets no filter.
    "57-system-7045-with-provider": (
        _rule(_windows_service("system"), _provider_event_id("Service Control Manager", "7045")),
        _expected(["SERVICE_CREATION"], *_provider_host_query("Service Control Manager", "7045")),
    ),
    "57-system-7045-without-provider": (
        _rule(_windows_service("system"), _event_id("7045")),
        _expected([], *_host_query("7045")),
    ),
    # One event ID, three providers, three types.
    "57-system-16-hal": (
        _rule(_windows_service("system"), _provider_event_id("Microsoft-Windows-HAL", "16")),
        _expected(["SYSTEM_AUDIT_LOG_UNCATEGORIZED"], *_provider_host_query("Microsoft-Windows-HAL", "16")),
    ),
    "57-system-16-kernel-general": (
        _rule(_windows_service("system"), _provider_event_id("Microsoft-Windows-Kernel-General", "16")),
        _expected(["REGISTRY_MODIFICATION"], *_provider_host_query("Microsoft-Windows-Kernel-General", "16")),
    ),
    "57-system-16-windows-update-client": (
        _rule(_windows_service("system"), _provider_event_id("Microsoft-Windows-WindowsUpdateClient", "16")),
        _expected(["STATUS_UPDATE"], *_provider_host_query("Microsoft-Windows-WindowsUpdateClient", "16")),
    ),
    # The provider's name is compared without regard to case, as the query's `nocase` compares it.
    "57-system-7045-mixed-case-provider": (
        _rule(_windows_service("system"), _provider_event_id("service CONTROL manager", "7045")),
        _expected(["SERVICE_CREATION"], *_provider_host_query("service CONTROL manager", "7045")),
    ),
    # Every type a row names: 7036's type depends on the param2 field, and 4769 has a fallback type for events
    # missing required fields.
    "57-system-7036": (
        _rule(_windows_service("system"), _provider_event_id("Service Control Manager", "7036")),
        _expected(
            ["SERVICE_START", "SERVICE_STOP", "SERVICE_UNSPECIFIED"],
            *_provider_host_query("Service Control Manager", "7036"),
        ),
    ),
    "57-security-4769-fallback": (
        _rule(_windows_service("security"), _event_id("4769")),
        _expected(["STATUS_UPDATE", "USER_UNCATEGORIZED"], *_host_query("4769")),
    ),
    # Security event IDs 1.0.0 didn't know, with one it knew: Google gives both USER_LOGIN.
    "57-security-4624-4672": (
        _rule(_windows_service("security"), _event_id("[4624, 4672]")),
        _expected(["USER_LOGIN"], *_host_query("/^4624$|^4672$/ nocase")),
    ),
    # Event log cleared (1102) is written to the Security channel by Microsoft-Windows-Eventlog, not by
    # Microsoft-Windows-Security-Auditing, which documents no 1102.
    "57-security-1102-eventlog": (
        _rule(_windows_service("security"), _provider_event_id("Microsoft-Windows-Eventlog", "1102")),
        _expected(["SYSTEM_AUDIT_LOG_WIPE"], *_provider_host_query("Microsoft-Windows-Eventlog", "1102")),
    ),
    "57-security-1102-without-provider": (
        _rule(_windows_service("security"), _event_id("1102")),
        _expected([], *_host_query("1102")),
    ),
    # A pair the generator skipped (a table under 4661 names a type but no provider) gives no filter.
    "57-security-skipped-4661": (
        _rule(_windows_service("security"), _event_id("4661")),
        _expected([], *_host_query("4661")),
    ),
    # No single provider, so no filter, even for an event ID the Security channel's provider documents: two
    # providers, a `|contains`, a provider in only one branch of an OR, a negated provider, and a value with a
    # character outside ASCII (the long s U+017F and the Kelvin sign U+212A case-fold to `s` and `k`).
    "57-security-two-providers": (
        _rule(
            _windows_service("security"),
            "    selection:\n        Provider_Name:\n            - Microsoft-Windows-Security-Auditing"
            f"\n            - Microsoft-Windows-Eventlog\n        EventID: 4624\n{HOST}",
        ),
        _expected(
            [],
            "metadata.product_name = /^Microsoft-Windows-Security-Auditing$|^Microsoft-Windows-Eventlog$/ nocase"
            ' AND metadata.product_event_type = "4624" nocase AND principal.hostname = "h" nocase',
            "$event1.metadata.product_name"
            " = /^Microsoft-Windows-Security-Auditing$|^Microsoft-Windows-Eventlog$/ nocase"
            ' AND $event1.metadata.product_event_type = "4624" nocase AND $event1.principal.hostname = "h" nocase',
        ),
    ),
    # Two providers that both document the event ID, with different types: the rule still gets no filter, so code that
    # picked one of the two (the first, say) fails here. Google documents 16 as SYSTEM_AUDIT_LOG_UNCATEGORIZED under
    # Microsoft-Windows-HAL and REGISTRY_MODIFICATION under Microsoft-Windows-Kernel-General.
    "57-system-two-providers-same-id": (
        _rule(
            _windows_service("system"),
            "    selection:\n        Provider_Name:\n            - Microsoft-Windows-HAL"
            f"\n            - Microsoft-Windows-Kernel-General\n        EventID: 16\n{HOST}",
        ),
        _expected(
            [],
            "metadata.product_name = /^Microsoft-Windows-HAL$|^Microsoft-Windows-Kernel-General$/ nocase"
            ' AND metadata.product_event_type = "16" nocase AND principal.hostname = "h" nocase',
            "$event1.metadata.product_name = /^Microsoft-Windows-HAL$|^Microsoft-Windows-Kernel-General$/ nocase"
            ' AND $event1.metadata.product_event_type = "16" nocase AND $event1.principal.hostname = "h" nocase',
        ),
    ),
    # The UDM field written directly in place of `Provider_Name` doesn't pin a provider, even with a documented ID.
    "57-security-product-name-written-directly": (
        _rule(
            _windows_service("security"),
            "    selection:\n        metadata.product_name: Microsoft-Windows-Security-Auditing"
            f"\n        EventID: 4624\n{HOST}",
        ),
        _expected(
            [],
            'metadata.product_name = "Microsoft-Windows-Security-Auditing" nocase'
            ' AND metadata.product_event_type = "4624" nocase AND principal.hostname = "h" nocase',
            '$event1.metadata.product_name = "Microsoft-Windows-Security-Auditing" nocase'
            ' AND $event1.metadata.product_event_type = "4624" nocase AND $event1.principal.hostname = "h" nocase',
        ),
    ),
    "57-security-provider-contains": (
        _rule(
            _windows_service("security"),
            f"    selection:\n        Provider_Name|contains: Security-Auditing\n        EventID: 4624\n{HOST}",
        ),
        _expected(
            [],
            'metadata.product_name = /Security-Auditing/ nocase AND metadata.product_event_type = "4624" nocase'
            ' AND principal.hostname = "h" nocase',
            "$event1.metadata.product_name = /Security-Auditing/ nocase"
            ' AND $event1.metadata.product_event_type = "4624" nocase'
            ' AND $event1.principal.hostname = "h" nocase',
        ),
    ),
    "57-security-provider-in-one-or-branch": (
        _rule(
            _windows_service("security"),
            "    sel_a:\n        Provider_Name: Microsoft-Windows-Eventlog\n        EventID: 4624"
            f"\n    sel_b:\n        EventID: 4624\n{HOST}",
            "1 of sel_*",
        ),
        _expected(
            [],
            '(metadata.product_name = "Microsoft-Windows-Eventlog" nocase'
            ' AND metadata.product_event_type = "4624" nocase)'
            ' OR (metadata.product_event_type = "4624" nocase AND principal.hostname = "h" nocase)',
            '($event1.metadata.product_name = "Microsoft-Windows-Eventlog" nocase'
            ' AND $event1.metadata.product_event_type = "4624" nocase)'
            ' OR ($event1.metadata.product_event_type = "4624" nocase AND $event1.principal.hostname = "h" nocase)',
        ),
    ),
    "57-security-negated-provider": (
        _rule(
            _windows_service("security"),
            f"{_event_id('4624')}\n    filter:\n        Provider_Name: Microsoft-Windows-Eventlog",
            "selection and not filter",
        ),
        _expected(
            [],
            'metadata.product_event_type = "4624" nocase AND principal.hostname = "h" nocase'
            ' AND metadata.product_name != "Microsoft-Windows-Eventlog" nocase',
            '$event1.metadata.product_event_type = "4624" nocase AND $event1.principal.hostname = "h" nocase'
            ' AND $event1.metadata.product_name != "Microsoft-Windows-Eventlog" nocase',
        ),
    ),
    "57-security-non-ascii-provider": (
        _rule(_windows_service("security"), _provider_event_id("Micro\u017foft-Windows-Security-Auditing", "4624")),
        _expected([], *_provider_host_query("Micro\u017foft-Windows-Security-Auditing", "4624")),
    ),
    "57-system-kelvin-sign-provider": (
        _rule(_windows_service("system"), _provider_event_id("Microsoft-Windows-\u212aernel-General", "16")),
        _expected([], *_provider_host_query("Microsoft-Windows-\u212aernel-General", "16")),
    ),
    # powershell gets each event ID's type from Microsoft-Windows-PowerShell's rows instead of 1.0.0's PROCESS_LAUNCH;
    # an event ID Google doesn't document (4106), or none, gives no filter. The process mappings are 1.0.0's.
    "57-powershell-4104": (
        _rule(_windows_service("powershell"), _event_id("4104")),
        _expected(["PROCESS_LAUNCH"], *_host_query("4104")),
    ),
    "57-powershell-4105": (
        _rule(_windows_service("powershell"), _event_id("4105")),
        _expected(["SERVICE_START"], *_host_query("4105")),
    ),
    "57-powershell-4106": (
        _rule(_windows_service("powershell"), _event_id("4106")),
        _expected([], *_host_query("4106")),
    ),
    "57-powershell-unpinned": (
        _rule(_windows_service("powershell"), "    selection:\n        CommandLine: x"),
        _expected([], 'target.process.command_line = "x" nocase', '$event1.target.process.command_line = "x" nocase'),
    ),
    # The other channels with one usual provider.
    "57-wmi-5861": (
        _rule(_windows_service("wmi"), _event_id("5861")),
        _expected(["SERVICE_START"], *_host_query("5861")),
    ),
    "57-taskscheduler-106": (
        _rule(_windows_service("taskscheduler"), _event_id("106")),
        _expected(["SCHEDULED_TASK_UNCATEGORIZED"], *_host_query("106")),
    ),
    "57-dns-client-3008": (
        _rule(_windows_service("dns-client"), _event_id("3008")),
        _expected(["NETWORK_DNS"], *_host_query("3008")),
    ),
    "57-powershell-classic-400": (
        _rule(_windows_service("powershell-classic"), _event_id("400")),
        _expected(["STATUS_UPDATE"], *_host_query("400")),
    ),
}


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("name", list(CASES))
def test_event_types_follow_the_parser_tables(name, output_format):
    rule, expected = CASES[name]
    assert _convert(rule, output_format) == expected[output_format]


@pytest.mark.parametrize("name", list(CASES))
def test_converting_one_parsed_rule_again_gives_the_same_output(name):
    # The event IDs are renamed by the field mappings on the first pass, so the second pass must use what the first
    # one worked out. `yara_l` is last: it adds the `$event1.` prefix to the rule's field names.
    rule, expected = CASES[name]
    collection = SigmaCollection.from_yaml(rule)
    for output_format in ("default", "default", "yara_l"):
        assert SecOpsBackend(secops_udm_pipeline()).convert(collection, output_format) == expected[output_format]


# #32: the field mappings of one rule must not carry over to the next.
RULE_A = _rule(_category("process_creation"), "    selection:\n        CommandLine|contains: x")
RULE_B = _rule("{product: windows}", "    selection:\n        Image: foo.exe")
RULE_FILE = _rule(_category("file_event"), "    selection:\n        CommandLine: foo.exe")
EXPECTED_A = _expected(
    ["PROCESS_LAUNCH"], "target.process.command_line = /x/ nocase", "$event1.target.process.command_line = /x/ nocase"
)
EXPECTED_B = _expected([], 'file_path = "foo.exe" nocase', _any_member("file_path", "foo.exe"))


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_field_mappings_do_not_leak_between_rules_in_one_collection(output_format):
    a_then_b = SigmaCollection.from_yaml(RULE_A + "---\n" + RULE_B)
    b_then_a = SigmaCollection.from_yaml(RULE_B + "---\n" + RULE_A)
    backend = SecOpsBackend(secops_udm_pipeline())
    assert backend.convert(a_then_b, output_format) == EXPECTED_A[output_format] + EXPECTED_B[output_format]
    assert backend.convert(b_then_a, output_format) == EXPECTED_B[output_format] + EXPECTED_A[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_field_mappings_do_not_leak_between_convert_calls(output_format):
    backend = SecOpsBackend(secops_udm_pipeline())
    assert backend.convert(SigmaCollection.from_yaml(RULE_B), output_format) == EXPECTED_B[output_format]
    assert backend.convert(SigmaCollection.from_yaml(RULE_A), output_format) == EXPECTED_A[output_format]
    assert backend.convert(SigmaCollection.from_yaml(RULE_B), output_format) == EXPECTED_B[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_an_invalid_field_is_still_rejected_after_another_rule(output_format):
    # CommandLine has no mapping for file events; a process_creation rule converted before it must not supply one.
    with pytest.raises(InvalidUDMFieldError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert(
            SigmaCollection.from_yaml(RULE_A + "---\n" + RULE_FILE), output_format
        )
    assert (
        str(excinfo.value) == "Field 'CommandLine' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_table_type_outside_the_enum_is_rejected(monkeypatch, output_format):
    # #31's cause: types from the pipeline's own tables used to be written without a check against the UDM enum.
    monkeypatch.setitem(event_types.WINDOWS_CATEGORIES, "process_creation", frozenset({"NOT_A_UDM_TYPE"}))
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(RULE_A, output_format)
    assert str(excinfo.value) == "event_types has a value that is not a UDM metadata.event_type: 'NOT_A_UDM_TYPE'"


def test_field_mapping_without_a_recorded_event_source_maps_nothing():
    # Used on its own, without SetRuleEventSourceTransformation before it, the field-mapping step has no field group
    # for the rule, so it leaves the field names as they are instead of using a mapping from another rule.
    pipeline = ProcessingPipeline(items=[ProcessingItem(EventTypeFieldMappingTransformation())])
    rule = SigmaRule.from_yaml(RULE_A)
    pipeline.apply(rule)
    assert rule.to_dict()["detection"] == {"selection": {"CommandLine|contains": "x"}, "condition": "selection"}
