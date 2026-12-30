"""Tests for `sigma.pipelines.secops.event_types`: the tables, `pinned_values`, `resolve_event_types` and
`resolve_field_groups`."""

import json
from pathlib import Path

import pytest

from sigma.pipelines.secops import event_types
from sigma.pipelines.secops.event_types import (
    EventSource,
    all_event_type_entries,
    all_field_group_entries,
    field_groups_for_event_types,
    pinned_values,
    resolve_event_source,
    resolve_event_types,
    resolve_field_groups,
)
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.pipelines.secops.secops import udm_schema
from sigma.rule import SigmaRule

ENUM = set(udm_schema["Enums"]["metadata.event_type"])
OLD = json.loads((Path(__file__).parent / "files" / "event_types_1_0_0.json").read_text(encoding="utf-8"))
# An event ID that Google's WINEVTLOG page documents for no provider (checked below), for tests that need an ID with no
# row in the Security table.
UNDOCUMENTED_EVENT_ID = "4999"


def _rule(detection: str, logsource: str = "{product: windows, service: security}") -> SigmaRule:
    return SigmaRule.from_yaml(f"title: t\nstatus: test\nlogsource: {logsource}\ndetection:\n{detection}")


def _source(event_types: set[str], *field_groups: str) -> EventSource:
    return EventSource(frozenset(event_types), field_groups)


NO_SOURCE = _source(set())


def test_every_table_type_is_in_the_udm_enum():
    # #31: names that aren't UDM event types used to be written into queries.
    bad = {label: sorted(types - ENUM) for label, types in all_event_type_entries() if types - ENUM}
    assert bad == {}


def test_every_field_group_is_a_field_mapping_key_with_a_precedence():
    # The groups for `category: network` only ever go in front of others (`add_network_category_group`, #236).
    in_front = {"network_connections", "network_dns"}
    bad = {
        label: group
        for label, group in all_field_group_entries()
        if group is not None and group not in {*event_types.FIELD_GROUP_PRECEDENCE, *in_front}
    }
    assert bad == {}
    assert {*event_types.FIELD_GROUP_PRECEDENCE, *in_front} <= set(get_field_mappings())


def test_windows_rules_reach_only_the_product_independent_generic_categories():
    # A Windows category is looked up among Windows categories first, so the only generic entries a Windows rule can
    # reach are the four from the taxonomy's "Other" table.
    assert set(event_types.GENERIC_CATEGORIES) - set(event_types.WINDOWS_CATEGORIES) == {
        "dns",
        "firewall",
        "proxy",
        "webserver",
    }


def test_sysmon_event_id_12_gives_no_type_but_its_registry_mappings():
    # Google's row 12 names target.resource.name for two of its three types, so event ID 12 gets no filter. Its field
    # mappings are decided separately, from 1.0.0's event-ID table, which gave it the registry group.
    rule = _rule("    sel:\n        EventID: 12\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source(set(), "registry")
    rule = _rule("    sel:\n        EventID: [12, 13]\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source(set(), "registry")


def test_the_undocumented_event_id_is_in_no_table():
    assert all(UNDOCUMENTED_EVENT_ID not in event_ids for event_ids in event_types.WINEVTLOG_EVENT_TYPES.values())
    assert UNDOCUMENTED_EVENT_ID not in event_types.SYSMON_EVENT_IDS
    assert UNDOCUMENTED_EVENT_ID not in event_types.EVENT_ID_FIELD_GROUPS


# Every entry of the tables, written out. Each Sysmon and Security entry has Google's row beside it: Sysmon rows as
# "Event Identifier | Event Type" from the WINDOWS_SYSMON page, Security rows as the metadata.event_type text under
# "Provider: Microsoft-Windows-Security-Auditing" on the WINEVTLOG page (both linked in event_types.py). The Security
# rows are the 13 event IDs 1.0.0 knew; the generated table has 419 for that provider.
EXPECTED_SYSMON_EVENT_IDS = {
    "1": ({"PROCESS_LAUNCH"}, "1 | PROCESS_LAUNCH"),
    "2": ({"FILE_MODIFICATION"}, "2 | FILE_MODIFICATION"),
    "3": ({"NETWORK_CONNECTION"}, "3 | NETWORK_CONNECTION"),
    "4": ({"SETTING_MODIFICATION"}, "4 | SETTING_MODIFICATION"),
    "5": ({"PROCESS_TERMINATION"}, "5 | PROCESS_TERMINATION"),
    "6": ({"PROCESS_MODULE_LOAD"}, "6 | PROCESS_MODULE_LOAD"),
    "7": ({"PROCESS_MODULE_LOAD"}, "7 | PROCESS_MODULE_LOAD"),
    "8": ({"PROCESS_MODULE_LOAD"}, "8 | PROCESS_MODULE_LOAD"),
    "9": ({"FILE_READ"}, "9 | FILE_READ"),
    "10": ({"PROCESS_OPEN"}, "10 | PROCESS_OPEN"),
    "11": ({"FILE_CREATION"}, "11 | FILE_CREATION"),
    # 12 is left out: its row sets target.resource.name for two of its three types.
    "13": ({"REGISTRY_MODIFICATION"}, "13 | REGISTRY_MODIFICATION"),
    "14": ({"REGISTRY_MODIFICATION"}, "14 | REGISTRY_MODIFICATION"),
    "15": ({"FILE_CREATION"}, "15 | FILE_CREATION"),
    "16": ({"SETTING_MODIFICATION"}, "16 | SETTING_MODIFICATION"),
    "17": ({"PROCESS_UNCATEGORIZED"}, "17 | PROCESS_UNCATEGORIZED"),
    "18": ({"PROCESS_UNCATEGORIZED"}, "18 | PROCESS_UNCATEGORIZED"),
    "19": ({"USER_RESOURCE_ACCESS"}, "19 | USER_RESOURCE_ACCESS"),
    "20": ({"USER_RESOURCE_ACCESS"}, "20 | USER_RESOURCE_ACCESS"),
    "21": ({"USER_RESOURCE_ACCESS"}, "21 | USER_RESOURCE_ACCESS"),
    "22": ({"NETWORK_DNS"}, "22 | NETWORK_DNS"),
    "23": ({"FILE_DELETION"}, "23 | FILE_DELETION"),
    "24": ({"RESOURCE_READ"}, "24 | RESOURCE_READ"),
    "25": ({"PROCESS_LAUNCH"}, "25 | PROCESS_LAUNCH"),
    "26": ({"FILE_DELETION"}, "26 | FILE_DELETION"),
    "255": ({"SERVICE_UNSPECIFIED"}, "255 | SERVICE_UNSPECIFIED"),
}
EXPECTED_SECURITY_EVENT_IDS = {
    "4624": ({"USER_LOGIN"}, "metadata.event_type = USER_LOGIN"),
    "4625": ({"USER_LOGIN"}, "metadata.event_type = USER_LOGIN"),
    "4656": ({"USER_RESOURCE_ACCESS"}, "metadata.event_type = USER_RESOURCE_ACCESS"),
    "4657": ({"REGISTRY_MODIFICATION"}, "metadata.event_type = REGISTRY_MODIFICATION"),
    "4660": ({"USER_RESOURCE_DELETION"}, "metadata.event_type = USER_RESOURCE_DELETION"),
    "4663": (
        {"FILE_OPEN", "REGISTRY_UNCATEGORIZED", "PROCESS_OPEN", "USER_RESOURCE_ACCESS"},
        "metadata.event_type = FILE_OPEN (ObjectType = File, SymbolicLink), REGISTRY_UNCATEGORIZED (ObjectType = Key),"
        " PROCESS_OPEN (ObjectType = Process), USER_RESOURCE_ACCESS (ObjectType = Event)",
    ),
    "4688": ({"PROCESS_LAUNCH"}, "metadata.event_type = PROCESS_LAUNCH"),
    "4697": ({"SERVICE_UNSPECIFIED"}, "metadata.event_type = SERVICE_UNSPECIFIED"),
    "4720": ({"USER_CREATION"}, "metadata.event_type = USER_CREATION"),
    "4728": ({"GROUP_MODIFICATION"}, "metadata.event_type = GROUP_MODIFICATION"),
    "4732": ({"GROUP_MODIFICATION"}, "metadata.event_type = GROUP_MODIFICATION"),
    "4756": ({"GROUP_MODIFICATION"}, "metadata.event_type = GROUP_MODIFICATION"),
    "5156": ({"NETWORK_CONNECTION"}, "metadata.event_type = NETWORK_CONNECTION"),
}
# The Sysmon event IDs of each Windows category, written out once more from the Sigma taxonomy's Windows "Category"
# table (https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md), so
# swapping two categories' IDs in the code (and in the pages, which are checked against the code) still fails here.
TAXONOMY_SYSMON_EVENT_IDS = {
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
    "registry_event": ("12", "13", "14"),
    "registry_add": ("12",),
    "registry_delete": ("12",),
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
    # ETW provider Microsoft-Windows-Kernel-File, not Sysmon.
    "file_access": (),
    "file_rename": (),
}
REGISTRY_THREE = {"REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"}
EXPECTED_WINDOWS_CATEGORIES = {
    "process_creation": {"PROCESS_LAUNCH"},
    "file_change": {"FILE_MODIFICATION"},
    "network_connection": {"NETWORK_CONNECTION"},
    "sysmon_status": {"SETTING_MODIFICATION"},
    "process_termination": {"PROCESS_TERMINATION"},
    "driver_load": {"PROCESS_MODULE_LOAD"},
    "image_load": {"PROCESS_MODULE_LOAD"},
    "create_remote_thread": {"PROCESS_MODULE_LOAD", "PROCESS_INJECTION"},
    "raw_access_thread": {"FILE_READ"},
    "process_access": {"PROCESS_OPEN"},
    "file_event": {"FILE_CREATION"},
    "registry_add": {"REGISTRY_CREATION"},
    "registry_delete": {"REGISTRY_DELETION"},
    "registry_event": REGISTRY_THREE,
    "registry_set": {"REGISTRY_MODIFICATION"},
    "registry_rename": {"REGISTRY_MODIFICATION"},
    "create_stream_hash": {"FILE_CREATION"},
    "pipe_created": {"PROCESS_UNCATEGORIZED"},
    "wmi_event": {"USER_RESOURCE_ACCESS"},
    "dns_query": {"NETWORK_DNS"},
    "file_delete": {"FILE_DELETION"},
    "clipboard_capture": {"RESOURCE_READ"},
    "process_tampering": {"PROCESS_LAUNCH"},
    "file_delete_detected": {"FILE_DELETION"},
    "sysmon_error": {"SERVICE_UNSPECIFIED"},
    "file_access": {"FILE_READ"},
    "file_rename": {"FILE_MOVE"},
}
# The Windows-only categories (maintainer's decision on #63) have no type on other products.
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
EXPECTED_GENERIC_CATEGORIES = {
    "process_creation": {"PROCESS_LAUNCH"},
    "process_access": {"PROCESS_OPEN"},
    "process_termination": {"PROCESS_TERMINATION"},
    "network_connection": {"NETWORK_CONNECTION"},
    "file_event": set(),
    "file_delete": {"FILE_DELETION"},
    "file_access": {"FILE_READ"},
    "file_rename": {"FILE_MOVE"},
    **{name: set() for name in WINDOWS_ONLY_CATEGORIES},
    "dns": {"NETWORK_DNS"},
    "firewall": {"NETWORK_CONNECTION", "NETWORK_FLOW"},
    "proxy": {"NETWORK_HTTP"},
    "webserver": {"NETWORK_HTTP", "NETWORK_CONNECTION"},
}
EXPECTED_SERVICES = {
    "dns": {"NETWORK_DNS"},
    "netflow": {"NETWORK_CONNECTION", "NETWORK_FLOW"},
    "apache": {"NETWORK_HTTP"},
    "nginx": {"NETWORK_HTTP"},
    "wmi": set(),
}
EXPECTED_PRODUCTS = {
    "apache": {"NETWORK_HTTP"},
    "nginx": {"NETWORK_HTTP"},
    "mysql": {"RESOURCE_READ"},
    "postgresql": {"RESOURCE_READ"},
}


def _frozen(table: dict[str, set[str]]) -> dict[str, frozenset[str]]:
    return {key: frozenset(value) for key, value in table.items()}


def test_event_type_tables_are_exactly_as_written_out():
    # Any change to any entry's types fails here, so it has to be made on purpose in both places.
    assert {
        key: frozenset(value[0]) for key, value in EXPECTED_SYSMON_EVENT_IDS.items()
    } == event_types.SYSMON_EVENT_IDS
    security = event_types.WINEVTLOG_EVENT_TYPES["microsoft-windows-security-auditing"]
    assert {key: security[key] for key in EXPECTED_SECURITY_EVENT_IDS} == {
        key: frozenset(value[0]) for key, value in EXPECTED_SECURITY_EVENT_IDS.items()
    }
    assert len(security) == 419
    assert sum(len(event_ids) for event_ids in event_types.WINEVTLOG_EVENT_TYPES.values()) == 1256
    assert event_types.CHANNEL_PROVIDERS == {
        "security": "microsoft-windows-security-auditing",
        "powershell": "microsoft-windows-powershell",
        "powershell-classic": "powershell",
        "taskscheduler": "microsoft-windows-taskscheduler",
        "wmi": "microsoft-windows-wmi-activity",
        "dns-client": "microsoft-windows-dns-client",
        "system": None,
        "application": None,
    }
    # Every channel's provider has rows in the generated table.
    assert all(
        provider in event_types.WINEVTLOG_EVENT_TYPES
        for provider in event_types.CHANNEL_PROVIDERS.values()
        if provider is not None
    )
    assert event_types.CATEGORY_SYSMON_EVENT_IDS == TAXONOMY_SYSMON_EVENT_IDS
    assert _frozen(EXPECTED_WINDOWS_CATEGORIES) == event_types.WINDOWS_CATEGORIES
    assert _frozen(EXPECTED_GENERIC_CATEGORIES) == event_types.GENERIC_CATEGORIES
    assert _frozen(EXPECTED_SERVICES) == event_types.SERVICES
    assert _frozen(EXPECTED_PRODUCTS) == event_types.PRODUCTS


def _old_groups(table: dict[str, str]) -> dict[str, str | None]:
    return {name: OLD["event_type_field_groups"].get(event_type) for name, event_type in table.items()}


def test_field_group_tables_are_1_0_0_s_with_the_51_and_68_changes():
    # The field-group tables are 1.0.0's (tests/files/event_types_1_0_0.json), changed only as #51 requires: dns,
    # firewall, proxy and webserver move from the service table to the category table, with their groups, and
    # apache and nginx, which 1.0.0 found for services in its product table, are services too. #68 adds the category
    # registry_rename, which 1.0.0 didn't know, with the registry group.
    old_categories = _old_groups(OLD["categories"])
    old_services = _old_groups(OLD["services"])
    old_products = _old_groups(OLD["products"])
    moved = {name: old_services.pop(name) for name in ("dns", "firewall", "proxy", "webserver")}
    old_services["dns"] = moved["dns"]
    assert {**old_categories, **moved, "registry_rename": "registry"} == event_types.CATEGORY_FIELD_GROUPS
    assert {
        **old_services,
        "apache": old_products["apache"],
        "nginx": old_products["nginx"],
    } == event_types.SERVICE_FIELD_GROUPS
    assert old_products == event_types.PRODUCT_FIELD_GROUPS
    assert _old_groups(OLD["event_ids"]) == event_types.EVENT_ID_FIELD_GROUPS


def test_own_event_type_field_groups_are_1_0_0_s_without_process_tampering():
    # #31: PROCESS_TAMPERING isn't a UDM event type, so a rule's own event_types can't name it.
    expected = {key: value for key, value in OLD["event_type_field_groups"].items() if key != "PROCESS_TAMPERING"}
    assert expected == event_types.EVENT_TYPE_FIELD_GROUPS
    assert "PROCESS_TAMPERING" in OLD["event_type_field_groups"]


# pinned_values


@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        pytest.param("    sel:\n        EventID: 4624\n    condition: sel", {"4624"}, id="number"),
        pytest.param("    sel:\n        EventID: '4624'\n    condition: sel", {"4624"}, id="string"),
        pytest.param("    sel:\n        EventID: [4624, 4625]\n    condition: sel", {"4624", "4625"}, id="list"),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        EventID: 4625\n    condition: a or b",
            {"4624", "4625"},
            id="or-both-pin",
        ),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        Other: x\n    condition: a or b",
            None,
            id="or-one-branch-unpinned",
        ),
        pytest.param(
            "    a:\n        EventID: [4624, 4625]\n    b:\n        Other: x\n    condition: a and b",
            {"4624", "4625"},
            id="and-one-branch-pins",
        ),
        pytest.param(
            "    a:\n        EventID: [4624, 4625]\n    b:\n        EventID: [4625, 4720]\n    condition: a and b",
            {"4625"},
            id="and-intersection",
        ),
        pytest.param(
            "    a:\n        Other: x\n    f:\n        EventID: 4624\n    condition: a and not f",
            None,
            id="not",
        ),
        pytest.param(
            "    sel:\n        Other: x\n    selfilter:\n        EventID: 4624\n    condition: sel and not selfilter",
            None,
            id="negated-sel-section",
        ),
        pytest.param(
            "    sel:\n        - EventID: 4688\n          Other: a\n        - EventID: 4689\n          Other: b\n"
            "    condition: sel",
            {"4688", "4689"},
            id="list-of-maps",
        ),
        pytest.param(
            "    sel:\n        - EventID: 4688\n        - Other: b\n    condition: sel",
            None,
            id="list-of-maps-one-unpinned",
        ),
        pytest.param(
            "    sel_a:\n        EventID: 4624\n    sel_b:\n        EventID: 4625\n    condition: 1 of sel_*",
            {"4624", "4625"},
            id="1-of",
        ),
        pytest.param(
            "    sel_a:\n        EventID: 4624\n    sel_b:\n        Other: x\n    condition: 1 of sel_*",
            None,
            id="1-of-one-unpinned",
        ),
        pytest.param(
            "    sel_a:\n        EventID: [4624, 4625]\n    sel_b:\n        Other: x\n    condition: all of sel_*",
            {"4624", "4625"},
            id="all-of",
        ),
        pytest.param(
            "    sel:\n        EventID|all: [4624, 4625]\n    condition: sel", set(), id="all-modifier-disjoint"
        ),
        pytest.param("    sel:\n        EventID|all: [4624, 4624]\n    condition: sel", {"4624"}, id="all-modifier"),
        # Strings are compared without regard to case, as the backend's `nocase` does.
        pytest.param("    sel:\n        EventID|all: [x1, X1]\n    condition: sel", {"x1"}, id="all-modifier-case"),
        pytest.param("    sel:\n        EventID: [X1, x1]\n    condition: sel", {"x1"}, id="list-case"),
        pytest.param("    sel:\n        EventID|contains: '46'\n    condition: sel", None, id="contains"),
        pytest.param("    sel:\n        EventID: '46*'\n    condition: sel", None, id="wildcard"),
        pytest.param("    sel:\n        EventID|re: '4624'\n    condition: sel", None, id="regex"),
        pytest.param("    sel:\n        EventID|gt: 4624\n    condition: sel", None, id="compare"),
        # |hour gives a SigmaTimestampPart, a SigmaNumber subclass that compares part of a timestamp, not the value.
        pytest.param("    sel:\n        EventID|hour: 1\n    condition: sel", None, id="timestamp-part"),
        # |cased compares with regard to case, so it isn't the plain, case-folded match this looks for.
        pytest.param("    sel:\n        EventID|cased: '4624'\n    condition: sel", None, id="cased"),
        pytest.param("    sel:\n        EventID: null\n    condition: sel", None, id="null"),
        pytest.param("    sel:\n        - 4624\n    condition: sel", None, id="keyword"),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        EventID: 4625\n    condition:\n        - a\n        - b",
            {"4624", "4625"},
            id="two-conditions",
        ),
        pytest.param(
            "    a:\n        EventID: 4624\n    b:\n        Other: x\n    condition:\n        - a\n        - b",
            None,
            id="two-conditions-one-unpinned",
        ),
    ],
)
def test_pinned_values(detection, expected):
    result = pinned_values(_rule(detection), "EventID")
    assert result == (None if expected is None else frozenset(expected))


def test_pinned_values_does_not_change_the_rule():
    rule = _rule(
        "    sel:\n        - EventID: 4688\n          Other: a\n        - EventID: 4689\n    f:\n        Other: b\n"
        "    condition: sel and not f"
    )
    before = rule.to_dict()
    assert pinned_values(rule, "EventID") == frozenset({"4688", "4689"})
    assert rule.to_dict() == before


@pytest.mark.parametrize(
    ("value", "ascii_only", "expected"),
    [
        pytest.param("Microsoft-Windows-HAL", True, {"microsoft-windows-hal"}, id="ascii"),
        # The Kelvin sign (U+212A) and the long s (U+017F) case-fold to ASCII `k` and `s`.
        pytest.param("Microsoft-Windows-\u212aernel-General", False, {"microsoft-windows-kernel-general"}, id="kelvin"),
        pytest.param("Microsoft-Windows-\u212aernel-General", True, None, id="kelvin-ascii-only"),
        pytest.param("Micro\u017foft-Windows-HAL", True, None, id="long-s-ascii-only"),
        pytest.param("Microsoft-Windows-HAL\u00e9", True, None, id="other-non-ascii-ascii-only"),
    ],
)
def test_pinned_values_ascii_only(value, ascii_only, expected):
    rule = _rule(f'    sel:\n        Provider_Name: "{value}"\n    condition: sel')
    result = pinned_values(rule, "Provider_Name", ascii_only=ascii_only)
    assert result == (None if expected is None else frozenset(expected))


@pytest.mark.parametrize(
    ("service", "detection", "expected"),
    [
        # 1. Exactly one pinned Provider_Name, on any channel, in any letter case.
        (
            "system",
            "    sel:\n        Provider_Name: Service Control Manager\n    condition: sel",
            "service control manager",
        ),
        (
            "security",
            "    sel:\n        Provider_Name: Microsoft-Windows-EVENTLOG\n    condition: sel",
            "microsoft-windows-eventlog",
        ),
        ("powershell", "    sel:\n        Provider_Name: PowerShell\n    condition: sel", "powershell"),
        (
            "system",
            "    a:\n        Provider_Name: Service Control Manager"
            "\n    b:\n        Provider_Name: service control manager\n    condition: a and b",
            "service control manager",
        ),
        # 2. No Provider_Name anywhere: the channel's provider, or none for System and Application.
        ("security", "    sel:\n        EventID: 4624\n    condition: sel", "microsoft-windows-security-auditing"),
        ("powershell-classic", "    sel:\n        EventID: 400\n    condition: sel", "powershell"),
        ("taskscheduler", "    sel:\n        EventID: 106\n    condition: sel", "microsoft-windows-taskscheduler"),
        ("wmi", "    sel:\n        EventID: 5861\n    condition: sel", "microsoft-windows-wmi-activity"),
        ("dns-client", "    sel:\n        EventID: 3008\n    condition: sel", "microsoft-windows-dns-client"),
        ("system", "    sel:\n        EventID: 7045\n    condition: sel", None),
        ("application", "    sel:\n        EventID: 1000\n    condition: sel", None),
        # 3. Anything else: no provider.
        ("security", "    sel:\n        Provider_Name: [A, B]\n    condition: sel", None),
        ("security", "    sel:\n        Provider_Name|contains: Auditing\n    condition: sel", None),
        ("security", "    a:\n        EventID: 1\n    f:\n        Provider_Name: A\n    condition: a and not f", None),
        ("security", "    a:\n        Provider_Name: A\n    b:\n        EventID: 1\n    condition: a or b", None),
        (
            "security",
            "    a:\n        Provider_Name: A\n    b:\n        Provider_Name: B\n    condition: a and b",
            None,
        ),
        ("security", "    a:\n        EventID: 1\n    unused:\n        Provider_Name: A\n    condition: a", None),
        ("security", "    a:\n        - EventID: 1\n        - - Provider_Name|re: A\n    condition: a", None),
        ("security", "    a:\n        EventID: 1\n        metadata.product_name: A\n    condition: a", None),
        ("security", '    a:\n        Provider_Name: "Micro\u017foft-Windows-Eventlog"\n    condition: a', None),
        # Not a channel in CHANNEL_PROVIDERS.
        ("bits-client", "    sel:\n        Provider_Name: Microsoft-Windows-Bits-Client\n    condition: sel", None),
    ],
)
def test_winevtlog_provider(service, detection, expected):
    rule = _rule(detection, f"{{product: windows, service: {service}}}")
    assert event_types._winevtlog_provider(rule, service) == expected


# resolve_event_types and resolve_field_groups


def test_partly_known_event_ids_give_no_filter_but_keep_their_mappings(monkeypatch):
    # #47: when any pinned ID isn't in the table, no type is written, rather than only the known IDs' types. The
    # field mappings don't depend on that: they come from 1.0.0's event-ID table.
    monkeypatch.setattr(event_types, "CHANNEL_PROVIDERS", {"fixture": "Fixture-Provider"})
    monkeypatch.setattr(
        event_types,
        "WINEVTLOG_EVENT_TYPES",
        {"Fixture-Provider": {"1": frozenset({"A"}), "3": frozenset({"B"})}},
    )
    logsource = "{product: windows, service: fixture}"
    both = _rule("    sel:\n        EventID: [1, 3]\n    condition: sel", logsource)
    partly = _rule("    sel:\n        EventID: [1, 2]\n    condition: sel", logsource)
    assert resolve_event_types(both) == frozenset({"A", "B"})
    assert resolve_event_types(partly) == frozenset()
    assert resolve_field_groups(both) == ("network", "process")
    assert resolve_field_groups(partly) == ("process",)


@pytest.mark.parametrize(
    ("logsource", "detection", "expected"),
    [
        # Copilot on 295154a: an event ID that isn't in the Security table gives no filter; 4688's process mappings
        # stay.
        (
            "{product: windows, service: security}",
            f"EventID: [4688, {UNDOCUMENTED_EVENT_ID}]",
            _source(set(), "process"),
        ),
        ("{product: windows, service: sysmon}", "EventID: [1, 27]", _source(set(), "process")),
        (
            "{product: windows, service: security}",
            f"EventID: [4624, {UNDOCUMENTED_EVENT_ID}]",
            _source(set(), "authentication"),
        ),
        # #46: Sysmon's table needs product: windows; the mappings are 1.0.0's.
        ("{service: sysmon}", "EventID: 1", _source(set(), "process")),
        ("{product: windows, service: system}", "EventID: 16", _source(set(), "common")),
        # Unknown IDs alone: nothing on either side.
        ("{product: windows, service: security}", f"EventID: {UNDOCUMENTED_EVENT_ID}", NO_SOURCE),
    ],
)
def test_the_filter_never_removes_field_mappings(logsource, detection, expected):
    rule = _rule(f"    sel:\n        {detection}\n    condition: sel", logsource)
    assert resolve_event_source(rule) == expected


def test_or_with_an_unpinned_branch_gives_no_filter_but_keeps_the_mappings():
    # #56: the condition doesn't require 4688, so no filter; 1.0.0's search of `sel...` sections still finds it.
    rule = _rule(
        "    selection:\n        EventID: 4688\n    other:\n        Other: x\n    condition: selection or other"
    )
    assert resolve_event_source(rule) == _source(set(), "process")


def test_mappings_read_event_ids_as_1_0_0_did():
    # Only sections whose names start with `sel`, and the first top-level EventID item with a known value in each.
    rule = _rule(
        "    selection:\n        EventID: 4688\n    filter:\n        EventID: 4624\n"
        "    condition: selection and not filter"
    )
    assert resolve_field_groups(rule) == ("process",)
    # #20: a list of maps counts when nothing else does.
    rule = _rule("    sel:\n        - EventID: 4688\n          Other: a\n        - EventID: 4689\n    condition: sel")
    assert resolve_field_groups(rule) == ("process",)
    # ... but not when a top-level item already gave an ID, as in 1.0.0.
    rule = _rule(
        "    sel_a:\n        EventID: 4624\n    sel_b:\n        - EventID: 11\n        - Other: a\n"
        "    condition: sel_a and sel_b"
    )
    assert resolve_field_groups(rule) == ("authentication",)
    # Only the first top-level EventID item with a known value in a section counts, as on main: 4624 in the second
    # item doesn't add the authentication group.
    rule = _rule("    sel:\n        EventID: 4688\n        EventID|all: [4624]\n    condition: sel")
    assert resolve_field_groups(rule) == ("process",)
    # An item with no known value doesn't stop the search.
    rule = _rule("    sel:\n        EventID: 99999\n        EventID|all: [4624]\n    condition: sel")
    assert resolve_field_groups(rule) == ("authentication",)
    # A value with no plain form, which 1.0.0 rejected with an error, is skipped.
    rule = _rule("    sel:\n        EventID|gt: 4000\n    condition: sel")
    assert resolve_field_groups(rule) == ()


@pytest.mark.parametrize(
    ("logsource", "expected"),
    [
        # #51: a name is only looked up among entries of its own kind.
        ("{product: x, service: process_creation}", _source(set(), "network")),
        ("{product: dns}", _source(set(), "network")),
        ("{category: dns}", _source({"NETWORK_DNS"}, "dns", "network")),
        ("{category: proxy}", _source({"NETWORK_HTTP"}, "proxy", "network")),
        ("{category: webserver}", _source({"NETWORK_HTTP", "NETWORK_CONNECTION"}, "webserver", "network")),
        ("{product: x, service: proxy}", _source(set(), "network")),
        ("{product: zeek, service: dns}", _source(set(), "zeek_dns", "network")),
        ("{product: x, service: dns}", _source({"NETWORK_DNS"}, "network")),
        ("{product: mysql}", _source({"RESOURCE_READ"})),
        ("{product: apache, category: unknown}", _source({"NETWORK_HTTP"}, "network")),
        # wmi (#51) and powershell (#57) keep the process mappings but not PROCESS_LAUNCH, on any product. On Windows
        # their event IDs are looked up under their providers, which don't document event ID 3.
        ("{product: windows, service: wmi}", _source(set(), "process")),
        ("{product: linux, service: wmi}", _source(set(), "process")),
        ("{product: windows, service: powershell}", _source(set(), "process")),
        ("{product: linux, service: powershell}", _source(set(), "process")),
        # Windows services without a table of event IDs here fall through to the service table.
        ("{product: windows, service: apache}", _source({"NETWORK_HTTP"}, "network")),
        ("{product: windows, service: nginx}", _source({"NETWORK_HTTP"}, "network")),
        ("{product: windows, service: dns}", _source({"NETWORK_DNS"}, "network")),
        # #48: Linux and macOS file events have no documented type but keep the file mappings.
        ("{product: linux, category: file_event}", _source(set(), "file")),
        ("{product: windows, category: file_event}", _source({"FILE_CREATION"}, "file")),
        (
            "{product: linux, category: process_creation}",
            _source({"PROCESS_LAUNCH"}, "process_creation", "process"),
        ),
        ("{product: linux, category: file_access}", _source({"FILE_READ"}, "file")),
        ("{product: macos, category: file_rename}", _source({"FILE_MOVE"}, "file")),
        # Windows-only categories: no type off Windows, including no product; 1.0.0's mappings.
        ("{product: linux, category: registry_set}", _source(set(), "registry")),
        ("{category: pipe_created}", _source(set(), "file")),
        ("{product: macos, category: create_remote_thread}", _source(set(), "process")),
        ("{product: linux, category: process_termination}", _source({"PROCESS_TERMINATION"}, "process")),
        # New Windows categories get a type; their mappings are 1.0.0's, here from event ID 3 in `sel`.
        ("{product: windows, category: wmi_event}", _source({"USER_RESOURCE_ACCESS"}, "network")),
        # #46: another log's event ID 3 isn't Sysmon's network connection; the mappings stay 1.0.0's.
        ("{product: rpc_firewall, category: application}", _source(set(), "network")),
    ],
)
def test_resolve_event_source_by_log_source(logsource, expected):
    assert resolve_event_source(_rule("    sel:\n        EventID: 3\n    condition: sel", logsource)) == expected


@pytest.mark.parametrize(
    ("logsource", "expected"),
    [
        # A Windows category wins over the Windows service's event IDs (3 would be NETWORK_CONNECTION).
        (
            "{product: windows, category: process_creation, service: sysmon}",
            _source({"PROCESS_LAUNCH"}, "process_creation", "process"),
        ),
        # A generic category wins over the service (dns would be NETWORK_DNS).
        (
            "{product: linux, category: process_creation, service: dns}",
            _source({"PROCESS_LAUNCH"}, "process_creation", "process"),
        ),
        # The service wins over the product (apache would be NETWORK_HTTP).
        ("{product: apache, service: dns}", _source({"NETWORK_DNS"}, "network")),
        # Sysmon's table is only for product: windows.
        ("{product: linux, service: sysmon}", _source(set(), "network")),
        ("{service: sysmon}", _source(set(), "network")),
        ("{service: security}", _source(set(), "network")),
        ("{product: linux, service: security}", _source(set(), "network")),
        # The same service without a product still uses the service table.
        ("{service: apache}", _source({"NETWORK_HTTP"}, "network")),
        ("{service: nginx}", _source({"NETWORK_HTTP"}, "network")),
    ],
)
def test_lookup_order(logsource, expected):
    assert resolve_event_source(_rule("    sel:\n        EventID: 3\n    condition: sel", logsource)) == expected


@pytest.mark.parametrize(
    ("service", "expected"),
    [
        ("sysmon", _source({"PROCESS_LAUNCH"}, "process")),
        ("security", _source(set(), "process")),
        ("system", _source(set(), "process")),
        ("application", _source(set(), "process")),
    ],
)
def test_same_event_id_on_different_channels(service, expected):
    # #46: event ID 1 is Sysmon's process creation. Google's page documents no event ID 1 for the Security channel's
    # provider, and System and Application need a `Provider_Name`. The field mappings are 1.0.0's on every channel.
    rule = _rule("    sel:\n        EventID: 1\n    condition: sel", f"{{product: windows, service: {service}}}")
    assert resolve_event_source(rule) == expected


def test_event_ids_with_different_field_groups_are_merged_in_main_s_sorted_order():
    # Sysmon 1 (process) and 3 (network): both groups, network first, because main sorted 1.0.0's types and
    # NETWORK_CONNECTION comes before PROCESS_LAUNCH.
    rule = _rule("    sel:\n        EventID: [1, 3]\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source({"PROCESS_LAUNCH", "NETWORK_CONNECTION"}, "network", "process")
    # Sysmon 17's type changed to PROCESS_UNCATEGORIZED, but its mappings come from 1.0.0's FILE_CREATION.
    rule = _rule("    sel:\n        EventID: [1, 17]\n    condition: sel", "{product: windows, service: sysmon}")
    assert resolve_event_source(rule) == _source({"PROCESS_LAUNCH", "PROCESS_UNCATEGORIZED"}, "file", "process")


def test_security_event_with_several_types_lists_them_all():
    # #31: 4663's type depends on ObjectType, so all four are listed.
    rule = _rule("    sel:\n        EventID: 4663\n    condition: sel")
    assert resolve_event_source(rule) == _source(
        {"FILE_OPEN", "REGISTRY_UNCATEGORIZED", "PROCESS_OPEN", "USER_RESOURCE_ACCESS"}
    )


def test_field_groups_for_own_event_types_follow_sorted_type_names():
    assert field_groups_for_event_types({"USER_LOGIN", "PROCESS_LAUNCH", "FILE_CREATION", "SERVICE_CREATION"}) == (
        "file",
        "process",
        "authentication",
    )
    assert field_groups_for_event_types({"SERVICE_CREATION"}) == ()
