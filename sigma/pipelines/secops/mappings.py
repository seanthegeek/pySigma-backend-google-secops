import json
from collections.abc import Mapping
from functools import lru_cache
from importlib import resources
from types import MappingProxyType

from .hashes import IMPORT_HASH_FIELD

# TODO: Add mappings/transformations for LogonType to Authentication.Mechanism enum conversion for logon events


_DRIVER_AND_IMAGE_LOADS = "driver and image loads (EventIDs 6 and 7)"
_PROCESS_CREATIONS_AND_IMAGE_LOADS = "process creations and image loads (EventIDs 1 and 7)"


def _sysmon_only_reason(field: str, udm: str, events: str | None = None) -> str:
    where = f" for Sysmon's {events}" if events else ""
    only = ", which maps it in rules about those events" if events else ""
    return (
        f"secops_udm maps it to no field, and Google's parser for Sysmon stores it in {udm}{where}. If Sysmon for "
        f"Windows recorded the events, add the secops_sysmon pipeline (-p secops_sysmon){only}. Otherwise write the "
        f"UDM field your parser fills in the rule, or map {field} to it in a processing pipeline of your own that runs "
        "before secops_udm"
    )


# The WINDOWS_SYSMON page's `GrantedAccess` row, read 2026-12-28: "If the EventID log field value is equal to 10 and
# if the GrantedAccess log field value matches the regular expression pattern ^0x0080$ then, the target.resource.name
# UDM field is set to PROCESS_CREATE_PROCESS." It goes on with one "Else" for each of a few other values, such as
# "^0x0010$ then, the target.resource.name UDM field is set to PROCESS_VM_READ", and gives no row that stores the
# number. So a query for a mask such as 0x1410 could only find nothing.
GRANTED_ACCESS_REASON = (
    "Google's parser for Sysmon doesn't store the access mask. It writes the name of a right, such as PROCESS_VM_READ, "
    "in target.resource.name, and only when the mask is one of the few values its page lists, such as 0x0010. So a "
    "query for a mask such as 0x1410 would find nothing. If another program recorded the events, write the UDM field "
    "its parser fills in the rule, or map GrantedAccess to it in a processing pipeline of your own that runs before "
    "secops_udm (and before secops_sysmon, if you use it)"
)


def _sysmon_not_stored_reason(field: str, why: str) -> str:
    return (
        f"{why}. If another program recorded the events, write the UDM field its parser fills in the rule, or map "
        f"{field} to it in a processing pipeline of your own that runs before secops_udm"
    )


def _sysmon_reasons() -> dict[str, str]:
    guid = "principal.process.product_specific_process_id or target.process.product_specific_process_id"
    rows = {
        "RuleName": ("security_result.rule_name", None),
        "SourceUser": ("principal.user.userid", None),
        "TargetUser": ("target.user.userid", None),
        "SourcePortName": ('additional.fields["SourcePortName"]', None),
        "DestinationPortName": ('additional.fields["DestinationPortName"]', None),
        "SourceIsIpv6": ('additional.fields["SourceIsIpv6"]', None),
        "DestinationIsIpv6": ('additional.fields["DestinationIsIpv6"]', None),
        "SchemaVersion": ('additional.fields["SchemaVersion"]', None),
        "NewThreadId": ('additional.fields["NewThreadId"]', None),
        "ProcessGuid": (guid, "events 1 to 3, 5, 7, 9, 11 to 15, 17, 18 and 22 to 26"),
        "ParentProcessGuid": ("principal.process.product_specific_process_id", "process creations (EventID 1)"),
        "SourceProcessGuid": ("principal.process.product_specific_process_id", "remote threads (EventID 8)"),
        "SourceProcessGUID": ("principal.process.product_specific_process_id", "process access (EventID 10)"),
        "TargetProcessGuid": ("target.process.product_specific_process_id", "remote threads (EventID 8)"),
        "TargetProcessGUID": ("target.process.product_specific_process_id", "process access (EventID 10)"),
        "SourceProcessId": ("principal.process.pid", "remote threads (EventID 8)"),
        "TargetProcessId": ("target.process.pid", "remote threads and process access (EventIDs 8 and 10)"),
        "TargetFilename": ("target.file.full_path", "file events (EventIDs 2, 11, 15, 23 and 26)"),
        "Hash": ("target.process.file and its hash fields", "events 1, 6, 7, 15, 16, 23, 24 and 26"),
        "CreationUtcTime": (
            'target.resource.attribute.labels["CreationUtcTime"] or target.resource.name',
            "events 2, 11 and 15",
        ),
        "PreviousCreationUtcTime": (
            'target.resource.attribute.labels["PreviousCreationUtcTime"]',
            "file time changes (EventID 2)",
        ),
        "Archived": ('target.resource.attribute.labels["Archived"]', "events 23 and 24"),
        "IsExecutable": ('target.resource.attribute.labels["IsExecutable"]', "events 23 and 26"),
        "State": ("target.resource.name", "service state changes (EventID 4)"),
        "Version": ("metadata.product_version", "service state changes (EventID 4)"),
        "ConfigurationFileHash": ("target.process.file and its hash fields", "configuration changes (EventID 16)"),
        "Description": (
            "target.asset.software.description or security_result.description",
            "process creations, image loads and errors (EventIDs 1, 7 and 255)",
        ),
        "Product": ("target.asset.software.name", _PROCESS_CREATIONS_AND_IMAGE_LOADS),
        "Company": ("target.asset.software.vendor_name", _PROCESS_CREATIONS_AND_IMAGE_LOADS),
        "Signature": ('target.resource.attribute.labels["Signature"]', _DRIVER_AND_IMAGE_LOADS),
        "Device": ("target.file.full_path", "raw disk reads (EventID 9)"),
        "EventNamespace": ("target.file.full_path", "WMI filters (EventID 19)"),
        "Name": ('target.application or target.resource.attribute.labels["Name"]', "WMI events 19 and 20"),
        "Query": ("target.resource.name", "WMI filters (EventID 19)"),
        "Type": (
            'target.resource.attribute.labels["Type"] or additional.fields["Type"]',
            "WMI consumers and process tampering (EventIDs 20 and 25)",
        ),
        "Destination": ("target.resource.name", "WMI consumers (EventID 20)"),
        "Consumer": ('target.resource.attribute.labels["Consumer"]', "WMI bindings (EventID 21)"),
        "Filter": ("target.resource.name", "WMI bindings (EventID 21)"),
        "Operation": ('target.resource.attribute.labels["Operation"]', "WMI events (EventIDs 19 to 21)"),
        "ID": ("security_result.summary", "errors (EventID 255)"),
    }
    reasons = {field: _sysmon_only_reason(field, udm, events) for field, (udm, events) in rows.items()}
    # secops_udm maps these in rules that have other field mappings.
    for field in ("ProcessGuid", "ParentProcessGuid", "TargetFilename", "Description", "Product", "Company"):
        reasons[field] = reasons[field].replace("maps it to no field", "maps it to no field in this rule")
    not_on_page = "Google's page for its Sysmon parser doesn't say where it stores this field"
    split = "Google's parser for Sysmon splits it between other fields, or stores it in different places"
    reasons.update(
        (field, _sysmon_not_stored_reason(field, why))
        for field, why in (
            ("ClientInfo", split),
            ("Configuration", split),
            ("Contents", not_on_page),
            ("Session", not_on_page),
            ("SourceThreadId", not_on_page),
            (
                "EventType",
                "secops_udm converts EventType only in rules about registry events, and Google's page for its Sysmon "
                "parser has no field for it",
            ),
        )
    )
    return reasons


# Why a field is left unmapped in a rule about events that Sysmon records (`is_sysmon_rule`), for names too common to
# have a reason in every rule, such as Name and Type (#236). `sysmon.py` maps most of them for the events its rows name.
# When its step runs on the rule, its own reasons for those fields come first.
SYSMON_UNMAPPED_FIELD_REASONS: Mapping[str, str] = MappingProxyType(_sysmon_reasons())


# Description, Product and Company in an image load rule, where they are left unmapped (#108). The secops_udm pipeline
# maps them in process creation rules only, so other rules get the plain message.
IMAGE_LOAD_UNMAPPED_FIELD_REASONS: Mapping[str, str] = MappingProxyType(
    {
        field: (
            f"secops_udm maps {field} only in process creation rules. For a loaded file, Google's parser for Sysmon "
            f"stores it in target.asset.software.{udm}. If Sysmon for Windows recorded the events, add the "
            "secops_sysmon pipeline (-p secops_sysmon). Otherwise write the UDM field your parser fills in the rule, "
            f"or map {field} to it in a processing pipeline of your own that runs before secops_udm"
        )
        for field, udm in (("Description", "description"), ("Product", "name"), ("Company", "vendor_name"))
    }
)

# Signature in an image load or driver load rule, where it is left unmapped (#108). Antivirus rules use the name for
# something else, so other rules get the plain message.
LOAD_UNMAPPED_FIELD_REASONS: Mapping[str, str] = MappingProxyType(
    {
        "Signature": _sysmon_only_reason(
            "Signature", 'target.resource.attribute.labels["Signature"]', _DRIVER_AND_IMAGE_LOADS
        )
    }
)


def _left_unmapped(why: str, *fields: str) -> dict[str, str]:
    """A reason for each field: `why`, and how to search it anyway."""
    return {
        field: (
            f"{why}. In the rule, write the UDM field your parser fills, or map {field} to it in a processing pipeline "
            "of your own that runs before secops_udm"
        )
        for field in fields
    }


_ZEEK_UNKNOWN_FORM = (
    "Google's page for Zeek logs puts it in additional.fields without saying under which key, and it isn't known how "
    "its values are written there"
)
_SIGNIN_PARSERS = "Google's two parsers for Entra sign-in logs (AZURE_AD and AZURE_AD_SIGNIN)"

# Fields that the Microsoft Entra ID and Okta rules in SigmaHQ's rules/ folder use and that have no one UDM field
# (#121, #122, #123), keyed by the rule's product and service, and those of Zeek's logs whose stored form isn't known
# (#129; the rows are at the field groups `zeek_dns` and `zeek_http`). Each reason rests on the pages and change logs
# named at the field groups `okta`, `entra_audit` and `entra_signin` below (read 2026-12-29), and for Privileged
# Identity Management on Google's list of parsers
# (https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/supported-default-parsers).
PRODUCT_UNMAPPED_FIELD_REASONS: Mapping[tuple[str | None, str | None], Mapping[str, str]] = MappingProxyType(
    {
        ("azure", "auditlogs"): MappingProxyType(
            {
                **_left_unmapped(
                    "Google's parser for Entra audit logs stores the parts of this list or object in many different "
                    "fields, so no one UDM field holds all of it",
                    "Initiatedby",
                    "TargetResources",
                    "TargetResources.modifiedProperties",
                    "properties.targetResources",
                ),
                **_left_unmapped(
                    "Google's page for Entra audit logs has no field Target, only parts such as target.displayName and "
                    "target.id, which it stores in different fields",
                    "Target",
                ),
                **_left_unmapped(
                    "Google's parser for Entra audit logs stores a changed property in a field that depends on the "
                    "activity and the property's name, or in labels without saying under which key",
                    "TargetResources.ModifiedProperties.DisplayName",
                    "TargetResources.ModifiedProperties.NewValue",
                    "TargetResources.modifiedProperties.newValue",
                ),
                **_left_unmapped(
                    "Google's page and change log for Entra audit logs give different UDM fields for a target's type",
                    "targetResources.type",
                ),
                **_left_unmapped(
                    "Google's change log for Entra audit logs puts properties.ActivityType in additional.fields "
                    "without saying under which key",
                    "ActivityType",
                    "activityType",
                ),
                **_left_unmapped(
                    "Google's pages for Entra audit logs don't name additionalInfo: they put AdditionalDetails as a "
                    "whole in additional.fields, and send single entries of additionalDetails to other fields",
                    "additionalDetails.additionalInfo",
                ),
                **_left_unmapped(
                    "Google's pages for Entra audit logs have no field of this name",
                    "ConsentContext.IsAdminConsent",
                    "failure_status_reason",
                ),
            }
        ),
        ("azure", "signinlogs"): MappingProxyType(
            {
                **_left_unmapped(
                    f"{_SIGNIN_PARSERS} store it in different fields, so no one UDM field finds it in both",
                    "AuthenticationRequirement",
                ),
                **_left_unmapped(
                    "Google's page for AZURE_AD_SIGNIN puts it in security_result.rule_id, and AZURE_AD's page and "
                    "change log, which name it only with a small r (resultType), put it in additional.fields",
                    "ResultType",
                ),
                **_left_unmapped(
                    "Google's change log for AZURE_AD_SIGNIN puts it in security_result.summary, and the one for "
                    "AZURE_AD, which names it only with a small r (resultDescription), in security_result.description",
                    "ResultDescription",
                ),
                **_left_unmapped(
                    "Google's pages for Entra sign-in logs give different UDM fields for it: AZURE_AD's puts "
                    "record_DeviceDetail_deviceId in principal.asset.asset_id, and AZURE_AD_SIGNIN's puts "
                    "DeviceDetail.deviceId in security_result.detection_fields",
                    "DeviceDetail.deviceId",
                ),
                **_left_unmapped(
                    f"The latest change log entries about it for {_SIGNIN_PARSERS} put it in "
                    "target.resource.attribute.labels without saying under which key",
                    "ResourceDisplayName",
                ),
                **_left_unmapped(
                    "In the sign-in log it is a group of values, such as errorCode and failureReason, which "
                    f"{_SIGNIN_PARSERS} store in different fields, so no one UDM field holds all of it",
                    "Status",
                ),
                **_left_unmapped(
                    f"The pages of {_SIGNIN_PARSERS} put this value, in the spellings they name, among labels or "
                    "additional fields without saying under which key",
                    "DeviceDetail.isCompliant",
                    "DeviceDetail.trusttype",
                    "NetworkLocationDetails",
                    "RiskState",
                    "conditionalAccessStatus",
                ),
                **_left_unmapped(
                    f"The pages of {_SIGNIN_PARSERS} have no field of this name",
                    "ActivityDetails",
                    "Username",
                    "properties.message",
                ),
            }
        ),
        ("azure", "riskdetection"): MappingProxyType(
            _left_unmapped(
                "Google's pages for its Entra ID parsers don't say under which key riskEventType is stored",
                "riskEventType",
            )
        ),
        ("azure", "pim"): MappingProxyType(
            _left_unmapped(
                "Google's list of parsers names none for Entra Privileged Identity Management alerts, so no UDM field "
                "is documented for riskEventType",
                "riskEventType",
            )
        ),
        ("okta", "okta"): MappingProxyType(
            {
                **_left_unmapped(
                    "Google's parser for Okta stores the parts of logOnlySecurityData in different fields, so no one "
                    "UDM field holds all of it",
                    "debugContext.debugData.logOnlySecurityData",
                ),
                **_left_unmapped(
                    "Google's parser for Okta stores a target's name in a field that depends on the target's type",
                    "target.displayName",
                ),
            }
        ),
        ("zeek", "dns"): MappingProxyType(_left_unmapped(_ZEEK_UNKNOWN_FORM, "Z")),
        ("zeek", "http"): MappingProxyType(
            _left_unmapped(_ZEEK_UNKNOWN_FORM, "client_header_names", "request_body_len")
        ),
    }
)

# username in a firewall rule, where it is left unmapped (#210). Other rules get the plain message. The rows, from the
# pages and on the date given at the `firewall` group below:
#   cisco-asa-firewall, message 106102: "user_name is set to target.user.userid", and 302013: "src_fwuser is set to
#   principal.user.userid / additional.fields"
#   cisco-firepower-firewall: "username | target.user.userid |" ("principal.user.userid" before November 6, 2025)
#   fortinet-firewall, `user`: "If the metadata.event_type log field value starts with "USER_", the user log field value
#   is mapped to the target.user.userid UDM field. Else, the user log field value is mapped to the
#   principal.user.userid UDM field."
#   checkpoint-firewall: "user | principal.user.user_display_name" and "src_user | principal.user.userid"
#   pan-firewall, traffic logs: "Source User (srcuser) | suser | SourceUser | | principal.user.userid" and
#   "Destination User (dstuser) | duser | DestinationUser | | target.user.userid"
FIREWALL_UNMAPPED_FIELD_REASONS: Mapping[str, str] = MappingProxyType(
    {
        **_left_unmapped(
            "Google's parsers for firewalls store a user's name in different fields, some as the user who sent the "
            "traffic (principal.user.userid) and some as the one who received it (target.user.userid)",
            "username",
        )
    }
)

# Fields of proxy and web server rules that are left unmapped (#228, #229), because Google's pages don't give one field
# for them. The rows, from the pages and on the date given at the `proxy` and `webserver` groups below:
#   Cookies: iis: "cookie | additional.fields", apache: "cookie | additional.fields.value.string_value | Value of the
#   "cookie" field.", fortinet-firewall: "cookies | additional.fields[cookies]". The Blue Coat, Zscaler, Forcepoint,
#   Netskope and nginx pages have no row for a request's cookies.
#   HTTP version: iis: "cs-version | network.application_protocol_version", zscaler-webproxy: "reqversion |
#   additional.fields[reqversion]"
#   Content type of the request: iis: "content_type | additional.fields", apache: "http_content_type |
#   additional.fields.value.string_value | Value of the "http_content_type" field."
#   Content type of the response: bluecoat-webproxy: "rs_content_type | target.file.mime_type | Content-type of the
#   response from the remote server."
#   Host in web server logs: iis: "cs-host | additional.fields", cloudflare: "ClientRequestHost |
#   read_only_udm.target.asset.hostname , read_only_udm.target.hostname", apache: "http_host | principal.hostname"
#   Bytes in web server logs (#235), which the parsers count from either side: iis: "cs-bytes | network.received_bytes"
#   and "sc-bytes | network.sent_bytes", apache: "jsonPayload.csBytes | network.sent_bytes" and "jsonPayload.scBytes |
#   network.received_bytes", but "bytes_out | network.sent_bytes | Bytes sent to the client.", nginx:
#   "jsonPayload.requestSize | event.idm.read_only_udm.network.sent_bytes" and "jsonPayload.responseSize |
#   event.idm.read_only_udm.network.received_bytes", aws-cloudfront: "cs-bytes | network.sent_bytes"
#   How long a request took (#236): iis has it twice, "time-taken | additional.fields" and "time-taken |
#   network.session_duration", and reads the field `duration` as either unit: "duration |
#   network.session_duration.nanos (if [ duration ] < 1000)" and "duration | network.session_duration.seconds (if [
#   duration ] > 1000)"
#   Windows' status: iis: "sc-win32-status | additional.fields"
#   When the request was made: iis: "date | metadata.event_timestamp" and "time | metadata.event_timestamp"
_WEB_UNMAPPED_FIELD_REASONS: Mapping[str, str] = MappingProxyType(
    {
        **_left_unmapped(
            "Google's parsers that store a request's cookies keep them in additional.fields, and for many products "
            "Google's page doesn't say where they are",
            "cs-cookie",
        ),
        **_left_unmapped(
            "Google's parsers store the HTTP version in different fields, some in "
            "network.application_protocol_version and some in additional.fields",
            "cs-version",
        ),
        **_left_unmapped(
            "Google's parsers that store a request's content type keep it in additional.fields, under names of their "
            "own, and target.file.mime_type can be the content type of the response",
            "cs-content-type",
        ),
    }
)

# A time in a log. The WINDOWS_SYSMON page (read 2026-12-29) has "UtcTime | metadata.event_timestamp" for every event.
_EVENT_TIME_REASON = (
    "It is part of the event's time, which SecOps keeps in metadata.event_timestamp, and the backend can't write a "
    "condition on a time. Leave it out of the rule, and choose the time range where you run the search or the rule"
)

# Fields of rules with `category: network` and `service: connection` that are left unmapped (#236). The rows, from the
# pages and on the date given at the `network_connections` group below:
#   network.type: netflow-otel: "network.type | network.ip_version | IP version (ipv4, ipv6)" and "network.type |
#   event.idm.read_only_udm.security_result.detection_fields | Mapped from changelog". UDM has no field ip_version.
#   network.state: bro-json: "conn_state | conn.log | metadata.description", corelight, for conn.log: "conn_state
#   (string) | metadata.description" with a sentence for each state, such as "S0: Connection attempt seen, no reply"
#   network.history: bro-json: "history | conn.log | additional.fields.key/value", corelight: "history (string) |
#   about.labels [history]"
#   event.duration: bro-json: "duration | conn.log | network.session_duration". Google's UDM field list
#   (https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) says of it: "The duration of the session as
#   the number of seconds and nanoseconds. For seconds, network.session_duration.seconds, the type is a 64-bit
#   integer." A condition on that isn't checked in SecOps, and `udm_field_schema.json` doesn't have the name.
NETWORK_CONNECTION_UNMAPPED_FIELD_REASONS: Mapping[str, str] = MappingProxyType(
    {
        "event.duration": (
            "SecOps keeps a connection's duration in network.session_duration as seconds and nanoseconds, and the "
            "backend can't write a condition on that yet"
        ),
        **_left_unmapped(
            "SecOps has no field for a connection's network layer type that Google's parsers are known to fill",
            "network.type",
        ),
        **_left_unmapped(
            "Google's parsers for Zeek write the state of a connection in metadata.description, one of them as a "
            'sentence such as "S0: Connection attempt seen, no reply"',
            "network.state",
        ),
        **_left_unmapped(
            "Google's parsers for Zeek store a connection's history in different fields, one in additional.fields and "
            "one in about.labels",
            "network.history",
        ),
    }
)

# The reasons for the rules of a field group that `add_front_groups` (`event_types.py`) gives by the rule's category, or
# by its category and service.
CATEGORY_UNMAPPED_FIELD_REASONS: Mapping[str, Mapping[str, str]] = MappingProxyType(
    {
        "image_load": IMAGE_LOAD_UNMAPPED_FIELD_REASONS,
        "firewall": FIREWALL_UNMAPPED_FIELD_REASONS,
        "proxy": _WEB_UNMAPPED_FIELD_REASONS,
        "webserver": MappingProxyType(
            {
                **_WEB_UNMAPPED_FIELD_REASONS,
                **_left_unmapped(
                    "Google's parsers for web servers store the Host header in different fields, such as "
                    "additional.fields, target.hostname and principal.hostname",
                    "cs-host",
                ),
                **_left_unmapped(
                    "Google's parsers for web servers disagree on the direction: some store the bytes the server sent "
                    "in network.sent_bytes, and some store them in network.received_bytes",
                    "cs-bytes",
                    "sc-bytes",
                ),
                **_left_unmapped(
                    "Google's page for IIS stores it both in additional.fields and as a duration, without a clear unit",
                    "time-taken",
                ),
                **_left_unmapped(
                    "Google's page for IIS puts Windows' status in additional.fields without saying under which key",
                    "c-win32-status",
                ),
                "date": _EVENT_TIME_REASON,
                "time": _EVENT_TIME_REASON,
            }
        ),
        "network_connections": NETWORK_CONNECTION_UNMAPPED_FIELD_REASONS,
    }
)

# Sigma fields that are left unmapped on purpose, and why. `InvalidUDMFieldError` (`errors.py`) and the correlation
# checks add the reason to the error. A mapping in an earlier pipeline of the operator's renames the field first, so
# neither sees it. Nor do they see a field that the Sysmon step (`sysmon.py`) has mapped, which it does for some of
# these only in rules about the events its row names, and for GrantedAccess never.
#
# The fields that only Google's parser for Sysmon is relied on for (#108): no one UDM field is known to be right for
# every product's events, so `secops_udm` leaves them unmapped, and `secops_sysmon` maps them (`sysmon.py`, where the
# page's rows are quoted). Each entry has the UDM field the page gives and, where the page's row is about some events
# only, which. PipeName has its own reason, because several parsers are known to disagree about it: the pages read on
# 2026-12-28 store a pipe's name in `target.resource.name` (WINDOWS_SYSMON; SentinelOne's `namedPipe.name`), in
# `target.file.full_path` (Microsoft Defender for Endpoint: "If the properties.ActionType log field value is equal to
# NamedPipeEvent, then the properties.AdditionalFields.PipeName log field is mapped to the target.file.full_path UDM
# field.") and in `additional.fields` (CrowdStrike's `NamedPipeName`; its page gives
# `about.resource.attribute.labels.NamedPipeName` for parser versions released before 2026-12-10).
#
# CurrentDirectory: Google's parsers store a process's working directory in different places (#109). The
# WINDOWS_SYSMON page
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) maps it to
# `additional.fields.current_directory`, and the Microsoft Defender for Endpoint page
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint) maps
# `properties.AdditionalFields.ProcessCurrentWorkingDirectory` to
# `additional.fields[ProcessCurrentWorkingDirectory]`.
#
# LogonId, LogonGuid and TerminalSessionId (#236, mapped for Sysmon's events by `sysmon.py`): the WINDOWS_SYSMON page
# (read 2026-12-29) has "LogonId | principal.network.session_id", "LogonGuid | additional.fields[LogonGuid]" and
# "TerminalSessionId | additional.fields[TerminalSessionId]". The Microsoft Defender for Endpoint page puts
# `properties.LogonId` in `network.session_id`. The mapping of LogonGuid in the field group `authentication` comes
# first.
UNMAPPED_FIELD_REASONS: Mapping[str, str] = MappingProxyType(
    {
        "CurrentDirectory": (
            "SecOps has no single field for a process's working directory, because Google's parsers store it in "
            "different places. If Sysmon for Windows recorded the events, add the secops_sysmon pipeline "
            "(-p secops_sysmon). Otherwise write the UDM field your parser fills in the rule, or map CurrentDirectory "
            "to it in a processing pipeline of your own that runs before secops_udm"
        ),
        "PipeName": (
            "SecOps has no single field for a pipe's name, because Google's parsers store it in different places. If "
            "Sysmon for Windows recorded the events, add the secops_sysmon pipeline (-p secops_sysmon), which maps it "
            "in rules about pipes (EventIDs 17 and 18). Otherwise write the UDM field your parser fills in the rule, "
            "or map PipeName to it in a processing pipeline of your own that runs before secops_udm"
        ),
        "Signed": _sysmon_only_reason("Signed", 'target.resource.attribute.labels["Signed"]', _DRIVER_AND_IMAGE_LOADS),
        "SignatureStatus": _sysmon_only_reason(
            "SignatureStatus", 'target.resource.attribute.labels["SignatureStatus"]', _DRIVER_AND_IMAGE_LOADS
        ),
        "CallTrace": _sysmon_only_reason("CallTrace", 'additional.fields["CallTrace"]'),
        "StartModule": _sysmon_only_reason("StartModule", 'additional.fields["StartModule"]'),
        "StartFunction": _sysmon_only_reason("StartFunction", 'additional.fields["StartFunction"]'),
        "StartAddress": _sysmon_only_reason("StartAddress", 'additional.fields["StartAddress"]'),
        "FileVersion": _sysmon_only_reason(
            "FileVersion", "target.asset.software.version", "process creations and image loads (EventIDs 1 and 7)"
        ),
        "GrantedAccess": GRANTED_ACCESS_REASON,
        "UtcTime": _EVENT_TIME_REASON,
        "LogonId": _sysmon_only_reason("LogonId", "principal.network.session_id"),
        # secops_udm maps it in rules with the `authentication` field mappings.
        "LogonGuid": _sysmon_only_reason("LogonGuid", 'additional.fields["LogonGuid"]').replace(
            "maps it to no field", "maps it to no field in this rule"
        ),
        "TerminalSessionId": _sysmon_only_reason("TerminalSessionId", 'additional.fields["TerminalSessionId"]'),
        # Conditions on it are changed first in the rules that can use it (`network.py`, #236).
        "dns.header.flags": (
            "SecOps has a field for each of these flags: network.dns.authoritative (AA), network.dns.truncated (TC), "
            "network.dns.recursion_desired (RD) and network.dns.recursion_available (RA). A rule with category: "
            "network and service: dns can have conditions on dns.header.flags with these four flags. Anywhere else, "
            "write the UDM field"
        ),
    }
)


# The connection fields that Zeek's logs of network protocols share, for the field groups of those logs (#129). Google's
# page for BRO_JSON has these rows for conn.log, and the same for each of the other logs: "id.orig_h | conn.log |
# principal.ip", "id.orig_p | conn.log | principal.port", "id.resp_h | conn.log | target.ip" and "id.resp_p | conn.log |
# target.port". It has none for x509.log.
_ZEEK_CONNECTION: Mapping[str, str] = MappingProxyType(
    {
        "id.orig_h": "principal.ip",
        "id.orig_p": "principal.port",
        "id.resp_h": "target.ip",
        "id.resp_p": "target.port",
    }
)

# The names that Sigma's taxonomy has for `category: network` (#236), shared by the field groups `network_connections`,
# `network_dns` and `netflow`, where the pages' rows are.
_FLOW_ADDRESSES: Mapping[str, str] = MappingProxyType(
    {
        "source.ip": "principal.ip",
        "source.port": "principal.port",
        "destination.ip": "target.ip",
        "destination.port": "target.port",
    }
)
_FLOW_BYTES: Mapping[str, str] = MappingProxyType(
    {"source.bytes": "network.sent_bytes", "destination.bytes": "network.received_bytes"}
)


@lru_cache(maxsize=128)
def get_field_mappings() -> dict[str, dict[str, str]]:
    return {
        "common": {
            "AccessMask": "principal.process.access_mask",
            "User": "user",
            "Image": "file_path",
            "GrandparentImage": "file_path",
            "GrandparentProcessId": "process_id",
            "ParentImage": "file_path",
            "ProcessId": "process_id",
            "ParentProcessId": "process_id",
            "SourceHostname": "principal.hostname",
            "DestinationHostname": "target.hostname",
            "EventID": "metadata.product_event_type",
            "Provider_Name": "metadata.product_name",
            # Google's WINEVTLOG page (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog,
            # read 2026-12-28, last updated 2026-12-21), "Field mapping reference: device event field to UDM field by
            # EventID" (#58): event 4104 of Microsoft-Windows-PowerShell maps `ScriptBlockText` to
            # `target.process.command_line`; event 7045 of Service Control Manager maps `ImagePath` to
            # `target.process.file.full_path` and `ServiceName` to `target.application`. Of the 15 other events that
            # have `ServiceName` (601, 4697, 4768 to 4773, 4820, 4821, 4824, 10001, 10002, 14204, 14205), all but 601
            # map it to `target.application` too.
            "ScriptBlockText": "target.process.command_line",
            "ImagePath": "target.process.file.full_path",
            "ServiceName": "target.application",
            "ServiceFileName": "file_path",
            "AccountName": "user",
            "SubjectUserName": "principal.user.userid",
            "SubjectDomainName": "domain",
            "TargetUserName": "target.user.userid",
            "TargetDomainName": "domain",
            "IpAddress": "ip",
            "IpPort": "principal.port",
            "WorkstationName": "hostname",
            "Hostname": "hostname",
            "ComputerName": "hostname",
            "Hashes": "hash",
            "md5": "hash",
            "sha1": "hash",
            "sha256": "hash",
            # sha512 isn't mapped (#158): hash covers no sha512 field, and of the 843 parser pages Google's default
            # parser list links to (read 2026-12-24), only OCSF's names a UDM one, principal.process.file.sha512
            # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/ocsf).
            # The grouped hash field has no import hash member; Google's WINDOWS_SYSMON parser writes the import hash
            # to IMPORT_HASH_FIELD (hashes.py, #110). Imphash is how Sysmon and SigmaHQ spell the field.
            "imphash": IMPORT_HASH_FIELD,
            "Imphash": IMPORT_HASH_FIELD,
        },
        # For a process creation rule, in front of `process` (#108; `add_process_creation_group`), so no other rule gets
        # these three. The Microsoft Defender for Endpoint page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint, read
        # 2026-12-28) maps a new process's `properties.ProcessVersionInfoFileDescription` to
        # `target.process.file.exif_info.file_description`, `properties.ProcessVersionInfoProductName` to
        # `target.process.file.exif_info.product` and `properties.ProcessVersionInfoCompanyName` to
        # `target.process.file.exif_info.company`, next to `OriginalFileName` below.
        "process_creation": {
            "Description": "target.process.file.exif_info.file_description",
            "Product": "target.process.file.exif_info.product",
            "Company": "target.process.file.exif_info.company",
        },
        "process": {
            # The loaded file of an image or driver load (#108), and the program that does the access or starts the
            # thread, and the one it is done to. All read 2026-12-28, under
            # https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/:
            #   windows-sysmon: "If the EventID log field value is equal to 7 then, ImageLoaded log field is mapped to
            #   the target.process.file.full_path UDM field.", and for events 8 and 10 SourceImage is mapped to
            #   `principal.process.file.full_path` and TargetImage to `target.process.file.full_path`.
            #   microsoft-defender-endpoint: for DeviceImageLoadEvents, `properties.FolderPath` goes to
            #   `target.process.file.full_path` (and to `target.file.full_path`), and
            #   `properties.InitiatingProcessFolderPath` to `principal.process.file.full_path`. Its DeviceEvents rows
            #   put `properties.FolderPath` in `target.process.file.full_path` for a list of action types with
            #   DriverLoad, OpenProcessApiCall and CreateRemoteThreadApiCall.
            #   sentinelone-cf: `module.path` and `tgt.process.image.path` to `target.process.file.full_path`.
            #   pan-cortex-xdr-events: "action_module_path | target.process.file.full_path | Directly mapped".
            #   symantec-edr: "module.path | target.process.file.full_path | The path to the module."
            # Not covered: the cs-edr page, a list of changes between parser versions, puts the loaded file
            # (`TargetFileName`) of ModuleLoadV3DetectInfo, NetworkModuleLoadAttempt and SuspiciousCredentialModuleLoad
            # in `target.file.names` (`target.file.full_path` before 2026-12-10), and lists the
            # `target.process.file.full_path` of ClassifiedModuleLoad's `TargetImageFileName` as removed.
            # Sysmon's driver loads (event 6) are another exception (`sysmon.py`).
            "ImageLoaded": "target.process.file.full_path",
            "SourceImage": "principal.process.file.full_path",
            "TargetImage": "target.process.file.full_path",
            "CommandLine": "target.process.command_line",
            "Image": "target.process.file.full_path",
            "GrandparentCommandLine": "principal.process.parent_process.command_line",
            # Google's UDM field list (https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) describes
            # ExifInfo's `original_file` as "original filename." (#109). The Microsoft Defender for Endpoint page
            # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint) maps
            # a new process's `properties.ProcessVersionInfoOriginalFileName` to
            # `target.process.file.exif_info.original_file`.
            "OriginalFileName": "target.process.file.exif_info.original_file",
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
        },
        "network": {
            "SourceIp": "principal.ip",
            "DestinationIp": "target.ip",
            "SourcePort": "principal.port",
            "DestinationPort": "target.port",
            "Protocol": "network.ip_protocol",
            # `CommandLine` in the `network`, `file`, `registry` and `image_load` groups is the command line of the
            # program that acted, the one in `Image` (#224). The rows, read 2026-12-29, as "Log field | UDM mapping |
            # Logic", under https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/:
            #   microsoft-defender-endpoint, in its DeviceImageLoadEvents, DeviceFileEvents, DeviceNetworkEvents and
            #   DeviceRegistryEvents tables:
            #   "properties.InitiatingProcessCommandLine | principal.process.command_line |"
            #   sentinelone-cf, which depends on the network direction:
            #   "src.process.cmdline | principal.process.command_line | If the event.network.direction log field value
            #   is not equal to INCOMING then, src.process.cmdline log field is mapped to the
            #   principal.process.command_line UDM field."
            #   pan-cortex-xdr-events:
            #   "os_actor_process_command_line | principal.process.command_line | Directly mapped"
            #   symantec-edr:
            #   "actor.cmd_line | principal.process.command_line | The command line executed by the actor process."
            "CommandLine": "principal.process.command_line",
            "Image": "principal.process.file.full_path",
            "Initiated": "network.direction",
            "User": "principal.user.userid",
            "DestinationHostname": "target.hostname",
            "SourceHostname": "principal.hostname",
            "QueryName": "network.dns.questions.name",
            "QueryResults": "network.dns.answers.data",
            "QueryStatus": "network.dns.response_code",
            # Field names that SigmaHQ's DNS rules use (#98): the Sigma taxonomy names no fields for `category: dns`.
            # `record_type` and `answer` come from the rule in `rules/network/dns`
            # (`net_dns_susp_txt_exec_strings.yml`), and `answers` from its Zeek DNS rules. Google's UDM field list
            # calls `network.dns.answers.data` "the payload or response to the DNS question"; an answer's `name` is the
            # name of the record's owner.
            "record_type": "network.dns.questions.type",
            "answers": "network.dns.answers.data",
            "answer": "network.dns.answers.data",
        },
        # For a rule with `category: firewall` that names no product with mappings of its own, in front of `network`
        # (#210 to #213; `add_firewall_group`). The rows, read 2026-12-28, under
        # https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/:
        #   pan-firewall, traffic logs: "Source Address (src) | src | src | | principal.ip",
        #   "Source Port (sport) | spt | srcPort | | principal.port", "Destination Address (dst) | dst | dst | |
        #   target.ip" and "Destination Port (dport) | dpt | dstPort | | target.port"
        #   fortinet-firewall: "srcport | principal.port", "dstport | target.port" and, with conditions, "srcip |
        #   principal.ip" and "dstip | target.ip"
        #   checkpoint-firewall: "src_ip | principal.ip, principal.asset.ip", "src_port | principal.port",
        #   "dst_ip | target.ip, target.asset.ip" and "dst_port | target.port"
        #   cisco-asa-firewall: "if src_ip holds hostname then it is mapped to 'principal.hostname', else "principal.ip"
        #   is set to "src_ip"", the same for dst_ip with target, ""src_port" is set to "principal.port"" and
        #   ""dst_port" is set to "target.port""
        #   cisco-firepower-firewall: "src_ip | principal.ip principal.asset.ip", "src_port | principal.port",
        #   "tar_ip | target.ip target.asset.ip" and "tar_port | target.port"
        "firewall": {
            "src_ip": "principal.ip",
            "src_port": "principal.port",
            "dst_ip": "target.ip",
            "dst_port": "target.port",
            # A condition on either is translated first (`firewall.py`). This is for one that only asks whether `action`
            # is set or compares it with another field (|fieldref), and for the names in a rule's `fields` and in
            # correlation rules.
            "action": "security_result.action",
            "blocked": "security_result.action",
        },
        # For a rule with `category: dns`, `proxy` or `webserver` that names no product with mappings of its own, in
        # front of `network` (#227, #228, #229; `add_web_group`). The rows, read 2026-12-29, are from the pages under
        # https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/ and, where a date is given, from the
        # change logs, https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/<name>-changelog. Change log
        # items are given without "event.idm.read_only_udm." in front of the field.
        #   windows-dns: "QNAME | network.dns.questions.name, target.hostname"
        #   infoblox-dns: "dns_name | network.dns.questions.name | Directly mapped"
        #   umbrella-dns: "domain | network.dns.questions[].name"
        #   corelight: "query (string) | network.dns.questions.name"
        # `record_type` and `answer` are in `network`.
        "dns": {
            "query": "network.dns.questions.name",
        },
        # The pages, read as for `dns`:
        #   bluecoat-webproxy: "cs_uri | target.url | Full requested URI.", "target_url | target.url | Target URL.
        #   Derived fromtarget_hostname,_uri_path, and_uri_queryorcs_uri.", "cs-host | target_hostname", "r_dns |
        #   target_hostname", "target_hostname | target.hostnametarget.asset.hostname", "cs-method |
        #   network.http.method", "cs(User-Agent) | network.http.user_agent", "cs(Referer) | network.http.referral_url",
        #   "sc-status | _network.http.response_code", "c_ip | principal.ipprincipal.asset.ip" and "s_ip |
        #   target.iptarget.asset.ip"
        #   zscaler-webproxy: "url | target.url", "hostname | target.hostnametarget.asset.hostname", "requestmethod |
        #   network.http.method", "useragent | network.http.user_agent", "refererURL | network.http.referral_url",
        #   "status | network.http.response_code", "ClientIP | principal.ip" and "serverip | target.ip"
        #   forcepoint-webproxy: "cs-uri | target.url", "cs-host | target.hostname", "cs-method | network.http.method",
        #   "http_user_agent | network.http.user_agent", "refererUrl | network.http.referral_url", "src | principal.ip"
        #   and "dst_ip | target.ip"
        #   Bytes (#235): bluecoat-webproxy: "cs-bytes | network.sent_bytes | Number of bytes sent by the client. Parsed
        #   from the JSON data." and "sc-bytes | network.received_bytes | Number of bytes received by the server. Parsed
        #   from the KV log format.", netskope-webproxy: "cs-bytes | network.sent_bytes" and "sc-bytes |
        #   network.received_bytes", forcepoint-webproxy the same, zscaler-webproxy: "requestsize | network.sent_bytes"
        #   and "responsesize | network.received_bytes", mcafee-webproxy: "bytesFromClient | network.sent_bytes" and
        #   "bytesToClient | network.received_bytes". These follow the names, client to server (cs) and server to
        #   client (sc). Sigma's taxonomy describes the two the other way round.
        #   iboss-webproxy is an exception: "up_stream | network.received_bytes" and "down_stream | network.sent_bytes".
        # Netskope is an exception: "cs-host | additional.fields", "cs-dns | additional.fields" and "cs-uri |
        # additional.fields", with "x-cs-url | target.url".
        # The conditions on the URL fields are changed first (`web.py`), because target.url holds the whole URL.
        "proxy": {
            **dict.fromkeys(
                (
                    "c-uri",
                    "cs-uri",
                    "c-uri-extension",
                    "c-uri-query",
                    "cs-uri-query",
                    "c-uri-stem",
                    "cs-uri-stem",
                ),
                "target.url",
            ),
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
        # The pages, read as for `dns`:
        #   iis: "cs-uri-stem | target.url", "cs-uri-query | target.url", which the page's list of changed mappings
        #   explains as "Concatenated with cs-uri-stem and mapped to target.url .", "cs-method | network.http.method",
        #   "sc-status | network.http.response_code", "cs ( User-Agent ) | network.http.user_agent ,
        #   network.http.parsed_user_agent", "cs ( Referer ) | network.http.referral_url", "cs-username (user part) |
        #   principal.user.userid", "s-ip | target.ip , target.asset.ip" and "s-port | target.port". The client's
        #   address is an exception: "c-ip | observer.ip , intermediary.ip" and "xff_ip | principal.ip ,
        #   principal.asset.ip". The change log puts it in principal.ip when there is no X-Forwarded-For address: "If
        #   principal_xff_ips is not present, then mapped principal_or_intermediary_ip to principal.ip" (2024-02-18),
        #   and in intermediary.ip when there is one.
        #   apache: "method | network.http.method", "status | network.http.response_code", "useragent |
        #   network.http.user_agent", "referer | network.http.referral_url" and "user | principal.user.userid"
        #   cloudflare: "ClientRequestURI | read_only_udm.target.url | The value is taken from the ClientRequestURI
        #   field. If the ClientRequestHost field is not empty, the value is concatenated with the ClientRequestHost
        #   field."
        #   The server and the site (#236): iis: "s-computername | target.hostname , target.asset.hostname" and
        #   "s-sitename | target.application". The page's list of changed mappings has the second as the current one:
        #   "s-sitename | target.resource.name , additional.fields | target.application".
        "webserver": {
            **dict.fromkeys(("cs-uri", "cs-uri-query", "cs-uri-stem"), "target.url"),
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
        # For a rule with `category: network` and `service: connection` (`network_connections`) or `service: dns`
        # (`network_dns`) whose log source isn't in `PRODUCT_SOURCES`, with the fields of Sigma's taxonomy (#236;
        # `add_network_category_group`). The rows, read 2026-12-29, are from the pages under
        # https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/ (each last updated 2026-12-21).
        #   Addresses and ports: as for `netflow` below, and bro-json's as at `_ZEEK_CONNECTION` above.
        #   Bytes: bro-json: "orig_bytes | conn.log | network.sent_bytes" and "resp_bytes | conn.log |
        #   network.received_bytes". Flow logs are at `netflow` below.
        #   Packets: corelight: "orig_pkts (integer - count) | network.sent_packets" and "resp_pkts (integer - count) |
        #   network.received_packets", pan-firewall: "Packets Sent (pkts_sent) [...] network.sent_packets" and "Packets
        #   Received (pkts_received) [...] network.received_packets". bro-json is an exception: "orig_pkts | conn.log |
        #   additional.fields.key/value".
        #   Protocols: bro-json: "proto | conn.log | network.ip_protocol", and for `service`: "In case of exact match,
        #   service is mapped to network.application_protocol", netflow-otel: "network.transport | network.ip_protocol |
        #   Transport protocol (tcp, udp)". `network.py` changes the names of two protocols.
        # `network.community_id` is a UDM field already.
        "network_connections": {
            **_FLOW_ADDRESSES,
            **_FLOW_BYTES,
            "source.packets": "network.sent_packets",
            "destination.packets": "network.received_packets",
            "network.transport": "network.ip_protocol",
            "network.protocol": "network.application_protocol",
        },
        # The pages, read as for `network_connections`:
        #   bro-json: "trans_id | dns.log | network.dns.id", "query | dns.log | network.dns.questions.name", "qtype |
        #   dns.log | network.dns.questions.type", "qclass | dns.log | network.dns.questions.class", "answers | dns.log
        #   | network.dns.answers.data" and "TTLs | dns.log | network.dns.answers.ttl"
        #   windows-dns: "XID | network.dns.id", and the parts of an answer in network.dns.answers.name, type, class,
        #   ttl and data. It sets network.dns.response_code to the number of the code.
        #   corelight: "rcode (integer - count) | network.dns.response_code"
        # `dns.header.flags` isn't here, because each flag it accepts has a UDM field of its own (`network.py`).
        "network_dns": {
            **_FLOW_ADDRESSES,
            "dns.id": "network.dns.id",
            "dns.question.name": "network.dns.questions.name",
            "dns.question.type": "network.dns.questions.type",
            "dns.question.class": "network.dns.questions.class",
            "dns.answers.name": "network.dns.answers.name",
            "dns.answers.type": "network.dns.answers.type",
            "dns.answers.class": "network.dns.answers.class",
            "dns.answers.data": "network.dns.answers.data",
            "dns.answers.ttl": "network.dns.answers.ttl",
            "dns.response.code": "network.dns.response_code",
        },
        # For a `service: netflow` rule whose log source isn't in `PRODUCT_SOURCES` (#232; `add_netflow_group`).
        # `destination.port` is the name SigmaHQ's rules-compliance/other/netflow_cleartext_protocols.yml uses. The
        # other three names follow the same pattern. The rows, under
        # https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/ (each last updated 2026-12-21, read
        # 2026-12-29):
        #   netflow-otel: "source.address | principal.ip", "source.port | principal.port",
        #   "destination.address | target.ip" and "destination.port | target.port"
        #   azure-nsg-flow: "sourceIP (column 2 of CSV)" goes to "udm.principal.ip", "sourcePort (column 4 of CSV)" to
        #   "udm.principal.port", "destinationIP (column 3 of CSV)" to "udm.target.ip" and "destinationPort (column 5 of
        #   CSV)" to "udm.target.port"
        #   aws-vpc-flow and gcp-vpc-flow use the same four UDM fields.
        # The bytes (#235) have the names of Sigma's taxonomy for `category: network`. Not every parser counts them from
        # the source's side: azure-nsg-flow fills network.sent_bytes for an inbound flow with
        # "bytesSentFromDestinationToSourceV2 (column 13)" and network.received_bytes with
        # "bytesSentSourceToDestinationV2 (column 11)", and for an outbound flow the other way round. aws-vpc-flow has
        # one number for a record, in network.received_bytes for "ingress" and in network.sent_bytes for "egress". The
        # others give no received bytes: netflow-otel: "flow.io.bytes | network.sent_bytes | Total bytes transferred",
        # gcp-vpc-flow: "jsonPayload.bytes_sent | network.sent_bytes".
        "netflow": {**_FLOW_ADDRESSES, **_FLOW_BYTES},
        "file": {
            # The file of a file event is `target.file` (#109): Google's WINDOWS_SYSMON page
            # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) maps
            # TargetFilename to `target.file.full_path`, and the Cortex XDR page
            # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/pan-cortex-xdr-events) maps
            # `action_file_path` there.
            "TargetFilename": "target.file.full_path",
            # The program that touched the file is in `principal` (#109): the WINDOWS_SYSMON page maps Image to
            # `principal.process.file.full_path` for its file events (2, 11, 15, 23 and 26), and the Cortex XDR page
            # maps `os_actor_process_image_path` there. The WINDOWS_SYSMON page puts Image in `target` for the pipe
            # events (17 and 18), which have these mappings too.
            "Image": "principal.process.file.full_path",
            "CommandLine": "principal.process.command_line",  # See `CommandLine` in the `network` group.
            "ObjectName": "target.file.full_path",
            "OldName": "target.file.names",
            "NewName": "target.file.names",
            # The CrowdStrike page (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cs-edr) maps
            # the OriginalFilename of its file events, such as PeFileWritten, to `target.file.exif_info.original_file`.
            "OriginalFileName": "target.file.exif_info.original_file",
        },
        # For an image load rule, in front of `process` (#109; `add_image_load_group`). The program is the one that
        # loads, and the file is the one loaded. Google's WINDOWS_SYSMON page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) maps Image to
        # `principal.process.file.full_path` for event 7. The CrowdStrike page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cs-edr) maps the OriginalFilename of
        # its DriverLoad event to `target.file.exif_info.original_file`.
        "image_load": {
            "CommandLine": "principal.process.command_line",  # See `CommandLine` in the `network` group.
            "Image": "principal.process.file.full_path",
            "OriginalFileName": "target.file.exif_info.original_file",
        },
        "authentication": {
            "TargetUserName": "target.user.userid",
            "SubjectUserName": "principal.user.user_display_name",
            "TargetOutboundUserName": "target.user.userid",
            "TargetUserSid": "target.user.windows_sid",
            "TargetServerName": "target.hostname",
            "WorkstationName": "principal.hostname",
            "IpAddress": "principal.ip",
            "IpPort": "principal.port",
            "LogonGuid": "principal.user.product_object_id",
        },
        "registry": {
            "TargetObject": "target.registry.registry_key",
            "Details": "target.registry.registry_value_data",
            "EventType": "metadata.event_type",
            "CommandLine": "principal.process.command_line",  # See `CommandLine` in the `network` group.
            "Image": "principal.process.file.full_path",
            "ProcessId": "principal.process.pid",
            "User": "principal.user.userid",
            "ObjectName": "target.registry.registry_key",
            "ObjectValueName": "target.registry.registry_value_name",
            "NewName": "target.registry.registry_key",
        },
        # For a registry rename rule, in front of `registry` (#68, #69; `add_registry_rename_group`). There
        # `TargetObject` is the old name and `NewName` the new one, which Google's WINDOWS_SYSMON parser page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) stores in different
        # fields:
        #   "If the EventID log field value is equal to 14 then, TargetObject log field is mapped to the
        #   src.registry.registry_key UDM field."
        #   "If the EventID log field value contain one of the following values: 12 13 then, TargetObject log field is
        #   mapped to the target.registry.registry_key UDM field."
        #   "If the EventID log field value is equal to 14 then, NewName log field is mapped to the
        #   target.registry.registry_key UDM field."
        "registry_rename": {
            "TargetObject": "src.registry.registry_key",
        },
        # For a rule with `product: github`, in front of all other groups (#127; `add_product_group`). The names are
        # those of GitHub's audit log. Each comment quotes the row of the "UDM mapping table" on Google's GitHub page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/github, last updated 2026-12-21, read
        # 2026-12-28) as "Log Field | UDM Mapping | Logic". The page has a second row for four of the names:
        #   "action | security_result.summary | For syslog logs.", which this doesn't follow, because GitHub streams its
        #   audit log as JSON;
        #   "actor | principal.resource.attribute.labels | Mapped from changelog";
        #   "user | target.user.user_display_name | Mapped from changelog";
        #   "user_agent | network.http.parsed_user_agent | The value is parsed."
        # `user` is also the name of a grouped field, so in a GitHub rule it is GitHub's field. This also happens when a
        # GitHub rule is converted a second time, itself or saved with `to_dict()`: the first conversion turns `User`,
        # `AccountName` and `grouped.user` into the grouped field `user`, and the second maps that to
        # `target.user.userid`.
        # Not mapped: the fields the page puts in `additional.fields` or in labels without saying which key they get,
        # such as `business`, and `user_id`, which the page stores in `target.user.userid` as it does `user`.
        "github": {
            "action": "metadata.product_event_type",  # action | metadata.product_event_type | For JSON logs.
            "actor": "principal.user.userid",  # actor | principal.user.userid |
            "actor_ip": "principal.ip",  # actor_ip | principal.ip |
            # actor_location.country_code | principal.location.country_or_region |
            "actor_location.country_code": "principal.location.country_or_region",
            "user": "target.user.userid",  # user | target.user.userid |
            "org": "target.administrative_domain",  # org | target.administrative_domain |
            "repo": "target.resource.name",  # repo | target.resource.name |
            "user_agent": "network.http.user_agent",  # user_agent | network.http.user_agent |
            "oauth_application": "principal.application",  # oauth_application | principal.application |
            "hashed_token": "network.session_id",  # hashed_token | network.session_id |
        },
        # For a rule with `product: onelogin` and `service: onelogin.events` (#132). The comment quotes the row of the
        # "UDM mapping table" on Google's OneLogin page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/onelogin-sso, last updated 2026-12-21,
        # read 2026-12-28) as "Log Field | UDM Mapping | Logic". Rules write the ID as a number, and the field holds
        # text.
        "onelogin": {
            # event_type_id | metadata.product_event_type | Directly mapped, converted to string
            "event_type_id": "metadata.product_event_type",
        },
        # For a rule with `product: cisco` and `service: duo`, Duo's authentication logs (#132). Each comment quotes the
        # row of the "UDM mapping table" on Google's Duo page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/duo-auth, last updated 2026-12-21,
        # read 2026-12-28) as "Log Field | UDM Mapping | Logic".
        "cisco_duo": {
            # event_type | metadata.product_event_type AND metadata.event_type | The value is mapped to
            # metadata.product_event_type. [...]
            "event_type": "metadata.product_event_type",
            # reason | security_result.summary | If present, the value is mapped to the UDM.
            "reason": "security_result.summary",
        },
        # For a rule with `product: fortigate` and `service: event` (#130). Each comment quotes the row of the "Field
        # mapping reference: Fortinet_Firewall - Common Fields" table on Google's Fortinet page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/fortinet-firewall, last updated
        # 2026-12-21, read 2026-12-28) as "Log field | UDM mapping | Logic".
        "fortigate": {
            # action | security_result.action_details | [...] If the action log field value is not empty then, action
            # log field is mapped to the security_result.action_details UDM field. [...]
            "action": "security_result.action_details",
            "cfgpath": 'additional.fields["cfgpath"]',  # cfgpath | additional.fields[cfgpath] |
        },
        # For a rule with `product: okta` and `service: okta` (#123). Each comment quotes the row of the "UDM mapping
        # table" on Google's Okta page (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/okta,
        # last updated 2026-12-29, read 2026-12-29) as "Log Field | UDM Mapping | Logic", or of its change log
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/okta-changelog). Three mappings, which the
        # page gives differently or without the field or key, are checked on real events.
        "okta": {
            "eventType": "metadata.product_event_type",  # eventType | metadata.product_event_type |
            "displayMessage": "security_result.summary",  # displayMessage | security_result.summary |
            # Checked on real events. The page has "outcome.result detail.outcome.result | security_result.action |".
            "outcome.result": "security_result.action_details",
            # outcome.reason detail.outcome.reason | security_result.category_details |
            "outcome.reason": "security_result.category_details",
            # The key is checked on real events. The page has "legacyEventType | security_result.detection_fields |
            # Mapped from changelog".
            "legacyEventType": 'security_result.detection_fields["legacyEventType"]',
            # msg.actor.alternateId | See the remark. | If parsing fails, this is mapped to principal.user.userid or
            # else maps the username to principal.user.userid or username@domain to principal.user.email_addresses.
            "actor.alternateId": "principal.user.email_addresses",
            # Checked on real events. The change log of 2022-03-22 says "debugContext.debugData.behaviors mapped to
            # security_result.description."
            "debugContext.debugData.behaviors": "security_result.description",
            # debugContext.debugData.requestUri | target.url |
            "debugContext.debugData.requestUri": "target.url",
            # The "UDM mapping delta" row "securityContext.isProxy | additional.fields | network.is_proxy", as "Log
            # field | Old mapping | Current mapping". Other rows of the page put it in
            # security_result.detection_fields.
            "securityContext.isProxy": "network.is_proxy",
        },
        # For a rule with `product: azure` and `service: auditlogs`, Microsoft Entra ID's audit logs (#121). Each
        # comment quotes the row of the "UDM mapping table" on Google's page
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad-audit, last updated
        # 2026-12-29, read 2026-12-29) as "Log Field | UDM Mapping | Logic", or of its change log
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/azure-ad-audit-changelog).
        "entra_audit": {
            # Most of SigmaHQ's rules write an activity's name, such as "Add member to role", in this field. The page
            # stores the name in metadata.product_event_type (the rows below). The page has "record_properties_message |
            # metadata.description | Mapped when record_properties_message != ``": that is the log's
            # record.properties.message, which its change log of 2025-10-08 also puts there.
            "properties.message": "metadata.product_event_type",
            "operationName": "metadata.product_event_type",  # operationName | metadata.product_event_type |
            "OperationName": "metadata.product_event_type",  # OperationName | metadata.product_event_type |
            # activityDisplayName | metadata.product_event_type | Directly mapped. The page also has
            # "ActivityDisplayName | metadata.description | Directly mapped", with the other capital letter.
            "ActivityDisplayName": "metadata.product_event_type",
            # Both checked on real events. The page has "Category | security_result.category_details | Mapped:
            # (?i)Device → Category". For category with a small c, the change log of 2022-09-16 says "Mapped category
            # and properties.category to security_result.category_details."
            "Category": "security_result.category_details",
            "category": "security_result.category_details",
            # Checked on real events. The change log of 2024-05-20 names the key: "Changed key name of loggedByService
            # field to loggedByService from log_Service."
            "LoggedByService": 'additional.fields["loggedByService"]',
            # Most of SigmaHQ's rules write the activity's result, such as "Success", in these two. result |
            # security_result.summary | Directly mapped. The page also has "Result | security_result.description |
            # Directly mapped", with the capital letter. azure_tap_added writes a text in Status that reads as the
            # result's reason, which the page puts elsewhere: "resultReason | security_result.description".
            "Status": "security_result.summary",
            # The change log of 2026-01-29: "Newly mapped properties.result raw log field with
            # event.idm.read_only_udm.security_result.summary UDM field."
            "properties.result": "security_result.summary",
        },
        # For a rule with `product: azure` and `service: signinlogs`, Microsoft Entra ID's sign-in logs (#122). Google
        # has two parsers for them, AZURE_AD and AZURE_AD_SIGNIN, so only fields that both store alike are here. They
        # haven't been checked on real events. Each comment quotes the rows of the two pages
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad, last updated 2026-12-29,
        # and https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad-signin, last updated
        # 2026-12-21, both read 2026-12-29) as "Log Field | UDM Mapping | Logic".
        "entra_signin": {
            # AZURE_AD: "userAgent | network.http.user_agent | Directly mapped". AZURE_AD_SIGNIN: "UserAgent |
            # network.http.user_agent | Directly mapped", and its change log of 2026-09-02 adds userAgent.
            "userAgent": "network.http.user_agent",
            # AZURE_AD: "record_ClientAppUsed | principal.application | Directly mapped". AZURE_AD_SIGNIN:
            # "clientAppUsed | event.idm.read_only_udm.principal.application | Mapped from changelog".
            "ClientApp": "principal.application",
        },
        # For a rule with `product: zeek` and one of these services (#129). The rows, from the "Network protocols" and
        # "Files" tables of Google's page for BRO_JSON
        # (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/bro-json, last updated 2026-12-21,
        # read 2026-12-29), are quoted as "field | log | UDM field". Where the page says only
        # "additional.fields.key/value", the key is Zeek's name for the field, checked on real events.
        "zeek_conn": {
            **_ZEEK_CONNECTION,
            "orig_bytes": "network.sent_bytes",  # orig_bytes | conn.log | network.sent_bytes
            "resp_bytes": "network.received_bytes",  # resp_bytes | conn.log | network.received_bytes
        },
        "zeek_dce_rpc": {
            **_ZEEK_CONNECTION,
            "endpoint": 'additional.fields["endpoint"]',  # endpoint | dce_rpc.log | additional.fields.key/value
            "operation": 'additional.fields["operation"]',  # operation | dce_rpc.log | additional.fields.key/value
        },
        # Not mapped: "Z | dns.log | additional.fields.key/value".
        "zeek_dns": {
            **_ZEEK_CONNECTION,
            # query | dns.log | network.dns.questions.name ; If the length of the query log field exceeds 255
            # characters, it is mapped to additional.fields[original_query] and truncated to 255 characters before
            # mapping to network.dns.questions.name.
            "query": "network.dns.questions.name",
            "answers": "network.dns.answers.data",  # answers | dns.log | network.dns.answers.data
            # qtype_name | dns.log | additional.fields.key/value. The number of the type is another field of the log:
            # "qtype | dns.log | network.dns.questions.type".
            "qtype_name": 'additional.fields["qtype_name"]',
            "rejected": 'additional.fields["rejected"]',  # rejected | dns.log | additional.fields.key/value
        },
        # Not mapped: "client_header_names | http.log | additional.fields.key/value" and "request_body_len | http.log |
        # additional.fields.key/value".
        "zeek_http": {
            **_ZEEK_CONNECTION,
            "method": "network.http.method",  # method | http.log | network.http.method
            # host | http.log | target.hostname ; If the length of the host log field exceeds 255 characters, it is
            # mapped to additional.fields[original_host] and truncated to 255 characters before mapping to
            # target.hostname.
            "host": "target.hostname",
            # uri | http.log | If the URI log field value is not equal to host log field, then the target.url is set to
            # "%{host}%{uri}" otherwise target.url is set to "%{uri}". So a condition on it is changed first (`web.py`).
            "uri": "target.url",
            "user_agent": "network.http.user_agent",  # user_agent | http.log | network.http.user_agent
            "status_code": "network.http.response_code",  # status_code | http.log | network.http.response_code
            # resp_mime_types | http.log | additional.fields.key/value
            "resp_mime_types": 'additional.fields["resp_mime_types"]',
            # Sigma's names for proxy logs, which a SigmaHQ rule for Zeek uses for `uri` and `user_agent`.
            "c-uri": "target.url",
            "c-useragent": "network.http.user_agent",
        },
        "zeek_kerberos": {
            **_ZEEK_CONNECTION,
            # request_type | kerberos.log | additional.fields.key/value
            "request_type": 'additional.fields["request_type"]',
            "service": 'additional.fields["service"]',  # service | kerberos.log | additional.fields.key/value
            "cipher": "network.tls.cipher",  # cipher | kerberos.log | network.tls.cipher
        },
        "zeek_rdp": {**_ZEEK_CONNECTION},
        "zeek_smb_files": {
            **_ZEEK_CONNECTION,
            "path": "target.file.full_path",  # path | smb_files.log | target.file.full_path
            "name": 'additional.fields["name"]',  # name | smb_files.log | additional.fields.key/value
        },
        "zeek_x509": {
            # certificate.serial | x509.log | network.tls.server.certificate.serial
            "certificate.serial": "network.tls.server.certificate.serial",
        },
    }


enum_mappings = {
    "network.direction": {  # From Initiated sysmon field
        "Inbound": "INBOUND",
        "Outbound": "OUTBOUND",
        "Broadcast": "BROADCAST",
        "true": "OUTBOUND",
        "false": "INBOUND",
    }
}


# The values of Sysmon's `EventType` field on registry events, and the UDM `metadata.event_type` each one becomes.
# `ConvertSysmonRegistryEventTypeTransformation` (`transformations.py`) uses it, and only for rules whose field
# mappings include the `registry` group, because that group maps `EventType` to `metadata.event_type` (#49). The keys
# are in lower case: Sigma compares strings without regard to case.
#
# Google's WINDOWS_SYSMON parser page, "Field mapping reference: Event Identifier to Event Type"
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon, read 2026-12-01), row 12:
# "If the Message log field value matches the regular expression pattern CreateKey|CreateValue then, the
# metadata.event_type UDM field is set to REGISTRY_CREATION. Else if the Message log field value matches the regular
# expression pattern DeleteKey|DeleteValue then, the target.resource.name UDM field is set to REGISTRY_DELETION.
# Else, the target.resource.name UDM field is set to REGISTRY_MODIFICATION." (The last two sentences name
# `target.resource.name`; this reads all three as `metadata.event_type`, like the registry categories in
# `event_types.py`.) Rows 13 and 14 are "REGISTRY_MODIFICATION". That page names only the four Create and Delete
# words.
#
# UNVERIFIED: `setvalue` and `renamekey`. No source names them. Google's page gives "Else" (anything that is not one
# of the four words) for REGISTRY_MODIFICATION, and event IDs 13 and 14, which Microsoft's Sysmon page
# (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) calls "RegistryEvent (Value Set)" and
# "RegistryEvent (Key and Value Rename)", for the same type. Microsoft's page doesn't give the `EventType` words.
# The only evidence relied on for them is SigmaHQ's rules, which use these spellings.
sysmon_registry_event_types = {
    "createkey": "REGISTRY_CREATION",
    "createvalue": "REGISTRY_CREATION",
    "deletekey": "REGISTRY_DELETION",
    "deletevalue": "REGISTRY_DELETION",
    "setvalue": "REGISTRY_MODIFICATION",
    "renamekey": "REGISTRY_MODIFICATION",
}


# The integrity levels a rule may write on an `integrity_level_rid` field, and the number (the RID, the last part of
# the level's SID) each one stands for. `ConvertIntegrityLevelTransformation` (`transformations.py`) uses it. The
# keys are in lower case: Sigma compares strings without regard to case. UDM stores the number, not the name (#92).
#
# The six names are the ones in Google's WINDOWS_SYSMON parser page, "Field mapping reference: WINDOWS_SYSMON"
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon, read 2026-12-06), for the
# `target.process.integrity_level_rid` and `principal.process.integrity_level_rid` fields: "and if the IntegrityLevel
# log field value matches the regular expression pattern (?i)(Untrusted) then, the
# target.process.integrity_level_rid UDM field is set to 0. Else, if IntegrityLevel log field value matches the regular
# expression pattern (?i)(Low) then, the target.process.integrity_level_rid UDM field is set to 4096. Else, if
# IntegrityLevel log field value matches the regular expression pattern (?i)(Medium) then, the
# target.process.integrity_level_rid UDM field is set to 8192. Else, if IntegrityLevel log field value matches the
# regular expression pattern (?i)(High) then, the target.process.integrity_level_rid UDM field is set to 12288. Else,
# if IntegrityLevel log field value matches the regular expression pattern (?i)(System) then, the
# target.process.integrity_level_rid UDM field is set to 16384. Else, if IntegrityLevel log field value matches the
# regular expression pattern (?i)(Protected) then, the target.process.integrity_level_rid UDM field is set to 20480."
#
# The seven SIDs are the ones in Microsoft's event 4688 page
# (https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688,
# read 2026-12-06): "Mandatory Label [Version 2] [Type = SID]: SID of integrity label which was assigned to the new
# process. Can have one of the following values:", a table of S-1-16-0 (SECURITY_MANDATORY_UNTRUSTED_RID, "Untrusted."),
# S-1-16-4096 (SECURITY_MANDATORY_LOW_RID, "Low integrity."), S-1-16-8192 (SECURITY_MANDATORY_MEDIUM_RID, "Medium
# integrity."), S-1-16-8448 (SECURITY_MANDATORY_MEDIUM_PLUS_RID), S-1-16-12288, S-1-16-16384 and S-1-16-20480. Its RID
# values are in Microsoft's Well-known SIDs page
# (https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids, read 2026-12-06): "The following RIDs are
# used to specify mandatory integrity level." SECURITY_MANDATORY_UNTRUSTED_RID is 0x00000000 ("Untrusted."), _LOW_RID
# 0x00001000 ("Low integrity."), _MEDIUM_RID 0x00002000 ("Medium integrity."), _MEDIUM_PLUS_RID
# "SECURITY_MANDATORY_MEDIUM_RID + 0x100" ("Medium high integrity."), _HIGH_RID 0X00003000 ("High integrity."),
# _SYSTEM_RID 0x00004000 ("System integrity.") and _PROTECTED_PROCESS_RID 0x00005000 ("Protected process."). The number
# after `S-1-16-` is that value in decimal.
#
# UNVERIFIED: S-1-16-8448 (Medium plus, our label for what Microsoft calls "Medium high integrity.") is in Microsoft's
# tables but not in Google's, so UDM may never hold 8448. A rule that asks for it gets a query that matches nothing,
# which is harmless. Google's patterns could also match a longer word that contains a name; only the six words above are
# accepted here (#55).
integrity_level_rids: Mapping[str, int] = MappingProxyType(
    {
        "untrusted": 0,
        "low": 4096,
        "medium": 8192,
        "high": 12288,
        "system": 16384,
        "protected": 20480,
        "s-1-16-0": 0,
        "s-1-16-4096": 4096,
        "s-1-16-8192": 8192,
        "s-1-16-8448": 8448,
        "s-1-16-12288": 12288,
        "s-1-16-16384": 16384,
        "s-1-16-20480": 20480,
    }
)


def _load_dns_record_types() -> Mapping[str, int]:
    """Read `dns_record_types.json` into record type name (lower case) -> number."""
    data = json.loads(
        resources.files("sigma.pipelines.secops").joinpath("dns_record_types.json").read_text(encoding="utf-8")
    )
    return MappingProxyType({name.lower(): number for name, number in data["types"].items()})


# The DNS record type names a rule may write on `network.dns.questions.type` and `network.dns.answers.type`, and the
# number each one stands for.
# `ConvertDnsRecordTypeTransformation` (`transformations.py`) uses it. The pairs are IANA's "Resource Record (RR)
# TYPEs" registry, written to `dns_record_types.json` by `utils/get_dns_record_types.py`, which says what it leaves
# out. Google's Windows DNS parser page
# (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-dns, last updated 2026-12-21) sets
# `network.dns.question.type` (its spelling) from the record type name, with IANA's numbers.
#
# UNVERIFIED: that Google's parsers for other DNS logs store the same numbers. The source above covers the Windows DNS
# parser only (#55).
dns_record_types: Mapping[str, int] = _load_dns_record_types()

# The names of DNS classes, in lower case, with their numbers (#236), for `ConvertDnsClassTransformation`: the assigned
# ones in IANA's "DNS CLASSes" registry (https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml, updated
# 2026-12-07, read 2026-12-29), which writes them as "Internet (IN)", "Chaos (CH)", "Hesiod (HS)", "QCLASS NONE" and
# "QCLASS * (ANY)". Google's page for the Windows DNS parser sets the number from the first three names.
dns_classes: Mapping[str, int] = MappingProxyType({"in": 1, "ch": 3, "hs": 4, "none": 254, "any": 255})

# The names of DNS response codes, in lower case, with their numbers (#236), for `ConvertDnsResponseCodeTransformation`:
# the assigned ones in the "DNS RCODEs" registry on the same page. Google's pages for the Windows DNS and Google Cloud
# DNS parsers set network.dns.response_code to the same numbers.
dns_response_codes: Mapping[str, int] = MappingProxyType(
    {
        "noerror": 0,
        "formerr": 1,
        "servfail": 2,
        "nxdomain": 3,
        "notimp": 4,
        "refused": 5,
        "yxdomain": 6,
        "yxrrset": 7,
        "nxrrset": 8,
        "notauth": 9,
        "notzone": 10,
        "dsotypeni": 11,
        "badvers": 16,
        "badsig": 16,
        "badkey": 17,
        "badtime": 18,
        "badmode": 19,
        "badname": 20,
        "badalg": 21,
        "badtrunc": 22,
        "badcookie": 23,
    }
)
