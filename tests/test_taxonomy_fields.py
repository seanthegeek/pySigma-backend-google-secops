"""Every field that Sigma's taxonomy names for a log source is mapped, or refused with a reason of its own (#236).

The fields are written out here from version 2.1.0 of the taxonomy, sections "Fields" and "Network category" (read
2026-12-29):
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md
When a later version adds a field, add it here, and map it or give it a reason.

The fields of Sysmon's events are written out too, by event ID. Those of events 1 to 26 and 255 are from the manifest of
Sysmon's schema 4.90 in Microsoft's SysmonCommon repository (read 2026-12-29):
https://github.com/Sysinternals/SysmonCommon/blob/6678ccf265e13ea7b849f3ff479e1da5b42cb6e3/manifest.xml
Events 27 to 29 aren't in that manifest. Their fields are taken to be those of event 26, without IsExecutable in 27 and
29. The header fields that every Windows log has, such as Computer, are left out (#239).
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError

# The fields that are mapped, by log source. The value after a colon is one the field can have. Without one it is "a".
MAPPED: dict[str, str] = {
    "category: process_creation, product: windows": (
        "ProcessGuid ProcessId Image Description Product Company CommandLine User IntegrityLevel:System imphash md5 "
        "sha1 sha256 ParentProcessGuid ParentProcessId ParentImage ParentCommandLine"
    ),
    "category: proxy": (
        "c-uri c-uri-extension c-uri-query c-uri-stem:/a c-useragent cs-bytes:1 cs-host cs-method r-dns cs-referrer "
        "sc-bytes:1 sc-status:200 src_ip dst_ip"
    ),
    "category: firewall": "src_ip src_port:1 dst_ip dst_port:1",
    "category: webserver": (
        "c-ip cs-username s-sitename s-computername s-ip s-port:80 cs-method cs-uri-stem:/a cs-uri-query sc-status:200 "
        "cs-user-agent cs-referer"
    ),
    "category: network, service: connection": (
        "network.transport:tcp network.protocol:http source.ip source.port:1 destination.ip destination.port:1 "
        "source.packets:1 destination.packets:1 source.bytes:1 destination.bytes:1 network.community_id"
    ),
    "category: network, service: dns": (
        "source.ip source.port:1 destination.ip destination.port:1 network.community_id dns.id:1 dns.question.name "
        "dns.question.type:A dns.question.class:IN dns.answers.name dns.answers.type:A dns.answers.class:IN "
        "dns.answers.data dns.answers.ttl:60 dns.header.flags:AA dns.response.code:NXDOMAIN"
    ),
}
# The fields that are refused with a reason.
REFUSED: dict[str, str] = {
    "category: process_creation, product: windows": (
        "UtcTime FileVersion CurrentDirectory LogonGuid LogonId TerminalSessionId"
    ),
    "category: proxy": "cs-cookie cs-version",
    "category: firewall": "username",
    "category: webserver": "date time c-win32-status sc-bytes cs-bytes time-taken cs-version cs-host cs-cookie",
    "category: network, service: connection": "event.duration network.type network.state network.history",
}
# Not supported yet, so the error has no reason: antivirus rules (#131).
NOT_YET = {"product: antivirus": "Filename Signature Action", "category: antivirus": "Filename Signature Action"}


def _cases(table: dict[str, str]) -> list[tuple[str, str]]:
    return [(logsource, field) for logsource, fields in table.items() for field in fields.split()]


def _convert(logsource: str, field: str, value: str = "a") -> str:
    rule = f"title: t\nlogsource: {{{logsource}}}\ndetection:\n  sel: {{{field}: {value}}}\n  condition: sel\n"
    [query] = SecOpsBackend(secops_udm_pipeline(prepend_metadata=False)).convert(SigmaCollection.from_yaml(rule))
    return query


@pytest.mark.parametrize(("logsource", "field"), _cases(MAPPED))
def test_a_mapped_field(logsource: str, field: str) -> None:
    """It converts, which it doesn't without a mapping. The tests of each log source have the whole queries."""
    name, _, value = field.partition(":")
    assert _convert(logsource, name, value or "a")


def _plain_message(field: str) -> str:
    return f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


@pytest.mark.parametrize(("logsource", "field"), _cases(REFUSED))
def test_a_refused_field_has_a_reason(logsource: str, field: str) -> None:
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(logsource, field)
    assert error.value.message.startswith(f"{_plain_message(field)}: ")


@pytest.mark.parametrize(("logsource", "field"), _cases(NOT_YET))
def test_the_exceptions_are_still_needed(logsource: str, field: str) -> None:
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(logsource, field)
    assert error.value.message == _plain_message(field)


def test_how_many_fields_the_taxonomy_has() -> None:
    """The number of fields of each log source in the taxonomy, so that none is lost here by mistake."""
    counts = {
        logsource: len({*fields.split(), *REFUSED.get(logsource, "").split()}) for logsource, fields in MAPPED.items()
    }
    assert counts == {
        "category: process_creation, product: windows": 23,
        "category: proxy": 16,
        "category: firewall": 5,
        "category: webserver": 21,
        "category: network, service: connection": 15,
        "category: network, service: dns": 16,
    }


# --- Sysmon's events ------------------------------------------------------------------------------------------------

SYSMON_EVENTS: dict[int, str] = {
    1: (
        "RuleName UtcTime ProcessGuid ProcessId Image FileVersion Description Product Company "
        "OriginalFileName CommandLine CurrentDirectory User LogonGuid LogonId TerminalSessionId "
        "IntegrityLevel Hashes ParentProcessGuid ParentProcessId ParentImage ParentCommandLine ParentUser"
    ),
    2: ("RuleName UtcTime ProcessGuid ProcessId Image TargetFilename CreationUtcTime PreviousCreationUtcTime User"),
    3: (
        "RuleName UtcTime ProcessGuid ProcessId Image User Protocol Initiated SourceIsIpv6 SourceIp "
        "SourceHostname SourcePort SourcePortName DestinationIsIpv6 DestinationIp DestinationHostname "
        "DestinationPort DestinationPortName"
    ),
    4: "UtcTime State Version SchemaVersion",
    5: "RuleName UtcTime ProcessGuid ProcessId Image User",
    6: "RuleName UtcTime ImageLoaded Hashes Signed Signature SignatureStatus",
    7: (
        "RuleName UtcTime ProcessGuid ProcessId Image ImageLoaded FileVersion Description Product Company "
        "OriginalFileName Hashes Signed Signature SignatureStatus User"
    ),
    8: (
        "RuleName UtcTime SourceProcessGuid SourceProcessId SourceImage TargetProcessGuid TargetProcessId "
        "TargetImage NewThreadId StartAddress StartModule StartFunction SourceUser TargetUser"
    ),
    9: "RuleName UtcTime ProcessGuid ProcessId Image Device User",
    10: (
        "RuleName UtcTime SourceProcessGUID SourceProcessId SourceThreadId SourceImage TargetProcessGUID "
        "TargetProcessId TargetImage GrantedAccess CallTrace SourceUser TargetUser"
    ),
    11: "RuleName UtcTime ProcessGuid ProcessId Image TargetFilename CreationUtcTime User",
    12: "RuleName EventType UtcTime ProcessGuid ProcessId Image TargetObject User",
    13: "RuleName EventType UtcTime ProcessGuid ProcessId Image TargetObject Details User",
    14: "RuleName EventType UtcTime ProcessGuid ProcessId Image TargetObject NewName User",
    15: "RuleName UtcTime ProcessGuid ProcessId Image TargetFilename CreationUtcTime Hash Contents User",
    16: "UtcTime Configuration ConfigurationFileHash",
    17: "RuleName EventType UtcTime ProcessGuid ProcessId PipeName Image User",
    18: "RuleName EventType UtcTime ProcessGuid ProcessId PipeName Image User",
    19: "RuleName EventType UtcTime Operation User EventNamespace Name Query",
    20: "RuleName EventType UtcTime Operation User Name Type Destination",
    21: "RuleName EventType UtcTime Operation User Consumer Filter",
    22: "RuleName UtcTime ProcessGuid ProcessId QueryName QueryStatus QueryResults Image User",
    23: "RuleName UtcTime ProcessGuid ProcessId User Image TargetFilename Hashes IsExecutable Archived",
    24: "RuleName UtcTime ProcessGuid ProcessId Image Session ClientInfo Hashes Archived User",
    25: "RuleName UtcTime ProcessGuid ProcessId Image Type User",
    26: "RuleName UtcTime ProcessGuid ProcessId User Image TargetFilename Hashes IsExecutable",
    27: "RuleName UtcTime ProcessGuid ProcessId User Image TargetFilename Hashes",
    28: "RuleName UtcTime ProcessGuid ProcessId User Image TargetFilename Hashes IsExecutable",
    29: "RuleName UtcTime ProcessGuid ProcessId User Image TargetFilename Hashes",
    255: "UtcTime ID Description",
}
# The fields that are refused in a rule about that event, in secops_udm and secops_sysmon alike. Each has a reason.
SYSMON_REFUSED: dict[int, str] = {
    1: "UtcTime",
    2: "UtcTime",
    3: "UtcTime",
    4: "UtcTime",
    5: "UtcTime",
    6: "UtcTime",
    7: "UtcTime",
    8: "UtcTime",
    9: "UtcTime",
    10: "UtcTime SourceProcessId SourceThreadId GrantedAccess",
    11: "UtcTime",
    12: "UtcTime",
    13: "UtcTime",
    14: "UtcTime",
    15: "UtcTime Contents",
    16: "UtcTime Configuration",
    17: "UtcTime EventType",
    18: "UtcTime EventType",
    19: "UtcTime EventType",
    20: "UtcTime EventType",
    21: "UtcTime EventType",
    22: "UtcTime QueryStatus",
    23: "UtcTime",
    24: "UtcTime Session ClientInfo User",
    25: "UtcTime",
    26: "UtcTime",
    # Google's page covers events 1 to 26 and 255.
    27: "UtcTime ProcessGuid TargetFilename",
    28: "UtcTime ProcessGuid TargetFilename IsExecutable",
    29: "UtcTime ProcessGuid TargetFilename",
    255: "UtcTime",
}
# Values that the field's UDM type takes.
SYSMON_VALUES = {
    "ConfigurationFileHash": "MD5=aa",
    "EventType": "SetValue",
    "Hash": "MD5=aa",
    "Hashes": "MD5=aa",
    "IntegrityLevel": "High",
    "ProcessId": "1",
    "Protocol": "tcp",
    "SourcePort": "1",
    "DestinationPort": "1",
    "SourceIp": "10.0.0.1",
    "DestinationIp": "10.0.0.1",
}


@pytest.mark.parametrize(
    ("event", "field"), [(event, field) for event, fields in SYSMON_EVENTS.items() for field in fields.split()]
)
def test_a_sysmon_field(event: int, field: str) -> None:
    """In a rule about its event, the field is mapped, or refused with a reason."""
    value = SYSMON_VALUES.get(field, "a")
    rule = (
        "title: t\nlogsource: {product: windows, service: sysmon}\n"
        f"detection:\n  sel: {{EventID: {event}, {field}: {value}}}\n  condition: sel\n"
    )
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=False))
    if field in SYSMON_REFUSED[event].split():
        with pytest.raises((InvalidUDMFieldError, SigmaFeatureNotSupportedByBackendError)) as error:
            backend.convert(SigmaCollection.from_yaml(rule))
        if isinstance(error.value, InvalidUDMFieldError):
            assert error.value.message.startswith(f"{_plain_message(field)}: ")
        else:
            assert str(error.value).startswith(f"{field} can't be used in a condition: ")
    else:
        assert backend.convert(SigmaCollection.from_yaml(rule))


def test_how_many_sysmon_fields() -> None:
    """The number of fields of each event, so that none is lost here by mistake."""
    assert {event: len(fields.split()) for event, fields in SYSMON_EVENTS.items()} == {
        1: 23,
        2: 9,
        3: 18,
        4: 4,
        5: 6,
        6: 7,
        7: 16,
        8: 14,
        9: 7,
        10: 13,
        11: 8,
        12: 8,
        13: 9,
        14: 9,
        15: 10,
        16: 3,
        17: 8,
        18: 8,
        19: 8,
        20: 8,
        21: 7,
        22: 9,
        23: 10,
        24: 10,
        25: 7,
        26: 9,
        27: 8,
        28: 9,
        29: 8,
        255: 3,
    }
