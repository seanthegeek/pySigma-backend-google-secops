"""Every field that Sigma's taxonomy names for a log source is mapped, or refused with a reason of its own (#236).

The fields are written out here from version 2.1.0 of the taxonomy, sections "Fields" and "Network category" (read
2026-12-29):
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md
When a later version adds a field, add it here, and map it or give it a reason.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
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
