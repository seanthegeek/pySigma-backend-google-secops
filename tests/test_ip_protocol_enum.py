"""Regression tests for #77: `network.ip_protocol` values are written as the UDM enum's upper-case names.

The tests compare whole outputs or whole error messages, in both output formats.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaPlaceholderError, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.secops import udm_schema

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])


def _convert(detection: dict, condition: str, output_format: str) -> list[str]:
    rule = {
        "title": "Test",
        "status": "test",
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": {**detection, "condition": condition},
    }
    return SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_dicts([rule]), output_format)


def _expected(output_format: str, query: str) -> str:
    if output_format == "default":
        return f'(metadata.event_type = "NETWORK_CONNECTION") AND ({query})'
    return (
        '\nrule sigma_test {\n  meta:\n    rule_name = "Test"\n\n  events:\n'
        '    ($event1.metadata.event_type = "NETWORK_CONNECTION")\n'
        f"    ({query.replace('network.', '$event1.network.')})\n\n"
        "  condition:\n    $event1\n}\n    "
    )


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", ["tcp", "Tcp", "TCP"])
def test_protocol_is_written_as_the_enum_name(value, condition, output_format):
    op = "=" if condition == "sel" else "!="
    assert _convert({"sel": {"Protocol": value}}, condition, output_format) == [
        _expected(output_format, f'network.ip_protocol {op} "TCP"')
    ]


@FORMATS
@pytest.mark.parametrize("name", udm_schema["Enums"]["network.ip_protocol"])
def test_every_enum_name_is_found_in_lower_case(name, output_format):
    assert _convert({"sel": {"Protocol": name.lower()}}, "sel", output_format) == [
        _expected(output_format, f'network.ip_protocol = "{name}"')
    ]


@FORMATS
def test_protocol_list_is_written_with_enum_names(output_format):
    assert _convert({"sel": {"Protocol": ["udp", "icmp"]}}, "sel", output_format) == [
        _expected(output_format, "network.ip_protocol = /UDP|ICMP/ nocase")
    ]


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
def test_unknown_protocol_is_rejected(condition, output_format):
    with pytest.raises(SigmaTransformationError) as error:
        _convert({"sel": {"Protocol": "tcpp"}}, condition, output_format)
    names = ", ".join(udm_schema["Enums"]["network.ip_protocol"])
    assert str(error.value) == (
        f"The network.ip_protocol value 'tcpp' is not a UDM IP protocol. Write one of {names}, in any case"
    )


@FORMATS
def test_unknown_protocol_in_list_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as error:
        _convert({"sel": {"Protocol": ["udp", "tcpp"]}}, "sel", output_format)
    names = ", ".join(udm_schema["Enums"]["network.ip_protocol"])
    assert str(error.value) == (
        f"The network.ip_protocol value 'tcpp' is not a UDM IP protocol. Write one of {names}, in any case"
    )


@FORMATS
def test_cased_protocol_must_match_exactly(output_format):
    assert _convert({"sel": {"Protocol|cased": "TCP"}}, "sel", output_format) == [
        _expected(output_format, 'network.ip_protocol = "TCP"')
    ]
    with pytest.raises(SigmaTransformationError) as error:
        _convert({"sel": {"Protocol|cased": "tcp"}}, "sel", output_format)
    names = ", ".join(udm_schema["Enums"]["network.ip_protocol"])
    assert str(error.value) == (
        f"The network.ip_protocol value 'tcp' is not a UDM IP protocol. Write one of {names}, exactly, "
        "because the value is case-sensitive"
    )


@FORMATS
def test_unresolved_placeholder_is_left_for_later_transformations(output_format):
    rule = {
        "title": "Test",
        "status": "test",
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": {"sel": {"Protocol|expand": "%proto%"}, "condition": "sel"},
    }
    backend = SecOpsBackend(secops_udm_pipeline())
    # The placeholder reaches the backend unresolved; the error comes from the backend, not from this transformation.
    with pytest.raises(SigmaPlaceholderError) as error:
        backend.convert(SigmaCollection.from_dicts([rule]), output_format)
    assert str(error.value) == "Attempt to convert unhandled placeholder 'proto' into query."


@FORMATS
def test_wildcard_protocol_is_left_as_written(output_format):
    assert _convert({"sel": {"Protocol": "tc*"}}, "sel", output_format) == [
        _expected(output_format, "network.ip_protocol = /^tc/ nocase")
    ]
