import json

import pytest

from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.pipelines.secops.validators import is_valid_udm_field


@pytest.fixture
def udm_schema():
    with open("sigma/pipelines/secops/udm_field_schema.json", encoding="utf-8") as f:
        return json.load(f)


def test_is_valid_udm_field(udm_schema):
    assert is_valid_udm_field("security_result.alert_state", udm_schema)
    assert is_valid_udm_field("metadata.event_type", udm_schema)
    assert is_valid_udm_field("target.process.file.names", udm_schema)
    assert is_valid_udm_field("target.process.file.full_path", udm_schema)
    assert is_valid_udm_field("network.application_protocol", udm_schema)
    assert is_valid_udm_field("target.asset.hostname", udm_schema)
    assert is_valid_udm_field("src.ip", udm_schema)
    assert is_valid_udm_field("principal.user.userid", udm_schema)
    assert not is_valid_udm_field("invalid.field.path", udm_schema)


def test_field_empty_string(udm_schema):
    assert not is_valid_udm_field("", udm_schema)


def test_is_valid_udm_field_edge_cases(udm_schema):
    assert not is_valid_udm_field("", udm_schema)
    assert not is_valid_udm_field(".", udm_schema)
    assert not is_valid_udm_field("invalid", udm_schema)
    assert not is_valid_udm_field("security_result.", udm_schema)


def test_is_valid_udm_field_no_schema(udm_schema):
    assert is_valid_udm_field("security_result.alert_state", udm_schema)
    assert not is_valid_udm_field("invalid.field.path", udm_schema)


def test_is_valid_udm_field_subtype(udm_schema):
    assert is_valid_udm_field("principal.ip", udm_schema)  # Assuming 'ip' is a subtype


def test_is_valid_udm_field_nested_subtype(udm_schema):
    assert is_valid_udm_field("principal.mac", udm_schema)  # Assuming 'mac' is a nested subtype


def test_is_valid_udm_field_noun(udm_schema):
    assert is_valid_udm_field("principal.hostname", udm_schema)  # 'principal' is a noun
    assert is_valid_udm_field("target.hostname", udm_schema)  # 'target' is a noun
    assert is_valid_udm_field("src.ip", udm_schema)  # 'src' is a noun


def test_is_valid_udm_field_enum(udm_schema):
    assert is_valid_udm_field("security_result.severity", udm_schema)  # Assuming 'severity' is an enum


def test_is_valid_udm_field_standard_types(udm_schema):
    assert is_valid_udm_field("metadata.product_name", udm_schema)  # Assuming 'name' is a string
    assert is_valid_udm_field("security_result.priority", udm_schema)  # Assuming 'priority' is an integer
    assert is_valid_udm_field("network.asn", udm_schema)  # Assuming 'initiated' is a boolean
    assert is_valid_udm_field("target.process.file.md5", udm_schema)  # Assuming 'hashes' is a list


def test_is_valid_udm_field_invalid_type(udm_schema):
    # Find a field that exists in the schema
    for top_level in udm_schema["TopLevelFields"]:
        if isinstance(udm_schema["TopLevelFields"][top_level], dict):
            for field in udm_schema["TopLevelFields"][top_level]:
                if isinstance(udm_schema["TopLevelFields"][top_level][field], str):
                    # Modify the schema temporarily to test an invalid field type
                    original_type = udm_schema["TopLevelFields"][top_level][field]
                    udm_schema["TopLevelFields"][top_level][field] = 123  # Invalid type
                    assert not is_valid_udm_field(f"{top_level}.{field}", udm_schema)
                    # Restore the original type
                    udm_schema["TopLevelFields"][top_level][field] = original_type
                    return  # Exit after testing one field

    pytest.fail("Could not find a suitable field to test invalid type")


def test_is_valid_udm_field_not_noun(udm_schema):
    assert not is_valid_udm_field("file.name", udm_schema)  # 'file' is not a noun


def test_is_valid_udm_field_complex_path(udm_schema):
    assert is_valid_udm_field("target.process.file.md5", udm_schema)
    assert is_valid_udm_field("principal.process.file.sha256", udm_schema)
    assert not is_valid_udm_field("target.process.nonexistent", udm_schema)


def test_network_packet_fields_exist(udm_schema):
    assert is_valid_udm_field("network.sent_packets", udm_schema)
    assert is_valid_udm_field("network.received_packets", udm_schema)


@pytest.mark.parametrize(
    "event_type", ["process", "network", "file", "image_load", "authentication", "registry", "registry_rename"]
)
def test_event_type_field_mappings_validity(event_type, udm_schema):
    mappings = get_field_mappings().get(event_type)

    for sigma_field, udm_field in mappings.items():
        assert is_valid_udm_field(udm_field, udm_schema), (
            f"Invalid UDM field '{udm_field}' for Sigma field '{sigma_field}' in event type '{event_type}'"
        )


def test_common_field_mappings_validity(udm_schema):
    mappings = get_field_mappings().get("common")
    for sigma_field, udm_field in mappings.items():
        assert is_valid_udm_field(udm_field, udm_schema), (
            f"Invalid UDM field '{udm_field}' for Sigma field '{sigma_field}' in event type 'common'"
        )


def test_field_validation_edge_cases(udm_schema):
    # Test nested fields
    assert is_valid_udm_field("target.process.file.full_path", udm_schema)
    assert not is_valid_udm_field("target.invalid.path", udm_schema)

    # Test field with dots in name
    assert not is_valid_udm_field("target.process.file..path", udm_schema)

    # Test non-existent top-level field
    assert not is_valid_udm_field("nonexistent.field", udm_schema)


INJECTION_FIELD = 'principal.hostname.x = "a" OR principal.hostname'


@pytest.mark.parametrize(
    "field",
    [
        # A string field ends the path; the old check stopped there and ignored the rest.
        "principal.hostname.anything",
        "target.process.command_line.x.y",
        # An enum field ends the path too.
        "metadata.event_type.x",
        # A field name that would add a condition to the query.
        INJECTION_FIELD,
        # These two were already rejected before the fix; they pin the same rule for
        # a number field (uint64) and for a type with no listed fields.
        "network.sent_bytes.x",
        "security_result.action.x",
    ],
)
def test_parts_after_a_leaf_field_are_rejected(field, udm_schema):
    assert not is_valid_udm_field(field, udm_schema)


@pytest.mark.parametrize(
    "field",
    [
        # parent_process is a process, which has its own parent_process.
        "principal.process.parent_process.parent_process.pid",
        # labels is a "label" type, whose fields are listed under Subtypes.
        "principal.labels.key",
        # managers is a "@user" type.
        "principal.user.managers.userid",
    ],
)
def test_deep_paths_through_message_types_stay_valid(field, udm_schema):
    assert is_valid_udm_field(field, udm_schema)


def test_fields_listed_inline_lead_to_the_next_level():
    # The bundled schema lists every message type's fields under "Subtypes", but the check
    # also accepts fields written inline, and a leaf inside them still ends the path.
    schema = {
        "Nouns": [],
        "GroupedFields": {},
        "Subtypes": {},
        "TopLevelFields": {"extensions": {"auth": {"type": "string"}}},
    }
    assert is_valid_udm_field("extensions.auth.type", schema)
    assert not is_valid_udm_field("extensions.auth.type.x", schema)
    assert not is_valid_udm_field("extensions.auth.missing", schema)
