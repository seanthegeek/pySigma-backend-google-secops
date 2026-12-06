import json

import pytest

from sigma.pipelines.secops.field_types import UDMFieldType, strip_event_variable, udm_field_type
from sigma.pipelines.secops.validators import is_valid_udm_field


@pytest.fixture(scope="module")
def udm_schema():
    with open("sigma/pipelines/secops/udm_field_schema.json", encoding="utf-8") as f:
        return json.load(f)


def test_enum_field_has_its_names_in_schema_order(udm_schema):
    assert udm_field_type("network.ip_protocol", udm_schema) == UDMFieldType(
        "enum",
        "@enum:network.ip_protocol",
        (
            "UNKNOWN_IP_PROTOCOL",
            "EIGRP",
            "ESP",
            "ETHERIP",
            "GRE",
            "ICMP",
            "ICMP6",
            "IGMP",
            "IP6IN4",
            "PIM",
            "SCTP",
            "TCP",
            "UDP",
            "VRRP",
        ),
    )


def test_enum_names_come_from_the_schema_type_not_the_field_name(udm_schema):
    # Two fields called "severity" use two different enums, and security_result.severity uses the
    # enum named "product_severity", so the lookup follows the type text, not the field's name.
    result = udm_field_type("security_result.severity", udm_schema)
    assert result == UDMFieldType(
        "enum",
        "@enum:security_result.product_severity",
        ("UNKNOWN_SEVERITY", "INFORMATIONAL", "ERROR", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
    )
    other = udm_field_type("principal.asset.vulnerabilities.severity", udm_schema)
    assert other == UDMFieldType(
        "enum",
        "@enum:vulnerability.severity",
        ("UNKNOWN_SEVERITY", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
    )


def test_enum_inside_a_nested_message(udm_schema):
    assert udm_field_type("target.process.state", udm_schema) == UDMFieldType(
        "enum", "@enum:process.state", tuple(udm_schema["Enums"]["process.state"])
    )


def test_number_fields(udm_schema):
    assert udm_field_type("network.sent_bytes", udm_schema) == UDMFieldType("number", "uint64")
    assert udm_field_type("principal.port", udm_schema) == UDMFieldType("number", "int32")


def test_string_field(udm_schema):
    assert udm_field_type("principal.hostname", udm_schema) == UDMFieldType("string", "string")


def test_bool_field(udm_schema):
    assert udm_field_type("network.tls.established", udm_schema) == UDMFieldType("bool", "bool")


def test_message_fields(udm_schema):
    assert udm_field_type("network", udm_schema) == UDMFieldType("message", "message")
    assert udm_field_type("principal", udm_schema) == UDMFieldType("message", "message")
    # A "@name" type with an entry in Subtypes.
    assert udm_field_type("principal.process", udm_schema) == UDMFieldType("message", "@process")
    assert udm_field_type("network.http", udm_schema) == UDMFieldType("message", "@http")


def test_group_field(udm_schema):
    assert udm_field_type("ip", udm_schema) == UDMFieldType("group", "group")
    assert udm_field_type("hash", udm_schema) == UDMFieldType("group", "group")


def test_other_types(udm_schema):
    assert udm_field_type("metadata.event_timestamp", udm_schema) == UDMFieldType("other", "google.protobuf.timestamp")
    # A type the schema names but has no Subtypes entry for.
    assert udm_field_type("extensions.entity_risk", udm_schema) == UDMFieldType("other", "entity_risk")


def test_repeated_and_nested_paths(udm_schema):
    # A repeated field is written like a single one, and the noun names share one set of fields.
    assert udm_field_type("target.process.file.full_path", udm_schema) == UDMFieldType("string", "string")
    assert udm_field_type("about.process.file.full_path", udm_schema) == UDMFieldType("string", "string")
    assert udm_field_type("target.file.names", udm_schema) == UDMFieldType("string", "string")
    assert udm_field_type("security_result.about.file.sha256", udm_schema) == UDMFieldType("string", "string")


@pytest.mark.parametrize(
    "path",
    [
        "",
        "invalid.field.path",
        "principal.nosuchfield",
        "principal.hostname.extra",  # a string has no fields
        "network.ip_protocol.extra",  # an enum has no fields
        "network.sent_bytes.extra",
        "ip.extra",  # a grouped name has no fields
        "principal..hostname",
        "principal.",
        ".principal",
        "network.http.nosuchfield",
    ],
)
def test_unknown_fields_have_no_type(udm_schema, path):
    assert udm_field_type(path, udm_schema) is None


def test_event_variable_prefix_is_not_part_of_the_name(udm_schema):
    assert strip_event_variable("$event1.network.ip_protocol") == "network.ip_protocol"
    assert strip_event_variable("network.ip_protocol") == "network.ip_protocol"
    # Only the event variable is removed, and only at the start.
    assert strip_event_variable("$event2.network.ip_protocol") == "$event2.network.ip_protocol"
    assert strip_event_variable("principal.$event1.ip") == "principal.$event1.ip"
    assert strip_event_variable("$event1.$event1.ip") == "$event1.ip"
    # The lookup itself does not accept the prefix.
    assert udm_field_type("$event1.network.ip_protocol", udm_schema) is None
    assert udm_field_type(strip_event_variable("$event1.network.ip_protocol"), udm_schema) is not None


def _old_is_valid_udm_field(field_path, udm_schema):
    """The implementation before is_valid_udm_field called udm_field_type, kept as the reference."""
    parts = field_path.split(".")
    if not parts:
        return False
    current_level = None
    if len(parts) == 1 and parts[0] in udm_schema["GroupedFields"]:
        return True
    if parts[0] in udm_schema["Nouns"]:
        current_level = udm_schema["TopLevelFields"]["noun"]
        parts = parts[1:]
    elif parts[0] in udm_schema["TopLevelFields"]:
        current_level = udm_schema["TopLevelFields"][parts[0]]
        parts = parts[1:]
    else:
        return False
    for part in parts:
        if current_level is None or part not in current_level:
            return False
        field_type = current_level[part]
        if isinstance(field_type, dict):
            current_level = field_type
        elif isinstance(field_type, str):
            if field_type.startswith("@enum:"):
                current_level = None
            else:
                current_level = udm_schema["Subtypes"].get(field_type.removeprefix("@"))
        else:
            return False
    return True


def _schema_paths(udm_schema, max_depth=3):
    """Every field path in the schema down to max_depth parts, each also with a wrong part added."""
    paths = set(udm_schema["GroupedFields"]) | set(udm_schema["Nouns"]) | set(udm_schema["TopLevelFields"])
    frontier = [(p, udm_schema["TopLevelFields"]["noun"]) for p in udm_schema["Nouns"]] + [
        (p, udm_schema["TopLevelFields"][p]) for p in udm_schema["TopLevelFields"]
    ]
    for _ in range(max_depth - 1):
        nxt = []
        for path, level in frontier:
            for name, field_type in level.items():
                child = f"{path}.{name}"
                paths.add(child)
                if isinstance(field_type, dict):
                    nxt.append((child, field_type))
                elif isinstance(field_type, str) and not field_type.startswith("@enum:"):
                    sub = udm_schema["Subtypes"].get(field_type.removeprefix("@"))
                    if sub is not None:
                        nxt.append((child, sub))
        frontier = nxt
    return sorted(paths | {f"{p}.nosuchfield" for p in paths} | {f"{p}.{p}" for p in paths})


def test_is_valid_udm_field_agrees_with_the_old_walk(udm_schema):
    tricky = [
        "",
        ".",
        "..",
        "principal.",
        "principal..ip",
        "ip",
        "ip.ip",
        "hash",
        "noun",
        "noun.principal",
        "$event1.ip",
    ]
    paths = _schema_paths(udm_schema) + tricky
    assert len(paths) > 10000
    wrong = [p for p in paths if is_valid_udm_field(p, udm_schema) != _old_is_valid_udm_field(p, udm_schema)]
    assert wrong == []
    # Not all paths are valid, so the comparison covers both answers.
    valid = [p for p in paths if _old_is_valid_udm_field(p, udm_schema)]
    assert 0 < len(valid) < len(paths)


def test_every_enum_field_resolves_to_an_enum_in_the_schema(udm_schema):
    def enum_types(level):
        for field_type in level.values():
            if isinstance(field_type, dict):
                yield from enum_types(field_type)
            elif isinstance(field_type, str) and field_type.startswith("@enum:"):
                yield field_type

    used = set(enum_types(udm_schema["TopLevelFields"]))
    for level in udm_schema["Subtypes"].values():
        used |= set(enum_types(level))
    assert used
    assert {t.removeprefix("@enum:") for t in used} <= set(udm_schema["Enums"])
