import copy
import json
import struct
import sys
from decimal import Decimal

import pytest

from sigma.pipelines.secops.field_types import (
    _NUMBER_TYPES,
    FLOAT_MAXIMUMS,
    INTEGER_MAXIMUMS,
    UDMFieldType,
    is_repeated,
    strip_event_variable,
    udm_field_type,
    value_kind,
    value_type,
)
from sigma.pipelines.secops.hashes import IMPORT_HASH_FIELD
from sigma.pipelines.secops.mappings import get_field_mappings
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


def test_is_valid_udm_field_differs_from_the_old_walk_only_on_noun_names(udm_schema):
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
    # The one stated exception (#146): "noun" is the schema's internal name for the shared noun fields,
    # not a field SecOps has, so "noun" and "noun.*" were accepted by the old walk and are not now.
    wrong = [p for p in paths if is_valid_udm_field(p, udm_schema) != _old_is_valid_udm_field(p, udm_schema)]
    assert wrong
    assert all(p == "noun" or p.startswith("noun.") for p in wrong)
    assert all(_old_is_valid_udm_field(p, udm_schema) and not is_valid_udm_field(p, udm_schema) for p in wrong)
    assert {
        p for p in paths if (p == "noun" or p.startswith("noun.")) and _old_is_valid_udm_field(p, udm_schema)
    } == set(wrong)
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


def test_every_grouped_field_member_is_a_string(udm_schema):
    # The backend writes a grouped name with the writers for strings (#83, #84). If Google ever groups fields of
    # another type, value_kind stops giving "string" and this test names the group.
    for group, members in udm_schema["GroupedFields"].items():
        assert members
        assert {udm_field_type(member, udm_schema) for member in members} == {UDMFieldType("string", "string")}, group
        assert value_kind(group, udm_schema) == "string", group
        assert value_type(group, udm_schema) == UDMFieldType("string", "string"), group


def test_value_kind_of_fields_that_arent_groups(udm_schema):
    assert value_kind("target.port", udm_schema) == "number"
    assert value_kind("network.ip_protocol", udm_schema) == "enum"
    assert value_kind("principal.hostname", udm_schema) == "string"
    assert value_kind("network.tls.established", udm_schema) == "bool"
    assert value_kind("principal.process", udm_schema) == "message"
    assert value_kind("metadata.event_timestamp", udm_schema) == "other"
    assert value_kind("principal.nosuchfield", udm_schema) is None
    assert value_type("network.sent_bytes", udm_schema) == UDMFieldType("number", "uint64")


def test_group_takes_its_members_type_only_when_they_all_share_it(udm_schema):
    schema = copy.deepcopy(udm_schema)
    schema["GroupedFields"]["ports"] = ["principal.port", "target.port"]
    schema["GroupedFields"]["mixed"] = ["principal.port", "principal.hostname"]
    schema["GroupedFields"]["mixed_numbers"] = ["principal.port", "network.sent_bytes"]
    schema["GroupedFields"]["unknown_member"] = ["principal.port", "principal.nosuchfield"]
    assert value_type("ports", schema) == UDMFieldType("number", "int32")
    assert value_kind("ports", schema) == "number"
    # int32 and uint64 are both numbers, but hold different ranges, so the group has no one type.
    for group in ("mixed", "mixed_numbers", "unknown_member"):
        assert value_type(group, schema) == UDMFieldType("group", "group"), group
        assert value_kind(group, schema) == "group", group


def test_every_numeric_type_has_a_maximum():
    assert set(INTEGER_MAXIMUMS) | set(FLOAT_MAXIMUMS) == _NUMBER_TYPES
    assert not set(INTEGER_MAXIMUMS) & set(FLOAT_MAXIMUMS)


def test_numeric_maximums():
    assert INTEGER_MAXIMUMS == {
        "int32": 2147483647,
        "int64": 9223372036854775807,
        "uint32": 4294967295,
        "uint64": 18446744073709551615,
    }
    # The bit patterns of the largest finite single- and double-precision numbers, read exactly.
    assert FLOAT_MAXIMUMS["float"] == Decimal(struct.unpack(">f", bytes.fromhex("7f7fffff"))[0])
    assert FLOAT_MAXIMUMS["double"] == Decimal(struct.unpack(">d", bytes.fromhex("7fefffffffffffff"))[0])
    assert FLOAT_MAXIMUMS["double"] == Decimal(sys.float_info.max)
    assert FLOAT_MAXIMUMS["float"] == Decimal(340282346638528859811704183484516925440)


def test_noun_is_not_a_field_name(udm_schema):
    """#146: the schema's internal "noun" entry is not a field SecOps has."""
    assert udm_field_type("noun", udm_schema) is None
    assert udm_field_type("noun.hostname", udm_schema) is None
    assert udm_field_type("noun.process.pid", udm_schema) is None
    assert not is_valid_udm_field("noun.hostname", udm_schema)


def test_every_noun_still_has_the_shared_fields(udm_schema):
    for noun in udm_schema["Nouns"]:
        assert udm_field_type(noun, udm_schema) == UDMFieldType("message", "message")
        assert udm_field_type(f"{noun}.hostname", udm_schema) == udm_field_type("principal.hostname", udm_schema)
        assert is_valid_udm_field(f"{noun}.hostname", udm_schema)
    assert is_valid_udm_field("security_result.about.hostname", udm_schema)
    assert not is_valid_udm_field("security_result.about.nosuchfield", udm_schema)


# Repeated fields (#75): a name can stand for several values when the field, or any part of its name, is repeated.


@pytest.mark.parametrize(
    "field",
    [
        "target.ip",
        "principal.ip",
        "intermediary",
        "intermediary.ip",
        "intermediary.hostname",
        "about.user.userid",
        "network.dns.questions.name",
        "network.dns.answers.data",
        "target.file.names",
        "security_result.about.file.sha256",
        "grouped.ip",
        "network.email.to",
    ],
)
def test_is_repeated_for_a_field_that_can_hold_several_values(udm_schema, field):
    assert is_repeated(field, udm_schema) is True


@pytest.mark.parametrize(
    "field",
    [
        "principal",
        "principal.hostname",
        "target.process.file.full_path",
        "target.port",
        "metadata.event_type",
        "principal.process.file.md5",
        "network.dns_domain",
    ],
)
def test_is_repeated_is_false_for_a_field_with_one_value(udm_schema, field):
    assert udm_field_type(field, udm_schema) is not None
    assert is_repeated(field, udm_schema) is False


def test_is_repeated_is_false_for_a_grouped_alias_whose_members_are_asked_one_by_one(udm_schema):
    for alias in udm_schema["GroupedFields"]:
        assert is_repeated(alias, udm_schema) is False
    # The members of one alias differ, so no answer for the alias itself would do.
    assert is_repeated("principal.ip", udm_schema) is True
    assert is_repeated("principal.hostname", udm_schema) is False


@pytest.mark.parametrize(
    "field",
    ["", "noun.ip", "target.nothing", "target.ip.more", "about.nothing", "intermediary.ip.more", "$event1.target.ip"],
)
def test_is_repeated_is_false_for_a_name_the_schema_does_not_have(udm_schema, field):
    assert udm_field_type(field, udm_schema) is None
    assert is_repeated(field, udm_schema) is False


def test_is_repeated_is_false_for_a_schema_that_records_no_repeated_fields(udm_schema):
    older = {key: value for key, value in udm_schema.items() if not key.startswith("Repeated")}

    assert udm_field_type("about.ip", older) == udm_field_type("about.ip", udm_schema)
    assert is_repeated("about.ip", older) is False


def test_is_repeated_reads_fields_listed_inline_as_single_unless_above_them_is_repeated(udm_schema):
    schema = copy.deepcopy(udm_schema)
    schema["TopLevelFields"]["noun"]["inline"] = {"leaf": "string"}

    assert is_repeated("principal.inline.leaf", schema) is False
    assert is_repeated("about.inline.leaf", schema) is True


# Every UDM field a rule's field can become through the pipeline: the field mappings' targets (the grouped aliases
# among them are asked member by member), each grouped alias's members, the import hash field the hash step moves
# values to, and the event type the pipeline filters on. These are the repeated ones.
REPEATED_PIPELINE_FIELDS = [
    "about.administrative_domain",
    "about.asset.network_domain",
    "about.file.md5",
    "about.file.sha1",
    "about.file.sha256",
    "about.user.userid",
    "intermediary.hostname",
    "intermediary.ip",
    "intermediary.user.email_addresses",
    "network.dns.answers.class",
    "network.dns.answers.data",
    "network.dns.answers.name",
    "network.dns.answers.ttl",
    "network.dns.answers.type",
    "network.dns.questions.class",
    "network.dns.questions.name",
    "network.dns.questions.type",
    "network.email.to",
    "observer.ip",
    "principal.asset.ip",
    "principal.ip",
    "principal.user.email_addresses",
    "security_result.about.file.sha256",
    "security_result.about.user.email_addresses",
    "security_result.action",
    "security_result.action_details",
    "security_result.category_details",
    "security_result.description",
    "security_result.summary",
    "src.asset.ip",
    "src.ip",
    "target.asset.ip",
    "target.file.names",
    "target.ip",
    "target.user.email_addresses",
]


def test_which_fields_the_pipeline_can_produce_are_repeated(udm_schema):
    aliases = udm_schema["GroupedFields"]
    produced = {field for group in get_field_mappings().values() for field in group.values() if field not in aliases}
    produced |= {member for members in aliases.values() for member in members}
    produced |= {IMPORT_HASH_FIELD, "metadata.event_type"}

    assert [field for field in sorted(produced) if udm_field_type(field, udm_schema) is None] == []
    assert sorted(field for field in produced if is_repeated(field, udm_schema)) == REPEATED_PIPELINE_FIELDS
