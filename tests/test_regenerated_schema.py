"""Tests for the UDM schema regenerated from Google's page in PR #67 (issues #50 and #14).

They check the bundled schema, and whole conversions in both output formats.
"""

import json
import pathlib

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.field_types import udm_field_type
from sigma.pipelines.secops.validators import is_valid_udm_field
from utils.get_field_schema_from_docs import add_grouped_fields

SCHEMA = json.loads(
    (pathlib.Path(__file__).resolve().parent.parent / "sigma/pipelines/secops/udm_field_schema.json").read_text(
        encoding="utf-8"
    )
)

RULE = """
title: t
status: test
logsource: {{product: windows, service: security}}
detection:
    sel:
        {field}: {value}
    condition: sel
"""

YARA_L = (
    'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n    {condition}'
    "\n\n  condition:\n    $event1\n}}"
)


def convert(field: str, value: str, output_format: str) -> str:
    rule = SigmaCollection.from_yaml(RULE.format(field=field, value=value))
    return SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)[0]


@pytest.mark.parametrize(
    "field",
    [
        # Issue #14: security_result.about is a Noun.
        "security_result.about.hostname",
        "security_result.about.file.sha256",
        "security_result.about.user.email_addresses",
        "security_result.about.process.parent_process.file.full_path",
        # A noun's network and security_result fields, empty types in the old schema.
        "principal.network.application_protocol",
        "target.network.dns.questions.name",
        "about.security_result.summary",
        "src.security_result.about.ip",
        "intermediary.network.direction",
        "observer.security_result.severity",
    ],
)
def test_noun_type_fields_are_accepted(field: str) -> None:
    assert is_valid_udm_field(field, SCHEMA)


@pytest.mark.parametrize(
    "field",
    [
        "security_result.about.not_a_field",
        "security_result.about.hostname.more",
        "principal.network.not_a_field",
        "about.security_result.summary.more",
    ],
)
def test_names_below_noun_type_fields_are_still_checked(field: str) -> None:
    assert not is_valid_udm_field(field, SCHEMA)


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("default", 'security_result.about.file.sha256 = "0123abcd" nocase'),
        ("yara_l", YARA_L.format(condition='any $event1.security_result.about.file.sha256 = "0123abcd" nocase')),
    ],
)
def test_rule_on_security_result_about_converts(output_format: str, expected: str) -> None:
    assert convert("security_result.about.file.sha256", "0123abcd", output_format) == expected


def test_metadata_event_type_has_the_two_new_names() -> None:
    names = SCHEMA["Enums"]["metadata.event_type"]

    assert len(names) == 105
    assert names[-2:] == ["ENTITY_RISK_CHANGE", "TRIAGE_AGENT_UPDATE_INVESTIGATION"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        # The page's spellings and the old ones kept by the generator (KEPT_ENUM_VALUES, issue #55).
        ("principal.asset.deployment_status", "DECOMISSIONED"),
        ("principal.asset.deployment_status", "DECOMMISSIONED"),
        ("principal.asset.deployment_status", "PENDING_DECOMISSION"),
        ("principal.asset.deployment_status", "PENDING_DECOMMISSION"),
        ("principal.platform", "GCP"),
        ("principal.platform", "Google Cloud"),
    ],
)
def test_renamed_enum_values_are_accepted_in_both_spellings(field: str, value: str) -> None:
    field_type = udm_field_type(field, SCHEMA)
    assert field_type is not None
    assert value in field_type.enum_names


# The regenerated schema has enumerated types named like these fields, and the fields are typed
# with them. The backend decides from a field's type, not its name, so they are enum fields: a value
# is written as the enum's name, without nocase, which SecOps rejects on an enum field (#33).
@pytest.mark.parametrize(
    ("field", "value", "name"),
    [("network.connection_state", "established", "ESTABLISHED"), ("metadata.product_log_level", "info", "INFO")],
)
def test_fields_named_like_new_enum_types_are_enum_fields(field: str, value: str, name: str) -> None:
    assert field in SCHEMA["Enums"]

    assert convert(field, value, "default") == f'{field} = "{name}"'
    assert convert(field, value, "yara_l") == YARA_L.format(condition=f'$event1.{field} = "{name}"')


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("default", 'network.ip_protocol = "TCP"'),
        ("yara_l", YARA_L.format(condition='$event1.network.ip_protocol = "TCP"')),
    ],
)
def test_fields_named_like_old_enum_types_still_leave_out_nocase(output_format: str, expected: str) -> None:
    assert convert("network.ip_protocol", "TCP", output_format) == expected


def test_every_enum_has_names_and_no_name_is_empty() -> None:
    # The backend writes an enum field's first name for an unset field and never writes "" on an enum field
    # (SecOpsBackend._enum_condition), which needs every enumerated type to have a first name that isn't empty.
    assert len(SCHEMA["Enums"]) == 63
    assert [name for name, values in SCHEMA["Enums"].items() if not values] == []
    assert [(name, value) for name, values in SCHEMA["Enums"].items() for value in values if not value.strip()] == []


# The "Types of grouped UDM fields" table in Google's search syntax reference
# (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference#search-grouped-fields),
# as of 2026-12-01. The UDM search page's "Use grouped fields in the Aggregations panel of the
# Results tab" table lists the same.
GROUPED_FIELDS = {
    "domain": [
        "about.administrative_domain",
        "about.asset.network_domain",
        "network.dns.questions.name",
        "network.dns_domain",
        "principal.administrative_domain",
        "principal.asset.network_domain",
        "target.administrative_domain",
        "target.asset.hostname",
        "target.asset.network_domain",
        "target.hostname",
    ],
    "email": [
        "intermediary.user.email_addresses",
        "network.email.from",
        "network.email.to",
        "principal.user.email_addresses",
        "security_result.about.user.email_addresses",
        "target.user.email_addresses",
    ],
    "file_path": [
        "principal.file.full_path",
        "principal.process.file.full_path",
        "principal.process.parent_process.file.full_path",
        "target.file.full_path",
        "target.process.file.full_path",
        "target.process.parent_process.file.full_path",
    ],
    "hash": [
        "about.file.md5",
        "about.file.sha1",
        "about.file.sha256",
        "principal.process.file.md5",
        "principal.process.file.sha1",
        "principal.process.file.sha256",
        "security_result.about.file.sha256",
        "target.file.md5",
        "target.file.sha1",
        "target.file.sha256",
        "target.process.file.md5",
        "target.process.file.sha1",
        "target.process.file.sha256",
    ],
    "hostname": [
        "intermediary.hostname",
        "observer.hostname",
        "principal.asset.hostname",
        "principal.hostname",
        "src.asset.hostname",
        "src.hostname",
        "target.asset.hostname",
        "target.hostname",
    ],
    "ip": [
        "intermediary.ip",
        "observer.ip",
        "principal.artifact.ip",
        "principal.asset.ip",
        "principal.ip",
        "src.artifact.ip",
        "src.asset.ip",
        "src.ip",
        "target.artifact.ip",
        "target.asset.ip",
        "target.ip",
    ],
    "namespace": [
        "principal.namespace",
        "src.namespace",
        "target.namespace",
    ],
    "process_id": [
        "principal.process.parent_process.pid",
        "principal.process.parent_process.product_specific_process_id",
        "principal.process.pid",
        "principal.process.product_specific_process_id",
        "target.process.parent_process.pid",
        "target.process.parent_process.product_specific_process_id",
        "target.process.pid",
        "target.process.product_specific_process_id",
    ],
    "user": [
        "about.user.userid",
        "observer.user.userid",
        "principal.user.user_display_name",
        "principal.user.userid",
        "principal.user.windows_sid",
        "src.user.userid",
        "target.user.user_display_name",
        "target.user.userid",
        "target.user.windows_sid",
    ],
}


def test_generator_grouped_fields_match_googles_table() -> None:
    assert add_grouped_fields() == GROUPED_FIELDS


def test_bundled_schema_has_googles_grouped_fields() -> None:
    assert SCHEMA["GroupedFields"] == GROUPED_FIELDS


def test_bundled_schema_records_the_repeated_fields() -> None:
    # The 136 rows labeled "repeated" on Google's page on 2026-12-24, without those in its "UDM Entity data model"
    # section, which the schema leaves out (#75): the event fields, then each type's.
    assert SCHEMA["RepeatedEventFields"] == ["about", "intermediary", "security_result"]
    assert len(SCHEMA["RepeatedFields"]) == 47
    assert sum(len(names) for names in SCHEMA["RepeatedFields"].values()) == 133
    assert [
        (of, name)
        for of, names in SCHEMA["RepeatedFields"].items()
        for name in names
        if name not in SCHEMA["Subtypes"][of]
    ] == []


def test_bundled_top_level_repeated_fields_match_the_types_they_copy() -> None:
    # TopLevelFields holds copies of types' fields under other names; the repeated lists are copied with them.
    nouns = [*SCHEMA["Nouns"], "noun"]
    types = {**dict.fromkeys(nouns, "noun"), "grouped": "grouped_fields"}
    expected = {
        name: SCHEMA["RepeatedFields"][types.get(name, name)]
        for name in SCHEMA["TopLevelFields"]
        if types.get(name, name) in SCHEMA["RepeatedFields"]
    }

    assert SCHEMA["RepeatedTopLevelFields"] == expected
    assert sorted(expected) == sorted([*nouns, "grouped", "metadata", "security_result"])
