"""Regression tests for #68 and #69: field mappings for registry renames (Sysmon event 14).

Google's WINDOWS_SYSMON parser page stores a rename's old name (`TargetObject`) in `src.registry.registry_key` and its
new name (`NewName`) in `target.registry.registry_key`. For events 12 and 13 `TargetObject` is in
`target.registry.registry_key`. The tests give the two names different values, so swapped fields fail, and compare
whole outputs in both formats.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.event_types import resolve_field_groups
from sigma.rule import SigmaRule
from tests.correlation_helpers import collection, correlation, expected_rule, new_backend

RENAME = ("registry_rename", "registry")
MODIFICATION = ["REGISTRY_MODIFICATION"]
THREE = ["REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"]

RENAME_CATEGORY = "{category: registry_rename, product: windows}"
REGISTRY_EVENT = "{category: registry_event, product: windows}"
REGISTRY_SET = "{category: registry_set, product: windows}"
SYSMON = "{product: windows, service: sysmon}"

BOTH_NAMES = "  sel:\n    TargetObject: old\n    NewName: new\n  condition: sel\n"
SRC_OLD = 'src.registry.registry_key = "old" nocase'
TARGET_NEW = 'target.registry.registry_key = "new" nocase'
TARGET_OLD = 'target.registry.registry_key = "old" nocase'


def _yaml(logsource: str, detection: str, extra: str = "") -> str:
    return f"title: t\nlogsource: {logsource}\n{extra}detection:\n{detection}"


def _convert(yaml_text: str, output_format: str) -> list[str]:
    return SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(yaml_text), output_format)


def _prefixed(query: str) -> str:
    """The yara_l form of a query: `$event1.` in front of every field. The queries here name only these fields."""
    for field in ("src.", "target.", "principal.", "metadata."):
        query = query.replace(field, f"$event1.{field}")
    return query


def _expected(types: list[str], query: str) -> dict[str, list[str]]:
    """The whole output of both formats for a rule titled t with these event types and this query after them."""
    default = " OR ".join(f'metadata.event_type = "{name}"' for name in types)
    yara_l = " OR ".join(f'$event1.metadata.event_type = "{name}"' for name in types)
    if len(types) > 1:
        default, yara_l = f"({default})", f"({yara_l})"
    return {
        "default": [f"{default} AND {query}"],
        "yara_l": [
            f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n\n  events:\n    {yara_l}\n    {_prefixed(query)}'
            "\n\n  condition:\n    $event1\n}"
        ],
    }


RENAME_ONLY = {
    "category": (RENAME_CATEGORY, BOTH_NAMES, MODIFICATION, f"{SRC_OLD} AND {TARGET_NEW}"),
    "category-old-name-only": (
        RENAME_CATEGORY,
        "  sel:\n    TargetObject: old\n  condition: sel\n",
        MODIFICATION,
        SRC_OLD,
    ),
    "category-new-name-only": (
        RENAME_CATEGORY,
        "  sel:\n    NewName: new\n  condition: sel\n",
        MODIFICATION,
        TARGET_NEW,
    ),
    "sysmon-event-14": (
        SYSMON,
        "  sel:\n    EventID: 14\n    TargetObject: old\n    NewName: new\n  condition: sel\n",
        MODIFICATION,
        f'metadata.product_event_type = "14" nocase AND {SRC_OLD} AND {TARGET_NEW}',
    ),
    "registry_event-event-14-as-text": (
        REGISTRY_EVENT,
        "  sel:\n    EventID: '14'\n    TargetObject: old\n    NewName: new\n  condition: sel\n",
        THREE,
        f'metadata.product_event_type = "14" nocase AND {SRC_OLD} AND {TARGET_NEW}',
    ),
    "registry_event-RenameKey": (
        REGISTRY_EVENT,
        "  sel:\n    EventType: RenameKey\n    TargetObject: old\n    NewName: new\n  condition: sel\n",
        THREE,
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND {SRC_OLD} AND {TARGET_NEW}',
    ),
    "registry_set-renamekey": (
        REGISTRY_SET,
        "  sel:\n    EventType: renamekey\n    TargetObject: old\n  condition: sel\n",
        MODIFICATION,
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND {SRC_OLD}',
    ),
}


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("shape", sorted(RENAME_ONLY))
def test_a_rename_rule_looks_for_the_old_name_in_src(shape, output_format):
    logsource, detection, types, query = RENAME_ONLY[shape]
    assert _convert(_yaml(logsource, detection), output_format) == _expected(types, query)[output_format]
    assert resolve_field_groups(SigmaRule.from_yaml(_yaml(logsource, detection))) == RENAME


# Rules that aren't registry rename rules: the output is the same as before #68.
KEEPS_TARGET = {
    "registry_event": (REGISTRY_EVENT, "  sel:\n    TargetObject: old\n  condition: sel\n", THREE, TARGET_OLD),
    "event-13-or-14": (
        REGISTRY_EVENT,
        "  sel:\n    EventID: [13, 14]\n    TargetObject: old\n  condition: sel\n",
        THREE,
        f"metadata.product_event_type = /^13$|^14$/ nocase AND {TARGET_OLD}",
    ),
    "event-14-in-one-branch": (
        REGISTRY_EVENT,
        "  sel:\n    EventID: 14\n  other:\n    TargetObject: old\n  condition: sel or other\n",
        THREE,
        f'metadata.product_event_type = "14" nocase OR {TARGET_OLD}',
    ),
    "event-14-under-not": (
        REGISTRY_EVENT,
        "  sel:\n    TargetObject: old\n  flt:\n    EventID: 14\n  condition: sel and not flt\n",
        THREE,
        f'{TARGET_OLD} AND metadata.product_event_type != "14" nocase',
    ),
    "registry_set": (REGISTRY_SET, "  sel:\n    TargetObject: old\n  condition: sel\n", MODIFICATION, TARGET_OLD),
    "RenameKey-or-SetValue": (
        REGISTRY_EVENT,
        "  sel:\n    EventType: [RenameKey, SetValue]\n    TargetObject: old\n  condition: sel\n",
        THREE,
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND {TARGET_OLD}',
    ),
}


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("shape", sorted(KEEPS_TARGET))
def test_a_rule_that_can_match_other_events_keeps_target(shape, output_format):
    logsource, detection, types, query = KEEPS_TARGET[shape]
    expected = _expected(types, query)[output_format]
    if shape == "event-14-in-one-branch":
        # An OR under the event type is in parentheses.
        line = query if output_format == "default" else _prefixed(query)
        expected = [expected[0].replace(line, f"({line})")]
    assert _convert(_yaml(logsource, detection), output_format) == expected
    assert resolve_field_groups(SigmaRule.from_yaml(_yaml(logsource, detection))) == ("registry",)


def test_event_14_on_a_rule_without_the_registry_group_changes_nothing():
    rule = SigmaRule.from_yaml(
        _yaml("{category: process_creation, product: windows}", "  sel:\n    EventID: 14\n  condition: sel\n")
    )
    assert resolve_field_groups(rule) == ("process_creation", "process")


def test_the_listed_fields_take_the_rename_mappings():
    yaml_text = _yaml(
        RENAME_CATEGORY,
        "  sel:\n    TargetObject: old\n  condition: sel\n",
        "level: high\nfields: [TargetObject, NewName]\n",
    )
    assert _convert(yaml_text, "yara_l") == [
        "rule sigma_t {\n"
        "  meta:\n"
        '    rule_name = "t"\n'
        '    severity = "High"\n'
        '    fields = "$event1.src.registry.registry_key, $event1.target.registry.registry_key"\n\n'
        "  events:\n"
        '    $event1.metadata.event_type = "REGISTRY_MODIFICATION"\n'
        '    $event1.src.registry.registry_key = "old" nocase\n\n'
        "  outcome:\n"
        "    $risk_score = 80\n"
        "    $field_src_registry_registry_key = array_distinct($event1.src.registry.registry_key)\n"
        "    $field_target_registry_registry_key = array_distinct($event1.target.registry.registry_key)\n\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    ]


OWN_EVENT_TYPES = {
    "category": (RENAME_CATEGORY, BOTH_NAMES, f"{SRC_OLD} AND {TARGET_NEW}"),
    "event-14": (
        REGISTRY_EVENT,
        "  sel:\n    EventID: 14\n    TargetObject: old\n  condition: sel\n",
        f'metadata.product_event_type = "14" nocase AND {SRC_OLD}',
    ),
    "RenameKey": (
        REGISTRY_EVENT,
        "  sel:\n    EventType: RenameKey\n    TargetObject: old\n  condition: sel\n",
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND {SRC_OLD}',
    ),
}


@pytest.mark.parametrize("shape", sorted(OWN_EVENT_TYPES))
def test_a_rule_with_its_own_event_types_gets_the_rename_mappings_on_every_conversion(shape):
    # The second conversion sees fields that the first already renamed.
    logsource, detection, query = OWN_EVENT_TYPES[shape]
    rules = SigmaCollection.from_yaml(_yaml(logsource, detection, "event_types: REGISTRY_MODIFICATION\n"))
    backend = SecOpsBackend(secops_udm_pipeline())
    expected = _expected(MODIFICATION, query)
    assert backend.convert(rules, "default") == expected["default"]
    assert backend.convert(rules, "default") == expected["default"]
    assert backend.convert(rules, "yara_l") == expected["yara_l"]


@pytest.mark.parametrize("shape", ["category", "sysmon-event-14", "registry_event-RenameKey"])
def test_a_rename_rule_converted_again_gives_the_same_query(shape):
    logsource, detection, types, query = RENAME_ONLY[shape]
    rules = SigmaCollection.from_yaml(_yaml(logsource, detection))
    backend = SecOpsBackend(secops_udm_pipeline())
    expected = _expected(types, query)
    assert backend.convert(rules, "default") == expected["default"]
    assert backend.convert(rules, "default") == expected["default"]
    assert backend.convert(rules, "yara_l") == expected["yara_l"]


@pytest.mark.parametrize(
    ("logsource", "detection"),
    [
        pytest.param(RENAME_CATEGORY, "  sel:\n    TargetObject: old\n  condition: sel\n", id="category"),
        pytest.param(SYSMON, "  sel:\n    EventID: 14\n  condition: sel\n", id="sysmon-event-14"),
    ],
)
def test_a_correlation_groups_renames_by_the_old_name(logsource, detection):
    base = _yaml(logsource, detection, "name: base\n")
    event_query = {
        RENAME_CATEGORY: '$event1.src.registry.registry_key = "old" nocase',
        SYSMON: '$event1.metadata.product_event_type = "14" nocase',
    }[logsource]
    rules = collection(base, correlation(rules="[base]", group_by="[TargetObject]"))
    assert new_backend().convert(rules, "yara_l") == [
        expected_rule(
            [
                '$event1.metadata.event_type = "REGISTRY_MODIFICATION"',
                event_query,
                "$group_targetobject = $event1.src.registry.registry_key",
            ],
            "#event1 >= 10",
            match="$group_targetobject over 5m",
        )
    ]


# The rename mapping goes in front of the rule's other groups, which all stay: here the process mappings, which come
# before the registry ones, give CommandLine and Image.
OTHER_GROUPS = {
    "own-event-types": (
        "  sel:\n    EventID: 14\n    Image: i\n    CommandLine: c\n    TargetObject: old\n  condition: sel\n",
        "event_types: [PROCESS_LAUNCH, REGISTRY_MODIFICATION]\n",
        ["PROCESS_LAUNCH", "REGISTRY_MODIFICATION"],
        'metadata.product_event_type = "14" nocase AND target.process.file.full_path = "i" nocase'
        f' AND target.process.command_line = "c" nocase AND {SRC_OLD}',
    ),
    "event-ids-of-two-groups": (
        "  sel1:\n    EventID: 1\n  sel2:\n    EventID: 14\n    Image: i\n    TargetObject: old\n  condition: sel2\n",
        "",
        MODIFICATION,
        f'metadata.product_event_type = "14" nocase AND target.process.file.full_path = "i" nocase AND {SRC_OLD}',
    ),
}


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("shape", sorted(OTHER_GROUPS))
def test_the_rename_mapping_keeps_the_other_groups(shape, output_format):
    detection, extra, types, query = OTHER_GROUPS[shape]
    yaml_text = _yaml(SYSMON, detection, extra)
    assert _convert(yaml_text, output_format) == _expected(types, query)[output_format]


# One rule for each way of saying it is a rename, with `TargetObject` first. Its own event types include no registry
# type, so it has no registry mappings and the rename mapping isn't added.
WITHOUT_REGISTRY_TYPE = {
    "category": (RENAME_CATEGORY, "  sel:\n    TargetObject: old\n  condition: sel\n"),
    "event-14": (SYSMON, "  sel:\n    TargetObject: old\n    EventID: 14\n  condition: sel\n"),
    "RenameKey": (REGISTRY_EVENT, "  sel:\n    TargetObject: old\n    EventType: RenameKey\n  condition: sel\n"),
}


@pytest.mark.parametrize("shape", sorted(WITHOUT_REGISTRY_TYPE))
def test_own_event_types_without_a_registry_type_add_no_rename_mapping(shape):
    logsource, detection = WITHOUT_REGISTRY_TYPE[shape]
    rule = SigmaRule.from_yaml(_yaml(logsource, detection, "event_types: [PROCESS_LAUNCH, SERVICE_CREATION]\n"))
    with pytest.raises(InvalidUDMFieldError) as error:
        secops_udm_pipeline().apply(rule)
    assert str(error.value) == (
        "Field 'TargetObject' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
    )
    assert vars(rule)["_secops_event_source"].field_groups == ("process",)
