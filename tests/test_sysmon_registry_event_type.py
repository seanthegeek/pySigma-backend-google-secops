"""Regression tests for #49: Sysmon's `EventType` values on registry rules become UDM event types.

The tests compare whole outputs or whole error messages, in both output formats.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.mappings import sysmon_registry_event_types
from sigma.pipelines.secops.secops import udm_schema
from sigma.pipelines.secops.transformations import (
    ConvertSysmonRegistryEventTypeTransformation,
    SetRuleEventSourceTransformation,
)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.rule import SigmaRule
from tests.query_oracle import query_line

RULE = """
title: t
status: test
logsource: {{category: {category}, product: windows}}
detection:
    selection:
        EventType: {value}
        TargetObject: k
    condition: selection
"""

FILTER = {
    "registry_event": ["REGISTRY_CREATION", "REGISTRY_DELETION", "REGISTRY_MODIFICATION"],
    "registry_set": ["REGISTRY_MODIFICATION"],
    "registry_add": ["REGISTRY_CREATION"],
    "registry_delete": ["REGISTRY_DELETION"],
}

KEY = 'target.registry.registry_key = "k" nocase'
RENAMED_KEY = 'src.registry.registry_key = "k" nocase'
ERROR_TAIL = (
    "which is not one of the Sysmon registry event types CreateKey, CreateValue, DeleteKey, DeleteValue, RenameKey "
    "and SetValue. Write it as one of them, without wildcards, regular expressions or the cased modifier"
)


def _convert(yaml_text: str, output_format: str, prepend_metadata: bool = True) -> list[str]:
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata))
    return backend.convert(SigmaCollection.from_yaml(yaml_text), output_format)


def _expected(filter_types: list[str], query_default: str, query_yara_l: str) -> dict[str, list[str]]:
    """The whole expected output of both formats, for a rule with the given filter and query."""
    default = " OR ".join(f'metadata.event_type = "{name}"' for name in filter_types)
    yara_l = " OR ".join(f'$event1.metadata.event_type = "{name}"' for name in filter_types)
    if len(filter_types) > 1:
        default, yara_l = f"({default})", f"({yara_l})"
    return {
        "default": [f"{default} AND {query_line(query_default)}"],
        "yara_l": [
            f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
            f"  events:\n    {yara_l}\n    {query_line(query_yara_l)}"
            "\n\n  condition:\n    $event1\n}"
        ],
    }


def _both(query_default: str, query_yara_l: str, filter_types: list[str]) -> list[tuple[str, list[str]]]:
    expected = _expected(filter_types, query_default, query_yara_l)
    return [(output_format, expected[output_format]) for output_format in ("default", "yara_l")]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("value", "udm_name"),
    [
        ("CreateKey", "REGISTRY_CREATION"),
        ("CreateValue", "REGISTRY_CREATION"),
        ("DeleteKey", "REGISTRY_DELETION"),
        ("DeleteValue", "REGISTRY_DELETION"),
        ("SetValue", "REGISTRY_MODIFICATION"),
        ("RenameKey", "REGISTRY_MODIFICATION"),
    ],
)
def test_each_sysmon_event_type_becomes_its_udm_name(value, udm_name, output_format):
    # A rule that requires RenameKey is a registry rename rule, whose old name (TargetObject) is in `src` (#69).
    key = RENAMED_KEY if value == "RenameKey" else KEY
    expected = _expected(
        FILTER["registry_event"],
        f'metadata.event_type = "{udm_name}" AND {key}',
        f'$event1.metadata.event_type = "{udm_name}" AND $event1.{key}',
    )
    assert _convert(RULE.format(category="registry_event", value=value), output_format) == expected[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("category", sorted(FILTER))
def test_the_converted_value_is_written_next_to_the_log_source_filter(category, output_format):
    # SetValue gives the same type in every registry category, so the two conditions agree in registry_event and
    # registry_set, and the others (which are about other events) get what the rule asks for.
    expected = _expected(
        FILTER[category],
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND {KEY}',
        f'$event1.metadata.event_type = "REGISTRY_MODIFICATION" AND $event1.{KEY}',
    )
    assert _convert(RULE.format(category=category, value="SetValue"), output_format) == expected[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_list_of_values_gives_each_udm_name_once(output_format):
    # CreateKey and CreateValue are one UDM name, so it is written once. metadata.event_type is an enum field, so
    # the list is written as one = comparison per name joined with OR, not as a regular expression (#79), and
    # without nocase (#33).
    expected = _expected(
        FILTER["registry_event"],
        f'(metadata.event_type = "REGISTRY_CREATION" OR metadata.event_type = "REGISTRY_DELETION") AND {KEY}',
        '($event1.metadata.event_type = "REGISTRY_CREATION" OR $event1.metadata.event_type = "REGISTRY_DELETION")'
        f" AND $event1.{KEY}",
    )
    rule = RULE.format(category="registry_event", value="[CreateKey, CreateValue, DeleteKey]")
    assert _convert(rule, output_format) == expected[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_values_are_matched_without_regard_to_case(output_format):
    # Sigma compares strings without regard to case.
    expected = _expected(
        FILTER["registry_set"],
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND {KEY}',
        f'$event1.metadata.event_type = "REGISTRY_MODIFICATION" AND $event1.{KEY}',
    )
    assert _convert(RULE.format(category="registry_set", value="setvalue"), output_format) == expected[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_without_the_filter_only_the_converted_value_is_written(output_format):
    expected = {
        "default": [f'metadata.event_type = "REGISTRY_DELETION" AND {KEY}'],
        "yara_l": [
            'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
            f'    $event1.metadata.event_type = "REGISTRY_DELETION" AND $event1.{KEY}'
            "\n\n  condition:\n    $event1\n}"
        ],
    }
    rule = RULE.format(category="registry_set", value="DeleteKey")
    assert _convert(rule, output_format, prepend_metadata=False) == expected[output_format]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("NoSuchEvent", "the value 'NoSuchEvent'"),
        ("'Set*'", "the value 'Set*'"),
        ("'*'", "the value '*'"),
        ("'?etValue'", "the value '?etValue'"),
        ("''", "the value ''"),
        ("0", "a value of type SigmaNumber"),
        ("null", "a value of type SigmaNull"),
        ("[SetValue, NoSuchEvent]", "the value 'NoSuchEvent'"),
    ],
)
def test_other_values_are_rejected(value, shown, output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(RULE.format(category="registry_set", value=value), output_format)
    assert str(excinfo.value) == f"EventType has {shown}, {ERROR_TAIL}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_regular_expression_is_rejected(output_format):
    rule = RULE.format(category="registry_set", value="").replace("EventType: ", "EventType|re: 'Set.*'")
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(rule, output_format)
    assert str(excinfo.value) == f"EventType has a regular expression, {ERROR_TAIL}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("modifier", "shown"),
    [
        ("contains", "the value '*SetValue*'"),
        ("startswith", "the value 'SetValue*'"),
        ("endswith", "the value '*SetValue'"),
        ("cased", "the value 'SetValue'"),
    ],
)
def test_a_modifier_that_isnt_plain_equality_is_rejected(modifier, shown, output_format):
    rule = RULE.format(category="registry_set", value="SetValue").replace("EventType:", f"EventType|{modifier}:")
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(rule, output_format)
    assert str(excinfo.value) == f"EventType has {shown}, {ERROR_TAIL}"


NEGATED_MESSAGE = (
    "A negated EventType can't be converted: Sysmon's CreateKey and CreateValue, DeleteKey and DeleteValue, and "
    "SetValue and RenameKey each give one UDM event type, so excluding one would also exclude the other"
)


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    "rule",
    [
        # The modifier.
        RULE.format(category="registry_set", value="SetValue").replace("EventType:", "EventType|neq:"),
        # The whole section, in the condition.
        RULE.format(category="registry_set", value="SetValue").replace(
            "condition: selection", "condition: not selection"
        ),
        # A section that a `not` over a group excludes, as in SigmaHQ's registry_event_shell_open_keys_manipulation
        # (`not 1 of filter_main_*`); this one names the section.
        """
title: t
logsource: {category: registry_event, product: windows}
detection:
    selection:
        TargetObject: k
    filter:
        EventType: SetValue
        Details: d
    condition: selection and not filter
""",
        # One test of several, one of them under the NOT.
        """
title: t
logsource: {category: registry_event, product: windows}
detection:
    selection:
        EventType: CreateKey
    filter:
        EventType: DeleteKey
    condition: selection and not filter
""",
    ],
    ids=["neq", "not-selection", "not-filter", "one-of-two"],
)
def test_a_negated_event_type_is_not_supported(rule, output_format):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(rule, output_format)
    assert str(excinfo.value) == f"{NEGATED_MESSAGE}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_negated_test_of_another_field_is_not_affected(output_format):
    rule = """
title: t
status: test
logsource: {category: registry_set, product: windows}
detection:
    selection:
        EventType: SetValue
    filter:
        TargetObject: k
    condition: selection and not filter
"""
    expected = _expected(
        FILTER["registry_set"],
        'metadata.event_type = "REGISTRY_MODIFICATION" AND target.registry.registry_key != "k" nocase',
        '$event1.metadata.event_type = "REGISTRY_MODIFICATION" AND $event1.target.registry.registry_key != "k" nocase',
    )
    assert _convert(rule, output_format) == expected[output_format]


def test_every_udm_name_in_the_table_is_a_metadata_event_type():
    valid_names = set(udm_schema["Enums"]["metadata.event_type"])
    assert set(sysmon_registry_event_types.values()) <= valid_names
    assert sorted(sysmon_registry_event_types) == [
        "createkey",
        "createvalue",
        "deletekey",
        "deletevalue",
        "renamekey",
        "setvalue",
    ]


PIPE_RULE = """
title: t
logsource: {category: pipe_created, product: windows}
detection:
    selection:
        EventType: CreatePipe
    condition: selection
"""


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    "rule",
    [
        PIPE_RULE,  # The `file` field group, and a value that the registry step would reject.
        RULE.format(category="process_creation", value="SetValue"),  # The `process` group.
    ],
    ids=["pipe_created", "process_creation"],
)
def test_the_conversion_only_applies_to_rules_with_the_registry_field_group(rule, output_format):
    # EventType isn't mapped for these rules, so the pipeline's usual field check rejects it. Without the registry
    # gate, the pipe_created rule would get the registry step's SigmaTransformationError instead.
    with pytest.raises(InvalidUDMFieldError) as excinfo:
        _convert(rule, output_format)
    assert str(excinfo.value) == (
        "Field 'EventType' isn't a UDM field, and the secops_udm pipeline didn't map it to one: secops_udm converts "
        "EventType only in rules about registry events, and Google's page for its Sysmon parser has no field for it. "
        "If another program recorded the events, write the UDM field its parser fills in the rule, or map "
        "EventType to it in a processing pipeline of your own that runs before secops_udm"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_an_empty_list_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(RULE.format(category="registry_set", value="[]"), output_format)
    assert str(excinfo.value) == (
        "EventType has no value. Write it as one of the Sysmon registry event types CreateKey, CreateValue, "
        "DeleteKey, DeleteValue, RenameKey and SetValue"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("\u017fetValue", "'\u017fetValue'"),
        ("create\u212aey", "'create\u212aey'"),
        ("Cr\u0435ateKey", "'Cr\u0435ateKey'"),
    ],
    ids=["long-s", "kelvin-sign", "cyrillic-e"],
)
def test_only_ascii_spellings_are_accepted(value, shown, output_format):
    # str.casefold() would turn the long s into "s" and the Kelvin sign into "k", and match the names.
    rule = RULE.format(category="registry_set", value=f"'{value}'")
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(rule, output_format)
    assert str(excinfo.value) == f"EventType has the value {shown}, {ERROR_TAIL}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("conditions", "message"),
    [
        ("[selection, not selection]", NEGATED_MESSAGE),
        ("[not selection, selection]", NEGATED_MESSAGE),
        ("[selection, selection]", None),
    ],
    ids=["negated-second", "negated-first", "none-negated"],
)
def test_every_condition_of_a_list_is_checked_for_negation(conditions, message, output_format):
    rule = RULE.format(category="registry_set", value="SetValue").replace(
        "condition: selection", f"condition: {conditions}"
    )
    if message is None:
        assert len(_convert(rule, output_format)) == 2
        return
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(rule, output_format)
    assert str(excinfo.value) == f"{message}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_double_negation_is_rejected_too(output_format):
    rule = RULE.format(category="registry_set", value="SetValue").replace(
        "condition: selection", "condition: not (not selection)"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(rule, output_format)
    assert str(excinfo.value) == f"{NEGATED_MESSAGE}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_all_values_with_one_udm_name_become_one_condition(output_format):
    # `|all` joins the values with AND, and SetValue and RenameKey are the same UDM name.
    expected = _expected(
        FILTER["registry_set"],
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND {KEY}',
        f'$event1.metadata.event_type = "REGISTRY_MODIFICATION" AND $event1.{KEY}',
    )
    rule = RULE.format(category="registry_set", value="[SetValue, RenameKey]").replace("EventType:", "EventType|all:")
    assert _convert(rule, output_format) == expected[output_format]


def test_a_name_missing_from_the_udm_enum_is_rejected():
    schema = {**udm_schema, "Enums": {**udm_schema["Enums"], "metadata.event_type": ["REGISTRY_CREATION"]}}
    rule = SigmaRule.from_yaml(RULE.format(category="registry_set", value="SetValue"))
    pipeline = ProcessingPipeline(
        items=[
            ProcessingItem(transformation=SetRuleEventSourceTransformation(udm_schema)),
            ProcessingItem(transformation=ConvertSysmonRegistryEventTypeTransformation(schema)),
        ]
    )
    with pytest.raises(SigmaTransformationError) as excinfo:
        pipeline.apply(rule)
    assert str(excinfo.value) == (f"EventType has the value 'SetValue', {ERROR_TAIL}")


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_field_already_named_metadata_event_type_is_left_alone(output_format):
    rule = RULE.format(category="registry_set", value="REGISTRY_CREATION").replace("EventType:", "metadata.event_type:")
    expected = _expected(
        FILTER["registry_set"],
        f'metadata.event_type = "REGISTRY_CREATION" AND {KEY}',
        f'$event1.metadata.event_type = "REGISTRY_CREATION" AND $event1.{KEY}',
    )
    assert _convert(rule, output_format) == expected[output_format]


def test_a_rule_converted_twice_gives_the_same_output():
    backend = SecOpsBackend(secops_udm_pipeline())
    collection = SigmaCollection.from_yaml(RULE.format(category="registry_set", value="SetValue"))
    expected = [
        f'metadata.event_type = "REGISTRY_MODIFICATION" AND metadata.event_type = "REGISTRY_MODIFICATION" AND {KEY}'
    ]
    assert backend.convert(collection) == expected
    assert backend.convert(collection) == expected


# The shapes of the SigmaHQ rules that use EventType (#49), cut down to what matters here. The test has the whole
# query of each, in both formats.

# Patterns as the backend writes them: one backslash in a rule's value is two in a regular expression, and an
# endswith value in a list ends in "$" (#18).
P_VOLUMECACHES = r"\\VolumeCaches\\"
P_BRANCHCACHE = r"\\BranchCache$"
P_LANGUAGE_PACK = r"\\Language Pack$"
P_SHELL_OPEN = r"\\shell\\open"
P_SHELL_OPEN_COMMAND = r"\\shell\\open\\command"
P_HKLM_MININT = r"HKLM\\MiniNt"
P_MRU = r"\\MRU"
P_SERVERS = r"\\Servers\\"
THREE_TYPES = FILTER["registry_event"]


def _event_type(name: str, yara_l: bool = False) -> str:
    return f'{"$event1." if yara_l else ""}metadata.event_type = "{name}"'


def _key(pattern: str, yara_l: bool = False, op: str = "=", quoted: bool = False) -> str:
    value = f'"{pattern}"' if quoted else f"/{pattern}/"
    return f"{'$event1.' if yara_l else ''}target.registry.registry_key {op} {value} nocase"


SIGMAHQ_SHAPES = {
    # registry_add_persistence_disk_cleanup_handler_entry: one EventType, and a filter on another field.
    "add": (
        """
title: t
status: test
logsource: {product: windows, category: registry_add}
detection:
    selection:
        EventType: CreateKey
        TargetObject|contains: '\\VolumeCaches\\'
    filter_main_default_keys:
        TargetObject|endswith:
            - '\\BranchCache'
            - '\\Language Pack'
    condition: selection and not filter_main_default_keys
""",
        FILTER["registry_add"],
        lambda y: (
            f"{_event_type('REGISTRY_CREATION', y)} AND {_key(P_VOLUMECACHES, y)} AND "
            f"({_key(P_BRANCHCACHE, y, '!=')} AND {_key(P_LANGUAGE_PACK, y, '!=')})"
        ),
    ),
    # registry_event_persistence_recycle_bin: two sections with different words for the same type.
    "recycle": (
        """
title: t
status: test
logsource: {product: windows, category: registry_event}
detection:
    selection_create:
        EventType: RenameKey
        NewName|contains: '\\shell\\open'
    selection_set:
        EventType: SetValue
        TargetObject|contains: '\\shell\\open\\command'
    condition: 1 of selection_*
""",
        THREE_TYPES,
        lambda y: (
            f"({_event_type('REGISTRY_MODIFICATION', y)} AND {_key(P_SHELL_OPEN, y)}) OR "
            f"({_event_type('REGISTRY_MODIFICATION', y)} AND {_key(P_SHELL_OPEN_COMMAND, y)})"
        ),
    ),
    # registry_event_disable_security_events_logging_adding_reg_key_minint: a list of maps, only one with EventType.
    "minint": (
        """
title: t
status: test
logsource: {product: windows, category: registry_event}
detection:
    selection:
        - TargetObject: 'HKLM\\MiniNt'
          EventType: 'CreateKey'
        - NewName: 'HKLM\\MiniNt'
    condition: selection
""",
        THREE_TYPES,
        lambda y: (
            f"(({_key(P_HKLM_MININT, y, quoted=True)} AND {_event_type('REGISTRY_CREATION', y)}) OR "
            f"{_key(P_HKLM_MININT, y, quoted=True)})"
        ),
    ),
    # registry_delete_mstsc_history_cleared: two sections, DeleteValue and DeleteKey, both REGISTRY_DELETION.
    "mstsc": (
        """
title: t
status: test
logsource: {product: windows, category: registry_delete}
detection:
    selection1:
        EventType: DeleteValue
        TargetObject|contains: '\\MRU'
    selection2:
        EventType: DeleteKey
        TargetObject|contains: '\\Servers\\'
    condition: 1 of selection*
""",
        FILTER["registry_delete"],
        lambda y: (
            f"({_event_type('REGISTRY_DELETION', y)} AND {_key(P_MRU, y)}) OR "
            f"({_event_type('REGISTRY_DELETION', y)} AND {_key(P_SERVERS, y)})"
        ),
    ),
}


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("shape", sorted(SIGMAHQ_SHAPES))
def test_sigmahq_shapes(shape, output_format):
    rule, filter_types, query = SIGMAHQ_SHAPES[shape]
    expected = _expected(filter_types, query(False), query(True))
    assert _convert(rule, output_format) == expected[output_format]


def test_the_converted_values_survive_saving_and_reloading_the_detection():
    # `to_dict()` reads the detection items' `original_value`, which the conversion must update with the values.
    rule = SigmaRule.from_yaml(RULE.format(category="registry_event", value="[CreateKey, SetValue]"))
    secops_udm_pipeline().apply(rule)
    saved = rule.detection.to_dict()
    assert saved == {
        "selection": {
            "metadata.event_type": ["REGISTRY_CREATION", "REGISTRY_MODIFICATION"],
            "target.registry.registry_key": "k",
        },
        "condition": "selection",
    }
    reloaded = SigmaRule.from_dict(
        {"title": "t", "logsource": {"category": "registry_event", "product": "windows"}, "detection": saved}
    )
    assert reloaded.detection.to_dict() == saved
