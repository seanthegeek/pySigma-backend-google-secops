"""Regression tests for a rule's own `event_types` value and the order of event types: #26, #21 and #3.

The tests compare whole outputs or whole error messages, in both output formats.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.postprocessing import PrependMetadataPostprocessingTransformation
from sigma.pipelines.secops.secops import udm_schema
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from tests.correlation_helpers import LOGIN, collection, correlation, correlation_of

RULE = """
title: t
status: test
event_types: {event_types}
logsource: {{category: process_creation, product: windows}}
detection:
    sel:
        principal.hostname: x
    condition: sel
"""

INJECTION = """'X") OR (principal.hostname = "y'"""

YARA_L_TEMPLATE = (
    'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n    {events}\n'
    '    $event1.principal.hostname = "x" nocase'
    "\n\n  condition:\n    $event1\n}}"
)


def _convert(event_types: str, output_format: str) -> list[str]:
    backend = SecOpsBackend(secops_udm_pipeline())
    return backend.convert(SigmaCollection.from_yaml(RULE.format(event_types=event_types)), output_format)


def test_enum_has_105_event_types():
    # The error messages and the docs rely on this list; a schema update that changes it should be noticed.
    assert len(udm_schema["Enums"]["metadata.event_type"]) == 105


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_injection_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(INJECTION, output_format)
    assert str(excinfo.value) == (
        "event_types has a value that is not a UDM metadata.event_type: 'X\") OR (principal.hostname = \"y'"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_number_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("5", output_format)
    assert str(excinfo.value) == "event_types must be a string or a list of strings, not int: 5"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_mapping_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("{a: b}", output_format)
    assert str(excinfo.value) == "event_types must be a string or a list of strings, not dict: {'a': 'b'}"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_unknown_name_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("NOT_A_REAL_EVENT_TYPE", output_format)
    assert str(excinfo.value) == (
        "event_types has a value that is not a UDM metadata.event_type: 'NOT_A_REAL_EVENT_TYPE'"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_event_types_list_with_a_bad_item_is_rejected(output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("[PROCESS_LAUNCH, 5]", output_format)
    assert str(excinfo.value) == "event_types has a value that is not a UDM metadata.event_type: 5"


def test_event_types_name_is_case_sensitive():
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert("process_launch", "default")
    assert str(excinfo.value) == "event_types has a value that is not a UDM metadata.event_type: 'process_launch'"


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("0", "event_types must be a string or a list of strings, not int: 0"),
        ("false", "event_types must be a string or a list of strings, not bool: False"),
        ("''", "event_types has a value that is not a UDM metadata.event_type: ''"),
        ("[]", "event_types must not be empty"),
        ("{}", "event_types must be a string or a list of strings, not dict: {}"),
    ],
)
def test_event_types_falsy_values_are_rejected(value, message, output_format):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(value, output_format)
    assert str(excinfo.value) == message


@pytest.mark.parametrize("value", ["null", "~"])
def test_event_types_null_means_not_set(value):
    assert _convert(value, "default") == ['metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "x" nocase']


def test_event_types_missing_key_means_not_set():
    rule = RULE.replace("event_types: {event_types}\n", "").format()
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule)) == [
        'metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "x" nocase'
    ]


def test_one_parsed_collection_converts_in_both_formats():
    # The event types for EventID 4663 come from the pipeline's own table, not from the rule, and are worked out from
    # the EventID on the first pass. The second pass, after the field mappings renamed EventID, must give the same.
    collection = SigmaCollection.from_yaml(
        """
title: t
status: test
logsource: {product: windows, service: security}
detection:
    sel:
        EventID: 4663
    condition: sel
"""
    )
    first = SecOpsBackend(secops_udm_pipeline()).convert(collection, "default")
    second = SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l")
    assert first == [
        '(metadata.event_type = "FILE_OPEN" OR metadata.event_type = "PROCESS_OPEN"'
        ' OR metadata.event_type = "REGISTRY_UNCATEGORIZED" OR metadata.event_type = "USER_RESOURCE_ACCESS")'
        ' AND metadata.product_event_type = "4663" nocase'
    ]
    assert second == [
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
        '    ($event1.metadata.event_type = "FILE_OPEN" OR $event1.metadata.event_type = "PROCESS_OPEN"'
        ' OR $event1.metadata.event_type = "REGISTRY_UNCATEGORIZED"'
        ' OR $event1.metadata.event_type = "USER_RESOURCE_ACCESS")\n'
        '    $event1.metadata.product_event_type = "4663" nocase\n\n  condition:\n    $event1\n}'
    ]


def test_one_parsed_collection_with_its_own_event_types_converts_twice():
    collection = SigmaCollection.from_yaml(RULE.format(event_types="[PROCESS_LAUNCH, NETWORK_CONNECTION]"))
    first = SecOpsBackend(secops_udm_pipeline()).convert(collection, "default")
    second = SecOpsBackend(secops_udm_pipeline()).convert(collection, "default")
    assert (
        first
        == second
        == [
            '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "PROCESS_LAUNCH")'
            ' AND principal.hostname = "x" nocase'
        ]
    )


def test_second_pass_still_rejects_a_bad_own_value():
    collection = SigmaCollection.from_yaml(RULE.format(event_types="NOT_A_REAL_EVENT_TYPE"))
    for _ in range(2):
        with pytest.raises(SigmaTransformationError) as excinfo:
            SecOpsBackend(secops_udm_pipeline()).convert(collection, "default")
        assert str(excinfo.value) == (
            "event_types has a value that is not a UDM metadata.event_type: 'NOT_A_REAL_EVENT_TYPE'"
        )


def test_event_types_single_value_default():
    assert _convert("PROCESS_LAUNCH", "default") == [
        'metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "x" nocase'
    ]


def test_event_types_single_value_yara_l():
    assert _convert("PROCESS_LAUNCH", "yara_l") == [
        YARA_L_TEMPLATE.format(events='$event1.metadata.event_type = "PROCESS_LAUNCH"')
    ]


def test_event_types_list_default():
    # #21: a list used to raise TypeError. The names are written in sorted order (#3).
    assert _convert("[PROCESS_LAUNCH, NETWORK_CONNECTION]", "default") == [
        '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "PROCESS_LAUNCH")'
        ' AND principal.hostname = "x" nocase'
    ]


@pytest.mark.parametrize("name", ["ENTITY_RISK_CHANGE", "TRIAGE_AGENT_UPDATE_INVESTIGATION"])
def test_event_types_new_names_from_the_regenerated_schema(name):
    # #50: added to Google's page after the schema was first generated, rejected before PR #67.
    assert _convert(name, "default") == [f'metadata.event_type = "{name}" AND principal.hostname = "x" nocase']
    assert _convert(name, "yara_l") == [YARA_L_TEMPLATE.format(events=f'$event1.metadata.event_type = "{name}"')]


def test_event_types_list_of_the_new_names():
    names = "[TRIAGE_AGENT_UPDATE_INVESTIGATION, ENTITY_RISK_CHANGE]"
    assert _convert(names, "default") == [
        '(metadata.event_type = "ENTITY_RISK_CHANGE" OR metadata.event_type = "TRIAGE_AGENT_UPDATE_INVESTIGATION")'
        ' AND principal.hostname = "x" nocase'
    ]
    assert _convert(names, "yara_l") == [
        YARA_L_TEMPLATE.format(
            events='($event1.metadata.event_type = "ENTITY_RISK_CHANGE"'
            ' OR $event1.metadata.event_type = "TRIAGE_AGENT_UPDATE_INVESTIGATION")'
        )
    ]


def test_event_types_list_yara_l():
    assert _convert("[PROCESS_LAUNCH, NETWORK_CONNECTION]", "yara_l") == [
        YARA_L_TEMPLATE.format(
            events='($event1.metadata.event_type = "NETWORK_CONNECTION"'
            ' OR $event1.metadata.event_type = "PROCESS_LAUNCH")'
        )
    ]


def test_event_types_list_with_a_repeated_name_writes_it_once():
    assert _convert("[PROCESS_LAUNCH, PROCESS_LAUNCH]", "default") == [
        'metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "x" nocase'
    ]


def _postprocess(event_types: object, output_format: str) -> str:
    rule = SigmaRule.from_yaml(RULE.format(event_types="PROCESS_LAUNCH"))
    rule.custom_attributes["event_types"] = event_types
    transform = PrependMetadataPostprocessingTransformation()
    pipeline = ProcessingPipeline()
    pipeline.state["output_format"] = output_format
    transform._pipeline = pipeline
    return transform.apply(rule, "q")


def test_postprocessing_accepts_a_bare_string_and_drops_repeats():
    # Without the backend nothing records the query, so it keeps its parentheses; a single type has none (#102).
    assert _postprocess("A_TYPE", "default") == 'metadata.event_type = "A_TYPE" AND (q)'
    assert _postprocess(["B_TYPE", "A_TYPE", "B_TYPE"], "default") == (
        '(metadata.event_type = "A_TYPE" OR metadata.event_type = "B_TYPE") AND (q)'
    )


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (5, "Invalid UDM event types: 5"),
        (None, "Invalid UDM event types: None"),
        ({"A_TYPE": 1}, "Invalid UDM event types: {'A_TYPE': 1}"),
        ({"A_TYPE", 5}, "Invalid UDM event type: 5"),
        (["A_TYPE", None], "Invalid UDM event type: None"),
        ([["A_TYPE"]], "Invalid UDM event type: ['A_TYPE']"),
    ],
)
def test_postprocessing_rejects_values_that_are_not_strings(value, message):
    with pytest.raises(SigmaTransformationError) as excinfo:
        _postprocess(value, "default")
    assert str(excinfo.value) == message


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("bad", ['X") OR (a = "b', "lower", "A B", "", "A-B", "A\nB"])
def test_postprocessing_rejects_a_name_with_other_characters(bad, output_format):
    # The second guard: even if the pipeline's own check were skipped, nothing but A-Z, 0-9 and _ is written.
    with pytest.raises(SigmaTransformationError) as excinfo:
        _postprocess({"PROCESS_LAUNCH", bad}, output_format)
    assert str(excinfo.value) == f"Invalid UDM event type: {bad!r}"


def test_postprocessing_sorts_event_types():
    assert _postprocess({"B_TYPE", "A_TYPE", "C_TYPE"}, "default") == (
        '(metadata.event_type = "A_TYPE" OR metadata.event_type = "B_TYPE" OR metadata.event_type = "C_TYPE") AND (q)'
    )
    assert _postprocess({"B_TYPE", "A_TYPE", "C_TYPE"}, "yara_l") == (
        '$event1.metadata.event_type = "A_TYPE" OR $event1.metadata.event_type = "B_TYPE"'
        ' OR $event1.metadata.event_type = "C_TYPE"\n\nq'
    )


# Two rules with several event types: one from the pipeline's table (Security event 4663) and one from the rule's own
# `event_types`. Without sorting, the order of the event types in the query (both rules) and which field mapping wins
# (rule 2) depend on Python's string hashing.
HASH_ORDER_SCRIPT = """
import json
import sys

import sigma.backends.secops
from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline

ORDER_RULE = '''
title: t
status: test
logsource: {product: windows, service: security}
detection:
    sel:
        EventID: 4663
    condition: sel
'''
MAPPING_RULE = '''
title: t
status: test
event_types: [USER_LOGIN, REGISTRY_UNCATEGORIZED, PROCESS_LAUNCH, NETWORK_CONNECTION, FILE_CREATION]
logsource: {product: windows, service: security}
detection:
    sel:
        Image: a.exe
        User: u
        OriginalFileName: b
    condition: sel
'''
outputs = [
    SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule))[0]
    for rule in (ORDER_RULE, MAPPING_RULE)
]
print(
    json.dumps(
        {
            "module": sigma.backends.secops.__file__,
            "hash_randomization": sys.flags.hash_randomization,
            "probe": hash("probe"),
            "outputs": outputs,
        }
    )
)
"""

EXPECTED_ORDER_OUTPUT = (
    '(metadata.event_type = "FILE_OPEN" OR metadata.event_type = "PROCESS_OPEN"'
    ' OR metadata.event_type = "REGISTRY_UNCATEGORIZED" OR metadata.event_type = "USER_RESOURCE_ACCESS")'
    ' AND metadata.product_event_type = "4663" nocase'
)
# FILE_CREATION is the alphabetically first of the five event types, so its mappings win: Image becomes
# principal.process.file.full_path and OriginalFileName target.file.exif_info.original_file (PROCESS_LAUNCH would give
# target.process.file.full_path and target.process.file.exif_info.original_file). The file mappings have
# no User, so the next type that maps it, NETWORK_CONNECTION, wins for User: principal.user.userid (PROCESS_LAUNCH
# would give target.user.userid).
EXPECTED_MAPPING_OUTPUT = (
    '(metadata.event_type = "FILE_CREATION" OR metadata.event_type = "NETWORK_CONNECTION"'
    ' OR metadata.event_type = "PROCESS_LAUNCH" OR metadata.event_type = "REGISTRY_UNCATEGORIZED"'
    ' OR metadata.event_type = "USER_LOGIN") AND principal.process.file.full_path = "a.exe" nocase'
    ' AND principal.user.userid = "u" nocase AND target.file.exif_info.original_file = "b" nocase'
)

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
# Seeds for which the unsorted code from before the fix gives a different query for at least one of the two rules.
HASH_SEEDS = ["0", "1", "2", "3"]


def _run_with_hash_seed(seed: str) -> dict:
    """Convert both rules in a fresh Python process whose string hashing is set by `seed`."""
    # Hermetic: nothing git-related, and PYTHONHASHSEED is always set. No `-I` or `-E`, which would make the child
    # ignore PYTHONHASHSEED and PYTHONPATH. `-s` and `-P` keep user site-packages and the current directory off the
    # import path.
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env["PYTHONHASHSEED"] = seed
    env["PYTHONPATH"] = str(PACKAGE_ROOT)
    result = subprocess.run(
        [sys.executable, "-s", "-P", "-c", HASH_ORDER_SCRIPT],
        capture_output=True,
        text=True,
        check=True,
        env=env,
        cwd=PACKAGE_ROOT.parent,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("seed", HASH_SEEDS)
def test_event_type_order_and_mapping_do_not_depend_on_hashing(seed):
    result = _run_with_hash_seed(seed)
    # The child really ran this checkout, with the seed applied: seed 0 turns hash randomisation off.
    assert Path(result["module"]).is_relative_to(PACKAGE_ROOT / "sigma")
    assert result["hash_randomization"] == (0 if seed == "0" else 1)
    assert result["outputs"] == [EXPECTED_ORDER_OUTPUT, EXPECTED_MAPPING_OUTPUT]


def test_hash_seed_reaches_the_child_process():
    # The same seed gives the same string hash in two processes, and another seed gives another one. This would fail
    # if the child ignored PYTHONHASHSEED (for example under `python -I`).
    first = _run_with_hash_seed("1")["probe"]
    assert _run_with_hash_seed("1")["probe"] == first
    assert _run_with_hash_seed("2")["probe"] != first


def test_event_types_frozenset_value_is_checked():
    rule = SigmaRule.from_yaml(RULE.format(event_types="PROCESS_LAUNCH"))
    rule.custom_attributes["event_types"] = frozenset({"NOT_A_REAL_EVENT_TYPE"})
    with pytest.raises(SigmaTransformationError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert_rule(rule)
    assert (
        str(excinfo.value) == "event_types has a value that is not a UDM metadata.event_type: 'NOT_A_REAL_EVENT_TYPE'"
    )


@pytest.mark.parametrize("empty", [set(), []])
def test_event_types_empty_value_is_rejected(empty):
    rule = SigmaRule.from_yaml(RULE.format(event_types="PROCESS_LAUNCH"))
    rule.custom_attributes["event_types"] = empty
    with pytest.raises(SigmaTransformationError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert_rule(rule)
    assert str(excinfo.value) == "event_types must not be empty"


# A rule file can set any top-level key, and pySigma stores it in custom_attributes, and builds a Python set from a
# YAML `!!set`. So a rule can try to set whatever name the pipeline uses for its own bookkeeping.
@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("key", ["secops_rule_own_event_types", "_secops_own_event_types"])
def test_rule_cannot_skip_the_check_with_a_key_of_its_own(key, output_format):
    rule = f"""
title: t
status: test
{key}: null
event_types: !!set {{NOT_IN_ENUM: null}}
logsource: {{category: process_creation, product: windows}}
detection:
    sel:
        principal.hostname: x
    condition: sel
"""
    with pytest.raises(SigmaTransformationError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), output_format)
    assert str(excinfo.value) == "event_types has a value that is not a UDM metadata.event_type: 'NOT_IN_ENUM'"


@pytest.mark.parametrize("key", ["secops_rule_own_event_types", "_secops_own_event_types"])
def test_rule_key_named_like_the_bookkeeping_does_not_hide_its_own_value(key):
    rule = f"""
title: t
status: test
{key}: null
event_types: NETWORK_CONNECTION
logsource: {{category: process_creation, product: windows}}
detection:
    sel:
        principal.hostname: x
    condition: sel
"""
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule)) == [
        'metadata.event_type = "NETWORK_CONNECTION" AND principal.hostname = "x" nocase'
    ]


def test_internal_copy_is_not_in_to_dict_or_custom_attributes():
    rule = SigmaRule.from_yaml(RULE.format(event_types="PROCESS_LAUNCH"))
    before = rule.to_dict()
    SecOpsBackend(secops_udm_pipeline()).convert_rule(rule)
    after = rule.to_dict()
    assert "secops_rule_own_event_types" not in rule.custom_attributes
    assert "_secops_own_event_types" not in rule.custom_attributes
    assert "_secops_own_event_types" not in after
    assert "secops_rule_own_event_types" not in after
    # to_dict() shows the event types the pipeline stored and nothing else new.
    assert {k: v for k, v in after.items() if k != "event_types"} == {
        k: v for k, v in before.items() if k != "event_types"
    }


SOURCES = {
    "none": """
title: t
status: test
logsource: {category: unknown_category}
detection:
    sel:
        principal.hostname: x
    condition: sel
""",
    "own": RULE.format(event_types="[PROCESS_LAUNCH, NETWORK_CONNECTION]"),
    "logsource": """
title: t
status: test
logsource: {category: process_creation, product: windows}
detection:
    sel:
        principal.hostname: x
    condition: sel
""",
    "eventid": """
title: t
status: test
logsource: {product: windows, service: security}
detection:
    sel:
        EventID: 4663
    condition: sel
""",
}


def _fresh(source: str, output_format: str, prepend_metadata: bool) -> list[str]:
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=prepend_metadata))
    return backend.convert(SigmaCollection.from_yaml(source), output_format)


@pytest.mark.parametrize("prepend_metadata", [True, False])
@pytest.mark.parametrize("name", list(SOURCES))
@pytest.mark.parametrize("order", [["default"], ["default", "default"], ["default", "yara_l"], ["yara_l"]])
def test_converting_one_parsed_rule_again_matches_a_fresh_parse(name, order, prepend_metadata):
    # `yara_l` is always last: it adds the `$event1.` prefix to the rule's field names, so nothing can follow it.
    collection = SigmaCollection.from_yaml(SOURCES[name])
    for output_format in order:
        backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=prepend_metadata))
        assert backend.convert(collection, output_format) == _fresh(SOURCES[name], output_format, prepend_metadata)


@pytest.mark.parametrize("container", [list, set])
def test_changing_the_callers_object_after_the_first_conversion_has_no_effect(container):
    # The first value is kept (as a copy), so a later change to the object the caller still holds is not seen.
    rule = SigmaRule.from_yaml(RULE.format(event_types="PROCESS_LAUNCH"))
    own_value = container(["PROCESS_LAUNCH"])
    rule.custom_attributes["event_types"] = own_value
    expected = 'metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "x" nocase'
    assert SecOpsBackend(secops_udm_pipeline()).convert_rule(rule) == [expected]
    if isinstance(own_value, list):
        own_value[:] = ["NETWORK_CONNECTION"]
    else:
        own_value.clear()
        own_value.add("NETWORK_CONNECTION")
    assert SecOpsBackend(secops_udm_pipeline()).convert_rule(rule) == [expected]


# A rule with no event type (a log source the pipeline doesn't map) gets no metadata.event_type prefix: #4. An empty
# prefix used to be written as "() AND (...)", which is not valid UDM search.
UNMAPPED = """
title: t
status: test
logsource: {{category: nothing_mapped, product: nothing_mapped}}
detection:
    {detection}
"""
UNMAPPED_SELECTION = "sel: {principal.hostname: h}\n    condition: sel"
UNMAPPED_OR = "sel1: {principal.hostname: a}\n    sel2: {principal.ip: 1.2.3.4}\n    condition: sel1 or sel2"


def _convert_source(source: str, output_format: str, prepend_metadata: bool) -> list[str]:
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=prepend_metadata))
    return backend.convert(SigmaCollection.from_yaml(source), output_format)


def test_unmapped_log_source_writes_no_prefix_in_the_default_format():
    source = UNMAPPED.format(detection=UNMAPPED_SELECTION)
    assert _convert_source(source, "default", True) == ['principal.hostname = "h" nocase']


def test_unmapped_log_source_with_a_top_level_or_writes_no_prefix():
    source = UNMAPPED.format(detection=UNMAPPED_OR)
    assert _convert_source(source, "default", True) == [
        'principal.hostname = "a" nocase OR principal.ip = "1.2.3.4" nocase'
    ]


YARA_L_NO_TYPE_TEMPLATE = (
    'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n    {events}\n\n'
    "  condition:\n    $event1\n}}"
)


@pytest.mark.parametrize(
    ("detection", "output_format", "expected"),
    [
        pytest.param(
            UNMAPPED_SELECTION,
            "default",
            ['principal.hostname = "h" nocase'],
            id="selection-default",
        ),
        pytest.param(
            UNMAPPED_SELECTION,
            "yara_l",
            [YARA_L_NO_TYPE_TEMPLATE.format(events='$event1.principal.hostname = "h" nocase')],
            id="selection-yara_l",
        ),
        pytest.param(
            UNMAPPED_OR,
            "default",
            ['principal.hostname = "a" nocase OR principal.ip = "1.2.3.4" nocase'],
            id="or-default",
        ),
        pytest.param(
            UNMAPPED_OR,
            "yara_l",
            [
                YARA_L_NO_TYPE_TEMPLATE.format(
                    events='($event1.principal.hostname = "a" nocase OR any $event1.principal.ip = "1.2.3.4" nocase)'
                )
            ],
            id="or-yara_l",
        ),
    ],
)
def test_no_event_types_gives_the_same_output_as_prepend_metadata_false(detection, output_format, expected):
    source = UNMAPPED.format(detection=detection)
    assert _convert_source(source, output_format, False) == expected
    assert _convert_source(source, output_format, True) == expected


# The shape behind the 63 SigmaHQ rules that used to get "() AND": a Windows service log source with an EventID
# that the pipeline maps to no event type.
UNMAPPED_EVENT_ID = """
title: t
status: test
logsource: {product: windows, service: application}
detection:
    sel: {EventID: 99999, principal.hostname: h}
    condition: sel
"""


@pytest.mark.parametrize("prepend_metadata", [True, False])
def test_windows_service_with_an_unmapped_event_id_writes_no_prefix(prepend_metadata):
    assert _convert_source(UNMAPPED_EVENT_ID, "default", prepend_metadata) == [
        'metadata.product_event_type = "99999" nocase AND principal.hostname = "h" nocase'
    ]
    assert _convert_source(UNMAPPED_EVENT_ID, "yara_l", prepend_metadata) == [
        YARA_L_NO_TYPE_TEMPLATE.format(
            events='$event1.metadata.product_event_type = "99999" nocase AND $event1.principal.hostname = "h" nocase'
        )
    ]


def test_unmapped_log_source_yara_l_has_no_event_type_line():
    source = UNMAPPED.format(detection=UNMAPPED_SELECTION)
    assert _convert_source(source, "yara_l", True) == [
        'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
        '  events:\n    $event1.principal.hostname = "h" nocase'
        "\n\n  condition:\n    $event1\n}"
    ]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_typed_rule_still_gets_its_prefix(output_format):
    expected = {
        "default": ['metadata.event_type = "PROCESS_LAUNCH" AND principal.hostname = "x" nocase'],
        "yara_l": [
            'rule sigma_t {\n  meta:\n    rule_name = "t"\n    status = "test"\n\n  events:\n'
            '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n    $event1.principal.hostname = "x" nocase'
            "\n\n  condition:\n    $event1\n}"
        ],
    }[output_format]
    assert _convert("PROCESS_LAUNCH", output_format) == expected


# A converted rule is saved with `to_dict()` and converted again (#189). Each case is the rule's log source, an
# `event_types` line of its own or none, its detection item, the saved `event_types` (None for no key), the saved
# detection item and the query. The Windows Security event IDs are renamed by the field mappings, so a saved rule
# keeps their filter only because it saves the types.
SECURITY = "{product: windows, service: security}"
PROCESS_CREATION = "{category: process_creation, product: windows}"
UNKNOWN = "{category: unknown_category}"
HOST = "principal.hostname: x"
HOST_QUERY = 'principal.hostname = "x" nocase'
SAVED_CASES = {
    "none": (UNKNOWN, "", HOST, None, {"principal.hostname": "x"}, HOST_QUERY),
    "null": (UNKNOWN, "event_types: null", HOST, None, {"principal.hostname": "x"}, HOST_QUERY),
    "logsource": (
        PROCESS_CREATION,
        "",
        HOST,
        ["PROCESS_LAUNCH"],
        {"principal.hostname": "x"},
        'metadata.event_type = "PROCESS_LAUNCH" AND ' + HOST_QUERY,
    ),
    "one type from an event ID": (
        SECURITY,
        "",
        "EventID: 4692",
        ["STATUS_UPDATE"],
        {"metadata.product_event_type": 4692},
        'metadata.event_type = "STATUS_UPDATE" AND metadata.product_event_type = "4692" nocase',
    ),
    "several types from an event ID": (
        SECURITY,
        "",
        "EventID: 4663",
        ["FILE_OPEN", "PROCESS_OPEN", "REGISTRY_UNCATEGORIZED", "USER_RESOURCE_ACCESS"],
        {"metadata.product_event_type": 4663},
        EXPECTED_ORDER_OUTPUT,
    ),
    "own name": (
        PROCESS_CREATION,
        "event_types: NETWORK_CONNECTION",
        HOST,
        ["NETWORK_CONNECTION"],
        {"principal.hostname": "x"},
        'metadata.event_type = "NETWORK_CONNECTION" AND ' + HOST_QUERY,
    ),
    "own list": (
        PROCESS_CREATION,
        "event_types: [PROCESS_LAUNCH, NETWORK_CONNECTION, PROCESS_LAUNCH]",
        HOST,
        ["NETWORK_CONNECTION", "PROCESS_LAUNCH"],
        {"principal.hostname": "x"},
        '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "PROCESS_LAUNCH") AND ' + HOST_QUERY,
    ),
}


@pytest.mark.parametrize("name", list(SAVED_CASES))
def test_a_converted_rule_can_be_saved_and_converted_again(name):
    logsource, own, item, event_types, saved_item, query = SAVED_CASES[name]
    rule = SigmaRule.from_yaml(
        f"title: t\nstatus: test\n{own}\nlogsource: {logsource}\ndetection:\n  sel:\n    {item}\n  condition: sel\n"
    )
    assert SecOpsBackend(secops_udm_pipeline()).convert_rule(rule) == [query]

    saved = rule.to_dict()
    expected = {
        "title": "t",
        "status": "test",
        "logsource": yaml.safe_load(logsource),
        "detection": {"sel": saved_item, "condition": "sel"},
    }
    if event_types is not None:
        expected["event_types"] = event_types
    assert saved == expected

    for loaded in (json.loads(json.dumps(saved)), yaml.safe_load(yaml.safe_dump(saved))):
        assert loaded == expected
        assert SecOpsBackend(secops_udm_pipeline()).convert_rule(SigmaRule.from_dict(loaded)) == [query]


def test_a_converted_correlation_rule_is_saved_without_event_types():
    rules = collection(LOGIN, correlation())
    SecOpsBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    assert correlation_of(rules).to_dict() == {
        "title": "Correlated",
        "correlation": {
            "type": "event_count",
            "rules": ["login"],
            "timespan": "5m",
            "group-by": ["$event1.principal.ip"],
            "aliases": {},
            "condition": {"gte": 10},
        },
    }
