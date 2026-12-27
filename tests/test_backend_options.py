"""The backend option prepend_metadata, and the error for an option the backend doesn't know (#117)."""

from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import SetStateTransformation
from sigma.rule import SigmaRule
from tests.correlation_helpers import LOGIN, PROCESS, collection, correlation, expected_rule

FORMATS = ["default", "yara_l"]

SEVERAL_TYPES = """
title: Several
logsource: {category: authentication}
event_types: [USER_LOGOUT, USER_LOGIN]
detection:
  sel: {metadata.product_event_type: '4625'}
  condition: sel
"""

WITH_FILTER = {
    ("ordinary", "default"): (
        'metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = "whoami" nocase'
    ),
    ("ordinary", "yara_l"): """rule sigma_process {
  meta:
    rule_name = "Process"
    name = "process"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    $event1.target.process.command_line = "whoami" nocase

  condition:
    $event1
}""",
    ("several", "default"): (
        '(metadata.event_type = "USER_LOGIN" OR metadata.event_type = "USER_LOGOUT") AND '
        'metadata.product_event_type = "4625" nocase'
    ),
    ("several", "yara_l"): """rule sigma_several {
  meta:
    rule_name = "Several"

  events:
    ($event1.metadata.event_type = "USER_LOGIN" OR $event1.metadata.event_type = "USER_LOGOUT")
    $event1.metadata.product_event_type = "4625" nocase

  condition:
    $event1
}""",
    ("correlation", "yara_l"): expected_rule(
        [
            '$event1.metadata.event_type = "USER_LOGIN"',
            '$event1.metadata.product_event_type = "4625" nocase',
            "$group_principal_ip = $event1.principal.ip",
        ],
        "#event1 >= 10",
    ),
}

WITHOUT_FILTER = {
    ("ordinary", "default"): 'target.process.command_line = "whoami" nocase',
    ("ordinary", "yara_l"): """rule sigma_process {
  meta:
    rule_name = "Process"
    name = "process"

  events:
    $event1.target.process.command_line = "whoami" nocase

  condition:
    $event1
}""",
    ("several", "default"): 'metadata.product_event_type = "4625" nocase',
    ("several", "yara_l"): """rule sigma_several {
  meta:
    rule_name = "Several"

  events:
    $event1.metadata.product_event_type = "4625" nocase

  condition:
    $event1
}""",
    ("correlation", "yara_l"): expected_rule(
        ['$event1.metadata.product_event_type = "4625" nocase', "$group_principal_ip = $event1.principal.ip"],
        "#event1 >= 10",
    ),
}

RULES = {"ordinary": [PROCESS], "several": [SEVERAL_TYPES], "correlation": [LOGIN, correlation()]}


def _convert(backend: SecOpsBackend, kind: str, output_format: str) -> list[str]:
    return backend.convert(collection(*RULES[kind]), output_format)


@pytest.mark.parametrize(("kind", "output_format"), list(WITH_FILTER))
@pytest.mark.parametrize(
    ("value", "written"),
    [
        (None, True),
        (True, True),
        (1, True),
        ("true", True),
        ("TRUE", True),
        ("True", True),
        (False, False),
        (0, False),
        ("false", False),
        ("FALSE", False),
        ("False", False),
    ],
)
def test_the_option_decides_whether_the_filter_is_written(value: Any, written: bool, kind: str, output_format: str):
    backend = SecOpsBackend(secops_udm_pipeline(), prepend_metadata=value)
    expected = WITH_FILTER if written else WITHOUT_FILTER
    assert _convert(backend, kind, output_format) == [expected[kind, output_format]]


@pytest.mark.parametrize(("kind", "output_format"), list(WITH_FILTER))
@pytest.mark.parametrize("argument", [True, False])
@pytest.mark.parametrize("option", [True, False, None])
def test_the_option_wins_over_the_pipeline_argument(option: bool | None, argument: bool, kind: str, output_format: str):
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=argument), prepend_metadata=option)
    written = argument if option is None else option
    expected = WITH_FILTER if written else WITHOUT_FILTER
    assert _convert(backend, kind, output_format) == [expected[kind, output_format]]


@pytest.mark.parametrize(("kind", "output_format"), list(WITH_FILTER))
@pytest.mark.parametrize("state", [True, False])
@pytest.mark.parametrize("option", [True, False, None])
def test_the_option_wins_over_a_state_an_earlier_step_set(
    option: bool | None, state: bool, kind: str, output_format: str
):
    earlier = ProcessingPipeline([ProcessingItem(SetStateTransformation("prepend_metadata", state))])
    backend = SecOpsBackend(earlier + secops_udm_pipeline(), prepend_metadata=option)
    written = state if option is None else option
    expected = WITH_FILTER if written else WITHOUT_FILTER
    assert _convert(backend, kind, output_format) == [expected[kind, output_format]]


def test_one_backend_keeps_the_option_for_both_formats():
    backend = SecOpsBackend(secops_udm_pipeline(), prepend_metadata=False)
    for output_format in ["default", "yara_l", "default"]:
        assert _convert(backend, "ordinary", output_format) == [WITHOUT_FILTER["ordinary", output_format]]


@pytest.mark.parametrize("output_format", FORMATS)
def test_convert_rule_called_directly_uses_the_option(output_format: str):
    backend = SecOpsBackend(secops_udm_pipeline(), prepend_metadata=False)
    rule = SigmaRule.from_yaml(PROCESS)
    assert backend.convert_rule(rule, output_format) == [WITHOUT_FILTER["ordinary", output_format]]


@pytest.mark.parametrize("value", [False, "false"])
def test_the_pipeline_can_be_passed_by_position_and_collect_errors_with_it(value: Any):
    backend = SecOpsBackend(secops_udm_pipeline(), True, prepend_metadata=value)
    assert backend.collect_errors is True
    assert _convert(backend, "ordinary", "default") == [WITHOUT_FILTER["ordinary", "default"]]


def _parameter_sigma_cli_reports(error: TypeError) -> str:
    """What sigma-cli shows as the unsupported parameter, as sigma/cli/convert.py in sigma-cli 4.2.0 takes it."""
    return str(error).split("'")[1]


@pytest.mark.parametrize(
    ("options", "messages", "reported"),
    [
        (
            {"prepend_metdata": "false"},
            # Newer Python versions add the suggestion.
            [
                "SecOpsBackend.__init__() got an unexpected keyword argument 'prepend_metdata'",
                "SecOpsBackend.__init__() got an unexpected keyword argument 'prepend_metdata'. "
                "Did you mean 'prepend_metadata'?",
            ],
            "prepend_metdata",
        ),
        (
            {"index": "main"},
            ["SecOpsBackend.__init__() got an unexpected keyword argument 'index'"],
            "index",
        ),
    ],
)
def test_an_unknown_option_is_an_error(options: dict[str, Any], messages: list[str], reported: str):
    with pytest.raises(TypeError) as error:
        SecOpsBackend(secops_udm_pipeline(), **options)
    assert str(error.value) in messages
    assert _parameter_sigma_cli_reports(error.value) == reported


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("maybe", "maybe"),
        ("", ""),
        ("yes", "yes"),
        (" false", " false"),
        (2, "2"),
        (-1, "-1"),
        (1.0, "1.0"),
        (0.0, "0.0"),
        # sigma-cli passes a list for an option given twice.
        (["false", "true"], "false, true"),
        (["false", "false"], "false, false"),
        ([1, 0], "1, 0"),
        ({}, "{}"),
    ],
)
def test_a_value_other_than_true_or_false_is_an_error(value: Any, shown: str):
    with pytest.raises(TypeError) as error:
        SecOpsBackend(secops_udm_pipeline(), prepend_metadata=value)
    assert str(error.value) == f"SecOpsBackend() cannot use 'prepend_metadata={shown}': the value must be true or false"
    assert _parameter_sigma_cli_reports(error.value) == f"prepend_metadata={shown}"


def test_a_pipeline_file_reads_its_own_values_from_vars():
    # The example on docs/usage.md.
    site = ProcessingPipeline.from_yaml("""
vars:
  site: berlin
postprocessing:
  - type: template
    template: 'principal.namespace = "{{ pipeline.vars.site }}" AND ({{ query }})'
""")
    backend = SecOpsBackend(secops_udm_pipeline() + site)
    assert _convert(backend, "ordinary", "default") == [
        'principal.namespace = "berlin" AND (metadata.event_type = "PROCESS_LAUNCH" AND '
        'target.process.command_line = "whoami" nocase)'
    ]
