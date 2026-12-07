from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.postprocessing import (
    PrependMetadataPostprocessingTransformation,
    YaraLPostprocessingTransformation,
)
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule


def test_prepend_metadata_postprocessing():
    rule = SigmaRule.from_yaml(
        """
        title: Test Prepend Metadata
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine: mimikatz.exe
            condition: selection
        """
    )

    rule.custom_attributes["event_types"] = {"PROCESS_LAUNCH", "PROCESS_TERMINATION"}

    pipeline = ProcessingPipeline()
    transform = PrependMetadataPostprocessingTransformation()
    transform._pipeline = pipeline

    result = transform.apply(rule, "target.process.command_line = mimikatz.exe")
    assert result == (
        '(metadata.event_type = "PROCESS_LAUNCH" OR metadata.event_type = "PROCESS_TERMINATION")'
        " AND (target.process.command_line = mimikatz.exe)"
    )

    pipeline.state["output_format"] = "yara_l"
    result = transform.apply(rule, "target.process.command_line = mimikatz.exe")
    assert result == (
        '$event1.metadata.event_type = "PROCESS_LAUNCH" OR $event1.metadata.event_type = "PROCESS_TERMINATION"'
        "\n\ntarget.process.command_line = mimikatz.exe"
    )


def test_yara_l_meta_omits_unset_optional_fields():
    rule = SigmaRule.from_yaml(
        """
        title: Meta Omission Test
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine: valueA
            condition: sel
        """
    )

    pipeline = ProcessingPipeline()
    pipeline.state["output_format"] = "yara_l"

    transform = YaraLPostprocessingTransformation()
    transform._pipeline = pipeline

    result = transform.apply(rule, '$event1.target.process.command_line = "valueA"')

    assert result == (
        "rule meta_omission_test {\n"
        "  meta:\n"
        '    rule_name = "Meta Omission Test"\n'
        "\n"
        "  events:\n"
        '    ($event1.target.process.command_line = "valueA")\n'
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


def test_yara_l_meta_preserves_set_optional_fields():
    rule = SigmaRule.from_yaml(
        """
        title: Meta Complete Test
        id: 11111111-1111-1111-1111-111111111111
        status: test
        description: Test description
        author: Anwesh Mahapatra
        references:
            - https://example.com/ref1
            - https://example.com/ref2
        date: 2026-07-07
        tags:
            - attack.execution
            - attack.t1059
        level: high
        falsepositives:
            - Admin activity
            - Testing
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine: valueA
            condition: sel
        """
    )

    pipeline = ProcessingPipeline()
    pipeline.state["output_format"] = "yara_l"

    transform = YaraLPostprocessingTransformation()
    transform._pipeline = pipeline

    result = transform.apply(rule, '$event1.target.process.command_line = "valueA"')

    assert result == (
        "rule meta_complete_test {\n"
        "  meta:\n"
        '    rule_name = "Meta Complete Test"\n'
        '    id = "11111111-1111-1111-1111-111111111111"\n'
        '    status = "test"\n'
        '    description = "Test description"\n'
        '    author = "Anwesh Mahapatra"\n'
        '    reference = "https://example.com/ref1, https://example.com/ref2"\n'
        '    date = "2026-07-07"\n'
        '    tags = "attack.execution, attack.t1059"\n'
        '    severity = "High"\n'
        '    tactic = "TA0002"\n'
        '    technique = "T1059"\n'
        '    false_positives = "Admin activity, Testing"\n'
        "\n"
        "  events:\n"
        '    ($event1.target.process.command_line = "valueA")\n'
        "\n"
        "  outcome:\n"
        "    $risk_score = 80\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


def _convert_yara_l(rule_yaml: str) -> str:
    """Convert one rule to YARA-L through the full backend and SecOps pipeline."""
    backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())
    return backend.convert(SigmaCollection.from_yaml(rule_yaml), output_format="yara_l")[0]


def test_yara_l_full_output_with_all_meta_fields():
    """Pin the complete YARA-L text, so the template's layout and meta order can't change unnoticed."""
    result = _convert_yara_l(
        """
        title: Full Metadata Rule
        id: 0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7
        status: test
        description: Detects the full template
        references:
            - https://example.com/a
            - https://example.com/b
        author: Alice, Bob
        date: 2024-01-02
        tags:
            - attack.execution
            - attack.t1059.001
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|contains: mimikatz.exe
            condition: sel
        falsepositives:
            - Admin activity
            - Testing
        level: high
        """
    )

    assert result == (
        "rule full_metadata_rule {\n"
        "  meta:\n"
        '    rule_name = "Full Metadata Rule"\n'
        '    id = "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7"\n'
        '    status = "test"\n'
        '    description = "Detects the full template"\n'
        '    author = "Alice, Bob"\n'
        '    reference = "https://example.com/a, https://example.com/b"\n'
        '    date = "2024-01-02"\n'
        '    tags = "attack.execution, attack.t1059.001"\n'
        '    severity = "High"\n'
        '    tactic = "TA0002"\n'
        '    technique = "T1059.001"\n'
        '    false_positives = "Admin activity, Testing"\n'
        "\n"
        "  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        "    $event1.target.process.command_line = /mimikatz\\.exe/ nocase\n"
        "\n"
        "  outcome:\n"
        "    $risk_score = 80\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


def test_yara_l_full_output_with_only_a_title():
    """With no optional metadata, the meta section holds only the rule_name line."""
    result = _convert_yara_l(
        """
        title: Bare Rule
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|contains: mimikatz.exe
            condition: sel
        """
    )

    assert result == (
        "rule bare_rule {\n"
        "  meta:\n"
        '    rule_name = "Bare Rule"\n'
        "\n"
        "  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        "    $event1.target.process.command_line = /mimikatz\\.exe/ nocase\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


_BARE_RULE_YAML = """
        title: {title}
        logsource:
            category: process_creation
            product: windows
        detection:
            sel:
                CommandLine|contains: mimikatz.exe
            condition: sel
        """


def _bare_rule(name: str, title: str) -> str:
    return (
        f"rule {name} {{\n"
        "  meta:\n"
        f'    rule_name = "{title}"\n'
        "\n"
        "  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        "    $event1.target.process.command_line = /mimikatz\\.exe/ nocase\n"
        "\n"
        "  condition:\n"
        "    $event1\n"
        "}"
    )


def test_yara_l_rule_runs_from_rule_to_its_closing_brace():
    """#19: nothing comes before `rule` or after the closing `}`, not even a newline.

    sigma-cli 4.1.0 adds the final newline when it prints or writes one file (-o), and puts a blank line between
    rules; its --output-dir files end at the `}`: sigma-cli adds no newline there for any backend.
    """
    result = _convert_yara_l(_BARE_RULE_YAML.format(title="Bare Rule"))
    assert result == _bare_rule("bare_rule", "Bare Rule")
    assert result.startswith("rule ")
    assert result.endswith("}")


def test_each_yara_l_rule_in_a_collection_runs_from_rule_to_its_closing_brace():
    backend = SecOpsBackend(secops_udm_pipeline())
    collection = SigmaCollection.from_yaml(
        _BARE_RULE_YAML.format(title="First Rule") + "\n---\n" + _BARE_RULE_YAML.format(title="Second Rule")
    )
    results = backend.convert(collection, output_format="yara_l")
    assert results == [_bare_rule("first_rule", "First Rule"), _bare_rule("second_rule", "Second Rule")]
    for item in results:
        assert item.startswith("rule ")
        assert item.endswith("}")
