"""#136: a rule the backend can't express is reported as a SigmaFeatureNotSupportedByBackendError.

pySigma collects only SigmaError when `collect_errors` is on, which is what sigma-cli's `-s` option uses to skip a
rule (pySigma 2.4.1, sigma/conversion/base.py, the `except SigmaError` handlers in `convert_rule` and
`convert_correlation_rule`). Since 2.4.1, pySigma raises SigmaFeatureNotSupportedByBackendError itself for what it
can't write (a boolean on a text field), and that error is also a NotImplementedError. The backend's own plain
NotImplementedError raises (a keyword, a negated event type, a negated query expression) are translated by
`SecOpsBackend.convert_rule` into the same error type, with the original as its cause. For a correlation rule,
`SecOpsBackend.convert_correlation_rule` raises the error type directly, and adds the file and collects it itself. An
error that already has that type passes through unchanged, so a rule file is named once. The tests compare whole
messages and whole queries, in both output formats.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import QueryPostprocessingTransformation
from sigma.processing.transformations import PreprocessingTransformation, QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaRule

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

GOOD = """
title: good
logsource: {category: process_creation, product: windows}
detection:
  sel: {CommandLine: a}
  condition: sel
"""
GOOD_QUERY = {
    "default": ['metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = "a" nocase'],
    "yara_l": [
        'rule sigma_good {\n  meta:\n    rule_name = "good"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.target.process.command_line = "a" nocase\n\n  condition:\n    $event1\n}'
    ],
}

# One file for each way the backend, the pipeline or pySigma's base classes say "can't write this".
KEYWORD_ERROR = "Keyword searches (values without a field name) aren't supported by the SecOps backend"
NEGATED_EVENT_TYPE_ERROR = (
    "A negated EventType can't be converted: Sysmon's CreateKey and CreateValue, DeleteKey and DeleteValue, and "
    "SetValue and RenameKey each give one UDM event type, so excluding one would also exclude the other"
)
# Where each BAD_RULES error is raised: "backend" for the backend's own plain NotImplementedError, which
# convert_rule translates (so the error's cause is that NotImplementedError), "pysigma" for an error pySigma raises as
# a SigmaFeatureNotSupportedByBackendError itself, and "direct" for one the backend raises as that type (so neither
# has a cause).
ORIGIN = {
    "b_keyword.yml": "backend",
    "c_fieldref.yml": "direct",
    "d_negated_event_type.yml": "backend",
    "e_bool.yml": "pysigma",
    "f_negated_expression.yml": "backend",
    "g_correlation.yml": "direct",
}
# The backend refuses every correlation rule in the default format, and this one's type in yara_l.
CORRELATION_ERRORS = {
    "default": (
        "The SecOps backend converts correlation rules only to YARA-L rules, not to UDM searches: use the output format "
        "yara_l"
    ),
    "yara_l": (
        "The correlation type value_percentile can't be converted: YARA-L has no percentile function. value_median is "
        "the 50th percentile"
    ),
}
# Each rule and its message, the same in both formats or one for each.
BAD_RULES: dict[str, tuple[str, str | dict[str, str]]] = {
    "b_keyword.yml": (
        """
title: keyword
logsource: {category: process_creation, product: windows}
detection:
  sel: [abc]
  condition: sel
""",
        KEYWORD_ERROR,
    ),
    "c_fieldref.yml": (
        """
title: fieldref
logsource: {category: process_creation, product: windows}
detection:
  sel: {Image|fieldref|contains: ParentImage}
  condition: sel
""",
        "A field reference (|fieldref) can't be combined with |contains, |startswith or |endswith: the SecOps backend "
        "only compares whether two fields are equal",
    ),
    "d_negated_event_type.yml": (
        """
title: negated event type
logsource: {category: registry_set, product: windows}
detection:
  sel: {TargetObject: a}
  filter: {EventType: DeleteKey}
  condition: sel and not filter
""",
        NEGATED_EVENT_TYPE_ERROR,
    ),
    "e_bool.yml": (
        """
title: bool
logsource: {category: process_creation, product: windows}
detection:
  sel: {Image: true}
  condition: sel
""",
        "Boolean value True not supported by the backend.",
    ),
    "f_negated_expression.yml": (
        """
title: negated query expression
logsource: {category: process_creation, product: windows}
detection:
  sel: {Image|expand: '%admins%'}
  condition: not sel
""",
        "A negated SigmaQueryExpression condition isn't supported by the SecOps backend",
    ),
    "g_correlation.yml": (
        """
title: base
name: base_rule
logsource: {category: process_creation, product: windows}
detection:
  sel: {CommandLine: a}
  condition: sel
---
title: corr
correlation:
  type: value_percentile
  rules: [base_rule]
  group-by: [User]
  timespan: 5m
  condition: {gte: 5, field: CommandLine, percentile: 95}
""",
        CORRELATION_ERRORS,
    ),
}
UNMAPPED_FIELD_RULE = """
title: unmapped field
logsource: {category: process_creation, product: windows}
detection:
  sel: {Nope: a}
  condition: sel
"""


_CAUSES: dict[str, type[Exception] | None] = {"backend": NotImplementedError, "pysigma": None, "direct": None}


def _message(name: str, output_format: str) -> str:
    message = BAD_RULES[name][1]
    return message if isinstance(message, str) else message[output_format]


def _cause_type(error: BaseException) -> type[BaseException] | None:
    return None if error.__cause__ is None else type(error.__cause__)


def _write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")


@dataclass
class RaiseInPipeline(PreprocessingTransformation):
    """A pipeline transformation that can't handle a rule (the "applying processing pipeline" stage)."""

    def apply(self, rule: Any) -> None:
        raise NotImplementedError("the pipeline can't handle this rule")


@dataclass
class RaiseInPostprocessing(QueryPostprocessingTransformation):
    """A query postprocessing step that can't handle a query (the "finalizing query" stage)."""

    error: type[Exception] = NotImplementedError

    def apply(self, rule: Any, query: Any) -> Any:
        raise self.error("the postprocessing can't handle this query")


@dataclass
class RaiseInPipelineArgs(PreprocessingTransformation):
    """A pipeline transformation that raises NotImplementedError with the given arguments."""

    args: tuple[Any, ...] = ()

    def apply(self, rule: Any) -> None:
        raise NotImplementedError(*self.args)


@dataclass
class RaiseInPipelineWith(PreprocessingTransformation):
    error: type[Exception] = TypeError

    def apply(self, rule: Any) -> None:
        raise self.error("the pipeline has a bug")


def _backend(*extra: ProcessingPipeline, collect_errors: bool = False) -> SecOpsBackend:
    # The placeholder step turns |expand into a query expression, which the negated-expression rule needs.
    pipeline = secops_udm_pipeline() + ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %{id}"))]
    )
    for item in extra:
        pipeline += item
    backend = SecOpsBackend(pipeline)
    # Set after construction: pySigma annotates TextQueryBackend.__new__(cls, *args, **kwargs: dict[str, Any])
    # (base.py:1469), so pyright rejects the keyword. At runtime the two are equivalent.
    backend.collect_errors = collect_errors
    return backend


@FORMATS
@pytest.mark.parametrize("modifier", ["minute", "hour", "day", "week", "month", "year"])
def test_timestamp_modifier_rejects_a_whole_field_comparison(modifier: str, output_format: str):
    # A timestamp part is a SigmaNumber, but testing the hour is different from testing the whole timestamp (#64).
    text = GOOD.replace("CommandLine: a", f"metadata.event_timestamp|{modifier}: 1")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend().convert(SigmaCollection.from_yaml(text), output_format)
    assert str(excinfo.value) == f"The SecOps backend doesn't support the timestamp modifier |{modifier}"


@FORMATS
def test_collect_errors_skips_a_timestamp_comparison_and_keeps_the_next_rule(tmp_path: Path, output_format: str):
    bad = GOOD.replace("title: good", "title: calendar").replace(
        "CommandLine: a", "metadata.event_timestamp|hour|gt: 6"
    )
    _write(tmp_path, {"bad.yml": bad, "good.yml": GOOD})
    collection = SigmaCollection.load_ruleset([tmp_path / "bad.yml", tmp_path / "good.yml"])
    assert [rule.title for rule in collection.rules] == ["calendar", "good"]
    backend = _backend(collect_errors=True)
    assert backend.convert(collection, output_format) == GOOD_QUERY[output_format]
    [(rule, error)] = backend.errors
    assert rule.title == "calendar"
    assert type(error) is SigmaFeatureNotSupportedByBackendError
    assert str(error) == f"The SecOps backend doesn't support the timestamp modifier |hour in {tmp_path / 'bad.yml'}"


@FORMATS
def test_a_directory_run_skips_each_unsupported_rule_and_converts_the_rest(tmp_path: Path, output_format: str):
    _write(tmp_path, {"z_good.yml": GOOD, "a_unmapped.yml": UNMAPPED_FIELD_RULE})
    _write(tmp_path, {name: text for name, (text, _) in BAD_RULES.items()})
    backend = _backend(collect_errors=True)
    queries = backend.convert(SigmaCollection.load_ruleset([tmp_path]), output_format)
    assert queries == GOOD_QUERY[output_format]
    collected = {Path(str(rule.source)).name: error for rule, error in backend.errors}
    assert sorted(collected) == sorted(["a_unmapped.yml", *BAD_RULES])
    for name in BAD_RULES:
        error = collected[name]
        assert type(error) is SigmaFeatureNotSupportedByBackendError
        assert error.source is not None and error.source.path == tmp_path / name
        assert str(error) == f"{_message(name, output_format)} in {tmp_path / name}"
        assert _cause_type(error) is _CAUSES[ORIGIN[name]]
    # An error that was already a SigmaError keeps its own type.
    unmapped = collected["a_unmapped.yml"]
    assert type(unmapped).__name__ == "InvalidUDMFieldError"
    assert str(unmapped) == (
        f"Field 'Nope' isn't a UDM field, and the secops_udm pipeline didn't map it to one in "
        f"{tmp_path / 'a_unmapped.yml'}"
    )


@FORMATS
@pytest.mark.parametrize("name", list(BAD_RULES))
def test_without_collect_errors_the_error_is_raised_with_its_origin_as_its_cause(
    tmp_path: Path, name: str, output_format: str
):
    _write(tmp_path, {name: BAD_RULES[name][0]})
    backend = _backend()
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(SigmaCollection.load_ruleset([tmp_path]), output_format)
    assert type(excinfo.value) is SigmaFeatureNotSupportedByBackendError
    assert str(excinfo.value) == f"{_message(name, output_format)} in {tmp_path / name}"
    assert _cause_type(excinfo.value) is _CAUSES[ORIGIN[name]]
    assert backend.errors == []


class PipelineLimitError(SigmaFeatureNotSupportedByBackendError):
    """A subclass of the error, as a pipeline step from another package might raise."""


@dataclass
class RaiseSigmaFeatureError(PreprocessingTransformation):
    """A pipeline transformation that raises a SigmaFeatureNotSupportedByBackendError subclass without a source."""

    def apply(self, rule: Any) -> None:
        raise PipelineLimitError("the pipeline step can't express this rule")


@FORMATS
@pytest.mark.parametrize("collect_errors", [False, True], ids=["raising", "collecting"])
def test_an_error_pysigma_can_already_collect_passes_through_unchanged(
    tmp_path: Path, output_format: str, collect_errors: bool
):
    _write(tmp_path, {"rule.yml": GOOD})
    backend = _backend(ProcessingPipeline([ProcessingItem(RaiseSigmaFeatureError())]), collect_errors=collect_errors)
    expected = f"the pipeline step can't express this rule in {tmp_path / 'rule.yml'}"
    collection = SigmaCollection.load_ruleset([tmp_path])
    if collect_errors:
        assert backend.convert(collection, output_format) == []
        assert [(type(error), str(error)) for _, error in backend.errors] == [(PipelineLimitError, expected)]
    else:
        with pytest.raises(PipelineLimitError) as excinfo:
            backend.convert(collection, output_format)
        assert str(excinfo.value) == expected
        assert excinfo.value.__cause__ is None
        assert backend.errors == []


@FORMATS
@pytest.mark.parametrize(
    ("pipeline", "stage"),
    [
        pytest.param(
            ProcessingPipeline([ProcessingItem(RaiseInPipeline())]),
            "applying processing pipeline on",
            id="pipeline",
        ),
        pytest.param(ProcessingPipeline(), "converting", id="conversion"),
        pytest.param(
            ProcessingPipeline(postprocessing_items=[QueryPostprocessingItem(RaiseInPostprocessing())]),
            "finalizing query for",
            id="finalizing",
        ),
    ],
)
@pytest.mark.parametrize("with_file", [True, False], ids=["file-source", "no-source"])
def test_the_suffix_pysigma_adds_is_removed_at_each_stage(
    tmp_path: Path, pipeline: ProcessingPipeline, stage: str, with_file: bool, output_format: str
):
    # The conversion stage fails on a keyword; the other two stages fail in the test transformations.
    text = BAD_RULES["b_keyword.yml"][0] if stage == "converting" else GOOD
    expected_message = {
        "applying processing pipeline on": "the pipeline can't handle this rule",
        "converting": KEYWORD_ERROR,
        "finalizing query for": "the postprocessing can't handle this query",
    }[stage]
    if with_file:
        _write(tmp_path, {"rule.yml": text})
        collection = SigmaCollection.load_ruleset([tmp_path])
        expected = f"{expected_message} in {tmp_path / 'rule.yml'}"
    else:
        collection = SigmaCollection.from_yaml(text)
        expected = expected_message
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(pipeline).convert(collection, output_format)
    assert str(excinfo.value) == expected
    # The original error still carries pySigma's suffix, so its cause is the unedited error.
    source = tmp_path / "rule.yml" if with_file else None
    assert str(excinfo.value.__cause__) == f"{expected_message} (while {stage} rule {source})"


@FORMATS
def test_convert_rule_called_directly_reports_the_error_too(output_format: str):
    rule = SigmaRule.from_yaml(BAD_RULES["b_keyword.yml"][0])
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend().convert_rule(rule, output_format)
    assert str(excinfo.value) == KEYWORD_ERROR

    collecting = _backend(collect_errors=True)
    rule = SigmaRule.from_yaml(BAD_RULES["b_keyword.yml"][0])
    assert collecting.convert_rule(rule, output_format) == []
    assert [(r, str(e)) for r, e in collecting.errors] == [(rule, KEYWORD_ERROR)]


@FORMATS
def test_a_correlation_rule_is_reported_through_convert(output_format: str):
    text = BAD_RULES["g_correlation.yml"][0]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend().convert(SigmaCollection.from_yaml(text), output_format)
    assert str(excinfo.value) == CORRELATION_ERRORS[output_format]
    # The backend raises this error type directly, so it has no cause.
    assert excinfo.value.__cause__ is None

    collecting = _backend(collect_errors=True)
    assert collecting.convert(SigmaCollection.from_yaml(text), output_format) == []
    assert [str(error) for _, error in collecting.errors] == [CORRELATION_ERRORS[output_format]]


@FORMATS
@pytest.mark.parametrize("collect_errors", [False, True])
def test_only_not_implemented_error_is_translated(output_format: str, collect_errors: bool):
    pipeline = ProcessingPipeline([ProcessingItem(RaiseInPipelineWith(TypeError))])
    backend = _backend(pipeline, collect_errors=collect_errors)
    with pytest.raises(TypeError) as excinfo:
        backend.convert(SigmaCollection.from_yaml(GOOD), output_format)
    assert str(excinfo.value) == "the pipeline has a bug (while applying processing pipeline on rule None)"
    assert backend.errors == []

    finalizing = ProcessingPipeline(postprocessing_items=[QueryPostprocessingItem(RaiseInPostprocessing(TypeError))])
    backend = _backend(finalizing, collect_errors=collect_errors)
    with pytest.raises(TypeError) as excinfo:
        backend.convert(SigmaCollection.from_yaml(GOOD), output_format)
    assert str(excinfo.value) == "the postprocessing can't handle this query (while finalizing query for rule None)"
    assert backend.errors == []


@FORMATS
def test_a_message_that_ends_like_a_suffix_keeps_that_text_and_loses_only_the_added_suffix(output_format: str):
    own = "no support (while converting rule None)"
    pipeline = ProcessingPipeline([ProcessingItem(RaiseInPipelineArgs((own,)))])
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(pipeline).convert(SigmaCollection.from_yaml(GOOD), output_format)
    assert str(excinfo.value) == own
    assert str(excinfo.value.__cause__) == f"{own} (while applying processing pipeline on rule None)"


@FORMATS
def test_an_error_with_several_arguments_is_reported_unedited(output_format: str):
    pipeline = ProcessingPipeline([ProcessingItem(RaiseInPipelineArgs(("a", "b")))])
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend(pipeline).convert(SigmaCollection.from_yaml(GOOD), output_format)
    assert str(excinfo.value) == "('a (while applying processing pipeline on rule None)', 'b')"
