"""#136: a rule the backend can't express is reported as a SigmaFeatureNotSupportedByBackendError.

pySigma collects only SigmaError when `collect_errors` is on, which is what sigma-cli's `-s` option uses to skip a
rule (pySigma 2.4.1, sigma/conversion/base.py, the `except SigmaError` handlers in `convert_rule` and
`convert_correlation_rule`). The backend and its pipeline raise SigmaFeatureNotSupportedByBackendError for what they
can't write, and pySigma does too (a boolean on a text field). pySigma adds the rule's file. Any other exception,
a plain NotImplementedError from someone else's pipeline step included, is left to pySigma, which doesn't collect it.
The tests compare whole messages and whole queries, in both output formats.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionItem, ConditionNOT
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import QueryPostprocessingTransformation
from sigma.processing.transformations import PreprocessingTransformation, QueryExpressionPlaceholderTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaType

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
        (
            "A negated query expression on the field 'target.process.file.full_path' isn't supported by the SecOps "
            "backend. Under "
            '"not" it writes only a data table or reference list lookup, with exactly the text "{field} in %{id}", '
            '"{field} in regex %{id}" (either can end in " nocase") or "{field} in cidr %{id}", and a list name of '
            'ASCII letters, digits and "_", with at most one "." before a column name'
        ),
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


def _message(name: str, output_format: str) -> str:
    message = BAD_RULES[name][1]
    return message if isinstance(message, str) else message[output_format]


def _write(directory: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")


@dataclass
class RaiseInPipeline(PreprocessingTransformation):
    """A pipeline transformation that raises the given error."""

    error: type[Exception] = NotImplementedError

    def apply(self, rule: Any) -> None:
        raise self.error("the pipeline can't handle this rule")


@dataclass
class RaiseInPostprocessing(QueryPostprocessingTransformation):
    """A query postprocessing step that raises the given error."""

    error: type[Exception] = NotImplementedError

    def apply(self, rule: Any, query: Any) -> Any:
        raise self.error("the postprocessing can't handle this query")


def _backend(*extra: ProcessingPipeline, collect_errors: bool = False) -> SecOpsBackend:
    # The placeholder step turns |expand into a query expression, which the negated-expression rule needs.
    pipeline = secops_udm_pipeline() + ProcessingPipeline(
        [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = %{id}"))]
    )
    for item in extra:
        pipeline += item
    return SecOpsBackend(pipeline, collect_errors=collect_errors)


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
        assert error.__cause__ is None
    # An error that was already a SigmaError keeps its own type.
    unmapped = collected["a_unmapped.yml"]
    assert type(unmapped).__name__ == "InvalidUDMFieldError"
    assert str(unmapped) == (
        f"Field 'Nope' isn't a UDM field, and the secops_udm pipeline didn't map it to one in "
        f"{tmp_path / 'a_unmapped.yml'}"
    )


@FORMATS
@pytest.mark.parametrize("name", list(BAD_RULES))
def test_without_collect_errors_the_error_is_raised_naming_the_file(tmp_path: Path, name: str, output_format: str):
    _write(tmp_path, {name: BAD_RULES[name][0]})
    backend = _backend()
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        backend.convert(SigmaCollection.load_ruleset([tmp_path]), output_format)
    assert type(excinfo.value) is SigmaFeatureNotSupportedByBackendError
    assert str(excinfo.value) == f"{_message(name, output_format)} in {tmp_path / name}"
    assert excinfo.value.__cause__ is None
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
    assert excinfo.value.__cause__ is None

    collecting = _backend(collect_errors=True)
    assert collecting.convert(SigmaCollection.from_yaml(text), output_format) == []
    assert [str(error) for _, error in collecting.errors] == [CORRELATION_ERRORS[output_format]]


@FORMATS
@pytest.mark.parametrize("collect_errors", [False, True])
@pytest.mark.parametrize("error_type", [NotImplementedError, TypeError])
def test_another_exception_from_a_step_passes_through_as_pysigma_leaves_it(
    error_type: type[Exception], collect_errors: bool, output_format: str
):
    # pySigma adds the stage and the rule's file to the message and raises the same error again.
    pipeline = ProcessingPipeline([ProcessingItem(RaiseInPipeline(error_type))])
    backend = _backend(pipeline, collect_errors=collect_errors)
    with pytest.raises(error_type) as excinfo:
        backend.convert(SigmaCollection.from_yaml(GOOD), output_format)
    assert type(excinfo.value) is error_type
    assert str(excinfo.value) == "the pipeline can't handle this rule (while applying processing pipeline on rule None)"
    assert backend.errors == []

    finalizing = ProcessingPipeline(postprocessing_items=[QueryPostprocessingItem(RaiseInPostprocessing(error_type))])
    backend = _backend(finalizing, collect_errors=collect_errors)
    with pytest.raises(error_type) as excinfo:
        backend.convert(SigmaCollection.from_yaml(GOOD), output_format)
    assert type(excinfo.value) is error_type
    assert str(excinfo.value) == "the postprocessing can't handle this query (while finalizing query for rule None)"
    assert backend.errors == []


# A Sigma filter kept in its own file is merged into the rule it names. The pipeline's checks on a detection item give
# the error the item's location. That is the filter's file as long as no earlier step has parsed the condition, which
# gives every item the rule file's location. No step parses it for this rule.
FILTERED_RULE = """
title: filtered
id: 5013198d-c4e5-4ed5-8d0b-3f7f7e2b6f1a
logsource: {category: process_creation, product: windows}
detection:
  sel: {CommandLine: a}
  condition: sel
"""
FILTER = """
title: filter
logsource: {category: process_creation, product: windows}
filter:
  rules: [5013198d-c4e5-4ed5-8d0b-3f7f7e2b6f1a]
  selection: SELECTION
  condition: not selection
"""


@FORMATS
@pytest.mark.parametrize(
    ("selection", "message"),
    [
        ("{nosuchfield: a}", "Field 'nosuchfield' isn't a UDM field, and the secops_udm pipeline didn't map it to one"),
        (
            "{IntegrityLevel: x}",
            (
                "The value 'x' can't be used on 'target.process.integrity_level_rid': write an integrity level name "
                "(Untrusted, Low, Medium, High, System, Protected), a SID (S-1-16-0, S-1-16-4096, S-1-16-8192, "
                "S-1-16-8448, S-1-16-12288, S-1-16-16384, S-1-16-20480) or the RID as a number, without wildcards or "
                "the cased modifier"
            ),
        ),
        (
            "{Hashes: 'FOO=1'}",
            (
                "The hash value 'FOO=1' names the algorithm 'FOO', which the SecOps backend can't search for: UDM "
                "keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in "
                "target.process.file.file_metadata.pe.import_hash"
            ),
        ),
    ],
    ids=["unknown-field", "integrity-level", "hash-algorithm"],
)
def test_an_error_caused_by_a_filter_in_its_own_file_names_that_file(
    tmp_path: Path, selection: str, message: str, output_format: str
):
    _write(tmp_path, {"rule.yml": FILTERED_RULE, "filter.yml": FILTER.replace("SELECTION", selection)})
    with pytest.raises(SigmaError) as excinfo:
        _backend().convert(SigmaCollection.load_ruleset([tmp_path]), output_format)
    assert str(excinfo.value) == f"{message} in {tmp_path / 'filter.yml'}"


class UnknownValue(SigmaType):
    """A value type that neither pySigma nor this package has."""


@dataclass
class PutUnknownValue(PreprocessingTransformation):
    """A pipeline transformation that replaces the rule's value with an UnknownValue."""

    def apply(self, rule: Any) -> None:
        item = rule.detection.detections["sel"].detection_items[0]
        assert isinstance(item, SigmaDetectionItem)
        item.value = [UnknownValue(None)]


@FORMATS
@pytest.mark.parametrize("collect_errors", [False, True], ids=["raising", "collecting"])
def test_a_value_type_the_backend_does_not_have_is_unsupported(
    tmp_path: Path, collect_errors: bool, output_format: str
):
    _write(tmp_path, {"rule.yml": GOOD})
    backend = _backend(ProcessingPipeline([ProcessingItem(PutUnknownValue())]), collect_errors=collect_errors)
    collection = SigmaCollection.load_ruleset([tmp_path])
    field = {"default": "target.process.command_line", "yara_l": "$event1.target.process.command_line"}[output_format]
    expected = (
        f"A UnknownValue value isn't supported by the SecOps backend (field {field!r}) in {tmp_path / 'rule.yml'}"
    )
    if collect_errors:
        assert backend.convert(collection, output_format) == []
        assert [(type(error), str(error)) for _, error in backend.errors] == [
            (SigmaFeatureNotSupportedByBackendError, expected)
        ]
    else:
        with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
            backend.convert(collection, output_format)
        assert str(excinfo.value) == expected
        assert backend.errors == []


class UnknownCondition(ConditionItem):
    """A kind of condition that neither pySigma nor this package has."""


def test_a_negated_condition_type_the_backend_does_not_have_is_unsupported():
    # The condition tree is parsed from the rule's text during conversion, so a pipeline step has no ordinary way to put
    # this type into it. The public writer is called directly, which doesn't use the output format or collect_errors.
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _backend().convert_condition(ConditionNOT([UnknownCondition([])]), ConversionState())
    assert str(excinfo.value) == "A negated UnknownCondition condition isn't supported by the SecOps backend"
