"""Backends in different threads can convert at once, and a change to the output format pipelines takes effect.

pySigma's + detaches each step from the pipeline it belonged to and attaches it to the combined one, on every
conversion, and raises "Pipeline for processing item was already set." when another conversion attached the same step
in between. SecOpsBackend.init_processing_pipeline gives each conversion its own copies of this package's output
format steps, and reads the class's table each time. The tests of simultaneous conversions run a second backend at
exactly the points where the first one's steps are detached, in one thread, so they don't depend on timing.
"""

from collections import defaultdict
from collections.abc import Callable
from types import MappingProxyType
from typing import cast

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conversion.base import Backend
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.transformations import DropEmptyTextTransformation
from sigma.pipelines.secops.yara_l import yara_l_pipeline
from sigma.policy import SigmaPolicy
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.finalization import ConcatenateQueriesFinalizer
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import EmbedQueryTransformation
from sigma.rule import SigmaRule
from tests.pipeline_helpers import RemoveText

FORMATS = ("default", "yara_l")
RULE = """
title: {title}
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: {value}
    condition: sel
"""


def _rules(title: str, value: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(RULE.format(title=title, value=value))


def _expected(title: str, value: str, output_format: str) -> list[str]:
    if output_format != "yara_l":
        return [f'metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = "{value}" nocase']
    return [
        f'rule sigma_{title} {{\n  meta:\n    rule_name = "{title}"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        f'    $event1.target.process.command_line = "{value}" nocase\n\n  condition:\n    $event1\n}}'
    ]


def _remove_q() -> ProcessingItem:
    """A step whose effect shows in the output: the value "abcQ" becomes "abc"."""
    return ProcessingItem(RemoveText("Q"), identifier="remove_q")


CLASS_TABLE = SecOpsBackend.output_format_processing_pipeline


class Plain(SecOpsBackend):
    pass


class InitWithSuper(SecOpsBackend):
    def __init__(self, processing_pipeline=None, **kwargs):
        super().__init__(processing_pipeline, **kwargs)
        self.extra = 1


class InitWithoutSuper(SecOpsBackend):
    def __init__(self, processing_pipeline=None):
        self.processing_pipeline = processing_pipeline
        self.errors = []
        self.collect_errors = False
        self.backend_options = {}


class ExtendedTable(SecOpsBackend):
    formats = {**SecOpsBackend.formats, "added": "UDM queries without the letter Q"}
    output_format_processing_pipeline = {**CLASS_TABLE, "added": ProcessingPipeline([_remove_q()])}
    finalize_query_added = SecOpsBackend.finalize_query_default
    finalize_output_added = SecOpsBackend.finalize_output_default


class BuiltWithPlus(SecOpsBackend):
    output_format_processing_pipeline = {
        name: ProcessingPipeline(vars={"a": 1}) + pipeline for name, pipeline in CLASS_TABLE.items()
    }


class WithDefaultDict(SecOpsBackend):
    output_format_processing_pipeline = defaultdict(ProcessingPipeline, CLASS_TABLE)


class WithMappingProxy(SecOpsBackend):
    # pySigma's annotation says dict, but it only ever looks a format up.
    output_format_processing_pipeline = cast(dict[str, ProcessingPipeline], MappingProxyType(CLASS_TABLE))


# In the "default" and "yara_l" pipelines of these classes, every step is this package's own.
BACKENDS = (
    SecOpsBackend,
    Plain,
    InitWithSuper,
    InitWithoutSuper,
    ExtendedTable,
    BuiltWithPlus,
    WithDefaultDict,
    WithMappingProxy,
)


@pytest.mark.parametrize("backend_class", BACKENDS)
def test_one_backend_converts_again_in_alternating_formats(backend_class: type[SecOpsBackend]):
    backend = backend_class(secops_udm_pipeline())
    for output_format in ("default", "default", "yara_l", "yara_l", "default", "yara_l"):
        assert backend.convert(_rules("abc", "abc"), output_format) == _expected("abc", "abc", output_format)


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("backend_class", BACKENDS)
def test_convert_rule_called_directly(backend_class: type[SecOpsBackend], output_format: str):
    backend = backend_class(secops_udm_pipeline())
    for title in ("first", "second"):
        rule = SigmaRule.from_yaml(RULE.format(title=title, value="abc"))
        assert backend.convert_rule(rule, output_format) == _expected(title, "abc", output_format)


NO_PIPELINE_OUTPUT = {
    "default": 'CommandLine = "abc" nocase',
    "yara_l": (
        'rule sigma_abc {\n  meta:\n    rule_name = "abc"\n\n  events:\n'
        '    $event1.CommandLine = "abc" nocase\n\n  condition:\n    $event1\n}'
    ),
}


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_backend_without_a_callers_pipeline(output_format: str):
    assert SecOpsBackend().convert(_rules("abc", "abc"), output_format) == [NO_PIPELINE_OUTPUT[output_format]]


@pytest.mark.parametrize("output_format", [None, *FORMATS])
def test_a_subclass_with_another_default_format(output_format: str | None):
    class YaraLByDefault(SecOpsBackend):
        default_format = "yara_l"

    backend = YaraLByDefault(secops_udm_pipeline())
    expected = _expected("abc", "abc", output_format or "yara_l")
    assert backend.convert(_rules("abc", "abc"), output_format) == expected


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_callers_step_equal_to_one_of_this_packages_steps_is_not_copied(output_format: str):
    # The caller keeps only the first step of a yara_l_pipeline() of their own.
    callers = yara_l_pipeline()
    callers.items, callers.postprocessing_items = callers.items[:1], []
    [step] = callers.items
    transformation = step.transformation
    own = CLASS_TABLE["yara_l"].items[0]
    assert isinstance(transformation, DropEmptyTextTransformation)
    assert step == own
    assert step is not own
    backend = SecOpsBackend(secops_udm_pipeline() + callers)
    assert backend.convert(_rules("abc", "abc"), output_format) == _expected("abc", "abc", output_format)
    [used] = [item for item in backend.last_processing_pipeline.items if item is step]
    assert used.transformation is transformation


# Simultaneous conversions.


def _run_at_detach(monkeypatch: pytest.MonkeyPatch, number: int, action: Callable[[], None]) -> None:
    """Runs action once, right after the given detach (counted from 0) and before the steps are attached again."""
    detach = ProcessingPipeline._clear_pipeline
    seen = 0

    def detach_then_run(self: ProcessingPipeline) -> None:
        nonlocal seen
        detach(self)
        seen += 1
        if seen == number + 1:
            action()

    monkeypatch.setattr(ProcessingPipeline, "_clear_pipeline", detach_then_run)


def _convert_with_another_at_detach(
    monkeypatch: pytest.MonkeyPatch, make_backend: Callable[[], SecOpsBackend], output_format: str, number: int
) -> bool:
    """Runs a second backend's conversion at the first one's given detach, and checks both whole outputs.

    Returns whether the first conversion got that far; if it has fewer detaches, the second one doesn't run.
    """
    first, second = make_backend(), make_backend()
    during: list[list[str]] = []
    with monkeypatch.context() as patch:
        _run_at_detach(patch, number, lambda: during.append(second.convert(_rules("second", "two"), output_format)))
        assert first.convert(_rules("first", "one"), output_format) == _expected("first", "one", output_format)
    assert during in ([], [_expected("second", "two", output_format)])
    return bool(during)


def _check_simultaneous_conversions(
    monkeypatch: pytest.MonkeyPatch, make_backend: Callable[[], SecOpsBackend], output_format: str
) -> None:
    # pySigma adds three pipelines, and each of the two additions detaches the steps of both of its operands.
    ran = [_convert_with_another_at_detach(monkeypatch, make_backend, output_format, number) for number in range(5)]
    assert ran == [True, True, True, True, False]


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("backend_class", BACKENDS)
def test_a_conversion_that_runs_while_another_attaches_its_steps(
    monkeypatch: pytest.MonkeyPatch, backend_class: type[SecOpsBackend], output_format: str
):
    _check_simultaneous_conversions(monkeypatch, lambda: backend_class(secops_udm_pipeline()), output_format)


@pytest.mark.parametrize("output_format", FORMATS)
def test_simultaneous_conversions_when_the_callers_pipelines_hold_the_classs_steps(
    monkeypatch: pytest.MonkeyPatch, output_format: str
):
    # Both callers build their pipeline from the class's own default pipeline.
    _check_simultaneous_conversions(
        monkeypatch, lambda: SecOpsBackend(secops_udm_pipeline() + CLASS_TABLE["default"]), output_format
    )


@pytest.mark.parametrize("output_format", FORMATS)
def test_simultaneous_conversions_when_the_backend_pipeline_holds_the_classs_steps(
    monkeypatch: pytest.MonkeyPatch, output_format: str
):
    class WithBackendPipeline(SecOpsBackend):
        backend_processing_pipeline = ProcessingPipeline() + CLASS_TABLE["default"]

    _check_simultaneous_conversions(monkeypatch, lambda: WithBackendPipeline(secops_udm_pipeline()), output_format)


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("backend_class", BACKENDS)
def test_two_backends_share_no_step(backend_class: type[SecOpsBackend], output_format: str):
    backends = [backend_class(secops_udm_pipeline()) for _ in range(2)]
    for backend in backends:
        assert backend.convert(_rules("abc", "abc"), output_format) == _expected("abc", "abc", output_format)
    pipelines = [*(backend.last_processing_pipeline for backend in backends), CLASS_TABLE[output_format]]
    steps = [step for pipeline in pipelines for step in (*pipeline.items, *pipeline.postprocessing_items)]
    assert len({id(step) for step in steps}) == len(steps)
    assert len({id(step.transformation) for step in steps}) == len(steps)
    assert all(step.transformation.processing_item is step for step in steps)


# Changes to the class's table and pipelines, for a backend created before the change and one created after it.


def _check_that_q_is_removed(before: SecOpsBackend, output_format: str) -> None:
    for backend in (before, SecOpsBackend(secops_udm_pipeline())):
        for _ in range(2):
            assert backend.convert(_rules("abc", "abcQ"), output_format) == _expected("abc", "abc", output_format)


@pytest.fixture
def before() -> SecOpsBackend:
    """A backend that has already converted a rule in both formats, with "Q" kept."""
    backend = SecOpsBackend(secops_udm_pipeline())
    for output_format in FORMATS:
        assert backend.convert(_rules("abc", "abcQ"), output_format) == _expected("abc", "abcQ", output_format)
    return backend


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_step_appended_in_place_takes_effect(
    monkeypatch: pytest.MonkeyPatch, before: SecOpsBackend, output_format: str
):
    pipeline = CLASS_TABLE[output_format]
    monkeypatch.setattr(pipeline, "items", list(pipeline.items))  # the original list comes back after the test
    SecOpsBackend.output_format_processing_pipeline[output_format].items.append(_remove_q())
    _check_that_q_is_removed(before, output_format)


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_postprocessing_step_appended_in_place_takes_effect(
    monkeypatch: pytest.MonkeyPatch, before: SecOpsBackend, output_format: str
):
    pipeline = CLASS_TABLE[output_format]
    monkeypatch.setattr(pipeline, "postprocessing_items", list(pipeline.postprocessing_items))
    pipeline.postprocessing_items.append(QueryPostprocessingItem(EmbedQueryTransformation("<", ">")))
    [text] = _expected("abc", "abc", output_format)
    for backend in (before, SecOpsBackend(secops_udm_pipeline())):
        for _ in range(2):
            assert backend.convert(_rules("abc", "abc"), output_format) == [f"<{text}>"]


def _replacement(output_format: str) -> ProcessingPipeline:
    extra = ProcessingPipeline([_remove_q()])
    return extra if output_format == "default" else extra + yara_l_pipeline()


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_pipeline_assigned_into_the_table_takes_effect(
    monkeypatch: pytest.MonkeyPatch, before: SecOpsBackend, output_format: str
):
    monkeypatch.setitem(SecOpsBackend.output_format_processing_pipeline, output_format, _replacement(output_format))
    _check_that_q_is_removed(before, output_format)


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_replaced_table_takes_effect(monkeypatch: pytest.MonkeyPatch, before: SecOpsBackend, output_format: str):
    table = {name: _replacement(name) for name in FORMATS}
    monkeypatch.setattr(SecOpsBackend, "output_format_processing_pipeline", table)
    _check_that_q_is_removed(before, output_format)


def test_a_condition_added_to_a_step_in_place_takes_effect(monkeypatch: pytest.MonkeyPatch, before: SecOpsBackend):
    # The step that writes the YARA-L rule around the query runs only for DNS rules, so this rule's query stays bare.
    [step] = CLASS_TABLE["yara_l"].postprocessing_items
    monkeypatch.setattr(step, "rule_conditions", [])
    assert isinstance(step.rule_conditions, list)
    step.rule_conditions.append(LogsourceCondition(category="dns_query"))
    for backend in (before, SecOpsBackend(secops_udm_pipeline())):
        for _ in range(2):
            assert backend.convert(_rules("abc", "abc"), "yara_l") == [
                '$event1.metadata.event_type = "PROCESS_LAUNCH"\n\n$event1.target.process.command_line = "abc" nocase'
            ]


# Steps and pipelines a subclass supplies.


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_subclass_that_replaces_the_table(output_format: str):
    class Replaced(SecOpsBackend):
        output_format_processing_pipeline = {name: _replacement(name) for name in FORMATS}

    for _ in range(2):
        backend = Replaced(secops_udm_pipeline())
        assert backend.convert(_rules("abc", "abcQ"), output_format) == _expected("abc", "abc", output_format)


@pytest.mark.parametrize("output_format", FORMATS)
def test_a_subclass_that_adds_a_step_with_plus(output_format: str):
    class WithAStep(SecOpsBackend):
        output_format_processing_pipeline = {
            name: ProcessingPipeline([_remove_q()]) + pipeline for name, pipeline in CLASS_TABLE.items()
        }

    for _ in range(2):
        backend = WithAStep(secops_udm_pipeline())
        assert backend.convert(_rules("abc", "abcQ"), output_format) == _expected("abc", "abc", output_format)
        # The class SecOpsBackend itself is not changed.
        plain = SecOpsBackend(secops_udm_pipeline())
        assert plain.convert(_rules("abc", "abcQ"), output_format) == _expected("abc", "abcQ", output_format)


def test_a_format_a_subclass_adds():
    backend = ExtendedTable(secops_udm_pipeline())
    assert backend.convert(_rules("abc", "abcQ"), "added") == _expected("abc", "abc", "added")
    assert backend.convert(_rules("abc", "abcQ"), "default") == _expected("abc", "abcQ", "default")


def test_a_defaultdict_makes_the_pipeline_of_a_missing_format():
    class Missing(SecOpsBackend):
        output_format_processing_pipeline = defaultdict(lambda: ProcessingPipeline([_remove_q()]))

    for _ in range(2):
        backend = Missing(secops_udm_pipeline())
        assert backend.convert(_rules("abc", "abcQ"), "default") == _expected("abc", "abc", "default")


# The method repeats the body of pySigma's own, so the two are compared.


@pytest.mark.parametrize("output_format", [None, *FORMATS])
def test_the_combined_pipeline_is_the_one_pysigma_makes(output_format: str | None):
    policy = SigmaPolicy(max_query_size=12345)

    class Customized(SecOpsBackend):
        backend_processing_pipeline = ProcessingPipeline(
            [ProcessingItem(RemoveText("1"), identifier="of_the_backend")], vars={"a": "backend", "b": "backend"}
        )
        output_format_processing_pipeline = {
            name: pipeline
            + ProcessingPipeline(
                [ProcessingItem(RemoveText("2"), identifier="of_the_format")],
                [QueryPostprocessingItem(EmbedQueryTransformation("<", ">"), identifier="post_of_the_format")],
                [ConcatenateQueriesFinalizer()],
                {"c": "format", "output_format": "replaced"},
                policy=policy,
            )
            for name, pipeline in CLASS_TABLE.items()
        }

    def combined(owner: type[Backend]) -> tuple[ProcessingPipeline, dict[str, object], dict[str, object]]:
        caller = ProcessingPipeline([_remove_q()], vars={"b": "caller", "c": "caller"})
        backend = Customized(caller, prepend_metadata=False)
        owner.init_processing_pipeline(backend, output_format)
        pipeline = backend.last_processing_pipeline
        steps = [
            (type(step), step.identifier, type(step.transformation))
            for step in (*pipeline.items, *pipeline.postprocessing_items)
        ]
        attributes = {name: value for name, value in vars(pipeline).items() if not name.endswith("items")}
        # Every attribute of the backend, so one that pySigma's method sets and ours doesn't is noticed. The two
        # pipelines are left out of the values: the combined one is compared above, the caller's one is changed by +.
        of_the_backend: dict[str, object] = dict(vars(backend))
        for name in ("processing_pipeline", "last_processing_pipeline"):
            of_the_backend[name] = type(of_the_backend[name])
        return pipeline, {**attributes, "steps": steps}, of_the_backend

    pipeline, ours, our_backend = combined(SecOpsBackend)
    _, theirs, their_backend = combined(Backend)
    assert ours == theirs
    assert our_backend == their_backend
    name = output_format or "default"
    own_steps = (
        ["default_drop_empty_text", "default_star_to_exists"]
        if name == "default"
        else ["yara_l_drop_empty_text", "yara_l_star_to_exists", "yara_l_prepend_event_variable"]
    )
    assert [step.identifier for step in pipeline.items] == ["of_the_backend", "remove_q", *own_steps, "of_the_format"]
    assert [step.identifier for step in pipeline.postprocessing_items] == [
        *([] if name == "default" else ["yara_l_output_format_postprocessing"]),
        "post_of_the_format",
    ]
    assert pipeline.vars == {
        "a": "backend",
        "b": "caller",
        "c": "format",
        "backend_prepend_metadata": False,
        "backend": "Google SecOps UDM backend",
        "output_format": name,
    }
    assert pipeline.finalizers == [ConcatenateQueriesFinalizer()]
    assert pipeline.policy is policy
    # A step the subclass supplied is used itself, not copied, although it sits next to this package's own steps.
    supplied = Customized.output_format_processing_pipeline[name]
    assert pipeline.items[-1] is supplied.items[-1]
    assert pipeline.postprocessing_items[-1] is supplied.postprocessing_items[-1]


def test_a_format_that_does_not_exist_is_an_error():
    with pytest.raises(KeyError, match="missing"):
        SecOpsBackend(secops_udm_pipeline()).convert(_rules("abc", "abc"), "missing")
