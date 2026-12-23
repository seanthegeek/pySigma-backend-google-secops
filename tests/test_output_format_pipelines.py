"""Each backend object has its own output format pipelines, so backends in different threads can convert at once.

pySigma's Backend.init_processing_pipeline adds the pipelines on every convert(): it detaches each step from the
pipeline it belonged to, then attaches it to the new one, and raises "Pipeline for processing item was already set."
when another conversion attached the same step in between. The tests run a second backend at exactly that point, in
one thread, so they don't depend on timing.
"""

from collections import defaultdict
from collections.abc import Callable

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from tests.pipeline_helpers import RemoveText

FORMATS = ("default", "yara_l")
RULE = """
title: {title}
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: {title}
    condition: sel
"""


def _rules(title: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(RULE.format(title=title))


def _expected(title: str, output_format: str) -> list[str]:
    if output_format == "default":
        return [f'metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = "{title}" nocase']
    return [
        f'rule sigma_{title} {{\n  meta:\n    rule_name = "{title}"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        f'    $event1.target.process.command_line = "{title}" nocase\n\n  condition:\n    $event1\n}}'
    ]


def _pipeline_parts(pipeline: ProcessingPipeline) -> list[object]:
    """The pipeline itself with every step and transformation in it."""
    steps = [*pipeline.items, *pipeline.postprocessing_items]
    assert steps
    return [pipeline, *steps, *(step.transformation for step in steps)]


class PlainSubclass(SecOpsBackend):
    pass


class SubclassWithInit(SecOpsBackend):
    def __init__(self, processing_pipeline=None, **kwargs):
        super().__init__(processing_pipeline, **kwargs)
        self.extra = 1


class SubclassWithAnAddedFormat(SecOpsBackend):
    output_format_processing_pipeline = {
        **SecOpsBackend.output_format_processing_pipeline,
        "added": ProcessingPipeline([ProcessingItem(RemoveText("Q"))]),
    }


BACKENDS = (SecOpsBackend, PlainSubclass, SubclassWithInit, SubclassWithAnAddedFormat)


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("backend_class", BACKENDS)
def test_two_backends_share_no_pipeline_step(backend_class: type[SecOpsBackend], output_format: str):
    # The backends stay referenced while the ids are compared, so no id is used twice.
    backends = [backend_class(), backend_class()]
    tables = [backend_class.output_format_processing_pipeline]
    tables += [backend.output_format_processing_pipeline for backend in backends]
    of_the_class, first, second = (_pipeline_parts(table[output_format]) for table in tables)
    assert [type(part) for part in first] == [type(part) for part in second] == [type(part) for part in of_the_class]
    assert len({id(part) for part in first + second + of_the_class}) == 3 * len(first)


def _run_when_steps_are_detached(
    monkeypatch: pytest.MonkeyPatch, pipeline: ProcessingPipeline, action: Callable[[], None]
) -> None:
    """Runs action once, right after pySigma detaches the pipeline's steps and before it attaches them again."""
    detach = ProcessingPipeline._clear_pipeline
    pending = [action]

    def detach_then_run(self: ProcessingPipeline) -> None:
        detach(self)
        if self is pipeline and pending:
            pending.pop()()

    monkeypatch.setattr(ProcessingPipeline, "_clear_pipeline", detach_then_run)


@pytest.mark.parametrize("output_format", FORMATS)
@pytest.mark.parametrize("backend_class", BACKENDS)
def test_a_conversion_that_starts_while_another_attaches_its_steps(
    monkeypatch: pytest.MonkeyPatch, backend_class: type[SecOpsBackend], output_format: str
):
    first = backend_class(secops_udm_pipeline())
    second = backend_class(secops_udm_pipeline())
    during: list[list[str]] = []
    _run_when_steps_are_detached(
        monkeypatch,
        first.output_format_processing_pipeline[output_format],
        lambda: during.append(second.convert(_rules("second"), output_format)),
    )
    assert first.convert(_rules("first"), output_format) == _expected("first", output_format)
    assert during == [_expected("second", output_format)]


@pytest.mark.parametrize("backend_class", BACKENDS)
def test_one_backend_converts_again_in_alternating_formats(backend_class: type[SecOpsBackend]):
    backend = backend_class(secops_udm_pipeline())
    for output_format in ("default", "default", "yara_l", "yara_l", "default", "yara_l"):
        assert backend.convert(_rules("abc"), output_format) == _expected("abc", output_format)


def test_a_format_a_subclass_adds_keeps_its_pipeline():
    backend = SubclassWithAnAddedFormat(secops_udm_pipeline())
    added = SubclassWithAnAddedFormat.output_format_processing_pipeline["added"]
    assert backend.output_format_processing_pipeline["added"] is added
    assert list(backend.output_format_processing_pipeline) == ["default", "yara_l", "added"]


def test_a_format_a_subclass_replaces_keeps_its_pipeline():
    replacement = ProcessingPipeline([ProcessingItem(RemoveText("Q"))])

    class Replaced(SecOpsBackend):
        output_format_processing_pipeline = {
            **SecOpsBackend.output_format_processing_pipeline,
            "default": replacement,
        }

    backend = Replaced(secops_udm_pipeline())
    assert backend.output_format_processing_pipeline["default"] is replacement
    # The replacement removes "Q", which the backend's own pipeline would keep.
    assert backend.convert(_rules("abcQ"), "default") == _expected("abc", "default")
    assert backend.convert(_rules("abc"), "yara_l") == _expected("abc", "yara_l")
    yara_l = SecOpsBackend.output_format_processing_pipeline["yara_l"]
    assert backend.output_format_processing_pipeline["yara_l"] is not yara_l


def test_a_subclass_table_that_makes_missing_pipelines_still_does():
    class WithDefaultDict(SecOpsBackend):
        output_format_processing_pipeline = defaultdict(ProcessingPipeline)

    backend = WithDefaultDict(secops_udm_pipeline())
    assert backend.convert(_rules("abc"), "default") == _expected("abc", "default")
    assert not WithDefaultDict.output_format_processing_pipeline  # the class's table is not changed
