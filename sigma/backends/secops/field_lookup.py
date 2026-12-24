"""Find the names a processing pipeline gives to fields in a rule, for a correlation rule that refers to it (#97).

A group-by field has another UDM name for each log source, and a step of a caller's pipeline can map a field depending
on anything in the rule, its detection included. So the only sure answer is what the pipeline does with the whole rule
as it was before the pipeline changed it. The backend calls keep_original() before it converts a rule a correlation
rule refers to, and mapped_lists() then runs the pipeline on a copy of that original.

pySigma maps the names in a rule's fields as it maps its detection fields (FieldMappingTransformationBase in
sigma/processing/transformations/base.py, pySigma 2.5.0), so the copy lists the wanted names there.
"""

import copy
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sigma.exceptions import SigmaError, SigmaTransformationError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaDetections, SigmaRule

# Name of the plain Python attribute of a rule that holds its _Original. It is not a custom attribute, because a rule
# file can set any custom attribute.
_ORIGINAL_ATTRIBUTE = "_secops_original"
# What the marker names of mapped_lists() start with. A step that raises something other than a SigmaError for a marker,
# such as a KeyError, shows this name.
_MARKER = "secops_field_lookup_marker"


@dataclass(frozen=True)
class _Original:
    """A copy of a rule from before the pipeline changed it, and the detection object the rule had then."""

    rule: SigmaRule
    detection: SigmaDetections


def keep_original(rule: SigmaRule) -> None:
    """Keep a copy of a rule that a correlation rule refers to, before the rule is converted.

    For any other rule this does nothing. References are resolved before convert() converts the first rule, so it
    doesn't matter where in a collection the correlation rule is.

    A rule that is converted again, such as to YARA-L after the default format, has already been changed by the
    pipeline, so the first copy stays. A new one is made when the last conversion failed, or when the rule has another
    detection object by now, because the rule may have been corrected since. Call this before forgetting the result of
    the last conversion.

    A rule edited in place after a successful conversion isn't noticed: the first copy, from before the edit, stays.
    """
    if not rule._backreferences:
        return
    kept = getattr(rule, _ORIGINAL_ATTRIBUTE, None)
    if isinstance(kept, _Original) and kept.detection is rule.detection and rule._conversion_result is not None:
        return
    setattr(rule, _ORIGINAL_ATTRIBUTE, _Original(_copied_rule(rule), rule.detection))


def has_original(rule: SigmaRule) -> bool:
    """Whether keep_original() kept a copy of the rule."""
    return isinstance(getattr(rule, _ORIGINAL_ATTRIBUTE, None), _Original)


def mapped_lists(
    pipeline: ProcessingPipeline, rule: SigmaRule, label: str, lists: Sequence[Sequence[str]]
) -> list[list[str]]:
    """Return what the pipeline makes of each list of field names in the rule, with one run of the pipeline, or raise
    when that run doesn't show it. label is what an error message calls the rule.

    There must be at least one list, and the rule must have been kept by keep_original(). This resets the pipeline's
    state, which pySigma's next conversion resets anyway.

    Markers are put around the lists, two after the last one, and the first marker again at the end. For two lists:
    end, list 0, 1, list 1, 2, 3, end. pySigma maps the names one by one and keeps their order, so what is between two
    markers afterwards is what became of the list between them. A marker is recognized by a random token, which a rule
    file can't know. The run is used only if the markers come back as they were put there. They don't when a step
    changes the list as a whole: a step that replaces the names, drops all names it doesn't know or repeats the list
    loses or repeats markers, one that drops repeated names loses the second end marker, and one that sorts or reverses
    the names changes the order of the markers. A step that rewrites every name, as str.title does, loses the token;
    one that adds a prefix to it keeps it.

    The rule's own fields come first, so a step whose condition looks for one of them still finds it. What a step adds
    at the end comes after the last marker, and is ignored.

    One difference from the rule's own conversion remains: a step whose condition looks in the rule's fields also finds
    the looked-up names there.

    An error a step raises isn't caught, except that a SigmaError about a marker is replaced by one that explains it. A
    step that refuses every name it doesn't know refuses the first marker, whatever the names after it are.
    """
    token = f"{_MARKER}_{secrets.token_hex(16)}"
    end = f"{token}_end_"
    markers = [end, *(f"{token}_{number}_" for number in range(1, len(lists) + 2)), end]
    original: _Original = getattr(rule, _ORIGINAL_ATTRIBUTE)
    probe = _copied_rule(original.rule)
    probe.fields = list(probe.fields or ())
    for marker, names in zip(markers, lists, strict=False):
        probe.fields += [marker, *names]
    probe.fields += markers[len(lists) :]
    try:
        pipeline.apply(probe)
    except SigmaError as error:
        if token not in str(error):
            raise
        raise SigmaTransformationError(
            f"The correlation rule's fields can't be looked up in the rule {label!r}, because a step of the processing "
            "pipeline refuses field names it doesn't know. The SecOps backend puts marker names of its own between the "
            f"fields it looks up, and the step refused one: {error}"
        ) from error
    found: list[str] = []
    parts: list[list[str]] = [[]]
    for name in probe.fields:
        if token in name:
            found.append(name)
            parts.append([])
        else:
            parts[-1].append(name)
    # A step may have added to a marker, as the yara_l pipeline does with the event variable.
    if len(found) != len(markers) or any(marker not in name for marker, name in zip(markers, found, strict=True)):
        raise SigmaTransformationError(
            f"The correlation rule's fields can't be looked up in the rule {label!r}, because a step of the processing "
            "pipeline changes the rule's list of fields as a whole (it sorts, drops, replaces or repeats names, "
            "or rewrites every name, for example to title case), so the SecOps backend can't tell which name became "
            "which field"
        )
    # The first part is the rule's own fields, and what comes after the last list isn't needed.
    return parts[1 : len(lists) + 1]


def _copied_rule(rule: SigmaRule) -> SigmaRule:
    """Copy a rule, with its own detection and its own lists, dictionaries and sets, which pipeline steps change.

    copy.deepcopy() would follow the references to the correlation rules, and from them to every rule they refer to.
    """
    copied = copy.copy(rule)
    vars(copied).pop(_ORIGINAL_ATTRIBUTE, None)
    for name, value in vars(rule).items():
        if isinstance(value, list | dict | set):
            setattr(copied, name, copy.copy(value))
    copied.detection = _copied_detections(rule.detection)
    return copied


def _copied_detections(detections: SigmaDetections) -> SigmaDetections:
    copied = copy.copy(detections)
    # One memo for the whole rule, so a policy that many values share is copied once.
    memo: dict[int, Any] = {}
    copied.detections = {name: _copied_detection(each, memo) for name, each in detections.detections.items()}
    copied.condition = list(detections.condition)
    copied.parsed_condition = []
    for condition in detections.parsed_condition:
        own = copy.copy(condition)
        own.detections = copied
        own.applied_processing_items = set(condition.applied_processing_items)
        copied.parsed_condition.append(own)
    return copied


def _copied_detection(detection: Any, memo: dict[int, Any]) -> Any:
    copied: SigmaDetection | SigmaDetectionItem = copy.copy(detection)
    if isinstance(copied, SigmaDetection):
        copied.detection_items = [_copied_detection(item, memo) for item in copied.detection_items]
        return copied
    copied.modifiers = list(copied.modifiers)
    copied.applied_processing_items = set(copied.applied_processing_items)
    copied.value, copied.original_value = copy.deepcopy((copied.value, copied.original_value), memo)
    return copied
