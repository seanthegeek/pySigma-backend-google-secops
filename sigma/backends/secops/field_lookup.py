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

from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaDetections, SigmaRule

# Name of the plain Python attribute of a rule that holds its _Original. It is not a custom attribute, because a rule
# file can set any custom attribute.
_ORIGINAL_ATTRIBUTE = "_secops_original"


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


def mapped_lists(pipeline: ProcessingPipeline, rule: SigmaRule, lists: Sequence[Sequence[str]]) -> list[list[str]]:
    """Return what the pipeline makes of each list of field names in the rule.

    The lists must not be empty, and the rule must have been kept by keep_original(). The pipeline runs once for all
    the lists (_mapped_together). Only when that run can't tell which result belongs to which list, it runs once for
    each list, alone. None of this package's steps drops, reorders or refuses a name in fields, so a rule file can't
    cause that by itself.

    This resets the pipeline's state, which pySigma's next conversion resets anyway.
    """
    original: _Original = getattr(rule, _ORIGINAL_ATTRIBUTE)
    together = _mapped_together(pipeline, original.rule, lists)
    if together is not None:
        return together
    return [_run(pipeline, original.rule, list(names)) for names in lists]


def _mapped_together(
    pipeline: ProcessingPipeline, original: SigmaRule, lists: Sequence[Sequence[str]]
) -> list[list[str]] | None:
    """Map all the lists in one run of the pipeline, or return None when the result isn't certain.

    A marker is put before each list and after the last one: marker 0, a list, marker 1, a list, marker 2. pySigma
    maps the names one by one and keeps their order, so what is between two markers afterwards is what became of the
    list between them. A marker is recognized by a random token, which a rule file can't know. The result is used only
    if every marker is there once, in order, with something between each two. A step that sorts the names, drops
    repeated ones or replaces them all breaks that, and so does one that drops a field.

    The rule's own fields come first, so a step whose condition looks for one of them still finds it. What a step adds
    at the end comes after the last marker, and is ignored.

    One difference from the rule's own conversion remains: a step whose condition looks in the rule's fields also finds
    the looked-up names there.
    """
    token = f"marker_{secrets.token_hex(16)}"
    fields = list(original.fields or ())
    for number, names in enumerate(lists):
        fields += [f"{token}_{number}_", *names]
    fields.append(f"{token}_{len(lists)}_")
    try:
        mapped = _run(pipeline, original, fields)
    except Exception:  # noqa: BLE001
        # A caller's step can raise anything for a marker, such as a KeyError from a table of all known fields. The
        # runs without markers raise again if the rule itself is the reason.
        return None
    parts: list[list[str]] = [[]]
    for name in mapped:
        if token not in name:
            parts[-1].append(name)
        elif f"{token}_{len(parts) - 1}_" in name:
            parts.append([])
        else:
            return None
    # The first part is the rule's own fields, and the last is what comes after the last marker.
    found = parts[1:-1]
    return found if len(found) == len(lists) and all(found) else None


def _run(pipeline: ProcessingPipeline, original: SigmaRule, fields: list[str]) -> list[str]:
    """Run the pipeline on a copy of the original rule that has these fields, and return what they became."""
    probe = _copied_rule(original)
    probe.fields = fields
    pipeline.apply(probe)
    return probe.fields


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
