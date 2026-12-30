"""The one field of Zeek's logs, apart from the URL (`uri` and `c-uri`, web.py), whose values need a change besides its
name (#129). The mappings are in mappings.py."""

from dataclasses import dataclass

from sigma.correlations import SigmaCorrelationRule
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule

from .event_types import product_source
from .sysmon import _bool_as_text


@dataclass
class ZeekBooleanTransformation(DetectionItemTransformation):
    """Turns a boolean on `rejected` in a rule for Zeek's DNS log into the text "true" or "false".

    `additional.fields`, where the field is stored, holds text. This runs before the field mapping, which renames the
    field.
    """

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        source = product_source(rule)
        if source is not None and source.field_group == "zeek_dns":
            super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        if detection_item.field == "rejected":
            for values in (detection_item.value, detection_item.original_value or []):
                values[:] = [_bool_as_text(value) for value in values]
