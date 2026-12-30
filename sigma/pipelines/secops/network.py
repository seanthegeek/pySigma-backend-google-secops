"""The two fields of `category: network` rules whose values need a change besides the field's name (#236): the flags of
a DNS message (`dns.header.flags`) and the application protocol (`network.protocol`). The field groups are in
mappings.py.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from sigma.conditions import ConditionAND, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.modifiers import SigmaAllModifier, SigmaExpandModifier, SigmaModifier, SigmaNegateModifier
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaBool, SigmaString, SigmaType

from .transformations import _EVENT_SOURCE_ATTRIBUTE

# The flags of a DNS message that UDM has a field for. Google's page for Zeek logs (bro-json, under
# https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/, read 2026-12-29): "AA | dns.log |
# network.dns.authoritative", "TC | dns.log | network.dns.truncated", "RD | dns.log | network.dns.recursion_desired" and
# "RA | dns.log | network.dns.recursion_available". The corelight page has the same four.
DNS_FLAGS: Mapping[str, str] = MappingProxyType(
    {
        "aa": "network.dns.authoritative",
        "tc": "network.dns.truncated",
        "rd": "network.dns.recursion_desired",
        "ra": "network.dns.recursion_available",
    }
)
"""The UDM field that is true when a flag is set, by the flag in lower case."""

# The names Zeek's logs have for two protocols that `network.application_protocol` has under other names (its names are
# in udm_field_schema.json). A rule can write any name of the field's as it is, such as http.
PROTOCOL_NAMES: Mapping[str, str] = MappingProxyType({"kerberos": "KRB5", "dce_rpc": "DCERPC"})
"""The name of `network.application_protocol` that a value of `network.protocol` stands for, by the value in lower
case."""


def _named(value: SigmaType, names: Mapping[str, str]) -> str | None:
    """What a plain string stands for in a table, ignoring the case of ASCII letters, or None for any other value.

    A string with a wildcard or a placeholder has more than one part or a part that isn't text, and a |cased one is of
    another type.
    """
    if type(value) is not SigmaString or len(value.s) != 1:
        return None
    [text] = value.s
    return names.get(text.lower()) if isinstance(text, str) and text.isascii() else None


@dataclass
class NetworkCategoryValueTransformation(DetectionItemTransformation):
    """Changes the conditions on `dns.header.flags` in a rule with the `network_dns` field group, and two names in
    `network.protocol` in a rule with the `network_connections` group.

    `add_network_category_group` (event_types.py) decides which rules have the groups. This runs before the field
    mapping, which renames `network.protocol`. Running it again changes nothing, because no field has its old name then.
    """

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
        self._field_groups = source.field_groups if isinstance(rule, SigmaRule) and source is not None else ()
        if {"network_dns", "network_connections"} & set(self._field_groups):
            super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
        if detection_item.field == "dns.header.flags" and "network_dns" in self._field_groups:
            return self._flags(detection_item)
        if detection_item.field == "network.protocol" and "network_connections" in self._field_groups:
            self._protocol(detection_item)
        return None

    def _flags(self, item: SigmaDetectionItem) -> SigmaDetection | None:
        """Turn the item into one condition for each flag it names, that the flag's field is true.

        They are joined as the item joins its values. With |neq each condition is negated, and AND and OR change places,
        so the whole is the opposite.
        """
        fields: list[str] = []
        for value in item.value:
            field = _named(value, DNS_FLAGS)
            if field is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "dns.header.flags can only have the values AA, TC, RD and RA, as plain text or in a list, also "
                    "with |all or |neq: SecOps has a field for each of these flags and for no other",
                    source=item.source,
                )
            if field not in fields:
                fields.append(field)
        if not fields:
            raise SigmaFeatureNotSupportedByBackendError(
                "dns.header.flags needs at least one of the values AA, TC, RD and RA", source=item.source
            )
        if self._pipeline is not None:
            # As pySigma's own mapping does. Its strict_field_mapping_failure step refuses a field without this.
            self._pipeline.field_mappings.add_mapping("dns.header.flags", list(fields))
        modifiers: list[type[SigmaModifier]] = [SigmaNegateModifier] if item.negated else []
        if len(fields) > 1:
            any_item = (item.value_linking is ConditionOR) is not item.negated
            return SigmaDetection(
                [SigmaDetectionItem(field, [*modifiers], [SigmaBool(True)], source=item.source) for field in fields],
                item.source,
                ConditionOR if any_item else ConditionAND,
            )
        # Changed in place rather than returned, because pySigma can't save an item that a step returned.
        [item.field] = fields
        item.modifiers = modifiers
        item.value = [SigmaBool(True)]
        item.original_value = [SigmaBool(True)]
        item.value_linking = ConditionOR
        self.processing_item_applied(item)
        return None

    def _protocol(self, item: SigmaDetectionItem) -> None:
        # Another modifier, such as |base64, can also leave plain text, which isn't a protocol's name.
        if not {*item.modifiers} <= {SigmaAllModifier, SigmaNegateModifier, SigmaExpandModifier}:
            return
        names = [_named(value, PROTOCOL_NAMES) for value in item.value]
        if not any(names):
            return
        originals = item.original_value or []
        same_length = len(originals) == len(names)
        item.value = [SigmaString(name) if name else value for name, value in zip(names, item.value, strict=True)]
        # What to_dict() saves. A step of the user's that added or removed values without changing original_value leaves
        # no way to tell which value each came from, and then the rule can't be saved.
        item.original_value = (
            [SigmaString(name) if name else value for name, value in zip(names, originals, strict=True)]
            if same_length
            else None
        )
        self.processing_item_applied(item)
