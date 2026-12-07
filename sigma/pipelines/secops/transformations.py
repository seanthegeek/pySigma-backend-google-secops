import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionNOT
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaTransformationError
from sigma.modifiers import SigmaAllModifier, SigmaExpandModifier, SigmaNegateModifier
from sigma.processing.transformations import (
    FieldMappingTransformation,
    PreprocessingTransformation,
    Transformation,
)
from sigma.processing.transformations.base import (
    DetectionItemTransformation,
    ValueTransformation,
)
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaNumber, SigmaRegularExpression, SigmaString, SigmaType

from .errors import InvalidUDMFieldError
from .event_types import EventSource, field_groups_for_event_types, resolve_event_source
from .field_types import EVENT_VARIABLE_PREFIX, yara_l_field_name
from .mappings import enum_mappings, get_field_mappings, integrity_level_rids, sysmon_registry_event_types
from .validators import is_valid_udm_field


@dataclass
class PrependEventVariableTransformation(FieldMappingTransformation):
    """Write every field name as a YARA-L rule names it: ``$event1.`` in front, and ``grouped.`` before a grouped name.

    pySigma's field mapping applies this to the detection fields, field references, the rule's ``fields`` list and
    a correlation rule's field names. The name after ``$event1.`` comes from ``yara_l_field_name`` (``field_types.py``),
    so ``hash`` becomes ``$event1.grouped.hash`` (#145), and the grouped name ``namespace``, which SecOps rules don't
    have, raises ``SigmaTransformationError`` naming the rule file when the rule was loaded from one.
    ``strip_event_variable`` gives back the UDM field name.

    ``udm_schema`` is the UDM field schema that holds the grouped names.
    """

    mapping = {}
    udm_schema: dict[str, Any]

    def apply_field_name(self, field: str | None) -> None | str | list[str]:
        # A keyword has no field (None). Returning None leaves it as a keyword, which the
        # backend rejects, instead of turning it into a search on a field named "$event1.None".
        if field is None:
            return None
        return f"{EVENT_VARIABLE_PREFIX}{yara_l_field_name(field, self.udm_schema)}"

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        try:
            super().apply(rule)
        except SigmaTransformationError as error:
            # apply_field_name isn't given the rule, so the rule file is added here.
            if error.source is None:
                error.source = rule.source
            raise


@dataclass
class SetPrependMetadataTransformation(Transformation):
    prepend_metadata: bool

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        self.processing_item_applied(rule)
        if self._pipeline.state.get("prepend_metadata", None) is None:
            self._pipeline.state["prepend_metadata"] = self.prepend_metadata


@dataclass
class RemoveHashAlgoFromValueTransformation(ValueTransformation):
    def apply_value(self, field: str, val: SigmaType) -> SigmaType:
        return SigmaString(val.to_plain().split("|")[-1])


@dataclass
class ConvertEnumValueTransformation(ValueTransformation):
    """
    Convert the value of a field to an enum value, with modified ValueTransformation.
    """

    def apply_detection_item(self, detection_item: SigmaDetectionItem):
        """Call apply_value for each value and integrate results into value list."""
        results = []
        modified = False
        if detection_item.field in enum_mappings:
            for value in detection_item.value:
                if self.value_types is None or isinstance(
                    value, self.value_types
                ):  # run replacement if no type annotation is defined or matching to type of value
                    res = self.apply_value(detection_item.field, value)
                    if res is None:  # no value returned: drop value
                        results.append(value)
                    elif isinstance(res, Iterable) and not isinstance(res, SigmaType):
                        results.extend(res)
                        modified = True
                    else:
                        results.append(res)
                        modified = True
                else:  # pass original value if type doesn't matches to apply_value argument type annotation
                    results.append(value)
            if modified:
                detection_item.value = results
                self.processing_item_applied(detection_item)

    def apply_value(self, field: str, val: SigmaType) -> SigmaType:
        return SigmaString(enum_mappings.get(field, {}).get(val.to_plain(), None)) or val


@dataclass
class EnsureValidUDMFieldsTransformation(DetectionItemTransformation):
    """
    Ensure that all fields in the detection item are valid UDM fields.
    """

    udm_schema: dict

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        if detection_item.field and not is_valid_udm_field(detection_item.field, self.udm_schema):
            raise InvalidUDMFieldError(detection_item.field, source=detection_item.source)


# Name of the plain Python attribute that holds the rule's own `event_types` value, as written in the rule file. It is
# not a custom attribute, because pySigma puts every unknown top-level key of the rule file into `custom_attributes`
# (and builds sets from `!!set`), so a rule could set a custom attribute of this name itself.
_OWN_EVENT_TYPES_ATTRIBUTE = "_secops_own_event_types"
# Name of the plain Python attribute that holds the rule's resolved `EventSource`, for the same reason.
_EVENT_SOURCE_ATTRIBUTE = "_secops_event_source"
_NOT_SEEN = object()


def _snapshot(value: object) -> object:
    """Return an unchangeable copy of a list, tuple, set or frozenset, so later changes to the caller's own object
    don't change the saved value. Other values (a string, or something the check will reject) are returned as they are.
    """
    if isinstance(value, list | tuple):
        return tuple(value)
    if isinstance(value, set | frozenset):
        return frozenset(value)
    return value


@dataclass
class SetRuleEventSourceTransformation(PreprocessingTransformation):
    """Sets the rule's `event_types` custom attribute, and records its field groups for the field-mapping step.

    `event_types` is the set of UDM event types written in front of the query as `metadata.event_type = ...`. An
    empty set means no such filter is written.

    A rule can set its own `event_types` at the top level of the rule file. The value can be a string or a list of
    strings, and each one must be a name in the UDM `metadata.event_type` enum (`udm_schema["Enums"]`). Anything else
    raises `SigmaTransformationError`, including an empty list, an empty string, `0`, `false` and an empty mapping,
    because the names are written into the generated query and a value that is not a known UDM event type could
    change the query's structure. Only a missing `event_types` key, or one set to `null`, means the rule sets none;
    then `resolve_event_source` (`event_types.py`) works out the types and field groups from the rule's log source and,
    for a Windows service, the event IDs its condition pins. Those types are checked against the enum too.

    The rule's own value is copied to a plain attribute of the rule object the first time the rule is seen, and
    every later pass checks that copy. Changing `custom_attributes["event_types"]` in code after the first conversion
    therefore has no effect: the first value is kept. The types and field groups worked out from the tables are also
    kept on a plain attribute after the first pass, because the event IDs they come from have been renamed by the
    field mappings by the time of a second pass. A rule can be converted again after a `default` conversion. After a
    `yara_l` conversion it can't be, on this code or on 1.0.0, because that conversion has already added the
    `$event1.` prefix to the rule's field names.

    `udm_schema` is the UDM field schema that holds the list of valid event types.
    """

    udm_schema: dict

    def _validated_event_types(self, value: object) -> set[str]:
        """Return the `event_types` value as a set, or raise if any part of it is not a UDM event type."""
        names: list[object]
        if isinstance(value, str):
            names = [value]
        elif isinstance(value, list | tuple | set | frozenset):
            if not value:
                raise SigmaTransformationError("event_types must not be empty")
            names = list(value)
        else:
            raise SigmaTransformationError(
                f"event_types must be a string or a list of strings, not {type(value).__name__}: {value!r}"
            )
        valid_names = set(self.udm_schema["Enums"]["metadata.event_type"])
        event_types: set[str] = set()
        for name in names:
            if not isinstance(name, str) or name not in valid_names:
                raise SigmaTransformationError(
                    f"event_types has a value that is not a UDM metadata.event_type: {name!r}"
                )
            event_types.add(name)
        return event_types

    def apply(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
    ) -> None:
        own_value = getattr(rule, _OWN_EVENT_TYPES_ATTRIBUTE, _NOT_SEEN)
        if own_value is _NOT_SEEN:
            own_value = _snapshot(rule.custom_attributes.get("event_types"))
            setattr(rule, _OWN_EVENT_TYPES_ATTRIBUTE, own_value)
        if own_value is not None:
            event_types = self._validated_event_types(own_value)
            # The field groups come from the types themselves, the alphabetically first type's winning (#3).
            setattr(
                rule,
                _EVENT_SOURCE_ATTRIBUTE,
                EventSource(frozenset(event_types), field_groups_for_event_types(event_types)),
            )
        else:
            source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
            if not isinstance(source, EventSource):
                source = resolve_event_source(rule) if isinstance(rule, SigmaRule) else EventSource(frozenset(), ())
                setattr(rule, _EVENT_SOURCE_ATTRIBUTE, source)
            event_types = self._validated_event_types(source.event_types) if source.event_types else set()
        rule.custom_attributes["event_types"] = event_types
        if event_types:
            self.processing_item_applied(rule)


class EventTypeFieldMappingTransformation(FieldMappingTransformation):
    """Maps field names with the field groups that `SetRuleEventSourceTransformation` recorded for the rule.

    The mapping is built fresh for each rule, so one rule's mappings never carry over to the next (#32).
    """

    def __init__(self):
        super().__init__({})

    def apply(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
    ) -> None:
        """Build this rule's mapping, then map its field names."""
        self.mapping = self._mapping_for(rule)
        super().apply(rule)

    @staticmethod
    def _mapping_for(rule: SigmaRule | SigmaCorrelationRule) -> dict[str | None, str | list[str]]:
        """Return the merged field mapping of the rule's field groups. Where two groups map the same field
        differently, the earlier group in `EventSource.field_groups` wins."""
        source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
        if not isinstance(source, EventSource):
            return {}
        all_mappings = get_field_mappings()
        mapping: dict[str | None, str | list[str]] = {}
        # Reversed, so the first group is applied last and wins.
        for field_group in reversed(source.field_groups):
            mapping.update(all_mappings[field_group])
        return mapping


_SYSMON_EVENT_TYPE_FIELD = "EventType"


def _under_not(node: object, negated: bool = False) -> bool:
    """True if the condition tree `node` has a test of the Sysmon `EventType` field anywhere under a NOT."""
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return negated and node.field == _SYSMON_EVENT_TYPE_FIELD
    negated = negated or isinstance(node, ConditionNOT)
    return any(_under_not(arg, negated) for arg in getattr(node, "args", ()))


def _describe_value(value: SigmaType) -> str:
    if isinstance(value, SigmaString):
        return f"the value {value.to_plain()!r}"
    if isinstance(value, SigmaRegularExpression):
        return "a regular expression"
    return f"a value of type {type(value).__name__}"


@dataclass
class ConvertSysmonRegistryEventTypeTransformation(PreprocessingTransformation):
    """Turns the values of Sysmon's `EventType` field into UDM event types, for rules with the `registry` field group.

    A Sysmon registry event has an `EventType` such as `SetValue`. The `registry` field mappings map the field to
    `metadata.event_type`, whose values are UDM names such as `REGISTRY_MODIFICATION`, so each value is replaced by
    its UDM name (`sysmon_registry_event_types` in `mappings.py`, where its sources are). Otherwise the query would
    need the event type to be both the UDM name from the log source and Sysmon's word, which no event can be (#49).

    This runs before the field mappings, while the field is still called `EventType`. Rules that don't have the
    `registry` field group are left alone, and so are fields already written as `metadata.event_type`.

    The translation is many to one (`SetValue` and `RenameKey` both become `REGISTRY_MODIFICATION`), so a test that
    matches the UDM name matches the other Sysmon words too. That is acceptable only where the rule needs the events
    to match. It is not where the rule needs them not to, so a negated `EventType` (`|neq`, `not`, or a section that a
    `not` in the condition excludes) raises `NotImplementedError`: excluding `REGISTRY_MODIFICATION` would also exclude
    `RenameKey` events that the rule never excluded.

    Any value that isn't one of the six names raises `SigmaTransformationError`: another name, a wildcard, a regular
    expression, a `|cased` string, a placeholder, a number, a non-ASCII spelling or an empty
    list. Every UDM name written is also checked against the `metadata.event_type` list of `udm_schema`.

    Several values that give the same UDM name become one value, also with `|all` (`EventType|all: [SetValue,
    RenameKey]` becomes one `REGISTRY_MODIFICATION` condition).
    """

    udm_schema: dict

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
        if (
            not isinstance(rule, SigmaRule)
            or not isinstance(source, EventSource)
            or "registry" not in source.field_groups
        ):
            return
        items = list(self._event_type_items(rule.detection.detections.values()))
        if not items:
            return
        if any(_under_not(condition.parse()) for condition in rule.detection.parsed_condition):
            raise NotImplementedError(
                "A negated EventType can't be converted: Sysmon's CreateKey and CreateValue, DeleteKey and "
                "DeleteValue, and SetValue and RenameKey each give one UDM event type, so excluding one would "
                "also exclude the other"
            )
        for item in items:
            item.value = [SigmaString(name) for name in self._udm_names(item)]
            # Keep `original_value`, which `to_plain()` and `to_dict()` read, in step with `value`, as pySigma's own
            # `ValueTransformation` does (`processing/transformations/base.py`, `apply_detection`). Otherwise saving
            # and reloading the processed detection would bring back the Sysmon word.
            item.original_value = item.value.copy()
        self.processing_item_applied(rule)

    def _event_type_items(self, detections: Iterable[SigmaDetection]) -> Iterable[SigmaDetectionItem]:
        for detection in detections:
            for item in detection.detection_items:
                if isinstance(item, SigmaDetection):
                    yield from self._event_type_items([item])
                elif item.field == _SYSMON_EVENT_TYPE_FIELD:
                    yield item

    def _udm_names(self, item: SigmaDetectionItem) -> list[str]:
        """The UDM names for an item's values, each once, in the order they first appear."""
        if not item.value:
            raise SigmaTransformationError(
                "EventType has no value. Write it as one of the Sysmon registry event types CreateKey, CreateValue, "
                "DeleteKey, DeleteValue, RenameKey and SetValue"
            )
        valid_names = set(self.udm_schema["Enums"]["metadata.event_type"])
        names: dict[str, None] = {}
        for value in item.value:
            # Only plain ASCII spellings count: str.casefold() would also match "\u017fetValue" (long s) and a Kelvin
            # sign. A string with a wildcard or a placeholder isn't in the table either, so it is rejected below.
            plain = value.to_plain() if type(value) is SigmaString and value.to_plain().isascii() else None
            name = sysmon_registry_event_types.get(plain.lower()) if plain is not None else None
            if name is None or name not in valid_names:
                raise SigmaTransformationError(
                    f"EventType has {_describe_value(value)}, which is not one of the Sysmon registry event types "
                    "CreateKey, CreateValue, DeleteKey, DeleteValue, RenameKey and SetValue. Write it as one of "
                    "them, without wildcards, regular expressions or the cased modifier"
                )
            names[name] = None
        return list(names)


_INTEGRITY_LEVEL_FIELD = "integrity_level_rid"
# A whole number written the way the backend's number writer reads it: no sign, no spaces, no leading zeros.
_PLAIN_NUMBER = re.compile(r"0|[1-9][0-9]*")


# The names and SIDs for the error message, built from the table so they can't go stale: names with a capital first
# letter and SIDs in upper case, each in the table's order.
_NAMES = tuple(key.capitalize() for key in integrity_level_rids if not key.startswith("s-1-16-"))
_SIDS = tuple(key.upper() for key in integrity_level_rids if key.startswith("s-1-16-"))
# As many digits as the largest number the field can hold (a uint64 has 20), so a longer string is never turned into a
# number here, and the backend's own "too large" error still reaches the rule's author.
_MAX_MERGED_DIGITS = 20


@dataclass
class ConvertIntegrityLevelTransformation(DetectionItemTransformation):
    """Turns integrity level names and SIDs into the numbers UDM stores, on fields named `integrity_level_rid`.

    Sigma rules write `IntegrityLevel: High` or `S-1-16-12288`, but the UDM field is a number (12288), and the backend
    writes only numbers on a number field (#96). Each value is looked up in `integrity_level_rids` (`mappings.py`,
    where its sources are) and becomes that number (#92). The check keys on the field name's last dot-separated part
    after the field mappings, so `IntegrityLevel`, `principal.process.integrity_level_rid` and
    `target.process.parent_process.integrity_level_rid` are all converted.

    Only a plain ASCII string is looked up, without regard to case. A string of plain decimal digits and an empty
    string (cased or not) are left for the backend's number writer. Any other string raises
    `SigmaTransformationError`: another name, a wildcard (also from `|contains`, `|startswith` and `|endswith`), a
    placeholder, a `|cased` string, a quoted number with a leading zero or a sign, and non-ASCII text. Values that
    are not strings (numbers, `null`, `|exists`, comparisons, regular expressions, `|cidr`, booleans, field
    references, expansions) are left alone, so the backend writes them or gives its own error.

    Names, SIDs, numbers and strings of plain digits that stand for the same number are written once, in the order
    they first appear, also with `|all`, so `[High, 12288]` gives one `= 12288`. Only an exact whole number merges: a
    float is never merged, so a number above 2^53 that pySigma read inexactly still reaches the backend's error. A
    string of plain digits is compared by its whole-number value, and one too large for the field still reaches the
    backend's own error. `''`, `null`, `|exists` and comparisons are passed on to the numeric writer and never
    merged.
    """

    @staticmethod
    def _number_of(value: SigmaType) -> int | None:
        """The whole number a passed-on value stands for, or None when it isn't one that can be merged."""
        if isinstance(value, SigmaNumber):
            # pySigma 2.2.0 keeps an int whenever the value is exact (SigmaNumber in sigma/types.py: 12288.0 arrives as
            # the int 12288). A float is a fraction, or a whole number above 2^53 that lost its last digits, and the
            # backend must see that one to give its error, so a float is never merged.
            return value.number if isinstance(value.number, int) else None
        if type(value) is SigmaString and value.s and all(isinstance(part, str) for part in value.s):
            plain = value.to_plain()
            if len(plain) <= _MAX_MERGED_DIGITS and plain.isascii() and _PLAIN_NUMBER.fullmatch(plain):
                return int(plain)
        return None

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        field = detection_item.field
        if field is None or field.rsplit(".", 1)[-1] != _INTEGRITY_LEVEL_FIELD:
            return None
        results: list[SigmaType] = []
        seen: set[int] = set()
        modified = False
        for value in detection_item.value:
            if not isinstance(value, SigmaString):
                number = self._number_of(value)
                if number is not None and number in seen:
                    modified = True
                    continue
                if number is not None:
                    seen.add(number)
                results.append(value)
                continue
            # An empty string, cased or not, has no case to keep: it is passed on for the number writer, as `''` is.
            if not value.s:
                results.append(value)
                continue
            plain = value.to_plain()
            # An exact type check: SigmaCasedString is a subclass of SigmaString, and it is rejected, not looked up.
            # The other two clauses can't change an outcome today, because the table lookup rejects such a string
            # anyway. They stay as a defence, so the lookup is never the only thing between a placeholder or non-ASCII
            # text and the table.
            is_plain = type(value) is SigmaString and all(isinstance(part, str) for part in value.s) and plain.isascii()
            if is_plain and _PLAIN_NUMBER.fullmatch(plain):
                number = self._number_of(value)
                if number is not None and number in seen:
                    modified = True
                    continue
                if number is not None:
                    seen.add(number)
                results.append(value)
                continue
            rid = integrity_level_rids.get(plain.lower()) if is_plain else None
            if rid is None:
                raise SigmaTransformationError(
                    f"The value {plain!r} can't be used on {field!r}: write an integrity level name ("
                    f"{', '.join(_NAMES)}), a SID ({', '.join(_SIDS)}) or the RID as a number, without wildcards or "
                    "the cased modifier",
                    source=detection_item.source,
                )
            modified = True
            if rid not in seen:
                seen.add(rid)
                results.append(SigmaNumber(rid))
        if not modified:
            return None
        # A converted item is saved with numbers, so it may only keep modifiers pySigma accepts on a number when the
        # saved rule is read back: `all` and `neq`. `expand` is dropped: the value was converted, so it had no
        # placeholders and `expand` changed nothing, but pySigma rejects it on a number. pySigma 2.2.0 lets no other
        # modifier leave a plain string to convert; any that a later version might is refused rather than saved.
        modifiers = [modifier for modifier in detection_item.modifiers if modifier is not SigmaExpandModifier]
        unexpected = [m.__name__ for m in modifiers if m not in (SigmaAllModifier, SigmaNegateModifier)]
        if unexpected:
            raise SigmaTransformationError(
                f"The modifiers {', '.join(unexpected)} can't be kept on {field!r} once its value is a number",
                source=detection_item.source,
            )
        detection_item.modifiers = modifiers
        detection_item.value = results
        # Change the item in place rather than returning it: pySigma 2.2.0's `apply_detection` turns off
        # `to_plain()` for a returned item, so `rule.detection.to_dict()` would raise. Keep `original_value`, which
        # `to_plain()` reads, in step with `value`, as the Sysmon `EventType` conversion above does.
        detection_item.original_value = results.copy()
        self.processing_item_applied(detection_item)
        return None
