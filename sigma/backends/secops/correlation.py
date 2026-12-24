"""Read a Sigma correlation rule for the backend (#97): what it asks for, checked and copied.

pySigma keeps much of a correlation rule as the rule file gave it, and its pipeline pass renames the group-by, alias
and condition fields of the rule object as if the correlation rule had events of its own. So the backend reads the rule
once, before that pass, with checked_correlation(), and builds the YARA-L rule only from the result, an immutable
CorrelationInput. Everything the backend can't write is refused here or, when it depends on the fields' UDM names, by
grouping_field() and counted_field().

The specification quoted in the comments is
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md.
"""

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sigma.correlations import (
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationFieldAlias,
    SigmaCorrelationFieldAliases,
    SigmaCorrelationRule,
    SigmaCorrelationTimespan,
    SigmaCorrelationType,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaCorrelationRuleError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaTransformationError,
)
from sigma.pipelines.secops.field_types import INTEGER_MAXIMUMS, INTEGER_MINIMUMS, UDMFieldType, udm_field_type
from sigma.pipelines.secops.postprocessing import YaraLPostprocessingTransformation
from sigma.pipelines.secops.yara_l_sections import AGGREGATES, whole_number_text, window_text
from sigma.rule import SigmaRule

# The correlation types the backend writes, all with one event variable for every rule they refer to.
_CONVERTED_TYPES = frozenset({SigmaCorrelationType.EVENT_COUNT, *AGGREGATES})
# The types that need a number to add up.
_NUMBER_TYPES = frozenset(
    {SigmaCorrelationType.VALUE_SUM, SigmaCorrelationType.VALUE_AVG, SigmaCorrelationType.VALUE_MEDIAN}
)
_GROUPED_PREFIX = "grouped."


@dataclass(frozen=True)
class BaseRule:
    """A rule the correlation rule refers to, and the name or ID it uses for it."""

    label: str
    rule: SigmaRule


@dataclass(frozen=True)
class CorrelationInput:
    """What a correlation rule asks for, copied from it before the pipeline changes it.

    - group_by has each entry once, in the rule's order.
    - aliases maps an alias to the field it stands for in each of rules, in the same order, with None for a rule the
      alias doesn't mention.
    - field is the field whose values a value_* type looks at, or None for event_count.
    - window is the timespan as a YARA-L match window.
    """

    type: SigmaCorrelationType
    rules: tuple[BaseRule, ...]
    group_by: tuple[str, ...]
    aliases: Mapping[str, tuple[str | None, ...]]
    field: str | None
    fields: tuple[str, ...]
    window: str
    op: SigmaCorrelationConditionOperator
    count: int


def checked_correlation(rule: SigmaCorrelationRule) -> CorrelationInput:
    """Check a correlation rule's values and copy them, or raise a pySigma error that says what can't be converted."""
    _check_parse_errors(rule)
    correlation_type = _checked_type(rule.type)
    rules = _checked_rules(rule.referenced_rules)
    if rule.custom_attributes.get("event_types") is not None:
        raise SigmaTransformationError(
            "event_types can't be used on a correlation rule, because it doesn't look at events itself: set it on the "
            "rules the correlation rule refers to"
        )
    aliases = _checked_aliases(rule.aliases, rules)
    group_by = _checked_group_by(rule.group_by)
    op, count, field = _checked_condition(rule.condition, correlation_type, aliases)
    timespan = rule.timespan
    if not isinstance(timespan, SigmaCorrelationTimespan):
        raise SigmaTransformationError(f"The timespan must be a Sigma timespan, not {type(timespan).__name__}")
    window = window_text(timespan.spec, timespan.count, timespan.unit)
    YaraLPostprocessingTransformation.check_fields_before_pipeline(rule)
    return CorrelationInput(
        correlation_type, rules, group_by, aliases, field, tuple(rule.fields or ()), window, op, count
    )


def _check_parse_errors(rule: SigmaCorrelationRule) -> None:
    """Refuse a rule whose correlation section pySigma couldn't read.

    With collect_errors on, pySigma puts a default in place of a part it can't read: an invalid condition becomes "at
    least 1", which would alert on every event.
    """
    for error in rule.errors:
        if isinstance(error, SigmaCorrelationRuleError):
            message = error.args[0] if error.args else type(error).__name__
            raise SigmaTransformationError(f"The correlation rule has an error, so it can't be converted: {message}")


def _checked_type(correlation_type: object) -> SigmaCorrelationType:
    if not isinstance(correlation_type, SigmaCorrelationType):
        raise SigmaTransformationError(f"{correlation_type!r} isn't a Sigma correlation type")
    if correlation_type is SigmaCorrelationType.VALUE_PERCENTILE:
        raise SigmaFeatureNotSupportedByBackendError(
            "The correlation type value_percentile can't be converted: YARA-L has no percentile function. value_median "
            "is the 50th percentile"
        )
    if correlation_type not in _CONVERTED_TYPES:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The correlation type {correlation_type} isn't supported by the SecOps backend"
        )
    return correlation_type


def _checked_rules(references: object) -> tuple[BaseRule, ...]:
    if not isinstance(references, list | tuple) or not references:
        raise SigmaTransformationError("The correlation rule doesn't refer to any rule")
    rules: list[BaseRule] = []
    for reference in references:
        if not isinstance(reference, SigmaRuleReference) or not isinstance(reference.reference, str):
            raise SigmaTransformationError(
                f"A rule the correlation rule refers to must be a rule reference, not {type(reference).__name__}"
            )
        label = reference.reference
        rule: object = getattr(reference, "rule", None)
        if isinstance(rule, SigmaCorrelationRule):
            raise SigmaFeatureNotSupportedByBackendError(
                f"The rule {label!r} is a correlation rule itself, and the SecOps backend can't convert a correlation "
                "of correlations"
            )
        if not isinstance(rule, SigmaRule):
            raise SigmaTransformationError(
                f"The rule {label!r} isn't available: convert the correlation rule in one collection with the rules it "
                "refers to"
            )
        if any(rule is other.rule for other in rules):
            raise SigmaFeatureNotSupportedByBackendError(f"The correlation rule refers to the rule {label!r} twice")
        rules.append(BaseRule(label, rule))
    return tuple(rules)


def _rule_positions(rules: tuple[BaseRule, ...]) -> dict[object, int]:
    """The position in rules of each text or ID an alias may name a rule by: the text used in rules, then the rule's
    name and its ID."""
    positions: dict[object, int] = {base.label: index for index, base in enumerate(rules)}
    for index, base in enumerate(rules):
        for key in (base.rule.name, base.rule.id):
            if key is not None:
                positions.setdefault(key, index)
    return positions


def _position(positions: Mapping[object, int], reference: str) -> int | None:
    if reference in positions:
        return positions[reference]
    try:
        return positions.get(uuid.UUID(reference))
    except ValueError:
        return None


def _checked_aliases(aliases: object, rules: tuple[BaseRule, ...]) -> dict[str, tuple[str | None, ...]]:
    """Return the field each alias stands for in each rule. A name in an alias that isn't one of rules is ignored."""
    if not isinstance(aliases, SigmaCorrelationFieldAliases) or not isinstance(aliases.aliases, dict):
        raise SigmaTransformationError(f"The aliases must be Sigma field aliases, not {type(aliases).__name__}")
    positions = _rule_positions(rules)
    checked: dict[str, tuple[str | None, ...]] = {}
    for alias in aliases.aliases.values():
        if not isinstance(alias, SigmaCorrelationFieldAlias) or not isinstance(alias.mapping, dict):
            raise SigmaTransformationError(f"An alias must be a Sigma field alias, not {type(alias).__name__}")
        name: object = alias.alias
        if not isinstance(name, str):
            raise SigmaTransformationError(f"An alias must be a string, not {type(name).__name__}")
        fields: list[str | None] = [None] * len(rules)
        for reference, field in alias.mapping.items():
            if not isinstance(reference, SigmaRuleReference) or not isinstance(reference.reference, str):
                raise SigmaTransformationError(f"The alias {name!r} has a rule name that isn't a string")
            if not isinstance(field, str):
                raise SigmaTransformationError(
                    f"The alias {name!r} must name one field for the rule {reference.reference!r}, not a "
                    f"{type(field).__name__}"
                )
            index = _position(positions, reference.reference)
            if index is None:
                continue
            if fields[index] not in (None, field):
                raise SigmaTransformationError(
                    f"The alias {name!r} names two fields for the rule {rules[index].label!r}"
                )
            fields[index] = field
        checked[name] = tuple(fields)
    return checked


def _checked_group_by(group_by: object) -> tuple[str, ...]:
    if group_by is None or group_by == []:
        # "Use: mandatory" in the specification's section on group-by, and a match: section needs a variable.
        raise SigmaFeatureNotSupportedByBackendError(
            "The correlation rule has no group-by, and a YARA-L rule that counts events over time must group them by "
            "at least one field"
        )
    if not isinstance(group_by, list | tuple):
        raise SigmaTransformationError(f"group-by must be a list of field names, not {type(group_by).__name__}")
    for name in group_by:
        if not isinstance(name, str):
            raise SigmaTransformationError(f"group-by must be a list of field names, but has a {type(name).__name__}")
    return tuple(dict.fromkeys(group_by))


def _checked_condition(
    condition: object, correlation_type: SigmaCorrelationType, aliases: Mapping[str, object]
) -> tuple[SigmaCorrelationConditionOperator, int, str | None]:
    if not isinstance(condition, SigmaCorrelationCondition):
        raise SigmaTransformationError(f"The condition must compare a number, not be a {type(condition).__name__}")
    if not isinstance(condition.op, SigmaCorrelationConditionOperator):
        raise SigmaTransformationError(f"{condition.op!r} isn't a Sigma correlation condition operator")
    # Checks the type and range too, so the count is an int afterwards.
    count = int(whole_number_text(condition.count))
    if condition.percentile is not None:
        raise SigmaTransformationError(
            f"The condition has a percentile, which only value_percentile uses, not {correlation_type}"
        )
    fieldref: object = condition.fieldref
    if correlation_type not in AGGREGATES:
        if fieldref is not None:
            raise SigmaTransformationError(
                "The condition of an event_count correlation has a field, but event_count counts events, not a field's "
                "values: use value_count, or remove the field"
            )
        return condition.op, count, None
    names = fieldref if isinstance(fieldref, list | tuple) else [fieldref]
    if len(names) > 1:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The condition names {len(names)} fields, and the SecOps backend can look at the values of one field only"
        )
    if not names or not isinstance(names[0], str):
        raise SigmaTransformationError("The condition's field must be a field name")
    field = names[0]
    if field in aliases:
        # "The alias field names can then be referenced in group-by attributes": nowhere else.
        raise SigmaFeatureNotSupportedByBackendError(
            f"The condition's field {field!r} is an alias, and aliases can be used only in group-by: write the field's "
            "own name"
        )
    return condition.op, count, field


def check_reachable(
    correlation_type: SigmaCorrelationType,
    op: SigmaCorrelationConditionOperator,
    count: int,
    field_type: UDMFieldType | None,
) -> None:
    """Refuse a condition that no group of at least one event can meet, because YARA-L reports only on events.

    A group has at least 1 event, and at least 1 value (events without the field are left out). On an unsigned field
    the smallest sum is 0, and the smallest average or median is 1, because zeros are ignored. Other sums and averages
    can be negative, so any condition can be met.
    """
    lowest: int | None = 1
    if correlation_type in _NUMBER_TYPES:
        unsigned = field_type is not None and INTEGER_MINIMUMS.get(field_type.schema_type) == 0
        lowest = None if not unsigned else 0 if correlation_type is SigmaCorrelationType.VALUE_SUM else 1
    if lowest is None:
        return
    operators = SigmaCorrelationConditionOperator
    unreachable = (op is operators.LT and count <= lowest) or (op in (operators.LTE, operators.EQ) and count < lowest)
    if unreachable:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The condition {op.name.lower()}: {count} can't be converted: YARA-L reports only on events that "
            f"happened, and the smallest value they can give {correlation_type} is {lowest}"
        )


@dataclass(frozen=True)
class FieldUse:
    """A field a correlation rule names: the name as written, and how an error message calls it."""

    name: str
    described: str


def _checked_udm_field(use: FieldUse, names: Sequence[str], udm_schema: dict[str, Any], hint: str) -> UDMFieldType:
    """The type of the one UDM field that names holds, the names the pipeline gave a field, or raise.

    hint says where to write one of a grouped alias's members instead.
    """
    described = use.described
    if len(names) > 1:
        raise SigmaFeatureNotSupportedByBackendError(
            f"{described} maps to several fields ({', '.join(names)}), and only one can be used"
        )
    if not names:
        raise SigmaFeatureNotSupportedByBackendError(f"{described} is removed by the pipeline")
    name = names[0]
    alias = name.removeprefix(_GROUPED_PREFIX)
    members = udm_schema["GroupedFields"].get(alias)
    if members is not None:
        # On a tenant $event1.hostname doesn't compile and $event1.grouped.hostname finds no events (#55, #145), and a
        # match variable can't be assigned inside an OR of the members (#55, C1).
        # The example is the shortest name, one about the principal if there is any: principal.hostname.
        example = min(members, key=lambda member: (not member.startswith("principal."), member.count("."), len(member)))
        raise SigmaFeatureNotSupportedByBackendError(
            f"{described} maps to {alias!r}, which covers several UDM fields ({', '.join(members)}), and a YARA-L rule "
            f"needs one field here. Use one of them {hint}, such as {example}"
        )
    field_type = udm_field_type(name, udm_schema)
    if field_type is None:
        reason = "didn't map it to one" if name == use.name else f"maps it to {name!r}, which isn't one either"
        raise SigmaFeatureNotSupportedByBackendError(f"{described} isn't a UDM field, and the pipeline {reason}")
    return field_type


def grouping_field(use: FieldUse, names: Sequence[str], udm_schema: dict[str, Any]) -> str:
    """The one UDM field a group-by field maps to, or raise. Strings, whole numbers and enums compile as match
    variables on a tenant (#55, C4)."""
    field_type = _checked_udm_field(use, names, udm_schema, "in group-by, or in aliases")
    if field_type.kind in ("string", "enum") or field_type.schema_type in INTEGER_MAXIMUMS:
        return names[0]
    raise SigmaFeatureNotSupportedByBackendError(
        f"{use.described} is the UDM field {names[0]!r} of type {field_type.schema_type}, and the SecOps backend "
        "groups only by fields that hold text, a whole number or one of a fixed list of names"
    )


def counted_field(
    use: FieldUse, names: Sequence[str], udm_schema: dict[str, Any], correlation_type: SigmaCorrelationType
) -> tuple[str, UDMFieldType]:
    """The one UDM field whose values a value_* correlation looks at, and its type, or raise."""
    field_type = _checked_udm_field(use, names, udm_schema, "as the condition's field")
    allowed = ("number",) if correlation_type in _NUMBER_TYPES else ("string", "number")
    if field_type.kind in allowed:
        return names[0], field_type
    needs = "a number" if correlation_type in _NUMBER_TYPES else "text or a number"
    raise SigmaFeatureNotSupportedByBackendError(
        f"{use.described} is the UDM field {names[0]!r} of type {field_type.schema_type}, and {correlation_type} "
        f"needs a field that holds {needs}"
    )
