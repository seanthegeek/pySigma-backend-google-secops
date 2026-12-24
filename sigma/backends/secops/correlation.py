"""Read a Sigma correlation rule for the backend (#97): what it asks for, checked and copied.

pySigma keeps much of a correlation rule as the rule file gave it, and its pipeline pass renames the group-by, alias
and condition fields of the rule object as if the correlation rule had events of its own. So the backend reads the rule
once, before that pass, with checked_correlation(), and builds the YARA-L rule only from the result, an immutable
CorrelationInput. Everything the backend can't write is refused here or, when it depends on the fields' UDM names, by
grouping_field(), check_comparable() and counted_field().

The specification quoted in the comments is
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md.
"""

import operator
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionItem,
    CorrelationConditionNOT,
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationFieldAlias,
    SigmaCorrelationFieldAliases,
    SigmaCorrelationRule,
    SigmaCorrelationTimespan,
    SigmaCorrelationType,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.exceptions import (
    SigmaCorrelationRuleError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaTransformationError,
)
from sigma.pipelines.secops.field_types import INTEGER_MAXIMUMS, INTEGER_MINIMUMS, UDMFieldType, udm_field_type
from sigma.pipelines.secops.postprocessing import YaraLPostprocessingTransformation
from sigma.pipelines.secops.yara_l_sections import (
    AGGREGATES,
    MAX_RULE_CHARACTERS,
    check_group_name,
    whole_number_text,
    window_text,
)
from sigma.rule import SigmaRule

TEMPORAL_TYPES = frozenset({SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.TEMPORAL_ORDERED})
"""The correlation types that need an event of each rule, so each rule gets an event variable of its own. The other
types look at the events of all their rules together, in one event variable."""

# The correlation types the backend writes, and why it can't write another one.
_CONVERTED_TYPES = frozenset({SigmaCorrelationType.EVENT_COUNT, *AGGREGATES, *TEMPORAL_TYPES})
_REFUSAL_REASONS: Mapping[object, str] = MappingProxyType(
    {
        SigmaCorrelationType.VALUE_PERCENTILE: (
            ": YARA-L has no percentile function. value_median is the 50th percentile"
        )
    }
)
# The types that need a number to add up.
_NUMBER_TYPES = frozenset(
    {SigmaCorrelationType.VALUE_SUM, SigmaCorrelationType.VALUE_AVG, SigmaCorrelationType.VALUE_MEDIAN}
)
_GROUPED_PREFIX = "grouped."

MAX_GROUP_BY = 20
"""The most group-by entries a correlation rule may have. This is the backend's own limit: every entry is looked up in
every rule the correlation rule refers to."""

MAX_LOOKED_UP_FIELDS = 100
"""How many of a correlation rule's own fields are looked up in each rule it refers to, for the same reason. The others
are written in the meta: "fields" line as the rule names them."""

MAX_LOOK_UP_CHARACTERS = 10 * MAX_RULE_CHARACTERS
"""The most characters the names to look up may have, added up over all the rules a correlation rule refers to. This is
the backend's own limit too, because each name is looked up again in each rule."""

# What each operator of a condition asks of a count.
_COMPARE: Mapping[SigmaCorrelationConditionOperator, Callable[[int, int], bool]] = MappingProxyType(
    {
        SigmaCorrelationConditionOperator.LT: operator.lt,
        SigmaCorrelationConditionOperator.LTE: operator.le,
        SigmaCorrelationConditionOperator.GT: operator.gt,
        SigmaCorrelationConditionOperator.GTE: operator.ge,
        SigmaCorrelationConditionOperator.EQ: operator.eq,
        SigmaCorrelationConditionOperator.NEQ: operator.ne,
    }
)


@dataclass(frozen=True)
class BaseRule:
    """A rule the correlation rule refers to, and the name or ID it uses for it."""

    label: str
    rule: SigmaRule


@dataclass(frozen=True)
class Threshold:
    """A condition that compares a number: the operator and the whole number to compare with."""

    op: SigmaCorrelationConditionOperator
    count: int


@dataclass(frozen=True)
class CorrelationInput:
    """What a correlation rule asks for, copied from it before the pipeline changes it.

    - group_by has each entry once, in the rule's order.
    - aliases maps an alias to the field it stands for in each of rules, by the rule's position in rules. A rule the
      alias doesn't mention has none.
    - field is the field whose values a value_* type looks at, or None for event_count.
    - fields are the first MAX_LOOKED_UP_FIELDS of the correlation rule's own fields, each once, in its order, and
      other_fields are the rest.
    - window is the timespan as a YARA-L match window.
    - threshold is the condition of a type that counts events or looks at a field's values. It is None for
      TEMPORAL_TYPES, whose condition is always that every one of rules matches (see _check_every_rule_must_match).
    """

    type: SigmaCorrelationType
    rules: tuple[BaseRule, ...]
    group_by: tuple[str, ...]
    aliases: Mapping[str, Mapping[int, str]]
    field: str | None
    fields: tuple[str, ...]
    other_fields: tuple[str, ...]
    window: str
    threshold: Threshold | None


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
    threshold: Threshold | None = None
    field: str | None = None
    if correlation_type in TEMPORAL_TYPES:
        _check_every_rule_must_match(rule.condition, correlation_type, rules)
    else:
        threshold, field = _checked_condition(rule.condition, correlation_type, aliases)
    timespan = rule.timespan
    if not isinstance(timespan, SigmaCorrelationTimespan):
        raise SigmaTransformationError(f"The timespan must be a Sigma timespan, not {type(timespan).__name__}")
    window = window_text(timespan.spec, timespan.count, timespan.unit)
    own_fields = tuple(dict.fromkeys(YaraLPostprocessingTransformation.checked_fields(rule)))
    fields, other_fields = own_fields[:MAX_LOOKED_UP_FIELDS], own_fields[MAX_LOOKED_UP_FIELDS:]
    return CorrelationInput(correlation_type, rules, group_by, aliases, field, fields, other_fields, window, threshold)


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
    if correlation_type not in _CONVERTED_TYPES:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The correlation type {correlation_type} can't be converted{_REFUSAL_REASONS.get(correlation_type, '')}"
        )
    return correlation_type


def _checked_rules(references: object) -> tuple[BaseRule, ...]:
    if not isinstance(references, list | tuple) or not references:
        raise SigmaTransformationError("The correlation rule doesn't refer to any rule")
    rules: list[BaseRule] = []
    seen: set[int] = set()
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
        if id(rule) in seen:
            raise SigmaFeatureNotSupportedByBackendError(f"The correlation rule refers to the rule {label!r} twice")
        seen.add(id(rule))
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


def _checked_aliases(aliases: object, rules: tuple[BaseRule, ...]) -> dict[str, dict[int, str]]:
    """Return the field each alias stands for in each rule. A name in an alias that isn't one of rules is ignored."""
    if not isinstance(aliases, SigmaCorrelationFieldAliases) or not isinstance(aliases.aliases, dict):
        raise SigmaTransformationError(f"The aliases must be Sigma field aliases, not {type(aliases).__name__}")
    positions = _rule_positions(rules)
    checked: dict[str, dict[int, str]] = {}
    for alias in aliases.aliases.values():
        if not isinstance(alias, SigmaCorrelationFieldAlias) or not isinstance(alias.mapping, dict):
            raise SigmaTransformationError(f"An alias must be a Sigma field alias, not {type(alias).__name__}")
        name: object = alias.alias
        if not isinstance(name, str):
            raise SigmaTransformationError(f"An alias must be a string, not {type(name).__name__}")
        fields: dict[int, str] = {}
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
            if fields.setdefault(index, field) != field:
                raise SigmaTransformationError(
                    f"The alias {name!r} names two fields for the rule {rules[index].label!r}"
                )
        checked[name] = fields
    return checked


def _checked_group_by(group_by: object) -> tuple[str, ...]:
    if group_by is None or group_by == []:
        # "Use: mandatory" in the specification's section on group-by, and a match: section needs a variable.
        raise SigmaFeatureNotSupportedByBackendError(
            "The correlation rule has no group-by, and a YARA-L rule that looks at events over time must group them by "
            "at least one field"
        )
    if not isinstance(group_by, list | tuple):
        raise SigmaTransformationError(f"group-by must be a list of field names, not {type(group_by).__name__}")
    if len(group_by) > MAX_GROUP_BY:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The correlation rule has {len(group_by)} group-by entries, and the SecOps backend accepts at most "
            f"{MAX_GROUP_BY}"
        )
    for name in group_by:
        if not isinstance(name, str):
            raise SigmaTransformationError(f"group-by must be a list of field names, but has a {type(name).__name__}")
        check_group_name(name)
    # An entry listed again would add nothing to the YARA-L rule either way, but it would be looked up in every rule.
    return tuple(dict.fromkeys(group_by))


def _checked_threshold(
    condition: object, correlation_type: SigmaCorrelationType
) -> tuple[Threshold, SigmaCorrelationCondition]:
    """The number a condition compares, and the condition itself, now known to be one, for the caller to check its
    field."""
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
    return Threshold(condition.op, count), condition


def _check_every_rule_must_match(
    condition: object, correlation_type: SigmaCorrelationType, rules: tuple[BaseRule, ...]
) -> None:
    """Refuse a condition of a temporal type unless it holds exactly when every one of rules matches.

    An expression (pySigma's extended condition) must be the names of all the rules joined with "and".

    A number is compared with "the count of different event types (Sigma rules matching)", as the specification's
    section on the condition says. In a group with at least one event, which is all YARA-L reports on, that count is
    from 1 to the number of rules. So the condition is accepted when only the number of rules meets it: gte: N, gt: N-1
    and eq: N for N rules, and also neq: 1 for two rules, and lte: 1 or lt: 2 for one. Without a condition, pySigma
    gives gte: N ("All events defined by the rules referred by the rule field must occur", the section on temporal).
    """
    if isinstance(condition, SigmaExtendedCorrelationCondition):
        _check_joins_every_rule(condition, rules)
        return
    threshold, condition = _checked_threshold(condition, correlation_type)
    if condition.fieldref is not None:
        raise SigmaTransformationError(
            f"The condition of a {correlation_type} correlation has a field, but it counts the rules that match, not a "
            "field's values: remove the field"
        )
    compare = _COMPARE[threshold.op]
    met = [matching for matching in range(1, len(rules) + 1) if compare(matching, threshold.count)]
    if met == [len(rules)]:
        return
    written = f"{threshold.op.name.lower()}: {threshold.count}"
    if not met:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The condition {written} can't be met: it compares how many of the correlation rule's rules match, which "
            f"is from 1 to {len(rules)}"
        )
    raise SigmaFeatureNotSupportedByBackendError(
        f"The condition {written} can be met when only some of the correlation rule's {len(rules)} rules match, and "
        f"the SecOps backend can only write that all of them must match: use gte: {len(rules)}, or leave out the "
        "condition"
    )


def _check_joins_every_rule(condition: SigmaExtendedCorrelationCondition, rules: tuple[BaseRule, ...]) -> None:
    """Refuse an expression that isn't the names of all the rules joined with "and", in any nesting."""
    named: set[str] = set()
    remaining: list[object] = [condition.parsed]
    while remaining:
        part = remaining.pop()
        if isinstance(part, SigmaRuleReference) and isinstance(part.reference, str):
            named.add(part.reference)
        elif isinstance(part, CorrelationConditionAND):
            remaining.extend(part.args)
        elif isinstance(part, CorrelationConditionItem):
            word = "not" if isinstance(part, CorrelationConditionNOT) else "or"
            raise SigmaFeatureNotSupportedByBackendError(
                f"The condition uses {word!r}, and the SecOps backend can only write that all the rules of a temporal "
                "correlation must match: join their names with 'and', or leave out the condition"
            )
        else:
            raise SigmaTransformationError(f"The condition has a {type(part).__name__}, which isn't a rule name")
    if named != {base.label for base in rules}:
        raise SigmaTransformationError("The condition doesn't name the same rules as the correlation rule's rules")


def _checked_condition(
    condition: object, correlation_type: SigmaCorrelationType, aliases: Mapping[str, object]
) -> tuple[Threshold, str | None]:
    threshold, condition = _checked_threshold(condition, correlation_type)
    fieldref: object = condition.fieldref
    if correlation_type not in AGGREGATES:
        if fieldref is not None:
            raise SigmaTransformationError(
                "The condition of an event_count correlation has a field, but event_count counts events, not a field's "
                "values: use value_count, or remove the field"
            )
        return threshold, None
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
    return threshold, field


def check_reachable(
    correlation_type: SigmaCorrelationType, threshold: Threshold, field_type: UDMFieldType | None
) -> None:
    """Refuse a condition that no group of at least one event can meet, because YARA-L reports only on events.

    A group has at least 1 event, and every event in it has a value that isn't empty or 0 (field_is_set_line). So the
    smallest count is 1, and so is the smallest sum, average or median of an unsigned field. A signed or float field
    can also hold negative numbers, so any condition can be met there: -1 and 1 have the sum and the average 0.
    """
    unsigned = field_type is not None and INTEGER_MINIMUMS.get(field_type.schema_type) == 0
    if correlation_type in _NUMBER_TYPES and not unsigned:
        return
    lowest = 1
    op, count = threshold.op, threshold.count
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
        raise SigmaFeatureNotSupportedByBackendError(
            f"{described} can't be found after the pipeline ran: a step drops the name from the rule's list of fields, "
            "or moves it to another place there"
        )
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


def grouping_field(use: FieldUse, names: Sequence[str], udm_schema: dict[str, Any]) -> tuple[str, UDMFieldType]:
    """The one UDM field a group-by field maps to, and its type, or raise. Strings, whole numbers and enums compile as
    match variables on a tenant (#55, C4)."""
    field_type = _checked_udm_field(use, names, udm_schema, "in group-by, or in aliases")
    if field_type.kind in ("string", "enum") or field_type.schema_type in INTEGER_MAXIMUMS:
        return names[0], field_type
    raise SigmaFeatureNotSupportedByBackendError(
        f"{use.described} is the UDM field {names[0]!r} of type {field_type.schema_type}, and the SecOps backend "
        "groups only by fields that hold text, a whole number or one of a fixed list of names"
    )


def check_comparable(entry: str, found: Sequence[tuple[str, str, UDMFieldType]]) -> None:
    """Refuse a group-by entry whose fields in different events can't hold the same value.

    found has, for each event of a temporal correlation, the rule's name and the field the entry stands for there, with
    its type. The rule gives all of them to one placeholder, which means that they are equal. Text and whole numbers
    are never equal, and the same name in two enumerated types needn't mean the same. Google's functions page has one
    type for all whole numbers (INT, https://docs.cloud.google.com/chronicle/docs/yara-l/functions), so an int32 field
    can be compared with a uint64 field.
    """
    first_label, first_field, first_type = found[0]
    for label, field, field_type in found[1:]:
        if field_type.kind != first_type.kind or (
            field_type.kind == "enum" and field_type.schema_type != first_type.schema_type
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                f"The group-by field {entry!r} stands for fields that can't be compared: {first_field} of type "
                f"{first_type.schema_type} in the rule {first_label!r}, and {field} of type {field_type.schema_type} "
                f"in the rule {label!r}. The fields must all hold text, all hold whole numbers, or all have the same "
                "fixed list of names"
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
