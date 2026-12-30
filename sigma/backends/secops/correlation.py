"""Read a Sigma correlation rule for the backend (#97): what it asks for, checked and copied.

pySigma keeps much of a correlation rule as the rule file gave it, and its pipeline pass renames the group-by, alias
and condition fields of the rule object as if the correlation rule had events of its own. So the backend reads the rule
once, before that pass, with checked_correlation(), and builds the YARA-L rule only from the result, an immutable
CorrelationInput. Everything the backend can't write is refused here or, when it depends on the fields' UDM names, by
grouping_field(), check_comparable() and counted_field(). One kind of field is refused before those, by
SecOpsBackend._names_from_pipeline(): one that is only a part of the URL in a proxy or web server rule.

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
    CorrelationConditionOR,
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
from sigma.pipelines.secops.mappings import UNMAPPED_FIELD_REASONS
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
"""The correlation types whose condition says which rules must match (see TemporalCondition), so a YARA-L rule can need
events of several rules, each with an event variable. The other types look at the events of all their rules together, in
one event variable."""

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
class ConvertibleConditions:
    """The conditions a temporal type converts, as its refusals describe them (see _not_converted). The tests convert
    every example."""

    with_rules_list: Mapping[str | None, str]
    """Conditions without rule names, which need a "rules" list, and what each asks for. None is no condition."""
    expressions: tuple[str, ...]
    """Examples of conditions that name each rule once. They convert with a "rules" list that has the same order as
    their names, and without a "rules" list."""
    requirements: str
    """What else the type asks of a condition."""

    def text(self, correlation_type: SigmaCorrelationType) -> str:
        numbers = " or ".join(
            f"{condition or 'no condition'} ({asks})" for condition, asks in self.with_rules_list.items()
        )
        *first, last = (repr(expression) for expression in self.expressions)
        return (
            f"Conditions that convert in {correlation_type}: with a 'rules' list, {numbers}; with or without one, "
            f"{', '.join(first)} or {last}, with each rule named once. {self.requirements}. "
            "See https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/correlation-rules.md"
        )


CONVERTIBLE_CONDITIONS: Mapping[SigmaCorrelationType, ConvertibleConditions] = MappingProxyType(
    {
        SigmaCorrelationType.TEMPORAL: ConvertibleConditions(
            MappingProxyType({None: "every rule must match", "gte: 1": "any one rule is enough"}),
            ("a and b", "a or b", "a and (b or c)"),
            "'not' needs temporal_ordered",
        ),
        SigmaCorrelationType.TEMPORAL_ORDERED: ConvertibleConditions(
            MappingProxyType({None: "every rule must match, in that order"}),
            ("a and b", "a and (b or c)", "a and not b", "a and not (b or c)"),
            "The order is the one of 'rules' or, without it, of the names in the condition. In it, the rules with "
            "'not' must be all before or all after the others, and rules without 'not' that are joined with 'or' must "
            "be next to each other. With 'not', only one other rule, or one group joined with 'or', can be named",
        ),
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
class TemporalCondition:
    """Which rules must match for a correlation rule of a temporal type to match, by their positions in its rules.

    - required has groups of rules, at least one, and each group needs an event that any one of its rules matches.
    - absent has the rules that must not match, in the timespan after the event of the only group of required when they
      come after its rules in the order of the rules, or in the timespan before it when they come before them
      (absent_before). Only temporal_ordered has any.

    No rule is named twice, and the groups and the positions in each are in the order of the rules.
    """

    required: tuple[tuple[int, ...], ...]
    absent: tuple[int, ...] = ()

    @property
    def absent_before(self) -> bool:
        return bool(self.absent) and self.absent[0] < self.required[0][0]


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
    - threshold is the condition of a type that counts events or looks at a field's values, and None for
      TEMPORAL_TYPES.
    - temporal is the condition of one of TEMPORAL_TYPES, and None for the other types.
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
    temporal: TemporalCondition | None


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
    temporal: TemporalCondition | None = None
    field: str | None = None
    if correlation_type in TEMPORAL_TYPES:
        temporal = _temporal_condition(rule.condition, correlation_type, rules)
    else:
        threshold, field = _checked_condition(rule.condition, correlation_type, aliases)
    timespan = rule.timespan
    if not isinstance(timespan, SigmaCorrelationTimespan):
        raise SigmaTransformationError(f"The timespan must be a Sigma timespan, not {type(timespan).__name__}")
    window = window_text(timespan.spec, timespan.count, timespan.unit)
    own_fields = tuple(dict.fromkeys(YaraLPostprocessingTransformation.checked_fields(rule)))
    fields, other_fields = own_fields[:MAX_LOOKED_UP_FIELDS], own_fields[MAX_LOOKED_UP_FIELDS:]
    return CorrelationInput(
        correlation_type, rules, group_by, aliases, field, fields, other_fields, window, threshold, temporal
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


def _not_converted(fact: str, correlation_type: SigmaCorrelationType) -> SigmaFeatureNotSupportedByBackendError:
    """The error for a condition of a temporal type that asks for something the backend doesn't convert.

    Refusals of a condition that can't be read as one don't come from here and don't list conditions that convert: a
    number that is negative, too large or not whole (whole_number_text), a key that doesn't belong, such as percentile,
    and a tree that was changed in Python.

    fact names what in the condition isn't converted. It must be true of every condition that reaches the refusal, so
    it gives no advice and no reason that holds only for some of them. What to write instead is the same text for every
    condition of the type, from CONVERTIBLE_CONDITIONS.
    """
    return SigmaFeatureNotSupportedByBackendError(
        f"{fact}. {CONVERTIBLE_CONDITIONS[correlation_type].text(correlation_type)}"
    )


def _temporal_condition(
    condition: object, correlation_type: SigmaCorrelationType, rules: tuple[BaseRule, ...]
) -> TemporalCondition:
    """Read the condition of a temporal type, or refuse it. This is the only reader of such a condition.

    It is a number (_counted_rules) or an expression of rule names, pySigma's extended condition (_named_rules). What
    it accepts means the same as the condition for every group with at least one event, which is all YARA-L reports on.
    """
    if isinstance(condition, SigmaExtendedCorrelationCondition):
        temporal = _named_rules(condition.parsed, correlation_type, rules)
    else:
        temporal = _counted_rules(condition, correlation_type, len(rules))
    if correlation_type is SigmaCorrelationType.TEMPORAL_ORDERED:
        _check_order(temporal, correlation_type, rules)
    elif temporal.absent:
        # Without an order, "a and not b" could mean no b after a, before it, or in some window that has a. The
        # specification doesn't say.
        raise _not_converted("The condition has a 'not'", correlation_type)
    return temporal


def _counted_rules(
    condition: object, correlation_type: SigmaCorrelationType, number_of_rules: int
) -> TemporalCondition:
    """Read a condition that compares a number with "the count of different event types (Sigma rules matching)", as the
    specification's section on the condition says.

    In a group with at least one event that count is from 1 to the number of rules. Two sets of counts can be written:
    only the number of rules (gte: N, gt: N-1 and eq: N for N rules, and also neq: 1 for two), where every rule must
    match, and all of them (gte: 1, gt: 0, neq: 0, lte: N and so on), where any one rule is enough. Without a
    condition, pySigma gives gte: N ("All events defined by the rules referred by the rule field must occur", the
    section on temporal). No other number is written: a tenant refused "2 of" three events (#55, C6), and a count such
    as eq: 1 needs rules not to match without naming them.
    """
    threshold, condition = _checked_threshold(condition, correlation_type)
    if condition.fieldref is not None:
        raise SigmaTransformationError(
            f"The condition of a {correlation_type} correlation has a field, but it counts the rules that match, not a "
            "field's values: remove the field"
        )
    compare = _COMPARE[threshold.op]
    met = [matching for matching in range(1, number_of_rules + 1) if compare(matching, threshold.count)]
    if met == [number_of_rules]:
        return TemporalCondition(tuple((position,) for position in range(number_of_rules)))
    if len(met) == number_of_rules:
        return TemporalCondition((tuple(range(number_of_rules)),))
    written = f"{threshold.op.name.lower()}: {threshold.count}"
    if not met:
        raise _not_converted(
            f"The condition {written} is met by no number of matching rules from 1 to {number_of_rules}",
            correlation_type,
        )
    raise _not_converted(
        f"The condition {written} is met by some numbers of matching rules from 1 to {number_of_rules} and not by "
        f"others, and it doesn't need all {number_of_rules} to match",
        correlation_type,
    )


def _parts(item: CorrelationConditionItem) -> Sequence[object]:
    """What one operator of a condition is about. A tree built in Python can hold anything there."""
    parts: object = item.args
    if not isinstance(parts, list | tuple):
        raise SigmaTransformationError(f"The condition has a {type(item).__name__} whose parts aren't a list")
    return parts


def _flattened(tree: object, kind: type[CorrelationConditionItem]) -> list[object]:
    """What a condition joins with one operator, in the order it is written, whatever the nesting: a, b and c for
    "a and (b and c)" and kind CorrelationConditionAND. A tree of another kind is the only part."""
    parts: list[object] = []
    remaining = [tree]
    while remaining:
        part = remaining.pop()
        if isinstance(part, kind):
            remaining.extend(reversed(_parts(part)))
        else:
            parts.append(part)
    return parts


def _alternatives(tree: object, inside: str, correlation_type: SigmaCorrelationType) -> list[str]:
    """The names a part of a condition joins with "or", or its only name. Anything else is refused. inside is the
    operator that an "and" or a "not" found here is inside of, for the message."""
    names: list[str] = []
    for part in _flattened(tree, CorrelationConditionOR):
        if isinstance(part, CorrelationConditionAND | CorrelationConditionNOT):
            raise _not_converted(f"The condition has an 'and' or a 'not' inside {inside}", correlation_type)
        if not isinstance(part, SigmaRuleReference) or not isinstance(part.reference, str):
            raise SigmaTransformationError(f"The condition has a {type(part).__name__}, which isn't a rule name")
        names.append(part.reference)
    if not names:
        raise SigmaTransformationError("The condition has an 'or' that joins no rules")
    return names


def _named_rules(
    tree: object, correlation_type: SigmaCorrelationType, rules: tuple[BaseRule, ...]
) -> TemporalCondition:
    """Read a condition that names rules: parts joined with "and", each a rule or several rules joined with "or", or a
    "not" in front of one of these.

    "not b and not c" is the same as "not (b or c)": none of the rules after "not" may match. YARA-L needs one event
    that happened (Google's condition page, "Requirements for non-existence queries",
    https://docs.cloud.google.com/chronicle/docs/yara-l/condition-syntax), and its window can be tied to one event
    only, so with a "not" there must be exactly one part without it.

    It must name all the rules, each once, except that a rule on its own may be repeated ("a and b and a"). Nothing is
    rewritten to fit, so an equal condition in another form, such as "(a and b) or (a and c)", is refused.
    """
    required: list[list[str]] = []
    absent: list[str] = []
    alone: set[str] = set()
    for part in _flattened(tree, CorrelationConditionAND):
        if isinstance(part, CorrelationConditionNOT):
            negated = _parts(part)
            if len(negated) != 1:
                raise SigmaTransformationError("The condition has a 'not' that isn't about one part")
            absent += _alternatives(negated[0], "a 'not'", correlation_type)
            continue
        # The part isn't an "and" or a "not" itself, so one found in it is inside an "or".
        names = _alternatives(part, "an 'or'", correlation_type)
        if len(names) == 1:
            if names[0] in alone:
                continue
            alone.add(names[0])
        required.append(names)
    _check_named_once([*(name for names in required for name in names), *absent], correlation_type, rules)
    if not required:
        raise _not_converted("The condition asks that none of the rules match", correlation_type)
    if absent and len(required) > 1:
        raise _not_converted("The condition has a 'not' and more than one other part that must match", correlation_type)
    positions = {base.label: position for position, base in enumerate(rules)}
    return TemporalCondition(
        tuple(sorted(tuple(sorted(positions[name] for name in names)) for names in required)),
        tuple(sorted(positions[name] for name in absent)),
    )


def _check_named_once(
    names: Sequence[str], correlation_type: SigmaCorrelationType, rules: tuple[BaseRule, ...]
) -> None:
    """Refuse a condition whose names aren't the names of all the rules, each once."""
    if set(names) != {base.label for base in rules}:
        raise SigmaTransformationError("The condition doesn't name the same rules as the correlation rule's rules")
    seen: set[str] = set()
    for name in names:
        if name in seen:
            raise _not_converted(f"The condition names the rule {name!r} more than once", correlation_type)
        seen.add(name)


def _check_order(
    temporal: TemporalCondition, correlation_type: SigmaCorrelationType, rules: tuple[BaseRule, ...]
) -> None:
    """Refuse a condition that is one group of several rules with no "not", so that one event of any of them meets it
    and temporal_ordered has no order to check, or a condition whose groups have no clear order.

    The order is the one of the rules ("the events appear in the order provided in the rule attribute", the
    specification's section on temporal_ordered), and a group takes one place in it. So the rules of a group must be
    next to each other among all the rules: with the rules b, a, c, "a and (b or c)" would need b before a but a before
    c.

    Rules that must not match say which side of the event they would come on, so they must all come after, or all
    before, the rules that must match. The YARA-L window is tied to that event and covers one side of it.
    """
    if temporal.absent:
        [group] = temporal.required
        if temporal.absent[0] < group[-1] and temporal.absent[-1] > group[0]:
            raise _not_converted(
                "The rules with 'not' are neither all before nor all after the others in the order of the rules",
                correlation_type,
            )
        return
    if len(temporal.required) == 1 and len(temporal.required[0]) > 1:
        raise _not_converted("One event of any of the rules meets the condition, so it has no order", correlation_type)
    for group in temporal.required:
        if group[-1] - group[0] >= len(group):
            names = ", ".join(repr(rules[position].label) for position in group)
            raise _not_converted(
                f"Other rules come between the rules {names}, joined with 'or', in the order of the rules",
                correlation_type,
            )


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
        if name == use.name and (why := UNMAPPED_FIELD_REASONS.get(name)):
            reason += f": {why}"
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
