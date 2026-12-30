"""What `action` and `blocked` mean in a firewall rule that names no product with mappings of its own (#210 to #213).

Firewalls use different words for letting traffic through or stopping it. Google's parsers turn them into names of the
enumerated field `security_result.action`, so a condition on a word in the tables below searches for those names. This
module is the only place that says what a word means. Any other text is searched for as it is, in
`security_result.action_details`, which the Palo Alto Networks and Check Point pages, for example, give for the
firewall's own word.

The parsers are those of Palo Alto Networks, FortiGate, Check Point, Cisco ASA and Cisco Firepower. The quotes are from
their pages under https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/ (`pan-firewall`,
`fortinet-firewall`, `checkpoint-firewall`, `cisco-asa-firewall` and `cisco-firepower-firewall`, read 2026-12-28) and
from their change logs, https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/<name>-changelog (read
2026-12-29).
"""

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from sigma.conditions import ConditionAND, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.modifiers import SigmaAllModifier, SigmaNegateModifier
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaBool, SigmaExists, SigmaExpansion, SigmaFieldReference, SigmaNull, SigmaString, SigmaType

from .transformations import _EVENT_SOURCE_ATTRIBUTE, _is_only_stars

ACTION = "security_result.action"
ACTION_DETAILS = "security_result.action_details"

# Names of `security_result.action` in udm_field_schema.json.
_LET_THROUGH = ("ALLOW",)
# A word for stopping traffic means either name. A reset connection can be stored as FAIL. That isn't on Google's pages,
# whose lists below have resets as BLOCK (Cisco ASA's "reset") or ALLOW (FortiGate's "client-rst" and "server-rst"). It
# was checked on real events.
_STOPPED = ("BLOCK", "FAIL")

# The rows that name words:
#   fortinet-firewall, `security_result.action`: "if the action log field value is one of the following deny dropped
#   blocked block timeout ssl-login-fail clear_session then the security_result.action UDM field is set to BLOCK. Else,
#   If the action log field value contains one of the following values accept passthrough pass permit detected close
#   tunnel-down tunnel-stats tunnel-up ssl-new-con auth-logon client-rst server-rst start or the
#   utmaction log field value contains one of the following values accept allow passthrough pass [...] then,
#   the security_result.action UDM field is set to ALLOW."
#   cisco-asa-firewall, `action`: "if [action] =~ "(built|permitted|succeeded|accept|successful|created|received|passed|
#   est-allowed|up|granted)" then "security_result.action" is set to "ALLOW" else if [action] =~ "(deny|denied|denied by
#   acl|shunned|dropped|rejected|no matching connection |invalid|terminated|terminating|deleted|discarded|rejecting|
#   deleting|rejected|reset|dropping| teardown|down|restricted)" then "security_result.action" is set to "BLOCK" [...]"
# The others give the field without a list of words:
#   pan-firewall: "Action (action) | act | action | | security_result.action_details security_result.action", and its
#   change log, 2023-03-29: "security_result.action field is set to BLOCK when the value of raw log field act/action is
#   drop-packet."
#   checkpoint-firewall: "rule_action | security_result.action, security_result.detection_fields" and
#   "act | security_result.action_details", and its change log, 2024-09-18: "When Action is equal to Prevent, then
#   mapped security_result.action to BLOCK.", and 2025-01-01: "Mapped security_result.action to ALLOW when _action
#   is Bypass,bypass."
#   cisco-firepower-firewall's change log, 2026-07-08: "Removed mapping of action raw log field with key connection_type
#   from event.idm.read_only_udm.metadata.ingestion_labels UDM field when action is ALLOW or BLOCKas it is dupliacted
#   with event.idm.read_only_udm.security_result.action UDM field."
# "In no list" below: the pages have no list that says what the word becomes, although cisco-asa-firewall has messages
# with some of these words, such as "(?P<action>Allowed|Dropped)" in 423001 and "(?P<action>drop|reset)" in 429002.
# Each is another form of a word in a list, or one that rules and firewalls use for the same thing.
ACTION_WORDS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "allow": _LET_THROUGH,  # fortinet-firewall
        "allowed": _LET_THROUGH,  # In no list.
        "accept": _LET_THROUGH,  # fortinet-firewall, cisco-asa-firewall
        "accepted": _LET_THROUGH,  # In no list.
        "forward": _LET_THROUGH,  # In no list. SigmaHQ's net_firewall_cleartext_protocols.yml has it next to accept.
        "pass": _LET_THROUGH,  # fortinet-firewall
        "passed": _LET_THROUGH,  # cisco-asa-firewall
        "permit": _LET_THROUGH,  # fortinet-firewall
        "permitted": _LET_THROUGH,  # cisco-asa-firewall
        "passthrough": _LET_THROUGH,  # fortinet-firewall
        "deny": _STOPPED,  # fortinet-firewall, cisco-asa-firewall
        "denied": _STOPPED,  # cisco-asa-firewall
        "block": _STOPPED,  # fortinet-firewall
        "blocked": _STOPPED,  # fortinet-firewall
        "drop": _STOPPED,  # In no list.
        "dropped": _STOPPED,  # fortinet-firewall, cisco-asa-firewall
        "reject": _STOPPED,  # In no list.
        "rejected": _STOPPED,  # cisco-asa-firewall
        "reset": _STOPPED,  # cisco-asa-firewall
        "reset-both": _STOPPED,  # In no list.
        "reset-client": _STOPPED,  # In no list.
        "reset-server": _STOPPED,  # In no list.
    }
)
"""The names of `security_result.action` that a word in `action` stands for, by the word in lower case."""

BLOCKED_WORDS: Mapping[str, tuple[str, ...]] = MappingProxyType({"false": _LET_THROUGH, "true": _STOPPED})
"""The same for `blocked`, which no parser page has. It says whether the firewall stopped the traffic, as in SigmaHQ's
net_firewall_cleartext_protocols.yml: "not all fws set action value, but are set to mark as blocked or allowed or
not"."""


def _names_for(value: SigmaType, words: Mapping[str, tuple[str, ...]]) -> tuple[str, ...] | None:
    """The names a plain string stands for, ignoring the case of ASCII letters, or None for any other value.

    A string with a wildcard or a placeholder has more than one part or a part that isn't text, and a |cased one is of
    another type. An expansion (|windash) stands for one of its values, so it has names when each of them does.
    """
    if isinstance(value, SigmaExpansion):
        names: dict[str, None] = {}
        for inner in value.values:
            of_inner = _names_for(inner, words)
            if of_inner is None:
                return None
            names.update(dict.fromkeys(of_inner))
        return tuple(names)
    if type(value) is not SigmaString or len(value.s) != 1:
        return None
    [text] = value.s
    return words.get(text.lower()) if isinstance(text, str) and text.isascii() else None


def _asks_if_set(value: SigmaType) -> bool:
    """Whether a value asks only whether the field is set or not: null, an empty string, |exists or "*" alone."""
    return (
        isinstance(value, SigmaNull | SigmaExists)
        or (isinstance(value, SigmaString) and not value.s)
        or _is_only_stars(value)
    )


def _of_one(value: SigmaType) -> SigmaType:
    """The value inside an expansion of a single value (|windash gives one for text without a dash)."""
    while isinstance(value, SigmaExpansion) and len(value.values) == 1:
        [value] = value.values
    return value


def _items(item: SigmaDetectionItem, words: Mapping[str, tuple[str, ...]]) -> list[SigmaDetectionItem] | None:
    """The conditions on the UDM fields that together mean the same as an item on `action` or `blocked`, or None to
    leave the item to the field mapping, which sends it to `ACTION`.

    In a plain list (any value), the names and the values that ask whether the field is set become one list on `ACTION`,
    and the other values one on `ACTION_DETAILS`. With |all (every value), a value with several names is a list of its
    own, any name of which is enough. Values with the same names are one condition. The caller joins the items.
    """
    values = item.value
    names = [_names_for(value, words) for value in values]
    asks = [_asks_if_set(_of_one(value)) for value in values]
    # A comparison with another field stays on `ACTION`, where the backend refuses it. |fieldref applies to each value.
    if all(asks) or any(isinstance(value, SigmaFieldReference) for value in values):
        return None
    every_value = item.value_linking is ConditionAND
    in_one_list: dict[object, SigmaType] = {}
    lists: dict[tuple[str, ...], SigmaDetectionItem] = {}
    details: list[int] = []
    for at, value in enumerate(values):
        if (found := names[at]) is None:
            if asks[at]:
                in_one_list[at] = _of_one(value)
            else:
                details.append(at)
        elif every_value and len(found) > 1:
            lists[found] = _item_on_names(item, [SigmaString(name) for name in found], every_value=False)
        else:
            in_one_list.update((name, SigmaString(name)) for name in found)
    items = [_item_on_names(item, list(in_one_list.values()), every_value)] if in_one_list else []
    items.extend(lists.values())
    if details:
        items.append(_item_on_details(item, details))
    return items


def _item_on_names(item: SigmaDetectionItem, values: list[SigmaType], every_value: bool) -> SigmaDetectionItem:
    """A copy of an item with these values on `ACTION`. The values are written as they are now, so only |neq, and |all
    for several values, still say something about them, and to_dict() saves the names."""
    kept = {SigmaNegateModifier, *([SigmaAllModifier] if every_value and len(values) > 1 else [])}
    # auto_modifiers=False: the values already carry the item's modifiers, which mustn't be applied twice.
    return dataclasses.replace(
        item,
        field=ACTION,
        modifiers=[modifier for modifier in item.modifiers if modifier in kept],
        value=values,
        value_linking=ConditionAND if every_value else ConditionOR,
        auto_modifiers=False,
    )


def _item_on_details(item: SigmaDetectionItem, positions: list[int]) -> SigmaDetectionItem:
    """A copy of an item with the values at these positions on `ACTION_DETAILS`."""
    originals = item.original_value or []
    # |all says nothing about a single value.
    modifiers = [each for each in item.modifiers if len(positions) > 1 or each is not SigmaAllModifier]
    new = dataclasses.replace(
        item,
        field=ACTION_DETAILS,
        modifiers=modifiers,
        value=[item.value[at] for at in positions],
        auto_modifiers=False,
    )
    # What to_dict() saves. A step of the user's that added or removed values without changing original_value leaves no
    # way to tell which value each came from, and then the rule can't be saved.
    new.original_value = [originals[at] for at in positions] if len(originals) == len(item.value) else None
    return new


def _check_blocked(item: SigmaDetectionItem) -> SigmaDetectionItem:
    """The item with "true" or "false" in place of true or false, or an error when it has any other value."""
    values: list[SigmaType] = [
        SigmaString("true" if value.boolean else "false") if isinstance(value, SigmaBool) else value
        for value in item.value
    ]
    if not values or any(isinstance(each, SigmaExpansion) or not _names_for(each, BLOCKED_WORDS) for each in values):
        raise SigmaFeatureNotSupportedByBackendError(
            "blocked can only be true or false in a firewall rule. It says whether the firewall stopped the traffic, "
            f"and Google's parsers store that in {ACTION}, as ALLOW, BLOCK or FAIL",
            source=item.source,
        )
    # auto_modifiers=False: the values already carry the item's modifiers, which mustn't be applied twice.
    return dataclasses.replace(item, value=values, auto_modifiers=False)


@dataclass
class FirewallActionTransformation(DetectionItemTransformation):
    """Turns the conditions on `action` and `blocked` of a rule with the `firewall` field group into conditions on
    `security_result.action` and `security_result.action_details`.

    `add_firewall_group` (event_types.py) decides which rules have the group. This runs before the field mapping, which
    maps what is left: a condition that only asks whether `action` is set or compares it with another field
    (|fieldref), and both names in the rule's `fields`.

    Running it again changes nothing, because it would leave those conditions on `action` as they are again.
    """

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
        if isinstance(rule, SigmaRule) and source is not None and "firewall" in source.field_groups:
            super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
        if detection_item.field == "action":
            items = _items(detection_item, ACTION_WORDS)
        elif detection_item.field == "blocked":
            items = _items(_check_blocked(detection_item), BLOCKED_WORDS)
        else:
            return None
        if items is None:
            return None
        if self._pipeline is not None:
            # As pySigma's own mapping does. Its strict_field_mapping_failure step refuses a field without this.
            self._pipeline.field_mappings.add_mapping(
                detection_item.field, [field for field in dict.fromkeys(item.field for item in items) if field]
            )
        if len(items) > 1:
            any_item = (detection_item.value_linking is ConditionOR) is not detection_item.negated
            return SigmaDetection([*items], detection_item.source, ConditionOR if any_item else ConditionAND)
        # Changed in place rather than returned, because pySigma can't save an item that a step returned.
        [new] = items
        detection_item.field = new.field
        detection_item.modifiers = new.modifiers
        detection_item.value = new.value
        detection_item.value_linking = new.value_linking
        detection_item.original_value = new.original_value
        self.processing_item_applied(detection_item)
        return None
