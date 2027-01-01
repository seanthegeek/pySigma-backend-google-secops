r"""What a condition on the user of a new process means for an endpoint product that logs no domains (#214).

Sysmon writes a user as `DOMAIN\name`, and Sigma rules look for that text or a part of it. Such a product stores the
name alone in one UDM field and the security identifier (SID), Windows' ID of an account, in another. So `NT
AUTHORITY\SYSTEM` is in neither, but its SID is the same on every Windows computer. This module is the only place that
says what a value of `User` looks for there. `edr.py` says for which products, and in which UDM fields.

- **A system account of Windows**, in one of the spellings in `SYSTEM_ACCOUNTS`, is looked for by its SID.
- **A whole name without a backslash**, such as `root`, is looked for as it is written, in the field of the name.
- **Whether there is a user** (`null`, an empty text, `|exists` and "*" alone) is asked of the field of the name.
- **Anything else** is refused. A part of a name could be a part of the domain, which the events don't have.
"""

from dataclasses import dataclass, replace

from sigma.conditions import ConditionAND, ConditionOR
from sigma.exceptions import SigmaRuleLocation
from sigma.modifiers import SigmaAllModifier, SigmaNegateModifier
from sigma.rule import SigmaDetection, SigmaDetectionItem
from sigma.types import Placeholder, SigmaCasedString, SigmaNull, SigmaNumber, SigmaString, SigmaType, SpecialChars

from .firewall import _asks_if_set
from .registry import _refuse
from .transformations import _describe_value, _shown, _without_empty_text

# Microsoft's page about security identifiers
# (https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers, read
# 2027-01-01) lists "S-1-5-18 | System (or LocalSystem)", "S-1-5-19 | NT Authority (LocalService)" and "S-1-5-20 |
# NetworkService". Only the first is checked on real events.
_SYSTEM = ("S-1-5-18",)
_LOCAL_SERVICE = ("S-1-5-19",)
_NETWORK_SERVICE = ("S-1-5-20",)

# The values of a rule that name a system account, "*" included, in any letter case, and the SIDs they stand for, any of
# which is enough. SigmaHQ's rules look for AUTHORI and AUTORI to find the authority, as in `NT AUTHORITY\SYSTEM`, in
# the languages of Windows, and for the name SYSTEM in French and Russian too.
SYSTEM_ACCOUNTS: dict[str, tuple[str, ...]] = {
    "*AUTHORI*": _SYSTEM + _LOCAL_SERVICE + _NETWORK_SERVICE,
    "*AUTORI*": _SYSTEM + _LOCAL_SERVICE + _NETWORK_SERVICE,
    r"NT AUTHORITY\SYSTEM": _SYSTEM,
    r"*\SYSTEM": _SYSTEM,
    r"*\Système": _SYSTEM,
    r"*\СИСТЕМА": _SYSTEM,
    r"NT AUTHORITY\LOCAL SERVICE": _LOCAL_SERVICE,
    r"*\LOCAL SERVICE": _LOCAL_SERVICE,
    r"NT AUTHORITY\NETWORK SERVICE": _NETWORK_SERVICE,
    r"*\NETWORK SERVICE": _NETWORK_SERVICE,
}


@dataclass(frozen=True)
class AccountFields:
    """Where the product's parser stores the user of a new process (`User`), in rules of these Sigma categories: the
    name without a domain, and the SID."""

    name: str
    sid: str
    categories: frozenset[str]


_Key = tuple[str | SpecialChars | Placeholder, ...]


def _key(value: SigmaString) -> _Key:
    return tuple(part.lower() if isinstance(part, str) else part for part in value.s)


_SIDS: dict[_Key, tuple[str, ...]] = {_key(SigmaString(text)): sids for text, sids in SYSTEM_ACCOUNTS.items()}

CONVERTIBLE = (
    "The events have the name of a user without a domain, and for a system account of Windows its ID. So a rule can "
    "look for a whole name without a domain, such as root, for NT AUTHORITY\\SYSTEM, NT AUTHORITY\\LOCAL SERVICE and "
    "NT AUTHORITY\\NETWORK SERVICE, for one of these three without NT AUTHORITY with |endswith, such as \\SYSTEM, and "
    "for AUTHORI or AUTORI with |contains. With |cased, only a whole name can be used"
)


def _sids_of(value: SigmaType, subject: str, source: SigmaRuleLocation | None) -> tuple[str, ...] | None:
    """The SIDs a value stands for, or None when it is about the name and is looked for as it is written."""
    if _asks_if_set(value) or type(value) is SigmaNumber:
        return None
    # Exact types: a string type that a later pySigma adds may mean something else.
    if type(value) is not SigmaString and type(value) is not SigmaCasedString:
        _refuse(subject, f"{_describe_value(value)} can't be looked for. {CONVERTIBLE}", source)
    if value.contains_placeholder():
        _refuse(
            subject,
            f"what the value {_shown(str(value))} looks for depends on the text of its placeholder: fill it in with a "
            "pipeline that runs before this one",
            source,
        )
    # A SID doesn't say in which letter case Windows shows the name.
    if type(value) is SigmaString and (sids := _SIDS.get(_key(value))) is not None:
        return sids
    if len(value.s) == 1 and isinstance(text := value.s[0], str) and "\\" not in text:
        return None
    _refuse(subject, f"the value {_shown(str(value))} can't be looked for. {CONVERTIBLE}", source)


def read_user(item: SigmaDetectionItem, fields: AccountFields, subject: str) -> SigmaDetection | None:
    """Change a condition on `User` into one on the name, the SID, or both.

    The item is changed in place when one condition is enough, and then the result is None. Equal SIDs are written once.
    With |all, each value stays a condition of its own. A negated item (|neq) is the opposite of the whole: each new
    item is negated, and AND and OR change places between them, as in `_split_user` (sysmon.py).

    `subject` is the start of an error message: the field and the product.
    """
    values = [_without_empty_text(value) for value in item.value or [SigmaNull()]]
    read = [(value, _sids_of(value, subject, item.source)) for value in values]
    groups = list(dict.fromkeys(sids for _, sids in read if sids is not None))
    if not groups:
        item.field = fields.name
        return None
    names = [value for value, sids in read if sids is None]
    any_value = item.value_linking is not ConditionAND
    # The SIDs that are in one list, whose values are joined as the rule's are, and those of which any is enough.
    in_one_list = list(dict.fromkeys(sid for sids in groups if any_value or len(sids) == 1 for sid in sids))
    alternatives = [] if any_value else [sids for sids in groups if len(sids) > 1]

    def on(field: str, some: list[SigmaType], any_of: bool) -> SigmaDetectionItem:
        # Of the modifiers that can be here, the others are already in the values as wildcards.
        kept = [SigmaAllModifier] if len(some) > 1 and not any_of else []
        # auto_modifiers=False: the values already carry the item's modifiers, which mustn't be applied twice.
        return replace(
            item,
            field=field,
            modifiers=[*kept, *(each for each in item.modifiers if each is SigmaNegateModifier)],
            value=some,
            value_linking=ConditionOR if any_of else ConditionAND,
            auto_modifiers=False,
        )

    def on_sids(sids: tuple[str, ...] | list[str], any_of: bool) -> SigmaDetectionItem:
        return on(fields.sid, [SigmaString(sid) for sid in sids], any_of)

    parts = [on_sids(in_one_list, any_value)] if in_one_list else []
    parts += [on(fields.name, names, any_value)] if names else []
    parts += [on_sids(sids, True) for sids in alternatives]
    if len(parts) > 1:
        return SigmaDetection([*parts], item.source, ConditionOR if any_value is not item.negated else ConditionAND)
    # Changed in place, because pySigma can't save every item that a step replaces.
    [new] = parts
    item.field, item.modifiers, item.value, item.value_linking = new.field, new.modifiers, new.value, new.value_linking
    item.original_value = new.value.copy()
    return None
