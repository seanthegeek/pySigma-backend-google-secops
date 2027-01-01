r"""What a condition on a file path means for an endpoint product that logs paths by the names Windows gives to devices
(#214).

Sigma's endpoint rules have paths with a drive letter, such as `C:\Windows\System32\cmd.exe`. Such a product logs
`\Device\HarddiskVolume3\Windows\System32\cmd.exe`, without the letter. This module is the only place that says what a
value with a drive looks for there. `edr.py` says for which products, and in which fields.

- **A drive** is one letter, a "?" or nothing, and then `:\`, at the start of the value or after a "*" there. It stands
  for any volume, and it is looked for at the start of the path, because a drive is nowhere else.
- **A network path** starts with two backslashes. How the product writes one isn't known, so it is refused.
- **A |re pattern** with a colon and then an escaped backslash looks for a drive, so it is refused. A drive in any other
  spelling isn't recognized, and the pattern is looked for as it is written, like any other |re pattern.
- **Any other value** is looked for as it is written. A colon without a backslash after it can start the name of a
  stream, as in `.exe:Zone.Identifier`.

No text from a rule becomes part of a pattern here. A `DevicePath` holds fixed text from this module (`FixedPattern`)
and the rule's own values, which the backend writes with the same escaping as any other value
(`SecOpsBackend._device_path_condition`).
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from sigma.exceptions import SigmaRuleLocation
from sigma.types import (
    NoPlainConversionMixin,
    Placeholder,
    SigmaCasedString,
    SigmaExpansion,
    SigmaRegularExpression,
    SigmaString,
    SigmaType,
    SpecialChars,
)

from .registry import FixedPattern, _escaped, _refuse
from .transformations import _shown, _string_of, _without_empty_text


@dataclass
class DevicePath(NoPlainConversionMixin, SigmaType):
    """What to look for in a path that starts with the name of a device.

    `start` is the pattern for the device, tied to the start of the path. `rests` are what the rule's values have after
    the drive, any of which is enough. Each starts with a backslash. `nocase` is false for |cased values.

    It has no form that a rule can be saved in, so pySigma's to_dict() raises an error. The rule's own value would be
    wrong there, because a saved rule has the UDM name of the field, and a value on such a field isn't changed.
    """

    start: FixedPattern
    rests: tuple[SigmaString, ...]
    nocase: bool = True


# A drive at the start of a text, up to the backslash after it.
_DRIVE = re.compile(r"[A-Za-z]?:(?=\\)")
# One without the backslash, as in "C:*". The text has to be at the start of the value to be one.
_DRIVE_ALONE = re.compile(r"[A-Za-z]?:(?!\\)")


def _start(any_case: bool) -> FixedPattern:
    return FixedPattern("^" + _escaped(r"\Device\HarddiskVolume", any_case) + "[0-9]+")


# The parts of a regular expression that `_has_drive` tells apart: an escaped character, the start of a group with
# flags, as in "(?:" or "(?i:", the start of a character class, a named class inside one, and any other character.
_PATTERN_PART = re.compile(r"\\.|\(\?[A-Za-z-]*:|\[:\^?[a-z]*:\]|\[\^?\]?|.", re.DOTALL)


def _has_drive(pattern: str) -> bool:
    """Whether a regular expression has a colon and right after it an escaped backslash, both outside a character
    class."""
    in_class = False
    before = ""
    for match in _PATTERN_PART.finditer(pattern):
        part = match[0]
        if in_class:
            in_class = part != "]"
            part = ""
        elif part == r"\\" and before in (":", r"\:"):
            return True
        elif part.startswith("["):
            in_class = True
        before = part
    return False


@dataclass
class _Found:
    """What the values of a list look for. Repeated values are left out of the first two."""

    plain: dict[tuple[str | SpecialChars | Placeholder, ...], SigmaString] = field(default_factory=dict)
    cased: dict[tuple[str | SpecialChars | Placeholder, ...], SigmaString] = field(default_factory=dict)
    others: list[SigmaType] = field(default_factory=list)

    def paths(self) -> list[SigmaType]:
        return [
            DevicePath(_start(any_case), tuple(rests.values()), not any_case)
            for rests, any_case in ((self.plain, False), (self.cased, True))
            if rests
        ]


@dataclass(frozen=True)
class DevicePathReader:
    """Turns the values of a condition on a file path into what to look for.

    `subject` is the start of an error message: the field and the product.
    """

    subject: str
    source: SigmaRuleLocation | None

    def read(self, values: Sequence[SigmaType], any_value: bool) -> list[list[SigmaType]] | None:
        """The values to use, in one or two lists that are conditions of their own, or None when no value has a drive.

        With any_value one of them is enough. Then the values with a drive become one pattern, or two when some are
        |cased, and the others stay together in a list that the backend writes as it writes any. Without it (|all), each
        value stays one condition, and there is one list.
        """
        if any_value:
            found = self._found(values)
            paths = found.paths()
            return [each for each in (paths, found.others) if each] if paths else None
        read = [self._one(value) for value in values]
        return None if all(new is old for new, old in zip(read, values, strict=True)) else [read]

    def _one(self, value: SigmaType) -> SigmaType:
        """One value as one value, which is the same object when it has no drive."""
        found = self._found([value])
        paths = found.paths()
        if not paths:
            return value
        alternatives = [*paths, *found.others]
        return alternatives[0] if len(alternatives) == 1 else SigmaExpansion(alternatives)

    def _found(self, values: Iterable[SigmaType]) -> _Found:
        found = _Found()
        for value in values:
            if isinstance(value, SigmaExpansion):
                # Any value of an expansion (|windash, |base64offset) is enough, as in the list.
                inner = self._found(value.values)
                found.plain |= inner.plain
                found.cased |= inner.cased
                found.others += inner.others if inner.plain or inner.cased else [value]
                continue
            rest = self._after_drive(value)
            if rest is None:
                found.others.append(value)
            else:
                (found.cased if isinstance(rest, SigmaCasedString) else found.plain)[tuple(rest.s)] = rest
        return found

    def _after_drive(self, value: SigmaType) -> SigmaString | None:
        """What a value has after its drive, or None when it has none."""
        if isinstance(value, SigmaRegularExpression) and _has_drive(str(value.regexp)):
            _refuse(
                self.subject,
                "it logs no drive letters, and a drive in a regular expression can't be translated. Write the path as "
                r"it is logged, such as \\Device\\HarddiskVolume[0-9]+\\Windows, or without the drive",
                self.source,
            )
        value = _without_empty_text(value)
        if not isinstance(value, SigmaString):
            return None
        at = 0
        while at < len(value.s) and isinstance(value.s[at], SpecialChars):
            at += 1
        if at == len(value.s):
            return None
        first, wildcards = value.s[at], value.s[:at]
        if not isinstance(first, str):
            if len(value.s) > 1:
                self._refuse_placeholder(value)
            # Only a placeholder. It may become a lookup in a list outside the rule.
            return None
        open_start, characters = SpecialChars.WILDCARD_MULTI in wildcards, wildcards.count(SpecialChars.WILDCARD_SINGLE)
        if not characters and first.startswith("\\\\"):
            _refuse(
                self.subject,
                f"{_shown(str(value))} starts with two backslashes, as the path of a network share does, and how the "
                "product writes such a path isn't known",
                self.source,
            )
        alone = _DRIVE_ALONE.match(first)
        if alone is not None and not open_start and characters + alone.end() == 2:
            _refuse(
                self.subject,
                f"it logs no drive letters, and {_shown(str(value))} can't be translated, because it has no backslash "
                "after the drive",
                self.source,
            )
        drive = _DRIVE.match(first)
        # A drive is one character, and a "?" is one too.
        if drive is None or characters + drive.end() > 2:
            return None
        if value.contains_placeholder():
            self._refuse_placeholder(value)
        return _string_of(value, [first[drive.end() :], *value.s[at + 1 :]])

    def _refuse_placeholder(self, value: SigmaString) -> None:
        _refuse(
            self.subject,
            f"where the value {_shown(str(value))} is looked for depends on the text of its placeholder: fill it in "
            "with a pipeline that runs before this one",
            self.source,
        )
