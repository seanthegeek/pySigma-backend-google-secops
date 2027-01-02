r"""What a condition on a file path means for an endpoint product whose stored events have paths with the names Windows
gives to devices (#214).

Sigma's endpoint rules have paths with a drive letter, such as `C:\Windows\System32\cmd.exe`. The events of such a
product have `\Device\HarddiskVolume3\Windows\System32\cmd.exe`, without the letter, and for `\\server\share\a.exe`
`\Device\Mup\server\share\a.exe`. This module is the only place that says what a value with a drive or the path of a
network share looks for there. `edr.py` says for which products, and in which fields.

- **A drive** is one letter, a "?" or nothing, and then `:\`, at the start of the value or after a "*" there. It stands
  for any volume, and it is looked for at the start of the path, because a drive is nowhere else.
- **A network path** is two backslashes and the name of a host, at the start of the value or after a "*" there. The two
  backslashes stand for `\Device\Mup\`, at the start of the path, for the same reason. MUP is the Multiple UNC Provider,
  "a system-supplied, kernel-mode component responsible for handling UNC paths", which are network paths
  (https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/support-for-unc-naming-and-mup, read 2027-01-01).
  Another page has "the MUP device object (\Device\Mup)"
  (https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/mup-changes-in-microsoft-windows-vista, read
  2027-01-01).
- **`\\?\` and `\\.\`** aren't hosts but Windows' prefixes for other forms of a path. How the events have those isn't
  confirmed, so they are refused. A "?" that isn't escaped is a wildcard in Sigma, so `\\` and one such "?" are refused
  too, unless text that isn't a backslash follows, which makes it a longer name.
- **A |re pattern** with a colon and then an escaped backslash looks for a drive, and one with two escaped backslashes
  in a row looks for a network path, so both are refused. Any other spelling isn't recognized, and the pattern is looked
  for as it is written, like any other |re pattern.
- **Any other value** is looked for as it is written. A colon without a backslash after it can start the name of a
  stream, as in `.exe:Zone.Identifier`.

No text from a rule becomes part of a pattern here. A `DevicePath` holds fixed text from this module (`FixedPattern`)
and the rule's own values, which the backend writes with the same escaping as any other value
(`SecOpsBackend._device_path_condition`).
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import Enum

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

    Each of `devices` is the pattern for one kind of device, tied to the start of the path, and what the rule's values
    have after it. Any of these is enough. Each starts with a backslash. `nocase` is false for |cased values.

    It has no form that a rule can be saved in, so pySigma's to_dict() raises an error. The rule's own value would be
    wrong there, because a saved rule has the UDM name of the field, and a value on such a field isn't changed.
    """

    devices: tuple[tuple[FixedPattern, tuple[SigmaString, ...]], ...]
    nocase: bool = True


# A drive at the start of a text, up to the backslash after it.
_DRIVE = re.compile(r"[A-Za-z]?:(?=\\)")
# One without the backslash, as in "C:*". The text has to be at the start of the value to be one.
_DRIVE_ALONE = re.compile(r"[A-Za-z]?:(?!\\)")


class _Device(Enum):
    """The start of a path as the events have it: the name of the device, and a pattern for the number after it."""

    VOLUME = (r"\Device\HarddiskVolume", "[0-9]+")
    NETWORK = (r"\Device\Mup", "")

    def start(self, any_case: bool) -> FixedPattern:
        name, number = self.value
        return FixedPattern("^" + _escaped(name, any_case) + number)


# The parts of a regular expression that `_device_in` tells apart: an escaped character, the start of a group with
# flags, as in "(?:" or "(?i:", the start of a character class, a named class inside one, and any other character.
_PATTERN_PART = re.compile(r"\\.|\(\?[A-Za-z-]*:|\[:\^?[a-z]*:\]|\[\^?\]?|.", re.DOTALL)


def _device_in(pattern: str) -> _Device | None:
    """What a regular expression looks for: a drive, when it has a colon and right after it an escaped backslash, a
    network path, when it has two escaped backslashes in a row, or None. The first of them counts, and those in a
    character class don't. A second backslash that may be missing, as in `\\\\?`, makes no network path."""
    in_class = False
    before = ""
    for match in _PATTERN_PART.finditer(pattern):
        part = match[0]
        if in_class:
            in_class = part != "]"
            part = ""
        elif part == r"\\" and before in (":", r"\:"):
            return _Device.VOLUME
        elif part == before == r"\\" and pattern[match.end() : match.end() + 1] not in ("?", "*", "{"):
            return _Device.NETWORK
        elif part.startswith("["):
            in_class = True
        before = part
    return None


# A device and what a value has after it, by its parts, so that a repeated one is found.
_Paths = dict[tuple[_Device, tuple[str | SpecialChars | Placeholder, ...]], SigmaString]


@dataclass
class _Found:
    """What the values of a list look for. Repeated values are left out of the first two."""

    plain: _Paths = field(default_factory=dict)
    cased: _Paths = field(default_factory=dict)
    others: list[SigmaType] = field(default_factory=list)

    def paths(self) -> list[SigmaType]:
        paths: list[SigmaType] = []
        for found, any_case in ((self.plain, False), (self.cased, True)):
            rests = {device: tuple(rest for (its, _), rest in found.items() if its is device) for device in _Device}
            devices = tuple((device.start(any_case), some) for device, some in rests.items() if some)
            if devices:
                paths.append(DevicePath(devices, not any_case))
        return paths


@dataclass(frozen=True)
class DevicePathReader:
    """Turns the values of a condition on a file path into what to look for.

    `subject` is the start of an error message: the field and the product.
    """

    subject: str
    source: SigmaRuleLocation | None

    def read(self, values: Sequence[SigmaType], any_value: bool) -> list[list[SigmaType]] | None:
        """The values to use, in one or two lists that are conditions of their own, or None when no value has a device.

        With any_value one of them is enough. Then the values with a device become one pattern, or two when some are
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
        """One value as one value, which is the same object when it has no device."""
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
            path = self._device_and_rest(value)
            if path is None:
                found.others.append(value)
            else:
                device, rest = path
                (found.cased if isinstance(rest, SigmaCasedString) else found.plain)[device, tuple(rest.s)] = rest
        return found

    def _device_and_rest(self, value: SigmaType) -> tuple[_Device, SigmaString] | None:
        """The device a value is about and what it has after that, or None when it has none."""
        if isinstance(value, SigmaRegularExpression):
            self._check_pattern(str(value.regexp))
            return None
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
            if value.contains_placeholder():
                self._refuse_placeholder(value)
            self._check_host(value, [first[2:], *value.s[at + 1 :]])
            return _Device.NETWORK, _string_of(value, [first[1:], *value.s[at + 1 :]])
        alone = _DRIVE_ALONE.match(first)
        if alone is not None and not open_start and characters + alone.end() == 2:
            _refuse(
                self.subject,
                "its paths have the name of a device in place of a drive letter, and "
                f"{_shown(str(value))} can't be translated, because it has no backslash after the drive",
                self.source,
            )
        drive = _DRIVE.match(first)
        # A drive is one character, and a "?" is one too.
        if drive is None or characters + drive.end() > 2:
            return None
        if value.contains_placeholder():
            self._refuse_placeholder(value)
        return _Device.VOLUME, _string_of(value, [first[drive.end() :], *value.s[at + 1 :]])

    def _check_pattern(self, pattern: str) -> None:
        """Refuse a regular expression with a drive or a network path, which finds nothing in what the events have."""
        device = _device_in(pattern)
        if device is _Device.VOLUME:
            _refuse(
                self.subject,
                "its paths have the name of a device in place of a drive letter, and a drive in a regular expression "
                r"can't be translated. Write the path as it is logged, such as \\Device\\HarddiskVolume[0-9]+\\Windows,"
                " or without the drive",
                self.source,
            )
        if device is _Device.NETWORK:
            _refuse(
                self.subject,
                r"its network paths start with \Device\Mup\, and a network path in a regular expression can't "
                r"be translated. Write the path as it is logged, such as \\Device\\Mup\\server\\share",
                self.source,
            )

    def _check_host(self, value: SigmaString, rest: Sequence[str | SpecialChars | Placeholder]) -> None:
        """Refuse a value that has no name of a host after its two backslashes, or may have none."""
        parts = [part for part in rest if part != ""]
        if not parts or (isinstance(parts[0], str) and parts[0].startswith("\\")):
            _refuse(
                self.subject,
                f"{_shown(str(value))} starts with two backslashes, as the path of a network share does, but has no "
                "name of a host after them",
                self.source,
            )
        after = parts[1] if len(parts) > 1 else ""
        if (isinstance(parts[0], str) and parts[0].startswith((".", "?"))) or (
            parts[0] is SpecialChars.WILDCARD_SINGLE and (not isinstance(after, str) or after[:1] in ("", "\\"))
        ):
            _refuse(
                self.subject,
                f"{_shown(str(value))} starts with \\\\?\\ or \\\\.\\, or may, and this pipeline has no "
                "confirmed form for such a path",
                self.source,
            )

    def _refuse_placeholder(self, value: SigmaString) -> None:
        _refuse(
            self.subject,
            f"where the value {_shown(str(value))} is looked for depends on the text of its placeholder: fill it in "
            "with a pipeline that runs before this one",
            self.source,
        )
