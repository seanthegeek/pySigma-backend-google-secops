r"""What a condition on a registry path or on registry data means for endpoint products whose parsers store the key and
the name of the value in two fields, and the data in the product's own form (#215).

Sigma's registry rules are written for Sysmon. `TargetObject` and `NewName` hold the key and the value's name as one
text, such as `HKLM\Software\Foo\Bar`, and `Details` holds a number as `DWORD (0x00000004)`. This module is the only
place that says what a condition on one of them looks for elsewhere. `edr.py` says for which products, and in which
fields.

**Paths.** A condition looks at the key, a backslash and the value's name as one text (`RegistryPath`). An event about
a key has no value name, so that text then ends in the backslash. So a backslash at the end of the text doesn't count: a
path matches when its pattern finds the text with it or without it. The backend joins the two fields and writes the
pattern (`SecOpsBackend._registry_condition`).

- A root at the start of the rule's text, after any "*", stands for each spelling in `_ROOTS`. The spellings that the
  rule doesn't have are only looked for at the start of the path. The rule's own is looked for where the rule looks for
  it, so after a "*" also in the middle of the path.
- `CurrentControlSet` as a whole part of the path also stands for `ControlSet` with a number.
- `(Default)` at the end also stands for an empty value name, for a product whose table says so.
- A |re pattern is looked for as it is written. Null, an empty string, |exists and "*" alone ask only about the key.

**Data.** `read_data` turns the texts Sysmon writes for a number and for no data into what the other products store, and
refuses the ones that can't be turned into one number.

No text from a rule becomes part of a pattern here. A `RegistryPath` holds fixed text from this module (`FixedPattern`)
and pieces of the rule's own values, which the backend writes with the same escaping as any other value.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import NoReturn

from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation
from sigma.types import (
    NoPlainConversionMixin,
    Placeholder,
    SigmaCasedString,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SigmaType,
    SpecialChars,
)

from .firewall import _asks_if_set
from .transformations import _shown, _string_of, _without_empty_text

_Part = str | SpecialChars | Placeholder


@dataclass(frozen=True)
class FixedPattern:
    """Regular expression text that this module wrote. It never holds text from a rule."""

    text: str


@dataclass
class RegistryPath(NoPlainConversionMixin, SigmaType):
    """What to look for in a key, a backslash and the name of a value, joined to one text.

    The condition is on the field of the key, and `name_field` is the UDM field of the value's name. `pattern` is a |re
    pattern of the rule, or one or more alternatives, any of which is enough. Each is a row of pieces: fixed text, and
    the rule's own values, which only the backend writes. `nocase` is false for |cased values. A |re pattern has its
    own flags.

    It has no form that a rule can be saved in, so pySigma's to_dict() raises an error.
    """

    name_field: str
    pattern: tuple[tuple[FixedPattern | SigmaString, ...], ...] | SigmaRegularExpression
    nocase: bool = True


_MACHINE = ("HKLM", r"\REGISTRY\MACHINE", "MACHINE", "HKEY_LOCAL_MACHINE")
_USER = ("HKU", r"\REGISTRY\USER", "USER", "HKEY_USERS", "HKEY_CURRENT_USER")
_CLASSES = ("HKCR", "HKEY_CLASSES_ROOT", *(root + r"\SOFTWARE\Classes" for root in _MACHINE))
# The spellings that a rule may use, in lower case, with all the spellings of the same root. Products differ in which
# one they log. HKEY_CURRENT_USER is here because Defender writes a user's keys as HKEY_CURRENT_USER\S-1-5-21-..., where
# Sysmon writes HKU\S-1-5-21-... "HKLM\SOFTWARE\Classes" in a rule isn't turned into HKCR.
_ROOTS = MappingProxyType(
    {
        spelling.lower(): spellings
        for spellings in (_MACHINE, _USER, _CLASSES)
        for spelling in spellings
        if not spelling.endswith("Classes")
    }
)
# Ordinary words, which are only a root at the start of the path.
_WORDS = frozenset({"machine", "user"})
# The first part of a path, or its first three when it starts with "\REGISTRY\".
_FIRST_PARTS = re.compile(r"\\registry\\[^\\]*|[^\\]*", re.IGNORECASE | re.ASCII)

_CURRENT_CONTROL_SET = "CurrentControlSet"
# As a whole part of a path: next to backslashes, or at an end of a piece of text.
_CONTROL_SET_PART = re.compile(rf"(?<![^\\]){_CURRENT_CONTROL_SET}(?![^\\])", re.IGNORECASE | re.ASCII)

_DEFAULT = "(Default)"
_DEFAULT_PATTERN = r"\(Default\)"


def _escaped(text: str, any_case: bool = False) -> str:
    """A pattern for a fixed text of letters, "_" and backslashes. With any_case it matches in any letter case, for a
    |cased value, whose query has no nocase."""
    if any_case:
        text = "".join(f"[{char.upper()}{char.lower()}]" if char.isalpha() else char for char in text)
    return text.replace("\\", "\\\\")


def _refuse(subject: str, reason: str, source: SigmaRuleLocation | None) -> NoReturn:
    raise SigmaFeatureNotSupportedByBackendError(f"{subject}: {reason}", source=source)


def _flat(values: Iterable[SigmaType]) -> list[SigmaType]:
    """The values with those of an expansion (|windash, |base64offset) in its place."""
    flat: list[SigmaType] = []
    for value in values:
        flat += _flat(value.values) if isinstance(value, SigmaExpansion) else [value]
    return flat


def _core(parts: Sequence[_Part]) -> tuple[list[_Part], bool, bool]:
    """The parts without the "*" at both ends, and whether there was one at the start and at the end."""
    start, end = 0, len(parts)
    while start < end and parts[start] == SpecialChars.WILDCARD_MULTI:
        start += 1
    while end > start and parts[end - 1] == SpecialChars.WILDCARD_MULTI:
        end -= 1
    return list(parts[start:end]), start > 0, end < len(parts)


@dataclass(frozen=True)
class PathReader:
    """Turns the values of a condition on a registry path into what to look for in the two fields.

    `subject` is the start of an error message: the field and the product. With `default_is_unnamed` the product stores
    the default value of a key with an empty name, where Sysmon writes "(Default)".
    """

    subject: str
    name_field: str
    default_is_unnamed: bool
    source: SigmaRuleLocation | None

    def read(self, values: Sequence[SigmaType], any_value: bool) -> list[SigmaType]:
        """The values to use on the field of the key. With any_value one of them is enough, and all plain values become
        one pattern, and all |cased ones another. Without it (|all), each value stays a condition of its own. An empty
        list stays empty, and pySigma reads it as null."""
        if any_value:
            return self._any_of(_flat(values))
        read: list[SigmaType] = []
        for value in values:
            conditions = self._any_of(_flat([value]))
            if len(conditions) != 1:
                _refuse(
                    self.subject,
                    "with |all, a value with a modifier that makes several values of one, such as |windash, can't be "
                    "empty in one of them",
                    self.source,
                )
            read += conditions
        return read

    def _any_of(self, values: Iterable[SigmaType]) -> list[SigmaType]:
        plain: list[tuple[FixedPattern | SigmaString, ...]] = []
        cased: list[tuple[FixedPattern | SigmaString, ...]] = []
        others: list[SigmaType] = []
        for value in values:
            value = _without_empty_text(value)
            if _asks_if_set(value):
                others.append(value)
            elif isinstance(value, SigmaRegularExpression):
                others.append(RegistryPath(self.name_field, value))
            else:
                text = self._text_of(value)
                (cased if isinstance(text, SigmaCasedString) else plain).append(self._alternative(text))
        patterns = [(plain, True), (cased, False)]
        return [*(RegistryPath(self.name_field, tuple(rows), nocase) for rows, nocase in patterns if rows), *others]

    def _text_of(self, value: SigmaType) -> SigmaString:
        if type(value) is SigmaNumber:
            if isinstance(value.number, int):
                return SigmaString(str(value.number))
            _refuse(self.subject, f"the number {value} may not be written there as in the rule: quote it", self.source)
        if not isinstance(value, SigmaString):
            _refuse(
                self.subject,
                f"a value of type {type(value).__name__} can't be looked for in a path that is made of two fields",
                self.source,
            )
        if value.contains_placeholder():
            _refuse(
                self.subject,
                f"where the value {_shown(str(value))} is looked for depends on the text of its placeholder: fill it "
                "in with a pipeline that runs before this one",
                self.source,
            )
        return value

    def _alternative(self, value: SigmaString) -> tuple[FixedPattern | SigmaString, ...]:
        """One value as a row of pieces."""
        parts, open_start, open_end = _core(value.s)
        root, parts = self._root(value, parts, open_start)
        pieces: list[FixedPattern | SigmaString] = []
        if root is not None:
            pieces.append(root)
        elif not open_start:
            pieces.append(FixedPattern("^"))
        end = None if open_end else FixedPattern(r"\\?$")
        # After a root, the first text starts with a backslash, so for the next two it isn't right after the "*".
        if self.default_is_unnamed:
            parts, end = self._default(value, parts, open_start, open_end, end)
        pieces += self._control_sets(value, parts, after_star=open_start)
        if end is not None:
            pieces.append(end)
        return tuple(pieces)

    @staticmethod
    def _root(value: SigmaString, parts: list[_Part], open_start: bool) -> tuple[FixedPattern | None, list[_Part]]:
        """The pattern for the root that the text starts with, and the parts after it. None when it starts with none.

        In a |cased value the root must have the letter case of the table, and the spellings that the rule doesn't have
        are looked for in any case.
        """
        first = parts[0]
        match = _FIRST_PARTS.match(first) if isinstance(first, str) else None
        if match is None or not isinstance(first, str):
            return None, parts
        written = match[0]
        spellings = _ROOTS.get(written.lower())
        cased = isinstance(value, SigmaCasedString)
        if spellings is None or (cased and written not in spellings):
            return None, parts
        if written.lower() in _WORDS and (open_start or match.end() == len(first)):
            return None, parts
        own = next(spelling for spelling in spellings if spelling.lower() == written.lower())
        # The rule's own spelling is as cased as the rule says. It is a fixed text too, because it is in the table.
        others = [_escaped(spelling, any_case=cased) for spelling in spellings if spelling != own]
        tied = "|".join(others if open_start else [_escaped(own), *others])
        root = FixedPattern(f"(^({tied})|{_escaped(own)})" if open_start else f"^({tied})")
        rest = first[match.end() :]
        return root, [*([rest] if rest else []), *parts[1:]]

    @staticmethod
    def _default(
        value: SigmaString, parts: list[_Part], after_star: bool, open_end: bool, end: FixedPattern | None
    ) -> tuple[list[_Part], FixedPattern | None]:
        r"""Let a value name "(Default)" at the end also be empty. Then the joined text ends in the backslash."""
        last = parts[-1] if parts else None
        if not isinstance(last, str) or last[-len(_DEFAULT) :].lower() != _DEFAULT.lower():
            return parts, end
        if isinstance(value, SigmaCasedString) and not last.endswith(_DEFAULT):
            return parts, end
        before = last[: -len(_DEFAULT)]
        if before.endswith("\\"):
            pattern = f"({_DEFAULT_PATTERN}|$)" if open_end else f"({_DEFAULT_PATTERN})?$"
            return [*parts[:-1], before], FixedPattern(pattern)
        if not before and (parts[-2] == SpecialChars.WILDCARD_MULTI if len(parts) > 1 else after_star):
            pattern = rf"({_DEFAULT_PATTERN}|\\$)" if open_end else rf"({_DEFAULT_PATTERN}|\\)$"
            return parts[:-1], FixedPattern(pattern)
        return parts, end

    @staticmethod
    def _control_sets(
        value: SigmaString, parts: Sequence[_Part], after_star: bool
    ) -> Iterable[FixedPattern | SigmaString]:
        """The parts, with a pattern for each CurrentControlSet that is a whole part of the path.

        One next to a "?" isn't, because what the "?" stands for isn't known. After a "*", the number form needs a
        backslash in front, so that it is a whole part of the path too. (So a "*" between a backslash and
        CurrentControlSet, which no rule was seen to have, finds the number form only when it stands for more than
        nothing.) `after_star` says whether a "*" was in front of the first part.
        """
        cased = isinstance(value, SigmaCasedString)
        number_form = _escaped("ControlSet", any_case=cased) + "[0-9]+"
        pieces: list[FixedPattern | SigmaString] = []
        waiting: list[_Part] = []
        for at, part in enumerate(parts):
            if not isinstance(part, str):
                waiting.append(part)
                continue
            before = parts[at - 1] if at else (SpecialChars.WILDCARD_MULTI if after_star else None)
            after = parts[at + 1] if at + 1 < len(parts) else None
            position = 0
            for match in _CONTROL_SET_PART.finditer(part):
                if (
                    (cased and match[0] != _CURRENT_CONTROL_SET)
                    or (match.start() == 0 and before == SpecialChars.WILDCARD_SINGLE)
                    or (match.end() == len(part) and after == SpecialChars.WILDCARD_SINGLE)
                ):
                    continue
                if position < match.start():
                    waiting.append(part[position : match.start()])
                if waiting:
                    pieces.append(_string_of(value, waiting))
                    waiting = []
                slash = r"\\" if match.start() == 0 and before == SpecialChars.WILDCARD_MULTI else ""
                pieces.append(FixedPattern(f"({_CURRENT_CONTROL_SET}|{slash}{number_form})"))
                position = match.end()
            if position < len(part):
                waiting.append(part[position:])
        if waiting:
            pieces.append(_string_of(value, waiting))
        return pieces


# ---------------------------------------------------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------------------------------------------------

# Sysmon writes "DWORD (0x00000004)" and "QWORD (0x00000000-0x00000005)", the high 32 bits first, "(Empty)" for no data
# and "Binary Data" in place of binary data. The forms are from published Sysmon logs.
_DWORD = re.compile(r"(?P<before>[^x]*x)(?P<low>[0-9a-f]{8})(?P<end>\)?)")
_QWORD = re.compile(r"(?P<before>[^x]*x)(?P<high>[0-9a-f]{8})-0x(?P<low>[0-9a-f]{8})(?P<end>\)?)")
_FORMS = ((_DWORD, "dword (0x"), (_QWORD, "qword (0x"))
# Text that can only be meant as one of the two, but isn't a whole one: it starts with the name of the type, it is a
# number in the form 0x.... "?" and "*" stand for the rule's wildcards. An access rule such as (A;;0x1;;;LA) isn't among
# them. _END_OF_A_NUMBER is only for text after a "*", such as |endswith: '01)'.
_PART_OF_A_NUMBER = re.compile(r"[dq]word(?: ?| ?[(?*].*)|\(?0x[0-9a-fx?*)-]*", re.DOTALL)
_END_OF_A_NUMBER = re.compile(r"0[0-9a-f?*]+\)")
# What a |re pattern has, without its backslashes, when it is about Sysmon's own texts.
_SYSMON_TEXTS = ("dword", "qword", "0x0000", "binary data", "(empty)")

_WRITE_THE_WHOLE_NUMBER = (
    "Sysmon writes DWORD (0x00000004) where the product's log has 4, so only a whole number can be looked for: write "
    "it as Sysmon does, with the word and all eight digits"
)


def _number(text: str, open_start: bool, open_end: bool) -> int | None:
    """The number that a text stands for, in lower case, when Sysmon's text for it can be the only one it matches."""
    for form, start in _FORMS:
        match = form.fullmatch(text)
        if match is None or not start.endswith(match["before"]):
            continue
        if (open_start or match["before"] == start) and (open_end or match["end"]):
            return int(match.groupdict().get("high", "0"), 16) * 2**32 + int(match["low"], 16)
    return None


def _wildcard_text(parts: Iterable[_Part]) -> str:
    """The parts as one text in lower case, with "*" for the wildcard "*" and "?" for the others and a placeholder."""
    return "".join(
        part.lower() if isinstance(part, str) else "*" if part == SpecialChars.WILDCARD_MULTI else "?" for part in parts
    )


def read_data(value: SigmaType, subject: str, source: SigmaRuleLocation | None) -> tuple[SigmaType, bool]:
    """The value to look for in place of a value of `Details`, and whether it is a number that was in Sysmon's form.

    The value is the same object when it is looked for as it is written.
    """
    if isinstance(value, SigmaExpansion):
        read = [read_data(inner, subject, source) for inner in value.values]
        if all(new is old for (new, _), old in zip(read, value.values, strict=True)):
            return value, False
        if len(read) == 1:
            return read[0]
        _refuse(subject, "a number or (Empty) can't have a modifier that makes several values of one", source)
    if isinstance(value, SigmaRegularExpression):
        pattern = str(value.regexp).replace("\\", "").lower()
        if any(text in pattern for text in _SYSMON_TEXTS):
            _refuse(
                subject,
                "the regular expression looks for a text that only Sysmon writes, such as DWORD (0x00000004), (Empty) "
                "or Binary Data",
                source,
            )
        return value, False
    value_read = _without_empty_text(value)
    if not isinstance(value_read, SigmaString):
        return value, False
    parts, open_start, open_end = _core(value_read.s)
    text = _wildcard_text(parts)
    # None of the next three can be true of a text with a wildcard inside, because it has a "*" or a "?" there.
    number = _number(text, open_start, open_end)
    if number is not None:
        return _string_of(value_read, [str(number)]), True
    if text == "(empty)":
        return SigmaNull(), False
    if text == "binary data":
        _refuse(
            subject,
            "Sysmon writes Binary Data in place of the data, and the product's log has something else there",
            source,
        )
    if _PART_OF_A_NUMBER.fullmatch(text) or (open_start and _END_OF_A_NUMBER.fullmatch(text)):
        _refuse(
            subject, f"{_shown(str(value))} isn't a whole number in Sysmon's form. {_WRITE_THE_WHOLE_NUMBER}", source
        )
    return value, False
