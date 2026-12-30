r"""What a condition on a URL means in a proxy or web server rule that names no product with mappings of its own (#228,
#229), and in a rule for Zeek's HTTP log (#129).

Google's parsers store the URL of a request in one field, `target.url`, and it has one of three forms: a full URL
(`https://example.com/a.php?x=1`), a URL without the scheme (`example.com/a.php?x=1`) or only what the client asked the
server for (`/a.php?x=1`). Sigma rules have fields for the whole URL and for its parts. This module is the only place
that says what a condition on one of them looks for in `target.url`:

- the whole URL (`c-uri`, `cs-uri`, and Zeek's `uri`) and the query string (`c-uri-query`, `cs-uri-query`): a value
  that starts with "/" is what follows the host, the query string included. Web server rules often write a path in
  `cs-uri-query`;
- the query string: any other value is what follows the "?";
- the path (`c-uri-stem`, `cs-uri-stem`): what stands between the host and the "?";
- the extension (`c-uri-extension`): what follows a "." at the end of the path.

On every field but the extension, a value that may stand anywhere (|contains) and a |re pattern are searched for in the
whole URL as they are written. So are, on the whole URL and the query string, a value that is only tied to the end
(|endswith), and on the whole URL, a value that doesn't start with "/". On the extension, text and whole numbers are
looked for in the extension only. Text with a "." in front or with a "/" or a "?" (not the wildcard) in it, a decimal
number and a |re pattern are errors there.

Null, an empty string, |exists and "*" alone ask whether the URL has a query string on the query string's fields, and
whether `target.url` is set on the others.

No text from a rule becomes part of a pattern here. A `UrlPattern` holds fixed text for a pattern and the rule's own
values, and the backend writes the values with the same escaping as any other value.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum, auto
from types import MappingProxyType
from typing import NoReturn

from sigma.conditions import ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import (
    NoPlainConversionMixin,
    Placeholder,
    SigmaCasedString,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SigmaType,
    SpecialChars,
)

from .event_types import EventSource
from .firewall import _asks_if_set
from .mappings import get_field_mappings
from .transformations import _EVENT_SOURCE_ATTRIBUTE, _is_only_stars, _shown, _string_of

URL = "target.url"


class _Part(Enum):
    WHOLE = auto()
    STEM = auto()
    QUERY = auto()
    EXTENSION = auto()


_PARTS = MappingProxyType(
    {
        "c-uri": _Part.WHOLE,
        "cs-uri": _Part.WHOLE,
        "uri": _Part.WHOLE,
        "c-uri-stem": _Part.STEM,
        "cs-uri-stem": _Part.STEM,
        "c-uri-query": _Part.QUERY,
        "cs-uri-query": _Part.QUERY,
        "c-uri-extension": _Part.EXTENSION,
    }
)

# The start of a URL up to the path. "/" is written "\/", because a pattern stands between slashes in a query.
# _SCHEME_ANY_CASE is for a |cased value, which is searched for without nocase.
_SCHEME = r"^([a-z]+:\/\/)?"
_SCHEME_ANY_CASE = r"^([A-Za-z]+:\/\/)?"
_HOST = r"[^\/?]*"
# When the text after the first "/" of the path can itself start with "/", _HOST would let "http:" pass for the host of
# http://example.com, and "/example.com" for its path. So this one can't end in ":".
_HOST_NOT_SCHEME = r"([^\/?]*[^\/?:])?"
_QUERY_MAY_FOLLOW = r"(\?.*)?$"


@dataclass
class UrlPattern(NoPlainConversionMixin, SigmaType):
    """A pattern for `target.url`: `before`, any one of `values`, and `after`.

    `before`, `after`, `any_text` and `any_character` are fixed regular expression text from this module. `values` are
    the rule's own, which only the backend writes (`SecOpsBackend._url_condition`), with `any_text` for a "*" and
    `any_character` for a "?" in them. With `absent`, the condition is that the pattern isn't found.

    It has no form that a rule can be saved in, so pySigma's to_dict() raises an error.
    """

    before: str
    values: tuple[SigmaString, ...] = ()
    after: str = ""
    any_text: str = ".*"
    any_character: str = "."
    absent: bool = False
    nocase: bool = field(init=False)

    def __post_init__(self) -> None:
        self.nocase = bool(self.values) and not isinstance(self.values[0], SigmaCasedString)


def _group_of(rule: SigmaRule | SigmaCorrelationRule) -> str | None:
    """The field group with URL fields that a rule has, or None: `proxy` or `webserver`, which `add_web_group`
    (event_types.py) gives, or `zeek_http`, which `add_product_group` gives."""
    source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
    if not isinstance(rule, SigmaRule) or not isinstance(source, EventSource):
        return None
    return next((group for group in ("proxy", "webserver", "zeek_http") if group in source.field_groups), None)


def _part_of(group: str | None, name: str | None) -> _Part | None:
    """The part of the URL that a field stands for in a rule with this field group, or None for any other field."""
    if group is None or name is None or name not in get_field_mappings()[group]:
        return None
    return _PARTS.get(name)


def is_url_part(rule: SigmaRule, name: str) -> bool:
    """Whether a field is only a part of the URL in this rule, so `target.url` holds more than its value."""
    return _part_of(_group_of(rule), name) not in (None, _Part.WHOLE)


@dataclass(frozen=True)
class _Reader:
    """Turns the values of a condition on one URL field into the values to look for in `target.url`."""

    name: str
    part: _Part
    source: SigmaRuleLocation | None

    def _refuse(self, reason: str) -> NoReturn:
        raise SigmaFeatureNotSupportedByBackendError(
            f"{self.name} can't be converted: Google's parsers store the whole URL in {URL}, and {reason}",
            source=self.source,
        )

    def read(self, value: SigmaType) -> SigmaType:
        """The value to look for in place of `value`: the same object when it is searched for as it is written."""
        if isinstance(value, UrlPattern):
            return value
        if isinstance(value, SigmaExpansion):
            return self._expansion(value)
        if _asks_if_set(value):
            if self.part is not _Part.QUERY:
                return value
            is_set = value.exists if isinstance(value, SigmaExists) else _is_only_stars(value)
            return UrlPattern(r"\?.", absent=not is_set)
        if self.part is not _Part.WHOLE:
            if isinstance(value, SigmaRegularExpression) and self.part is not _Part.EXTENSION:
                return value
            if type(value) is SigmaNumber:
                if not isinstance(value.number, int):
                    self._refuse(f"the number {value} may not be written there as it is in the rule: put it in quotes")
                value = SigmaString(str(value.number))
            if not isinstance(value, SigmaString):
                self._refuse(f"a value of type {type(value).__name__} can't be looked for in a part of it")
        return self._string(value) if isinstance(value, SigmaString) else value

    def _expansion(self, value: SigmaExpansion) -> SigmaType:
        """|windash and |base64offset make several values of one, and a "/" in front of one of them isn't a path."""
        values = [self.read(inner) for inner in value.values]
        if all(new is old for new, old in zip(values, value.values, strict=True)):
            return value
        if len(values) == 1:
            return values[0]
        if self.part is _Part.EXTENSION:
            self._refuse(
                "a value with a modifier that makes several values of one, such as |base64offset, can't be looked for "
                "in the extension"
            )
        self._refuse(
            "a value with a modifier that makes several values of one, such as |windash or |base64offset, can only be "
            "looked for anywhere in it: add |contains"
        )

    def _string(self, value: SigmaString) -> SigmaType:
        parts = list(value.s)
        start, end = 0, len(parts)
        while parts[start] == SpecialChars.WILDCARD_MULTI:
            start += 1
        while parts[end - 1] == SpecialChars.WILDCARD_MULTI:
            end -= 1
        open_start, open_end = start > 0, end < len(parts)
        if self.part is _Part.EXTENSION:
            return self._extension(value, parts[0])
        if open_start and (open_end or self.part is not _Part.STEM):
            return value
        first = parts[start]
        if self.part is _Part.WHOLE and not (
            isinstance(first, Placeholder) or isinstance(first, str) and first.startswith("/")
        ):
            return value
        self._check_placeholders(value)
        text = _string_of(value, parts[start:end])
        if self.part is _Part.STEM:
            self._check_stem(value, parts, open_start)
            after = "" if open_end else _QUERY_MAY_FOLLOW
            if open_start:
                return self._end_of_path(value, parts[start:end])
            return UrlPattern(self._start(text, open_end), (text,), after, "[^?]*", "[^?]")
        after = "" if open_end else "$"
        if isinstance(first, str) and first.startswith("/"):
            return UrlPattern(self._start(text, open_end), (text,), after)
        if isinstance(first, str) and first.startswith("?"):
            self._refuse(
                f"the value {_shown(str(value))} is looked for after the ? that starts the query string: write it "
                "without the ? in front"
            )
        return UrlPattern(r"^[^?]*\?", (text,), after)

    @staticmethod
    def _scheme(value: SigmaString) -> str:
        return _SCHEME_ANY_CASE if isinstance(value, SigmaCasedString) else _SCHEME

    def _start(self, text: SigmaString, open_end: bool) -> str:
        """What stands in front of a value that starts with the "/" of the path."""
        first = text.s[0]
        slash_can_follow = first == "/" and (len(text.s) > 1 or open_end) or str(first).startswith("//")
        return self._scheme(text) + (_HOST_NOT_SCHEME if slash_can_follow else _HOST)

    def _end_of_path(self, value: SigmaString, parts: list[str | SpecialChars | Placeholder]) -> UrlPattern:
        """A value at the end of the path."""
        before = self._scheme(value) + _HOST_NOT_SCHEME
        if isinstance(parts[0], str) and parts[0].startswith("/"):
            before += r"(\/[^?]*)?"
        else:
            before += r"\/[^?]*"
            if parts[0] == SpecialChars.WILDCARD_SINGLE:
                # The character may be the "/" that starts the path. That "/" and any text cover it.
                parts = parts[1:]
        return UrlPattern(before, (_string_of(value, parts),), _QUERY_MAY_FOLLOW, "[^?]*", "[^?]")

    def _extension(self, value: SigmaString, first: str | SpecialChars | Placeholder) -> UrlPattern:
        self._check_placeholders(value)
        if any(isinstance(part, str) and ("/" in part or "?" in part) for part in value.s) or (
            isinstance(first, str) and first.startswith(".")
        ):
            self._refuse(
                f"the value {_shown(str(value))} isn't an extension: write it without a dot in front, and without "
                "/ and ?"
            )
        before = self._scheme(value) + _HOST_NOT_SCHEME + r"\/[^?]*\."
        return UrlPattern(before, (value,), _QUERY_MAY_FOLLOW, r"[^.\/?]*", r"[^.\/?]")

    def _check_stem(
        self, value: SigmaString, parts: Sequence[str | SpecialChars | Placeholder], open_start: bool
    ) -> None:
        if any(isinstance(part, str) and "?" in part for part in parts):
            self._refuse(f"the value {_shown(str(value))} isn't a path, because it has a ?")
        if not open_start and not (isinstance(parts[0], str) and parts[0].startswith("/")):
            self._refuse(f"the value {_shown(str(value))} isn't the start of a path, because it doesn't start with /")

    def _check_placeholders(self, value: SigmaString) -> None:
        if value.contains_placeholder():
            self._refuse(
                f"where the value {_shown(str(value))} is looked for depends on the text of its placeholder: fill it "
                "in with a pipeline that runs before secops_udm"
            )


def _as_one_pattern(values: list[SigmaType]) -> list[SigmaType]:
    """The values with one pattern for all the extensions, any of which is enough."""
    patterns = [value for value in values if isinstance(value, UrlPattern)]
    if len(patterns) < 2:
        return values
    first = patterns[0]
    texts = tuple(text for pattern in patterns for text in pattern.values)
    merged = UrlPattern(first.before, texts, first.after, first.any_text, first.any_character)
    return [merged, *(value for value in values if not isinstance(value, UrlPattern))]


@dataclass
class UrlConditionTransformation(DetectionItemTransformation):
    """Replaces the values of the conditions on the URL fields of a rule with the `proxy`, `webserver` or `zeek_http`
    field group by what to look for in `target.url`, as the top of this module says.

    `add_web_group` and `add_product_group` (event_types.py) decide which rules have the groups. This runs before the
    field mapping, which renames the fields, also in the rule's `fields`. Running it again changes nothing.
    """

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        self._group = _group_of(rule)
        if self._group is not None:
            super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        for value in detection_item.value:
            if isinstance(value, SigmaFieldReference) and _part_of(self._group, value.field) not in (None, _Part.WHOLE):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"{value.field} can't be compared with another field (|fieldref): Google's parsers store the "
                    f"whole URL in {URL}, and it is only a part of that",
                    source=detection_item.source,
                )
        part = _part_of(self._group, detection_item.field)
        if part is None or detection_item.field is None:
            return
        # pySigma reads an empty list as null.
        old = detection_item.value or [SigmaNull()]
        reader = _Reader(detection_item.field, part, detection_item.source)
        values = [reader.read(value) for value in old]
        if all(new is before for new, before in zip(values, old, strict=True)):
            return
        if part is _Part.EXTENSION and detection_item.value_linking is ConditionOR:
            values = _as_one_pattern(values)
        detection_item.value = values
        # What to_dict() saves, so that it raises an error for a UrlPattern.
        detection_item.original_value = values.copy()
        self.processing_item_applied(detection_item)
