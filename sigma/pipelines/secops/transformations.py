import copy
import dataclasses
import re
from abc import abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TypeGuard

from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaTransformationError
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
from sigma.types import (
    Placeholder,
    SigmaBool,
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

from .errors import InvalidUDMFieldError
from .event_types import (
    _EVENT_SOURCE_ATTRIBUTE,
    EventSource,
    add_front_groups,
    event_source_of,
    events_of_recorder,
    field_groups_for_event_types,
    is_sysmon_rule,
    resolve_event_source,
)
from .field_types import INTEGER_MAXIMUMS
from .hashes import (
    IMPHASH,
    IMPORT_HASH_FIELD,
    KNOWN_ALGORITHMS,
    hash_algorithm,
    import_hash_fields_of,
    with_hash_algorithm,
)
from .mappings import (
    CATEGORY_UNMAPPED_FIELD_REASONS,
    LOAD_UNMAPPED_FIELD_REASONS,
    PRODUCT_UNMAPPED_FIELD_REASONS,
    SYSMON_UNMAPPED_FIELD_REASONS,
    dns_classes,
    dns_record_types,
    dns_response_codes,
    enum_mappings,
    get_field_mappings,
    integrity_level_rids,
    sysmon_registry_event_types,
)
from .validators import is_valid_udm_field


@dataclass
class PrependEventVariableTransformation(FieldMappingTransformation):
    """Prepend event variable to every field name for YARA_L output format/pipeline"""

    mapping = {}

    def apply_field_name(self, field: str | None) -> None | str | list[str]:
        # A keyword has no field (None). Returning None leaves it as a keyword, which the
        # backend rejects, instead of turning it into a search on a field named "$event1.None".
        if field is None:
            return None
        return f"$event1.{field}"


class GroupedAliasFieldNameTransformation(FieldMappingTransformation):
    """Renames ``grouped.<alias>`` to ``<alias>`` for the grouped aliases SecOps lists under ``grouped`` (#148).

    UDM search's grouped aliases (``hash``, ``ip``, ``user`` and the others in the schema's ``GroupedFields``) search
    every one of their member fields. Google's UDM field list also lists eight of them as fields of ``grouped``
    (``TopLevelFields["grouped"]`` in the schema), so ``grouped.hash`` passes the UDM field check. But on a SecOps
    tenant ``grouped.hash = "<hash>"`` is accepted in UDM search and in a YARA-L rule and finds no events, while
    ``hash = "<the same hash>"`` and the member field ``principal.process.file.sha256`` find them (#55, U5, G8 and
    G9). So a rule that writes ``grouped.<alias>`` is treated as writing ``<alias>``: the later steps, the hash step
    included, then see one name, and the backend writes the alias as it writes any other grouped alias.

    Only names that are in both ``TopLevelFields["grouped"]`` and ``GroupedFields`` are renamed. ``grouped.namespace``
    is not in the first, so it is left as it is and the UDM field check rejects it. pySigma's field mapping applies
    the renaming to detection fields, field references, the rule's ``fields`` list and a correlation rule's fields.

    ``udm_schema`` is the UDM field schema that lists the grouped aliases.
    """

    def __init__(self, udm_schema: dict):
        aliases = sorted(set(udm_schema["TopLevelFields"].get("grouped", {})) & set(udm_schema["GroupedFields"]))
        super().__init__({f"grouped.{alias}": alias for alias in aliases})


@dataclass
class SetPrependMetadataTransformation(Transformation):
    """Record in the pipeline's state whether the metadata conditions, the log types, kind of log, names of events and
    event types in front of the query, are written.

    The backend option prepend_metadata, which the backend hands to the pipeline as the variable
    backend_prepend_metadata, wins. Without it, a state an earlier step set stays, and otherwise prepend_metadata, the
    pipeline's argument, is used.
    """

    prepend_metadata: bool

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        self.processing_item_applied(rule)
        pipeline = self._pipeline
        assert pipeline is not None  # pySigma sets it before it applies a step
        option = pipeline.vars.get("backend_prepend_metadata")
        if isinstance(option, bool):
            pipeline.state["prepend_metadata"] = option
        elif pipeline.state.get("prepend_metadata", None) is None:
            pipeline.state["prepend_metadata"] = self.prepend_metadata


# An algorithm prefix written ALGO=value: an ASCII letter or digit, then ASCII letters, digits, "-" and "_", then "="
# (#110, #176).
_HASH_PREFIX = re.compile(r"([A-Za-z0-9][A-Za-z0-9_-]*)=")
# The text of a value as long as a SHA-512 digest: 128 ASCII hex digits (#158).
_SHA512_DIGITS = re.compile(r"[0-9A-Fa-f]{128}")
# How every error about searching for SHA-512 ends. UDM has sha512 fields, but the grouped field hash has none (#158).
_SEARCH_FOR_SHA512 = (
    "To search for SHA-512, write the UDM field that the log source's parser fills, such as "
    "principal.process.file.sha512"
)
_HASH_HAS_NO_SHA512 = f"the grouped field hash covers only MD5, SHA1 and SHA256 fields. {_SEARCH_FOR_SHA512}"
# The most characters of a rule's text that an error message about a hash value or an access mask repeats.
_SHOWN_CHARACTERS = 64


def _shown(text: str) -> str:
    """text for an error message, quoted, cut to its first _SHOWN_CHARACTERS characters with "..." after them."""
    return repr(text) if len(text) <= _SHOWN_CHARACTERS else repr(text[:_SHOWN_CHARACTERS]) + "..."


def _compared_name(name: str) -> str:
    """The algorithm name a rule wrote, as it is compared: in lower case, without "-" and "_" (SHA-256 is sha256)."""
    return name.replace("-", "").replace("_", "").lower()


def _sha512_prefix_error(
    value: SigmaString, name: str, source: SigmaRuleLocation | None, held_in: str | None
) -> SigmaFeatureNotSupportedByBackendError:
    """The error for a value whose prefix, name followed by "=" or "|", names SHA-512 (_compared_name).

    held_in is as in _stripped_hash_value."""
    reason = (
        f"its field, {held_in}, holds only import hashes (IMPHASH). {_SEARCH_FOR_SHA512}"
        if held_in is not None
        else _HASH_HAS_NO_SHA512
    )
    return SigmaFeatureNotSupportedByBackendError(
        f"The hash value {_shown(str(value))} names the algorithm {_shown(name)}, but {reason}", source=source
    )


def _is_sha512_length(parts: list) -> bool:
    """Whether parts are 128 hex digits, with nothing but * wildcards before or after them."""
    start, end = 0, len(parts)
    while start < end and parts[start] == SpecialChars.WILDCARD_MULTI:
        start += 1
    while end > start and parts[end - 1] == SpecialChars.WILDCARD_MULTI:
        end -= 1
    middle = parts[start:end]
    return all(isinstance(part, str) for part in middle) and _SHA512_DIGITS.fullmatch("".join(middle)) is not None


def _stripped_hash_value(
    value: SigmaString, source: SigmaRuleLocation | None, held_in: str | None, import_hash_fields: tuple[str, ...]
) -> SigmaString:
    """value without its algorithm prefix, with the algorithm recorded on it; value itself when it has no prefix.

    Wildcards in front of the prefix (from |contains or |endswith) and everything after it are kept, as are
    |cased and the escaping of a literal * or ?. An algorithm name is read in any case and without its "-" and "_"
    (_compared_name), so SHA-256 and sha_256 name SHA256. In order:

    - ALGO|value: everything up to the last "|" is removed. The algorithm is recorded when the text before it is
      MD5, SHA1, SHA256 or IMPHASH. When that text is SHA512, the value raises
      SigmaFeatureNotSupportedByBackendError. Any other text is removed without an error, as it always was.
    - ALGO=value at the start, after any leading * wildcards, where ALGO is an ASCII letter or digit followed by
      ASCII letters, digits, "-" and "_": MD5, SHA1, SHA256 or IMPHASH is removed and recorded. Any other such name
      (SHA512=, FOO=) raises SigmaFeatureNotSupportedByBackendError naming it: no field the value would be compared
      with holds that algorithm's digest.

    A value of the hash field also raises when what is left to search for is 128 hex digits, with nothing but *
    wildcards around them: that is the length of a SHA-512 digest, and hash covers only MD5, SHA1 and SHA256 fields.
    An import hash (IMPHASH) isn't checked, because it goes to its own field.

    A value with no text left after the prefix raises too, because only wildcards would be left to write; a
    placeholder (|expand) counts as text, because a later step fills it in.

    held_in is the value's field when that holds only import hashes, and None for the hash field. In such a field a
    prefix that names MD5, SHA1, SHA256 or SHA512 raises too, because that digest is never kept there.
    import_hash_fields is where the rule's import hashes go, for the error message.
    """
    parts = list(value.s)
    lead = 0
    while lead < len(parts) and parts[lead] == SpecialChars.WILDCARD_MULTI:
        lead += 1
    algorithm: str | None = None
    changed = False
    for i in range(len(parts) - 1, lead - 1, -1):
        part = parts[i]
        if isinstance(part, str) and "|" in part:
            before, _, after = part.rpartition("|")
            prefix = [p for p in parts[lead:i] if isinstance(p, str)]
            name = _compared_name("".join([*prefix, before]))
            if len(prefix) == i - lead:
                if name == "sha512":
                    raise _sha512_prefix_error(value, "".join([*prefix, before]), source, held_in)
                if name in KNOWN_ALGORITHMS:
                    algorithm = name
            parts = parts[:lead] + ([after] if after else []) + parts[i + 1 :]
            changed = True
            break
    first = parts[lead] if lead < len(parts) else None
    if isinstance(first, str):
        match = _HASH_PREFIX.match(first)
        if match is not None:
            name = _compared_name(match[1])
            if name == "sha512":
                raise _sha512_prefix_error(value, match[1], source, held_in)
            if name not in KNOWN_ALGORITHMS:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"The hash value {_shown(str(value))} names the algorithm {_shown(match[1])}, which the SecOps "
                    "backend can't search for: UDM keeps MD5, SHA1 and SHA256 digests in the hash fields and the "
                    f"import hash (IMPHASH) in {' and in '.join(import_hash_fields)}",
                    source=source,
                )
            algorithm = name
            rest = first[match.end() :]
            parts = parts[:lead] + ([rest] if rest else []) + parts[lead + 1 :]
            changed = True
    if held_in is None and algorithm != IMPHASH and _is_sha512_length(parts):
        raise SigmaFeatureNotSupportedByBackendError(
            f"The hash value {_shown(str(value))} has 128 hex digits to search for, the length of a SHA-512 digest, "
            f"but {_HASH_HAS_NO_SHA512}",
            source=source,
        )
    if not changed:
        return value
    if held_in is not None and algorithm is not None and algorithm != IMPHASH:
        raise SigmaFeatureNotSupportedByBackendError(
            f"The hash value {_shown(str(value))} names the algorithm {algorithm.upper()!r}, but its field, "
            f"{held_in}, holds only import hashes (IMPHASH)",
            source=source,
        )
    # A placeholder (|expand) stands for text that a later step fills in, so it counts as something to search for.
    if not any(isinstance(part, str | Placeholder) for part in parts):
        raise SigmaFeatureNotSupportedByBackendError(
            f"The hash value {_shown(str(value))} has nothing after its algorithm prefix, so it can't be searched for",
            source=source,
        )
    stripped = _string_of(value, parts)
    return with_hash_algorithm(stripped, algorithm) if algorithm is not None else stripped


def _string_of(value: SigmaString, parts: list[str | SpecialChars | Placeholder]) -> SigmaString:
    """A new string value of value's type (|cased or not) made of parts, with neighboring text merged."""
    string = type(value)()
    string.s = parts
    string._merge_strs()
    string.original = string.to_plain()
    return string


def _saved_hash_value(value: SigmaType) -> SigmaType:
    """The value to save for a value the hash step has read: with "MD5=", "SHA1=" or "SHA256=" in front again (#191).

    The recorded algorithm is an attribute of the value, which to_dict() doesn't save, so the saved text has to name
    it. _stripped_hash_value reads the prefix again when the saved rule is converted. The prefix goes after any leading
    * wildcards, where that function looks for it and where |contains and |endswith, which are applied again to the
    saved text, still find their *. A value without a recorded algorithm is returned as it is, and so is an import
    hash, because its field says what it is.
    """
    algorithm = hash_algorithm(value)
    if not isinstance(value, SigmaString) or algorithm is None or algorithm == IMPHASH:
        return value
    lead = 0
    while lead < len(value.s) and value.s[lead] == SpecialChars.WILDCARD_MULTI:
        lead += 1
    return _string_of(value, [*value.s[:lead], f"{algorithm.upper()}=", *value.s[lead:]])


def _without_empty_text(value: SigmaType) -> SigmaType:
    """The value without its empty text parts, or the same object when it has none (also inside an expansion).

    pySigma's SigmaString.map_str_parts keeps a text part whose new text is "", so a pipeline step that removes "Q"
    from 'Q*abc' leaves the parts "", * and abc. The copy keeps the value's type (|cased) and the plain attribute that
    records a hash algorithm (hashes.py); neighboring text is merged.
    """
    if isinstance(value, SigmaString):
        if not any(part == "" for part in value.s if isinstance(part, str)):
            return value
        cleaned = copy.copy(value)
        cleaned.s = [part for part in value.s if not (isinstance(part, str) and part == "")]
        return cleaned._merge_strs()
    if isinstance(value, SigmaExpansion):
        values = [_without_empty_text(inner) for inner in value.values]
        if all(new is old for new, old in zip(values, value.values, strict=True)):
            return value
        expansion = copy.copy(value)
        expansion.values = values
        return expansion
    return value


def _asks_if_unset(value: SigmaType) -> bool:
    """Whether a value matches only a field that isn't set: null, an empty string or |exists: false."""
    if isinstance(value, SigmaExpansion):
        return all(_asks_if_unset(each) for each in value.values)
    value = _without_empty_text(value)
    return (
        isinstance(value, SigmaNull)
        or (isinstance(value, SigmaString) and not value.s)
        or (isinstance(value, SigmaExists) and not value.exists)
    )


def _in_either_field(item: SigmaDetectionItem, fields: Iterable[str]) -> SigmaDetection:
    """The conditions on several UDM fields that mean the same as an item on a field that is stored in any of them.

    A value matches when it matches in any of the fields, but the field isn't set only when none of them is. pySigma's
    own mapping to several fields joins such a condition with OR, which is wrong for that (since 2.6.0 it joins only
    those of a `|neq` item with AND).

    Each UDM field gets one item with all the values that can be in one list without changing the meaning: in a plain
    list the ordinary values, and with |all those that ask whether the field isn't set. Each other value becomes a group
    with one item for each UDM field. A negated item (|neq) is the opposite of the whole: each new item is negated, and
    AND and OR change places between them, as in `_split_user` (sysmon.py).

    A |re pattern that also matches the empty string finds every event in which one of the fields is empty. No SigmaHQ
    rule has one on such a field.
    """
    values: list[SigmaType] = item.value or [SigmaNull()]
    # What to_dict() saves. A step of the user's that added or removed values without changing original_value leaves no
    # way to tell which value each came from, and then the rule can't be saved.
    originals = item.original_value if item.value else values
    if originals is not None and len(originals) != len(values):
        originals = None
    any_value = item.value_linking is not ConditionAND

    def on(field: str, positions: list[int]) -> SigmaDetectionItem:
        modifiers = [each for each in item.modifiers if len(positions) > 1 or each is not SigmaAllModifier]
        # auto_modifiers=False: the values already carry the item's modifiers, which mustn't be applied twice.
        new = dataclasses.replace(
            item, field=field, modifiers=modifiers, value=[values[at] for at in positions], auto_modifiers=False
        )
        new.original_value = None if originals is None else [originals[at] for at in positions]
        return new

    def joined(parts: list[SigmaDetectionItem | SigmaDetection], any_of: bool) -> SigmaDetection:
        return SigmaDetection(parts, item.source, ConditionOR if any_of is not item.negated else ConditionAND)

    in_one_list: list[int] = []
    apart: list[int] = []
    for at, value in enumerate(values):
        (in_one_list if _asks_if_unset(value) is not any_value else apart).append(at)
    parts: list[SigmaDetectionItem | SigmaDetection] = [on(field, in_one_list) for field in fields if in_one_list]
    groups = [joined([on(field, [at]) for field in fields], not any_value) for at in apart]
    if not groups:
        return joined(parts, any_value)
    if not parts and len(groups) == 1:
        return groups[0]
    # pySigma can't save a detection that holds both items and groups, so each item is a group too.
    return joined([*(SigmaDetection([part]) for part in parts), *groups], any_value)


@dataclass
class DropEmptyTextTransformation(DetectionItemTransformation):
    """Removes the empty text parts that an earlier pipeline step left in string values (#164, #165).

    The backend and this package's steps read a string value's parts and expect no empty text part: a value with
    only empty parts must count as the empty string, and a leading "*" must be the first part. The pipeline puts this
    step first in secops_udm_pipeline(), before this package's steps read values, and first in each of this package's
    output format pipelines, after every step of the backend's and the caller's pipelines and before the backend reads
    values. An empty part left by a step before secops_udm therefore never changes the result. One left by a step of
    those pipelines after it doesn't change what the backend writes, but it comes too late for the values secops_udm
    converts itself, such as integrity levels and hash algorithm prefixes. One left by a step added after this one in an
    output format pipeline isn't covered. A value without an empty part stays the same object; values that aren't
    strings are left alone.
    """

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
        values = [_without_empty_text(value) for value in detection_item.value]
        if all(new is old for new, old in zip(values, detection_item.value, strict=True)):
            return None
        detection_item.value = values
        # to_plain() reads original_value, the values before the modifiers were applied, so its own values are
        # cleaned rather than replaced with the modified ones. An item an earlier step marked as not convertible
        # (original_value None) stays that way.
        if detection_item.original_value is not None:
            detection_item.original_value = [_without_empty_text(value) for value in detection_item.original_value]
        self.processing_item_applied(detection_item)
        return None


def _is_only_stars(value: SigmaType) -> TypeGuard[SigmaString]:
    """Whether a value is "*" alone: a string made only of "*" wildcards, such as '*', '**' and |contains: ''.

    The empty string has no wildcard, so it isn't one.
    """
    return (
        isinstance(value, SigmaString)
        and len(value.s) > 0
        and all(part == SpecialChars.WILDCARD_MULTI for part in value.s)
    )


@dataclass(eq=False)
class _ExistsFromStar(SigmaExists):
    """|exists: true in place of a value that was "*" alone. It is saved as that value's text, not as true.

    When a rule is converted again, a step that changes another value of the same item copies the item's values into
    original_value, which the item's to_plain() reads. This keeps the text, so it doesn't matter which step does that.
    """

    text: str  # what pySigma's SigmaDetectionItem.to_plain() writes for the value

    def __eq__(self, other: object) -> bool:
        # Equal to |exists: true, because it is the same condition. The text matters only when the rule is saved.
        return isinstance(other, SigmaExists) and self.exists == other.exists

    def to_plain(self) -> str:
        return self.text


def _with_stars_as_exists(value: SigmaType) -> SigmaType:
    """|exists: true for a value that is "*" alone, also inside an expansion; any other value stays the same object."""
    if _is_only_stars(value):
        return _ExistsFromStar(True, value.to_plain(escape_backslash=True))
    if isinstance(value, SigmaExpansion):
        values = [_with_stars_as_exists(inner) for inner in value.values]
        if all(new is old for new, old in zip(values, value.values, strict=True)):
            return value
        expansion = copy.copy(value)
        expansion.values = values
        return expansion
    return value


@dataclass
class StarToExistsTransformation(DetectionItemTransformation):
    """Replaces each value that is "*" alone (_is_only_stars) with |exists: true, because it means the same (#187).

    So the backend writes it as "the field is set", and negated as "the field isn't set", on every kind of field. A
    value without a field (a keyword) is left alone, and so is every other value.

    Each of this package's output format pipelines has this step right after DropEmptyTextTransformation, which can
    leave a value with only "*". There it runs after every step of the backend's and the caller's pipelines, so it also
    covers a "*" that one of those made, for example from a placeholder.

    A converted rule is still saved with its "*". This step doesn't change original_value, which to_plain() reads, and
    the new value is itself saved as the text it replaced (_ExistsFromStar), because another step may copy the
    item's values into original_value, for example when the rule is converted again.
    """

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
        if detection_item.field is None:
            return None
        values = [_with_stars_as_exists(value) for value in detection_item.value]
        if all(new is old for new, old in zip(values, detection_item.value, strict=True)):
            return None
        detection_item.value = values
        self.processing_item_applied(detection_item)
        return None


@dataclass
class RemoveHashAlgoFromValueTransformation(DetectionItemTransformation):
    """Removes the algorithm prefix from each string value of a hash field, and sends import hashes to their field.

    The pipeline applies this to the field named hash, the grouped alias the common mappings give Hashes, md5,
    sha1 and sha256 (and grouped.hash, which an earlier step renames to hash). Each string value goes through
    _stripped_hash_value, which removes ALGO|value and ALGO=value prefixes, records MD5, SHA1, SHA256 and IMPHASH on
    the value (hashes.py), and rejects any other ALGO= prefix, a SHA512| prefix and a value of 128 hex digits. Values
    that aren't strings (a |re pattern, a number, null, exists, and the expansions of |windash and |base64offset) are
    left as they are, so an expansion keeps its prefix: Hashes|windash: 'MD5=-abc' is compared with "MD5=-abc", and
    |base64offset encodes the prefix with the rest.

    A value recorded as IMPHASH goes to the field IMPORT_HASH_FIELD (hashes.py), because Google's WINDOWS_SYSMON
    parser writes the IMPHASH value of Hashes there and the hash alias has no import hash member (#110). When
    every value of the item is an import hash, the item's field is renamed. When only some are, the item is split
    into one item for the import hashes and one for the rest, each with the item's modifiers, and the two are
    joined so the meaning is kept: with OR for a plain item (any value), with AND for |all (every value), and the
    other way round when the item is negated (|neq), since NOT (a OR b) is (NOT a) AND (NOT b). This step decides
    where an IMPHASH= value goes, in both output formats; the field mappings send the Sigma fields imphash and
    Imphash to the same field (mappings.py).

    The pipeline also applies this to IMPORT_HASH_FIELD itself (where imphash and Imphash are mapped, or written
    directly). There an IMPHASH= or IMPHASH| prefix is removed, a prefix that names MD5, SHA1, SHA256 or SHA512
    raises SigmaFeatureNotSupportedByBackendError, and the item keeps its field.

    The pipeline of an endpoint product can record another field for the import hashes of a rule (edr.py and
    import_hash_fields_of in hashes.py, #214). Everything above is then true of that field too, and it gets the import
    hashes in place of IMPORT_HASH_FIELD. Without such a record a condition on that field is left as it is. When two
    fields are recorded, the condition on the import hashes searches both, as _in_either_field writes it, also where
    it is one part of a split item.

    to_dict() saves a value with a recorded MD5, SHA1 or SHA256 as ALGO=value (_saved_hash_value), so converting the
    saved rule records the algorithm again (#191).
    """

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        self._import_hash_fields = import_hash_fields_of(rule)
        super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> SigmaDetection | None:
        import_hash_fields = (IMPORT_HASH_FIELD, *self._import_hash_fields)
        if detection_item.field not in ("hash", *import_hash_fields):
            return None
        held_in = detection_item.field if detection_item.field in import_hash_fields else None
        values: list[SigmaType] = []
        modified = False
        for value in detection_item.value:
            if isinstance(value, SigmaString):
                stripped = _stripped_hash_value(value, detection_item.source, held_in, self._import_hash_fields)
                modified = modified or stripped is not value
                values.append(stripped)
            else:
                values.append(value)
        if not modified:
            return None
        import_hash_field, *more_import_hash_fields = self._import_hash_fields
        imphashes = [value for value in values if hash_algorithm(value) == IMPHASH]
        others = [value for value in values if hash_algorithm(value) != IMPHASH]
        if imphashes and held_in is None and (others or more_import_hash_fields):
            linking = detection_item.value_linking
            if detection_item.negated:
                linking = ConditionOR if linking is ConditionAND else ConditionAND
            searched = self._item_with(detection_item, import_hash_field, imphashes)
            parts: list[SigmaDetectionItem | SigmaDetection] = [searched]
            if more_import_hash_fields:
                in_either = _in_either_field(searched, self._import_hash_fields)
                if not others:
                    return in_either
                # Parts that are joined in the same way need no group of their own.
                parts = in_either.detection_items if in_either.item_linking is linking else [in_either]
            rest = self._item_with(detection_item, detection_item.field, others)
            # pySigma can't save a detection that holds both items and groups, so next to a group the rest is one too.
            has_group = any(isinstance(part, SigmaDetection) for part in parts)
            return SigmaDetection([SigmaDetection([rest]) if has_group else rest, *parts], item_linking=linking)
        # Changed in place rather than returned, so pySigma keeps to_plain() working for the item; original_value,
        # which to_plain() reads, holds the same values, but with the algorithm prefix a saved rule needs.
        if imphashes and held_in is None:
            detection_item.field = import_hash_field
        detection_item.value = values
        detection_item.original_value = [_saved_hash_value(value) for value in values]
        self.processing_item_applied(detection_item)
        return None

    @staticmethod
    def _item_with(item: SigmaDetectionItem, field: str | None, values: list[SigmaType]) -> SigmaDetectionItem:
        """A copy of item with another field and values, keeping its modifiers, linking, negation and source."""
        # auto_modifiers=False: the values already carry the item's modifiers, which mustn't be applied twice.
        new = dataclasses.replace(item, field=field, value=values, auto_modifiers=False)
        new.original_value = [_saved_hash_value(value) for value in values]
        return new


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
        """
        Return the name enum_mappings gives val on this field, or val itself when it gives none.

        A boolean is looked up as "true" or "false" (#89) and a plain string ignoring case, as Sigma compares strings.
        A |cased string and a |re pattern are looked up by their exact text. Any other type isn't looked up: the
        backend writes it or refuses it.
        """
        names = enum_mappings.get(field, {})
        if isinstance(val, SigmaBool):
            name = names.get("true" if val.boolean else "false")
        elif isinstance(val, (SigmaCasedString, SigmaRegularExpression)):
            name = names.get(val.to_plain())
        elif isinstance(val, SigmaString):
            name = {key.lower(): value for key, value in names.items()}.get(val.to_plain().lower())
        else:
            return val
        return val if name is None else SigmaString(name)


@dataclass
class EnsureValidUDMFieldsTransformation(DetectionItemTransformation):
    """
    Ensure that all fields in the detection item are valid UDM fields: the field the condition is on, and each field a
    ``|fieldref`` value compares it with (#118).

    A keyword (an item without a field) isn't checked, because the backend rejects it whatever its value is. Neither is
    a field reference inside an expansion (``|windash|fieldref``): pySigma's field mappings don't look there, and the
    backend rejects it.
    """

    udm_schema: dict

    def apply(self, rule: SigmaRule | SigmaCorrelationRule) -> None:
        # Image load and driver load rules say more about some of the fields they can't use (#108), and so do firewall
        # rules (#210), proxy and web server rules (#228, #229, #235, #236), rules with `category: network` and
        # `service: connection` (#236) and rules for the log sources in `PRODUCT_UNMAPPED_FIELD_REASONS` (#121, #122,
        # #123, #129), and about fields of Sysmon's events in rules about events that Sysmon records (#236).
        source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
        field_groups = source.field_groups if isinstance(source, EventSource) else ()
        is_load = isinstance(rule, SigmaRule) and rule.logsource.category in ("image_load", "driver_load")
        log_source = (rule.logsource.product, rule.logsource.service) if isinstance(rule, SigmaRule) else None
        is_sysmon = isinstance(rule, SigmaRule) and is_sysmon_rule(rule, named=False)
        # When the step for Sysmon's fields ran on this rule, its reasons come first, because the others say to add it.
        from_sysmon_step = self._pipeline.state.get(SYSMON_STEP_REASONS, {}) if self._pipeline is not None else {}
        self._reasons = {
            **(SYSMON_UNMAPPED_FIELD_REASONS if is_sysmon else {}),
            **(PRODUCT_UNMAPPED_FIELD_REASONS.get(log_source, {}) if log_source else {}),
            **{
                field: reason
                for group in field_groups
                for field, reason in CATEGORY_UNMAPPED_FIELD_REASONS.get(group, {}).items()
            },
            **(LOAD_UNMAPPED_FIELD_REASONS if is_load else {}),
            **from_sysmon_step,
        }
        super().apply(rule)

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        if not detection_item.field:
            return
        referenced = [value.field for value in detection_item.value if isinstance(value, SigmaFieldReference)]
        for field in (detection_item.field, *referenced):
            if not is_valid_udm_field(field, self.udm_schema):
                raise InvalidUDMFieldError(field, source=detection_item.source, reason=self._reasons.get(field))


# Name of the plain Python attribute that holds the rule's own `event_types` value, as written in the rule file. It is
# not a custom attribute, because pySigma puts every unknown top-level key of the rule file into `custom_attributes`
# (and builds sets from `!!set`), so a rule could set a custom attribute of this name itself.
_OWN_EVENT_TYPES_ATTRIBUTE = "_secops_own_event_types"
# The pipeline state in which the step for Sysmon's fields (`sysmon.py`) leaves, for the check of field names, why a
# field of Sysmon's isn't mapped in the rule. pySigma empties the state before each rule.
SYSMON_STEP_REASONS = "secops_sysmon_unmapped_field_reasons"
_NOT_SEEN = object()


def own_event_types(rule: SigmaRule | SigmaCorrelationRule) -> object:
    """The rule's own `event_types` value, or `None` for a rule that sets none.

    `SetRuleEventSourceTransformation` copies it to a plain attribute the first time it sees the rule. From then on only
    that copy counts, because the step writes the types it has chosen into the custom attribute.
    """
    value: object = getattr(rule, _OWN_EVENT_TYPES_ATTRIBUTE, _NOT_SEEN)
    return rule.custom_attributes.get("event_types") if value is _NOT_SEEN else value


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

    `event_types` is a sorted list of the UDM event types written in front of the query as `metadata.event_type = ...`.
    A rule with none has no `event_types` custom attribute (a rule's own `null` is removed too), and no such filter is
    written. So `to_dict()` saves a list or nothing, never an empty value, which converting the saved rule would reject.

    A rule can set its own `event_types` at the top level of the rule file. The value can be a string or a list of
    strings, and each one must be a name in the UDM `metadata.event_type` enum (`udm_schema["Enums"]`). Anything else
    raises `SigmaTransformationError`, including an empty list, an empty string, `0`, `false` and an empty mapping,
    because the names are written into the generated query and a value that is not a known UDM event type could
    change the query's structure. The field groups of a rule's own value are those of its types, with the groups of
    `add_front_groups` in front.

    Only a missing `event_types` key, or one set to `null`, means the rule sets none. Then `resolve_event_source`
    (`event_types.py`) works out the types and field groups from the rule's log source and, for a Windows service, the
    event IDs its condition pins. Those types are checked against the enum too.

    When the pipeline of an EDR product recorded the events that the rule is about (`events_of_recorder`, #215), their
    types replace the ones from the tables, in every pass, and the field groups stay. If they have names of the
    product's own, the types, if any, aren't put in `event_types`, and both stay on the plain attribute, from which
    `metadata_conditions` (postprocessing.py) writes them. `to_dict()` would save the types without the names, and
    converting the saved rule would read them as the rule's own, which finds every other event with these types too.
    Without them the saved rule gets both again from the same pipelines.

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
        own_value = _snapshot(own_event_types(rule))
        setattr(rule, _OWN_EVENT_TYPES_ATTRIBUTE, own_value)
        event_names = None
        if own_value is not None:
            event_types = self._validated_event_types(own_value)
            # The field groups come from the types themselves, the alphabetically first type's winning (#3).
            # `add_front_groups` then puts the groups that some rules get in front of them. On a second pass the rule's
            # fields are already renamed, so the group of a registry rename or image load rule can be missing then,
            # with nothing left for it to map.
            field_groups = field_groups_for_event_types(event_types)
            if isinstance(rule, SigmaRule):
                field_groups = add_front_groups(rule, field_groups)
            setattr(rule, _EVENT_SOURCE_ATTRIBUTE, EventSource(frozenset(event_types), field_groups))
        else:
            source = event_source_of(rule)
            if source is None:
                source = resolve_event_source(rule) if isinstance(rule, SigmaRule) else EventSource(frozenset(), ())
            if (events := events_of_recorder(rule)) is not None:
                source = EventSource(events.event_types, source.field_groups, events.names)
            setattr(rule, _EVENT_SOURCE_ATTRIBUTE, source)
            event_types = self._validated_event_types(source.event_types) if source.event_types else set()
            event_names = source.event_names
        if event_types and event_names is None:
            rule.custom_attributes["event_types"] = sorted(event_types)
        else:
            rule.custom_attributes.pop("event_types", None)
        if event_types:
            self.processing_item_applied(rule)


class EventTypeFieldMappingTransformation(FieldMappingTransformation):
    """Maps field names with the common mappings and the field groups that `SetRuleEventSourceTransformation` recorded
    for the rule.

    One step maps every field. A second step for the common mappings, run only on the conditions the first step left
    alone, would skip a `|fieldref` condition: pySigma counts a condition as mapped once it has looked at the field it
    refers to, also when that step maps neither field (`FieldMappingTransformationBase.apply_detection_item` in
    pySigma's sigma/processing/transformations/base.py, the same in 2.4.1 and 2.5.0; #65).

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
        """Return the common mappings with the mappings of the rule's field groups over them. Where two groups map the
        same field differently, the earlier group in `EventSource.field_groups` wins. A rule with no recorded
        `EventSource`, such as a correlation rule, or with no groups has the common mappings alone."""
        all_mappings = get_field_mappings()
        mapping: dict[str | None, str | list[str]] = {**all_mappings["common"]}
        source = getattr(rule, _EVENT_SOURCE_ATTRIBUTE, None)
        if not isinstance(source, EventSource):
            return mapping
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
    `not` in the condition excludes) raises `SigmaFeatureNotSupportedByBackendError`: excluding `REGISTRY_MODIFICATION`
    would also exclude `RenameKey` events that the rule never excluded.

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
            raise SigmaFeatureNotSupportedByBackendError(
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


def _number_value(number: int) -> SigmaType:
    """The value for a converted number: a SigmaNumber, or its digits as text when a SigmaNumber would change it.

    pySigma's SigmaNumber keeps a number as a float when a float can't hold it exactly, which only a number above 2^53
    can be (SigmaNumber in sigma/types.py), and the backend rejects such a float. It writes a string of decimal digits
    on a numeric field digit for digit, and a saved rule keeps the string.
    """
    value = SigmaNumber(number)
    return value if isinstance(value.number, int) else SigmaString(str(number))


@dataclass
class _ConvertNamesToNumbersTransformation(DetectionItemTransformation):
    """Turns the text a rule writes for a numeric UDM field, such as a name, into the number the field holds.

    A subclass says which fields it applies to (`_applies_to`), reads the number that a text stands for
    (`_number_for_text`) and words the error for any other string (`_error_message`). `_applies_to` is given the field
    name after the field mappings.

    Only a plain ASCII string is read. A string of plain decimal digits, an empty string and `*` alone
    (`_is_only_stars`), the last two cased or not, are passed on: the backend writes `*` alone as `|exists: true`
    (`StarToExistsTransformation`). Any other string raises `SigmaTransformationError`: a text the subclass doesn't
    read, any other value with a wildcard (also from `|contains`, `|startswith` and `|endswith`), a placeholder, a
    `|cased` string, a quoted number with a leading zero or a sign, and non-ASCII text. Values that are not strings
    (numbers, `null`, `|exists`, comparisons, regular expressions, `|cidr`, booleans, field references, expansions) are
    left alone, so the backend writes them or gives its own error. A converted number is stored by `_number_value`.

    Read texts, numbers and strings of plain digits that stand for the same number are written once, in the order they
    first appear, also with `|all`. Only an exact whole number merges: a float is never merged, so a number above 2^53
    that pySigma read inexactly still reaches the backend's error. A string of plain digits is compared by its
    whole-number value, and one too large for the field still reaches the backend's own error. `''`, `*`
    alone, `null`, `|exists` and comparisons are passed on and never merged.
    """

    @abstractmethod
    def _applies_to(self, field: str) -> bool:
        """Whether this transformation converts values on the field."""

    @abstractmethod
    def _number_for_text(self, plain: str) -> int | None:
        """The number a plain ASCII string that isn't plain decimal digits stands for, or None when it has none."""

    @abstractmethod
    def _error_message(self, plain: str, field: str) -> str:
        """The error for a string that is neither plain decimal digits nor read by `_number_for_text`."""

    @staticmethod
    def _number_of(value: SigmaType) -> int | None:
        """The whole number a passed-on value stands for, or None when it isn't one that can be merged."""
        if isinstance(value, SigmaNumber):
            # pySigma 2.4.1 keeps an int whenever the value is exact (SigmaNumber in sigma/types.py: 12288.0 arrives as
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
        if field is None or not self._applies_to(field):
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
            # An empty string and "*" alone, cased or not, have no case to keep and are passed on for the backend.
            if not value.s or _is_only_stars(value):
                results.append(value)
                continue
            plain = value.to_plain()
            # An exact type check: SigmaCasedString is a subclass of SigmaString, and it is rejected, not read.
            # The parts clause can't change an outcome for any subclass: a wildcard or placeholder shows in the plain
            # text as `*`, `?` or `%`, which no name or number has. It stays as a defence. The `isascii()` clause does
            # matter for the DNS record types: the Kelvin sign (U+212A) lower-cases to `k`, so without it the Kelvin
            # sign followed by `EY` would be looked up as `key`. No integrity level name or SID has a `k`, and an
            # access mask is read with ASCII characters only, so it can't change an outcome for those.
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
            named = self._number_for_text(plain) if is_plain else None
            if named is None:
                raise SigmaTransformationError(self._error_message(plain, field), source=detection_item.source)
            modified = True
            if named not in seen:
                seen.add(named)
                results.append(_number_value(named))
        if not modified:
            return None
        # A converted item is saved with numbers (or their digits), so it may only keep modifiers pySigma accepts on a
        # number when the saved rule is read back: `all` and `neq`. `expand` is dropped: the value was converted, so it
        # had no placeholders and `expand` changed nothing, but pySigma rejects it on a number. Another modifier can
        # also leave a plain string to convert (`|base64`, in pySigma 2.4.1), so any other modifier is refused.
        modifiers = [modifier for modifier in detection_item.modifiers if modifier is not SigmaExpandModifier]
        unexpected = [m.__name__ for m in modifiers if m not in (SigmaAllModifier, SigmaNegateModifier)]
        if unexpected:
            raise SigmaTransformationError(
                f"The modifiers {', '.join(unexpected)} can't be kept on {field!r} once its value is a number",
                source=detection_item.source,
            )
        detection_item.modifiers = modifiers
        detection_item.value = results
        # Change the item in place rather than returning it: pySigma 2.4.1's `apply_detection` turns off
        # `to_plain()` for a returned item, so `rule.detection.to_dict()` would raise. Keep `original_value`, which
        # `to_plain()` reads, in step with `value`, as the Sysmon `EventType` conversion above does.
        detection_item.original_value = results.copy()
        self.processing_item_applied(detection_item)
        return None


@dataclass
class _ConvertTableNamesTransformation(_ConvertNamesToNumbersTransformation):
    """A conversion whose texts are names listed in a table (`_table`), looked up without regard to case."""

    @abstractmethod
    def _table(self) -> Mapping[str, int]:
        """The names a rule may write, in lower case, and the number each one stands for."""

    def _number_for_text(self, plain: str) -> int | None:
        return self._table().get(plain.lower())


@dataclass
class ConvertIntegrityLevelTransformation(_ConvertTableNamesTransformation):
    """Turns integrity level names and SIDs into the numbers UDM stores, on fields named `integrity_level_rid`.

    Sigma rules write `IntegrityLevel: High` or `S-1-16-12288`, but the UDM field is a number (12288), and the backend
    writes only numbers on a number field (#96). Each value is looked up in `integrity_level_rids` (`mappings.py`,
    where its sources are) and becomes that number (#92). The check keys on the field name's last dot-separated part
    after the field mappings, so `IntegrityLevel`, `principal.process.integrity_level_rid` and
    `target.process.parent_process.integrity_level_rid` are all converted.

    What is looked up, left alone, merged and rejected is described on `_ConvertNamesToNumbersTransformation`. So
    `[High, 12288]` gives one `= 12288`.
    """

    def _applies_to(self, field: str) -> bool:
        return field.rsplit(".", 1)[-1] == _INTEGRITY_LEVEL_FIELD

    def _table(self) -> Mapping[str, int]:
        return integrity_level_rids

    def _error_message(self, plain: str, field: str) -> str:
        return (
            f"The value {plain!r} can't be used on {field!r}: write an integrity level name ("
            f"{', '.join(_NAMES)}), a SID ({', '.join(_SIDS)}) or the RID as a number, without wildcards or "
            "the cased modifier"
        )


_ACCESS_MASK_FIELD = "access_mask"
# A number written in hexadecimal: 0x or 0X, then ASCII hex digits.
_HEX_NUMBER = re.compile(r"0[xX][0-9a-fA-F]+")
# The largest access mask: every access_mask field in the schema is a uint64.
_MAX_ACCESS_MASK = INTEGER_MAXIMUMS["uint64"]


@dataclass
class ConvertAccessMaskTransformation(_ConvertNamesToNumbersTransformation):
    """Turns an access mask written in hexadecimal, such as `0x10000`, into its number on fields named `access_mask`.

    Sigma rules write `AccessMask: '0x10000'`, but the UDM field is a number (65536), and the backend writes only
    numbers on a number field (#100). The check keys on the field name's last dot-separated part after the field
    mappings, so `AccessMask`, `principal.process.access_mask` and `target.process.access_mask` are all converted.

    Only the whole mask is read: `0x` or `0X` followed by ASCII hex digits, leading zeros allowed. A number above the
    largest uint64 is an error. What else is read, left alone, merged and rejected is described on
    `_ConvertNamesToNumbersTransformation`. So `['0x10', 16]` gives one `= 16`.
    """

    def _applies_to(self, field: str) -> bool:
        return field.rsplit(".", 1)[-1] == _ACCESS_MASK_FIELD

    def _number_for_text(self, plain: str) -> int | None:
        if not _HEX_NUMBER.fullmatch(plain) or self._is_too_large(plain):
            return None
        return int(plain, 16)

    @staticmethod
    def _is_too_large(plain: str) -> bool:
        """Whether a hex number is above the largest access mask, found from its digits without making the number.

        The largest uint64 is all `f`, so every number with no more digits than it, leading zeros aside, fits. Python
        refuses to write an int of more than 4300 digits as text, so a huge one is never made.
        """
        return len(plain[2:].lstrip("0")) > len(f"{_MAX_ACCESS_MASK:x}")

    def _error_message(self, plain: str, field: str) -> str:
        if _HEX_NUMBER.fullmatch(plain) and self._is_too_large(plain):
            reason = f"it is larger than {_MAX_ACCESS_MASK}, the largest value the field can hold"
        else:
            reason = (
                "write a whole access mask as a number or in hexadecimal, such as 0x10000, without wildcards or the "
                "cased modifier"
            )
        return f"The value {_shown(plain)} can't be used on {field!r}: {reason}"


_DNS_RECORD_TYPE_FIELDS = ("network.dns.questions.type", "network.dns.answers.type")


@dataclass
class ConvertDnsRecordTypeTransformation(_ConvertTableNamesTransformation):
    """Turns DNS record type names into their numbers on `network.dns.questions.type` and `network.dns.answers.type`.

    Sigma rules write `record_type: TXT`, but the UDM field is a number (16), and the backend writes only numbers on a
    number field (#98, #236). Each value is looked up in `dns_record_types` (`mappings.py`, where its sources are). The
    check keys on the whole field name after the field mappings, so `record_type` and the UDM fields written directly
    are converted, and no other field named `type` is.

    What is looked up, left alone, merged and rejected is described on `_ConvertNamesToNumbersTransformation`. So
    `[TXT, 16]` gives one `= 16`.
    """

    def _applies_to(self, field: str) -> bool:
        return field in _DNS_RECORD_TYPE_FIELDS

    def _table(self) -> Mapping[str, int]:
        return dns_record_types

    def _error_message(self, plain: str, field: str) -> str:
        # The table is too long to list, unlike the integrity levels.
        return (
            f"The value {plain!r} can't be used on {field!r}: write a DNS record type name from IANA's registry (such "
            "as A, TXT or HTTPS) or its number, without wildcards or the cased modifier. ANY and ALL (every record "
            "type) are the number 255"
        )


@dataclass
class ConvertDnsClassTransformation(_ConvertTableNamesTransformation):
    """Turns DNS class names into their numbers on `network.dns.questions.class` and `network.dns.answers.class`, such
    as `IN` into 1 (#236). The names are those in `dns_classes` (`mappings.py`, where its source is).

    What is looked up, left alone, merged and rejected is described on `_ConvertNamesToNumbersTransformation`.
    """

    def _applies_to(self, field: str) -> bool:
        return field in ("network.dns.questions.class", "network.dns.answers.class")

    def _table(self) -> Mapping[str, int]:
        return dns_classes

    def _error_message(self, plain: str, field: str) -> str:
        return (
            f"The value {_shown(plain)} can't be used on {field!r}: write a DNS class name "
            f"({', '.join(dns_classes).upper()}) or its number, without wildcards or the cased modifier"
        )


@dataclass
class ConvertDnsResponseCodeTransformation(_ConvertTableNamesTransformation):
    """Turns the names of DNS response codes into their numbers on `network.dns.response_code`, such as `NXDOMAIN` into
    3 (#236). The names are those in `dns_response_codes` (`mappings.py`, where its source is).

    What is looked up, left alone, merged and rejected is described on `_ConvertNamesToNumbersTransformation`.
    """

    def _applies_to(self, field: str) -> bool:
        return field == "network.dns.response_code"

    def _table(self) -> Mapping[str, int]:
        return dns_response_codes

    def _error_message(self, plain: str, field: str) -> str:
        return (
            f"The value {_shown(plain)} can't be used on {field!r}: write the name of a DNS response code from IANA's "
            "registry (such as NOERROR, SERVFAIL or NXDOMAIN) or its number, without wildcards or the cased modifier"
        )
