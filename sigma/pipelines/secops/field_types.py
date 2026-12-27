"""Look up what kind of value a UDM field holds, using the UDM field schema.

The schema (``udm_field_schema.json``) gives every field a type, such as ``string``,
``uint64``, ``@enum:network.ip_protocol`` or ``@network`` (a message with fields of its own).
``udm_field_type`` walks a dotted field name through the schema and returns that type.
``is_repeated`` says, from the same walk, whether the name can stand for several values.
``is_valid_udm_field`` in ``validators.py`` uses it too, so field names are checked and typed
by the same walk. (``utils/compare_udm_schemas.py`` still walks the schema itself.)

A value in a map field is named with its key, such as ``additional.fields["key"]`` (#111).
``split_map_key`` is the only code that reads that form. Everything else asks it, or the walk,
which uses it.
"""

import logging
import re
import sys
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from .quoting import quoted_string

logger = logging.getLogger(__name__)

EVENT_VARIABLE_PREFIX = "$event1."
"""The event variable that the ``yara_l`` output pipeline puts in front of every field name."""

# A field name without a map key: dot-separated parts of ASCII letters, digits and underscores, each starting with a
# letter or underscore. [A-Za-z0-9_], not \w, which also matches letters and digits of other scripts.
_PLAIN_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")

# A backslash and the character it escapes in a map key as it is written.
_ESCAPED_CHAR = re.compile(r"\\(.)", re.DOTALL)

FIELD_NAME_RULE = (
    "field names may contain only ASCII letters, digits and underscores, in dot-separated parts that don't start with "
    'a digit, and one quoted key in brackets at the end for a map field, such as additional.fields["key"]'
)
"""What an error message says about the names ``is_field_name`` accepts."""

# The types on Google's UDM field list that YARA-L's map syntax works on: "YARA-L supports maps for the Struct and Label
# data types" (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions, "YARA-L map support"), as the schema
# writes them. Label has fields of its own there, so a schema may write it "@label" or "label", like any such type.
_LABEL_TYPE = "label"
_STRUCT_TYPE = "google.protobuf.struct"
# What a Struct field's name is followed by before the key: additional.fields["key"].
_STRUCT_ENTRIES = "fields"

FieldKind = Literal["string", "number", "enum", "bool", "message", "group", "other"]

# Schema types that hold a number. These are all the numeric types in the schema.
_NUMBER_TYPES = frozenset({"int32", "int64", "uint32", "uint64", "float", "double"})

_ENUM_PREFIX = "@enum:"

INTEGER_MAXIMUMS: dict[str, int] = {
    "int32": 2**31 - 1,
    "int64": 2**63 - 1,
    "uint32": 2**32 - 1,
    "uint64": 2**64 - 1,
}
"""The largest value each integer type in the schema can hold. The smallest the backend writes is 0 for all of them,
because Google's YARA-L expressions page documents only non-negative number literals
(https://docs.cloud.google.com/chronicle/docs/yara-l/expressions)."""

INTEGER_MINIMUMS: dict[str, int] = {
    "int32": -(2**31),
    "int64": -(2**63),
    "uint32": 0,
    "uint64": 0,
}
"""The smallest value each integer type in the schema can hold. A field can hold a negative value even though the
backend never writes a negative literal: what the backend writes doesn't limit what an event holds."""

FLOAT_MAXIMUMS: dict[str, Decimal] = {
    # The largest finite IEEE 754 single-precision number, (2 - 2**-23) * 2**127, built from integers so it
    # stays exact (Decimal arithmetic rounds to 28 digits).
    "float": Decimal((2**24 - 1) * 2**104),
    "double": Decimal(sys.float_info.max),
}
"""The largest finite value each floating-point type in the schema can hold, exactly."""


@dataclass(frozen=True)
class UDMFieldType:
    """What a UDM field holds.

    ``kind`` is one of:

    - ``"string"``: the schema type ``string``, and a map field with a key, such as
      ``additional.fields["key"]``.
    - ``"number"``: ``int32``, ``int64``, ``uint32``, ``uint64``, ``float`` or ``double``.
    - ``"enum"``: a field limited to a fixed list of names (``@enum:...``). ``enum_names`` holds them.
    - ``"bool"``: ``bool``.
    - ``"message"``: a group of fields. Either a field the schema lists inline, a ``@name`` type
      that has an entry in the schema's ``Subtypes`` table, or a top-level name such as
      ``principal`` or ``network``.
    - ``"group"``: a name from the schema's ``GroupedFields`` (such as ``ip`` or ``hash``), which
      stands for a list of full field paths.
    - ``"other"``: any other type: ``bytes``, timestamps, ``google.protobuf.struct``,
      ``google.type.latlng`` and ``google.type.interval``, and the types ``id``,
      ``id.namespace`` and ``entity_risk``, which the schema names but never describes.

    ``schema_type`` is the type text from the schema (``"string"``, ``"uint64"``,
    ``"@enum:network.ip_protocol"``, ``"@network"``). A top-level name, a field the schema lists
    inline and a grouped name have no type text, so they use ``"message"`` or ``"group"``. A map
    field with a key has ``"string"``, although the schema's type for the map is ``@label`` or
    ``google.protobuf.struct`` (``additional`` and ``extracted`` have no type text).

    ``enum_names`` holds the allowed names in the schema's order for an enum field, and is empty
    for every other kind.
    """

    kind: FieldKind
    schema_type: str
    enum_names: tuple[str, ...] = ()


def strip_event_variable(field_path: str) -> str:
    """Remove a leading ``$event1.`` (the YARA-L event variable) from a field name.

    Other names are returned as they are, so ``udm_field_type(strip_event_variable(name), schema)``
    works for names with and without the prefix.
    """
    return field_path.removeprefix(EVENT_VARIABLE_PREFIX)


def split_map_key(name: str) -> tuple[str, str] | None:
    """Split a name such as ``additional.fields["key"]`` into the part before the bracket and the key, or return
    ``None`` for any other name (#111).

    This reads only the form: it doesn't say whether the field is a map (``udm_field_type`` does). The part before the
    bracket must be a plain field name, without an event variable: use ``strip_event_variable`` first. The key is
    returned as the text it stands for, and must not be empty. It must be written exactly as ``quoted_string`` writes
    that text, because names go into the query as they are. So a double quote or a backslash that isn't escaped, an
    escape other than ``\\"`` and ``\\\\``, a line break and a lone surrogate all give ``None``, and no key can end its
    quotes early.
    """
    field, bracket, rest = name.partition("[")
    if not bracket or not rest.endswith("]") or _PLAIN_FIELD_NAME.fullmatch(field) is None:
        return None
    written = rest[:-1]
    key = _ESCAPED_CHAR.sub(r"\1", written[1:-1])
    if not key:
        return None
    try:
        if quoted_string(key) != written:
            return None
    except SigmaFeatureNotSupportedByBackendError:
        # A line break or a lone surrogate.
        return None
    return field, key


def is_field_name(name: str) -> bool:
    """Whether a name, without an event variable, is safe to write into a query: a plain field name, or one with a map
    key (``split_map_key``).

    This checks the text only, not whether the schema has the field or whether it is a map. Google's UDM search and
    YARA-L documentation describe no way to quote a field name, so nothing else may be written as one.
    """
    return _PLAIN_FIELD_NAME.fullmatch(name) is not None or split_map_key(name) is not None


def _kind_of(schema_type: str, subtypes: dict[str, Any]) -> FieldKind:
    if schema_type.startswith(_ENUM_PREFIX):
        return "enum"
    if schema_type == "string":
        return "string"
    if schema_type == "bool":
        return "bool"
    if schema_type in _NUMBER_TYPES:
        return "number"
    if schema_type.removeprefix("@") in subtypes:
        return "message"
    return "other"


def value_type(field_path: str, udm_schema: dict[str, Any]) -> UDMFieldType | None:
    """The type of the values a field name stands for, or ``None`` if the schema has no such field.

    For a grouped name (``ip``, ``hash``, ``process_id`` and the others in the schema's ``GroupedFields``),
    a SecOps search compares the value with each of the full fields the group lists, so the result is
    the type those member fields share, when every member has the same type. A group whose members have
    different types, or a member the schema doesn't describe, stays ``UDMFieldType("group", "group")``.
    Every other name gives what ``udm_field_type`` gives.
    """
    field_type = udm_field_type(field_path, udm_schema)
    if field_type is None or field_type.kind != "group":
        return field_type
    member_types = {udm_field_type(member, udm_schema) for member in udm_schema["GroupedFields"][field_path]}
    if len(member_types) == 1:
        (member_type,) = member_types
        if member_type is not None:
            return member_type
    return field_type


def value_kind(field_path: str, udm_schema: dict[str, Any]) -> FieldKind | None:
    """The kind of value a field name holds (see ``value_type``), or ``None`` if the schema has no such field.

    A grouped name gives its members' shared kind. In the bundled schema every grouped field's members
    are strings, so a grouped name gives ``"string"``.
    """
    field_type = value_type(field_path, udm_schema)
    return None if field_type is None else field_type.kind


def _top_level_key(name: str, udm_schema: dict[str, Any]) -> str | None:
    """The entry of ``TopLevelFields`` that holds the fields under the first part ``name``, or ``None``."""
    if name in udm_schema["Nouns"]:
        return "noun"
    if name != "noun" and name in udm_schema["TopLevelFields"]:
        return name
    return None


def top_level_fields_of(name: str, udm_schema: dict[str, Any]) -> dict[str, Any] | None:
    """Return the fields directly under the first part ``name`` of a field name, or ``None``.

    A noun (``principal``, ``target``, ``src`` and the other names in ``Nouns``) has
    the fields the schema keeps under its internal ``noun`` entry of ``TopLevelFields``. Any other event field
    (``metadata``, ``network`` ...) has its own entry. ``noun`` itself is the schema's name for the shared noun
    fields, not a field SecOps has, so it gives ``None``, as does any name the schema doesn't list.
    """
    key = _top_level_key(name, udm_schema)
    return None if key is None else udm_schema["TopLevelFields"][key]


def udm_field_type(field_path: str, udm_schema: dict[str, Any]) -> UDMFieldType | None:
    """Find the type of a UDM field, or return ``None`` if the schema has no such field.

    The name is walked through the schema one dotted part at a time. A part may name a field
    of a nested message, and a repeated field is written the same way as a single one.
    A field whose type has no fields of its own (a string, a number, an enum, a timestamp)
    ends the path, so any part after it makes the name unknown. A map field with a key, such as
    ``additional.fields["key"]``, is a string (see ``_takes_map_key``). The name must not carry the
    ``$event1.`` prefix: use ``strip_event_variable`` first.
    """
    walked = _walk(field_path, udm_schema)
    return None if walked is None else walked[0]


def is_repeated(field_path: str, udm_schema: dict[str, Any]) -> bool:
    """Whether a UDM field name can stand for several values in one event.

    True when the field itself, or any part of its name on the way to it, is repeated:
    ``intermediary.hostname`` is, because an event can have several ``intermediary`` entries, each
    with its own ``hostname``. The schema's ``RepeatedEventFields``, ``RepeatedTopLevelFields`` and
    ``RepeatedFields`` say which fields are, from the "Label" column of Google's UDM field list page.

    False for every other name, which includes:

    - a grouped name (``ip``, ``hash`` and the others in the schema's ``GroupedFields``). It is an
      alias and not a UDM field with a label of its own, and its members differ (``principal.ip`` is
      repeated, ``principal.hostname`` isn't), so ask about each member;
    - a map field with a key, such as ``security_result.detection_fields["key"]``, although an event can
      have several ``security_result`` entries: "the map access will deterministic return the first value", and
      ``any`` and ``all`` can't be combined with a map
      (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions, "YARA-L map support");
    - a name the schema doesn't have, such as one that still carries the ``$event1.`` prefix: use
      ``strip_event_variable`` first;
    - every name, in a schema that records no repeated fields (one from an older generator).
    """
    walked = _walk(field_path, udm_schema)
    return walked is not None and walked[1]


def _walk(field_path: str, udm_schema: dict[str, Any]) -> tuple[UDMFieldType, bool] | None:
    """The field's type and whether any part of its name is repeated; ``None`` if the schema has no such field.

    The one walk behind ``udm_field_type`` and ``is_repeated``.
    """
    entry = split_map_key(field_path)
    if entry is not None:
        # "Map syntax can only return a string value" (Google's expressions page, "Other types of values").
        return (UDMFieldType("string", "string"), False) if _takes_map_key(entry[0], udm_schema) else None

    parts = field_path.split(".")
    subtypes = udm_schema["Subtypes"]

    if len(parts) == 1 and parts[0] in udm_schema["GroupedFields"]:
        return UDMFieldType("group", "group"), False

    key = _top_level_key(parts[0], udm_schema)
    if key is None:
        return None
    current_level = udm_schema["TopLevelFields"][key]
    # The repeated fields of the current level. An older schema has none of these lists.
    repeated_here = udm_schema.get("RepeatedTopLevelFields", {}).get(key, ())
    repeated = parts[0] in udm_schema.get("RepeatedEventFields", ())

    result = UDMFieldType("message", "message")
    for part in parts[1:]:
        if current_level is None or part not in current_level:
            return None
        field_type = current_level[part]
        repeated = repeated or part in repeated_here
        repeated_here = ()
        if isinstance(field_type, dict):
            # Fields listed inline in the schema.
            current_level = field_type
            result = UDMFieldType("message", "message")
        elif isinstance(field_type, str):
            kind = _kind_of(field_type, subtypes)
            if kind == "enum":
                current_level = None
                names = tuple(udm_schema["Enums"].get(field_type.removeprefix(_ENUM_PREFIX), ()))
                result = UDMFieldType("enum", field_type, names)
            else:
                # A message type, written "@name" or "name", has its fields in "Subtypes".
                # Primitive types such as "string" have no entry there.
                current_level = subtypes.get(field_type.removeprefix("@"))
                repeated_here = udm_schema.get("RepeatedFields", {}).get(field_type.removeprefix("@"), ())
                result = UDMFieldType(kind, field_type)
        else:
            return None
    return result, repeated


def _takes_map_key(field: str, udm_schema: dict[str, Any]) -> bool:
    """Whether a key in brackets may follow this name, the part of a field name before the bracket.

    True for a field of the type Label (``target.labels``), and for ``fields`` after a field of the type Struct
    (``additional.fields``, ``target.url_metadata.html_meta.fields``). Google's page shows both forms. The schema has no
    type for an event field itself, only the fields of its type. ``additional`` and ``extracted`` are Structs, whose
    fields Google's list doesn't give, so an event field with no fields of its own counts as one.
    """
    field_type = udm_field_type(field, udm_schema)
    if field_type is not None and field_type.schema_type.removeprefix("@") == _LABEL_TYPE:
        return True
    struct, _, last = field.rpartition(".")
    if last != _STRUCT_ENTRIES:
        return False
    if "." not in struct:
        return top_level_fields_of(struct, udm_schema) == {}
    struct_type = udm_field_type(struct, udm_schema)
    return struct_type is not None and struct_type.schema_type == _STRUCT_TYPE
