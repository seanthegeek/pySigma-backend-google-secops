"""Look up what kind of value a UDM field holds, using the UDM field schema.

The schema (``udm_field_schema.json``) gives every field a type, such as ``string``,
``uint64``, ``@enum:network.ip_protocol`` or ``@network`` (a message with fields of its own).
``udm_field_type`` walks a dotted field name through the schema and returns that type.
``is_valid_udm_field`` in ``validators.py`` uses it too, so field names are checked and typed
by the same walk. (``is_valid_udm_field_value`` in ``validators.py`` and
``utils/compare_udm_schemas.py`` still walk the schema themselves.)
"""

import logging
from dataclasses import dataclass
from typing import Any, Literal

logger = logging.getLogger(__name__)

EVENT_VARIABLE_PREFIX = "$event1."
"""The event variable that the ``yara_l`` output pipeline puts in front of every field name."""

FieldKind = Literal["string", "number", "enum", "bool", "message", "group", "other"]

# Schema types that hold a number. These are all the numeric types in the schema.
_NUMBER_TYPES = frozenset({"int32", "int64", "uint32", "uint64", "float", "double"})

_ENUM_PREFIX = "@enum:"


@dataclass(frozen=True)
class UDMFieldType:
    """What a UDM field holds.

    ``kind`` is one of:

    - ``"string"``: the schema type ``string``.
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
    inline and a grouped name have no type text, so they use ``"message"`` or ``"group"``.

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


def udm_field_type(field_path: str, udm_schema: dict[str, Any]) -> UDMFieldType | None:
    """Find the type of a UDM field, or return ``None`` if the schema has no such field.

    The name is walked through the schema one dotted part at a time. A part may name a field
    of a nested message, and a repeated field is written the same way as a single one.
    A field whose type has no fields of its own (a string, a number, an enum, a timestamp)
    ends the path, so any part after it makes the name unknown. The name must not carry the
    ``$event1.`` prefix: use ``strip_event_variable`` first.
    """
    parts = field_path.split(".")
    subtypes = udm_schema["Subtypes"]

    if len(parts) == 1 and parts[0] in udm_schema["GroupedFields"]:
        return UDMFieldType("group", "group")

    if parts[0] in udm_schema["Nouns"]:
        current_level = udm_schema["TopLevelFields"]["noun"]
    elif parts[0] in udm_schema["TopLevelFields"]:
        current_level = udm_schema["TopLevelFields"][parts[0]]
    else:
        return None

    result = UDMFieldType("message", "message")
    for part in parts[1:]:
        if current_level is None or part not in current_level:
            return None
        field_type = current_level[part]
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
                result = UDMFieldType(kind, field_type)
        else:
            return None
    return result
