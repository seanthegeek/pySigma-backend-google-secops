"""Look up what kind of value a UDM field holds, using the UDM field schema.

The schema (``udm_field_schema.json``) gives every field a type, such as ``string``,
``uint64``, ``@enum:network.ip_protocol`` or ``@network`` (a message with fields of its own).
``udm_field_type`` walks a dotted field name through the schema and returns that type.
``is_valid_udm_field`` in ``validators.py`` uses it too, so field names are checked and typed
by the same walk. (``is_valid_udm_field_value`` in ``validators.py`` and
``utils/compare_udm_schemas.py`` still walk the schema themselves.)

``yara_l_field_name`` gives the name a YARA-L rule uses for a field (``grouped.hash`` for the grouped name ``hash``,
#145), and ``strip_event_variable`` turns a YARA-L name back into the UDM field name.
"""

import logging
import sys
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from sigma.exceptions import SigmaTransformationError

logger = logging.getLogger(__name__)

EVENT_VARIABLE_PREFIX = "$event1."
"""The event variable that the ``yara_l`` output pipeline puts in front of every field name."""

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


GROUPED_FIELD_PREFIX = "grouped."
"""The part a YARA-L rule writes before a grouped field's name, as in ``$event1.grouped.hash`` (#145)."""


def yara_l_field_name(field_path: str, udm_schema: dict[str, Any]) -> str:
    """The name a YARA-L rule uses for a UDM field, without the ``$event1.`` in front (#145).

    A grouped name (a key of the schema's ``GroupedFields``, such as ``hash`` or ``ip``) is a UDM search
    shortcut: SecOps searches all of the group's member fields for the value. SecOps rejects ``$event1.hostname``
    in a rule and lists eight of the grouped names, all but ``namespace``, as fields of ``grouped`` (#55), so each
    of those eight is written as ``grouped.<name>``. Every other name is returned as it is.

    Two sets of names are used. A name is grouped when it is a key of ``GroupedFields``. It can be written in a
    YARA-L rule only when it is also a key of ``TopLevelFields["grouped"]``, the fields Google's UDM field list
    gives under ``grouped``. A grouped name missing from that second set (``namespace``) raises
    ``SigmaTransformationError`` naming its member fields, whether the rule wrote ``namespace`` or
    ``grouped.namespace`` (``$event1.grouped.namespace`` doesn't compile, #55). The message names the bare grouped
    name in both cases. With the ``secops_udm`` pipeline, a detection field ``grouped.namespace`` is rejected
    earlier by the UDM field check (``InvalidUDMFieldError``), so for that spelling this error is seen in
    ``rule.fields``, in a field reference, or without that pipeline.

    ``strip_event_variable`` undoes this, together with the ``$event1.`` prefix.
    """
    name = field_path.removeprefix(GROUPED_FIELD_PREFIX)
    if name not in udm_schema["GroupedFields"]:
        return field_path
    if name not in udm_schema["TopLevelFields"]["grouped"]:
        members = ", ".join(udm_schema["GroupedFields"][name])
        raise SigmaTransformationError(
            f"The grouped field {name!r} can't be used in a YARA-L rule: SecOps rules have no field "
            f"{GROUPED_FIELD_PREFIX}{name}. Use one of its member fields instead: {members}"
        )
    return f"{GROUPED_FIELD_PREFIX}{name}"


def strip_event_variable(field_path: str, udm_schema: dict[str, Any]) -> str:
    """Remove a leading ``$event1.`` (the YARA-L event variable) from a field name, giving the UDM field name.

    This undoes the ``yara_l`` output pipeline's renaming, so the backend's typed writers, its error messages and
    the ``outcome:`` lines see the same name for a grouped alias in both output formats. After ``$event1.`` is
    removed, a remaining ``grouped.<name>``, where ``<name>`` is a key of the schema's ``GroupedFields``, becomes
    ``<name>``, the name ``yara_l_field_name`` started from. The set used is ``GroupedFields``, not
    ``TopLevelFields["grouped"]``, so ``namespace`` is included, and error messages name the bare alias even when a
    rule wrote ``grouped.<name>`` (intended, #145). A rule that writes ``grouped.hash`` itself is written
    ``$event1.grouped.hash`` and gets the same field type and no ``outcome:`` line, but the pipeline's step that
    removes an ``MD5|`` prefix runs only on the field named ``hash`` (#148).

    Other names are returned as they are, so ``udm_field_type(strip_event_variable(name, schema), schema)``
    works for names with and without the prefix. A name without ``$event1.`` is never changed: in the ``default``
    format ``grouped.hash`` stays ``grouped.hash``.
    """
    name = field_path.removeprefix(EVENT_VARIABLE_PREFIX)
    if name == field_path:
        return name
    grouped_name = name.removeprefix(GROUPED_FIELD_PREFIX)
    if grouped_name != name and grouped_name in udm_schema["GroupedFields"]:
        return grouped_name
    return name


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


def top_level_fields_of(name: str, udm_schema: dict[str, Any]) -> dict[str, Any] | None:
    """Return the fields directly under the first part ``name`` of a field name, or ``None``.

    A noun (``principal``, ``target``, ``src`` and the other names in ``Nouns``) has
    the fields the schema keeps under its internal ``noun`` entry of ``TopLevelFields``. Any other event field
    (``metadata``, ``network`` ...) has its own entry. ``noun`` itself is the schema's name for the shared noun
    fields, not a field SecOps has, so it and anything else the schema doesn't list gives ``None``.
    """
    if name in udm_schema["Nouns"]:
        return udm_schema["TopLevelFields"]["noun"]
    if name != "noun" and name in udm_schema["TopLevelFields"]:
        return udm_schema["TopLevelFields"][name]
    return None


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

    current_level = top_level_fields_of(parts[0], udm_schema)
    if current_level is None:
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
