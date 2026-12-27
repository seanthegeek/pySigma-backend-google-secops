"""Compare two UDM field schemas by the field names and values each one accepts.

Use it to review a regenerated ``udm_field_schema.json`` before committing it::

    uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/get_field_schema_from_docs.py --output /tmp/new.json
    uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/compare_udm_schemas.py \\
        sigma/pipelines/secops/udm_field_schema.json /tmp/new.json

The two files can differ in ways that don't matter, such as ``"@label"`` against ``"label"``
for the same type. This script compares what matters to the pipeline instead:

- **Field names.** It walks both schemas side by side, the way
  ``sigma/pipelines/secops/validators.py`` does, and lists the shortest field name that one
  schema accepts and the other doesn't, for every place where they part. A field name with
  further parts below it counts once, at the point where the two schemas part, and a type
  used in many places is reported under the first name that reaches it: the fields of the
  Noun type, for example, under the first noun in alphabetical order (``about``). The script
  checks every name it lists with ``is_valid_udm_field`` against both schemas. For each name both
  schemas have, it also asks the validator whether a map key can follow it (``name["key"]`` or
  ``name.fields["key"]``, with ``key`` standing for any key), and lists a form only one accepts.
- **Field types.** A field both schemas accept whose type differs, for example a ``string``
  that became an enumerated type. Such a change can change the generated queries: the backend
  writes a condition on a field whose type is an enumerated type as comparisons with that
  type's values, without ``nocase`` and never as a regular expression
  (``SecOpsBackend._enum_condition`` in ``sigma/backends/secops/secops.py``), so a field that
  becomes or stops being an enumerated type is written differently.
- **Enumerated types.** Names added or removed, and values added or removed in each. These can
  change the generated queries too: a rule's value on an enum field is matched against its
  type's values, and a value that matches none is rejected.
- **First values.** Each enumerated type in both schemas whose first value differs. The backend
  writes null, an empty string and ``exists`` on an enum field with the type's first value,
  which ``utils/get_field_schema_from_docs.py`` requires to be the one numbered 0, so a change
  here changes those queries. Other changes in the order of values aren't reported.
- **Repeated fields** (fields that can hold several values). A field both schemas accept that only
  one of them marks repeated, under ``changed_repeated`` as ``now_repeated`` or
  ``no_longer_repeated``. Only the marked field is listed, not the names below it, which can hold
  several values because of it; as with field types, a type used in many places is reported under
  the first name that reaches it. A field only one schema has is listed as added or removed, not
  here. ``records_repeated`` says which of the two schemas records repeated fields at all. One from
  an older generator doesn't, and counts as marking none, which is how
  ``sigma.pipelines.secops.field_types.is_repeated`` reads it, so comparing it with a newer schema
  lists every repeated field. Such a change can change the generated queries.
- **Enumerated type names that are also field names.** Many enumerated types are named like a
  field (``network.ip_protocol``), and this lists the type names that are also valid field
  names. The backend decides which fields are enum fields from each field's type, not from
  these names, so a change here doesn't change the generated queries by itself.
- **Grouped fields:** aliases added or removed, and the fields added to or removed from each
  alias both schemas have. The validator checks only alias names, so the fields covered don't
  change which names are accepted.
- The counts of top-level fields, types and event types.

It prints the report to standard output as JSON, and exits with 1 when the new schema
rejects anything the old one accepted (a removed field name, enumerated type or value),
and 0 otherwise. Removals aren't necessarily wrong, but each one needs a reason. A change in
which fields are repeated rejects nothing, so it doesn't change the exit status: read
``changed_repeated``.
"""

import argparse
import json
import logging
import pathlib
import sys
from collections import deque
from typing import Any, TypedDict

if __name__ == "__main__" and not __package__:
    # Run as a file: make the repository root importable, as it is under python -m and in the tests.
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from sigma.pipelines.secops.field_types import top_level_fields_of  # noqa: E402 - after the path setup
from sigma.pipelines.secops.validators import is_valid_udm_field  # noqa: E402 - after the path setup

logger = logging.getLogger(__name__)

EVENT_TYPE_ENUM = "metadata.event_type"

# A level of the schema: the fields one can write after a name, as {field: type}. None for a
# field that has no fields of its own (a string, a number, an enumerated type).
Level = dict[str, Any] | None


class ComparisonError(RuntimeError):
    """The side-by-side walk and the validator disagree about a field name: a bug in this script."""


class TypeChange(TypedDict):
    field: str
    old: str
    new: str


class FirstValueChange(TypedDict):
    enum: str
    old: str
    new: str


class EnumChange(TypedDict):
    removed: list[str]
    added: list[str]


class Counts(TypedDict):
    top_level_fields: int
    subtypes: int
    enums: int
    event_types: int


class RepeatedChange(TypedDict):
    now_repeated: list[str]
    no_longer_repeated: list[str]


class RepeatedRecords(TypedDict):
    old: bool
    new: bool


class GroupedChange(TypedDict):
    removed: list[str]
    added: list[str]
    changed: dict[str, EnumChange]


class SchemaComparison(TypedDict):
    counts: dict[str, Counts]
    removed_fields: list[str]
    added_fields: list[str]
    changed_field_types: list[TypeChange]
    removed_enums: list[str]
    added_enums: list[str]
    changed_enums: dict[str, EnumChange]
    changed_first_values: list[FirstValueChange]
    enum_field_names: EnumChange
    grouped_fields: GroupedChange
    records_repeated: RepeatedRecords
    changed_repeated: RepeatedChange


def _first_parts(schema: dict[str, Any]) -> set[str]:
    """Every name the validator accepts as the first part of a field name, or as a whole name."""
    top_level = {name for name in schema["TopLevelFields"] if top_level_fields_of(name, schema) is not None}
    return set(schema["GroupedFields"]) | set(schema["Nouns"]) | top_level


def _first_level(schema: dict[str, Any], name: str) -> Level:
    """The level that follows a field name's first part ``name``, as the validator decides.

    None for a name accepted only on its own, such as a grouped-field alias.
    """
    return top_level_fields_of(name, schema)


def _next_level(schema: dict[str, Any], field_type: Any) -> Level:
    """The level below a field of type ``field_type`` (as the validator decides)."""
    if isinstance(field_type, dict):
        return field_type
    if isinstance(field_type, str) and not field_type.startswith("@enum:"):
        return schema["Subtypes"].get(field_type.removeprefix("@"))
    return None


def _repeated_by_level(schema: dict[str, Any]) -> dict[int, frozenset[str]]:
    """The repeated fields of each level of the schema that has any, keyed by the level's ``id``."""
    tables = (("TopLevelFields", "RepeatedTopLevelFields"), ("Subtypes", "RepeatedFields"))
    return {
        id(schema[levels][name]): frozenset(fields)
        for levels, repeated in tables
        for name, fields in schema.get(repeated, {}).items()
        if name in schema[levels]
    }


def _type_meaning(schema: dict[str, Any], field_type: Any) -> str:
    """What a field's type means, so that equal meanings written differently compare equal."""
    if isinstance(field_type, dict):
        return "fields"
    name = str(field_type).removeprefix("@enum:").removeprefix("@")
    if name in schema["Enums"]:
        return f"enum {name}"
    if schema["Subtypes"].get(name):
        return f"type {name}"
    return name


def _diff_names(old: list[str], new: list[str]) -> EnumChange:
    return {"removed": sorted(set(old) - set(new)), "added": sorted(set(new) - set(old))}


def _grouped_changes(old: dict[str, list[str]], new: dict[str, list[str]]) -> GroupedChange:
    aliases = _diff_names(list(old), list(new))
    changed: dict[str, EnumChange] = {}
    for alias in sorted(set(old) & set(new)):
        change = _diff_names(old[alias], new[alias])
        if change["removed"] or change["added"]:
            changed[alias] = change
    return {"removed": aliases["removed"], "added": aliases["added"], "changed": changed}


def _counts(schema: dict[str, Any]) -> Counts:
    return {
        "top_level_fields": len(schema["TopLevelFields"]),
        "subtypes": len(schema["Subtypes"]),
        "enums": len(schema["Enums"]),
        "event_types": len(schema["Enums"].get(EVENT_TYPE_ENUM, [])),
    }


def compare_schemas(old: dict[str, Any], new: dict[str, Any]) -> SchemaComparison:
    """Compare two schemas; see the module docstring."""
    removed: list[str] = []
    added: list[str] = []
    changed_types: list[TypeChange] = []
    repeated: RepeatedChange = {"now_repeated": [], "no_longer_repeated": []}
    old_repeated = _repeated_by_level(old)
    new_repeated = _repeated_by_level(new)

    def note_repeated(path: str, was: bool, is_now: bool) -> None:
        if was != is_now:
            repeated["now_repeated" if is_now else "no_longer_repeated"].append(path)

    def note_map_keys(path: str) -> None:
        for name in (f'{path}["key"]', f'{path}.fields["key"]'):
            was, is_now = is_valid_udm_field(name, old), is_valid_udm_field(name, new)
            if was != is_now:
                (added if is_now else removed).append(name)

    # Single-part names: grouped fields (accepted on their own), nouns and top-level fields.
    queue: deque[tuple[str, Level, Level]] = deque()
    for name in sorted(_first_parts(old)):
        if not is_valid_udm_field(name, new):
            removed.append(name)
    for name in sorted(_first_parts(new)):
        if not is_valid_udm_field(name, old):
            added.append(name)
    # Walk on from every first part both schemas accept, even when one accepts it only as a
    # grouped-field alias: then the names below it are accepted by one schema only. A first
    # part only one schema accepts is reported above and not walked. Nouns go first, so that
    # a difference in the Noun type is reported under a noun such as "about" rather than under
    # the "noun" entry of TopLevelFields (which the validator doesn't accept as a field name).
    shared = _first_parts(old) & _first_parts(new)
    nouns = sorted(set(old["Nouns"]) & set(new["Nouns"]))
    for name in shared:
        note_repeated(name, name in old.get("RepeatedEventFields", ()), name in new.get("RepeatedEventFields", ()))
        note_map_keys(name)
    for name in nouns + sorted(shared - set(nouns)):
        queue.append((name, _first_level(old, name), _first_level(new, name)))

    # Walk both schemas side by side, breadth first, so each name listed is the shortest.
    # A pair of levels is visited once: the types repeat (a process has a parent process).
    seen: set[tuple[int, int]] = set()
    while queue:
        path, old_level, new_level = queue.popleft()
        key = (id(old_level), id(new_level))
        if key in seen:
            continue
        seen.add(key)
        old_fields = old_level or {}
        new_fields = new_level or {}
        removed.extend(f"{path}.{field}" for field in old_fields if field not in new_fields)
        added.extend(f"{path}.{field}" for field in new_fields if field not in old_fields)
        for field in old_fields:
            if field not in new_fields:
                continue
            note_map_keys(f"{path}.{field}")
            old_meaning = _type_meaning(old, old_fields[field])
            new_meaning = _type_meaning(new, new_fields[field])
            note_repeated(
                f"{path}.{field}",
                field in old_repeated.get(id(old_level), ()),
                field in new_repeated.get(id(new_level), ()),
            )
            if old_meaning != new_meaning:
                changed_types.append({"field": f"{path}.{field}", "old": old_meaning, "new": new_meaning})
            queue.append((f"{path}.{field}", _next_level(old, old_fields[field]), _next_level(new, new_fields[field])))

    for name in removed:
        if not is_valid_udm_field(name, old) or is_valid_udm_field(name, new):
            raise ComparisonError(f"The comparison disagrees with the validator about {name!r}")
    for name in added:
        if is_valid_udm_field(name, old) or not is_valid_udm_field(name, new):
            raise ComparisonError(f"The comparison disagrees with the validator about {name!r}")

    changed_enums: dict[str, EnumChange] = {}
    for name in sorted(set(old["Enums"]) & set(new["Enums"])):
        change = _diff_names(old["Enums"][name], new["Enums"][name])
        if change["removed"] or change["added"]:
            changed_enums[name] = change
    changed_first_values: list[FirstValueChange] = [
        {"enum": name, "old": old["Enums"][name][0], "new": new["Enums"][name][0]}
        for name in sorted(set(old["Enums"]) & set(new["Enums"]))
        if old["Enums"][name] and new["Enums"][name] and old["Enums"][name][0] != new["Enums"][name][0]
    ]

    def enum_field_names(schema: dict[str, Any]) -> list[str]:
        return sorted(name for name in schema["Enums"] if is_valid_udm_field(name, schema))

    return {
        "counts": {"old": _counts(old), "new": _counts(new)},
        # A set: a field named "fields" gives the same map-key name as the field above it.
        "removed_fields": sorted(set(removed)),
        "added_fields": sorted(set(added)),
        "changed_field_types": sorted(changed_types, key=lambda change: change["field"]),
        "removed_enums": sorted(set(old["Enums"]) - set(new["Enums"])),
        "added_enums": sorted(set(new["Enums"]) - set(old["Enums"])),
        "changed_enums": changed_enums,
        "changed_first_values": changed_first_values,
        "enum_field_names": _diff_names(enum_field_names(old), enum_field_names(new)),
        "grouped_fields": _grouped_changes(old["GroupedFields"], new["GroupedFields"]),
        "records_repeated": {"old": "RepeatedEventFields" in old, "new": "RepeatedEventFields" in new},
        "changed_repeated": {
            "now_repeated": sorted(repeated["now_repeated"]),
            "no_longer_repeated": sorted(repeated["no_longer_repeated"]),
        },
    }


def has_removals(comparison: SchemaComparison) -> bool:
    """Whether the new schema rejects any field name, enumerated type or value the old one accepted."""
    return bool(
        comparison["removed_fields"]
        or comparison["removed_enums"]
        or any(change["removed"] for change in comparison["changed_enums"].values())
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("old", type=pathlib.Path, help="the schema in use, such as the bundled one")
    parser.add_argument("new", type=pathlib.Path, help="the schema to review")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        old = json.loads(args.old.read_text(encoding="utf-8"))
        new = json.loads(args.new.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        logger.error("Could not read a schema: %s", error)
        return 2
    comparison = compare_schemas(old, new)
    print(json.dumps(comparison, indent=2))
    if has_removals(comparison):
        logger.warning("The new schema rejects names or values the old one accepts; give a reason for each.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
