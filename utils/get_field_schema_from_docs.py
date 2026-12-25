"""Build ``udm_field_schema.json`` from Google's UDM field list page.

The page (https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) documents
every field of a UDM (Unified Data Model) event in tables, one table per type. This script
reads the tables with ``utils/docs_tables.py`` and writes the schema that the pipeline
uses to check field names (``sigma/pipelines/secops/validators.py``)::

    uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/get_field_schema_from_docs.py

By default it downloads the page and overwrites the bundled schema. ``--html FILE`` reads
a saved copy of the page instead, and ``--output FILE`` writes somewhere else. Review the
result with ``utils/compare_udm_schemas.py`` before committing it: any change to the schema
changes which field names rules may use.

The schema has these parts:

- ``Nouns``: the event fields whose type is ``Noun`` (``principal``, ``target`` and so on).
  The validator looks up all of them in ``TopLevelFields["noun"]``.
- ``Enums``: each enumerated type, by name, with its list of allowed values in the page's order.
  The first value is the one the page's "Enum Number" column numbers 0. The backend relies on
  this: it treats an enum field's first value as the value of an unset field and writes it where a
  rule asks for one (``SecOpsBackend._enum_condition``). So the script stops with
  ``SchemaPageError`` when the first row of an enumerated type isn't numbered 0, or when any of its
  numbers can't be read.
- ``Subtypes``: each message type (a type that has fields of its own), by name, with its fields.
- ``TopLevelFields``: each field of a UDM event (``metadata``, ``principal`` ...) with the
  fields of its type, plus each type from the page's "Event top level types" section
  (``noun``, ``metadata`` ...).
- ``GroupedFields``: the grouped-field aliases, such as ``hostname``, with the fields each
  one covers. The field list page names the aliases but not the fields they cover, so these
  are written in this script by hand (see ``add_grouped_fields``).
- ``RepeatedEventFields``, ``RepeatedTopLevelFields`` and ``RepeatedFields``: the fields that can
  hold several values, which the page marks ``repeated`` in a field table's "Label" column.
  ``RepeatedEventFields`` lists the fields of a UDM event that are repeated themselves (``about``).
  ``RepeatedTopLevelFields`` and ``RepeatedFields`` are laid out like ``TopLevelFields`` and
  ``Subtypes``: by the same names, the repeated fields among those listed there, leaving out every
  name with none. Because ``TopLevelFields`` holds copies of types under other names (``principal``'s
  fields are under ``noun``, and ``grouped`` has those of ``GroupedFields``), it has its own list, so
  that reading it never means guessing an event field's type from its name. A field's label says
  nothing about the fields below it: ``about.hostname`` can hold several values because ``about`` can.
  The script stops with ``SchemaPageError`` when a field table has no "Label" column, or a label is
  anything but empty, ``optional`` or ``repeated``.

Three enumerated values, in two types, that the page has renamed are kept under their old
names as well, so that no value accepted before stops being accepted (see ``KEPT_ENUM_VALUES``).

A type name such as ``SecurityResult.ProductSeverity`` becomes ``security_result.product_severity``.
A field's type is written as ``"@<message type>"`` for a type listed in ``Subtypes``, as
``"@enum:<enumerated type>"`` for a type listed in ``Enums``, and otherwise as the plain type
name in lower case, such as ``"string"`` or ``"google.protobuf.timestamp"``.
"""

import argparse
import json
import logging
import pathlib
import re
import sys
from typing import NamedTuple, TypedDict

import requests

if __name__ == "__main__" and not __package__:
    # Run as a file (python utils/get_field_schema_from_docs.py): make the repository root
    # importable, as it is when run with python -m or imported by the tests.
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

# The imports below come after the path setup above.
from utils.docs_tables import Cell, Section, Table, find_section, read_sections, sections_under  # noqa: E402

logger = logging.getLogger(__name__)

PAGE_URL = "https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list"
DEFAULT_OUTPUT = pathlib.Path(__file__).resolve().parent.parent / "sigma/pipelines/secops/udm_field_schema.json"

# Headings on the page (h2) whose sections this script reads.
EVENT_MODEL = "UDM Event data model"
TOP_LEVEL_TYPES = "Event top level types"
SUBTYPES = "Event subtypes"
# Not on the page as archived in October 2024; read when present.
DATA_ACCESS_FIELDS = "Data access fields"
ENUMERATED_TYPES = "Event enumerated types"
MESSAGE_TYPE_SECTIONS = (TOP_LEVEL_TYPES, SUBTYPES, DATA_ACCESS_FIELDS)

# The values a field table's "Label" column may hold (page as of 2026-12-24). Any other one might
# say something the schema has to record, so it stops the script.
FIELD_LABELS = frozenset({"", "optional", "repeated"})
REPEATED_LABEL = "repeated"

NOUN_TYPE = "noun"
EVENT_TYPE_ENUM = "metadata.event_type"

# Some underscores on Google's page have turned into emphasis tags, probably because the page
# is converted from Markdown, where an underscore can start emphasis: the Registry type's
# field registry_key appears as "registry<em>key" (page as of 2026-12-01). Names on this page
# are written with underscores, never with emphasis, so read each emphasis tag in a cell as
# an underscore. A description may get a stray underscore in place of an asterisk; the
# schema doesn't use descriptions.
TAG_TEXT = {"br": " ", "em": "_"}

# The page writes some type names with a note after them, for example
# "Metadata.EventType (Enumerated list)". The note isn't part of the name.
_TYPE_NOTE = re.compile(r"\s*\([^()]*\)\s*$")


class SchemaPageError(RuntimeError):
    """The page doesn't have the sections or tables the schema is built from."""


class UdmSchema(TypedDict):
    """The structure of ``udm_field_schema.json``; see the module docstring."""

    Nouns: list[str]
    Enums: dict[str, list[str]]
    Subtypes: dict[str, dict[str, str]]
    TopLevelFields: dict[str, dict[str, str]]
    GroupedFields: dict[str, list[str]]
    RepeatedEventFields: list[str]
    RepeatedTopLevelFields: dict[str, list[str]]
    RepeatedFields: dict[str, list[str]]


class FieldRow(NamedTuple):
    """One row of a field table: the field, the name of its type, and whether its label is ``repeated``."""

    name: str
    type: str
    repeated: bool


# Values the schema keeps in addition to the page's own, by enumerated type. The page now spells
# these values differently than when the schema was first generated: asset.deployment_status
# lists DECOMISSIONED and PENDING_DECOMISSION, and noun.platform lists GCP where the October
# 2024 page had "Google Cloud". Which spelling SecOps stores is unverified (issue #55), so the
# maintainer decided in PR #67 to accept both.
KEPT_ENUM_VALUES: dict[str, tuple[str, ...]] = {
    "asset.deployment_status": ("PENDING_DECOMMISSION", "DECOMMISSIONED"),
    "noun.platform": ("Google Cloud",),
}


def add_grouped_fields() -> dict[str, list[str]]:
    """The grouped-field aliases and the UDM fields each one covers.

    Source: "Types of grouped UDM fields" in Google's search syntax reference
    (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference#search-grouped-fields),
    which matches the table in the UDM search page's "Use grouped fields in the Aggregations
    panel of the Results tab" section (both pages as of 2026-12-01). Both list the same nine aliases as here,
    including ``namespace``. The field list page's ``GroupedFields`` type lists only eight
    names, without ``namespace``, and doesn't say which fields each covers, so this list
    keeps ``namespace``. ``target.process.file.sha256`` under ``hash`` was added from those
    pages in PR #67.
    """
    return {
        "domain": [
            "about.administrative_domain",
            "about.asset.network_domain",
            "network.dns.questions.name",
            "network.dns_domain",
            "principal.administrative_domain",
            "principal.asset.network_domain",
            "target.administrative_domain",
            "target.asset.hostname",
            "target.asset.network_domain",
            "target.hostname",
        ],
        "email": [
            "intermediary.user.email_addresses",
            "network.email.from",
            "network.email.to",
            "principal.user.email_addresses",
            "security_result.about.user.email_addresses",
            "target.user.email_addresses",
        ],
        "file_path": [
            "principal.file.full_path",
            "principal.process.file.full_path",
            "principal.process.parent_process.file.full_path",
            "target.file.full_path",
            "target.process.file.full_path",
            "target.process.parent_process.file.full_path",
        ],
        "hash": [
            "about.file.md5",
            "about.file.sha1",
            "about.file.sha256",
            "principal.process.file.md5",
            "principal.process.file.sha1",
            "principal.process.file.sha256",
            "security_result.about.file.sha256",
            "target.file.md5",
            "target.file.sha1",
            "target.file.sha256",
            "target.process.file.md5",
            "target.process.file.sha1",
            "target.process.file.sha256",
        ],
        "hostname": [
            "intermediary.hostname",
            "observer.hostname",
            "principal.asset.hostname",
            "principal.hostname",
            "src.asset.hostname",
            "src.hostname",
            "target.asset.hostname",
            "target.hostname",
        ],
        "ip": [
            "intermediary.ip",
            "observer.ip",
            "principal.artifact.ip",
            "principal.asset.ip",
            "principal.ip",
            "src.artifact.ip",
            "src.asset.ip",
            "src.ip",
            "target.artifact.ip",
            "target.asset.ip",
            "target.ip",
        ],
        "namespace": [
            "principal.namespace",
            "src.namespace",
            "target.namespace",
        ],
        "process_id": [
            "principal.process.parent_process.pid",
            "principal.process.parent_process.product_specific_process_id",
            "principal.process.pid",
            "principal.process.product_specific_process_id",
            "target.process.parent_process.pid",
            "target.process.parent_process.product_specific_process_id",
            "target.process.pid",
            "target.process.product_specific_process_id",
        ],
        "user": [
            "about.user.userid",
            "observer.user.userid",
            "principal.user.user_display_name",
            "principal.user.userid",
            "principal.user.windows_sid",
            "src.user.userid",
            "target.user.user_display_name",
            "target.user.userid",
            "target.user.windows_sid",
        ],
    }


def camel_to_snake(name: str) -> str:
    """Convert CamelCase to snake_case, handling consecutive uppercase letters and dots properly."""
    parts = name.split(".")
    converted_parts = []
    for part in parts:
        s1 = re.sub("(.)([A-Z][a-z0-9]+)", r"\1_\2", part)
        s2 = re.sub("([a-z0-9])([A-Z])", r"\1_\2", s1)
        converted_parts.append(s2.lower())
    return ".".join(converted_parts)


def type_name(cell_text: str) -> str:
    """The type name in a table's Type cell, without a trailing note such as "(Enumerated list)"."""
    return _TYPE_NOTE.sub("", cell_text).strip()


def _column(record: dict[str, Cell], name: str) -> Cell | None:
    """The cell under the header ``name``, ignoring case: the page writes both "Field Name" and "Field name"."""
    wanted = name.casefold()
    return next((cell for header, cell in record.items() if header.casefold() == wanted), None)


def _field_rows(section: Section) -> list[FieldRow]:
    """The rows of the field tables of one section, in page order.

    Raises ``SchemaPageError`` when a field table has no "Label" column or a label isn't one of ``FIELD_LABELS``.
    """
    rows: list[FieldRow] = []
    for table in section.tables:
        for record in table.records():
            name_cell = _column(record, "Field Name")
            type_cell = _column(record, "Type")
            if name_cell is None or type_cell is None:
                logger.warning("Skipping a table without Field Name and Type columns under %r", section.title)
                break
            label_cell = _column(record, "Label")
            if label_cell is None:
                raise SchemaPageError(f"The field table of {section.title!r} has no Label column")
            if label_cell.text not in FIELD_LABELS:
                raise SchemaPageError(
                    f"The field {name_cell.text!r} of {section.title!r} has the unknown label {label_cell.text!r}"
                )
            field_name = camel_to_snake(name_cell.text)
            field_type = type_name(type_cell.text)
            if not field_name or not field_type:
                logger.warning(
                    "Skipping field %r of %r: the page gives no name or no type", name_cell.text, section.title
                )
                continue
            rows.append(FieldRow(field_name, field_type, label_cell.text == REPEATED_LABEL))
    return rows


def _enum_rows(table: Table) -> list[tuple[str, Cell | None]]:
    """The (value, Enum Number cell) pairs of one enumerated type's table, in page order."""
    rows: list[tuple[str, Cell | None]] = []
    for record in table.records():
        cell = _column(record, "Enum Value") or _column(record, "Value")
        if cell is not None and cell.text:
            rows.append((cell.text, _column(record, "Enum Number")))
    return rows


def _check_zero_value_first(title: str, rows: list[tuple[str, Cell | None]]) -> None:
    """Check that the first value of an enumerated type is the one numbered 0 (see the module docstring).

    Raises ``SchemaPageError`` naming the type when a number is missing or isn't a whole number, when no value is
    numbered 0, or when the value numbered 0 isn't the first. An enumerated type with no values is left to the
    caller, which reports every empty type together.
    """
    numbers: list[int] = []
    for value, cell in rows:
        text = "" if cell is None else cell.text.strip()
        try:
            numbers.append(int(text))
        except ValueError:
            raise SchemaPageError(
                f"The enumerated type {title!r} has no readable Enum Number for its value {value!r} (found {text!r})"
            ) from None
    if not numbers or numbers[0] == 0:
        return
    if 0 not in numbers:
        raise SchemaPageError(f"The enumerated type {title!r} has no value with Enum Number 0")
    raise SchemaPageError(
        f"The enumerated type {title!r} lists {rows[0][0]!r} (Enum Number {numbers[0]}) before "
        f"{rows[numbers.index(0)][0]!r}, its value with Enum Number 0, which must come first"
    )


def _required_section(sections: list[Section], title: str) -> Section:
    section = find_section(sections, title, level=2)
    if section is None:
        raise SchemaPageError(f"The page has no {title!r} heading")
    return section


def extract_udm_schema(html: str) -> UdmSchema:
    """Build the schema from the HTML of the UDM field list page.

    Raises ``SchemaPageError`` when a section the schema needs is missing or empty, so a
    change to the page's layout stops the script instead of writing an empty schema.
    """
    sections = read_sections(html, tag_text=TAG_TEXT)
    event_model = _required_section(sections, EVENT_MODEL)
    for title in (TOP_LEVEL_TYPES, SUBTYPES, ENUMERATED_TYPES):
        _required_section(sections, title)

    enums: dict[str, list[str]] = {}
    for section in sections_under(sections, ENUMERATED_TYPES, level=3):
        name = camel_to_snake(section.title)
        if name in enums:
            raise SchemaPageError(f"The page defines the enumerated type {section.title!r} more than once")
        rows = [row for table in section.tables for row in _enum_rows(table)]
        _check_zero_value_first(section.title, rows)
        enums[name] = [value for value, _number in rows]
    empty_enums = sorted(name for name, values in enums.items() if not values)
    for name, kept in KEPT_ENUM_VALUES.items():
        if name not in enums:
            # utils/compare_udm_schemas.py reports the lost values when the result is reviewed.
            logger.warning("The page has no enumerated type %r; its kept values are left out", name)
            continue
        enums[name].extend(value for value in kept if value not in enums[name])

    # Every message type on the page, by name, with its field rows.
    message_rows: dict[str, list[FieldRow]] = {}
    top_level_types: list[str] = []
    for parent in MESSAGE_TYPE_SECTIONS:
        for section in sections_under(sections, parent, level=3):
            name = camel_to_snake(section.title)
            if name in message_rows or name in enums:
                raise SchemaPageError(f"The page defines the type {section.title!r} more than once")
            message_rows[name] = _field_rows(section)
            if parent == TOP_LEVEL_TYPES:
                top_level_types.append(name)

    undefined: set[str] = set()

    def type_reference(field_type: str) -> str:
        name = camel_to_snake(field_type)
        if name in message_rows:
            return f"@{name}"
        if name in enums:
            return f"@enum:{name}"
        if not field_type[:1].isupper():
            # A standard type such as "string" or "google.type.LatLng", written in lower case.
            return field_type.lower()
        if field_type not in undefined:
            undefined.add(field_type)
            logger.warning("The type %r is used but not defined on the page; writing it as a plain type", field_type)
        return name

    def fields_of(rows: list[FieldRow]) -> dict[str, str]:
        return {row.name: type_reference(row.type) for row in rows}

    def repeated_of(rows: list[FieldRow]) -> list[str]:
        # By name, so that a name listed twice counts as its last row does, as in fields_of.
        return [name for name, repeated in {row.name: row.repeated for row in rows}.items() if repeated]

    subtypes = {name: fields_of(rows) for name, rows in message_rows.items()}
    repeated_fields = {name: repeated_of(rows) for name, rows in message_rows.items()}

    event_rows = _field_rows(event_model)
    # The type whose fields each name in TopLevelFields gets: each event field's own type, then each
    # top-level type under its own name.
    types_of_top_level = {row.name: camel_to_snake(row.type) for row in event_rows}
    types_of_top_level.update({name: name for name in top_level_types})
    top_level_fields = {name: dict(subtypes.get(of, {})) for name, of in types_of_top_level.items()}

    nouns = sorted(row.name for row in event_rows if camel_to_snake(row.type) == NOUN_TYPE)

    problems = []
    if not event_rows:
        problems.append(f"no fields in the {EVENT_MODEL!r} table")
    if not nouns or not top_level_fields.get(NOUN_TYPE):
        problems.append("no Noun type, or no event fields of that type")
    if not enums.get(EVENT_TYPE_ENUM):
        problems.append(f"no values for the {EVENT_TYPE_ENUM!r} enumerated type")
    # A type the page defines with no fields, or an enumerated type with no values, would make
    # every name below it invalid, so it stops the script rather than being written out.
    empty_types = sorted(name for name, fields in subtypes.items() if not fields)
    if empty_types:
        problems.append(f"types with no fields: {', '.join(empty_types)}")
    if empty_enums:
        problems.append(f"enumerated types with no values: {', '.join(empty_enums)}")
    if problems:
        raise SchemaPageError("The page doesn't have the expected tables: " + "; ".join(problems))

    logger.info(
        "Read %d top-level fields, %d types and %d enumerated types (%d event types)",
        len(top_level_fields),
        len(subtypes),
        len(enums),
        len(enums[EVENT_TYPE_ENUM]),
    )
    return {
        "Nouns": nouns,
        "Enums": enums,
        "Subtypes": subtypes,
        "TopLevelFields": top_level_fields,
        "GroupedFields": add_grouped_fields(),
        "RepeatedEventFields": sorted(repeated_of(event_rows)),
        "RepeatedTopLevelFields": {
            name: list(repeated_fields[of]) for name, of in types_of_top_level.items() if repeated_fields.get(of)
        },
        "RepeatedFields": {name: names for name, names in repeated_fields.items() if names},
    }


def fetch_page(url: str = PAGE_URL) -> str:
    """Download the page and return its HTML."""
    logger.info("Downloading %s", url)
    response = requests.get(url, timeout=60)
    response.raise_for_status()
    return response.text


def save_to_json(data: UdmSchema, path: pathlib.Path) -> None:
    with path.open("w", encoding="utf-8") as json_file:
        json.dump(data, json_file, indent=2, ensure_ascii=False)
    logger.info("Saved the schema to %s", path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--html", type=pathlib.Path, help="read this saved copy of the page instead of downloading it")
    parser.add_argument(
        "--output", type=pathlib.Path, default=DEFAULT_OUTPUT, help="where to write the schema (default: %(default)s)"
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        html = args.html.read_text(encoding="utf-8") if args.html else fetch_page()
        schema = extract_udm_schema(html)
        save_to_json(schema, args.output)
    except (OSError, requests.RequestException, SchemaPageError) as error:
        logger.error("Could not build the schema: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
