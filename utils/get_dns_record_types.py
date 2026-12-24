"""Build ``dns_record_types.json`` from IANA's registry of DNS record types.

IANA's registry "Resource Record (RR) TYPEs" (https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml)
lists each DNS record type's name, such as ``TXT``, and its number (16). Sigma rules write the name, and the UDM field
``network.dns.questions.type`` holds the number, so the SecOps pipeline needs the pairs. This script reads the CSV
copy of the registry and writes them::

    uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/get_dns_record_types.py

The CSV carries no date, so the date IANA last updated its DNS parameter registries is read from the XML copy. By
default the script downloads both and overwrites the bundled file. ``--csv FILE`` and ``--xml FILE`` read saved copies
instead (give both or neither), and ``--output FILE`` writes somewhere else.

Left out, on purpose:

- the rows for numbers that have no type: ``Unassigned``, ``Reserved`` and ``Private use``;
- ``*`` (255), which stands for a request for all records rather than a type of record, and which a Sigma rule would
  read as a wildcard;
- temporary registrations, which IANA marks "TEMPORARY - registered" with an expiry date, because their numbers can
  be given to another type afterwards.

It writes nothing when the CSV or XML isn't in the expected form: a different header, a row it can't read, a name or a
number that appears twice (ignoring the case of names), fewer than 90 types, or a row it would keep whose meaning says
"temporary" or "expires", which means IANA has changed the wording of temporary registrations. The XML must have no
document type declaration, and the registry itself must have one ``<updated>`` element holding a real date.
"""

import argparse
import csv
import datetime
import io
import json
import logging
import pathlib
import re
import sys
import xml.etree.ElementTree as ElementTree
from typing import TypedDict

import requests

REGISTRY_URL = "https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml"
CSV_URL = "https://www.iana.org/assignments/dns-parameters/dns-parameters-4.csv"
XML_URL = "https://www.iana.org/assignments/dns-parameters/dns-parameters.xml"
DEFAULT_OUTPUT = pathlib.Path(__file__).resolve().parent.parent / "sigma/pipelines/secops/dns_record_types.json"

HEADER = ["TYPE", "Value", "Meaning", "Reference", "Template", "Registration Date"]
# The registry had 100 types to keep when this was written, and IANA rarely removes one, so a much shorter list means
# the CSV was cut off or has changed its form.
MINIMUM_TYPES = 90

_NO_TYPE_ROWS = frozenset({"Unassigned", "Reserved", "Private use"})
_ALL_RECORDS = "*"
_TEMPORARY = "TEMPORARY - registered"
# Words that mark a registration as temporary however IANA writes them.
_TEMPORARY_WORDS = ("temporary", "expires")
_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*")
_NUMBER = re.compile(r"[1-9][0-9]{0,4}")
_NUMBER_OR_RANGE = re.compile(r"[0-9]+(?:-[0-9]+)?")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NAMESPACE = "{http://www.iana.org/assignments}"
_LARGEST_TYPE = 65535

logger = logging.getLogger(__name__)


class DnsRegistryError(RuntimeError):
    """The registry's CSV or XML isn't in the form this script reads."""


class Source(TypedDict):
    url: str
    registry_last_updated: str


class RecordTypeTable(TypedDict):
    source: Source
    types: dict[str, int]


def parse_record_types(text: str) -> dict[str, int]:
    """The record type names and their numbers in the registry's CSV, in number order."""
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except csv.Error as error:
        raise DnsRegistryError(f"The file isn't valid CSV: {error}") from error
    if not rows or rows[0] != HEADER:
        raise DnsRegistryError(f"The CSV's first row isn't {HEADER}")
    types: dict[str, int] = {}
    names: set[str] = set()
    numbers: set[int] = set()
    for row in rows[1:]:
        if len(row) != len(HEADER):
            raise DnsRegistryError(f"A row doesn't have {len(HEADER)} columns: {row!r}")
        name, value, meaning = row[:3]
        if name in _NO_TYPE_ROWS:
            if not _NUMBER_OR_RANGE.fullmatch(value):
                raise DnsRegistryError(f"The {name} row has the value {value!r}, not a number or a range")
            continue
        if name != _ALL_RECORDS and not _NAME.fullmatch(name):
            raise DnsRegistryError(f"{name!r} isn't a record type name")
        if not _NUMBER.fullmatch(value) or int(value) > _LARGEST_TYPE:
            raise DnsRegistryError(f"The {name} row has the value {value!r}, not a record type number")
        number = int(value)
        if name.lower() in names or number in numbers:
            raise DnsRegistryError(f"The name {name!r} or the number {number} appears twice")
        names.add(name.lower())
        numbers.add(number)
        if name == _ALL_RECORDS or _TEMPORARY in meaning:
            continue
        if any(word in meaning.lower() for word in _TEMPORARY_WORDS):
            raise DnsRegistryError(f"The {name} row looks temporary but isn't marked {_TEMPORARY!r}: {meaning!r}")
        types[name] = number
    if len(types) < MINIMUM_TYPES:
        raise DnsRegistryError(f"Only {len(types)} record types were read; expected at least {MINIMUM_TYPES}")
    return dict(sorted(types.items(), key=lambda item: item[1]))


def parse_last_updated(xml: str) -> str:
    """The date IANA last updated its DNS parameter registries: the ``<updated>`` element of the XML's top registry.

    The registries and people listed inside it have dates of their own, which aren't read.
    """
    # Entities, which can expand without limit, can only be declared in a document type declaration.
    if "<!DOCTYPE" in xml:
        raise DnsRegistryError("The XML has a document type declaration")
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as error:
        raise DnsRegistryError(f"The file isn't valid XML: {error}") from error
    if root.tag != f"{_NAMESPACE}registry" or root.get("id") != "dns-parameters":
        raise DnsRegistryError("The XML isn't IANA's dns-parameters registry")
    dates = [element.text or "" for element in root.findall(f"{_NAMESPACE}updated")]
    if len(dates) != 1 or not _DATE.fullmatch(dates[0]):
        raise DnsRegistryError(f"The registry doesn't have one <updated> date: {dates!r}")
    try:
        datetime.date.fromisoformat(dates[0])
    except ValueError as error:
        raise DnsRegistryError(f"The registry's <updated> date {dates[0]!r} isn't a real date") from error
    return dates[0]


def fetch(url: str) -> str:
    logger.info("Downloading %s", url)
    response = requests.get(url, timeout=60)
    response.raise_for_status()
    return response.content.decode("utf-8")


def save_to_json(data: RecordTypeTable, path: pathlib.Path) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    logger.info("Saved %d DNS record types to %s", len(data["types"]), path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--csv", type=pathlib.Path, help="read this saved copy of the CSV instead of downloading it")
    parser.add_argument("--xml", type=pathlib.Path, help="read this saved copy of the XML instead of downloading it")
    parser.add_argument(
        "--output", type=pathlib.Path, default=DEFAULT_OUTPUT, help="where to write the table (default: %(default)s)"
    )
    args = parser.parse_args(argv)
    # A date from a newer or older copy than the CSV would be wrong, so the two come from the same place.
    if (args.csv is None) != (args.xml is None):
        parser.error("give --csv and --xml together, or neither")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        text = args.csv.read_text(encoding="utf-8") if args.csv else fetch(CSV_URL)
        xml = args.xml.read_text(encoding="utf-8") if args.xml else fetch(XML_URL)
        table: RecordTypeTable = {
            "source": {"url": REGISTRY_URL, "registry_last_updated": parse_last_updated(xml)},
            "types": parse_record_types(text),
        }
        save_to_json(table, args.output)
    except (OSError, UnicodeError, requests.RequestException, DnsRegistryError) as error:
        logger.error("Could not build the DNS record type table: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
