"""Tests for sigma/pipelines/secops/dns_record_types.json, generated from IANA's registry of DNS record types.

The bundled table is compared with a second source: the names and numbers on Google's Windows DNS parser page, in
`tests/files/windows_dns_record_types_2026.json`. That page lists 90 names. The file holds the 83 that IANA's registry
spells the same way. The other seven are left out of it:

- `IPSECKE`, `NSEC3PA`, `OPENPGP` and `AMTRELA` are cut-off spellings of IANA's `IPSECKEY` (45), `NSEC3PARAM` (51),
  `OPENPGPKEY` (61) and `AMTRELAY` (260);
- `NSAP-PT` is a cut-off spelling of `NSAP-PTR` (23), in a row whose markup is irregular on the page;
- `UNASSIG` is the page's name for 54, which IANA has since given to a temporary registration;
- `ALL` (255) is written `*` by IANA.

The table is pinned whole, so a regenerated file fails here and its changes are reviewed.
"""

import json
import pathlib
import tomllib

import pytest

from sigma.pipelines.secops.mappings import dns_record_types

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLE = json.loads((ROOT / "sigma/pipelines/secops/dns_record_types.json").read_text(encoding="utf-8"))
GOOGLE = json.loads((ROOT / "tests/files/windows_dns_record_types_2026.json").read_text(encoding="utf-8"))
# The types IANA lists that Google's page doesn't name, or cuts short.
NOT_ON_GOOGLES_PAGE = {
    "NSAP-PTR": 23,
    "IPSECKEY": 45,
    "NSEC3PARAM": 51,
    "OPENPGPKEY": 61,
    "DSYNC": 66,
    "HHIT": 67,
    "BRID": 68,
    "UNECE": 69,
    "ISO": 70,
    "NXNAME": 128,
    "AMTRELAY": 260,
    "RESINFO": 261,
    "WALLET": 262,
    "CLA": 263,
    "IPN": 264,
    "AIDISCA": 265,
    "AIINDEX": 266,
}


def test_source() -> None:
    assert TABLE["source"] == {
        "url": "https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml",
        "registry_last_updated": "2026-12-07",
    }
    assert list(TABLE) == ["source", "types"]


def test_every_name_on_googles_page_has_googles_number() -> None:
    assert len(GOOGLE["types"]) == 83
    assert {name: TABLE["types"].get(name) for name in GOOGLE["types"]} == GOOGLE["types"]


def test_the_table_is_exactly_googles_names_and_the_listed_others() -> None:
    assert not GOOGLE["types"].keys() & NOT_ON_GOOGLES_PAGE.keys()
    assert TABLE["types"] == GOOGLE["types"] | NOT_ON_GOOGLES_PAGE
    assert len(TABLE["types"]) == 100
    assert list(TABLE["types"].values()) == sorted(TABLE["types"].values())


@pytest.mark.parametrize("name", ["*", "ANY", "ALL", "DELEG", "DELEGPARAM", "Unassigned", "Reserved", "Private use"])
def test_rows_that_are_not_record_types_are_left_out(name: str) -> None:
    assert name not in TABLE["types"]
    assert name.lower() not in dns_record_types


def test_the_pipeline_loads_the_table_with_lower_case_names() -> None:
    assert dict(dns_record_types) == {name.lower(): number for name, number in TABLE["types"].items()}
    assert len(dns_record_types) == 100


def test_the_loaded_table_cannot_be_changed() -> None:
    with pytest.raises(TypeError):
        dns_record_types["x"] = 1  # pyright: ignore[reportIndexIssue]


def test_the_table_is_packaged() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert "sigma/pipelines/secops/dns_record_types.json" in pyproject["tool"]["poetry"]["include"]
