"""Tests for utils/get_dns_record_types.py, which builds dns_record_types.json from IANA's registry."""

import json
import pathlib
import runpy
import sys

import pytest
import requests

from utils import get_dns_record_types as generator

HEADER = "TYPE,Value,Meaning,Reference,Template,Registration Date\r\n"
# One row of each kind in the registry. The ATMA row has a quoted column that runs over two lines, as IANA's does.
KINDS = (
    "Reserved,0,,[RFC 6895],,2021-03-08\r\n"
    "A,1,a host address,[RFC 1035],,\r\n"
    "MD,3,a mail destination (OBSOLETE - use MX),[RFC 1035],,\r\n"
    'ATMA,34,ATM Address,"[\r\n        ATM Forum, ""ATM Name System"" ]",,\r\n'
    "NSAP-PTR,23,for domain name pointer,[RFC 1706],,\r\n"
    'DELEGPARAM,54,"Extensible Delegation Indirection (TEMPORARY - registered 2026-10-16, expires 2027-10-16)",x,,\r\n'
    "Unassigned,71-98,,,,\r\n"
    "UINFO,100,,[IANA-Reserved],,\r\n"
    "*,255,A request for some or all records,[RFC 1035],,\r\n"
    "Private use,65280-65534,,,,\r\n"
    "Reserved,65535,,,,\r\n"
)
KEPT = {"A": 1, "MD": 3, "NSAP-PTR": 23, "ATMA": 34, "UINFO": 100}
# Enough further types to reach the smallest number the script accepts.
FILLER = {f"FILL{number}": number for number in range(1000, 1000 + generator.MINIMUM_TYPES)}
FILLER_ROWS = "".join(f"{name},{number},,,,\r\n" for name, number in FILLER.items())
CSV = HEADER + KINDS + FILLER_ROWS


def _xml(top: str, nested: str = "<updated>1997-11-01</updated>", root_id: str = "dns-parameters") -> str:
    return (
        "<?xml version='1.0' encoding='UTF-8'?>\n"
        f'<registry xmlns="http://www.iana.org/assignments" id="{root_id}">\n'
        f'  <registry id="dns-parameters-4">{nested}</registry>\n  {top}\n</registry>\n'
    )


# The nested registry's date comes first in the text, so reading the first date in the file would give the wrong one.
XML = _xml("<updated>2026-12-07</updated>")


def test_each_kind_of_row() -> None:
    types = generator.parse_record_types(CSV)
    assert types == KEPT | FILLER
    assert list(types.values()) == sorted(types.values())


def test_exactly_the_minimum_is_enough_and_one_less_is_not() -> None:
    rows = "".join(f"{name},{number},,,,\r\n" for name, number in FILLER.items())
    assert generator.parse_record_types(HEADER + rows) == FILLER
    short = HEADER + "".join(rows.splitlines(keepends=True)[1:])
    with pytest.raises(generator.DnsRegistryError, match="^Only 89 record types were read; expected at least 90$"):
        generator.parse_record_types(short)


@pytest.mark.parametrize(
    ("row", "message"),
    [
        ("B,2,x,,\r\n", "A row doesn't have 6 columns"),
        ("\r\n", "A row doesn't have 6 columns"),
        ("B C,2,,,,\r\n", "'B C' isn't a record type name"),
        ("12,2,,,,\r\n", "'12' isn't a record type name"),
        ("b,2,,,,\r\n", "'b' isn't a record type name"),
        ("B,2-5,,,,\r\n", "The B row has the value '2-5'"),
        ("B,0,,,,\r\n", "The B row has the value '0'"),
        ("B,65536,,,,\r\n", "The B row has the value '65536'"),
        ("B,two,,,,\r\n", "The B row has the value 'two'"),
        ("B,,,,,\r\n", "The B row has the value ''"),
        ("Unassigned,x,,,,\r\n", "The Unassigned row has the value 'x'"),
        ("A,2,,,,\r\n", "The name 'A' or the number 2 appears twice"),
        ("B,1,,,,\r\n", "The name 'B' or the number 1 appears twice"),
        ("B,255,,,,\r\n", "The name 'B' or the number 255 appears twice"),
        ("B,54,,,,\r\n", "The name 'B' or the number 54 appears twice"),
        ('B,2,"x"y,,,\r\n', "The file isn't valid CSV"),
    ],
)
def test_a_row_that_looks_wrong(row: str, message: str) -> None:
    with pytest.raises(generator.DnsRegistryError, match=f"^{message}"):
        generator.parse_record_types(CSV + row)


@pytest.mark.parametrize("text", ["", "TYPE,Value\r\nA,1\r\n", KINDS + FILLER_ROWS])
def test_a_different_header(text: str) -> None:
    with pytest.raises(generator.DnsRegistryError, match="^The CSV's first row isn't"):
        generator.parse_record_types(text)


def test_last_updated_is_the_top_registrys_own_date() -> None:
    assert generator.parse_last_updated(XML) == "2026-12-07"


@pytest.mark.parametrize(
    ("xml", "message"),
    [
        (_xml(""), "The registry doesn't have one <updated> date"),
        (_xml("<updated>2026-12-07</updated><updated>2026-12-07</updated>"), "The registry doesn't have one"),
        (_xml("<updated/>"), "The registry doesn't have one"),
        (_xml("<updated>2026-12</updated>"), "The registry doesn't have one"),
        (_xml("<updated>20261207</updated>"), "The registry doesn't have one"),
        (_xml("<updated>2026-99-99</updated>"), "The registry's <updated> date '2026-99-99' isn't a real date"),
        (_xml("<updated>2026-02-30</updated>"), "The registry's <updated> date '2026-02-30' isn't a real date"),
        (_xml("<updated>2026-12-07</updated>", root_id="other"), "The XML isn't IANA's dns-parameters registry"),
        ("<registry/>", "The XML isn't IANA's dns-parameters registry"),
        ("<registry>", "The file isn't valid XML"),
        ('<!DOCTYPE r [<!ENTITY a "b">]><r>&a;</r>', "The XML has a document type declaration"),
    ],
)
def test_xml_that_looks_wrong(xml: str, message: str) -> None:
    with pytest.raises(generator.DnsRegistryError, match=f"^{message}"):
        generator.parse_last_updated(xml)


@pytest.mark.parametrize(
    "meaning",
    ["Temporary - registered 2026-10-16", "TEMPORARY registration", "temporary", "Something (Expires 2027-10-16)"],
)
def test_a_temporary_registration_worded_another_way(tmp_path: pathlib.Path, meaning: str) -> None:
    text = CSV + f"B,2,{meaning},,,\r\n"
    with pytest.raises(generator.DnsRegistryError, match="^The B row looks temporary but isn't marked"):
        generator.parse_record_types(text)
    output = tmp_path / "out.json"
    assert generator.main([*_saved_copies(tmp_path, text), "--output", str(output)]) == 1
    assert not output.exists()


def _saved_copies(tmp_path: pathlib.Path, text: str, xml: str = XML) -> list[str]:
    (tmp_path / "types.csv").write_bytes(text.encode("utf-8"))
    (tmp_path / "registry.xml").write_text(xml, encoding="utf-8")
    return ["--csv", str(tmp_path / "types.csv"), "--xml", str(tmp_path / "registry.xml")]


EXPECTED_TABLE = {
    "source": {"url": generator.REGISTRY_URL, "registry_last_updated": "2026-12-07"},
    "types": KEPT | FILLER,
}


def test_main_writes_the_table_from_saved_copies(tmp_path: pathlib.Path) -> None:
    output = tmp_path / "out.json"
    assert generator.main([*_saved_copies(tmp_path, CSV), "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8")) == EXPECTED_TABLE
    assert output.read_text(encoding="utf-8").endswith("}\n")


@pytest.mark.parametrize(("text", "xml"), [(HEADER, XML), (CSV, _xml("<updated>2026-99-99</updated>"))])
def test_main_writes_nothing_when_a_copy_looks_wrong(tmp_path: pathlib.Path, text: str, xml: str) -> None:
    output = tmp_path / "out.json"
    output.write_text("old", encoding="utf-8")
    assert generator.main([*_saved_copies(tmp_path, text, xml), "--output", str(output)]) == 1
    assert output.read_text(encoding="utf-8") == "old"


def test_main_writes_nothing_when_a_copy_is_missing(tmp_path: pathlib.Path) -> None:
    output = tmp_path / "out.json"
    missing = str(tmp_path / "missing")
    assert generator.main(["--csv", missing, "--xml", missing, "--output", str(output)]) == 1
    assert not output.exists()


@pytest.mark.parametrize("option", ["--csv", "--xml"])
def test_main_needs_both_saved_copies_or_neither(
    tmp_path: pathlib.Path, option: str, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "out.json"
    with pytest.raises(SystemExit) as caught:
        generator.main([option, str(tmp_path / "copy"), "--output", str(output)])
    assert caught.value.code == 2
    assert "give --csv and --xml together, or neither" in capsys.readouterr().err
    assert not output.exists()


def _response(url: str, status: int, body: str) -> requests.Response:
    response = requests.Response()
    response.url = url
    response.status_code = status
    response._content = body.encode("utf-8")
    return response


def test_main_downloads_both_copies(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pages = {generator.CSV_URL: CSV, generator.XML_URL: XML}
    requested: list[str] = []

    def get(url: str, timeout: int) -> requests.Response:
        requested.append(url)
        return _response(url, 200, pages[url])

    monkeypatch.setattr(generator.requests, "get", get)
    output = tmp_path / "out.json"
    assert generator.main(["--output", str(output)]) == 0
    assert requested == [generator.CSV_URL, generator.XML_URL]
    assert json.loads(output.read_text(encoding="utf-8")) == EXPECTED_TABLE


def test_main_writes_nothing_when_a_download_fails(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The bodies are valid copies, so only the status can stop the table being written.
    pages = {generator.CSV_URL: CSV, generator.XML_URL: XML}
    monkeypatch.setattr(generator.requests, "get", lambda url, timeout: _response(url, 503, pages[url]))
    output = tmp_path / "out.json"
    assert generator.main(["--output", str(output)]) == 1
    assert not output.exists()


def test_run_as_a_program(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = tmp_path / "out.json"
    script = str(generator.__file__)
    monkeypatch.setattr(sys, "argv", [script, *_saved_copies(tmp_path, CSV), "--output", str(output)])
    with pytest.raises(SystemExit) as caught:
        runpy.run_path(script, run_name="__main__")
    assert caught.value.code == 0
    assert json.loads(output.read_text(encoding="utf-8")) == EXPECTED_TABLE
