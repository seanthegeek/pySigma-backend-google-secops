"""Where PowerShell's script text and a Windows service's image path and name go (#58)."""

from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

PS_SCRIPT = {"category": "ps_script", "product": "windows"}
POWERSHELL = {"service": "powershell", "product": "windows"}
SYSTEM = {"service": "system", "product": "windows"}
SECURITY = {"service": "security", "product": "windows"}

SCRIPT = "target.process.command_line"
IMAGE_PATH = "target.process.file.full_path"
SERVICE = "target.application"

# The log source, the Sigma field and the UDM field.
ROWS = {
    "ScriptBlockText": (PS_SCRIPT, "ScriptBlockText", SCRIPT),
    "ImagePath": (SYSTEM, "ImagePath", IMAGE_PATH),
    "ServiceName": (SYSTEM, "ServiceName", SERVICE),
}

# The modifier, the value, whether the condition is negated, and the query with {f} for the field.
SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "value": ("", "a.exe", "sel", '{f} = "a.exe" nocase'),
    "not": ("", "a.exe", "not sel", '{f} != "a.exe" nocase'),
    "list": ("", ["a.exe", "b.exe"], "sel", r"{f} = /^a\.exe$|^b\.exe$/ nocase"),
    "not list": ("", ["a.exe", "b.exe"], "not sel", r"({f} != /^a\.exe$/ nocase AND {f} != /^b\.exe$/ nocase)"),
    "contains": ("|contains", "a.exe", "sel", r"{f} = /a\.exe/ nocase"),
    "wildcard": ("", "a*.exe", "not sel", r"{f} != /^a.*\.exe$/ nocase"),
    "null": ("", None, "sel", '{f} = ""'),
    "not null": ("", None, "not sel", '{f} != ""'),
}


def _rules(logsource: dict[str, str], selection: Any, condition: str = "sel") -> SigmaCollection:
    detection = {"sel": selection, "condition": condition}
    rule: dict[str, Any] = {"title": "Case", "logsource": logsource, "detection": detection}
    return SigmaCollection.from_dicts([rule])


def _convert(rules: SigmaCollection, output_format: str, prepend_metadata: bool = False) -> str:
    backend = SecOpsBackend(secops_udm_pipeline(prepend_metadata=prepend_metadata))
    [converted] = backend.convert(rules, output_format)
    return converted


def _expected(output_format: str, *lines: str) -> str:
    """The whole output for lines written with {e} in front of each field name.

    The default format joins the lines with AND; YARA-L writes one `events:` line for each.
    """
    if output_format == "default":
        return " AND ".join(lines).replace("{e}", "")
    events = "".join(f"    {line.replace('{e}', '$event1.')}\n" for line in lines)
    return f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n{events}\n  condition:\n    $event1\n}}'


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("row", ROWS)
def test_each_field_with_each_shape(row: str, shape: str, output_format: str):
    logsource, field, udm = ROWS[row]
    modifier, value, condition, query = SHAPES[shape]
    output = _convert(_rules(logsource, {f"{field}{modifier}": value}, condition), output_format)
    assert output == _expected(output_format, query.replace("{f}", "{e}" + udm))


@FORMATS
@pytest.mark.parametrize(
    "field, other, udm, other_udm",
    [
        ("ScriptBlockText", "ImagePath", SCRIPT, IMAGE_PATH),
        ("ImagePath", "ServiceName", IMAGE_PATH, SERVICE),
        ("ServiceName", "ScriptBlockText", SERVICE, SCRIPT),
    ],
)
def test_a_field_reference(field: str, other: str, udm: str, other_udm: str, output_format: str):
    a, b = "{e}" + udm, "{e}" + other_udm
    positive = _convert(_rules(SYSTEM, {f"{field}|fieldref": other}), output_format)
    assert positive == _expected(output_format, f'({a} = {b} nocase AND {a} != "")')
    negated = _convert(_rules(SYSTEM, {f"{field}|fieldref": other}, "not sel"), output_format)
    assert negated == _expected(output_format, f'({a} != {b} nocase OR {a} = "" OR {b} = "")')


# --- Event types ----------------------------------------------------------------------------------------------------


@FORMATS
def test_a_script_rule_has_no_event_type_filter(output_format: str):
    output = _convert(_rules(PS_SCRIPT, {"ScriptBlockText|contains": "Get-X"}), output_format, prepend_metadata=True)
    assert output == _expected(output_format, "{e}target.process.command_line = /Get-X/ nocase")


@FORMATS
def test_a_script_rule_that_requires_the_event_id_converts_without_a_filter(output_format: str):
    # The narrowing that docs/limitations.md recommends.
    selection = {"EventID": 4104, "ScriptBlockText|contains": "Get-X"}
    output = _convert(_rules(PS_SCRIPT, selection), output_format, prepend_metadata=True)
    query = '{e}metadata.product_event_type = "4104" nocase AND {e}target.process.command_line = /Get-X/ nocase'
    assert output == _expected(output_format, query)


@FORMATS
def test_a_powershell_service_rule_for_event_4104(output_format: str):
    # `service: powershell` has the `process` mappings, which fall back to the common ones for `ScriptBlockText`.
    selection = {"EventID": 4104, "ScriptBlockText|contains": "Get-X", "Image": "a.exe"}
    output = _convert(_rules(POWERSHELL, selection), output_format, prepend_metadata=True)
    query = (
        '{e}metadata.product_event_type = "4104" nocase AND {e}target.process.command_line = /Get-X/ nocase'
        ' AND {e}target.process.file.full_path = "a.exe" nocase'
    )
    filter_line = '{e}metadata.event_type = "PROCESS_LAUNCH"'
    assert output == _expected(output_format, filter_line, query)


# The filters come from the provider and the event ID, so #58 leaves them as they were.
SERVICE_RULES: dict[str, tuple[dict[str, str], dict[str, Any], str, list[str]]] = {
    "7045 with the provider": (
        SYSTEM,
        {"Provider_Name": "Service Control Manager", "EventID": 7045, "ImagePath": "a.exe", "ServiceName": "s"},
        "SERVICE_CREATION",
        [
            '{e}metadata.product_name = "Service Control Manager" nocase',
            '{e}metadata.product_event_type = "7045" nocase',
            '{e}target.process.file.full_path = "a.exe" nocase',
            '{e}target.application = "s" nocase',
        ],
    ),
    "7045 without the provider": (
        SYSTEM,
        {"EventID": 7045, "ServiceName": "s"},
        "",
        ['{e}metadata.product_event_type = "7045" nocase', '{e}target.application = "s" nocase'],
    ),
    "4697": (
        SECURITY,
        {"EventID": 4697, "ServiceName": "s"},
        "SERVICE_UNSPECIFIED",
        ['{e}metadata.product_event_type = "4697" nocase', '{e}target.application = "s" nocase'],
    ),
}


@FORMATS
@pytest.mark.parametrize("name", SERVICE_RULES)
def test_a_service_rule(name: str, output_format: str):
    logsource, selection, event_type, conditions = SERVICE_RULES[name]
    output = _convert(_rules(logsource, selection), output_format, prepend_metadata=True)
    filter_lines = [f'{{e}}metadata.event_type = "{event_type}"'] if event_type else []
    assert output == _expected(output_format, *filter_lines, " AND ".join(conditions))
