"""Map fields with a key, such as additional.fields["key"] and target.labels["key"] (#111).

Google's "YARA-L map support" (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions) gives the two forms: a
Struct field takes the key after `.fields`, and a Label field directly after its name.
"""

from collections.abc import Callable
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.field_types import (
    UDMFieldType,
    is_field_name,
    is_repeated,
    split_map_key,
    udm_field_type,
)
from sigma.pipelines.secops.yara_l_sections import event_field
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from tests.correlation_helpers import (
    LOGIN,
    LOGIN_QUERY,
    LOGIN_TYPES,
    NETWORK,
    PROCESS,
    PROCESS_TYPES,
    collection,
    convert,
    correlation,
    expected_rule,
    for_event,
    in_order,
    new_backend,
)
from tests.query_oracle import compile_query, query_line
from tests.yara_l_checker import UnreadableRule, rule_problems

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

SCHEMA = SecOpsBackend.udm_schema

# The end of the errors for a name that can't be written.
NAME_RULE = (
    "field names may contain only ASCII letters, digits and underscores, in dot-separated parts that don't start with "
    'a digit, and one quoted key in brackets at the end for a map field, such as additional.fields["key"]'
)

STRUCT = 'additional.fields["k"]'
LABEL = 'target.labels["k"]'

YARA_L = (
    'rule map_fields {{\n  meta:\n    rule_name = "Map fields"\n\n  events:\n    {}\n\n  condition:\n    $event1\n}}'
)


def _rules(detection: dict[str, Any], condition: str = "sel", **more: Any) -> SigmaCollection:
    """A rule with no event types and only the common field mappings. detection is sel, or all the sections."""
    sections = detection if "sel" in detection else {"sel": detection}
    rule = {
        "title": "Map fields",
        "logsource": {"product": "nosuch"},
        "detection": {**sections, "condition": condition},
    }
    return SigmaCollection.from_dicts([{**rule, **more}])


def _as_value(name: str) -> str:
    """A field name as the value of |fieldref, where Sigma reads two backslashes as one."""
    return name.replace("\\\\", "\\\\\\\\")


def _expected(query: str, output_format: str) -> list[str]:
    """The whole output for a query without event variables, whose map field is written FIELD."""
    return [query] if output_format == "default" else [YARA_L.format(query_line(query))]


# --- Accepted forms and how their conditions are written --------------------------------------------------------------

ACCEPTED = [
    'additional.fields["k"]',
    'extracted.fields["k"]',
    'metadata.structured_fields.fields["k"]',
    'target.url_metadata.last_http_response_headers.fields["k"]',
    'target.labels["k"]',
    'metadata.ingestion_labels["k"]',
    'target.resource.attribute.labels["k"]',
    # Under a repeated field.
    'security_result.detection_fields["k"]',
    'intermediary.labels["k"]',
    # Keys with characters that mean something elsewhere in a query.
    'additional.fields["a.b c"]',
    'additional.fields["a\\"b\\\\c"]',
    'additional.fields["ключ"]',
    'additional.fields["["]',
    'additional.fields["]"]',
    'additional.fields["\\\\"]',
    'additional.fields["{field}"]',
]

# The modifiers, the value, and the query, positive and under "not". FIELD is the map field.
WRITTEN: dict[str, tuple[str, Any, str, str]] = {
    "string": ("", 'a/b"c\\\\d', 'FIELD = "a/b\\"c\\\\d" nocase', 'FIELD != "a/b\\"c\\\\d" nocase'),
    "wildcards": ("", "a*b?", "FIELD = /^a.*b.$/ nocase", "FIELD != /^a.*b.$/ nocase"),
    "contains": ("|contains", "x", "FIELD = /x/ nocase", "FIELD != /x/ nocase"),
    "startswith": ("|startswith", "x", "FIELD = /^x/ nocase", "FIELD != /^x/ nocase"),
    "endswith": ("|endswith", "x", "FIELD = /x$/ nocase", "FIELD != /x$/ nocase"),
    "cased": ("|cased", "Ab", 'FIELD = "Ab"', 'FIELD != "Ab"'),
    "re": ("|re", "^a/b$", "FIELD = /^a\\/b$/", "FIELD != /^a\\/b$/"),
    "re i": ("|re|i", "^a", "FIELD = /(?i)^a/ nocase", "FIELD != /(?i)^a/ nocase"),
    "neq": ("|neq", "a", 'FIELD != "a" nocase', 'FIELD = "a" nocase'),
    "list": (
        "",
        ["a", "b*", 1],
        "FIELD = /^a$|^b|^1$/ nocase",
        "(FIELD != /^a$/ nocase AND FIELD != /^b/ nocase AND FIELD != /^1$/ nocase)",
    ),
    "cased list": ("|cased", ["a", "b"], "FIELD = /^a$|^b$/", "(FIELD != /^a$/ AND FIELD != /^b$/)"),
    # An empty string stays in the list, as on any text field that holds one value.
    "list with an empty string": (
        "",
        ["a", ""],
        "FIELD = /^a$|^$/ nocase",
        "(FIELD != /^a$/ nocase AND FIELD != /^$/ nocase)",
    ),
    "all": (
        "|contains|all",
        ["a", "b"],
        "FIELD = /a/ nocase AND FIELD = /b/ nocase",
        "(FIELD != /a/ nocase) OR (FIELD != /b/ nocase)",
    ),
    "windash": (
        "|windash",
        "-a",
        " OR ".join(f'FIELD = "{dash}a" nocase' for dash in "-/–—―"),
        " AND ".join(f'FIELD != "{dash}a" nocase' for dash in "-/–—―"),
    ),
    "number": ("", 5, 'FIELD = "5" nocase', 'FIELD != "5" nocase'),
    "cidr": (
        "|cidr",
        "10.0.0.0/8",
        'net.ip_in_range_cidr(FIELD, "10.0.0.0/8")',
        '(NOT net.ip_in_range_cidr(FIELD, "10.0.0.0/8"))',
    ),
    "exists": ("|exists", True, 'FIELD != ""', 'FIELD = ""'),
    "not exists": ("|exists", False, 'FIELD = ""', 'FIELD != ""'),
    "null": ("", None, 'FIELD = ""', 'FIELD != ""'),
    "empty string": ("", "", 'FIELD = "" nocase', 'FIELD != "" nocase'),
    "star": ("", "*", 'FIELD != ""', 'FIELD = ""'),
}


@FORMATS
@pytest.mark.parametrize("field", ACCEPTED)
@pytest.mark.parametrize("shape", WRITTEN)
def test_a_map_field_is_written_as_a_text_field_with_one_value(shape: str, field: str, output_format: str):
    # In YARA-L there is never an "any" or "all", also under a repeated field.
    modifiers, value, positive, negated = WRITTEN[shape]
    name = field if output_format == "default" else f"$event1.{field}"
    for condition, query in (("sel", positive), ("not sel", negated)):
        converted = new_backend().convert(_rules({field + modifiers: value}, condition), output_format)
        assert converted == _expected(query.replace("FIELD", name), output_format)


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
def test_a_map_field_is_compared_with_another_field(condition: str, output_format: str):
    prefix = "" if output_format == "default" else "$event1."
    first, second = f"{prefix}{STRUCT}", f"{prefix}{LABEL}"
    query = (
        f'({first} = {second} nocase AND {first} != "")'
        if condition == "sel"
        else f'({first} != {second} nocase OR {first} = "" OR {second} = "")'
    )
    converted = new_backend().convert(_rules({f"{STRUCT}|fieldref": LABEL}, condition), output_format)
    assert converted == _expected(query, output_format)


@FORMATS
def test_a_map_field_isnt_compared_with_itself(output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        new_backend().convert(_rules({f"{STRUCT}|fieldref": STRUCT}), output_format)
    assert str(error.value) == f"The fields can't be compared (|fieldref): both are {STRUCT!r} in UDM"


@FORMATS
@pytest.mark.parametrize("modifier", ["lt", "lte", "gt", "gte"])
def test_a_size_comparison_is_refused(modifier: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        new_backend().convert(_rules({f"{LABEL}|{modifier}": 5}), output_format)
    assert str(error.value) == (
        f"A comparison (|{modifier}) can't be used on the string field {LABEL!r}: SecOps compares a string field only "
        "as text, not by size"
    )


@FORMATS
def test_a_referenced_key_has_each_backslash_pair_doubled(output_format: str):
    field = 'additional.fields["a\\"b\\\\c"]'
    prefix = "" if output_format == "default" else "$event1."
    query = f'({prefix}{STRUCT} = {prefix}{field} nocase AND {prefix}{STRUCT} != "")'
    converted = new_backend().convert(
        _rules({f"{STRUCT}|fieldref": 'additional.fields["a\\"b\\\\\\\\c"]'}), output_format
    )
    assert converted == _expected(query, output_format)


# --- The forms that compiled on a tenant (#55, K1, K2 and K5) ---------------------------------------------------------


def test_the_forms_checked_on_a_tenant_in_full():
    detection = {
        'additional.fields["a"]': "x",
        'additional.fields["b"]|re': "^x",
        'target.labels["c"]|neq': "x",
        'target.resource.attribute.labels["d"]': None,
        'security_result.detection_fields["e"]|contains': "x",
        'additional.fields["f"]|cidr': "10.0.0.0/8",
        'additional.fields["a\\"b\\\\c"]': "x",
        'additional.fields["g"]|fieldref': "target.hostname",
    }
    fields = ['additional.fields["a"]', 'target.labels["c"]']
    [search] = new_backend().convert(_rules(detection, fields=fields), "default")
    assert search == (
        'additional.fields["a"] = "x" nocase AND additional.fields["b"] = /^x/ AND target.labels["c"] != "x" nocase '
        'AND target.resource.attribute.labels["d"] = "" AND security_result.detection_fields["e"] = /x/ nocase AND '
        'net.ip_in_range_cidr(additional.fields["f"], "10.0.0.0/8") AND additional.fields["a\\"b\\\\c"] = "x" nocase '
        'AND (additional.fields["g"] = target.hostname nocase AND additional.fields["g"] != "")'
    )
    [rule] = new_backend().convert(_rules(detection, fields=fields), "yara_l")
    assert rule == (
        "rule map_fields {\n"
        "  meta:\n"
        '    rule_name = "Map fields"\n'
        '    fields = "$event1.additional.fields[\\"a\\"], $event1.target.labels[\\"c\\"]"\n\n'
        "  events:\n"
        '    $event1.additional.fields["a"] = "x" nocase AND $event1.additional.fields["b"] = /^x/ AND '
        '$event1.target.labels["c"] != "x" nocase AND $event1.target.resource.attribute.labels["d"] = "" AND '
        '$event1.security_result.detection_fields["e"] = /x/ nocase AND '
        'net.ip_in_range_cidr($event1.additional.fields["f"], "10.0.0.0/8") AND '
        '$event1.additional.fields["a\\"b\\\\c"] = "x" nocase AND '
        '($event1.additional.fields["g"] = $event1.target.hostname nocase AND $event1.additional.fields["g"] != "")\n\n'
        "  outcome:\n"
        '    $field_additional_fields_a_ = array_distinct($event1.additional.fields["a"])\n'
        '    $field_target_labels_c_ = array_distinct($event1.target.labels["c"])\n\n'
        "  condition:\n"
        "    $event1\n"
        "}"
    )


# --- Refused names ----------------------------------------------------------------------------------------------------

# Names whose text can't be written into a query, whatever pipeline is used.
BAD_TEXT = {
    "empty key": 'additional.fields[""]',
    "no key": "additional.fields[]",
    "single quotes": "additional.fields['k']",
    "no quotes": "additional.fields[k]",
    "index": "additional.fields[0]",
    "two keys": 'additional.fields["a"]["b"]',
    "two keys in one bracket": 'additional.fields["a", "b"]',
    "text after the key": 'additional.fields["a"].b',
    "text after the bracket": 'additional.fields["a"]b',
    "space before the bracket": 'additional.fields ["a"]',
    "space in the bracket": 'additional.fields[ "a"]',
    "no field": '["a"]',
    "dot before the bracket": 'additional.fields.["a"]',
    "no closing quote": 'additional.fields["a]',
    "no opening quote": 'additional.fields[a"]',
    "no closing bracket": 'additional.fields["a"',
    "another character for the closing bracket": 'additional.fields["a")',
    "one quote": 'additional.fields["]',
    "escaped closing quote": 'additional.fields["a\\"]',
    "escape that isn't needed": 'additional.fields["a\\nb"]',
    "unescaped quote": 'additional.fields["a"b"]',
    "condition in the key": 'additional.fields["a"] = "x" OR principal.hostname["b"]',
    "comment after the key": 'additional.fields["a"]//"]',
    "escaped backslash, then a quote": 'additional.fields["a\\\\" OR target.labels["b"]',
    "condition before the bracket": 'principal.hostname = "x" OR additional.fields["a"]',
    "line feed": 'additional.fields["a\nb"]',
    "escaped line feed": 'additional.fields["a\\\nb"]',
    "line separator": 'additional.fields["a\u2028b"]',
    "lone surrogate": 'additional.fields["a\ud800b"]',
    "line feed at the end": 'additional.fields["a"]\n',
}

# Names that could be written, but whose field takes no key.
NOT_A_MAP = {
    "string field": 'principal.hostname["k"]',
    "number field": 'target.port["k"]',
    "repeated string field": 'target.ip["k"]',
    "message field": 'target.process["k"]',
    "event field": 'principal["k"]',
    "Struct without fields": 'additional["k"]',
    "Struct field without fields": 'target.url_metadata.html_meta["k"]',
    "Label with fields": 'target.labels.fields["k"]',
    "Label's own key": 'target.labels.key["k"]',
    "fields after a message": 'target.process.fields["k"]',
    "fields after an event field with fields": 'principal.fields["k"]',
    "fields twice": 'additional.fields.fields["k"]',
    "another name after an event field": 'additional.entries["k"]',
    "another name after a Struct field": 'target.url_metadata.html_meta.entries["k"]',
    "map from text to numbers": 'target.file.pe_file.resources_type_count["k"]',
    "data access label": 'metadata.base_labels.ingestion_kv_labels["k"]',
    "grouped alias": 'hash["k"]',
    "unknown field": 'nosuch.fields["k"]',
    "only fields": 'fields["k"]',
    "the schema's own name": 'noun.labels["k"]',
}


@FORMATS
@pytest.mark.parametrize("name", [*BAD_TEXT.values(), *NOT_A_MAP.values()], ids=[*BAD_TEXT, *NOT_A_MAP])
def test_every_other_form_is_refused_with_the_pipeline(name: str, output_format: str):
    # The condition's own field, and the field it is compared with.
    for detection in (
        {name: "x"},
        {name: ["x", "y"]},
        {f"{name}|cidr": "10.0.0.0/8"},
        {f"{STRUCT}|fieldref": _as_value(name)},
    ):
        with pytest.raises(InvalidUDMFieldError) as error:
            new_backend().convert(_rules(detection), output_format)
        assert str(error.value) == (
            f"Field {name!r} isn't a UDM field, and the secops_udm pipeline didn't map it to one"
        )


def test_a_map_field_without_a_key_is_refused():
    with pytest.raises(InvalidUDMFieldError) as error:
        new_backend().convert(_rules({"additional.fields": "x"}))
    assert str(error.value) == (
        "Field 'additional.fields' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
    )


@FORMATS
@pytest.mark.parametrize("name", BAD_TEXT.values(), ids=BAD_TEXT)
def test_a_name_that_could_change_the_query_is_refused_without_a_pipeline(name: str, output_format: str):
    written = name if output_format == "default" else f"$event1.{name}"
    for detection in (
        {name: "x"},
        {name: ["x", "y"]},
        {f"{name}|cidr": "10.0.0.0/8"},
        {f"{STRUCT}|fieldref": _as_value(name)},
    ):
        with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
            SecOpsBackend(ProcessingPipeline()).convert(_rules(detection), output_format)
        assert str(error.value) == f"Field name {written!r} can't be used in a SecOps query: {NAME_RULE}"


@pytest.mark.parametrize("name", BAD_TEXT.values(), ids=BAD_TEXT)
def test_the_writer_outside_the_query_refuses_the_same_names(name: str):
    with pytest.raises(SigmaTransformationError) as error:
        event_field(1, name)
    assert str(error.value) == f"Field name {name!r} can't be written into a YARA-L rule: {NAME_RULE}"


def test_without_a_pipeline_only_the_text_of_a_name_is_checked():
    # The schema isn't asked, as for any other name: this field isn't a map.
    converted = SecOpsBackend(ProcessingPipeline()).convert(_rules({'no.such["k"]': "x"}))
    assert converted == ['no.such["k"] = "x" nocase']


# --- Keys that try to end their quotes --------------------------------------------------------------------------------


@FORMATS
@pytest.mark.parametrize(
    ("key", "written"),
    [
        ('"] = "x" OR principal.hostname["', '\\"] = \\"x\\" OR principal.hostname[\\"'),
        ('"', '\\"'),
        ("\\", "\\\\"),
        ('\\"', '\\\\\\"'),
        ("//", "//"),
        ("/* x", "/* x"),
        ("$event2.principal.ip", "$event2.principal.ip"),
        (") OR (", ") OR ("),
        ("}\u00a0rule x {", "}\u00a0rule x {"),
    ],
)
def test_a_key_stays_inside_its_quotes(key: str, written: str, output_format: str):
    field = f'additional.fields["{written}"]'
    assert split_map_key(field) == ("additional.fields", key)
    name = field if output_format == "default" else f"$event1.{field}"
    # The backend's rule form is checked too, by a reader that has its own idea of where a string ends.
    converted = new_backend().convert(_rules({field: "v"}), output_format)
    assert converted == _expected(f'{name} = "v" nocase', output_format)
    # The evaluator reads one condition, on the whole field.
    query = compile_query(f'{name} = "v" nocase')
    assert query.bare == {field}
    assert (query({field: "V"}), query({field: "x"})) == (True, False)


@pytest.mark.parametrize(
    "name",
    [
        "a." * 200_000,
        "a" * 200_000 + '["',
        'a["' + "\\" * 200_001 + '"]',
        'a["' + '\\"' * 200_000,
        "[" * 200_000 + '"]',
        'a["' + '"]["' * 100_000 + '"]',
    ],
    ids=["dots", "field", "backslashes", "escaped quotes", "brackets", "keys"],
)
def test_a_very_long_name_is_refused(name: str):
    # Work that grew with the square of the length would take hours here.
    assert is_field_name(name) is False
    assert udm_field_type(name, SCHEMA) is None


# --- Which fields are maps --------------------------------------------------------------------------------------------

STRING = UDMFieldType("string", "string")

# Every field in the schema of type Struct or Label, by the type that has it, copied from Google's field list. The two
# without a type are event fields.
STRUCT_FIELDS = {
    ("", "additional"),
    ("", "extracted"),
    ("metadata", "structured_fields"),
    ("ssl_certificate", "cert_extensions"),
    ("url", "html_meta"),
    ("url", "last_http_response_cookies"),
    ("url", "last_http_response_headers"),
}
LABEL_FIELDS = {
    ("metadata", "ingestion_labels"),
    ("noun", "labels"),
    ("security_result", "rule_labels"),
    ("security_result", "detection_fields"),
    ("security_result", "outcomes"),
    ("asset", "labels"),
    ("attribute", "labels"),
    ("file_metadata_pe", "resources_type_count_str"),
    ("file_metadata_pe", "resources_language_count_str"),
}


def test_every_map_field_of_the_schema_takes_a_key_and_no_other_field_does():
    reached: set[tuple[str, str]] = set()
    checked = 0
    # A path in the schema, the type that has its last field, that field, and the type name of the fields below it.
    paths: list[tuple[str, str, str, str]] = [
        *((noun, "", noun, "noun") for noun in SCHEMA["Nouns"]),
        *((name, "", name, name) for name in SCHEMA["TopLevelFields"] if name not in {"noun", *SCHEMA["Nouns"]}),
    ]
    seen: set[str] = set()
    while paths:
        path, owner, field, type_name = paths.pop()
        checked += 1
        is_label, is_struct = (owner, field) in LABEL_FIELDS, (owner, field) in STRUCT_FIELDS
        assert udm_field_type(f'{path}["k"]', SCHEMA) == (STRING if is_label else None), path
        assert udm_field_type(f'{path}.fields["k"]', SCHEMA) == (STRING if is_struct else None), path
        # A map gives one value, also under a repeated field.
        assert not is_repeated(f'{path}["k"]', SCHEMA) and not is_repeated(f'{path}.fields["k"]', SCHEMA)
        if is_label or is_struct:
            reached.add((owner, field))
        # Each type's fields once, and each event field's own.
        if owner and type_name in seen:
            continue
        seen.add(type_name)
        level = SCHEMA["Subtypes"].get(type_name) or SCHEMA["TopLevelFields"].get(type_name, {})
        paths += [(f"{path}.{name}", type_name, name, str(of).removeprefix("@")) for name, of in level.items()]
    assert reached == LABEL_FIELDS | STRUCT_FIELDS
    assert checked > 1000


def test_the_fields_of_a_label_stay_as_they_are():
    assert udm_field_type("target.labels.key", SCHEMA) == udm_field_type("target.labels.value", SCHEMA) == STRING
    assert new_backend().convert(_rules({"principal.labels.key": "x"})) == ['principal.labels.key = "x" nocase']


# --- outcome: ---------------------------------------------------------------------------------------------------------


def test_two_keys_with_the_same_variable_name_get_different_ones():
    fields = ['additional.fields["a.b"]', 'additional.fields["a b"]', 'additional.fields["a.b"]']
    [converted] = new_backend().convert(_rules({STRUCT: "x"}, fields=fields), "yara_l")
    assert converted == (
        'rule map_fields {\n  meta:\n    rule_name = "Map fields"\n'
        '    fields = "$event1.additional.fields[\\"a.b\\"], $event1.additional.fields[\\"a b\\"], '
        '$event1.additional.fields[\\"a.b\\"]"\n\n'
        '  events:\n    $event1.additional.fields["k"] = "x" nocase\n\n'
        '  outcome:\n    $field_additional_fields_a_b_ = array_distinct($event1.additional.fields["a.b"])\n'
        '    $field_additional_fields_a_b__2 = array_distinct($event1.additional.fields["a b"])\n\n'
        "  condition:\n    $event1\n}"
    )


# --- Correlation rules ------------------------------------------------------------------------------------------------


def test_a_map_field_is_a_group_and_a_counted_field():
    text = correlation(
        type="value_count",
        group_by="['target.labels[\"team\"]']",
        condition="{field: 'additional.fields[\"pod\"]', gte: 5}",
        extra="fields: ['additional.fields[\"zone\"]']\n",
    )
    assert convert(LOGIN, text) == [
        expected_rule(
            [
                LOGIN_TYPES,
                LOGIN_QUERY,
                '$event1.additional.fields["pod"] != ""',
                '$group_target_labels_team_ = $event1.target.labels["team"]',
            ],
            "$event1 and $value_count >= 5",
            match="$group_target_labels_team_ over 5m",
            outcome=[
                '$value_count = count_distinct($event1.additional.fields["pod"])',
                '$field_additional_fields_zone_ = array_distinct($event1.additional.fields["zone"])',
            ],
            meta=['fields = "$event1.additional.fields[\\"zone\\"]"'],
        )
    ]


def test_group_names_that_would_be_the_same_get_different_ones():
    groups = "['additional.fields[\"a.b\"]', 'additional.fields[\"a b\"]']"
    assert convert(LOGIN, correlation(group_by=groups)) == [
        expected_rule(
            [
                LOGIN_TYPES,
                LOGIN_QUERY,
                '$group_additional_fields_a_b_ = $event1.additional.fields["a.b"]',
                '$group_additional_fields_a_b__2 = $event1.additional.fields["a b"]',
            ],
            "#event1 >= 10",
            match="$group_additional_fields_a_b_, $group_additional_fields_a_b__2 over 5m",
        )
    ]


def test_aliases_join_a_map_field_with_another_field_of_the_next_event():
    # The base rules' own conditions on map fields get each event's variable, and a key that names one stays as it is.
    login = LOGIN.replace("condition:", "more: {'additional.fields[\"$event1.x\"]|cidr': 10.0.0.0/8}\n  condition:")
    login = login.replace("condition: sel", "condition: sel and more")
    process = PROCESS.replace("CommandLine: whoami", "'additional.fields[\"$event1.x\"]|fieldref': target.hostname")
    text = correlation(
        type="temporal_ordered",
        rules="[login, process]",
        group_by="[pod]",
        condition="login and process",
        more="  aliases:\n    pod:\n      login: 'additional.fields[\"pod\"]'\n      process: target.hostname\n",
    )
    assert convert(login, process, text) == [
        expected_rule(
            [
                LOGIN_TYPES,
                f'{LOGIN_QUERY} AND net.ip_in_range_cidr($event1.additional.fields["$event1.x"], "10.0.0.0/8")',
                '$group_pod = $event1.additional.fields["pod"]',
                *for_event(2, PROCESS_TYPES),
                '($event2.additional.fields["$event1.x"] = $event2.target.hostname nocase AND '
                '$event2.additional.fields["$event1.x"] != "")',
                "$group_pod = $event2.target.hostname",
                in_order(1),
            ],
            "$event1 and $event2",
            match="$group_pod over 5m",
        )
    ]


@pytest.mark.parametrize(
    ("changes", "described"),
    [
        ({"group_by": "['target.hostname[\"k\"]']"}, "The group-by field 'target.hostname[\"k\"]'"),
        (
            {"type": "value_count", "condition": "{field: 'target.hostname[\"k\"]', gte: 5}"},
            "The condition's field 'target.hostname[\"k\"]'",
        ),
    ],
)
def test_a_correlation_field_that_isnt_a_map_is_refused(changes: dict[str, str], described: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        convert(LOGIN, correlation(**changes))
    assert str(error.value) == (
        f"{described} (in the rule 'login') isn't a UDM field, and the pipeline didn't map it to one"
    )


def test_a_map_field_isnt_joined_with_a_number():
    text = correlation(
        type="temporal",
        rules="[process, network]",
        group_by="[x]",
        condition="process and network",
        more="  aliases:\n    x:\n      process: 'additional.fields[\"port\"]'\n      network: target.port\n",
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        convert(PROCESS, NETWORK, text)
    assert str(error.value) == (
        "The group-by field 'x' stands for fields that can't be compared: additional.fields[\"port\"] of type string "
        "in the rule 'process', and target.port of type int32 in the rule 'network'. The fields must all hold text, "
        "all hold whole numbers, or all have the same fixed list of names"
    )


def test_a_query_expression_on_a_key_that_looks_like_a_variable_is_refused_in_a_correlation_rule():
    # A known limit: the check for another event's variables also looks inside the key. The base rule alone converts.
    def pipeline() -> ProcessingPipeline:
        return ProcessingPipeline(
            [ProcessingItem(QueryExpressionPlaceholderTransformation(expression="{field} = {id}"))]
        )

    base = LOGIN.replace("metadata.product_event_type: '4625'", "'additional.fields[\"$x\"]|expand': '%list%'")
    [alone] = new_backend(pipeline(), prepend_metadata=False).convert(collection(base), "default")
    assert alone == 'additional.fields["$x"] = list'
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        new_backend(pipeline()).convert(collection(base, correlation()), "yara_l")
    assert str(error.value) == (
        "A query expression from the pipeline names the variable $x, so it can't be used in a correlation rule, where "
        "the rule's event can have another variable. Use {field} for the field, or write a condition on another field "
        "as a separate detection item"
    )


# --- A pipeline of the user's own -------------------------------------------------------------------------------------


def _mapping() -> ProcessingPipeline:
    # A key may hold a "|" here. In a rule's detection pySigma reads what follows it as a modifier.
    return ProcessingPipeline.from_yaml("""
name: My parser
priority: 10
transformations:
  - type: field_name_mapping
    mapping:
      CallTrace: additional.fields["CallTrace"]
      Piped: additional.fields["a|b"]
""")


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        (
            "default",
            ['additional.fields["CallTrace"] = /dbg/ nocase AND additional.fields["a|b"] = "x" nocase'],
        ),
        (
            "yara_l",
            [
                YARA_L.format(
                    '$event1.additional.fields["CallTrace"] = /dbg/ nocase AND $event1.additional.fields["a|b"] = "x" '
                    "nocase"
                )
            ],
        ),
    ],
)
def test_a_users_pipeline_can_map_a_sigma_field_to_a_map_field(output_format: str, expected: list[str]):
    backend = SecOpsBackend(_mapping() + secops_udm_pipeline())
    converted = backend.convert(_rules({"CallTrace|contains": "dbg", "Piped": "x"}), output_format)
    assert converted == expected


def test_a_pipeline_after_secops_udm_is_too_late():
    with pytest.raises(InvalidUDMFieldError) as error:
        SecOpsBackend(secops_udm_pipeline() + _mapping()).convert(_rules({"CallTrace": "x"}))
    assert str(error.value) == (
        "Field 'CallTrace' isn't a UDM field, and the secops_udm pipeline didn't map it to one: secops_udm maps it to "
        'no field, and Google\'s parser for Sysmon stores it in additional.fields["CallTrace"]. If Sysmon for Windows '
        "recorded the events, add the secops_sysmon pipeline (-p secops_sysmon). Otherwise write the UDM field your "
        "parser fills in the rule, or map CallTrace to it in a processing pipeline of your own that runs before "
        "secops_udm"
    )


def test_a_mapped_field_groups_a_correlation_rule():
    backend = SecOpsBackend(_mapping() + secops_udm_pipeline())
    assert backend.convert(collection(LOGIN, correlation(group_by="[CallTrace]")), "yara_l") == [
        expected_rule(
            [LOGIN_TYPES, LOGIN_QUERY, '$group_calltrace = $event1.additional.fields["CallTrace"]'],
            "#event1 >= 10",
            match="$group_calltrace over 5m",
        )
    ]


# --- The test helpers know the form -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "check"),
    [
        ('any $event1.security_result.detection_fields["k"] = "x"', lambda found: len(found) == 1),
        ('$event1.security_result.detection_fields["k"] = "x"', lambda found: found == []),
    ],
)
def test_the_rule_checker_refuses_any_in_front_of_a_map(line: str, check: Callable[[list[str]], bool]):
    assert check(rule_problems(YARA_L.format(line)))


def test_the_rule_checker_reads_no_second_key():
    with pytest.raises(UnreadableRule):
        rule_problems(YARA_L.format('$event1.additional.fields["a"]["b"] = "x"'))
