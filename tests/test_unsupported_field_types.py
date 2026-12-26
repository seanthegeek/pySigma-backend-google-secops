"""A condition on a field the backend can't write a value for is refused (#94).

Those are a group of fields (principal, network.dns), a time, bytes and the other types of the UDM schema that aren't
text, a number, an enumerated type or true/false. The error names the field and says why, and is the same in both
output formats. A query expression from the operator's pipeline, a timestamp modifier's own error and a field the
schema doesn't have are as before.
"""

from collections import deque
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionFieldEqualsValueExpression
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.field_types import udm_field_type
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import QueryExpressionPlaceholderTransformation
from sigma.types import SigmaString

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

GROUP = "it is a group of fields, not a value"
TIME = "it holds a time, which the backend can't compare"
BYTES = "it holds bytes, and a Sigma value doesn't say how its text stands for them"


def _other(schema_type: str) -> str:
    return f"the backend can't write a condition on a field of its type ({schema_type})"


def _message(field: str, reason: str) -> str:
    return f"The field {field!r} can't be used in a condition: {reason}"


# One field of each schema type the backend refuses, and three groups of fields: a top-level one, a nested one and one
# the schema lists no fields for.
FIELDS = {
    "top-level group": ("principal", GROUP),
    "nested group": ("network.dns", GROUP),
    "group with no fields listed": ("additional", GROUP),
    "timestamp": ("metadata.event_timestamp", TIME),
    "bytes": ("metadata.id", BYTES),
    "struct": ("metadata.structured_fields", _other("google.protobuf.struct")),
    "latlng": ("principal.location.region_coordinates", _other("google.type.latlng")),
    "interval": ("principal.user.time_off.interval", _other("google.type.interval")),
    "id": ("principal.object_reference", _other("id")),
    "id namespace": ("security_result.threat_id_namespace", _other("id.namespace")),
    "entity risk": ("extensions.entity_risk", _other("entity_risk")),
}

# The modifiers and value of a selection on the field, for every type of value.
VALUES: dict[str, tuple[str, object]] = {
    "text": ("", "abc"),
    "wildcard": ("", "a*c"),
    "cased": ("|cased", "Abc"),
    "number": ("", 5),
    "comparison": ("|gt", 5),
    "regex": ("|re", "^a"),
    "cidr": ("|cidr", "10.0.0.0/8"),
    "null": ("", None),
    "empty": ("", ""),
    "exists": ("|exists", True),
    "not exists": ("|exists", False),
    "boolean": ("", True),
    "field reference": ("|fieldref", "principal.hostname"),
    "list": ("", ["a", "b"]),
    "number list": ("", [1, 2]),
    "all list": ("|all", ["a", "b"]),
    "expansion": ("|windash", "-a"),
}


def _collection(detection: dict, condition: str) -> SigmaCollection:
    # The log source has no event types and no field mappings, so the fields are UDM names.
    return SigmaCollection.from_dicts(
        [{"title": "t", "logsource": {"product": "nosuch"}, "detection": {**detection, "condition": condition}}]
    )


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", VALUES)
@pytest.mark.parametrize("field", FIELDS)
def test_a_condition_on_the_field_is_refused(field: str, value: str, condition: str, output_format: str) -> None:
    name, reason = FIELDS[field]
    modifiers, content = VALUES[value]
    rule = _collection({"sel": {f"{name}{modifiers}": content}}, condition)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert str(error.value) == _message(name, reason)


# Every type in the schema that is neither text, a number, an enumerated type, true/false nor a group of fields. A type
# that a later schema adds fails the test below until it is listed here.
OTHER_TYPES = {
    "bytes",
    "entity_risk",
    "google.protobuf.struct",
    "google.protobuf.timestamp",
    "google.type.interval",
    "google.type.latlng",
    "id",
    "id.namespace",
}


def _refused_fields() -> list[tuple[str, str, str]]:
    """Every group and other-typed field of the bundled schema, with its kind and schema type.

    The schema is recursive, so this walks it breadth first and goes into each type of Subtypes once.
    """
    schema = SecOpsBackend.udm_schema
    # The nouns share the fields under "noun", so one of them stands for all.
    noun = schema["Nouns"][0]
    top = {(noun if name == "noun" else name): fields for name, fields in schema["TopLevelFields"].items()}
    found = [(name, "message", "message") for name in top]
    queue = deque(top.items())
    visited: set[str] = set()
    while queue:
        prefix, fields = queue.popleft()
        for part, declared in (fields or {}).items():
            name = f"{prefix}.{part}"
            field_type = udm_field_type(name, schema)
            assert field_type is not None, name
            if field_type.kind in ("message", "other"):
                found.append((name, field_type.kind, field_type.schema_type))
            if isinstance(declared, dict):
                queue.append((name, declared))
                continue
            subtype = declared.removeprefix("@")
            if subtype in schema["Subtypes"] and subtype not in visited:
                visited.add(subtype)
                queue.append((name, schema["Subtypes"][subtype]))
    return found


def test_every_group_and_other_typed_field_in_the_schema_is_refused() -> None:
    fields = _refused_fields()
    assert [name for name, kind, _ in fields if kind == "message"]
    assert {schema_type for _, kind, schema_type in fields if kind == "other"} == OTHER_TYPES
    reasons = {"google.protobuf.timestamp": TIME, "bytes": BYTES}
    backend = SecOpsBackend()
    for name, kind, schema_type in fields:
        reason = GROUP if kind == "message" else reasons.get(schema_type, _other(schema_type))
        condition = ConditionFieldEqualsValueExpression(name, SigmaString("a"))
        with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
            backend.convert_condition(condition, ConversionState())
        assert str(error.value) == _message(name, reason)


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("default", 'bytes.to_base64(metadata.id) = "a"'),
        (
            "yara_l",
            'rule sigma_t {\n  meta:\n    rule_name = "t"\n\n  events:\n'
            '    (bytes.to_base64($event1.metadata.id) = "a")\n\n  condition:\n    $event1\n}',
        ),
    ],
)
def test_a_query_expression_from_the_operators_pipeline_is_still_written(output_format: str, expected: str) -> None:
    expression = QueryExpressionPlaceholderTransformation(expression='bytes.to_base64({field}) = "{id}"')
    pipeline = secops_udm_pipeline() + ProcessingPipeline(items=[ProcessingItem(expression)])
    rule = _collection({"sel": {"metadata.id|expand": "%a%"}}, "sel")
    assert SecOpsBackend(pipeline).convert(rule, output_format) == [expected]


@FORMATS
def test_a_timestamp_modifier_keeps_its_own_error(output_format: str) -> None:
    rule = _collection({"sel": {"metadata.event_timestamp|hour": 6}}, "sel")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule, output_format)
    assert str(error.value) == "The SecOps backend doesn't support the timestamp modifier |hour"


def test_a_field_the_schema_does_not_have_keeps_the_general_writers() -> None:
    # Without the SecOps pipeline no field name is checked against the schema.
    rule = _collection({"sel": {"metadata.nosuch": "abc"}}, "sel")
    assert SecOpsBackend().convert(rule) == ['metadata.nosuch = "abc" nocase']


def test_the_seconds_of_a_timestamp_are_still_an_unknown_field() -> None:
    rule = _collection({"sel": {"metadata.event_timestamp.seconds": 5}}, "sel")
    with pytest.raises(InvalidUDMFieldError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(rule)
    assert str(error.value) == (
        "Field 'metadata.event_timestamp.seconds' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
    )


@FORMATS
def test_collect_errors_skips_the_rule_and_converts_the_next_one(tmp_path: Path, output_format: str) -> None:
    rule = "title: {title}\nstatus: test\nlogsource:\n    product: nosuch\ndetection:\n    sel:\n        {sel}\n"
    bad = tmp_path / "bad.yml"
    bad.write_text(rule.format(title="bad", sel="metadata.id: AAAA") + "    condition: sel\n", encoding="utf-8")
    good = tmp_path / "good.yml"
    good.write_text(rule.format(title="good", sel="principal.hostname: h") + "    condition: sel\n", encoding="utf-8")
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    queries = backend.convert(SigmaCollection.load_ruleset([bad, good]), output_format)
    expected = {
        "default": 'principal.hostname = "h" nocase',
        "yara_l": 'rule sigma_good {\n  meta:\n    rule_name = "good"\n    status = "test"\n\n  events:\n'
        '    $event1.principal.hostname = "h" nocase\n\n  condition:\n    $event1\n}',
    }
    assert queries == [expected[output_format]]
    [(failed, error)] = backend.errors
    assert failed.title == "bad"
    assert str(error) == f"{_message('metadata.id', BYTES)} in {bad}"
