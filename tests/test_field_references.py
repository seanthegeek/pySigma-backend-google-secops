"""Comparing two fields of one event with |fieldref (#118), and mapping both of its fields (#65).

In Sigma a field that isn't set equals nothing, and an unset text field reads as "", so the backend adds conditions for
a field that isn't set.
test_the_query_finds_what_the_rule_means runs with both answers of `!=` for an event where only one field is set.
"""

import itertools
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionFieldEqualsValueExpression
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.event_types import FIELD_GROUP_PRECEDENCE, PRODUCT_SOURCES, EventSource
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.pipelines.secops.transformations import _EVENT_SOURCE_ATTRIBUTE, EventTypeFieldMappingTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaRule
from sigma.types import SigmaFieldReference
from tests.correlation_helpers import (
    GROUP_LINE,
    LOGIN,
    LOGIN_EVENTS,
    convert,
    correlation,
    expected_rule,
    for_event,
    in_order,
    new_backend,
)
from tests.query_oracle import Event, compile_query, has_or_outside_parentheses, sigma_matches

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])

PROCESS = {"category": "process_creation", "product": "windows"}
# No event types and no field mappings but the common ones.
UNKNOWN = {"product": "nosuch"}

USER = "target.user.userid"
PARENT = "principal.user.userid"
COMMAND = "target.process.command_line"


def _rules(selection: Any, condition: str = "sel", logsource: dict[str, str] = PROCESS) -> SigmaCollection:
    detection = {"sel": selection, "other": {"CommandLine": "x"}, "condition": condition}
    if "other" not in condition:
        del detection["other"]
    return SigmaCollection.from_dicts([{"title": "Two fields", "logsource": logsource, "detection": detection}])


def _query(
    selection: Any, condition: str = "sel", output_format: str = "default", logsource: dict[str, str] = PROCESS
) -> str:
    """The query without its event types: in YARA-L the last line of events:, in a rule whose form is checked."""
    backend = new_backend(prepend_metadata=False)
    [converted] = backend.convert(_rules(selection, condition, logsource), output_format)
    if output_format == "default":
        return converted
    before, _, after = converted.partition("\n  events:\n    ")
    line, _, rest = after.partition("\n")
    assert (before, rest) == (
        'rule two_fields {\n  meta:\n    rule_name = "Two fields"\n',
        "\n  condition:\n    $event1\n}",
    )
    return line


def _same(first: str, second: str, end: str = " nocase") -> str:
    return f'({first} = {second}{end} AND {first} != "")'


def _different(first: str, second: str, end: str = " nocase") -> str:
    return f'({first} != {second}{end} OR {first} = "" OR {second} = "")'


# --- What is written -------------------------------------------------------------------------------------------------


def test_the_text_of_both_forms():
    """The two texts in full, once, without the helpers the other tests use."""
    assert _query({"User|fieldref": "ParentUser"}) == (
        '(target.user.userid = principal.user.userid nocase AND target.user.userid != "")'
    )
    assert _query({"User|fieldref": "ParentUser"}, "not sel") == (
        '(target.user.userid != principal.user.userid nocase OR target.user.userid = "" OR principal.user.userid = "")'
    )
    assert _query({"User|fieldref": "ParentUser"}, "sel", "yara_l") == (
        '($event1.target.user.userid = $event1.principal.user.userid nocase AND $event1.target.user.userid != "")'
    )
    assert _query({"User|fieldref": "ParentUser"}, "not sel", "yara_l") == (
        "($event1.target.user.userid != $event1.principal.user.userid nocase OR "
        '$event1.target.user.userid = "" OR $event1.principal.user.userid = "")'
    )


LIST = {"User|fieldref": ["ParentUser", "CommandLine"]}
ALL = {"User|fieldref|all": ["ParentUser", "CommandLine"]}
OTHER = f'{COMMAND} = "x" nocase'
# The selection, the condition, and the query in the default format.
WRITTEN: dict[str, tuple[Any, str, str]] = {
    "neq": ({"User|fieldref|neq": "ParentUser"}, "sel", _different(USER, PARENT)),
    "not neq": ({"User|fieldref|neq": "ParentUser"}, "not sel", _same(USER, PARENT)),
    "not not": ({"User|fieldref": "ParentUser"}, "not (not sel)", _same(USER, PARENT)),
    "cased": ({"User|cased|fieldref": "ParentUser"}, "sel", _same(USER, PARENT, "")),
    "not cased": ({"User|cased|fieldref": "ParentUser"}, "not sel", _different(USER, PARENT, "")),
    "list": (LIST, "sel", f"({_same(USER, PARENT)} OR {_same(USER, COMMAND)})"),
    "not list": (LIST, "not sel", f"{_different(USER, PARENT)} AND {_different(USER, COMMAND)}"),
    "all": (ALL, "sel", f"{_same(USER, PARENT)} AND {_same(USER, COMMAND)}"),
    # A negated condition that is part of an OR gets a second pair of parentheses, as any other negated one does.
    "not all": (ALL, "not sel", f"({_different(USER, PARENT)}) OR ({_different(USER, COMMAND)})"),
    "and": ({"User|fieldref": "ParentUser"}, "other and sel", f"{OTHER} AND {_same(USER, PARENT)}"),
    "and not": ({"User|fieldref": "ParentUser"}, "other and not sel", f"{OTHER} AND {_different(USER, PARENT)}"),
    "or": ({"User|fieldref": "ParentUser"}, "other or sel", f"{OTHER} OR {_same(USER, PARENT)}"),
    "or not": ({"User|fieldref": "ParentUser"}, "other or not sel", f"{OTHER} OR ({_different(USER, PARENT)})"),
    "next to a value": (
        [{"User|fieldref": "ParentUser"}, {"User": "x"}],
        "sel",
        f'({_same(USER, PARENT)} OR {USER} = "x" nocase)',
    ),
    "UDM names": ({f"{USER}|fieldref": PARENT}, "sel", _same(USER, PARENT)),
}


@pytest.mark.parametrize("case", WRITTEN)
def test_the_query(case: str):
    selection, condition, expected = WRITTEN[case]
    assert _query(selection, condition) == expected


@pytest.mark.parametrize("case", WRITTEN)
def test_the_rule(case: str):
    selection, condition, expected = WRITTEN[case]
    for field in (USER, PARENT, COMMAND):
        expected = expected.replace(field, f"$event1.{field}")
    # Parentheses around the line only where the text has an OR outside them (#102).
    if has_or_outside_parentheses(expected):
        expected = f"({expected})"
    assert _query(selection, condition, "yara_l") == expected


def test_the_event_type_prefix_adds_no_parentheses():
    [query] = new_backend().convert(_rules({"User|fieldref": "ParentUser"}, "not sel"))
    assert query == f'metadata.event_type = "PROCESS_LAUNCH" AND {_different(USER, PARENT)}'


def test_pysigmas_method_for_a_field_reference_writes_the_same_text():
    # The backend's own writer doesn't call it, but it is public.
    condition = ConditionFieldEqualsValueExpression(USER, SigmaFieldReference(PARENT))
    backend = SecOpsBackend(ProcessingPipeline())
    assert backend.convert_condition_field_eq_field(condition, ConversionState()) == _same(USER, PARENT)


# --- Correlation rules -----------------------------------------------------------------------------------------------

CROSS_USER = """
title: Cross user
name: cross_user
logsource: {category: process_creation, product: windows}
detection:
  sel: {User|fieldref: ParentUser}
  condition: SEL
"""


@pytest.mark.parametrize(("condition", "text"), [("sel", _same), ("not sel", _different)])
def test_both_fields_get_the_event_variable_of_the_rule_in_a_correlation_rule(condition: str, text: Any):
    base = CROSS_USER.replace("SEL", condition)
    *_, rule = convert(LOGIN, base, correlation("temporal_ordered", "[login, cross_user]", condition="{gte: 2}"))
    process = '$event1.metadata.event_type = "PROCESS_LAUNCH"'
    second = for_event(2, process, text(f"$event1.{USER}", f"$event1.{PARENT}"), GROUP_LINE)
    assert rule == expected_rule([*LOGIN_EVENTS, *second, in_order(1)], "$event1 and $event2")


# --- What is refused -------------------------------------------------------------------------------------------------

GROUPED = "it is a grouped field, which stands for several UDM fields"
NOT_TEXT = "it isn't a text field"
SEVERAL = "it can hold several values in one event"
ONLY_EQUAL = (
    "A field reference (|fieldref) can't be combined with |contains, |startswith or |endswith: the SecOps backend only "
    "compares whether two fields are equal"
)
ONE_VALUE = (
    "A field reference (|fieldref) can't be combined with a modifier that makes several values of one, such as |windash"
)


def _cannot_compare(field: str, reason: str) -> str:
    return f"The field {field!r} can't be compared with another field (|fieldref): {reason}"


def _own(field: str, schema_type: str) -> str:
    return (
        f"A field reference (|fieldref) can't be used on the numeric field {field!r} ({schema_type}): the SecOps "
        "backend writes only numbers, strings of decimal digits, comparisons with a number, null, an empty string and "
        "exists on a numeric field"
    )


def _one_field(field: str) -> str:
    return f"The fields can't be compared (|fieldref): both are {field!r} in UDM"


H = "principal.hostname"
# The selection and the whole message, the same in both formats.
REFUSED: dict[str, tuple[dict[str, Any], str]] = {
    "contains": ({f"{H}|fieldref|contains": "target.hostname"}, ONLY_EQUAL),
    "startswith": ({f"{H}|fieldref|startswith": "target.hostname"}, ONLY_EQUAL),
    "endswith": ({f"{H}|fieldref|endswith": "target.hostname"}, ONLY_EQUAL),
    "windash": ({f"{H}|windash|fieldref": "target.hostname"}, ONE_VALUE),
    "base64offset": ({f"{H}|base64offset|fieldref": "target.hostname"}, ONE_VALUE),
    "grouped first": ({"user|fieldref": H}, _cannot_compare("user", GROUPED)),
    "grouped second": ({f"{H}|fieldref": "hash"}, _cannot_compare("hash", GROUPED)),
    "grouped by its long name": ({f"{H}|fieldref": "grouped.hash"}, _cannot_compare("hash", GROUPED)),
    "both grouped": ({"ip|fieldref": "hash"}, _cannot_compare("ip", GROUPED)),
    "mapped to a grouped field": ({"Hashes|fieldref": H}, _cannot_compare("hash", GROUPED)),
    "repeated first": ({"target.file.names|fieldref": H}, _cannot_compare("target.file.names", SEVERAL)),
    "repeated second": ({f"{H}|fieldref": "target.file.names"}, _cannot_compare("target.file.names", SEVERAL)),
    "in a repeated message": (
        {f"{H}|fieldref": "intermediary.hostname"},
        _cannot_compare("intermediary.hostname", SEVERAL),
    ),
    "repeated, then grouped": ({"target.ip|fieldref": "ip"}, _cannot_compare("target.ip", SEVERAL)),
    "grouped, then repeated": ({"ip|fieldref": "target.ip"}, _cannot_compare("ip", GROUPED)),
    "number second": ({f"{H}|fieldref": "target.port"}, _cannot_compare("target.port", NOT_TEXT)),
    "enum second": ({f"{H}|fieldref": "network.ip_protocol"}, _cannot_compare("network.ip_protocol", NOT_TEXT)),
    "bool second": ({f"{H}|fieldref": "network.is_proxy"}, _cannot_compare("network.is_proxy", NOT_TEXT)),
    "time second": (
        {f"{H}|fieldref": "metadata.event_timestamp"},
        _cannot_compare("metadata.event_timestamp", NOT_TEXT),
    ),
    "bytes second": ({f"{H}|fieldref": "metadata.id"}, _cannot_compare("metadata.id", NOT_TEXT)),
    "group of fields second": ({f"{H}|fieldref": "target"}, _cannot_compare("target", NOT_TEXT)),
    "a repeated number": (
        {f"{H}|fieldref": "network.dns.questions.type"},
        _cannot_compare("network.dns.questions.type", NOT_TEXT),
    ),
    "a number first keeps its own error": ({"target.port|fieldref": "hash"}, _own("target.port", "int32")),
    "two numbers": ({"target.port|fieldref": "principal.port"}, _own("target.port", "int32")),
    "one of a list": ({f"{H}|fieldref": ["target.hostname", "hash"]}, _cannot_compare("hash", GROUPED)),
    # The same field twice: the reasons above come first, and each is true of the field.
    "a grouped field twice": ({"hash|fieldref": "grouped.hash"}, _cannot_compare("hash", GROUPED)),
    "a repeated field twice": ({"target.ip|fieldref": "target.ip"}, _cannot_compare("target.ip", SEVERAL)),
    "a number twice": ({"target.port|fieldref": "target.port"}, _own("target.port", "int32")),
    "with contains": ({f"{H}|fieldref|contains": H}, ONLY_EQUAL),
}


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("case", REFUSED)
def test_a_comparison_that_is_refused(case: str, condition: str, output_format: str):
    selection, message = REFUSED[case]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(_rules(selection, condition, UNKNOWN), output_format)
    assert str(error.value) == message


IMAGE = "principal.process.file.full_path"
REGISTRY = {"category": "registry_event", "product": "windows"}
# The selection, the log source, and the UDM field that both names stand for.
ONE_FIELD: dict[str, tuple[dict[str, Any], dict[str, str], str]] = {
    "mapped to one field": ({"ParentImage|fieldref": "ParentProcessImage"}, PROCESS, IMAGE),
    "one from the common mappings": ({"User|fieldref": "TargetUserName"}, PROCESS, USER),
    "no registry rename": ({"TargetObject|fieldref": "NewName"}, REGISTRY, "target.registry.registry_key"),
    "written twice": ({"User|fieldref": "User"}, PROCESS, USER),
    "UDM name written twice": ({f"{H}|fieldref": H}, UNKNOWN, H),
    "a Sigma name and its UDM name": ({"User|fieldref": USER}, PROCESS, USER),
    "cased": ({"ParentImage|cased|fieldref": "ParentProcessImage"}, PROCESS, IMAGE),
    "neq": ({"ParentImage|fieldref|neq": "ParentProcessImage"}, PROCESS, IMAGE),
    "last of a list": ({"ParentImage|fieldref": ["User", "ParentProcessImage"]}, PROCESS, IMAGE),
    "first of a list": ({"ParentImage|fieldref": ["ParentProcessImage", "User"]}, PROCESS, IMAGE),
    "one of all": ({"ParentImage|fieldref|all": ["User", "ParentProcessImage"]}, PROCESS, IMAGE),
}


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel", "not (not sel)"])
@pytest.mark.parametrize("case", ONE_FIELD)
def test_two_names_for_one_udm_field_are_refused(case: str, condition: str, output_format: str):
    selection, logsource, field = ONE_FIELD[case]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(_rules(selection, condition, logsource), output_format)
    assert str(error.value) == _one_field(field)


def test_two_names_for_one_udm_field_are_refused_in_a_correlation_rule():
    base = CROSS_USER.replace("SEL", "sel").replace("ParentUser", "TargetUserName")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        convert(LOGIN, base, correlation("temporal_ordered", "[login, cross_user]", condition="{gte: 2}"))
    assert str(error.value) == _one_field(USER)


def test_the_old_and_new_name_of_a_registry_rename_are_two_fields():
    # The same two Sigma fields as in "no registry rename", but a rename's TargetObject is the old name (#68, #69).
    rename = {"EventType": "RenameKey", "TargetObject|fieldref": "NewName"}
    [query] = new_backend().convert(_rules(rename, logsource=REGISTRY))
    assert query == (
        '(metadata.event_type = "REGISTRY_CREATION" OR metadata.event_type = "REGISTRY_DELETION" OR '
        'metadata.event_type = "REGISTRY_MODIFICATION") AND metadata.event_type = "REGISTRY_MODIFICATION" AND '
        "(src.registry.registry_key = target.registry.registry_key nocase AND "
        'src.registry.registry_key != "")'
    )
    assert _query(rename, "sel", "yara_l", REGISTRY) == (
        '$event1.metadata.event_type = "REGISTRY_MODIFICATION" AND '
        "($event1.src.registry.registry_key = $event1.target.registry.registry_key nocase AND "
        '$event1.src.registry.registry_key != "")'
    )


@FORMATS
@pytest.mark.parametrize(
    ("selection", "field"),
    [
        ({"nope|fieldref": H}, "nope"),
        ({f"{H}|fieldref": "nope"}, "nope"),
        ({"nope|fieldref": "nada"}, "nope"),
        ({f"{H}|fieldref": ["target.hostname", "nope"]}, "nope"),
        # The other reasons to refuse a comparison come after this one.
        ({"target.port|fieldref": "nope"}, "nope"),
        ({"hash|fieldref": "nope"}, "nope"),
        ({f"{H}|fieldref": 'x" OR y'}, 'x" OR y'),
    ],
)
def test_a_name_that_is_no_udm_field(selection: dict[str, Any], field: str, output_format: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(_rules(selection, "sel", UNKNOWN), output_format)
    assert str(error.value) == f"Field {field!r} isn't a UDM field, and the secops_udm pipeline didn't map it to one"


@FORMATS
@pytest.mark.parametrize("selection", [{"nope|fieldref": H}, {f"{H}|fieldref": "nope"}])
def test_a_name_that_is_no_udm_field_without_the_pipeline(selection: dict[str, Any], output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(ProcessingPipeline()).convert(_rules(selection), output_format)
    assert str(error.value) == _cannot_compare("nope", "it isn't a UDM field")


@FORMATS
def test_a_refused_comparison_is_collected_with_its_file(tmp_path: Path, output_format: str):
    rule = "title: T\nlogsource: {product: nosuch}\ndetection:\n  sel: {%s}\n  condition: sel\n"
    (tmp_path / "a.yml").write_text(rule % "principal.hostname|fieldref: hash", encoding="utf-8")
    (tmp_path / "b.yml").write_text(rule % "principal.hostname|fieldref: nope", encoding="utf-8")
    backend = new_backend(collect_errors=True)
    rules = SigmaCollection.load_ruleset([tmp_path / "a.yml", tmp_path / "b.yml"])
    assert backend.convert(rules, output_format) == []
    assert [(type(error), str(error)) for _, error in backend.errors] == [
        (SigmaFeatureNotSupportedByBackendError, f"{_cannot_compare('hash', GROUPED)} in {tmp_path / 'a.yml'}"),
        (
            InvalidUDMFieldError,
            f"Field 'nope' isn't a UDM field, and the secops_udm pipeline didn't map it to one in {tmp_path / 'b.yml'}",
        ),
    ]


# --- What the query finds --------------------------------------------------------------------------------------------

# Texts that are equal, equal but for their case, and different, and "" for a field that isn't set.
TEXTS = ["a", "A", "b", ""]
EVENTS: list[Event] = [
    {USER: user, PARENT: parent, COMMAND: command} for user, parent, command in itertools.product(TEXTS, repeat=3)
]
SELECTIONS: list[Any] = [
    {"User|fieldref": "ParentUser"},
    {"User|cased|fieldref": "ParentUser"},
    {"User|fieldref|neq": "ParentUser"},
    {"User|fieldref": "ParentUser", "ParentUser|fieldref": "CommandLine"},
    LIST,
    ALL,
]
CONDITIONS = ["sel", "not sel", "other and sel", "other and not sel", "other or not sel", "not (other or not sel)"]


def _differences(selection: Any, condition: str, output_format: str, unset_differs: bool, without: str = "") -> int:
    """On how many events the rule and its query, with the text `without` taken out, give different answers."""
    query = _query(selection, condition, output_format)
    assert without in query
    evaluate = compile_query(query.replace(without, ""), unset_differs=unset_differs)
    rules = _rules(selection, condition)
    SecOpsBackend(secops_udm_pipeline()).convert(rules, "default")
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    tree = rule.detection.parsed_condition[0].parsed
    return sum(evaluate(event) != sigma_matches(tree, event) for event in EVENTS)


# Whether a != b holds when only one field is set. The query must be right either way.
MODELS = pytest.mark.parametrize(
    ("output_format", "unset_differs"), [("default", False), ("default", True), ("yara_l", False), ("yara_l", True)]
)


@MODELS
@pytest.mark.parametrize("condition", CONDITIONS)
@pytest.mark.parametrize("selection", SELECTIONS, ids=str)
def test_the_query_finds_what_the_rule_means(selection: Any, condition: str, output_format: str, unset_differs: bool):
    assert _differences(selection, condition, output_format, unset_differs) == 0


@pytest.mark.parametrize(
    ("condition", "without"),
    [("sel", f' AND {USER} != ""'), ("not sel", f' OR {USER} = ""'), ("not sel", f' OR {PARENT} = ""')],
)
def test_each_condition_for_an_unset_field_is_needed(condition: str, without: str):
    assert _differences({"User|fieldref": "ParentUser"}, condition, "default", False, without) > 0


@pytest.mark.parametrize(
    ("event", "same", "different"),
    [
        ({USER: "a", PARENT: "A"}, True, False),
        ({USER: "a", PARENT: "b"}, False, True),
        # With unset_differs left at its default, != doesn't hold when only one field is set.
        ({USER: "a", PARENT: ""}, False, False),
        ({USER: "", PARENT: "b"}, False, False),
        ({USER: "", PARENT: ""}, True, False),
    ],
)
def test_how_the_evaluator_reads_two_fields(event: Event, same: bool, different: bool):
    assert compile_query(f"{USER} = {PARENT} nocase")(event) is same
    assert compile_query(f"{USER} != {PARENT} nocase")(event) is different


# --- Mapping both fields (#65) ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("logsource", "selection", "expected"),
    [
        # EventID is mapped only by the common mappings, and Image by the process mappings.
        (
            PROCESS,
            {"EventID|fieldref": "Image"},
            _same("metadata.product_event_type", "target.process.file.full_path"),
        ),
        (
            PROCESS,
            {"Image|fieldref": "EventID"},
            _same("target.process.file.full_path", "metadata.product_event_type"),
        ),
        # Both only by the common mappings, with other mappings and without.
        (
            PROCESS,
            {"SubjectUserName|fieldref": "TargetUserName"},
            _same("principal.user.userid", "target.user.userid"),
        ),
        (
            UNKNOWN,
            {"SubjectUserName|fieldref": "TargetUserName"},
            _same("principal.user.userid", "target.user.userid"),
        ),
        # A field from each group with one that only the common mappings have, in both positions.
        (
            {"category": "network_connection", "product": "windows"},
            {"User|fieldref": "EventID"},
            _same("principal.user.userid", "metadata.product_event_type"),
        ),
        (
            {"category": "file_event", "product": "windows"},
            {"EventID|fieldref": "ObjectName"},
            _same("metadata.product_event_type", "target.file.full_path"),
        ),
        (
            {"category": "registry_set", "product": "windows"},
            {"Details|fieldref": "EventID"},
            _same("target.registry.registry_value_data", "metadata.product_event_type"),
        ),
        (
            {"category": "registry_rename", "product": "windows"},
            {"TargetObject|fieldref": "NewName"},
            _same("src.registry.registry_key", "target.registry.registry_key"),
        ),
    ],
)
def test_both_fields_are_mapped(logsource: dict[str, str], selection: dict[str, str], expected: str):
    assert _query(selection, logsource=logsource) == expected


def test_both_fields_are_mapped_in_a_login_rule():
    # No log source has the authentication mappings, so the rule names its event type.
    rule = {
        "title": "Two fields",
        "logsource": UNKNOWN,
        "event_types": "USER_LOGIN",
        "detection": {"sel": {"EventID|fieldref": "TargetServerName"}, "condition": "sel"},
    }
    [query] = new_backend(prepend_metadata=False).convert(SigmaCollection.from_dicts([rule]))
    assert query == _same("metadata.product_event_type", "target.hostname")


def _mapped_by(mapping: dict[str | None, str | list[str]]) -> ProcessingPipeline:
    return ProcessingPipeline([ProcessingItem(FieldMappingTransformation(mapping))])


def test_a_field_that_a_step_maps_to_several_names():
    def query(mapping: dict[str | None, str | list[str]]) -> str:
        backend = SecOpsBackend(_mapped_by(mapping) + secops_udm_pipeline(prepend_metadata=False))
        [converted] = backend.convert(_rules({"First|fieldref": "Second"}))
        return converted

    assert query({"First": [USER, COMMAND], "Second": PARENT}) == (
        f"({_same(USER, PARENT)} OR {_same(COMMAND, PARENT)})"
    )
    assert query({"First": USER, "Second": [PARENT, COMMAND]}) == (f"({_same(USER, PARENT)} OR {_same(USER, COMMAND)})")


def _group_choices() -> Iterable[tuple[str, ...]]:
    """Every combination of field groups in every order, also with registry_rename, image_load, process_creation,
    firewall, dns, proxy, webserver, netflow, network_connections, network_dns or a product's group in front: more than
    can occur."""
    for size in range(len(FIELD_GROUP_PRECEDENCE) + 1):
        for groups in itertools.permutations(FIELD_GROUP_PRECEDENCE, size):
            yield groups
            for service in ("netflow", "network_connections", "network_dns"):
                yield (service, *groups)
            for source in PRODUCT_SOURCES.values():
                yield (source.field_group, *groups)
            if "registry" in groups:
                yield ("registry_rename", *groups)
            if "process" in groups:
                yield ("image_load", *groups)
                yield ("process_creation", *groups)
            if "network" in groups:
                for category in ("firewall", "dns", "proxy", "webserver"):
                    yield (category, *groups)


def _two_steps(name: str, groups: tuple[str, ...]) -> str:
    """What the pipeline did when the common mappings were a step of their own: the first group that maps the field,
    and the common mappings only for a field no group maps."""
    mappings = get_field_mappings()
    for group in groups:
        if name in mappings[group]:
            return mappings[group][name]
    return mappings["common"].get(name, name)


def test_one_step_maps_every_field_as_two_steps_did():
    mappings = get_field_mappings()
    front = {
        "dns",
        "firewall",
        "image_load",
        "netflow",
        "network_connections",
        "network_dns",
        "process_creation",
        "proxy",
        "registry_rename",
        "webserver",
        *(source.field_group for source in PRODUCT_SOURCES.values()),
    }
    assert {*front, *FIELD_GROUP_PRECEDENCE} == set(mappings)
    sigma_names = sorted({name for mapping in mappings.values() for name in mapping})
    udm_names = {name for mapping in mappings.values() for name in mapping.values()}
    # The second step also ran on the names of a rule's fields list that the first had mapped, which changed nothing:
    # the common mappings map no UDM field. `user` is a grouped field, and in a GitHub rule also a field of the log.
    assert udm_names & set(sigma_names) == {"user"}
    assert "user" not in mappings["common"]
    names = [*sigma_names, "nope"]
    rule = SigmaRule.from_dict(
        {"title": "t", "logsource": UNKNOWN, "detection": {"sel": {"a": "b"}, "condition": "sel"}}
    )
    step = EventTypeFieldMappingTransformation()
    # None stands for a rule without a recorded event source, which has only the common mappings.
    for groups in (None, *_group_choices()):
        if groups is not None:
            setattr(rule, _EVENT_SOURCE_ATTRIBUTE, EventSource(frozenset(), groups))
        rule.fields = list(names)
        step.apply(rule)
        assert rule.fields == [_two_steps(name, groups or ()) for name in names], groups
