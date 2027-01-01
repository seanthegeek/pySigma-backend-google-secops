"""Rules with `category: firewall` that name no product with mappings of its own (#210, #211, #212, #213).

The words and what they stand for are written out here and not read from the code. That a word means the traffic was let
through or stopped is this package's reading of it: `firewall.py` says what Google's pages say about each.
"""

import json
import random
import re
from collections import Counter
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaValueError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.event_types import resolve_event_source
from sigma.pipelines.secops.firewall import ACTION_WORDS, BLOCKED_WORDS, FirewallActionTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    StrictFieldMappingFailure,
    ValueListPlaceholderTransformation,
)
from sigma.processing.transformations.base import DetectionItemTransformation, PreprocessingTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaBool, SigmaCasedString, SigmaExists, SigmaExpansion, SigmaNull, SigmaString
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule
from tests.pysigma_versions import PYSIGMA_2_6_OR_NEWER
from tests.query_oracle import Event, compile_query, sigma_matches, values_of

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
DOCS_PAGE = Path(__file__).parent.parent / "docs" / "field-mappings.md"

ACTION = "security_result.action"
DETAILS = "security_result.action_details"

# The event type filter of a firewall rule (#232: flow logs too).
TRAFFIC = '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_FLOW")'

LET_THROUGH = [
    "allow",
    "allowed",
    "accept",
    "accepted",
    "forward",
    "pass",
    "passed",
    "permit",
    "permitted",
    "passthrough",
]
STOPPED = [
    "deny",
    "denied",
    "block",
    "blocked",
    "drop",
    "dropped",
    "reject",
    "rejected",
    "reset",
    "reset-both",
    "reset-client",
    "reset-server",
]


def _rule(selection: Any, condition: str = "sel", logsource: dict[str, str] | None = None, **extra: Any) -> Any:
    return {
        "title": "Case",
        "logsource": logsource or {"category": "firewall"},
        "detection": {"sel": selection, "condition": condition},
        **extra,
    }


def _convert(
    rule: dict[str, Any],
    output_format: str = "default",
    before: ProcessingPipeline | None = None,
    after: ProcessingPipeline | None = None,
    prepend_metadata: bool = False,
) -> str:
    pipeline = secops_udm_pipeline(prepend_metadata=prepend_metadata)
    pipeline = pipeline if before is None else before + pipeline
    pipeline = pipeline if after is None else pipeline + after
    [converted] = CheckedBackend(pipeline).convert(SigmaCollection.from_dicts([rule]), output_format)
    return converted


def _error(rule: dict[str, Any], output_format: str = "default") -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format)
    return str(error.value)


def _text(query: str, output_format: str) -> str:
    """The query in one format. {any} and {all} stand in front of a field that can hold several values, {e} in front of
    one that holds one, and {(} and {)} are the parentheses that only a YARA-L line needs, around an OR."""
    default = {"{any}": "", "{all}": "all ", "{e}": "", "{(}": "", "{)}": ""}
    yara_l = {"{any}": "any $event1.", "{all}": "all $event1.", "{e}": "$event1.", "{(}": "(", "{)}": ")"}
    for mark, text in (default if output_format == "default" else yara_l).items():
        query = query.replace(mark, text)
    return query


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query as _text reads it."""
    line = _text(query, output_format)
    if output_format == "default":
        return line
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {line}\n\n  condition:\n    $event1\n}}'
    )


def _is(*names: str) -> str:
    """security_result.action has one of these names."""
    parts = " OR ".join(f'{{any}}{ACTION} = "{name}"' for name in names)
    return f"({parts})" if len(names) > 1 else parts


def _is_not(*names: str) -> str:
    return " AND ".join(f'{{all}}{ACTION} != "{name}"' for name in names)


ALLOWED, NOT_ALLOWED = _is("ALLOW"), _is_not("ALLOW")
BLOCKED, NOT_BLOCKED = _is("BLOCK", "FAIL"), _is_not("BLOCK", "FAIL")
IS_SET, IS_NOT_SET = f'{{any}}{ACTION} != "UNKNOWN_ACTION"', f'{{all}}{ACTION} = "UNKNOWN_ACTION"'


def _has(text: str) -> str:
    """security_result.action_details has this text, quoted, or a pattern."""
    return f"{{any}}{DETAILS} = {text}"


def _quoted(text: str) -> str:
    return f'"{text}" nocase'


def _has_not(text: str) -> str:
    return f"{{all}}{DETAILS} != {text}"


def _either(*parts: str) -> str:
    return "{(}" + " OR ".join(parts) + "{)}"


# --- The addresses and ports ----------------------------------------------------------------------------------------


@FORMATS
@pytest.mark.parametrize(
    ("selection", "query"),
    [
        ({"src_ip": "10.0.0.1"}, '{any}principal.ip = "10.0.0.1" nocase'),
        ({"src_port": 53}, "{e}principal.port = 53"),
        ({"dst_ip|cidr": "10.0.0.0/8"}, None),
        ({"dst_port": [22, 23]}, "({e}target.port = 22 OR {e}target.port = 23)"),
        ({"DestinationPort": 53}, "{e}target.port = 53"),
    ],
    ids=str,
)
def test_the_addresses_and_ports(selection: dict[str, Any], query: str | None, output_format: str):
    if query is None:
        name = "target.ip" if output_format == "default" else "any $event1.target.ip"
        query = f'net.ip_in_range_cidr({name}, "10.0.0.0/8")'
    assert _convert(_rule(selection), output_format) == _expected(query, output_format)


# --- The words ------------------------------------------------------------------------------------------------------


def test_the_words():
    assert {word: list(names) for word, names in ACTION_WORDS.items()} == {
        **dict.fromkeys(LET_THROUGH, ["ALLOW"]),
        **dict.fromkeys(STOPPED, ["BLOCK", "FAIL"]),
    }
    assert {word: list(names) for word, names in BLOCKED_WORDS.items()} == {
        "false": ["ALLOW"],
        "true": ["BLOCK", "FAIL"],
    }


def test_the_names_are_in_the_udm_schema():
    schema = json.loads(
        resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
    )
    [names] = [values for name, values in schema["Enums"].items() if "ALLOW_WITH_MODIFICATION" in values]
    assert {"ALLOW", "BLOCK", "FAIL"} <= set(names)


@FORMATS
@pytest.mark.parametrize("word", [*LET_THROUGH, *STOPPED])
def test_each_word(word: str, output_format: str):
    stopped = word in STOPPED
    for written in (word, word.upper(), word.capitalize()):
        rule = _rule({"action": written})
        assert _convert(rule, output_format) == _expected(BLOCKED if stopped else ALLOWED, output_format)
    negated = _rule({"action": word}, "not sel")
    assert _convert(negated, output_format) == _expected(NOT_BLOCKED if stopped else NOT_ALLOWED, output_format)


BLOCKED_ERROR = (
    "blocked can only be true or false in a firewall rule. It says whether the firewall stopped the traffic, and "
    "Google's parsers store that in security_result.action, as ALLOW, BLOCK or FAIL"
)


@FORMATS
@pytest.mark.parametrize("value", [False, "false", "FALSE", True, "true", "True"], ids=repr)
def test_blocked(value: bool | str, output_format: str):
    stopped = str(value).lower() == "true"
    assert _convert(_rule({"blocked": value}), output_format) == _expected(
        BLOCKED if stopped else ALLOWED, output_format
    )


@FORMATS
@pytest.mark.parametrize(
    ("modifiers", "value"),
    [
        ("", None),
        ("", []),
        ("", ""),
        ("", "*"),
        ("", "tru*"),
        ("", "yes"),
        ("", 1),
        ("", "blocked"),
        ("", [True, "maybe"]),
        ("|exists", True),
        ("|cased", "true"),
        ("|re", "true"),
        ("|contains", "true"),
        ("|windash", "true"),
        ("|fieldref", "action"),
    ],
    ids=repr,
)
def test_any_other_blocked_is_an_error(modifiers: str, value: Any, output_format: str):
    assert _error(_rule({f"blocked{modifiers}": value}), output_format) == BLOCKED_ERROR


def test_the_error_names_the_rule_file_and_is_collected(tmp_path: Path):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {category: firewall}\ndetection:\n  sel: {blocked: maybe}\n  condition: sel\n"
    )
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(SigmaCollection.load_ruleset([tmp_path])) == []
    [(_, error)] = backend.errors
    assert str(error) == f"{BLOCKED_ERROR} in {file}"


def test_the_error_names_the_file_of_a_filter(tmp_path: Path):
    logsource = "logsource: {category: firewall}\n"
    (tmp_path / "rule.yml").write_text(
        f"title: Case\nname: case\n{logsource}detection:\n  sel: {{dst_port: 80}}\n  condition: sel\n"
    )
    file = tmp_path / "the_filter.yml"
    file.write_text(
        f"title: The filter\n{logsource}filter:\n  rules: [case]\n  excluded: {{blocked: maybe}}\n"
        "  condition: not excluded\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([tmp_path]))
    assert str(error.value) == f"{BLOCKED_ERROR} in {file}"


# --- Every shape of a condition on `action` -------------------------------------------------------------------------

# For each: the modifiers and value, the query, and the query of the rule with "not".
SHAPES: dict[str, tuple[str, Any, str, str]] = {
    "words of one kind": ("", ["accept", "Forward"], ALLOWED, NOT_ALLOWED),
    "blocked words": ("", ["deny", "drop"], BLOCKED, NOT_BLOCKED),
    "words of both kinds": (
        "",
        ["deny", "allow", "drop"],
        _is("BLOCK", "FAIL", "ALLOW"),
        _is_not("BLOCK", "FAIL", "ALLOW"),
    ),
    "another word": ("", "timeout", _has('"timeout" nocase'), _has_not('"timeout" nocase')),
    "a word that isn't ASCII": ("", "bloc\u212a", _has('"bloc\u212a" nocase'), _has_not('"bloc\u212a" nocase')),
    "a word with a space": ("", "deny ", _has('"deny " nocase'), _has_not('"deny " nocase')),
    "a UDM name that is no word": ("", "FAIL", _has('"FAIL" nocase'), _has_not('"FAIL" nocase')),
    "number": ("", 2, _has('"2" nocase'), _has_not('"2" nocase')),
    "other words": (
        "",
        ["timeout", "close"],
        _has("/^timeout$|^close$/ nocase"),
        f"({_has_not('/^timeout$/ nocase')} AND {_has_not('/^close$/ nocase')})",
    ),
    "mixed": (
        "",
        ["forward", 2, "accept"],
        f"({ALLOWED} OR {_has(_quoted('2'))})",
        f"{NOT_ALLOWED} AND {_has_not(_quoted('2'))}",
    ),
    "mixed, blocked": (
        "",
        ["timeout", "deny"],
        f"({BLOCKED} OR {_has(_quoted('timeout'))})",
        f"{NOT_BLOCKED} AND {_has_not(_quoted('timeout'))}",
    ),
    "wildcard": ("", "den*", _has("/^den/ nocase"), _has_not("/^den/ nocase")),
    "contains": ("|contains", "deny", _has("/deny/ nocase"), _has_not("/deny/ nocase")),
    "cased": ("|cased", "deny", _has('"deny"'), _has_not('"deny"')),
    "re": ("|re", "^deny$", _has("/^deny$/"), _has_not("/^deny$/")),
    "windash with a word": ("|windash", ["deny", "reset-both"], BLOCKED, NOT_BLOCKED),
    "windash with a dash": (
        "|windash",
        "-a",
        "{(}" + " OR ".join(_has(f'"{dash}a" nocase') for dash in "-/\u2013\u2014\u2015") + "{)}",
        " AND ".join(_has_not(f'"{dash}a" nocase') for dash in "-/\u2013\u2014\u2015"),
    ),
    "null": ("", None, IS_NOT_SET, IS_SET),
    "no value": ("", [], IS_NOT_SET, IS_SET),
    "empty": ("", "", IS_NOT_SET, IS_SET),
    "exists": ("|exists", True, IS_SET, IS_NOT_SET),
    "not exists": ("|exists", False, IS_NOT_SET, IS_SET),
    "star": ("", "*", IS_SET, IS_NOT_SET),
    "contains nothing": ("|contains", "", IS_SET, IS_NOT_SET),
    "a word or null": (
        "",
        ["deny", None],
        f"({BLOCKED[1:-1]} OR {IS_NOT_SET})",
        f"{NOT_BLOCKED} AND {IS_SET}",
    ),
    "windash with a star and a word": (
        "|windash",
        ["*", "allow"],
        f"({IS_SET} OR {ALLOWED})",
        f"{IS_NOT_SET} AND {NOT_ALLOWED}",
    ),
    "all, blocked words": ("|all", ["deny", "drop"], BLOCKED, NOT_BLOCKED),
    "all, words of one kind": ("|all", ["allow", "pass"], ALLOWED, NOT_ALLOWED),
    "all, words of both kinds": (
        "|all",
        ["deny", "allow"],
        f"{ALLOWED} AND {BLOCKED}",
        _either(f"({NOT_ALLOWED})", f"({NOT_BLOCKED})"),
    ),
    "all, other values": (
        "|contains|all",
        ["a", "b"],
        f"{_has('/a/ nocase')} AND {_has('/b/ nocase')}",
        _either(f"({_has_not('/a/ nocase')})", f"({_has_not('/b/ nocase')})"),
    ),
    "all, mixed": (
        "|all",
        ["x*", "deny", "*"],
        f"{IS_SET} AND {BLOCKED} AND {_has('/^x/ nocase')}",
        _either(f"({IS_NOT_SET})", f"({NOT_BLOCKED})", f"({_has_not('/^x/ nocase')})"),
    ),
    "neq": ("|neq", "deny", NOT_BLOCKED, BLOCKED),
    "neq, allowed": ("|neq", "allow", NOT_ALLOWED, ALLOWED),
    "neq, mixed": (
        "|neq",
        ["deny", "x"],
        f"{NOT_BLOCKED} AND {_has_not(_quoted('x'))}",
        _either(BLOCKED, _has('"x" nocase')),
    ),
    "neq, all, words of both kinds": (
        "|all|neq",
        ["deny", "allow"],
        f"(({NOT_ALLOWED}) OR ({NOT_BLOCKED}))",
        f"{ALLOWED} AND ({BLOCKED})",
    ),
}
# pySigma can't save these: a list that becomes several conditions joined with AND, and before 2.6.0 an empty list,
# with any field.
NOT_SAVED = {"all, words of both kinds", "all, mixed"} | (set() if PYSIGMA_2_6_OR_NEWER else {"no value"})


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
def test_each_shape(shape: str, output_format: str):
    modifiers, value, query, negated = SHAPES[shape]
    for condition, expected in (("sel", query), ("not sel", negated)):
        rule = _rule({f"action{modifiers}": value}, condition)
        assert _convert(rule, output_format) == _expected(expected, output_format), condition


@FORMATS
def test_a_comparison_with_another_field_is_an_error(output_format: str):
    assert _error(_rule({"action|fieldref": "blocked"}), output_format) == (
        f"A field reference (|fieldref) can't be used on the enum field '{ACTION}': the SecOps backend writes only "
        "strings, regular expressions, null and exists on a field that takes one of a fixed list of names"
    )
    assert _error(_rule({"principal.hostname|fieldref": "action"}), output_format) == (
        f"The field '{ACTION}' can't be compared with another field (|fieldref): it isn't a text field"
    )


@FORMATS
@pytest.mark.parametrize(
    ("selection", "query"),
    [
        ({"action": "allow", "blocked": False, "dst_port": 80}, f"{ALLOWED} AND {ALLOWED} AND {{e}}target.port = 80"),
        ({"dst_port": 80, "action": ["deny", 2]}, f"{{e}}target.port = 80 AND ({BLOCKED} OR {_has(_quoted('2'))})"),
        ([{"action": "allow"}, {"blocked": True}], f"({ALLOWED} OR {BLOCKED})"),
    ],
    ids=str,
)
def test_next_to_other_conditions(selection: Any, query: str, output_format: str):
    assert _convert(_rule(selection), output_format) == _expected(query, output_format)


# --- SigmaHQ's rules ------------------------------------------------------------------------------------------------


@FORMATS
def test_sigmahqs_cleartext_rule(output_format: str):
    """The detection of rules/network/firewall/net_firewall_cleartext_protocols.yml, with two of its ports."""
    rule = _rule({"dst_port": [8080, 21]}, "sel and 1 of selection_allow*")
    rule["detection"]["selection_allow1"] = {"action": ["forward", "accept", 2]}
    rule["detection"]["selection_allow2"] = {"blocked": "false"}
    query = f"({{e}}target.port = 8080 OR {{e}}target.port = 21) AND (({ALLOWED} OR {_has(_quoted('2'))}) OR {ALLOWED})"
    assert _convert(rule, output_format) == _expected(query, output_format)
    if output_format == "default":
        assert _convert(rule, prepend_metadata=True) == (f"{TRAFFIC} AND {_text(query, 'default')}")


@FORMATS
def test_sigmahqs_equation_group_rule(output_format: str):
    """The detection of rules-emerging-threats/2017/TA/Equation-Group/net_firewall_apt_equationgroup_c2.yml."""
    addresses = ["69.42.98.86", "89.185.234.145"]
    pattern = r"/^69\.42\.98\.86$|^89\.185\.234\.145$/ nocase"
    assert _convert(_rule([{"dst_ip": addresses}, {"src_ip": addresses}]), output_format) == _expected(
        f"({{any}}target.ip = {pattern} OR {{any}}principal.ip = {pattern})", output_format
    )


# --- Which rules ----------------------------------------------------------------------------------------------------

GENERIC = [
    {"category": "firewall"},
    {"category": "firewall", "product": "cisco"},
    {"category": "firewall", "product": "cisco", "service": "asa"},
    {"category": "firewall", "product": "fortigate"},
    {"category": "firewall", "product": "paloalto"},
    {"category": "firewall", "product": "windows"},
]


@pytest.mark.parametrize("logsource", GENERIC, ids=str)
def test_a_firewall_rule_without_mappings_of_its_product(logsource: dict[str, str]):
    query = _convert(_rule({"src_ip": "10.0.0.1", "action": "deny"}, logsource=logsource), prepend_metadata=True)
    assert query == (
        f'{TRAFFIC} AND principal.ip = "10.0.0.1" nocase AND '
        '(security_result.action = "BLOCK" OR security_result.action = "FAIL")'
    )


@pytest.mark.parametrize("category", [None, "firewall"])
def test_fortigates_event_log_keeps_its_own_action(category: str | None):
    logsource = {"product": "fortigate", "service": "event", **({"category": category} if category else {})}
    for word in ("Add", "deny"):
        query = _convert(_rule({"action": word}, logsource=logsource))
        assert query == f'security_result.action_details = "{word}" nocase'
    rule = SigmaRule.from_dict(_rule({"action": "Add"}, logsource=logsource))
    assert "firewall" not in resolve_event_source(rule).field_groups
    with pytest.raises(InvalidUDMFieldError, match="Field 'blocked' isn't a UDM field"):
        _convert(_rule({"blocked": True}, logsource=logsource))


def test_githubs_action_is_unchanged():
    logsource = {"product": "github", "category": "firewall"}
    assert _convert(_rule({"action": "allow"}, logsource=logsource)) == ('metadata.product_event_type = "allow" nocase')


@pytest.mark.parametrize(
    "logsource",
    [{"category": "dns"}, {"category": "network_connection", "product": "windows"}, {"service": "firewall"}],
    ids=str,
)
@pytest.mark.parametrize("field", ["src_ip", "src_port", "dst_ip", "dst_port", "action", "blocked", "username"])
def test_other_rules_have_none_of_these_fields(logsource: dict[str, str], field: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({field: "deny"}, logsource=logsource))
    assert str(error.value) == f"Field '{field}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


def test_a_rules_own_event_types():
    selection = {"action": "allow", "dst_port": 80}
    assert _convert(_rule(selection, event_types=["NETWORK_HTTP"]), prepend_metadata=True) == (
        'metadata.event_type = "NETWORK_HTTP" AND security_result.action = "ALLOW" AND target.port = 80'
    )
    # The example in docs/limitations.md.
    types = ["NETWORK_CONNECTION", "NETWORK_FLOW", "NETWORK_HTTP", "NETWORK_DNS"]
    assert _convert(_rule(selection, event_types=types), prepend_metadata=True) == (
        '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_DNS" OR '
        'metadata.event_type = "NETWORK_FLOW" OR metadata.event_type = "NETWORK_HTTP") AND '
        'security_result.action = "ALLOW" AND target.port = 80'
    )
    with pytest.raises(InvalidUDMFieldError, match="Field 'action' isn't a UDM field"):
        _convert(_rule(selection, event_types=["USER_LOGIN"]))


@FORMATS
def test_username_is_refused_with_the_reason(output_format: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({"username": "alice"}), output_format)
    assert str(error.value) == (
        "Field 'username' isn't a UDM field, and the secops_udm pipeline didn't map it to one: Google's parsers for "
        "firewalls store a user's name in different fields, some as the user who sent the traffic "
        "(principal.user.userid) and some as the one who received it (target.user.userid). In the rule, write the UDM "
        "field your parser fills, or map username to it in a processing pipeline of your own that runs before "
        "secops_udm"
    )


def test_the_names_in_a_rules_fields():
    rule = _rule({"dst_port": 80}, fields=["src_ip", "action", "blocked", "username"])
    assert _convert(rule, "yara_l") == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n'
        '    fields = "$event1.principal.ip, $event1.security_result.action, $event1.security_result.action, '
        '$event1.username"\n\n'
        "  events:\n    $event1.target.port = 80\n\n"
        "  outcome:\n    $field_principal_ip = array_distinct($event1.principal.ip)\n"
        "    $field_security_result_action = array_distinct($event1.security_result.action)\n\n"
        "  condition:\n    $event1\n}"
    )


# --- Together with other steps --------------------------------------------------------------------------------------


def _step(transformation: PreprocessingTransformation) -> ProcessingPipeline:
    return ProcessingPipeline(items=[ProcessingItem(transformation)])


@FORMATS
@pytest.mark.parametrize("value", ["deny", ["deny", "x"], "x", None], ids=str)
def test_pysigmas_strict_mapping_step_accepts_the_fields(value: Any, output_format: str):
    rule = _rule({"action": value, "blocked": False, "dst_port": 80})
    strict = _step(StrictFieldMappingFailure())
    assert _convert(rule, output_format, after=strict) == _convert(rule, output_format)


@FORMATS
def test_a_placeholder(output_format: str):
    rule = _rule({"action|expand": "%words%"})
    words = ProcessingPipeline(items=[ProcessingItem(ValueListPlaceholderTransformation())])
    words.vars = {"words": ["deny", "timeout"]}
    assert _convert(rule, output_format, words) == _expected(
        f"({BLOCKED} OR {_has(_quoted('timeout'))})", output_format
    )
    lookup = _step(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))
    name = DETAILS if output_format == "default" else f"$event1.{DETAILS}"
    # The query expression is a pipeline's text, so SecOpsBackend can't tell whether a YARA-L line needs parentheses.
    line = f"{name} in %words" if output_format == "default" else f"({name} in %words)"
    assert _convert(rule, output_format, lookup) == _expected(line, output_format)


def test_an_earlier_mapping_of_action_wins():
    mapping = _step(FieldMappingTransformation({"action": "security_result.summary"}))
    assert _convert(_rule({"action": "deny"}), before=mapping) == 'security_result.summary = "deny" nocase'


class _AddValue(DetectionItemTransformation):
    """Adds a value without changing original_value, which to_dict() saves."""

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        detection_item.value = [*detection_item.value, SigmaString("b")]


def test_a_rule_whose_values_an_earlier_step_added_to_converts_but_cannot_be_saved():
    rules = SigmaCollection.from_dicts([_rule({"action": "a"})])
    pipeline = _step(_AddValue()) + secops_udm_pipeline(prepend_metadata=False)
    assert SecOpsBackend(pipeline).convert(rules) == [_text(_has("/^a$|^b$/ nocase"), "default")]
    with pytest.raises(SigmaValueError, match="not in sync with original value"):
        _only(rules).to_dict()


# --- Converting again and saving ------------------------------------------------------------------------------------


def _only(rules: SigmaCollection) -> SigmaRule:
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    return rule


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("shape", SHAPES)
def test_a_second_conversion_and_a_saved_rule(shape: str, condition: str):
    modifiers, value, _, _ = SHAPES[shape]
    rule = _rule({f"action{modifiers}": value}, condition)
    rules = SigmaCollection.from_dicts([rule])
    backend = SecOpsBackend(secops_udm_pipeline())
    [query] = backend.convert(rules)
    assert backend.convert(rules) == [query]
    if shape in NOT_SAVED:
        with pytest.raises((SigmaValueError, IndexError)):
            _only(rules).to_dict()
        return
    saved = _only(rules).to_dict()
    # The query of a saved list of maps can have fewer redundant parentheses, with the same meaning.
    for output_format in ("default", "yara_l"):
        first, second = (_convert(each, output_format, prepend_metadata=True) for each in (rule, saved))
        assert re.sub("[()]", "", second) == re.sub("[()]", "", first)


@pytest.mark.parametrize(
    ("selection", "saved"),
    [
        ({"action": ["allow", "pass"]}, {ACTION: "ALLOW"}),
        ({"action": ["deny", "drop"], "dst_port": 80}, {ACTION: ["BLOCK", "FAIL"], "target.port": 80}),
        ({"action|neq": "deny"}, {f"{ACTION}|neq": ["BLOCK", "FAIL"]}),
        ({"blocked|neq": False, "src_port": 1}, {f"{ACTION}|neq": "ALLOW", "principal.port": 1}),
        ({"action|contains|all": ["a", "b"]}, {f"{DETAILS}|contains|all": ["a", "b"]}),
        ({"action": None}, {ACTION: None}),
        ({"action|all|neq": ["deny", "x"]}, [{f"{ACTION}|neq": ["BLOCK", "FAIL"]}, {f"{DETAILS}|neq": "x"}]),
        ({"action": ["deny", "timeout"]}, [{ACTION: ["BLOCK", "FAIL"]}, {DETAILS: "timeout"}]),
        (
            {"action|neq": ["deny", "timeout"]},
            [{f"{ACTION}|neq": ["BLOCK", "FAIL"], f"{DETAILS}|neq": "timeout"}],
        ),
    ],
    ids=str,
)
def test_what_is_saved(selection: dict[str, Any], saved: Any):
    rules = SigmaCollection.from_dicts([_rule(selection)])
    SecOpsBackend(secops_udm_pipeline()).convert(rules)
    assert _only(rules).to_dict()["detection"] == {"sel": saved, "condition": "sel"}


def test_known_and_other_words_next_to_another_condition_cannot_be_saved():
    rules = SigmaCollection.from_dicts([_rule({"action": ["deny", "timeout"], "dst_port": 80})])
    SecOpsBackend(secops_udm_pipeline()).convert(rules)
    with pytest.raises(SigmaValueError, match="contains detections and detection items"):
        _only(rules).to_dict()


def test_running_the_step_twice_changes_nothing():
    """A failed conversion can leave a rule that the step has seen and the field mapping hasn't."""
    rule = _rule({"action": ["deny", None], "src_ip": "10.0.0.1"})
    twice = _step(FirewallActionTransformation())
    pipeline = secops_udm_pipeline(prepend_metadata=False)
    [at] = [n for n, item in enumerate(pipeline.items) if item.identifier == "secops_firewall_action"]
    pipeline.items.insert(at + 1, twice.items[0])
    assert SecOpsBackend(pipeline).convert(SigmaCollection.from_dicts([rule])) == [_convert(rule)]


@pytest.mark.parametrize("value", ["deny", ["deny", "x"]], ids=str)
def test_pysigmas_record_of_the_changed_condition(value: Any, tmp_path: Path):
    """What the step leaves on the rule for later steps: that it changed the condition, and where the condition is."""
    [rule] = SigmaCollection.from_dicts([_rule({"action": value})]).rules
    assert isinstance(rule, SigmaRule)
    where = SigmaRuleLocation(tmp_path / "rule.yml")
    [item] = rule.detection.detections["sel"].detection_items
    assert isinstance(item, SigmaDetectionItem)
    item.source = where
    secops_udm_pipeline().apply(rule)
    [changed] = rule.detection.detections["sel"].detection_items
    assert changed.source == where
    items = [changed] if isinstance(changed, SigmaDetectionItem) else changed.detection_items
    assert len(items) == (2 if isinstance(value, list) else 1)
    for each in items:
        assert isinstance(each, SigmaDetectionItem)
        assert each.source == where
        assert each.was_processed_by("secops_firewall_action")


# --- Correlation rules ----------------------------------------------------------------------------------------------


def test_a_correlation_rule():
    denied = """
title: Denied
name: denied
logsource: {category: firewall}
detection:
  sel: {action: denied}
  condition: sel
"""
    rules = collection(
        denied, correlation("value_count", "[denied]", "[src_ip, action]", condition="{gte: 10, field: dst_port}")
    )
    [converted] = CheckedBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    assert converted == expected_rule(
        [
            '($event1.metadata.event_type = "NETWORK_CONNECTION" OR $event1.metadata.event_type = "NETWORK_FLOW")',
            '(any $event1.security_result.action = "BLOCK" OR any $event1.security_result.action = "FAIL")',
            "$event1.target.port != 0",
            "$group_src_ip = $event1.principal.ip",
            "$group_action = $event1.security_result.action",
        ],
        "$event1 and $value_count >= 10",
        match="$group_src_ip, $group_action over 5m",
        outcome=["$value_count = count_distinct($event1.target.port)"],
    )


# --- Random rules ---------------------------------------------------------------------------------------------------


def _meaning(node: Any, event: Event) -> bool:
    """Whether a rule, as it is written, matches an event: this module's reading of `action` and `blocked`."""
    if isinstance(node, ConditionAND):
        return all(_meaning(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_meaning(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _meaning(node.args[0], event)
    assert isinstance(node, ConditionFieldEqualsValueExpression)
    value = node.value
    stored = values_of(ACTION, event)
    is_set = any(name != "UNKNOWN_ACTION" for name in stored)
    if node.field == "dst_port":
        return sigma_matches(ConditionFieldEqualsValueExpression("target.port", value), event)
    if node.field == "blocked":
        stopped = value.boolean if isinstance(value, SigmaBool) else str(value).lower() == "true"
        return bool({"BLOCK", "FAIL"} & {*stored}) if stopped else "ALLOW" in stored
    if isinstance(value, SigmaExpansion):
        return any(_meaning(ConditionFieldEqualsValueExpression("action", each), event) for each in value.values)
    if isinstance(value, SigmaNull):
        return not is_set
    if isinstance(value, SigmaExists):
        return is_set is value.exists
    if isinstance(value, SigmaString) and str(value) in ("", "*"):
        return is_set is (str(value) == "*")
    if isinstance(value, SigmaString) and not isinstance(value, SigmaCasedString):
        if str(value).lower() in LET_THROUGH:
            return "ALLOW" in stored
        if str(value).lower() in STOPPED:
            return bool({"BLOCK", "FAIL"} & {*stored})
    return sigma_matches(ConditionFieldEqualsValueExpression(DETAILS, value), event)


def _random_item(rng: random.Random) -> dict[str, Any]:
    if rng.random() < 0.2:
        values: list[Any] = [rng.choice([True, False, "true", "FALSE"]) for _ in range(rng.randint(1, 2))]
        modifiers = ""
    else:
        modifiers = rng.choice(["", "", "", "", "|contains", "|cased", "|re", "|windash", "|exists"])
        if modifiers == "|exists":
            return {"action|exists": rng.random() < 0.5}
        texts = {
            "": ["Allow", "accept", "deny", "DROP", "reset-both", "timeout", "close", "a*", "*", 2, None, ""],
            "|contains": ["a", "den", ""],
            "|cased": ["Deny", "deny", "Timeout"],
            "|re": ["^d", "out$"],
            "|windash": ["-x", "deny", "accept", "*"],
        }[modifiers]
        values = [rng.choice(texts) for _ in range(rng.randint(1, 4))]
        modifiers = f"action{modifiers}"
    linking = rng.choice(["", "|all"]) if len(values) > 1 else ""
    return {f"{modifiers or 'blocked'}{linking}{rng.choice(['', '', '|neq'])}": values}


# What a firewall logged, and the names it can be stored as.
LOGGED = [
    ("accept", "ALLOW"),
    ("Deny", "BLOCK"),
    ("deny", "BLOCK"),
    ("reset-both", "FAIL"),
    ("timeout", "BLOCK"),
    ("close", "ALLOW"),
    ("2", "ALLOW"),
    ("-x", "UNKNOWN_ACTION"),
    ("Timeout", "FAIL"),
    ("detected", "QUARANTINE"),
]


@FORMATS
def test_random_rules(output_format: str):
    """The query finds an event exactly when the rule means it. An event has no, one or two security results."""
    rng = random.Random(210)
    seen: Counter[tuple[bool, int]] = Counter()
    converted = 0
    for _ in range(1500):
        rule = _rule({**_random_item(rng), **({"dst_port": 80} if rng.random() < 0.2 else {})})
        rule["detection"]["second"] = _random_item(rng)
        rule["detection"]["condition"] = rng.choice(
            ["sel", "not sel", "sel and not second", "sel or not second", "not (sel and second)", "not (sel or second)"]
        )
        query = _convert(rule, output_format)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        finds = compile_query(query)
        converted += 1
        [parsed] = SigmaCollection.from_dicts([rule]).rules
        assert isinstance(parsed, SigmaRule)
        tree = parsed.detection.parsed_condition[0].parsed
        for results in ([], *([each] for each in LOGGED), *(rng.sample(LOGGED, 2) for _ in range(3))):
            event: Event = {
                ACTION: [name for _, name in results],
                DETAILS: [text for text, _ in results],
                "target.port": rng.choice([80, 443]),
            }
            expected = _meaning(tree, event)
            assert finds(event) is expected, (rule["detection"], event, query)
            seen[expected, len(results)] += 1
    assert converted == 1500
    # Each kind of event was often found and often not.
    assert len(seen) == 6 and min(seen.values()) > 300, seen


def test_random_rules_that_can_be_saved_mean_the_same():
    """A saved rule has the same query, apart from parentheses, or saving it is an error."""
    rng = random.Random(213)
    outcomes: Counter[str] = Counter()
    for _ in range(1000):
        rule = _rule({**_random_item(rng), "dst_port": 80} if rng.random() < 0.5 else _random_item(rng))
        rules = SigmaCollection.from_dicts([rule])
        [query] = SecOpsBackend(secops_udm_pipeline()).convert(rules)
        try:
            saved = _only(rules).to_dict()
        except SigmaError:
            outcomes["refused"] += 1
            continue
        assert re.sub("[()]", "", _convert(saved, prepend_metadata=True)) == re.sub("[()]", "", query), rule
        outcomes["saved"] += 1
    assert min(outcomes["saved"], outcomes["refused"]) > 100, outcomes


# --- The page -------------------------------------------------------------------------------------------------------


def test_the_words_on_the_page():
    text = re.sub(r"\s+", " ", DOCS_PAGE.read_text(encoding="utf-8").split("## Firewall rules")[1])
    allowed = re.search(r"- `ALLOW` for (.*?), and for `blocked: false`;", text)
    stopped = re.search(r"- `BLOCK` or `FAIL` for (.*?), and for `blocked: true`\.", text)
    assert allowed and stopped
    assert re.findall(r"`(?:action: )?([^`]+)`", allowed[1]) == LET_THROUGH
    assert re.findall(r"`(?:action: )?([^`]+)`", stopped[1]) == STOPPED
