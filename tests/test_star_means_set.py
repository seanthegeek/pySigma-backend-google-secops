"""A value that is "*" alone means that the field is set, on every kind of field and in both formats (#187).

"*" alone is a string made only of "*" wildcards: '*', '**', |contains: '', and the same with |cased. A step of each
output format's pipeline, StarToExistsTransformation, turns it into |exists: true. The queries are compared as whole
strings.
"""

from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.transformations import StarToExistsTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    CaseTransformation,
    PreprocessingTransformation,
    ReplaceStringTransformation,
    WildcardPlaceholderTransformation,
)
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import SigmaExists, SigmaExpansion, SigmaNumber, SigmaString
from tests.correlation_helpers import collection, correlation, expected_rule, new_backend
from tests.pipeline_helpers import RemoveText
from tests.query_oracle import query_line

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
CONDITIONS = pytest.mark.parametrize("condition", ["sel", "not sel"])


def _rules(sel: object, condition: str = "sel", logsource: dict[str, str] | None = None) -> SigmaCollection:
    # By default the log source has no event types and no field mappings of its own.
    rule: dict[str, Any] = {
        "title": "t",
        "logsource": logsource or {"product": "nosuch"},
        "detection": {"sel": sel, "condition": condition},
    }
    return SigmaCollection.from_dicts([rule])


def _convert(
    sel: dict[str, Any],
    condition: str = "sel",
    output_format: str = "default",
    pipeline: ProcessingPipeline | None = None,
) -> str:
    [query] = SecOpsBackend(pipeline or secops_udm_pipeline()).convert(_rules(sel, condition), output_format)
    return query


def _expected(text: str, output_format: str) -> str:
    """The whole output for a text in which <any> and <v> stand for the word and the variable that only YARA-L has.

    <all> stands for "all", which both formats have.
    """
    text = text.replace("<all>", "all ")
    for mark, word in {"<any>": "any ", "<v>": "$event1."}.items():
        text = text.replace(mark, "" if output_format == "default" else word)
    if output_format == "default":
        return text
    text = query_line(text)
    return f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n\n  events:\n    {text}\n\n  condition:\n    $event1\n}}'


HOST = "<v>principal.hostname"
IP = "<v>src.ip"

# A selection, and the texts for sel and for not sel.
WRITTEN: dict[str, tuple[dict[str, Any], str, str]] = {
    "text": ({"principal.hostname": "*"}, f'{HOST} != ""', f'{HOST} = ""'),
    "text with several values": ({"src.ip": "*"}, f'<any>{IP} != ""', f'<all>{IP} = ""'),
    "enum": (
        {"network.direction": "*"},
        '<v>network.direction != "UNKNOWN_DIRECTION"',
        '<v>network.direction = "UNKNOWN_DIRECTION"',
    ),
    "enum with several values": (
        {"security_result.action": "*"},
        '<any><v>security_result.action != "UNKNOWN_ACTION"',
        '<all><v>security_result.action = "UNKNOWN_ACTION"',
    ),
    "number": ({"target.port": "*"}, "<v>target.port != 0", "<v>target.port = 0"),
    "bool": ({"network.is_proxy": "*"}, "<v>network.is_proxy = true", "<v>network.is_proxy = false"),
    "list": (
        {"src.ip": ["*", "a"]},
        f'(<any>{IP} != "" OR <any>{IP} = "a" nocase)',
        f'<all>{IP} = "" AND <all>{IP} != "a" nocase',
    ),
    "list, last": (
        {"principal.hostname": ["a", "b*", "*"]},
        f'({HOST} = "a" nocase OR {HOST} = /^b/ nocase OR {HOST} != "")',
        f'{HOST} != "a" nocase AND {HOST} != /^b/ nocase AND {HOST} = ""',
    ),
    "cased list": (
        {"principal.hostname|cased": ["*", "A"]},
        f'({HOST} != "" OR {HOST} = "A")',
        f'{HOST} = "" AND {HOST} != "A"',
    ),
    "number list": (
        {"target.port": [80, "*"]},
        "(<v>target.port = 80 OR <v>target.port != 0)",
        "<v>target.port != 80 AND <v>target.port = 0",
    ),
    "all": (
        {"principal.hostname|contains|all": ["", "a"]},
        f'{HOST} != "" AND {HOST} = /a/ nocase',
        f'({HOST} = "") OR ({HOST} != /a/ nocase)',
    ),
    "neq": ({"src.ip|neq": "*"}, f'<all>{IP} = ""', f'<any>{IP} != ""'),
    # Every value |windash gives is "*" alone, so one value stands for all of them.
    "windash": ({"src.ip|windash|contains": ""}, f'<any>{IP} != ""', f'<all>{IP} = ""'),
    # Any other value with a wildcard is a pattern, and so is a |re pattern that matches empty text.
    "one or more characters": ({"principal.hostname": "?*"}, f"{HOST} = /^./ nocase", f"{HOST} != /^./ nocase"),
    "re": ({"principal.hostname|re": ".*"}, f"{HOST} = /.*/", f"{HOST} != /.*/"),
    "escaped star": ({"principal.hostname": "\\*"}, f'{HOST} = "*" nocase', f'{HOST} != "*" nocase'),
    "empty string": ({"principal.hostname": ""}, f'{HOST} = "" nocase', f'{HOST} != "" nocase'),
}


@FORMATS
@pytest.mark.parametrize("row", WRITTEN)
def test_the_whole_query(row: str, output_format: str) -> None:
    sel, positive, negated = WRITTEN[row]
    assert _convert(sel, "sel", output_format) == _expected(positive, output_format)
    assert _convert(sel, "not sel", output_format) == _expected(negated, output_format)
    assert _convert(sel, "not not sel", output_format) == _expected(positive, output_format)


FIELDS = [
    "principal.hostname",
    "src.ip",
    "network.dns.questions.name",  # inside a repeated message
    "network.direction",
    "security_result.action",
    "target.port",
    "security_result.risk_score",  # a float with several values
    "network.is_proxy",
    "security_result.verdict_info.pwn",  # a bool with several values
    "namespace",
    "ip",
    "Hashes",
    "imphash",
    "target.process.integrity_level_rid",
    "network.dns.questions.type",
]
SPELLINGS: list[tuple[str, str]] = [
    ("", "*"),
    ("", "**"),
    ("|contains", ""),
    ("|startswith", ""),
    ("|cased", "*"),
    ("|cased|endswith", ""),
]


@FORMATS
@pytest.mark.parametrize("field", FIELDS)
def test_every_spelling_means_the_same_as_exists_true(field: str, output_format: str) -> None:
    [is_set, is_not_set] = [_convert({f"{field}|exists": True}, text, output_format) for text in ("sel", "not sel")]
    assert is_set != is_not_set
    for modifiers, value in SPELLINGS:
        star, not_star = {field + modifiers: value}, {f"{field}{modifiers}|neq": value}
        assert _convert(star, "sel", output_format) == is_set, (modifiers, value)
        assert _convert(star, "not sel", output_format) == is_not_set, (modifiers, value)
        assert _convert(not_star, "sel", output_format) == is_not_set, (modifiers, value)
        assert _convert(not_star, "not sel", output_format) == is_set, (modifiers, value)


@FORMATS
def test_a_field_the_schema_doesnt_have(output_format: str) -> None:
    [query] = SecOpsBackend().convert(_rules({"Some": "*"}), output_format)
    assert query == _expected('<v>Some != ""', output_format)


def _error(sel: object, condition: str, logsource: dict[str, str] | None = None) -> str:
    messages = set()
    for output_format in ("default", "yara_l"):
        with pytest.raises((SigmaFeatureNotSupportedByBackendError, SigmaTransformationError)) as error:
            SecOpsBackend(secops_udm_pipeline()).convert(_rules(sel, condition, logsource), output_format)
        messages.add(str(error.value))
    [message] = messages
    return message


REJECTED = [
    (["*"], "Keyword searches (values without a field name) aren't supported by the SecOps backend"),
    (
        {"Hashes": "MD5=*"},
        "The hash value 'MD5=*' has nothing after its algorithm prefix, so it can't be searched for",
    ),
    (
        {"principal": "*"},
        "The field 'principal' can't be used in a condition: it is a group of fields, not a value",
    ),
    (
        {"metadata.event_timestamp": "*"},
        "The field 'metadata.event_timestamp' can't be used in a condition: it holds a time, which the backend can't "
        "compare",
    ),
    (
        {"target.port": ["*", "4*"]},
        "Value '4*' has wildcards, which can't be used on the numeric field 'target.port' (int32): SecOps compares a "
        "numeric field only with a number",
    ),
]


@CONDITIONS
@pytest.mark.parametrize(("sel", "message"), REJECTED)
def test_what_stays_an_error(sel: object, message: str, condition: str) -> None:
    assert _error(sel, condition) == message


def test_a_star_on_sysmons_registry_event_type_stays_an_error() -> None:
    # The values of this field are only ever turned into UDM event types.
    assert _error({"EventType": "*"}, "sel", {"category": "registry_event", "product": "windows"}) == (
        "EventType has the value '*', which is not one of the Sysmon registry event types CreateKey, CreateValue, "
        "DeleteKey, DeleteValue, RenameKey and SetValue. Write it as one of them, without wildcards, regular "
        "expressions or the cased modifier"
    )


PLACEHOLDER = ProcessingPipeline([ProcessingItem(WildcardPlaceholderTransformation())])
REMOVED_TEXT = ProcessingPipeline([ProcessingItem(RemoveText())])


@FORMATS
@pytest.mark.parametrize("before", [True, False])
@pytest.mark.parametrize(("step", "modifier", "value"), [(PLACEHOLDER, "|expand", "%any%"), (REMOVED_TEXT, "", "pre*")])
def test_a_star_that_a_callers_step_leaves(
    step: ProcessingPipeline, modifier: str, value: str, before: bool, output_format: str
) -> None:
    for field, text in (("src.ip", f'<any>{IP} != ""'), ("target.port", "<v>target.port != 0")):
        pipeline = step + secops_udm_pipeline() if before else secops_udm_pipeline() + step
        converted = _convert({field + modifier: value}, "sel", output_format, pipeline)
        assert converted == _expected(text, output_format)


def test_a_converted_rule_keeps_the_star_and_converts_again() -> None:
    for sel in ({"src.ip": "*"}, {"src.ip|contains": ""}, {"src.ip|cased": ["*", "a"]}, {"src.ip|windash": "*"}):
        [rule] = _rules(sel).rules
        assert isinstance(rule, SigmaRule)
        backend = SecOpsBackend(secops_udm_pipeline())
        [default] = backend.convert_rule(rule, "default")
        assert rule.to_dict()["detection"]["sel"] == sel
        [yara_l] = backend.convert_rule(rule, "yara_l")
        assert (default, yara_l) == (_convert(sel), _convert(sel, "sel", "yara_l"))
        # The fields have the event variable now, and the values are still the rule's.
        assert rule.to_dict()["detection"]["sel"] == {f"$event1.{key}": value for key, value in sel.items()}


def _secops_udm(*steps: PreprocessingTransformation) -> ProcessingPipeline:
    """The steps and then secops_udm, without the event types."""
    return ProcessingPipeline([ProcessingItem(step) for step in steps]) + secops_udm_pipeline(prepend_metadata=False)


DNS_QUERY = {"category": "dns_query", "product": "windows"}
DNS_TYPE = "network.dns.questions.type"
IMPORT_HASH = "target.process.file.file_metadata.pe.import_hash"

# A selection, its log source, the pipelines it is converted with, the selection saved after that, and the query the
# saved selection gives. In the last conversion a step changes the second value of the list, and so writes the list's
# values into the text the rule is saved with.
SAVED: dict[str, tuple[dict[str, Any], dict[str, str] | None, list[ProcessingPipeline], object, str]] = {
    "case": (
        {"principal.hostname": ["*", "AB"]},
        None,
        [_secops_udm(CaseTransformation("lower")), _secops_udm(CaseTransformation("lower"))],
        {"principal.hostname": ["*", "ab"]},
        '(principal.hostname != "" OR principal.hostname = "ab" nocase)',
    ),
    "replaced text, two stars": (
        {"principal.hostname": ["**", "ab"]},
        None,
        [_secops_udm(), _secops_udm(ReplaceStringTransformation("a", "x"))],
        {"principal.hostname": ["**", "xb"]},
        '(principal.hostname != "" OR principal.hostname = "xb" nocase)',
    ),
    "DNS record type": (
        {"record_type": ["*", "TXT"]},
        DNS_QUERY,
        [ProcessingPipeline(), _secops_udm()],
        {DNS_TYPE: ["*", 16]},
        f"({DNS_TYPE} != 0 OR {DNS_TYPE} = 16)",
    ),
    "hash prefix": (
        {"Hashes": ["*", "MD5=abc"]},
        None,
        [ProcessingPipeline(), _secops_udm()],
        {"hash": ["*", "MD5=abc"]},
        '(hash != "" OR hash = "abc" nocase)',
    ),
    "import hash": (
        {"Hashes": ["*", "IMPHASH=abc"]},
        None,
        [ProcessingPipeline(), _secops_udm()],
        [{"hash": "*"}, {IMPORT_HASH: "abc"}],
        f'(hash != "" OR {IMPORT_HASH} = "abc" nocase)',
    ),
}


@pytest.mark.parametrize("row", SAVED)
def test_a_rule_converted_again_is_saved_with_the_star(row: str) -> None:
    sel, logsource, pipelines, saved, query = SAVED[row]
    rules = _rules(sel, "sel", logsource)
    for pipeline in pipelines:
        SecOpsBackend(pipeline).convert(rules)
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    assert rule.to_dict()["detection"] == {"sel": saved, "condition": "sel"}
    assert SecOpsBackend(_secops_udm()).convert(_rules(saved, "sel", logsource)) == [query]


def test_a_base_rule_of_a_correlation_rule() -> None:
    login = "title: Login\nname: login\nlogsource: {product: nosuch}\ndetection:\n"
    login += "  sel: {src.ip: '*'}\n  filter: {target.port: '*'}\n  condition: sel and not filter\n"
    assert new_backend().convert(collection(login, correlation()), "yara_l") == [
        expected_rule(
            [
                'any $event1.src.ip != "" AND $event1.target.port = 0',
                "$group_principal_ip = $event1.principal.ip",
            ],
            "#event1 >= 10",
        )
    ]


# The step on its own.


def _item(sel: object) -> tuple[SigmaRule, SigmaDetectionItem]:
    [rule] = _rules(sel).rules
    assert isinstance(rule, SigmaRule)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    return rule, item


def test_only_a_star_is_replaced() -> None:
    rule, item = _item({"src.ip": ["*", "a*", "", 5]})
    before = list(item.value)
    StarToExistsTransformation().apply(rule)
    assert item.value[0] == SigmaExists(True) and SigmaExists(True) == item.value[0]
    assert item.value[0] != SigmaExists(False)
    assert all(new is old for new, old in zip(item.value[1:], before[1:], strict=True))
    assert item.original_value == before


def test_a_value_without_a_field_is_left_alone() -> None:
    rule, item = _item(["*"])
    [before] = item.value
    StarToExistsTransformation().apply(rule)
    assert item.field is None
    assert item.value[0] is before


def test_only_a_star_inside_an_expansion_is_replaced() -> None:
    rule, item = _item({"src.ip|windash": "-a"})
    [expansion] = item.value
    assert isinstance(expansion, SigmaExpansion)
    StarToExistsTransformation().apply(rule)
    assert item.value[0] is expansion
    star, text, number = SigmaString("*"), SigmaString("a"), SigmaNumber(5)
    expansion.values = [text, star, number]
    StarToExistsTransformation().apply(rule)
    [replaced] = item.value
    assert isinstance(replaced, SigmaExpansion)
    assert replaced.values[0] is text and replaced.values[2] is number
    assert replaced.values[1] == SigmaExists(True)
    assert expansion.values == [text, star, number]  # the original expansion is not changed


@pytest.mark.parametrize(
    ("output_format", "identifier"), [("default", "default_star_to_exists"), ("yara_l", "yara_l_star_to_exists")]
)
def test_only_an_item_with_a_star_is_marked_as_processed(output_format: str, identifier: str) -> None:
    rules = _rules({"src.ip": "*", "target.port": 5})
    SecOpsBackend(secops_udm_pipeline()).convert(rules, output_format)
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    [star, number] = rule.detection.detections["sel"].detection_items
    assert isinstance(star, SigmaDetectionItem) and isinstance(number, SigmaDetectionItem)
    assert star.was_processed_by(identifier)
    assert not number.was_processed_by(identifier)
