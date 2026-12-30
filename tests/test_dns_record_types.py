"""DNS rules convert, and record type names become the numbers UDM stores (#98).

Sigma's DNS rules write `record_type: TXT`, `answers` and `answer`. The UDM field `network.dns.questions.type` is a
number (uint32), which the backend writes only as a number. So is `network.dns.answers.type` (#236). Every expected
query below is compared whole.
"""

import re
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.mappings import dns_record_types
from tests.query_oracle import query_line

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
PREPEND = pytest.mark.parametrize("prepend_metadata", [True, False])

RULE = """
title: t
status: test
logsource:
    category: {category}
detection:
    sel:
        {sel}
    other:
        QueryName: a
    condition: {condition}
"""

FIELD = "network.dns.questions.type"
# In front of a condition that is about every value of the field, and of one that some value has to meet: "all" and
# "any" in YARA-L, because an event can have several questions and answers (#75, #179). The default format has "all"
# too, and nothing for the second (#199).
ALL, ANY = "<all>", "<any>"
NAME = f'{ANY}network.dns.questions.name = "a" nocase'
ANSWERS = "network.dns.answers.data"
ANSWER_TYPE = "network.dns.answers.type"
PAGE = Path(__file__).resolve().parent.parent / "docs" / "field-values.md"


def _convert(
    sel: str,
    condition: str = "sel",
    output_format: str = "default",
    prepend_metadata: bool = True,
    category: str = "dns",
) -> str:
    rule = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition, category=category))
    queries = SecOpsBackend(secops_udm_pipeline(prepend_metadata)).convert(rule, output_format)
    assert len(queries) == 1
    return queries[0]


def _expected(query: str, output_format: str, prepend_metadata: bool = True) -> str:
    for mark, word in ((ALL, "all "), (ANY, "any ")):
        query = query.replace(mark, "" if output_format == "default" and mark == ANY else word)
    if output_format == "default":
        return f'metadata.event_type = "NETWORK_DNS" AND {query_line(query)}' if prepend_metadata else query
    query = query_line(re.sub(r"\b(network\.\w+(?:\.\w+)*)", r"$event1.\1", query))
    lines = f'    $event1.metadata.event_type = "NETWORK_DNS"\n    {query}' if prepend_metadata else f"    {query}"
    return (
        f'rule sigma_t {{\n  meta:\n    rule_name = "t"\n    status = "test"\n\n'
        f"  events:\n{lines}\n\n  condition:\n    $event1\n}}"
    )


def _error(value: str) -> str:
    return (
        f"The value {value!r} can't be used on '{FIELD}': write a DNS record type name from IANA's registry (such as "
        "A, TXT or HTTPS) or its number, without wildcards or the cased modifier. ANY and ALL (every record type) are "
        "the number 255"
    )


@pytest.mark.parametrize("name", sorted(dns_record_types))
def test_every_name_becomes_its_number_in_any_case(name: str) -> None:
    expected = _expected(f"{FIELD} = {dns_record_types[name]}", "default")
    for spelling in (name, name.upper()):
        assert _convert(f"record_type: '{spelling}'") == expected


CASES = [
    ("record_type: TXT", f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16"),
    ("record_type: tXt", f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16"),
    ("record_type: nsap-ptr", f"{ANY}{FIELD} = 23", f"{ALL}{FIELD} != 23"),
    (f"{FIELD}: TXT", f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16"),
    (f"{ANSWER_TYPE}: TXT", f"{ANY}{ANSWER_TYPE} = 16", f"{ALL}{ANSWER_TYPE} != 16"),
    (
        f"{ANSWER_TYPE}: [a, 1, AAAA]",
        f"({ANY}{ANSWER_TYPE} = 1 OR {ANY}{ANSWER_TYPE} = 28)",
        f"{ALL}{ANSWER_TYPE} != 1 AND {ALL}{ANSWER_TYPE} != 28",
    ),
    ("record_type: 16", f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16"),
    ("record_type: '16'", f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16"),
    # ANY's number is written, and so is a number no type has.
    ("record_type: 255", f"{ANY}{FIELD} = 255", f"{ALL}{FIELD} != 255"),
    ("record_type: 54", f"{ANY}{FIELD} = 54", f"{ALL}{FIELD} != 54"),
    # Quoted, NULL is the record type 10. Unquoted, YAML reads it as null: the field isn't set.
    ("record_type: 'NULL'", f"{ANY}{FIELD} = 10", f"{ALL}{FIELD} != 10"),
    ("record_type: NULL", f"{ALL}{FIELD} = 0", f"{ANY}{FIELD} != 0"),
    ("record_type: ''", f"{ALL}{FIELD} = 0", f"{ANY}{FIELD} != 0"),
    ("record_type|cased: ''", f"{ALL}{FIELD} = 0", f"{ANY}{FIELD} != 0"),
    ("record_type|exists: true", f"{ANY}{FIELD} != 0", f"{ALL}{FIELD} = 0"),
    # "*" alone means that the field is set, and is never merged with a number or another "*" (#187).
    ("record_type: '*'", f"{ANY}{FIELD} != 0", f"{ALL}{FIELD} = 0"),
    ("record_type|cased: '**'", f"{ANY}{FIELD} != 0", f"{ALL}{FIELD} = 0"),
    ("record_type|contains: ''", f"{ANY}{FIELD} != 0", f"{ALL}{FIELD} = 0"),
    (
        "record_type: ['*', TXT, 16, '*']",
        f"({ANY}{FIELD} != 0 OR {ANY}{FIELD} = 16 OR {ANY}{FIELD} != 0)",
        f"{ALL}{FIELD} = 0 AND {ALL}{FIELD} != 16 AND {ALL}{FIELD} = 0",
    ),
    (
        "record_type: [TXT, 16, 'NULL']",
        f"({ANY}{FIELD} = 16 OR {ANY}{FIELD} = 10)",
        f"{ALL}{FIELD} != 16 AND {ALL}{FIELD} != 10",
    ),
    (
        "record_type: [txt, AAAA]",
        f"({ANY}{FIELD} = 16 OR {ANY}{FIELD} = 28)",
        f"{ALL}{FIELD} != 16 AND {ALL}{FIELD} != 28",
    ),
    ("record_type: [TXT, '16', 16, 16.0, txt]", f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16"),
    ("record_type|all: [TXT, 16]", f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16"),
    (
        "record_type|all: [TXT, A]",
        f"{ANY}{FIELD} = 16 AND {ANY}{FIELD} = 1",
        f"({ALL}{FIELD} != 16) OR ({ALL}{FIELD} != 1)",
    ),
    ("answers: x", f'{ANY}{ANSWERS} = "x" nocase', f'{ALL}{ANSWERS} != "x" nocase'),
    ("answer: x", f'{ANY}{ANSWERS} = "x" nocase', f'{ALL}{ANSWERS} != "x" nocase'),
    ("answer|contains: x", f"{ANY}{ANSWERS} = /x/ nocase", f"{ALL}{ANSWERS} != /x/ nocase"),
]


def _under(condition: str, positive: str, negated: str) -> str:
    return {
        "sel": positive,
        "not sel": negated,
        "other and sel": f"{NAME} AND {positive}",
        "other or not sel": f"{NAME} OR ({negated})",
    }[condition]


@FORMATS
@PREPEND
@pytest.mark.parametrize(("sel", "positive", "negated"), CASES)
def test_conversion_and_negation(
    sel: str, positive: str, negated: str, output_format: str, prepend_metadata: bool
) -> None:
    for condition, expected in (("sel", positive), ("not sel", negated)):
        assert _convert(sel, condition, output_format, prepend_metadata) == _expected(
            expected, output_format, prepend_metadata
        )


@FORMATS
@pytest.mark.parametrize("condition", ["other and sel", "other or not sel"])
def test_joined_with_another_field(condition: str, output_format: str) -> None:
    expected = _under(condition, f"{ANY}{FIELD} = 16", f"{ALL}{FIELD} != 16")
    assert _convert("record_type: TXT", condition, output_format) == _expected(expected, output_format)


@FORMATS
def test_the_neq_modifier_and_comparisons(output_format: str) -> None:
    assert _convert("record_type|neq: TXT", "sel", output_format) == _expected(f"{ALL}{FIELD} != 16", output_format)
    assert _convert("record_type|gte: 16", "sel", output_format) == _expected(f"{ANY}{FIELD} >= 16", output_format)


@FORMATS
def test_a_rule_with_a_record_type_and_answers(output_format: str) -> None:
    # The shape of SigmaHQ's net_dns_susp_txt_exec_strings.yml.
    sel = "record_type: TXT\n        answer|contains: [IEX, Invoke-Expression, cmd.exe]"
    expected = rf"{ANY}{FIELD} = 16 AND {ANY}{ANSWERS} = /IEX|Invoke-Expression|cmd\.exe/ nocase"
    assert _convert(sel, "sel", output_format) == _expected(expected, output_format)


@pytest.mark.parametrize("category", ["dns", "dns_query", "network_connection", "firewall", "proxy"])
def test_log_sources_with_the_network_mappings(category: str) -> None:
    query = _convert("record_type: TXT\n        answers: x", prepend_metadata=False, category=category)
    assert query == f'{FIELD} = 16 AND {ANSWERS} = "x" nocase'


@pytest.mark.parametrize(
    ("sel", "value"),
    [
        ("record_type: ANY", "ANY"),
        ("record_type: ALL", "ALL"),
        ("record_type: '?*'", "?*"),
        ("record_type: ['*', TXT*]", "TXT*"),
        ("record_type: TXT*", "TXT*"),
        ("record_type|contains: TXT", "*TXT*"),
        ("record_type|startswith: TXT", "TXT*"),
        ("record_type|endswith: TXT", "*TXT"),
        ("record_type: DELEG", "DELEG"),
        ("record_type: NOPE", "NOPE"),
        ("record_type: [TXT, NOPE]", "NOPE"),
        ("record_type: '016'", "016"),
        ("record_type: ' TXT'", " TXT"),
        # The Kelvin sign lower-cases to the ASCII letter k, so only the ASCII check keeps this from being KEY.
        ("record_type: \u212aEY", "\u212aEY"),
        ("record_type|cased: TXT", "TXT"),
        ("record_type|cased: '16'", "16"),
        (f"{FIELD}: ANY", "ANY"),
    ],
)
@FORMATS
def test_text_that_is_not_a_record_type_is_an_error(sel: str, value: str, output_format: str) -> None:
    with pytest.raises(SigmaTransformationError) as caught:
        _convert(sel, output_format=output_format)
    assert str(caught.value) == _error(value)


def test_the_error_names_the_rule_file(tmp_path: Path) -> None:
    path = tmp_path / "rule.yml"
    path.write_text(RULE.format(sel="record_type: ANY", condition="sel", category="dns"), encoding="utf-8")
    rule = SigmaCollection.load_ruleset([path])
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(rule) == []
    [(_, error)] = backend.errors
    assert isinstance(error, SigmaTransformationError)
    assert error.source == SigmaRuleLocation(path)


@pytest.mark.parametrize("field", ["network.dns.additional.type", "network.dns.authority.type"])
def test_other_record_type_fields_still_take_numbers_only(field: str) -> None:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as caught:
        _convert(f"{field}: TXT")
    assert str(caught.value) == (
        f"Value 'TXT' can't be used on the numeric field '{field}' (uint32): write a whole number from 0 to "
        "4294967295 in decimal digits, without a sign, spaces or leading zeros"
    )
    assert _convert(f"{field}: 16", prepend_metadata=False) == f"{field} = 16"


def test_a_name_that_is_a_record_type_stays_text_on_a_string_field() -> None:
    assert _convert("QueryName: TXT", prepend_metadata=False) == 'network.dns.questions.name = "TXT" nocase'


def test_the_converted_rule_can_still_be_saved() -> None:
    rule = SigmaCollection.from_yaml(RULE.format(sel="record_type|expand: TXT", condition="sel", category="dns"))
    SecOpsBackend(secops_udm_pipeline()).convert(rule)
    saved = rule.rules[0].to_dict()
    assert saved["detection"]["sel"] == {FIELD: 16}


def test_a_converted_rule_with_a_star_can_be_saved_and_read_again() -> None:
    rule = SigmaCollection.from_yaml(RULE.format(sel="record_type: ['*', TXT]", condition="sel", category="dns"))
    [query] = SecOpsBackend(secops_udm_pipeline()).convert(rule)
    saved = rule.rules[0].to_dict()
    assert saved["detection"]["sel"] == {FIELD: ["*", 16]}
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_dicts([saved])) == [query]


def _documented_rows() -> list[tuple[str, str]]:
    """The (rule, query) rows of the table in the record type section of `docs/field-values.md`."""
    section = PAGE.read_text(encoding="utf-8").split("\n## record_type and dns.answers.type\n")[1].split("\n## ")[0]
    return re.findall(r"^\| `(.+?)` \| `(.+?)` \|$", section, re.MULTILINE)


def test_the_documented_examples_are_what_the_backend_writes() -> None:
    rows = _documented_rows()
    assert len(rows) == 6
    for sel, query in rows:
        assert _convert(sel, prepend_metadata=False) == query
