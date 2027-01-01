"""Regression tests for the YARA-L meta: block and rule name: #43 and #44.

Every test compares a whole output or a whole error message. A round-trip test parses the
meta: block back with a checker written here, independent of the code under test.
"""

import re
from collections.abc import Sequence
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.quoting import LINE_BREAK_CHARS, quoted_string
from sigma.rule import SigmaRuleTag

EVENTS = (
    '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n    $event1.target.process.file.full_path = "x.exe" nocase'
)

# The rule name the tests expect must match this pattern; it is written out here rather than
# imported, so the tests don't share a mistake with the code.
IDENTIFIER = re.compile(r"[a-z_][a-z0-9_]*")


def _rule_dict(**fields: Any) -> dict[str, Any]:
    """A rule with the title "Hostile meta", and any fields given replacing or adding to it."""
    rule: dict[str, Any] = {
        "title": "Hostile meta",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"sel": {"Image": "x.exe"}, "condition": "sel"},
    }
    rule.update(fields)
    return rule


def _parse(collect_errors: bool = False, **fields: Any) -> SigmaCollection:
    """Parse a fresh rule, since pipelines change the rules they convert."""
    return SigmaCollection.from_dicts([_rule_dict(**fields)], collect_errors=collect_errors)


def _convert(collection: SigmaCollection) -> str:
    output = SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l")
    assert isinstance(output, list)
    assert len(output) == 1
    return output[0]


def _expected(name: str, meta_lines: list[str], outcome_lines: Sequence[str] = ()) -> str:
    """The whole YARA-L output for the detection above. The events: layout (#40) is pinned as
    it is today, and the text runs from "rule" to the closing brace with nothing around it (#19).
    outcome_lines, already indented, make an outcome: section between events: and condition: (#116)."""
    outcome = "".join(f"\n\n  outcome:\n{line}" if i == 0 else f"\n{line}" for i, line in enumerate(outcome_lines))
    return (
        f"rule {name} {{\n  meta:\n"
        + "\n".join(meta_lines)
        + f"\n\n  events:\n{EVENTS}{outcome}\n\n  condition:\n    $event1\n}}"
    )


def test_expected_helper_builds_the_yara_l_template():
    """The helper above is checked against a literal, so the other tests can't share its mistakes."""
    assert _expected("hostile_meta", ['    rule_name = "Hostile meta"', '    author = "a"']) == (
        'rule hostile_meta {\n  meta:\n    rule_name = "Hostile meta"\n    author = "a"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.target.process.file.full_path = "x.exe" nocase\n\n'
        "  condition:\n    $event1\n}"
    )
    assert _expected("hostile_meta", ['    rule_name = "Hostile meta"'], ["    $risk_score = 1", "    $x = 2"]) == (
        'rule hostile_meta {\n  meta:\n    rule_name = "Hostile meta"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.target.process.file.full_path = "x.exe" nocase\n\n'
        "  outcome:\n    $risk_score = 1\n    $x = 2\n\n"
        "  condition:\n    $event1\n}"
    )


# Each case: an id, the text in the rule, how it is written between the quotes, and the rule
# name it gives as a title.
HOSTILE_CASES: list[tuple[str, str, str, str]] = [
    ("quote", '"', '\\"', "sigma_"),
    ("backslash", "\\", "\\\\", "sigma_"),
    ("trailing-backslash", "a\\", "a\\\\", "sigma_a"),
    ("backslash-quote", '\\"', '\\\\\\"', "sigma_"),
    ("backslash-t", "\\t", "\\\\t", "sigma_t"),
    ("windows-path", "C:\\Users\\x", "C:\\\\Users\\\\x", "c_users_x"),
    ("quote-and-section", '" events: x', '\\" events: x', "events_x"),
    ("line-comment", "x // y", "x // y", "x_y"),
    ("block-comment", "x /* y */", "x /* y */", "x_y"),
    ("backtick", "`", "`", "sigma_"),
    ("right-to-left-override", "\u202e", "\u202e", "sigma_"),
]
HOSTILE = [pytest.param(raw, written, name, id=case_id) for case_id, raw, written, name in HOSTILE_CASES]


def test_hostile_cases_written_forms():
    """Pin the written forms above: each is the text with every backslash doubled and a backslash put before every
    double quote, and nothing else changed."""
    for _, raw, written, _ in HOSTILE_CASES:
        assert written == raw.replace("\\", "\\\\").replace('"', '\\"')


# Each meta field: how to set it in the rule, whether the rule must be parsed with
# collect_errors=True (pySigma rejects these values otherwise), and the meta lines it
# gives, with {v} standing for the written value. pySigma 2.4.1 and later turn an id that isn't a
# UUID into None while parsing (`from_dict_common_params` in sigma/rule/base.py), so an id is
# assigned to the parsed rule instead (see ASSIGNED_AFTER_PARSING).
FIELDS = [
    pytest.param(lambda v: {"title": v}, False, ['    rule_name = "{v}"'], id="title"),
    pytest.param(lambda v: {"id": v}, False, ['    rule_name = "Hostile meta"', '    id = "{v}"'], id="id"),
    pytest.param(
        lambda v: {"description": v},
        False,
        ['    rule_name = "Hostile meta"', '    description = "{v}"'],
        id="description",
    ),
    pytest.param(lambda v: {"author": v}, False, ['    rule_name = "Hostile meta"', '    author = "{v}"'], id="author"),
    pytest.param(
        lambda v: {"references": ["https://a", v]},
        False,
        ['    rule_name = "Hostile meta"', '    reference = "https://a, {v}"'],
        id="reference",
    ),
    pytest.param(
        lambda v: {"tags": ["attack.t1059", "x." + v]},
        False,
        ['    rule_name = "Hostile meta"', '    tags = "attack.t1059, x.{v}"', '    technique = "T1059"'],
        id="tag",
    ),
    pytest.param(lambda v: {"level": v}, True, ['    rule_name = "Hostile meta"', '    severity = "{V}"'], id="level"),
    pytest.param(
        lambda v: {"falsepositives": [v, "Admins"]},
        False,
        ['    rule_name = "Hostile meta"', '    false_positives = "{v}, Admins"'],
        id="falsepositive",
    ),
]


ASSIGNED_AFTER_PARSING = ("id",)


@pytest.mark.parametrize(("fields", "collect_errors", "meta_lines"), FIELDS)
@pytest.mark.parametrize(("raw", "written", "name_as_title"), HOSTILE)
def test_hostile_meta_value_is_escaped(fields, collect_errors, meta_lines, raw, written, name_as_title):
    """#44: a meta value is written between double quotes with \\ and " escaped, so it can't end
    its string early or add lines of its own. Nothing else in the text is changed."""
    set_fields = fields(raw)
    name = name_as_title if "title" in set_fields else "hostile_meta"
    # The parser would drop this text, so it is assigned to the parsed rule, as the date test does.
    assigned = {key: set_fields.pop(key) for key in ASSIGNED_AFTER_PARSING if key in set_fields}
    collection = _parse(collect_errors=collect_errors, **set_fields)
    for key, value in assigned.items():
        setattr(collection.rules[0], key, value)
    output = _convert(collection)
    # The level is written capitalized ({V}); every other value is written as it is ({v}).
    written_level = raw.capitalize().replace("\\", "\\\\").replace('"', '\\"')
    lines = [line.replace("{v}", written).replace("{V}", written_level) for line in meta_lines]
    assert output == _expected(name, lines)


# pySigma turns a date it can't parse into None, so text can only reach the date field when a
# caller assigns it to a parsed rule. setattr keeps the type checker from rejecting the string.
DATE = "date"
ID = "id"  # a variable name keeps the type checker from rejecting a string assigned to a UUID field


@pytest.mark.parametrize(("raw", "written", "name_as_title"), HOSTILE)
def test_hostile_date_set_after_parsing_is_escaped(raw, written, name_as_title):
    """#44: the date is written through the same writer as every other meta value."""
    collection = _parse()
    setattr(collection.rules[0], DATE, raw)
    assert _convert(collection) == _expected(
        "hostile_meta", ['    rule_name = "Hostile meta"', f'    date = "{written}"']
    )


# Every hostile text above, in one string.
COMBINED = "".join(raw for _, raw, _, _ in HOSTILE_CASES)


def _meta_pair(line: str) -> tuple[str, str]:
    """Parse one meta line, '    key = "value"', and return the key and the value's text.

    Inside the string, a backslash may only escape a backslash or a double quote: those are
    the only escapes the writer uses. The string must end on the line, and nothing may follow it.
    """
    m = re.match(r'    ([a-z_]+) = "', line)
    if m is None:
        raise AssertionError(f"not a meta line: {line!r}")
    value: list[str] = []
    i = m.end()
    while True:
        if i >= len(line):
            raise AssertionError(f"string doesn't end in {line!r}")
        c = line[i]
        if c == '"':
            break
        if c == "\\":
            escaped = line[i + 1 : i + 2]
            if escaped not in ("\\", '"'):
                raise AssertionError(f"unexpected escape {line[i : i + 2]!r} in {line!r}")
            value.append(escaped)
            i += 2
            continue
        value.append(c)
        i += 1
    if i + 1 != len(line):
        raise AssertionError(f"text after the string in {line!r}")
    return m.group(1), "".join(value)


def _meta_block(block: str) -> list[tuple[str, str]]:
    """Parse a meta block. It is split on every character str.splitlines() treats as a line
    break, so a value containing one can't pass as one line."""
    return [_meta_pair(line) for line in block.splitlines()]


_OUTPUT = re.compile(
    r"rule (?P<name>[^ ]*) \{\n  meta:\n(?P<meta>.*?)\n\n  events:\n"
    + re.escape(EVENTS)
    + r"(?:\n\n  outcome:\n(?P<outcome>(?:    \$[a-z][a-z0-9_]* = [^\n]*\n?)+?))?"
    + r"\n\n  condition:\n    \$event1\n\}",
    re.DOTALL,
)


@pytest.mark.parametrize(
    ("block", "reason"),
    [
        pytest.param('    a = "x" y', "text after the string", id="text-after"),
        pytest.param('    a = "x', "string doesn't end", id="unterminated"),
        pytest.param('    a = "x\\"', "string doesn't end", id="escaped-closing-quote"),
        pytest.param('    a = "x\\q"', "unexpected escape '\\\\q'", id="unknown-escape"),
        pytest.param('    a = "x\\', "unexpected escape '\\\\'", id="backslash-at-end"),
        pytest.param("    a = x", "not a meta line", id="unquoted"),
        pytest.param('a = "x"', "not a meta line", id="not-indented"),
        pytest.param('    A = "x"', "not a meta line", id="upper-case-key"),
        pytest.param('    a = "x"\n    b', "not a meta line", id="second-line"),
        pytest.param('    a = "x\u2028y"', "string doesn't end", id="line-separator"),
        pytest.param('    a = "x\ry"', "string doesn't end", id="carriage-return"),
    ],
)
def test_meta_block_checker_rejects(block, reason):
    """The checker fails on anything but key = "string" lines, so the round-trip test can fail."""
    with pytest.raises(AssertionError, match="^" + re.escape(reason)):
        _meta_block(block)


def test_meta_block_checker_accepts_escapes():
    assert _meta_block('    a = "x\\"y\\\\"\n    b_c = ""') == [("a", 'x"y\\'), ("b_c", "")]


def test_hostile_text_in_every_meta_field_round_trips():
    """#44: with hostile text in every field at once, the meta block parses as exactly the
    expected keys, in order, and each value reads back as the rule's own text."""
    collection = _parse(
        collect_errors=True,
        title=COMBINED,
        description=COMBINED,
        author=COMBINED,
        references=[COMBINED, "b"],
        tags=["attack.execution", "attack.t1059.001", "x." + COMBINED, "y.z"],
        level=COMBINED,
        falsepositives=[COMBINED, "c"],
    )
    # pySigma 2.4.1 and later drop an id that isn't a UUID while parsing, so it is assigned afterwards.
    setattr(collection.rules[0], ID, COMBINED)
    setattr(collection.rules[0], DATE, COMBINED)
    output = _convert(collection)
    m = _OUTPUT.fullmatch(output)
    assert m is not None, output
    assert _meta_block(m.group("meta")) == [
        ("rule_name", COMBINED),
        ("id", COMBINED),
        ("description", COMBINED),
        ("author", COMBINED),
        ("reference", COMBINED + ", b"),
        ("date", COMBINED),
        ("tags", "attack.execution, attack.t1059.001, x." + COMBINED + ", y.z"),
        ("severity", COMBINED.capitalize()),
        ("tactic", "TA0002"),
        ("technique", "T1059.001"),
        ("false_positives", COMBINED + ", c"),
    ]
    assert IDENTIFIER.fullmatch(m.group("name"))


LINE_BREAK_ERROR = (
    "Meta value for {key!r} {value!r} contains the line break character U+{code_point},"
    " which the SecOps backend can't write into a query"
)


def test_level_with_line_break_is_rejected(tmp_path):
    """#44: pySigma doesn't check level when a rule is parsed with collect_errors=True, so it can
    carry a quote and a line break. This is the reproduction from the issue. The id guard is covered by
    test_line_break_set_after_parsing_is_rejected[id-*], because pySigma 2.4.1 and later drop a bad id."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_yaml(
        "title: t\n"
        'level: "abc\\" x\\ny"\n'
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {sel: {Image: x.exe}, condition: sel}\n",
        collect_errors=True,
        source=source,
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (LINE_BREAK_ERROR.format(key="severity", value='Abc\\" x\ny', code_point="000A"),)
    assert excinfo.value.source == source


def test_id_that_is_not_a_uuid_is_dropped_by_pysigma_and_left_out(tmp_path):
    """pySigma 2.4.1 and later (`from_dict_common_params` in sigma/rule/base.py) record a
    SigmaIdentifierError and set the id to None, so a text id with a quote and a line break never
    reaches the writer and the rule converts with no id line."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_yaml(
        "title: Hostile meta\n"
        'id: "abc\\" x\\ny"\n'
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {sel: {Image: x.exe}, condition: sel}\n",
        collect_errors=True,
        source=source,
    )
    rule = collection.rules[0]
    assert rule.id is None
    assert [type(error).__name__ for error in rule.errors] == ["SigmaIdentifierError"]
    assert _convert(collection) == _expected("hostile_meta", ['    rule_name = "Hostile meta"'])


# Each character Python's str.splitlines() splits on, and its code point.
LINE_BREAKS = [
    pytest.param("\n", "000A", id="U+000A"),
    pytest.param("\r", "000D", id="U+000D"),
    pytest.param("\x0b", "000B", id="U+000B"),
    pytest.param("\x0c", "000C", id="U+000C"),
    pytest.param("\x1c", "001C", id="U+001C"),
    pytest.param("\x1d", "001D", id="U+001D"),
    pytest.param("\x1e", "001E", id="U+001E"),
    pytest.param("\x85", "0085", id="U+0085"),
    pytest.param("\u2028", "2028", id="U+2028"),
    pytest.param("\u2029", "2029", id="U+2029"),
]


def test_line_break_cases_are_line_break_chars():
    """The cases above are exactly LINE_BREAK_CHARS, and exactly what str.splitlines() splits on."""
    expected = {chr(c) for c in range(0x110000) if len(f"a{chr(c)}b".splitlines()) == 2}
    assert {case.values[0] for case in LINE_BREAKS} == expected == LINE_BREAK_CHARS


# Each field set on a parsed rule: the rule attribute, the meta key, how the text is stored, and
# how it reads in the meta value. setattr lets id, date and level hold text, as a caller can make
# them do.
ASSIGNED_FIELDS = [
    pytest.param("title", "rule_name", lambda t: t, "{t}", id="title"),
    pytest.param("id", "id", lambda t: t, "{t}", id="id"),
    pytest.param("description", "description", lambda t: t, "{t}", id="description"),
    pytest.param("author", "author", lambda t: t, "{t}", id="author"),
    pytest.param("references", "reference", lambda t: ["r", t], "r, {t}", id="reference"),
    pytest.param("date", "date", lambda t: t, "{t}", id="date"),
    pytest.param("tags", "tags", lambda t: [SigmaRuleTag("x", t)], "x.{t}", id="tag"),
    pytest.param("level", "severity", lambda t: t, "{T}", id="level"),
    pytest.param("falsepositives", "false_positives", lambda t: [t, "f"], "{t}, f", id="falsepositive"),
    pytest.param("name", "name", lambda t: t, "{t}", id="name"),
    pytest.param("taxonomy", "taxonomy", lambda t: t, "{t}", id="taxonomy"),
    pytest.param("status", "status", lambda t: t, "{t}", id="status"),
    pytest.param("license", "license", lambda t: t, "{t}", id="license"),
    pytest.param("modified", "modified", lambda t: t, "{t}", id="modified"),
    # The YARA-L pipeline maps field names and puts $event1. in front of each one.
    pytest.param("fields", "fields", lambda t: [t, "f"], "$event1.{t}, $event1.f", id="fields"),
    pytest.param("scope", "scope", lambda t: [t, "f"], "{t}, f", id="scope"),
]


@pytest.mark.parametrize(("line_break", "code_point"), LINE_BREAKS)
@pytest.mark.parametrize(("attribute", "key", "stored", "shown"), ASSIGNED_FIELDS)
def test_line_break_set_after_parsing_is_rejected(attribute, key, stored, shown, line_break, code_point, tmp_path):
    """#44: pySigma removes line breaks from most fields when it parses a rule (since 2.6.0, each one
    in description or falsepositives becomes a space instead), but not from id or level, and a field
    set on the rule object afterwards isn't cleaned, so the writer rejects line breaks itself. The
    message names the meta key."""
    collection = _parse()
    rule = collection.rules[0]
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    rule.source = source
    text = f"a{line_break}b"
    setattr(rule, attribute, stored(text))
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(collection)
    # {T} is the text as the writer sees a level: capitalized.
    value = shown.replace("{t}", text).replace("{T}", text.capitalize())
    assert excinfo.value.args == (LINE_BREAK_ERROR.format(key=key, value=value, code_point=code_point),)
    assert excinfo.value.source == source


@pytest.mark.parametrize(
    ("fields", "key", "value"),
    [
        pytest.param({"title": "a\ud800b"}, "rule_name", "a\ud800b", id="title"),
        pytest.param({"description": "a\ud800b"}, "description", "a\ud800b", id="description"),
        pytest.param({"references": ["a", "\ud800"]}, "reference", "a, \ud800", id="references"),
    ],
)
def test_lone_surrogate_in_meta_text_is_rejected(fields, key, value, tmp_path):
    """#90: a lone surrogate can't be encoded as UTF-8. The message names the meta key."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_dicts([_rule_dict(**fields)], source=source)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (
        f"Meta value for {key!r} {value!r} contains a lone surrogate U+D800, which can't be encoded as UTF-8",
    )
    assert excinfo.value.source == source


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        pytest.param({"references": 5}, "Rule field 'references' must be a list, not int", id="references-number"),
        pytest.param({"references": 'ab"c'}, "Rule field 'references' must be a list, not str", id="references-string"),
        pytest.param(
            {"falsepositives": "x"}, "Rule field 'falsepositives' must be a list, not str", id="falsepositives-string"
        ),
        pytest.param(
            {"falsepositives": {"a": 1}},
            "Rule field 'falsepositives' must be a list, not dict",
            id="falsepositives-mapping",
        ),
    ],
)
def test_list_field_that_is_not_a_list_is_rejected(fields, message, tmp_path):
    """pySigma keeps these values when a rule is parsed with collect_errors=True. A string used to
    be split into its characters, and a number raised TypeError."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_dicts([_rule_dict(**fields)], collect_errors=True, source=source)
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)
    assert excinfo.value.source == source


@pytest.mark.parametrize(
    ("attribute", "value", "message"),
    [
        pytest.param("tags", "x.y", "Rule field 'tags' must be a list, not str", id="tags-string"),
        pytest.param("references", {"a", "b"}, "Rule field 'references' must be a list, not set", id="references-set"),
        pytest.param(
            "references",
            (r for r in ["a"]),
            "Rule field 'references' must be a list, not generator",
            id="references-generator",
        ),
    ],
)
def test_list_field_assigned_a_non_list_is_rejected(attribute, value, message):
    """A non-list tags value can only be assigned: pySigma drops one when it parses a rule. A set
    is rejected because its order depends on Python's string hashing."""
    collection = _parse()
    setattr(collection.rules[0], attribute, value)
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (message,)


@pytest.mark.parametrize("attribute", ["references", "tags", "falsepositives"])
def test_list_field_set_to_none_is_left_out(attribute):
    """None means the rule has no value, as for author or description, so no line is written."""
    collection = _parse(references=["r"], tags=["x.y"], falsepositives=["f"])
    setattr(collection.rules[0], attribute, None)
    lines = {
        "references": '    reference = "r"',
        "tags": '    tags = "x.y"',
        "falsepositives": '    false_positives = "f"',
    }
    expected = ['    rule_name = "Hostile meta"'] + [line for name, line in lines.items() if name != attribute]
    assert _convert(collection) == _expected("hostile_meta", expected)


def test_list_field_may_be_a_tuple():
    collection = _parse()
    setattr(collection.rules[0], "references", ("a", "b"))  # noqa: B010 - a tuple isn't the declared type
    assert _convert(collection) == _expected(
        "hostile_meta", ['    rule_name = "Hostile meta"', '    reference = "a, b"']
    )


# Each case: the title, the rule name, and the title as written in the meta block.
RULE_NAMES = [
    pytest.param(
        'a/b (c) {d} "e" // f /* g',
        "a_b_c_d_e_f_g",
        'a/b (c) {d} \\"e\\" // f /* g',
        id="punctuation",
    ),
    pytest.param(
        "Rename (svchost) via cmd/powershell - test",
        "rename_svchost_via_cmd_powershell_test",
        "Rename (svchost) via cmd/powershell - test",
        id="issue-43",
    ),
    pytest.param("a\u00a0b", "a_b", "a\u00a0b", id="no-break-space"),
    pytest.param("\u00e9\u00e8 \u65e5\u672c", "sigma_", "\u00e9\u00e8 \u65e5\u672c", id="non-ascii-only"),
    pytest.param("caf\u00e9 au lait", "caf_au_lait", "caf\u00e9 au lait", id="non-ascii-letter"),
    pytest.param("\u212a b", "k_b", "\u212a b", id="kelvin-sign-lowers-to-ascii"),
    pytest.param("1st rule", "sigma_1st_rule", "1st rule", id="leading-digit"),
    pytest.param("Test", "sigma_test", "Test", id="one-word"),
    pytest.param("match", "sigma_match", "match", id="keyword"),
    pytest.param("rule", "sigma_rule", "rule", id="keyword-rule"),
    pytest.param("-- Hello, World! --", "hello_world", "-- Hello, World! --", id="punctuation-at-both-ends"),
    pytest.param("_a_ __b__", "a____b", "_a_ __b__", id="underscores-kept-inside"),
    pytest.param("", "sigma_", "", id="empty"),
    pytest.param("a/b", "a_b", "a/b", id="collides-slash"),
    pytest.param("a b", "a_b", "a b", id="collides-space"),
    pytest.param("A-B", "a_b", "A-B", id="collides-hyphen"),
    pytest.param("word " * 51 + "w", "word_" * 51 + "w", "word " * 51 + "w", id="256-characters"),
]


@pytest.mark.parametrize(("title", "name", "written"), RULE_NAMES)
def test_rule_name_is_an_identifier(title, name, written):
    """#43: the rule name keeps only lower-case ASCII letters, digits and underscores, and gets
    a "sigma_" prefix when it would be empty, start with a digit, or be one word."""
    assert IDENTIFIER.fullmatch(name)
    collection = _parse()
    collection.rules[0].title = title
    assert _convert(collection) == _expected(name, [f'    rule_name = "{written}"'])


def test_long_title_case_has_256_characters():
    """The "256-characters" case above really is that long."""
    assert len("word " * 51 + "w") == 256


def test_non_string_list_items_are_written():
    """pySigma accepts numbers in references and falsepositives; they used to raise TypeError."""
    output = _convert(_parse(references=[1, "x"], falsepositives=[2, 3.5]))
    assert output == _expected(
        "hostile_meta",
        ['    rule_name = "Hostile meta"', '    reference = "1, x"', '    false_positives = "2, 3.5"'],
    )


@pytest.mark.parametrize(
    ("yaml_title", "shown"),
    [
        pytest.param("title: 5\n", "5", id="number"),
        pytest.param("title: [a, b]\n", "['a', 'b']", id="list"),
        pytest.param("", "None", id="missing"),
    ],
)
def test_non_string_title_is_rejected(yaml_title, shown, tmp_path):
    """A title that isn't a string used to raise AttributeError; it now raises pySigma's
    SigmaTransformationError, which sigma-cli reports as a clean message."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    collection = SigmaCollection.from_yaml(
        yaml_title
        + "logsource: {category: process_creation, product: windows}\n"
        + "detection: {sel: {Image: x.exe}, condition: sel}\n",
        collect_errors=True,
        source=source,
    )
    with pytest.raises(SigmaTransformationError) as excinfo:
        _convert(collection)
    assert excinfo.value.args == (f"Rule title {shown} isn't a string",)
    assert excinfo.value.source == source


@pytest.mark.parametrize(
    ("text", "written"),
    [
        pytest.param("", '""', id="empty"),
        pytest.param("plain text", '"plain text"', id="plain"),
        pytest.param('a"b', '"a\\"b"', id="quote"),
        pytest.param("a\\b", '"a\\\\b"', id="backslash"),
        pytest.param("a\\", '"a\\\\"', id="trailing-backslash"),
        pytest.param('\\"', '"\\\\\\""', id="backslash-quote"),
        pytest.param("*?\t/`", '"*?\t/`"', id="other-characters-unchanged"),
    ],
)
def test_quoted_string(text, written):
    assert quoted_string(text) == written


@pytest.mark.parametrize(("line_break", "code_point"), LINE_BREAKS)
def test_quoted_string_rejects_line_breaks(line_break, code_point, tmp_path):
    """The message shows the escaped text, as the backend's value errors always have, and
    starts with "Value" unless the caller gives another label."""
    source = SigmaRuleLocation(tmp_path / "rule.yml")
    written = '\\"' + line_break
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        quoted_string('"' + line_break, source)
    assert excinfo.value.args == (
        f"Value {written!r} contains the line break character U+{code_point},"
        " which the SecOps backend can't write into a query",
    )
    assert excinfo.value.source == source
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        quoted_string('"' + line_break, source, "Meta value for 'k'")
    assert excinfo.value.args == (LINE_BREAK_ERROR.format(key="k", value=written, code_point=code_point),)
