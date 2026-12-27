"""Regression tests for value escaping and rejected values: #17, #24, #25, #27, #35, #36, #38 and #90.

The tests compare whole outputs or whole error messages, in both output formats, and a
property test checks that hostile values add no query structure.
"""

import re

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaPlaceholderError, SigmaRuleLocation
from sigma.pipelines.secops import secops_udm_pipeline
from tests.query_oracle import query_line

EVENT_TYPE = 'metadata.event_type = "PROCESS_LAUNCH"'


def _convert(detection: dict, condition: str, output_format: str) -> list[str]:
    """Convert a freshly parsed rule, since pipelines change the rules they convert."""
    rule = {
        "title": "Test",
        "status": "test",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {**detection, "condition": condition},
    }
    backend = SecOpsBackend(secops_udm_pipeline())
    return backend.convert(SigmaCollection.from_dicts([rule]), output_format)


def _expected(output_format: str, query: str) -> str:
    """The whole output for a query, written with UDM field names, in the given format."""
    if output_format == "default":
        return f"{EVENT_TYPE} AND {query_line(query)}"
    yara_l_query = query.replace("target.", "$event1.target.")
    return (
        'rule sigma_test {\n  meta:\n    rule_name = "Test"\n    status = "test"\n\n  events:\n'
        f"    $event1.{EVENT_TYPE}\n"
        f"    {query_line(yara_l_query)}\n\n"
        "  condition:\n    $event1\n}"
    )


def test_expected_helper_builds_the_yara_l_template():
    """The helper above is checked against a literal, so the other tests can't share its mistakes."""
    assert _expected("yara_l", 'target.process.command_line = "a" nocase') == (
        'rule sigma_test {\n  meta:\n    rule_name = "Test"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.target.process.command_line = "a" nocase\n\n'
        "  condition:\n    $event1\n}"
    )


FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])


# Each case: the detection, the query for "sel", and the query for "not sel".
CASES = [
    # #24: "/" in a value list closed the regex, and the rest of the value became query syntax.
    pytest.param(
        {"sel": {"CommandLine": ["a/ OR principal.user.userid = /root", "c"]}},
        r"target.process.command_line = /^a\/ OR principal\.user\.userid = \/root$|^c$/ nocase",
        r"(target.process.command_line != /^a\/ OR principal\.user\.userid = \/root$/ nocase"
        r" AND target.process.command_line != /^c$/ nocase)",
        id="24-list-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine": ["/etc/sudoers", "x"]}},
        r"target.process.command_line = /^\/etc\/sudoers$|^x$/ nocase",
        r"(target.process.command_line != /^\/etc\/sudoers$/ nocase AND target.process.command_line != /^x$/ nocase)",
        id="24-list-leading-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine": ["*/tmp/*", "*x"]}},
        r"target.process.command_line = /\/tmp\/|x$/ nocase",
        r"(target.process.command_line != /\/tmp\// nocase AND target.process.command_line != /x$/ nocase)",
        id="24-list-wildcard-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine": [5, "a/"]}},
        r"target.process.command_line = /^5$|^a\/$/ nocase",
        r"(target.process.command_line != /^5$/ nocase AND target.process.command_line != /^a\/$/ nocase)",
        id="24-list-number-and-slash",
    ),
    # #17: a wildcard inside the value was written without / delimiters.
    pytest.param(
        {"sel": {"CommandLine": "a*b"}},
        "target.process.command_line = /^a.*b$/ nocase",
        "target.process.command_line != /^a.*b$/ nocase",
        id="17-inner-multi",
    ),
    pytest.param(
        {"sel": {"CommandLine": "a?b"}},
        "target.process.command_line = /^a.b$/ nocase",
        "target.process.command_line != /^a.b$/ nocase",
        id="17-inner-single",
    ),
    pytest.param(
        {"sel": {"CommandLine|startswith": "a*b.c"}},
        r"target.process.command_line = /^a.*b\.c/ nocase",
        r"target.process.command_line != /^a.*b\.c/ nocase",
        id="17-startswith-inner",
    ),
    pytest.param(
        {"sel": {"CommandLine|endswith": "a*b/c"}},
        r"target.process.command_line = /a.*b\/c$/ nocase",
        r"target.process.command_line != /a.*b\/c$/ nocase",
        id="17-endswith-inner",
    ),
    pytest.param(
        {"sel": {"CommandLine|contains": "a*b"}},
        "target.process.command_line = /a.*b/ nocase",
        "target.process.command_line != /a.*b/ nocase",
        id="17-contains-inner",
    ),
    # The simple shapes are written as before.
    pytest.param(
        {"sel": {"CommandLine|startswith": "a/b"}},
        r"target.process.command_line = /^a\/b/ nocase",
        r"target.process.command_line != /^a\/b/ nocase",
        id="startswith",
    ),
    pytest.param(
        {"sel": {"CommandLine": 'a"b\\c'}},
        r'target.process.command_line = "a\"b\\c" nocase',
        r'target.process.command_line != "a\"b\\c" nocase',
        id="quoted-string",
    ),
    # #35: |cased values were quoted, then put inside the regex without escaping "/".
    pytest.param(
        {"sel": {"CommandLine|contains|cased": "a/ OR principal.hostname = /b"}},
        r"target.process.command_line = /a\/ OR principal\.hostname = \/b/",
        r"target.process.command_line != /a\/ OR principal\.hostname = \/b/",
        id="35-cased-contains",
    ),
    pytest.param(
        {"sel": {"CommandLine|startswith|cased": 'a"/'}},
        r'target.process.command_line = /^a"\//',
        r'target.process.command_line != /^a"\//',
        id="35-cased-startswith",
    ),
    pytest.param(
        {"sel": {"CommandLine|endswith|cased": "/a"}},
        r"target.process.command_line = /\/a$/",
        r"target.process.command_line != /\/a$/",
        id="35-cased-endswith",
    ),
    pytest.param(
        {"sel": {"CommandLine|cased": 'A"b'}},
        r'target.process.command_line = "A\"b"',
        r'target.process.command_line != "A\"b"',
        id="35-cased-exact",
    ),
    # A literal "*" or "?" (escaped in the rule) made the value unquoted; it is now a quoted
    # string with only the escapes Google documents (backslash and double quote).
    pytest.param(
        {"sel": {"CommandLine": "a\\*b\\?\\\\"}},
        r'target.process.command_line = "a*b?\\" nocase',
        r'target.process.command_line != "a*b?\\" nocase',
        id="literal-wildcard-characters",
    ),
    # #36: an all-wildcard value was written as the comment "//". It means that the field is set (#187).
    pytest.param(
        {"sel": {"CommandLine": "**"}},
        'target.process.command_line != ""',
        'target.process.command_line = ""',
        id="36-all-wildcards",
    ),
    pytest.param(
        {"sel": {"CommandLine": "*"}},
        'target.process.command_line != ""',
        'target.process.command_line = ""',
        id="36-one-wildcard",
    ),
    # #36: in a negated list each value gets its own regex, so an empty string or a value of
    # only "*" wildcards was written as "//". An empty string is "^$", in the positive list too (#18, #28), and a
    # value of only "*" wildcards gets a condition of its own (#187).
    pytest.param(
        {"sel": {"CommandLine": ["-", ""]}},
        "target.process.command_line = /^-$|^$/ nocase",
        "(target.process.command_line != /^-$/ nocase AND target.process.command_line != /^$/ nocase)",
        id="36-empty-string-in-list",
    ),
    pytest.param(
        {"sel": {"CommandLine": ["*", "x"]}},
        '(target.process.command_line != "" OR target.process.command_line = "x" nocase)',
        'target.process.command_line = "" AND target.process.command_line != "x" nocase',
        id="36-all-wildcard-in-list",
    ),
    # #27: |re values keep their backslashes. A / or " is escaped only when no backslash already escapes it.
    pytest.param(
        {"sel": {"CommandLine|re": r"\d+"}},
        r"target.process.command_line = /\d+/",
        r"target.process.command_line != /\d+/",
        id="27-regex-class",
    ),
    pytest.param(
        {"sel": {"CommandLine|re": 'foo/bar"baz'}},
        r"target.process.command_line = /foo\/bar\"baz/",
        r"target.process.command_line != /foo\/bar\"baz/",
        id="27-regex-bare-slash-and-quote",
    ),
    pytest.param(
        {"sel": {"CommandLine|re": r"a\/b\\c"}},
        r"target.process.command_line = /a\/b\\c/",
        r"target.process.command_line != /a\/b\\c/",
        id="27-regex-existing-escapes",
    ),
    # An even run of backslashes (escaped backslashes) leaves the / bare, so it gets one more backslash;
    # an odd run already escapes the /.
    pytest.param(
        {"sel": {"CommandLine|re": r"a\\/b"}},
        r"target.process.command_line = /a\\\/b/",
        r"target.process.command_line != /a\\\/b/",
        id="27-regex-even-backslashes-before-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine|re": r"a\\\/b"}},
        r"target.process.command_line = /a\\\/b/",
        r"target.process.command_line != /a\\\/b/",
        id="27-regex-odd-backslashes-before-slash",
    ),
    pytest.param(
        {"sel": {"CommandLine|re": r'a\\"b'}},
        r"target.process.command_line = /a\\\"b/",
        r"target.process.command_line != /a\\\"b/",
        id="27-regex-even-backslashes-before-quote",
    ),
    pytest.param(
        {"sel": {"CommandLine|re": r"a\\\"b"}},
        r"target.process.command_line = /a\\\"b/",
        r"target.process.command_line != /a\\\"b/",
        id="27-regex-odd-backslashes-before-quote",
    ),
    pytest.param(
        {"sel": {"CommandLine|re|i": "a/b"}},
        r"target.process.command_line = /(?i)a\/b/ nocase",
        r"target.process.command_line != /(?i)a\/b/ nocase",
        id="27-regex-flag-i",
    ),
    pytest.param(
        {"sel": {"CommandLine|re|m": "a/b"}},
        r"target.process.command_line = /(?m)a\/b/",
        r"target.process.command_line != /(?m)a\/b/",
        id="27-regex-flag-m",
    ),
    pytest.param(
        {"sel": {"CommandLine|re|s": "a/b"}},
        r"target.process.command_line = /(?s)a\/b/",
        r"target.process.command_line != /(?s)a\/b/",
        id="27-regex-flag-s",
    ),
    pytest.param(
        {"sel": {"CommandLine|re|i|m|s": "a/b"}},
        r"target.process.command_line = /(?ims)a\/b/ nocase",
        r"target.process.command_line != /(?ims)a\/b/ nocase",
        id="27-regex-flags-combined",
    ),
]


@FORMATS
@pytest.mark.parametrize(("detection", "plain", "negated"), CASES)
def test_value_is_written_inside_its_delimiters(detection, plain, negated, output_format):
    assert _convert(detection, "sel", output_format) == [_expected(output_format, plain)]
    assert _convert(detection, "not sel", output_format) == [_expected(output_format, negated)]


@FORMATS
def test_regex_list_writes_each_value_as_its_own_literal(output_format):
    """#27: each value of a |re list goes through the same escaping, and gets its own /.../ literal."""
    detection = {"sel": {"CommandLine|re": [r"\d+", "b/c", r"d\\/e"]}}
    assert _convert(detection, "sel", output_format) == [
        _expected(
            output_format,
            r"(target.process.command_line = /\d+/ OR target.process.command_line = /b\/c/"
            r" OR target.process.command_line = /d\\\/e/)",
        )
    ]


QE_ERROR = (
    r"The regular expression escape \Q...\E isn't supported in a SecOps query; "
    "escape the characters individually instead"
)


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", [r"\Qa/b\E", r"x\Q.\E", r"\\\Qa"], ids=["with-slash", "after-text", "after-pair"])
def test_regex_quote_escape_is_rejected(value, condition, output_format):
    """#27: inside \\Q...\\E a backslash isn't an escape character, so the backend can't tell which / and " need one."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert({"sel": {"CommandLine|re": value}}, condition, output_format)
    assert str(excinfo.value) == QE_ERROR


KEYWORD_ERROR = "Keyword searches (values without a field name) aren't supported by the SecOps backend"


@FORMATS
@pytest.mark.parametrize("condition", ["keywords", "not keywords"])
@pytest.mark.parametrize(
    "keywords",
    [
        pytest.param({"keywords": ["foo OR principal.hostname = 1"]}, id="string"),
        pytest.param({"keywords": ["foo*bar", "baz"]}, id="wildcard-list"),
        pytest.param({"keywords": [5]}, id="number"),
        pytest.param({"keywords": {"|re": "a.*b"}}, id="regex"),
    ],
)
def test_keywords_are_rejected(keywords, condition, output_format):
    """#25: keywords were quoted twice in UDM output, and became "$event1.None" in YARA-L."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert(keywords, condition, output_format)
    assert str(excinfo.value) == KEYWORD_ERROR


EMPTY_REGEX_ERROR = "An empty regular expression can't be written in a SecOps query, because // starts a comment"


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
def test_empty_regex_is_rejected(condition, output_format):
    """#36: an empty |re pattern would be written as "//", which starts a comment."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert({"sel": {"CommandLine|re": ""}}, condition, output_format)
    assert str(excinfo.value) == EMPTY_REGEX_ERROR


# Each character Python's str.splitlines() splits on, the form repr() writes it in inside
# the error message, and its code point.
LINE_BREAKS = [
    pytest.param("\n", r"\n", "000A", id="U+000A"),
    pytest.param("\r", r"\r", "000D", id="U+000D"),
    pytest.param("\x0b", r"\x0b", "000B", id="U+000B"),
    pytest.param("\x0c", r"\x0c", "000C", id="U+000C"),
    pytest.param("\x1c", r"\x1c", "001C", id="U+001C"),
    pytest.param("\x1d", r"\x1d", "001D", id="U+001D"),
    pytest.param("\x1e", r"\x1e", "001E", id="U+001E"),
    pytest.param("\x85", r"\x85", "0085", id="U+0085"),
    pytest.param("\u2028", r"\u2028", "2028", id="U+2028"),
    pytest.param("\u2029", r"\u2029", "2029", id="U+2029"),
]


def test_line_break_cases_cover_every_splitlines_boundary():
    """The cases above are exactly the characters str.splitlines() splits a line on."""
    expected = {chr(c) for c in range(0x110000) if len(f"a{chr(c)}b".splitlines()) == 2}
    assert {case.values[0] for case in LINE_BREAKS} == expected


@FORMATS
@pytest.mark.parametrize(("line_break", "escaped", "code_point"), LINE_BREAKS)
@pytest.mark.parametrize(
    ("modifier", "value", "condition", "written"),
    [
        pytest.param("", "x{br}y", "sel", "x{br}y", id="string"),
        pytest.param("", "x{br}y", "not sel", "x{br}y", id="negated-string"),
        pytest.param("|cased", "x{br}y", "sel", "x{br}y", id="cased-string"),
        pytest.param("|contains", "x{br}/", "sel", "x{br}\\\\/", id="contains"),
        pytest.param("|contains", "x{br}/", "not sel", "x{br}\\\\/", id="negated-contains"),
        pytest.param("|contains|cased", "x{br}/", "sel", "x{br}\\\\/", id="cased-contains"),
        pytest.param("", ["x{br}y", "z"], "sel", "^x{br}y$|^z$", id="list"),
        pytest.param("", ["x{br}y", "z"], "not sel", "^x{br}y$", id="negated-list"),
        pytest.param("", ["*x{br}y", "z"], "sel", "x{br}y$|^z$", id="wildcard-list"),
        pytest.param("|re", "x{br}y", "sel", "x{br}y", id="re"),
        pytest.param("|re", "x{br}y", "not sel", "x{br}y", id="negated-re"),
    ],
)
def test_line_break_in_value_is_rejected(
    modifier, value, condition, written, line_break, escaped, code_point, output_format
):
    """#36: a line break in a value could put rule text on a line of its own.

    Each value of a negated list is its own regex, so the error names only the first value.
    """
    values = [v.format(br=line_break) for v in value] if isinstance(value, list) else value.format(br=line_break)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert({"sel": {"CommandLine" + modifier: values}}, condition, output_format)
    assert str(excinfo.value) == (
        f"Value '{written.format(br=escaped)}' contains the line break character U+{code_point},"
        " which the SecOps backend can't write into a query"
    )


# Words the checker below accepts outside string and regex literals: the boolean operators,
# nocase, and the field names the property tests use (with and without YARA-L's prefix).
_KEYWORDS = {"AND", "OR", "nocase"}
_FIELDS = {"metadata.event_type", "target.process.command_line"}
_ALLOWED_WORDS = _KEYWORDS | _FIELDS | {"$event1." + f for f in _FIELDS}
_WORD = re.compile(r"[A-Za-z_$][A-Za-z0-9_.$]*")
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")


def _query_structure(line: str) -> list[str]:
    """Split one query line into tokens, and fail on anything a value could have added.

    Outside double-quoted strings and /.../ regex literals, only the words in
    _ALLOWED_WORDS, "=", "!=", parentheses and numbers may appear. A backslash inside a
    literal escapes the next character. A literal must end on the line it starts on, and a
    "/" followed by "/" or "*" (the comment starts of UDM search and YARA-L) fails. The
    literals are returned as "STRING" and "REGEX", so a test can also compare the shape.
    """
    tokens: list[str] = []
    i = 0
    while i < len(line):
        c = line[i]
        if c == " ":
            i += 1
        elif c in "()":
            tokens.append(c)
            i += 1
        elif line.startswith("!=", i):
            tokens.append("!=")
            i += 2
        elif c == "=":
            tokens.append("=")
            i += 1
        elif c in '"/':
            if c == "/" and line[i + 1 : i + 2] in ("/", "*"):
                raise AssertionError(f"comment start at {i} in {line!r}")
            j = i + 1
            while j < len(line) and line[j] != c:
                j += 2 if line[j] == "\\" else 1
            if j >= len(line):
                raise AssertionError(f"literal starting at {i} doesn't end in {line!r}")
            tokens.append("STRING" if c == '"' else "REGEX")
            i = j + 1
        elif (m := _WORD.match(line, i)) is not None:
            if m.group() not in _ALLOWED_WORDS:
                raise AssertionError(f"unexpected word {m.group()!r} in {line!r}")
            tokens.append(m.group())
            i = m.end()
        elif (m := _NUMBER.match(line, i)) is not None:
            tokens.append("NUMBER")
            i = m.end()
        else:
            raise AssertionError(f"unexpected character {c!r} at {i} in {line!r}")
    return tokens


YARA_L_TEMPLATE = re.compile(
    r'rule sigma_test \{\n  meta:\n    rule_name = "Test"\n    status = "test"\n\n  events:\n(?P<events>.*)\n\n'
    r"  condition:\n    \$event1\n\}",
    re.DOTALL,
)


def _query_lines(output: str, output_format: str) -> list[str]:
    """The lines of query text in an output: the whole default output, or YARA-L's events."""
    if output_format == "default":
        return [output]
    m = YARA_L_TEMPLATE.fullmatch(output)
    assert m is not None, output
    return [line.removeprefix("    ") for line in m.group("events").split("\n")]


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("target.process.command_line = // nocase", "comment start at 30 "),
        ("target.process.command_line = /*x/ nocase", "comment start at 30 "),
        ('target.process.command_line = "x" // c', "comment start at 34 "),
        (
            "target.process.command_line = /a/ OR principal.user.userid = /root/ nocase",
            "unexpected word 'principal.user.userid' ",
        ),
        ('target.process.command_line = ""a" OR target.process.command_line = "b""', "unexpected word 'a' "),
        ('target.process.command_line = "x', "literal starting at 30 doesn't end "),
        ("target.process.command_line = /x\\/", "literal starting at 30 doesn't end "),
        ("target.process.command_line = x.*y nocase", "unexpected word 'x.' "),
        ("target.process.command_line = 'x'", 'unexpected character "\'" at 30 '),
    ],
)
def test_query_structure_rejects(line, reason):
    """The checker fails on comment starts, unknown words, unterminated literals and text
    that is neither a literal nor query syntax, so a property test built on it can fail.
    Each case is matched against its own reason."""
    with pytest.raises(AssertionError, match="^" + re.escape(reason)):
        _query_structure(line)


def test_query_structure_accepts_escaped_delimiters():
    line = (
        '(metadata.event_type = "a\\"b") AND (target.process.command_line != /x\\/\\// nocase'
        " OR $event1.target.process.command_line = 5)"
    )
    assert _query_structure(line) == [
        "(",
        "metadata.event_type",
        "=",
        "STRING",
        ")",
        "AND",
        "(",
        "target.process.command_line",
        "!=",
        "REGEX",
        "nocase",
        "OR",
        "$event1.target.process.command_line",
        "=",
        "NUMBER",
        ")",
    ]


HOSTILE_VALUES = [
    "/",
    "//",
    "/*",
    "*/",
    "a/",
    "/a",
    "a//b",
    "a/*b",
    '"',
    "\\",
    "a\\",
    '\\"',
    "\\/",
    "a/ OR principal.hostname = /b",
    '" OR principal.hostname = "b',
    "x // y",
    "x /* y */",
]

SHAPES = ["", "|contains", "|startswith", "|endswith", "|contains|cased", "|startswith|cased", "|endswith|cased"]


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", HOSTILE_VALUES)
@pytest.mark.parametrize("shape", [*SHAPES, "list", "list_last"])
def test_hostile_value_adds_no_query_structure(shape, value, condition, output_format):
    """Each hostile value converts, in every string shape, and its output has the same
    structure as a plain value's: the same operators and fields, the same number of literals,
    on the same number of lines. (A value with wildcards is a regex where the plain value is a
    quoted string, so the kind of literal isn't compared.)"""
    # "list" puts the value first in the joined pattern, "list_last" puts it last.
    lists = {"list": ([value, "x"], ["y", "x"]), "list_last": (["x", value], ["x", "y"])}
    sel = {"CommandLine": lists[shape][0]} if shape in lists else {"CommandLine" + shape: value}
    baseline_sel = {"CommandLine": lists[shape][1]} if shape in lists else {"CommandLine" + shape: "y"}
    output = _convert({"sel": sel}, condition, output_format)
    baseline = _convert({"sel": baseline_sel}, condition, output_format)
    assert len(output) == 1
    lines = _query_lines(output[0], output_format)
    baseline_lines = _query_lines(baseline[0], output_format)
    assert [_shape(line) for line in lines] == [_shape(line) for line in baseline_lines]


def _shape(line: str) -> list[str]:
    """_query_structure with both kinds of literal written as "LITERAL"."""
    return ["LITERAL" if t in ("STRING", "REGEX") else t for t in _query_structure(line)]


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize(
    "value",
    ["/", "a/b", "\\/", '"', "a\\\\", "a\\\\/b", "a\\\\\\/b", 'a\\\\"b', 'a\\\\\\"b', "\\d+/"],
)
def test_hostile_regex_adds_no_query_structure(value, condition, output_format):
    """The same check for |re values, which SecOpsBackend.convert_value_re escapes."""
    output = _convert({"sel": {"CommandLine|re": value}}, condition, output_format)
    baseline = _convert({"sel": {"CommandLine|re": "y"}}, condition, output_format)
    assert len(output) == 1
    lines = _query_lines(output[0], output_format)
    baseline_lines = _query_lines(baseline[0], output_format)
    assert [_query_structure(line) for line in lines] == [_query_structure(line) for line in baseline_lines]


def test_regex_starting_with_star_is_rejected():
    """No conversion path produces a pattern starting with "*" (a literal "*" is escaped, a
    wildcard becomes ".*", and RE2 rejects such a |re pattern), so the guard is checked directly."""
    # Imported here so the other tests in this module still run against code without the helper.
    from sigma.backends.secops.secops import _regex_literal

    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _regex_literal("*a")
    assert (
        str(excinfo.value) == "Regular expression '*a' can't be written in a SecOps query, because /* starts a comment"
    )


@pytest.mark.parametrize("pattern", ["a\\", "a\\\\\\", "\\"])
def test_regex_ending_in_unpaired_backslash_is_rejected(pattern):
    """An odd number of trailing backslashes would escape the closing "/". The default regex check
    (RE2) rejects such a |re pattern first, so the guard is checked directly."""
    from sigma.backends.secops.secops import _regex_literal

    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _regex_literal(pattern)
    assert str(excinfo.value) == (
        f"Regular expression {pattern!r} can't end in an unpaired backslash, because it would escape the closing /"
    )


def test_unpaired_backslash_error_names_the_source_location(tmp_path):
    from sigma.backends.secops.secops import _regex_literal

    source = SigmaRuleLocation(tmp_path / "example.yml")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _regex_literal("a\\", source)
    assert str(excinfo.value) == (
        "Regular expression 'a\\\\' can't end in an unpaired backslash, because it would escape the closing /"
        f" in {tmp_path / 'example.yml'}"
    )


def test_line_break_is_reported_before_an_unpaired_backslash():
    from sigma.backends.secops.secops import _regex_literal

    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _regex_literal("a\n\\")
    assert str(excinfo.value) == (
        "Value 'a\\n\\\\' contains the line break character U+000A, which the SecOps backend can't write into a query"
    )


@pytest.mark.parametrize("pattern", ["a\\\\", "a\\\\\\\\", "\\\\", "a\\b"])
def test_regex_ending_in_paired_backslashes_is_written(pattern):
    """An even number of trailing backslashes (or none at the end) is written between the delimiters."""
    from sigma.backends.secops.secops import _regex_literal

    assert _regex_literal(pattern) == f"/{pattern}/"


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("value", ["%x%*", "a*%x%"])
def test_unreplaced_placeholder_in_wildcard_value_is_rejected(value, condition, output_format):
    """A placeholder no pipeline replaced raises the same error pySigma's own conversion raises."""
    with pytest.raises(SigmaPlaceholderError) as excinfo:
        _convert({"sel": {"CommandLine|expand": value}}, condition, output_format)
    assert str(excinfo.value) == "Attempt to convert unhandled placeholder 'x' into query."


def _convert_network(detection: dict, condition: str, output_format: str) -> list[str]:
    """Like _convert, for the network_connection log source (CIDR and protocol fields)."""
    rule = {
        "title": "Test",
        "status": "test",
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": {**detection, "condition": condition},
    }
    return SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_dicts([rule]), output_format)


def _expected_network(output_format: str, default_query: str, yara_l_query: str) -> str:
    if output_format == "default":
        return f'metadata.event_type = "NETWORK_CONNECTION" AND {query_line(default_query)}'
    return (
        'rule sigma_test {\n  meta:\n    rule_name = "Test"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "NETWORK_CONNECTION"\n'
        f"    {query_line(yara_l_query)}\n\n"
        "  condition:\n    $event1\n}"
    )


CIDR_SCOPE_ID_ERROR = (
    "CIDR value {value!r} has an IPv6 scope ID (the part after '%'), which the SecOps backend can't write into a query"
)


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize(
    ("value", "rejected"),
    [
        pytest.param(
            'fe80::%x") OR principal.hostname = ("y/64', 'fe80::%x") OR principal.hostname = ("y/64', id="injection"
        ),
        pytest.param("fe80::%eth0/64", "fe80::%eth0/64", id="plain-scope-id"),
        pytest.param(["10.0.0.0/8", "fe80::%x/64"], "fe80::%x/64", id="list"),
    ],
)
def test_cidr_with_ipv6_scope_id_is_rejected(value, rejected, condition, output_format):
    """#38: Python's ipaddress module keeps almost any text after "%" in str(network), and that
    text was written inside the quotes of net.ip_in_range_cidr(field, "...")."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert_network({"sel": {"DestinationIp|cidr": value}}, condition, output_format)
    assert str(excinfo.value) == CIDR_SCOPE_ID_ERROR.format(value=rejected)


@FORMATS
@pytest.mark.parametrize(
    ("line_break", "escaped"), [pytest.param("\n", r"\n", id="U+000A"), pytest.param("\u2028", r"\u2028", id="U+2028")]
)
def test_cidr_with_line_break_in_scope_id_is_rejected(line_break, escaped, output_format):
    """A scope ID is the only part of a CIDR value that can hold a line break; the line-break
    check runs on the rule's text first."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert_network({"sel": {"DestinationIp|cidr": f"fe80::%a{line_break}b/64"}}, "sel", output_format)
    code_point = f"{ord(line_break):04X}"
    assert str(excinfo.value) == (
        f"Value 'fe80::%a{escaped}b/64' contains the line break character U+{code_point}, which the SecOps backend"
        " can't write into a query"
    )


@FORMATS
@pytest.mark.parametrize(
    ("value", "query"),
    [
        pytest.param("10.0.0.0/8", 'net.ip_in_range_cidr({field}, "10.0.0.0/8")', id="ipv4"),
        pytest.param("fe80::/10", 'net.ip_in_range_cidr({field}, "fe80::/10")', id="ipv6"),
        pytest.param(
            ["10.0.0.0/8", "fe80::/10"],
            '(net.ip_in_range_cidr({field}, "10.0.0.0/8") OR net.ip_in_range_cidr({field}, "fe80::/10"))',
            id="list",
        ),
    ],
)
def test_cidr_without_scope_id_converts_as_before(value, query, output_format):
    assert _convert_network({"sel": {"DestinationIp|cidr": value}}, "sel", output_format) == [
        _expected_network(output_format, query.format(field="target.ip"), query.format(field="any $event1.target.ip"))
    ]


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("modifier", ["", "|cased"])
def test_enum_field_string_has_no_nocase(modifier, condition, output_format):
    """network.ip_protocol is an enum field in the UDM schema, so a quoted value gets no nocase,
    also in YARA-L output, whose "$event1." prefix isn't part of the UDM field name."""
    op = "=" if condition == "sel" else "!="
    assert _convert_network({"sel": {"Protocol" + modifier: "TCP"}}, condition, output_format) == [
        _expected_network(output_format, f'network.ip_protocol {op} "TCP"', f'$event1.network.ip_protocol {op} "TCP"')
    ]


@FORMATS
@pytest.mark.parametrize("condition", ["sel", "not sel"])
def test_non_enum_field_string_has_nocase(condition, output_format):
    """The counterpart of the enum test: a quoted value on a string field gets nocase."""
    op = "=" if condition == "sel" else "!="
    assert _convert({"sel": {"CommandLine": "TCP"}}, condition, output_format) == [
        _expected(output_format, f'target.process.command_line {op} "TCP" nocase')
    ]


@FORMATS
def test_many_leading_and_trailing_wildcards(output_format):
    """A million leading and a million trailing "*" convert to the contains pattern.

    This checks the output only. Removing the wildcards one at a time from the front of a
    list took time proportional to the square of their number; the tests run without timing,
    and counting list operations can't see the cost of list.pop(0), so the speed itself
    isn't asserted.
    """
    value = "*" * 1_000_000 + "a/b" + "*" * 1_000_000
    assert _convert({"sel": {"CommandLine": value}}, "sel", output_format) == [
        _expected(output_format, r"target.process.command_line = /a\/b/ nocase")
    ]


@FORMATS
@pytest.mark.parametrize(
    ("detection", "written"),
    [
        pytest.param('    CommandLine: "x\\ny"\n', "x\\ny", id="string"),
        pytest.param('    CommandLine: "x\\ny*"\n', "^x\\ny", id="wildcard"),
        pytest.param('    CommandLine|re: "x\\ny"\n', "x\\ny", id="re"),
        pytest.param('    CommandLine:\n      - "x\\ny"\n      - z\n', "^x\\ny$|^z$", id="list"),
    ],
)
def test_rejected_value_error_names_the_rule_file(tmp_path, detection, written, output_format):
    """The error for a rule loaded from a file ends with the file's path."""
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(
        "title: Test\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
        f"detection:\n  sel:\n  {detection}  condition: sel\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([str(rule_file)]), output_format)
    assert str(excinfo.value) == (
        f"Value '{written}' contains the line break character U+000A, which the SecOps backend can't write into a"
        f" query in {rule_file}"
    )


@FORMATS
def test_cidr_error_names_the_rule_file(tmp_path, output_format):
    rule_file = tmp_path / "rule.yml"
    rule_file.write_text(
        "title: Test\nstatus: test\nlogsource:\n  category: network_connection\n  product: windows\n"
        "detection:\n  sel:\n    DestinationIp|cidr: 'fe80::%x/64'\n  condition: sel\n"
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([str(rule_file)]), output_format)
    assert str(excinfo.value) == CIDR_SCOPE_ID_ERROR.format(value="fe80::%x/64") + f" in {rule_file}"


@FORMATS
@pytest.mark.parametrize("modifier", ["", "|contains", "|cased|contains"])
@pytest.mark.parametrize("surrogate", ["\ud800", "\udfff"])
def test_lone_surrogate_in_value_is_rejected(modifier, surrogate, output_format):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert({"sel": {"Image" + modifier: surrogate}}, "sel", output_format)
    assert str(excinfo.value) == (
        f"Value {surrogate!r} contains a lone surrogate U+{ord(surrogate):04X}, which can't be encoded as UTF-8"
    )


@FORMATS
@pytest.mark.parametrize(
    "values, condition, written, code_point",
    [
        # A positive list is one regular expression, so the error names the joined pattern.
        pytest.param(["a", "\ud800"], "sel", "a|\ud800", "D800", id="list"),
        # Each value of a negated list is its own regular expression, so the error names that value.
        pytest.param(["a", "\ud800"], "not sel", "\ud800", "D800", id="negated-list"),
        # The two halves of an emoji's UTF-16 pair are two surrogates in Python text, not the emoji.
        pytest.param(["\ud83d\ude00"], "sel", "\ud83d\ude00", "D83D", id="surrogate-pair"),
    ],
)
def test_surrogates_in_lists_and_pairs_are_rejected(values, condition, written, code_point, output_format):
    """#90: the check covers value lists, positive and negated, and a pair of surrogates."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert({"sel": {"CommandLine|contains": values}}, condition, output_format)
    assert str(excinfo.value) == (
        f"Value {written!r} contains a lone surrogate U+{code_point}, which can't be encoded as UTF-8"
    )


@FORMATS
def test_a_character_outside_the_basic_plane_is_written(output_format):
    """An emoji is one character in Python, not two surrogates, so the #90 check leaves it alone."""
    assert _convert({"sel": {"CommandLine": "\U0001f600"}}, "sel", output_format) == [
        _expected(output_format, 'target.process.command_line = "\U0001f600" nocase')
    ]


@FORMATS
def test_a_surrogate_escape_in_yaml_is_rejected(output_format):
    """#90's reproduction: SigmaCollection.from_yaml reads the escape as a lone surrogate."""
    rule = (
        "title: Test\nlogsource: {category: process_creation, product: windows}\n"
        'detection:\n  sel:\n    CommandLine: "\\uD800"\n  condition: sel\n'
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), output_format)
    assert str(excinfo.value) == ("Value '\\ud800' contains a lone surrogate U+D800, which can't be encoded as UTF-8")


@FORMATS
def test_cidr_with_a_surrogate_in_the_scope_id_is_rejected(output_format):
    """#90: a scope ID is the only part of a CIDR value that can hold one, and the check runs on the rule's text."""
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as excinfo:
        _convert_network({"sel": {"DestinationIp|cidr": "fe80::%\ud800/64"}}, "sel", output_format)
    assert str(excinfo.value) == (
        "Value 'fe80::%\\ud800/64' contains a lone surrogate U+D800, which can't be encoded as UTF-8"
    )
