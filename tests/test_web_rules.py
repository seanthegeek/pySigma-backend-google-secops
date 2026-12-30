r"""Rules with `category: dns`, `proxy` or `webserver` that name no product with mappings of its own (#227, #228, #229).

The queries are written out here and not built with the code's own pattern text. The random test at the end builds its
sample URLs from a scheme, a host, a path and a query string, so it knows the parts without reading a URL.
"""

import random
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaValueError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.event_types import resolve_event_source
from sigma.pipelines.secops.mappings import get_field_mappings
from sigma.pipelines.secops.web import UrlConditionTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    FieldMappingTransformation,
    QueryExpressionPlaceholderTransformation,
    StrictFieldMappingFailure,
    ValueListPlaceholderTransformation,
)
from sigma.processing.transformations.base import PreprocessingTransformation
from sigma.rule import SigmaDetectionItem, SigmaRule
from sigma.types import (
    SigmaCasedString,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)
from tests.correlation_helpers import CheckedBackend, collection, correlation, expected_rule
from tests.pipeline_helpers import RemoveText
from tests.query_oracle import _sigma_string_matches, compile_query

FORMATS = pytest.mark.parametrize("output_format", ["default", "yara_l"])
DOCS_PAGE = Path(__file__).parent.parent / "docs" / "web-and-dns-rules.md"
DNS, PROXY, WEB = ({"category": name} for name in ("dns", "proxy", "webserver"))


def _rule(selection: Any, condition: str = "sel", logsource: dict[str, str] = PROXY, **extra: Any) -> dict[str, Any]:
    return {
        "title": "Case",
        "logsource": logsource,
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


def _error(rule: dict[str, Any], output_format: str = "default", before: ProcessingPipeline | None = None) -> str:
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(rule, output_format, before)
    return str(error.value)


def _expected(query: str, output_format: str) -> str:
    """The whole output for a query. {any} stands in front of a field that can hold several values, {e} in front of one
    that holds one, and {(} and {)} are the parentheses that only a YARA-L line needs, around an OR."""
    default = {"{any}": "", "{e}": "", "{(}": "", "{)}": ""}
    yara_l = {"{any}": "any $event1.", "{e}": "$event1.", "{(}": "(", "{)}": ")"}
    for mark, text in (default if output_format == "default" else yara_l).items():
        query = query.replace(mark, text)
    if output_format == "default":
        return query
    return (
        f'rule sigma_case {{\n  meta:\n    rule_name = "Case"\n\n  events:\n    {query}\n\n'
        "  condition:\n    $event1\n}"
    )


def _url(pattern: str, operator: str = "=", nocase: bool = True) -> str:
    return f"{{e}}target.url {operator} /{pattern}/{' nocase' if nocase else ''}"


def _either(*parts: str) -> str:
    return "(" + " OR ".join(parts) + ")"


# --- The fields that are only renamed -------------------------------------------------------------------------------

TEXT_FIELDS = [
    (DNS, "query", "network.dns.questions.name", "{any}"),
    (DNS, "answer", "network.dns.answers.data", "{any}"),
    (PROXY, "c-useragent", "network.http.user_agent", "{e}"),
    (PROXY, "cs-method", "network.http.method", "{e}"),
    (PROXY, "cs-host", "target.hostname", "{e}"),
    (PROXY, "r-dns", "target.hostname", "{e}"),
    (PROXY, "cs-referrer", "network.http.referral_url", "{e}"),
    (PROXY, "src_ip", "principal.ip", "{any}"),
    (PROXY, "c-ip", "principal.ip", "{any}"),
    (PROXY, "dst_ip", "target.ip", "{any}"),
    (WEB, "s-computername", "target.hostname", "{e}"),
    (WEB, "s-sitename", "target.application", "{e}"),
    (WEB, "cs-method", "network.http.method", "{e}"),
    (WEB, "cs-user-agent", "network.http.user_agent", "{e}"),
    (WEB, "cs-referer", "network.http.referral_url", "{e}"),
    (WEB, "cs-username", "principal.user.userid", "{e}"),
    (WEB, "c-ip", "principal.ip", "{any}"),
    (WEB, "s-ip", "target.ip", "{any}"),
]


@FORMATS
@pytest.mark.parametrize(("logsource", "name", "udm", "mark"), TEXT_FIELDS, ids=str)
def test_the_text_fields(logsource: dict[str, str], name: str, udm: str, mark: str, output_format: str):
    assert _convert(_rule({name: "a.b"}, logsource=logsource), output_format) == _expected(
        f'{mark}{udm} = "a.b" nocase', output_format
    )
    assert _convert(_rule({f"{name}|contains": "a.b"}, logsource=logsource), output_format) == _expected(
        rf"{mark}{udm} = /a\.b/ nocase", output_format
    )


@FORMATS
@pytest.mark.parametrize(
    ("logsource", "name", "udm", "mark"),
    [
        (DNS, "record_type", "network.dns.questions.type", "{any}"),
        (PROXY, "sc-status", "network.http.response_code", "{e}"),
        (PROXY, "cs-bytes", "network.sent_bytes", "{e}"),
        (PROXY, "sc-bytes", "network.received_bytes", "{e}"),
        (WEB, "sc-status", "network.http.response_code", "{e}"),
        (WEB, "s-port", "target.port", "{e}"),
    ],
    ids=str,
)
def test_the_number_fields(logsource: dict[str, str], name: str, udm: str, mark: str, output_format: str):
    assert _convert(_rule({name: 200}, logsource=logsource), output_format) == _expected(
        f"{mark}{udm} = 200", output_format
    )


@FORMATS
def test_a_large_upload(output_format: str):
    """The threshold of #235."""
    rule = _rule({"cs-bytes|gt": 100000000})
    assert _convert(rule, output_format) == _expected("{e}network.sent_bytes > 100000000", output_format)


URL_FIELDS = {
    "proxy": ["c-uri", "cs-uri", "c-uri-extension", "c-uri-query", "cs-uri-query", "c-uri-stem", "cs-uri-stem"],
    "webserver": ["cs-uri", "cs-uri-query", "cs-uri-stem"],
}


@pytest.mark.parametrize("category", URL_FIELDS)
def test_the_url_fields(category: str):
    for name in URL_FIELDS[category]:
        query = _convert(
            _rule({f"{name}|re": "a"} if name != "c-uri-extension" else {name: None}, logsource={"category": category})
        )
        assert query == ('target.url = ""' if name == "c-uri-extension" else "target.url = /a/")
    others = {name for names in URL_FIELDS.values() for name in names} - {*URL_FIELDS[category]}
    for name in others:
        with pytest.raises(InvalidUDMFieldError):
            _convert(_rule({name: "/a"}, logsource={"category": category}))


# --- Conditions on the URL ------------------------------------------------------------------------------------------

# For each: the field with its modifiers, the value, the query, and the query of the rule with "not".
START = r"^([a-z]+:\/\/)?[^\/?]*"
CASED = r"^([A-Za-z]+:\/\/)?[^\/?]*"
# When what follows the first "/" of the path can start with "/" too, the host can't end in ":", so that "http:" isn't
# read as the host of http://example.com.
HOST = r"^([a-z]+:\/\/)?([^\/?]*[^\/?:])?"
QUERY = r"(\?.*)?$"


def _both(pattern: str, nocase: bool = True) -> tuple[str, str]:
    return _url(pattern, "=", nocase), _url(pattern, "!=", nocase)


def _not(pattern: str) -> str:
    return _url(pattern, "!=")


def _and(*parts: str) -> str:
    return " AND ".join(parts)


URL_IS_SET, URL_IS_NOT_SET = '{e}target.url != ""', '{e}target.url = ""'

PATH_A, PATH_B = START + r"\/a$", START + r"\/b$"
START_A, START_B = START + r"\/a", r"^[^?]*\?b"
QUERY_B = r"^[^?]*\?b=1$"
SLASH_A = r"\/a"
EXE_OR_DLL = HOST + r"\/[^?]*\.(exe|dll)" + QUERY
HAS_A, HAS_B = (HOST + r"\/[^?]*\.[^.\/?]*" + letter + r"[^.\/?]*" + QUERY for letter in "ab")

SHAPES: dict[str, tuple[str, Any, str, str]] = {
    # The examples of the approved table.
    "a path": (
        "c-uri",
        "/admin/get.php",
        r"{e}target.url = /^([a-z]+:\/\/)?[^\/?]*\/admin\/get\.php$/ nocase",
        r"{e}target.url != /^([a-z]+:\/\/)?[^\/?]*\/admin\/get\.php$/ nocase",
    ),
    "the start of a path": ("cs-uri|startswith", "/api/", *_both(START + r"\/api\/")),
    "a path in the query field": ("cs-uri-query", "/a?b", *_both(START + r"\/a.b$")),
    "the start of a path in the query field": ("cs-uri-query|startswith", "/a", *_both(START + r"\/a")),
    "a path with an escaped ?": ("cs-uri-query", r"/a\?b=1", *_both(START + r"\/a\?b=1$")),
    "a stem": ("cs-uri-stem", "/a.php", *_both(START + r"\/a\.php" + QUERY)),
    "the end of a stem": ("cs-uri-stem|endswith", ".jsp", *_both(HOST + r"\/[^?]*\.jsp" + QUERY)),
    "the end of a stem from a slash": ("c-uri-stem|endswith", "/x.jsp", *_both(HOST + r"(\/[^?]*)?\/x\.jsp" + QUERY)),
    "the start of a stem": ("c-uri-stem|startswith", "/a", *_both(START + r"\/a")),
    "a query": ("c-uri-query", "cmd=id", *_both(r"^[^?]*\?cmd=id$")),
    "the start of a query": (
        "cs-uri-query|startswith",
        "cmd=",
        r"{e}target.url = /^[^?]*\?cmd=/ nocase",
        r"{e}target.url != /^[^?]*\?cmd=/ nocase",
    ),
    "no query": ("cs-uri-query", None, r"{e}target.url != /\?./", r"{e}target.url = /\?./"),
    "an extension": ("c-uri-extension", "exe", *_both(HOST + r"\/[^?]*\.exe" + QUERY)),
    "extensions": (
        "c-uri-extension",
        ["exe", "vbs", "bat"],
        r"{e}target.url = /^([a-z]+:\/\/)?([^\/?]*[^\/?:])?\/[^?]*\.(exe|vbs|bat)(\?.*)?$/ nocase",
        r"{e}target.url != /^([a-z]+:\/\/)?([^\/?]*[^\/?:])?\/[^?]*\.(exe|vbs|bat)(\?.*)?$/ nocase",
    ),
    # As written, on the whole URL.
    "a whole URL": (
        "c-uri",
        "http://a.b/c",
        '{e}target.url = "http://a.b/c" nocase',
        '{e}target.url != "http://a.b/c" nocase',
    ),
    "a whole URL in cs-uri": (
        "cs-uri",
        "http://a.b/c",
        '{e}target.url = "http://a.b/c" nocase',
        '{e}target.url != "http://a.b/c" nocase',
    ),
    "the start of a whole URL": ("c-uri|startswith", "http://", *_both(r"^http:\/\/")),
    "contains": ("c-uri|contains", "/a.b", *_both(r"\/a\.b")),
    "contains in a stem": ("cs-uri-stem|contains", "/a", *_both(r"\/a")),
    "contains in a query": ("cs-uri-query|contains", "/a", *_both(r"\/a")),
    "contains with stars around it": ("cs-uri-query|contains", "*/a*", *_both(r"\/a")),
    "the end of a URL": ("c-uri|endswith", "/a", *_both(r"\/a$")),
    "the end of a query": ("cs-uri-query|endswith", "=1", *_both("=1$")),
    "a start with a star in front": ("c-uri|startswith", "*/a", *_both(r"\/a")),
    "a star in front": ("cs-uri-query", "*/a", *_both(r"\/a$")),
    "re": ("c-uri|re", "^/a", *_both(r"^\/a", nocase=False)),
    "re in a stem": ("cs-uri-stem|re", "/a$", *_both(r"\/a$", nocase=False)),
    "re in a query": ("cs-uri-query|re", "^/a", *_both(r"^\/a", nocase=False)),
    "re|i": ("cs-uri|re|i", "a", *_both("(?i)a", nocase=True)),
    "a number": ("c-uri", 5, '{e}target.url = "5" nocase', '{e}target.url != "5" nocase'),
    # Letter case.
    "cased path": ("c-uri|cased", "/A", *_both(CASED + r"\/A$", nocase=False)),
    "cased stem": ("cs-uri-stem|cased", "/A", *_both(CASED + r"\/A" + QUERY, nocase=False)),
    "cased query": ("cs-uri-query|cased", "A=", *_both(r"^[^?]*\?A=$", nocase=False)),
    "cased extension": (
        "c-uri-extension|cased",
        ["EXE", "dll"],
        *_both(r"^([A-Za-z]+:\/\/)?([^\/?]*[^\/?:])?\/[^?]*\.(EXE|dll)" + QUERY, nocase=False),
    ),
    # Wildcards: those of a path don't reach into the query string.
    "wildcards in a path": ("c-uri", "/a*b?c", *_both(START + r"\/a.*b.c$")),
    "wildcards in a stem": ("cs-uri-stem", "/a*b?c", *_both(START + r"\/a[^?]*b[^?]c" + QUERY)),
    "wildcards at the end of a stem": ("cs-uri-stem", "*a?b", *_both(HOST + r"\/[^?]*a[^?]b" + QUERY)),
    "one character at the end of a stem": ("cs-uri-stem", "*?b", *_both(HOST + r"\/[^?]*b" + QUERY)),
    "wildcards in a query": ("cs-uri-query", "a*b?c", *_both(r"^[^?]*\?a.*b.c$")),
    "a query that starts with one character": ("cs-uri-query", "?a", *_both(r"^[^?]*\?.a$")),
    "wildcards in an extension": ("c-uri-extension", "ph*?", *_both(HOST + r"\/[^?]*\.ph[^.\/?]*[^.\/?]" + QUERY)),
    "contains in an extension": (
        "c-uri-extension|contains",
        "x",
        *_both(HOST + r"\/[^?]*\.[^.\/?]*x[^.\/?]*" + QUERY),
    ),
    "the start of an extension": ("c-uri-extension|startswith", "x", *_both(HOST + r"\/[^?]*\.x[^.\/?]*" + QUERY)),
    "escaped wildcards": ("c-uri", r"/a\*b", *_both(START + r"\/a\*b$")),
    # Paths whose next character can be a slash.
    "the root": ("cs-uri-stem", "/", *_both(START + r"\/" + QUERY)),
    "anything after the root": ("c-uri|startswith", "/", *_both(HOST + r"\/")),
    "two slashes": ("c-uri", "//a", *_both(HOST + r"\/\/a$")),
    "a star after the root": ("c-uri", "/*a", *_both(HOST + r"\/.*a$")),
    # Whether something is set.
    "an empty query": ("cs-uri-query", "", r"{e}target.url != /\?./", r"{e}target.url = /\?./"),
    "no value for a query": ("cs-uri-query", [], r"{e}target.url != /\?./", r"{e}target.url = /\?./"),
    "a query that exists": ("cs-uri-query|exists", True, r"{e}target.url = /\?./", r"{e}target.url != /\?./"),
    "a query that doesn't exist": ("c-uri-query|exists", False, r"{e}target.url != /\?./", r"{e}target.url = /\?./"),
    "any query": ("cs-uri-query", "*", r"{e}target.url = /\?./", r"{e}target.url != /\?./"),
    "a query that contains nothing": (
        "cs-uri-query|contains",
        "",
        r"{e}target.url = /\?./",
        r"{e}target.url != /\?./",
    ),
    "neq no query": ("cs-uri-query|neq", None, r"{e}target.url = /\?./", r"{e}target.url != /\?./"),
    "no URL": ("c-uri", None, URL_IS_NOT_SET, URL_IS_SET),
    "no URL in cs-uri": ("cs-uri", None, URL_IS_NOT_SET, URL_IS_SET),
    "an empty stem": ("cs-uri-stem", "", f"{URL_IS_NOT_SET} nocase", f"{URL_IS_SET} nocase"),
    "any stem": ("cs-uri-stem", "*", URL_IS_SET, URL_IS_NOT_SET),
    "an extension that exists": ("c-uri-extension|exists", True, URL_IS_SET, URL_IS_NOT_SET),
    # Lists.
    "paths": (
        "c-uri",
        ["/a", "/b"],
        _either(_url(PATH_A), _url(PATH_B)),
        _and(_not(PATH_A), _not(PATH_B)),
    ),
    "as written": (
        "cs-uri-query|contains",
        ["/a", "b"],
        _url(r"\/a|b"),
        f"({_and(_not(SLASH_A), _not('b'))})",
    ),
    "a path, a query and none": (
        "cs-uri-query",
        ["/a", "b=1", None],
        _either(_url(PATH_A), _url(QUERY_B), r"{e}target.url != /\?./"),
        _and(_not(PATH_A), _not(QUERY_B), r"{e}target.url = /\?./"),
    ),
    "a path and a whole URL": (
        "c-uri",
        ["/a", "http://b/"],
        _either(_url(PATH_A), '{e}target.url = "http://b/" nocase'),
        _and(_not(PATH_A), '{e}target.url != "http://b/" nocase'),
    ),
    "extensions and a number": ("c-uri-extension", ["mp3", 7], *_both(HOST + r"\/[^?]*\.(mp3|7)" + QUERY)),
    "extensions and no URL": (
        "c-uri-extension",
        ["exe", None, "dll"],
        _either(_url(EXE_OR_DLL), URL_IS_NOT_SET),
        _and(_not(EXE_OR_DLL), URL_IS_SET),
    ),
    "neq": ("c-uri|neq", "/a", _not(PATH_A), _url(PATH_A)),
    "neq paths": (
        "c-uri|neq",
        ["/a", "/b"],
        _and(_not(PATH_A), _not(PATH_B)),
        _either(_url(PATH_A), _url(PATH_B)),
    ),
    "neq extensions": ("c-uri-extension|neq", ["exe", "dll"], _not(EXE_OR_DLL), _url(EXE_OR_DLL)),
    "all": (
        "cs-uri-query|startswith|all",
        ["/a", "b"],
        _and(_url(START_A), _url(START_B)),
        f"{{(}}({_not(START_A)}) OR ({_not(START_B)}){{)}}",
    ),
    "all extensions": (
        "c-uri-extension|contains|all",
        ["a", "b"],
        _and(_url(HAS_A), _url(HAS_B)),
        f"{{(}}({_not(HAS_A)}) OR ({_not(HAS_B)}){{)}}",
    ),
    # Modifiers that make several values of one.
    "windash": (
        "cs-uri-query|contains|windash",
        "-a",
        "{(}" + " OR ".join(_url(f"{dash}a") for dash in ("-", r"\/", "\u2013", "\u2014", "\u2015")) + "{)}",
        " AND ".join(_url(f"{dash}a", "!=") for dash in ("-", r"\/", "\u2013", "\u2014", "\u2015")),
    ),
    "windash without a dash": ("c-uri-extension|windash", "exe", *_both(HOST + r"\/[^?]*\.exe" + QUERY)),
}


@FORMATS
@pytest.mark.parametrize("shape", SHAPES)
def test_each_shape(shape: str, output_format: str):
    field, value, query, negated = SHAPES[shape]
    for condition, expected in (("sel", query), ("not sel", negated)):
        assert _convert(_rule({field: value}, condition), output_format) == _expected(expected, output_format), (
            condition
        )


@FORMATS
@pytest.mark.parametrize("shape", [name for name, (field, *_) in SHAPES.items() if field.startswith("cs-")])
def test_a_web_server_rule_reads_the_url_as_a_proxy_rule_does(shape: str, output_format: str):
    field, value, query, negated = SHAPES[shape]
    for condition, expected in (("sel", query), ("not sel", negated)):
        assert _convert(_rule({field: value}, condition, WEB), output_format) == _expected(expected, output_format)


REFUSED = "{} can't be converted: Google's parsers store the whole URL in target.url, and "
NOT_A_START = "the value {} isn't the start of a path, because it doesn't start with /"
NOT_AN_EXTENSION = "the value {} isn't an extension: write it without a dot in front, and without / and ?"
SEVERAL = (
    "a value with a modifier that makes several values of one, such as |windash or |base64offset, can only be looked "
    "for anywhere in it: add |contains"
)
SEVERAL_EXTENSIONS = (
    "a value with a modifier that makes several values of one, such as |base64offset, can't be looked for in the "
    "extension"
)


@FORMATS
@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("cs-uri-stem", "a.php", NOT_A_START.format("'a.php'")),
        ("cs-uri-stem|startswith", "a", NOT_A_START.format("'a*'")),
        ("cs-uri-stem", ["/a", "?a"], NOT_A_START.format("'?a'")),
        ("cs-uri-stem", 5, NOT_A_START.format("'5'")),
        ("cs-uri-stem", r"/a\?b", r"the value '/a\\?b' isn't a path, because it has a ?"),
        ("cs-uri-stem|endswith", r"a\?b", r"the value '*a\\?b' isn't a path, because it has a ?"),
        ("c-uri-extension", ".exe", NOT_AN_EXTENSION.format("'.exe'")),
        ("c-uri-extension", ["exe", "a/b"], NOT_AN_EXTENSION.format("'a/b'")),
        ("c-uri-extension|endswith", r"a\?", NOT_AN_EXTENSION.format(r"'*a\\?'")),
        ("c-uri-extension|re", "exe", "a value of type SigmaRegularExpression can't be looked for in a part of it"),
        ("cs-uri-stem", True, "a value of type SigmaBool can't be looked for in a part of it"),
        ("cs-uri-query|gt", 5, "a value of type SigmaCompareExpression can't be looked for in a part of it"),
        ("cs-uri-query|fieldref", "c-uri", "a value of type SigmaFieldReference can't be looked for in a part of it"),
        ("cs-uri-query", 1.5, "the number 1.5 may not be written there as it is in the rule: put it in quotes"),
        (
            "cs-uri-query|startswith",
            r"\?a=",
            r"the value '\\?a=*' is looked for after the ? that starts the query string: write it without the ? in "
            "front",
        ),
        ("cs-uri-query|windash", "-a", SEVERAL),
        ("c-uri|windash", "-a", SEVERAL),
        ("cs-uri-query|base64offset", "/a", SEVERAL),
        ("c-uri-extension|base64offset", "exe", SEVERAL_EXTENSIONS),
        ("c-uri-extension|base64offset|contains", "exe", SEVERAL_EXTENSIONS),
        ("c-uri-extension", 1.5, "the number 1.5 may not be written there as it is in the rule: put it in quotes"),
    ],
    ids=repr,
)
def test_a_value_that_cannot_be_read_is_an_error(field: str, value: Any, reason: str, output_format: str):
    assert _error(_rule({field: value}), output_format) == REFUSED.format(field.split("|")[0]) + reason


@FORMATS
def test_a_comparison_of_two_fields(output_format: str):
    assert _convert(_rule({"c-uri|fieldref": "cs-referrer"}), output_format) == _expected(
        '({e}target.url = {e}network.http.referral_url nocase AND {e}target.url != "")', output_format
    )
    for name in ("cs-uri-stem", "c-uri-extension"):
        assert _error(_rule({"cs-referrer|fieldref": name}), output_format) == (
            f"{name} can't be compared with another field (|fieldref): Google's parsers store the whole URL in "
            "target.url, and it is only a part of that"
        )


def test_the_error_names_the_rule_file_and_is_collected(tmp_path: Path):
    file = tmp_path / "rule.yml"
    file.write_text(
        "title: Case\nlogsource: {category: proxy}\ndetection:\n  sel: {cs-uri-stem: a}\n  condition: sel\n"
    )
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(SigmaCollection.load_ruleset([tmp_path])) == []
    [(_, error)] = backend.errors
    assert str(error) == f"{REFUSED.format('cs-uri-stem')}{NOT_A_START.format(repr('a'))} in {file}"


# --- Text from a rule can't add to a pattern ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("c-uri", "/{}"),
        ("c-uri|cased", "/{}"),
        ("cs-uri-stem|endswith", "{}"),
        ("cs-uri-stem", "/{}"),
        ("cs-uri-query", "a{}"),
        ("c-uri-extension", "a{}"),
        ("c-uri-extension", ["a{}", "b"]),
    ],
    ids=str,
)
@pytest.mark.parametrize(
    "text",
    [
        "/ OR x",
        "$|^",
        ")|(",
        "[a",
        "a]",
        "(\\?i)",
        "{2}",
        '"',
        "\\\\",
        "\\\\/",
        "a.b",
        "a+",
        "nocase",
        "%",
        " ",
        "#",
        "^",
    ],
)
def test_hostile_text_is_found_as_it_is(field: str, value: str | list[str], text: str):
    """The pattern has one closing slash, and finds the text itself and nothing like it."""
    filled = [each.replace("{}", text) for each in ([value] if isinstance(value, str) else value)]
    if "?" in text and ("extension" in field or "stem" in field) or "/" in text and "extension" in field:
        assert _error(_rule({field: filled})).startswith(REFUSED.format(field.split("|")[0]))
        return
    query = _convert(_rule({field: filled}))
    whole = re.fullmatch(r"target\.url = /((?:[^/\\]|\\.)*)/( nocase)?", query)
    assert whole, query
    finds = compile_query(query)
    literal = filled[0].replace("\\\\", "\\").replace("\\?", "?")
    front = {"c-uri": "", "cs-uri-stem": "", "cs-uri-query": "/p?", "c-uri-extension": "/p."}[field.split("|")[0]]
    path = "/" if field.endswith("endswith") and not literal.startswith("/") else ""
    for scheme in ("", "http://h", "h"):
        url = f"{scheme}{front}{path}{literal}"
        assert finds({"target.url": url}), (query, url)
        for wrong in (url[:-1], f"{url}z", url.replace(literal, "aa")):
            assert not finds({"target.url": wrong}), (query, wrong)


@FORMATS
@pytest.mark.parametrize(
    "character", ["\n", "\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029", "\ud800"], ids=repr
)
@pytest.mark.parametrize("field", ["c-uri", "cs-uri-stem", "cs-uri-query|startswith", "c-uri-extension"])
def test_line_breaks_and_lone_surrogates_are_refused(field: str, character: str, output_format: str):
    value = f"a{character}b" if "extension" in field else f"/a{character}b"
    kind = "surrogate" if character == "\ud800" else "contains the line break character"
    for values in (value, [value, "/c" if "extension" not in field else "c"]):
        assert kind in _error(_rule({field: values}), output_format)


# --- Which rules ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("logsource", "selection", "query"),
    [
        (DNS, {"query": "a"}, 'metadata.event_type = "NETWORK_DNS" AND network.dns.questions.name = "a" nocase'),
        (PROXY, {"cs-host": "a"}, 'metadata.event_type = "NETWORK_HTTP" AND target.hostname = "a" nocase'),
        (
            WEB,
            {"cs-method": "GET"},
            '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_HTTP") AND '
            'network.http.method = "GET" nocase',
        ),
    ],
    ids=str,
)
def test_the_event_types(logsource: dict[str, str], selection: dict[str, str], query: str):
    for more in ({}, {"product": "windows"}, {"product": "apache"}, {"service": "x"}):
        assert _convert(_rule(selection, logsource={**logsource, **more}), prepend_metadata=True) == query


@pytest.mark.parametrize("category", ["dns", "proxy", "webserver"])
@pytest.mark.parametrize(
    "product",
    [{"product": "okta", "service": "okta"}, {"product": "github"}, {"product": "fortigate", "service": "event"}],
)
def test_a_product_with_mappings_of_its_own(category: str, product: dict[str, str]):
    logsource = {"category": category, **product}
    rule = SigmaRule.from_dict(_rule({"a": "b"}, logsource=logsource))
    assert category not in resolve_event_source(rule).field_groups
    for name in ("query", "c-uri", "cs-uri-stem", "cs-host", "cs-cookie"):
        with pytest.raises(InvalidUDMFieldError) as error:
            _convert(_rule({name: "/a"}, logsource=logsource))
        assert str(error.value) == f"Field '{name}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


@pytest.mark.parametrize(
    "logsource",
    [
        {"category": "firewall"},
        {"category": "network_connection", "product": "windows"},
        {"service": "proxy"},
        {"product": "apache"},
        {"product": "zeek", "service": "ssl"},
    ],
    ids=str,
)
@pytest.mark.parametrize("name", ["query", "c-uri", "cs-uri-query", "c-useragent", "cs-method", "sc-status", "c-ip"])
def test_other_rules_have_none_of_these_fields(logsource: dict[str, str], name: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({name: "/a"}, logsource=logsource))
    assert str(error.value) == f"Field '{name}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


def test_a_rules_own_event_types():
    rule = _rule({"c-uri": "/a"}, event_types=["NETWORK_CONNECTION", "NETWORK_HTTP"])
    assert _convert(rule, prepend_metadata=True) == (
        '(metadata.event_type = "NETWORK_CONNECTION" OR metadata.event_type = "NETWORK_HTTP") AND '
        r"target.url = /^([a-z]+:\/\/)?[^\/?]*\/a$/ nocase"
    )
    with pytest.raises(InvalidUDMFieldError, match="Field 'c-uri' isn't a UDM field"):
        _convert(_rule({"c-uri": "/a"}, event_types=["USER_LOGIN"]))


NOT_MAPPED = "Field '{0}' isn't a UDM field, and the secops_udm pipeline didn't map it to one: {1}. In the rule, "
WRITE_IT = (
    "write the UDM field your parser fills, or map {0} to it in a processing pipeline of your own that runs before "
    "secops_udm"
)
COOKIE = (
    "Google's parsers that store a request's cookies keep them in additional.fields, and for many products Google's "
    "page doesn't say where they are"
)
VERSION = (
    "Google's parsers store the HTTP version in different fields, some in network.application_protocol_version and "
    "some in additional.fields"
)
CONTENT_TYPE = (
    "Google's parsers that store a request's content type keep it in additional.fields, under names of their own, and "
    "target.file.mime_type can be the content type of the response"
)
WEB_HOST = (
    "Google's parsers for web servers store the Host header in different fields, such as additional.fields, "
    "target.hostname and principal.hostname"
)

WEB_BYTES = (
    "Google's parsers for web servers disagree on the direction: some store the bytes the server sent in "
    "network.sent_bytes, and some store them in network.received_bytes"
)
TIME_TAKEN = "Google's page for IIS stores it both in additional.fields and as a duration, without a clear unit"
WINDOWS_STATUS = "Google's page for IIS puts Windows' status in additional.fields without saying under which key"


@FORMATS
@pytest.mark.parametrize(
    ("logsource", "name", "reason"),
    [
        *((source, "cs-cookie", COOKIE) for source in (PROXY, WEB)),
        *((source, "cs-version", VERSION) for source in (PROXY, WEB)),
        *((source, "cs-content-type", CONTENT_TYPE) for source in (PROXY, WEB)),
        (WEB, "cs-host", WEB_HOST),
        (WEB, "cs-bytes", WEB_BYTES),
        (WEB, "sc-bytes", WEB_BYTES),
        (WEB, "time-taken", TIME_TAKEN),
        (WEB, "c-win32-status", WINDOWS_STATUS),
    ],
    ids=str,
)
def test_the_refused_fields(logsource: dict[str, str], name: str, reason: str, output_format: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({name: "a"}, logsource=logsource), output_format)
    assert str(error.value) == NOT_MAPPED.format(name, reason) + WRITE_IT.format(name)


@pytest.mark.parametrize("name", ["date", "time"])
def test_a_web_server_rules_time(name: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({name: "12:00:00"}, logsource=WEB))
    assert str(error.value) == (
        f"Field '{name}' isn't a UDM field, and the secops_udm pipeline didn't map it to one: It is part of the "
        "event's time, which SecOps keeps in metadata.event_timestamp, and the backend can't write a condition on a "
        "time. Leave it out of the rule, and choose the time range where you run the search or the rule"
    )


@pytest.mark.parametrize("name", ["date", "time", "time-taken", "c-win32-status", "s-computername", "s-sitename"])
def test_a_proxy_rule_has_none_of_the_web_servers_fields(name: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(_rule({name: "a"}))
    assert str(error.value) == f"Field '{name}' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


# --- SigmaHQ's rules ------------------------------------------------------------------------------------------------


@FORMATS
def test_sigmahqs_dyndns_rule(output_format: str):
    """The detection of rules/web/proxy_generic/proxy_download_susp_dyndns.yml, with some of its values."""
    rule = _rule({"c-uri-extension": ["exe", "vbs", "ps1"], "cs-host|endswith": [".hopto.org", ".no-ip.org"]})
    query = (
        r"{e}target.url = /^([a-z]+:\/\/)?([^\/?]*[^\/?:])?\/[^?]*\.(exe|vbs|ps1)(\?.*)?$/ nocase AND "
        r"{e}target.hostname = /\.hopto\.org$|\.no-ip\.org$/ nocase"
    )
    assert _convert(rule, output_format) == _expected(query, output_format)


# --- Together with other steps --------------------------------------------------------------------------------------


def _step(transformation: PreprocessingTransformation) -> ProcessingPipeline:
    return ProcessingPipeline(items=[ProcessingItem(transformation)])


def test_the_names_in_a_rules_fields():
    rule = _rule({"cs-method": "GET"}, fields=["c-uri", "c-uri-extension", "c-ip", "cs-cookie"])
    assert _convert(rule, "yara_l") == (
        'rule sigma_case {\n  meta:\n    rule_name = "Case"\n'
        '    fields = "$event1.target.url, $event1.target.url, $event1.principal.ip, $event1.cs-cookie"\n\n'
        '  events:\n    $event1.network.http.method = "GET" nocase\n\n'
        "  outcome:\n    $field_target_url = array_distinct($event1.target.url)\n"
        "    $field_principal_ip = array_distinct($event1.principal.ip)\n\n"
        "  condition:\n    $event1\n}"
    )


@FORMATS
@pytest.mark.parametrize("value", ["/a", ["/a", "http://b"], None], ids=str)
def test_pysigmas_strict_mapping_step_accepts_the_fields(value: Any, output_format: str):
    rule = _rule({"cs-uri-query": value, "c-uri": value, "cs-method": "GET"})
    strict = _step(StrictFieldMappingFailure())
    assert _convert(rule, output_format, after=strict) == _convert(rule, output_format)


@FORMATS
def test_a_placeholder(output_format: str):
    words = ProcessingPipeline(items=[ProcessingItem(ValueListPlaceholderTransformation())])
    words.vars = {"paths": ["/a", "b="]}
    assert _convert(_rule({"cs-uri-query|expand": "%paths%"}), output_format, words) == _expected(
        _either(_url(START + r"\/a$"), _url(r"^[^?]*\?b=$")), output_format
    )
    unfilled = (
        "where the value '%paths%' is looked for depends on the text of its placeholder: fill it in with a pipeline "
        "that runs before secops_udm"
    )
    for name in ("c-uri", "cs-uri-query", "cs-uri-stem", "c-uri-extension"):
        assert _error(_rule({f"{name}|expand": "%paths%"}), output_format) == REFUSED.format(name) + unfilled
    lookup = _step(QueryExpressionPlaceholderTransformation(expression="{field} in %{id}"))
    line = "target.url in %paths" if output_format == "default" else "($event1.target.url in %paths)"
    assert _convert(_rule({"c-uri|expand": "%paths%"}), output_format, lookup) == _expected(line, output_format)
    assert _error(_rule({"cs-uri-stem|expand": "%paths%"}), output_format, lookup) == (
        REFUSED.format("cs-uri-stem") + "a value of type SigmaQueryExpression can't be looked for in a part of it"
    )


@FORMATS
@pytest.mark.parametrize(
    ("field", "value", "pattern"),
    [
        ("c-uri", "Q*/a", r"\/a$"),
        ("cs-uri-query", "/a*Q", START + r"\/a"),
        ("cs-uri-query", "Q?a", r"^[^?]*\?.a$"),
        ("cs-uri-stem|contains", "Q*/aQ", r"\/a"),
        ("cs-uri-stem", "Q*.jsp", HOST + r"\/[^?]*\.jsp" + QUERY),
        ("c-uri-extension", "Q*x", HOST + r"\/[^?]*\.[^.\/?]*x" + QUERY),
    ],
)
def test_text_that_an_earlier_step_removed(field: str, value: str, pattern: str, output_format: str):
    """Such a step leaves an empty text part, which secops_udm removes before the URL is read."""
    without_q = _step(RemoveText("Q"))
    assert _convert(_rule({field: value}), output_format, without_q) == _expected(_url(pattern), output_format)


def test_an_earlier_mapping_wins():
    mapping = _step(FieldMappingTransformation({"cs-uri-query": "target.resource.name", "cs-cookie": "target.url"}))
    assert _convert(_rule({"cs-uri-query": "/a", "cs-cookie": "/b"}), before=mapping) == (
        'target.resource.name = "/a" nocase AND target.url = "/b" nocase'
    )


# --- Converting again and saving ------------------------------------------------------------------------------------


def _only(rules: SigmaCollection) -> SigmaRule:
    [rule] = rules.rules
    assert isinstance(rule, SigmaRule)
    return rule


# The conditions that are searched for as they are written. pySigma can't save an empty list, with any field.
SAVED = {shape for shape, (_, _, query, _) in SHAPES.items() if r"^([" not in query and r"\?" not in query}


@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize("shape", SHAPES)
def test_a_second_conversion_and_a_saved_rule(shape: str, condition: str):
    field, value, _, _ = SHAPES[shape]
    rule = _rule({field: value}, condition)
    rules = SigmaCollection.from_dicts([rule])
    backend = SecOpsBackend(secops_udm_pipeline())
    [query] = backend.convert(rules)
    assert backend.convert(rules) == [query]
    if shape not in SAVED:
        with pytest.raises(SigmaValueError):
            _only(rules).to_dict()
        return
    saved = _only(rules).to_dict()
    for output_format in ("default", "yara_l"):
        assert _convert(saved, output_format) == _convert(rule, output_format)


def test_some_shapes_are_saved_and_some_are_not():
    assert len(SAVED) >= 15 and len(SHAPES) - len(SAVED) >= 15


def test_running_the_step_twice_changes_nothing():
    """A failed conversion can leave a rule that the step has seen and the field mapping hasn't."""
    rule = _rule({"cs-uri-query": ["/a", None], "c-uri-extension": ["exe", "dll"], "cs-uri|windash|contains": "/b"})
    pipeline = secops_udm_pipeline(prepend_metadata=False)
    [at] = [n for n, item in enumerate(pipeline.items) if item.identifier == "secops_url_condition"]
    pipeline.items.insert(at + 1, _step(UrlConditionTransformation()).items[0])
    assert SecOpsBackend(pipeline).convert(SigmaCollection.from_dicts([rule])) == [_convert(rule)]


@pytest.mark.parametrize(("value", "changed"), [("/a", True), ("http://a", False)])
def test_pysigmas_record_of_the_changed_condition(value: str, changed: bool, tmp_path: Path):
    """What the step leaves on the rule for later steps: that it changed the condition, and where the condition is."""
    rule = SigmaRule.from_dict(_rule({"c-uri": value}))
    [item] = rule.detection.detections["sel"].detection_items
    assert isinstance(item, SigmaDetectionItem)
    item.source = where = SigmaRuleLocation(tmp_path / "rule.yml")
    secops_udm_pipeline().apply(rule)
    [after] = rule.detection.detections["sel"].detection_items
    assert isinstance(after, SigmaDetectionItem)
    assert after.source == where
    assert after.was_processed_by("secops_url_condition") is changed


# --- Correlation rules ----------------------------------------------------------------------------------------------

REQUEST = """
title: Request
name: request
logsource: {category: proxy}
detection:
  sel: {cs-uri-query|startswith: 'cmd='}
  condition: sel
"""


def test_a_correlation_rule():
    rules = collection(
        REQUEST, correlation("value_count", "[request]", "[c-ip, c-uri]", condition="{gte: 10, field: cs-host}")
    )
    [converted] = CheckedBackend(secops_udm_pipeline()).convert(rules, "yara_l")
    assert converted == expected_rule(
        [
            '$event1.metadata.event_type = "NETWORK_HTTP"',
            r"$event1.target.url = /^[^?]*\?cmd=/ nocase",
            '$event1.target.hostname != ""',
            "$group_c_ip = $event1.principal.ip",
            "$group_c_uri = $event1.target.url",
        ],
        "$event1 and $value_count >= 10",
        match="$group_c_ip, $group_c_uri over 5m",
        outcome=["$value_count = count_distinct($event1.target.hostname)"],
    )


@pytest.mark.parametrize("name", ["cs-uri-query", "cs-uri-stem", "c-uri-extension"])
def test_a_correlation_rule_cannot_use_a_part_of_the_url(name: str):
    reason = (
        f"The correlation rule can't use {name!r} (in the rule 'request'): Google's parsers store the whole URL in "
        f"target.url, and {name!r} is only a part of that. To use the whole URL, write target.url"
    )
    for correlated in (
        correlation("event_count", "[request]", f"[{name}]"),
        correlation("value_count", "[request]", "[c-ip]", condition=f"{{gte: 10, field: {name}}}"),
    ):
        with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
            CheckedBackend(secops_udm_pipeline()).convert(collection(REQUEST, correlated), "yara_l")
        assert str(error.value) == reason
    # An earlier pipeline that gives the part a field of its own.
    mapping = _step(FieldMappingTransformation({name: "target.resource.name"}))
    rules = collection(REQUEST, correlation("event_count", "[request]", f"[{name}]"))
    [converted] = CheckedBackend(mapping + secops_udm_pipeline()).convert(rules, "yara_l")
    assert "= $event1.target.resource.name\n" in converted


# --- Random rules ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Url:
    scheme: str
    host: str
    path: str
    query: str | None

    @property
    def request(self) -> str:
        """What the client asks the server for."""
        return self.path + ("" if self.query is None else f"?{self.query}")

    @property
    def text(self) -> str:
        return self.scheme + self.host + self.request

    @property
    def extension(self) -> str | None:
        name, dot, extension = self.path.rpartition(".")
        return extension if dot and "/" in name and "/" not in extension else None


PATHS = ["", "/", "/a", "/A.exe", "/a.exe/", "/a/b.php", "/x.com/a.b/c", "//a", "/a.b.EXE", "/b/a", "/http://a.com/a"]
QUERIES = [None, "", "a", "a=1", "/a", "b=/a.exe", "x=http://a.com/a.exe?a=1", "?a"]
URLS = [
    Url(scheme, host, path, query)
    for scheme, host in (("", ""), ("", "a.com"), ("", "a:80"), ("http://", "a.exe"), ("HTTPS://", "a.com:8080"))
    for path in PATHS
    for query in QUERIES
    if scheme or host or path
]


def _meaning(node: Any, url: Url) -> bool:
    """Whether a rule, as it is written, matches a request: this module's reading of the URL fields."""
    if isinstance(node, ConditionAND):
        return all(_meaning(arg, url) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_meaning(arg, url) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _meaning(node.args[0], url)
    assert isinstance(node, ConditionFieldEqualsValueExpression)
    value, part = node.value, node.field.rpartition("-")[2]
    if isinstance(value, SigmaExpansion):
        return any(_meaning(ConditionFieldEqualsValueExpression(node.field, each), url) for each in value.values)
    if isinstance(value, SigmaRegularExpression):
        return re.search(str(value.regexp), url.text) is not None
    if not isinstance(value, SigmaString) or all(part == SpecialChars.WILDCARD_MULTI for part in value.s):
        # Whether something is set: null, an empty string, |exists or "*" alone. Every request here has a URL.
        assert isinstance(value, (SigmaNull, SigmaExists, SigmaString))
        asks_for_one = (
            value.exists if isinstance(value, SigmaExists) else isinstance(value, SigmaString) and bool(value.s)
        )
        return (bool(url.query) if part == "query" else True) is asks_for_one

    def matches(text: str | None) -> bool:
        return text is not None and _sigma_string_matches(value, text, isinstance(value, SigmaCasedString))

    open_start, open_end = (value.s[at] == SpecialChars.WILDCARD_MULTI for at in (0, -1))
    if part == "extension":
        return matches(url.extension)
    if open_start and (open_end or part != "stem"):
        return matches(url.text)
    if part == "stem":
        return matches(url.path or None)
    if str(value.s[0]).startswith("/"):
        return matches(url.request) and url.path != ""
    return matches(url.query if part == "query" else url.text)


def _random_item(rng: random.Random) -> dict[str, Any]:
    name = rng.choice(["c-uri", "cs-uri-stem", "cs-uri-query", "c-uri-extension"])
    modifier = rng.choice(
        ["", "", "|startswith", "|endswith", "|contains", "|cased", "|re", "|exists", "|contains|windash"]
    )
    if name == "c-uri-extension":
        modifier = "" if modifier in ("|re", "|contains|windash") else modifier
        texts = ["exe", "com", "EXE", "php", "e?e", "b", "e*"]
    elif modifier == "|re":
        texts = ["/a$", r"^/", "a.exe"]
    elif modifier == "|contains|windash":
        texts = ["-a", "a"]
    elif name == "cs-uri-stem":
        texts = ["/", "/a", "/a.exe", "/?", "//a", "/*a", "/A*", "/a/*.php"]
        if modifier in ("|endswith", "|contains"):
            texts += ["a", ".exe", "?a", "b.*p"]
    else:
        texts = ["/", "/a", "/a.exe", "a", "a=?", "/*a", "//a", r"/a\?a", "a*1", "http*", r"/a\?/a", "a.com/a", "/?"]
    if modifier == "|exists":
        return {f"{name}|exists": rng.random() < 0.5}
    values: list[Any] = [rng.choice(texts) for _ in range(rng.choice([1, 1, 2, 3]))]
    if modifier == "" and rng.random() < 0.2:
        values.append(rng.choice([None, "", "*"]))
    linking = rng.choice(["", "|all"]) if len(values) > 1 else ""
    return {f"{name}{modifier}{linking}{rng.choice(['', '', '|neq'])}": values}


@FORMATS
def test_random_rules(output_format: str):
    """The query finds a request exactly when the rule means it, whichever form its URL is stored in."""
    rng = random.Random(228)
    seen: Counter[tuple[bool, str]] = Counter()
    for _ in range(1200):
        rule = _rule(_random_item(rng))
        rule["detection"]["second"] = _random_item(rng)
        rule["detection"]["condition"] = rng.choice(
            ["sel", "sel", "not sel", "sel and not second", "sel or not second", "not (sel and second)"]
        )
        query = _convert(rule, output_format)
        if output_format == "yara_l":
            query = query.split("\n  events:\n    ")[1].split("\n\n  condition:")[0]
        finds = compile_query(query)
        [parsed] = SigmaCollection.from_dicts([rule]).rules
        assert isinstance(parsed, SigmaRule)
        tree = parsed.detection.parsed_condition[0].parsed
        for url in URLS:
            expected = _meaning(tree, url)
            assert finds({"target.url": url.text}) is expected, (rule["detection"], url.text, query)
            seen[expected, "full" if url.scheme else "host" if url.host else "path"] += 1
    # Each form of URL was often found and often not.
    assert len(seen) == 6 and min(seen.values()) > 10_000, seen


def test_random_rules_that_can_be_saved_have_the_same_query():
    rng = random.Random(229)
    outcomes: Counter[str] = Counter()
    for _ in range(600):
        rule = _rule({**_random_item(rng), "cs-method": "GET"})
        rules = SigmaCollection.from_dicts([rule])
        [query] = SecOpsBackend(secops_udm_pipeline()).convert(rules)
        try:
            saved = _only(rules).to_dict()
        except SigmaError:
            outcomes["refused"] += 1
            continue
        assert _convert(saved, prepend_metadata=True) == query, rule
        outcomes["saved"] += 1
    assert min(outcomes["saved"], outcomes["refused"]) > 100, outcomes


# --- The page -------------------------------------------------------------------------------------------------------


def _page_tables() -> list[list[list[str]]]:
    """The cells of each table on the page, without the backticks and the backslash before a "|"."""
    tables: list[list[list[str]]] = [[]]
    for line in DOCS_PAGE.read_text(encoding="utf-8").splitlines():
        if line.startswith("| "):
            cells = re.split(r"(?<!\\)\|", line)[1:-1]
            tables[-1].append([cell.strip().replace(r"\|", "|") for cell in cells])
        elif tables[-1]:
            tables.append([])
    return [table[2:] for table in tables if table]


def test_the_fields_on_the_page():
    fields, _ = _page_tables()
    listed = {
        (category.strip("`"), name): udm.strip("`")
        for category, names, udm in fields
        for name in names[1:-1].split("`, `")
    }
    mappings = get_field_mappings()
    assert listed == {
        (category, name): udm for category in ("dns", "proxy", "webserver") for name, udm in mappings[category].items()
    }


def test_the_queries_on_the_page():
    _, conditions = _page_tables()
    assert len(conditions) == 8
    for rule, _, query in conditions:
        [(field, value)] = yaml.safe_load(rule.strip("`")).items()
        assert _convert(_rule({field: value})) == query.strip("`"), rule
