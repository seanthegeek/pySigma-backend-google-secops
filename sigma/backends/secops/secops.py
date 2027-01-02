import copy
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from functools import lru_cache
from importlib import resources
from ipaddress import IPv4Network, IPv6Network
from typing import Any, ClassVar, Literal, NoReturn, TypeVar, cast

from sigma.backends.secops.correlation import (
    MAX_LOOK_UP_CHARACTERS,
    BaseRule,
    CorrelationInput,
    FieldUse,
    check_comparable,
    check_reachable,
    checked_correlation,
    counted_field,
    grouping_field,
)
from sigma.backends.secops.field_lookup import has_original, keep_original, mapped_lists
from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationType, SigmaCorrelationTypeLiteral
from sigma.exceptions import (
    SigmaError,
    SigmaFeatureNotSupportedByBackendError,
    SigmaPlaceholderError,
    SigmaRuleLocation,
    SigmaTransformationError,
)
from sigma.pipelines.secops.device_paths import DevicePath
from sigma.pipelines.secops.exclusions import TableExclusion, handed_over
from sigma.pipelines.secops.field_types import (
    EVENT_VARIABLE_PREFIX,
    FIELD_NAME_RULE,
    FLOAT_MAXIMUMS,
    INTEGER_MAXIMUMS,
    INTEGER_MINIMUMS,
    FieldKind,
    UDMFieldType,
    is_field_name,
    is_repeated,
    strip_event_variable,
    value_kind,
    value_type,
)
from sigma.pipelines.secops.grouping import (
    clear_recorded_queries,
    has_no_bare_or,
    record_query_without_bare_or,
    separate_record,
)
from sigma.pipelines.secops.hashes import hash_algorithm
from sigma.pipelines.secops.postprocessing import (
    PrependMetadataPostprocessingTransformation,
    YaraLPostprocessingTransformation,
    outcome_field_lines,
    record_correlation_body,
)
from sigma.pipelines.secops.quoting import _check_value_text, quoted_string
from sigma.pipelines.secops.registry import FixedPattern, RegistryPath
from sigma.pipelines.secops.transformations import DropEmptyTextTransformation, StarToExistsTransformation
from sigma.pipelines.secops.web import URL, UrlPattern, is_url_part
from sigma.pipelines.secops.yara_l import yara_l_pipeline
from sigma.pipelines.secops.yara_l_sections import (
    MAX_OUTCOME_VARIABLES,
    MAX_RULE_CHARACTERS,
    aggregate_condition,
    aggregate_line,
    alternatives_line,
    event_count_condition,
    event_field,
    event_lines,
    event_order_line,
    event_variable,
    every_event_condition,
    exclusion_is_written,
    field_is_set_line,
    match_line,
    placeholder_line,
    placeholder_name,
    risk_score_line,
    sections_text,
)
from sigma.policy.regex_engine import RE2RegexEngine
from sigma.processing.pipeline import ProcessingItem, ProcessingItemBase, ProcessingPipeline
from sigma.rule import SigmaLevel, SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaQueryExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SigmaTimestampPart,
    SpecialChars,
)

# The event variable a field name may start with, such as the "$event1." that the yara_l output pipeline puts in front
# of every field. The rest of the name must be one that is_field_name (field_types.py) accepts: see
# SecOpsBackend._check_field_name.
_LEADING_VARIABLE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\.")

# A YARA-L variable in the text of a query expression, as SecOpsBackend._checked_expression looks for one: "$" and any
# word characters, more than a real name can have, so that no variable is missed.
_VARIABLE = re.compile(r"\$\w+")

# The only query expressions that SecOpsBackend._negated_lookup writes under "not" (#119): the whole text of a lookup
# in a data table or reference list, as Google writes it, with "{field}" and "%{id}" still in it
# (https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax), and the list's name, which pySigma puts
# in place of {id}: a reference list, or a data table and its column, in ASCII letters, digits and "_".
_LOOKUP_EXPRESSION = re.compile(
    r"\{field\} in (?:(?P<regex>regex )?%\{id\}(?P<nocase> nocase)?|(?P<cidr>cidr )%\{id\})"
)
_LOOKUP_NAME = re.compile(r"(?P<table>[A-Za-z0-9_]+)(?:\.(?P<column>[A-Za-z0-9_]+))?")

# Where text from a rule's values is written into the query, so that a value can't close its
# quotes or its /.../ delimiters and add query syntax of its own. On a field whose type in the UDM
# schema is in SecOpsBackend._TYPED_WRITERS, none of the writers below is used:
# - on an enum field, SecOpsBackend._enum_condition matches the value against the field's names from
#   udm_field_schema.json and writes only those names, through quoted_string; it never writes "" there
#   (null, an empty string and exists use the field's first name);
# - on a numeric field (int32, int64, uint32, uint64, float, double), SecOpsBackend._number_condition
#   writes only text that fully matches _INTEGER_TEXT or _DECIMAL_TEXT (ASCII digits and at most one
#   "."), never quotes, a regex or nocase; null, an empty string and exists write 0, and so does the
#   "!= 0" that SecOpsBackend._number_comparison adds to a comparison whose range includes 0;
# - on a bool field, SecOpsBackend._bool_condition writes only the fixed text true or false;
# - on a field that is a group of fields or holds a time, bytes or a value of another such type,
#   SecOpsBackend._refused_condition writes nothing and raises (#94).
# Everywhere else:
# - a string value without wildcards: _string_literal, which writes it through quoted_string
#   (sigma/pipelines/secops/quoting.py);
# - a string value with wildcards: _regex_body and _anchored;
# - one value of a value list: SecOpsBackend.convert_value_for_in_expression, through _regex_body and
#   _anchored, as for a single value with wildcards (#18, #28); an empty string is "^$";
# - a value on a URL field of a proxy or web server rule (#228, #229) or a rule for Zeek's HTTP log (#129) that isn't
#   searched for as it is written:
#   SecOpsBackend._url_condition, through _regex_body, between the fixed pattern text of a UrlPattern
#   (sigma/pipelines/secops/web.py);
# - a value on the path of a registry key and value that a product stores in two fields (#215):
#   SecOpsBackend._registry_condition, through _regex_body, between the fixed pattern text (FixedPattern) of a
#   RegistryPath (sigma/pipelines/secops/registry.py), or through convert_value_re for a |re pattern;
# - a value with a drive letter or the path of a network share, on a file path that a product's events have with the
#   names of devices (#214):
#   SecOpsBackend._device_path_condition, through _regex_body and _anchored, after the fixed pattern text (FixedPattern)
#   of a DevicePath (sigma/pipelines/secops/device_paths.py);
# - a |re pattern: SecOpsBackend.convert_value_re, which keeps each backslash pair as written,
#   puts a backslash before a / or " that isn't already escaped, and adds a (?i) style prefix
#   for the |i, |m and |s flags;
# - a single number on a string field, or a grouped field whose members are all strings:
#   SecOpsBackend._number_on_string_field, which writes the number's text through _string_literal; a |lt,
#   |lte, |gt or |gte comparison there is rejected;
# - a single number on any other field with no typed writer (a field the schema doesn't have), including the number
#   of a comparison: str() of the number, in SecOpsBackend._field_condition;
# - a number in a value list written as one regular expression, on a field with no typed writer (a string field, or
#   a field the schema doesn't have): str() of the number, escaped and anchored as regex text, in
#   convert_value_for_in_expression. On a string field it first passes the checks a single number gets
#   (SecOpsBackend._string_field_number_text). A list on an enum, numeric or bool field never gets there: each value
#   goes to that field's typed writer;
# - a |cidr value: SecOpsBackend.convert_condition_field_eq_val_cidr, which writes the network
#   in Python's notation and rejects an IPv6 scope ID; negated in a UDM search on a repeated field, _network_pattern
#   (#199), which writes a pattern from the parsed network, never from the rule's text;
# - a |fieldref value is the name of a field and is written as one: SecOpsBackend._field_comparison, through
#   escape_and_quote_field like the condition's own field, after finding it in the UDM schema (#118).
# For a single field condition (not a value list), _field_condition puts the written value into a
# _Comparison, _BoolComparison, _AnyOf, _AllOf, _FieldComparison or _FunctionCall, whose text() adds only the checked
# field names, fixed operators (AND and OR between the parts of an _AnyOf, _AllOf or _FieldComparison), the fixed
# literals true, false and "", "nocase", parentheses (around an _AnyOf, _AllOf or _FieldComparison, and "(NOT ...)"
# for a negated function call), and in front of a repeated field the word "all", or in YARA-L "any" (_Field.modified,
# #75, #199). In YARA-L, and in a UDM search when no member may match, a condition on a grouped alias is an _AnyMember
# of those, one per member field from the schema, whose text() adds only AND, OR and parentheses (#145).
# A query expression is the operator's pipeline's text, with the rule's placeholder name in it when the pipeline has no
# mapping for it. Negated, only a lookup is written (SecOpsBackend._negated_lookup, which matches the whole text and the
# name against fixed patterns), as a _FunctionCall, or for a grouped alias in YARA-L an _AnyMember of them (#119). On a
# repeated field in YARA-L it is written outside the query, from a TableExclusion (#195): yara_l_sections.py writes the
# names of the table and the column after checking them again, and refuses a table with the name of a variable.
# Every pattern reaches the query through _regex_literal, the only code that adds the /
# delimiters, and quoted strings and patterns are checked for line breaks and lone surrogates
# (_check_value_text in quoting.py).
#
# What Google documents, for both UDM search and YARA-L 2.0:
# - Quoted strings escape a backslash and a double quote with a backslash
#   (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference).
# - A regular expression is written between forward slashes, /like this/, and runs on the
#   RE2 engine (same page). The page recommends anchoring patterns (/^pattern/), and its
#   unanchored examples, such as /winword.exe/, match part of a value. It doesn't say outright
#   that an unanchored pattern matches anywhere in the value, but a test on a SecOps tenant
#   confirmed that it does (#55), which the contains conversion relies on. The backend adds ^
#   and $ for an exact match.
# - "//" starts a comment that runs to the end of the line, and "/*" starts a block comment
#   (same page, and https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). So the
#   backend must never write an empty regex (//) or one whose pattern starts with "*".
# Neither page says how to write "/" inside a regex, or whether != takes a regex. The backend
# writes "/" as "\/", which RE2 reads as a plain "/", and a negated pattern as field != /.../.
# A test on a SecOps tenant (#55) confirmed that "\/" is read as a literal "/" and that != with a regex
# literal works in both UDM search and YARA-L.

# Characters that have a special meaning in a regular expression, plus the "/" delimiter.
# This is the set pySigma's SigmaString.to_regex() escapes (pySigma 2.4.1, sigma/types.py),
# with "/" added.
_REGEX_SPECIAL_CHARS = frozenset(".*+?^$[](){}\\|/")

# The engine that matches a pattern from a rule against an enum field's names (see
# SecOpsBackend._enum_condition). RE2 never backtracks, so no pattern can make the conversion hang;
# Python's re can. This is pySigma's own RE2 wrapper (sigma/policy/regex_engine.py in pySigma 2.4.1),
# which needs the google-re2 package that pySigma 2.4.1 depends on.
_ENUM_PATTERN_ENGINE = RE2RegexEngine()

# The only number text the backend writes on a numeric field (see SecOpsBackend._number_condition): a whole number
# in ASCII decimal digits without a sign or leading zeros, and for a float or double field an optional "." and
# fraction. Google documents only non-negative number literals: "YARA-L supports non-negative integers and floats,
# string, boolean, and regular expression literals."
# (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). "[0-9]" is spelled out because "\d" also
# matches digits from other scripts.
_INTEGER_TEXT = re.compile(r"0|[1-9][0-9]*")
_DECIMAL_TEXT = re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?")


def _string_literal(value: SigmaString, source: SigmaRuleLocation | None = None) -> str:
    """Write a value without wildcards as a double-quoted string, through quoted_string.

    A literal "*" or "?" is written as it is.
    """
    # The wildcard arguments are None because the value has none; a placeholder no pipeline
    # replaced raises pySigma's SigmaPlaceholderError. With no wildcards and nothing in
    # add_escaped, convert() returns the value's text unchanged, and quoted_string escapes it.
    return quoted_string(value.convert(wildcard_multi=None, wildcard_single=None), source)


def _regex_body(value: SigmaString, any_text: str = ".*", any_character: str = ".") -> tuple[str, bool, bool]:
    """Turn a Sigma value with wildcards into an unanchored regular expression.

    Returns the pattern, and whether the value started and ended with a "*" wildcard. Those
    leading and trailing wildcards are left out of the pattern; the caller decides whether
    to anchor the other ends (see _anchored). Literal text has every regex special
    character and "/" escaped with a backslash; "*" becomes any_text and "?" becomes any_character,
    which are fixed regular expression text, never text from a rule.
    """
    # An empty text part is no text: a pipeline step that removes all of a part's text leaves "" in its place, so
    # "pre*" with "pre" removed has the parts "" and "*", which mean "*" (a leading wildcard).
    parts = [part for part in value.s if part != ""]
    # Find the leading and trailing "*" by index and slice once: removing them one at a time
    # from the front of a list takes time proportional to the square of their number.
    start = 0
    while start < len(parts) and parts[start] == SpecialChars.WILDCARD_MULTI:
        start += 1
    end = len(parts)
    while end > start and parts[end - 1] == SpecialChars.WILDCARD_MULTI:
        end -= 1
    leading = start > 0
    trailing = end < len(parts)
    pattern: list[str] = []
    for part in parts[start:end]:
        if isinstance(part, str):
            pattern.extend("\\" + c if c in _REGEX_SPECIAL_CHARS else c for c in part)
        elif part == SpecialChars.WILDCARD_MULTI:
            pattern.append(any_text)
        elif part == SpecialChars.WILDCARD_SINGLE:
            pattern.append(any_character)
        else:
            # The same error SigmaString.convert() raises for a placeholder no pipeline replaced.
            raise SigmaPlaceholderError(f"Attempt to convert unhandled placeholder '{part.name}' into query.")
    return "".join(pattern), leading, trailing


def _anchored(pattern: str, leading: bool, trailing: bool) -> str:
    """Anchor a pattern from _regex_body so it matches the whole value, as the Sigma value does.

    "^" is added unless the value started with a "*" wildcard, and "$" unless it ended with
    one. A value made only of "*" wildcards becomes "^", never an empty pattern. The output
    format pipelines turn one into exists: true (StarToExistsTransformation, #187), so it gets here
    only from a step added after that one, from a pipeline without it, or in a direct call.
    """
    if not pattern:
        return "^"
    return ("" if leading else "^") + pattern + ("" if trailing else "$")


def _regex_literal(pattern: str, source: SigmaRuleLocation | None = None) -> str:
    """Put a pattern between the / delimiters. This is the only place the backend adds them.

    An empty pattern would be written as "//" and a pattern starting with "*" as "/*", which
    both start a comment in UDM search and YARA-L, so both are rejected. A pattern whose last
    run of backslashes has an odd length is rejected too, because its last backslash would
    escape the closing "/". _check_value_text rejects a line break and a lone surrogate.

    This is defence in depth: this function is the only one that writes the delimiters, so it
    doesn't rely on its callers for the closing delimiter. The escaping in the helpers above and
    in the other helpers double every backslash, so a pattern they build ends in an even number.
    A |re pattern keeps its own backslashes (see convert_value_re), so this check is what rejects
    one that ends in a backslash with no partner. A "/" inside the pattern must still be escaped
    by the caller.
    """
    if pattern == "":
        raise SigmaFeatureNotSupportedByBackendError(
            "An empty regular expression can't be written in a SecOps query, because // starts a comment",
            source=source,
        )
    if pattern.startswith("*"):
        raise SigmaFeatureNotSupportedByBackendError(
            f"Regular expression {pattern!r} can't be written in a SecOps query, because /* starts a comment",
            source=source,
        )
    _check_value_text(pattern, source)
    if (len(pattern) - len(pattern.rstrip("\\"))) % 2 == 1:
        raise SigmaFeatureNotSupportedByBackendError(
            f"Regular expression {pattern!r} can't end in an unpaired backslash, because it would escape the closing /",
            source=source,
        )
    return f"/{pattern}/"


# One group of an IPv6 address, as _ipv6_pattern writes it: one to four hex digits. nocase covers capital letters.
_IPV6_GROUP = "[0-9a-f]{1,4}"


@lru_cache(maxsize=1024)
def _network_pattern(network: IPv4Network | IPv6Network) -> str:
    r"""A regular expression that finds the text of the addresses in a network, and of no others (#199).

    It is what an exclusion of the network is written with in a UDM search on a repeated field (see _FunctionCall). The
    pattern comes from the parsed network and holds nothing of the rule's text. It compares text, so it reads only
    these spellings: an IPv4 address in decimal without leading zeros, and an IPv6 address without leading zeros,
    either in full (fe80:0:0:0:0:0:0:1) or with "::" as RFC 5952 shortens it (fe80::1). An IPv6 address that ends in
    an IPv4 one (::ffff:192.0.2.1) isn't one of them.

    An IPv4 pattern has the octets that the prefix fixes and a list of the values that a partly fixed octet can have:
    172.16.0.0/14 is ^172\.(16|17|18|19)\. and 0.0.0.0/0 is ^[0-9]+\., which finds no IPv6 address. An IPv6 pattern has
    an alternative for each pattern that pySigma's SigmaCIDRExpression.expand() gives (_ipv6_pattern). expand() leaves
    out a pattern that a wider one of the same range covers, so it is asked about one part of the range at a time, in
    which the prefix ends with a whole hex digit.

    The pattern of a network is kept, because one condition can need it for several fields.
    """
    if isinstance(network, IPv6Network):
        parts = network.subnets(new_prefix=(network.prefixlen + 3) // 4 * 4)
        patterns = [_ipv6_pattern(text, part) for part in parts for text in SigmaCIDRExpression(str(part)).expand()]
        return "|".join(dict.fromkeys(patterns))
    fixed, bits = divmod(network.prefixlen, 8)
    octets = network.network_address.packed
    texts = [str(octet) for octet in octets[:fixed]]
    if bits:
        texts.append("(" + "|".join(map(str, range(octets[fixed], octets[fixed] + 2 ** (8 - bits)))) + ")")
    return "^" + (r"\.".join(texts) or "[0-9]+") + ("$" if len(texts) == 4 else r"\.")


def _ipv6_pattern(text: str, network: IPv6Network) -> str:
    """One of expand()'s patterns for an IPv6 network, whose prefix ends with a whole hex digit, as a regex.

    "?" is one hex digit and "*" one group, except that:

    - a "*" at the end, with no "::" before it, is the rest of the address, so nothing is written for it;
    - "*" as the only text after "::", as in 2001:db8::*, is any number of groups. pySigma's docstring says that such a
      pattern also matches addresses outside the network, because it can't say how many groups "::" stands for. All the
      groups that the prefix fixes there are 0, so the regex limits the number of groups after "::" where more of them
      would be an address outside the network. When the prefix fixes only the first digits of a group, one more group
      can follow: that one, with only its free digits.
    """
    if text == "*":
        return ":"  # ::/0. Every IPv6 address has a ":", and no IPv4 address has.
    if "." in text:
        # Python 3.13 and later write one address of ::ffff:0:0/96 as ::ffff:192.0.2.1, and earlier ones in hex digits.
        last = int(network.network_address) & 0xFFFFFFFF
        text = f"::ffff:{last >> 16:x}:{last & 0xFFFF:x}"
    before, compressed, after = text.partition("::")
    if not compressed and text.endswith("*"):
        return "^" + text[:-1].replace("?", "[0-9a-f]")
    if after != "*":
        return "^" + text.replace("?", "[0-9a-f]").replace("*", _IPV6_GROUP) + "$"
    start = f"^{before}::"
    fixed, digits = divmod(network.prefixlen // 4, 4)
    free = 8 - fixed
    # The most groups that can follow "::" in any address, because it stands for at least two.
    most = 6 - (before.count(":") + 1 if before else 0)
    if most < free or (most == free and not digits):
        return start
    if not digits:
        return f"{start}({_IPV6_GROUP}(:{_IPV6_GROUP}){{0,{free - 1}}})?$"
    return (
        f"{start}({_IPV6_GROUP}(:{_IPV6_GROUP}){{0,{free - 2}}})?$|"
        f"{start}[0-9a-f]{{1,{4 - digits}}}(:{_IPV6_GROUP}){{{free - 1}}}$"
    )


# The operator that gives a comparison the opposite meaning. A negated comparison is written with
# its opposite, so the backend writes NOT only in front of a function call, which has no operator.
_OPPOSITE_OPERATOR = {"=": "!=", "!=": "=", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}


@dataclass(frozen=True)
class _Field:
    """The text of a field name in a condition, and whether the condition is about several values (#75, #199).

    repeated is true on a field that can hold several values in one event (SecOpsBackend._is_repeated). in_search is
    true in a UDM search and false in a YARA-L rule.

    A condition with the bare name is tested on one value at a time. "any" in front of the name makes a condition hold
    when some value of the list satisfies it, and "all" when every value does, whatever the other conditions are about
    (https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields for rules, and
    https://docs.cloud.google.com/chronicle/docs/investigation/udm-search-best-practices for searches). So:

    - "some value is A" is any f = "A". In a rule, one value has to satisfy all the conditions with the bare name, and
      with "any" two such conditions can be met by two values, as in Sigma (#179). In a search each condition is
      tested by itself, so the bare name already means "any", and "any" isn't written;
    - "no value is A" is all f != "A". f != "A" and NOT f = "A" also match an event that has A and another value, in a
      rule and in a search, as tests on a SecOps tenant showed (#55);
    - "some value is set" is any f != "", and "no value is set" is all f = "", because f = "" matches when any one
      value is empty.

    An _AllOf uses the bare name, because its two comparisons must be about the same value. AGENTS.md ("Repeated
    fields") lists what else does.

    modified() is the only code that writes "all" or "any" in a query. (metadata_field in yara_l_sections.py writes
    "any" in a condition in front of the query.) A field that holds one value never gets them: in a rule SecOps answers
    "cannot apply any/all on non-repeated fields" (#55).
    """

    name: str
    repeated: bool
    in_search: bool

    def modified(self, modifier: Literal["all", "any"]) -> str:
        written = self.repeated and not (modifier == "any" and self.in_search)
        return f"{modifier} {self.name}" if written else self.name


@dataclass(frozen=True)
class _Comparison:
    """One "field operator value" condition, followed by "nocase" when nocase is true.

    The value is query text that the value writers have already quoted or delimited.

    is_set is true when the condition only asks whether the field is set: null, an empty string and exists. Then "="
    means that no value is set and "!=" that some value is, whether or not the condition is negated. Any other
    condition holds when one value satisfies it, and negated, when none does. An explicit 0, or the first name of an
    enum, is a value like any other, although SecOps also reads a field that isn't set that way.
    """

    field: _Field
    operator: str
    value: str
    nocase: bool = False
    is_set: bool = False

    def text(self, negated: bool) -> str:
        operator = _OPPOSITE_OPERATOR[self.operator] if negated else self.operator
        every_value = operator == "=" if self.is_set else negated
        field = self.field.modified("all" if every_value else "any")
        return f"{field} {operator} {self.value}" + (" nocase" if self.nocase else "")


@dataclass(frozen=True)
class _BoolComparison:
    """One "field = true" or "field = false" condition on a bool field.

    A negated one is written with the opposite literal, never with !=: "not (B = true)" is "B = false" because an
    unset bool field matches false (see SecOpsBackend._bool_condition).

    is_set is true for null, an empty string and exists, as for a _Comparison: then false means that no value is set
    and true that some value is.
    """

    field: _Field
    value: bool
    is_set: bool = False

    def text(self, negated: bool) -> str:
        value = self.value != negated
        every_value = not value if self.is_set else negated
        field = self.field.modified("all" if every_value else "any")
        return f"{field} = {'true' if value else 'false'}"


@dataclass(frozen=True)
class _AnyOf:
    """A field equal to any one of several values: (field = "A" OR field = "B").

    Positive, it is written in its own parentheses, so it stays one condition inside an AND. Negated,
    it is field != "A" AND field != "B" without parentheses, like any other negated condition: the
    callers put a negated condition in parentheses where it is one part of an OR (see
    SecOpsBackend._grouped_in and _or_written), and an AND needs none. The values are query
    text that has already been quoted. On a repeated field each field name has "all" in front when negated, and in
    YARA-L "any" when not (see _Field).
    """

    field: _Field
    values: tuple[str, ...]

    def text(self, negated: bool) -> str:
        if negated:
            return " AND ".join(f"{self.field.modified('all')} != {value}" for value in self.values)
        return "(" + " OR ".join(f"{self.field.modified('any')} = {value}" for value in self.values) + ")"


@dataclass(frozen=True)
class _AllOf:
    """Two comparisons of one field that must both be true: (field < 1024 AND field != 0).

    Negated, it is written by De Morgan's law as the opposite of each comparison joined with OR:
    (field >= 1024 OR field = 0). Both forms are written in their own parentheses, so the text stays one condition
    wherever it is placed, inside an AND or an OR. Where a caller adds parentheses around a negated condition (as a
    part of an OR, see SecOpsBackend._grouped_in and _or_written), the text gets a second pair.

    On a repeated field one value has to satisfy both comparisons, so in YARA-L the field name is written bare, without
    "any": (any f < 1024 AND any f != 0) would also match an event that has only the values 0 and 2000. As a result,
    two such conditions joined with AND have to be met by the same value, a known limit (#179, docs/limitations.md). A
    UDM search tests each comparison by itself, so there the text does match such an event, another known limit.
    The negated text can't be written on such a field in either format: it would have to say that each value is at least
    1024 or 0, and "all" applies to one comparison, not to an OR of two. SecOpsBackend._field_written refuses it before
    calling text().

    comparisons has the operator and the number of each comparison.
    """

    field: _Field
    comparisons: tuple[tuple[str, str], tuple[str, str]]

    def text(self, negated: bool) -> str:
        joiner = " OR " if negated else " AND "
        texts = [
            f"{self.field.name} {_OPPOSITE_OPERATOR[operator] if negated else operator} {number}"
            for operator, number in self.comparisons
        ]
        return "(" + joiner.join(texts) + ")"


def _described_type(value: object) -> str:
    """What the writers of enum, numeric and bool fields call a value of a type they don't write, in an error."""
    if isinstance(value, SigmaFieldReference):
        return "A field reference (|fieldref)"
    return f"A {type(value).__name__} value"


@dataclass(frozen=True)
class _FieldComparison:
    """Two text fields of one event that hold the same value (|fieldref, #118).

    Positive: (first = second nocase AND first != ""). In a UDM search and in a rule a text field that isn't set reads
    as "", so without the second part an event with neither field set could match.

    Negated, by De Morgan's law, and with both fields asked about:
    (first != second nocase OR first = "" OR second = ""). In Sigma a field that isn't set equals nothing, so an event
    with only one of them set, or neither, matches.

    Both forms are in their own parentheses, as an _AllOf is, and a negated one gets a second pair inside an OR. The
    names have been checked and never stand for several values (SecOpsBackend._field_comparison), so neither needs "all"
    or "any". nocase is false for |cased.
    """

    first: str
    second: str
    nocase: bool

    def text(self, negated: bool) -> str:
        end = " nocase" if self.nocase else ""
        if negated:
            return f'({self.first} != {self.second}{end} OR {self.first} = "" OR {self.second} = "")'
        return f'({self.first} = {self.second}{end} AND {self.first} != "")'


@dataclass(frozen=True)
class _FunctionCall:
    """A function call that is true or false by itself, such as net.ip_in_range_cidr(...), or a lookup in a data table
    or reference list that is negated (SecOpsBackend._negated_lookup).

    Negated, it is written as (NOT call), in its own parentheses. Google's YARA-L expressions page
    says NOT binds tighter than AND and OR, and a SecOps tenant confirmed the same for UDM search
    (#55), where it applies only to the next comparison. The parentheses make the grouping explicit
    in both formats. not_token is the backend's NOT keyword.

    On a repeated field in YARA-L the call has "any" in front of the field name (see _Field), so it is true when some
    value is in the range, and with NOT, when none is. In a UDM search the call is tested on one value at a time, with
    NOT and with "any" too (#55), so there a negated |cidr condition on a repeated field is written without the call, as
    all field != /pattern/ (#199). excluded has the field and the network for that, and is None everywhere else. See
    _network_pattern for the spellings of an address that the pattern reads.
    """

    call: str
    not_token: str
    excluded: tuple[_Field, IPv4Network | IPv6Network] | None = None

    def text(self, negated: bool) -> str:
        if negated and self.excluded is not None:
            field, network = self.excluded
            pattern = _regex_literal(_network_pattern(network))
            return _Comparison(field, "=", pattern, nocase=isinstance(network, IPv6Network)).text(True)
        return f"({self.not_token} {self.call})" if negated else self.call


@dataclass(frozen=True)
class _AnyMember:
    """A condition on a grouped alias, written as the same condition on each of the alias's member fields.

    UDM search searches every member field of a grouped alias such as hash or user, but a YARA-L rule has no such
    field (#145): on a tenant $event1.hash doesn't compile, and $event1.grouped.hash compiles but finds no events
    (#55, G8 and G9). In a search the members are written only for a condition that says that no member matches or that
    none is set, because != on an alias is tested on one value at a time and "all" isn't accepted with one (#199, see
    SecOpsBackend._member_fields). parts are the member conditions, each written by _field_condition for its member.

    - every is false for a condition that holds when any member matches: positive (p1 OR p2 ...) in its own
      parentheses; negated p1' AND p2' ... without them, as a negated _AnyOf is written. In UDM search,
      hash = "<sha256>" nocase finds the same events as an OR of its sha256 members (#55, U2).
    - every is true for null, an empty string and exists: false, which hold when no member is set: positive
      (p1 AND p2 ...), negated (p1' OR p2' ...), both in their own parentheses. In UDM search hostname = "" finds
      events where every member is empty, and hostname != "" events where some member is set (#55, M2).

    Each part decides for itself whether it gets "all" or "any" (_Field), because the members of one alias differ:
    principal.ip can hold several values and principal.artifact.ip one.

    None of these texts has an OR outside parentheses.
    """

    parts: tuple[_Comparison | _BoolComparison | _AnyOf | _AllOf | _FunctionCall, ...]
    every: bool

    def text(self, negated: bool) -> str:
        texts = [part.text(negated) for part in self.parts]
        joined = (" AND " if self.every != negated else " OR ").join(texts)
        return joined if negated and not self.every else f"({joined})"


# The grouped alias whose values are routed to members by hash algorithm (SecOpsBackend._member_fields), the lengths
# of the hex digests that tell an unprefixed value's algorithm, and the digits a hex digest is made of (ASCII only).
_HASH_ALIAS = "hash"
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


@dataclass(frozen=True)
class _Written:
    """Query text for part of a condition, the operator that joins its outermost parts, and whether it has a bare OR.

    top is "AND" or "OR" when the text is parts joined by that operator without parentheses
    around them, "NOT" for a negated field condition or value list, and "" for a positive
    condition that needs no parentheses. The caller uses it to decide where to add parentheses.

    bare_or is true when the text has an OR outside parentheses, or when the backend can't tell (plain text from
    pySigma's writers, such as a query expression). It is false only where the writer knows the text's structure: a
    single comparison or function call, a condition that writes its own parentheses, a value list, a negated
    condition (whose AND has no OR beside it), and any AND, which puts a part that has a bare OR in parentheses (#16,
    see SecOpsBackend._grouped_in). The YARA-L events: section and the default format's metadata prefix leave out
    the parentheses around a query only when bare_or is false (#102, see SecOpsBackend.finish_query).
    """

    text: str
    top: Literal["AND", "OR", "NOT", ""]
    bare_or: bool


@dataclass(frozen=True)
class _Slot:
    """One event variable of a correlation rule's YARA-L rule ($event<number>), and the rules whose events it is.

    positions are the rules' positions in CorrelationInput.rules. An event that matches any query of any of them
    matches the slot. When absent is true, there must be no such event.
    """

    number: int
    positions: tuple[int, ...]
    absent: bool = False


@dataclass(frozen=True)
class _Group:
    """A group-by field: its entry as the rule writes it, and its UDM field in each slot, in the order of the slots."""

    entry: str
    fields: tuple[str, ...]


@dataclass(frozen=True)
class _RuleNames:
    """What the pipeline calls the fields a correlation rule needs in one of its rules, without the event variable.

    - looked_up maps each group-by field and the condition's field, as named for this rule, to its names: one, or
      several or none when the correlation rule can't be converted.
    - own has the names of the correlation rule's own fields.
    """

    looked_up: dict[str, list[str]]
    own: list[str]


@dataclass(frozen=True)
class _CorrelationPlan:
    """What SecOpsBackend.convert_correlation_rule worked out before pySigma's conversion.

    - counted is the UDM field a value_* type looks at in $event1, and its type; None for event_count.
    - fields are the names the pipeline gives the correlation rule's own fields in each slot, with the slot's number.
      A slot whose event must be absent has none.
    """

    asked: CorrelationInput
    slots: tuple[_Slot, ...]
    groups: tuple[_Group, ...]
    counted: tuple[str, UDMFieldType] | None
    fields: tuple[tuple[int, str], ...]


# Name of the plain Python attribute that marks a correlation rule the pipeline has run on, which renames its
# fields. It is not a custom attribute, because a rule file can set any custom attribute.
_RENAMED_ATTRIBUTE = "_secops_fields_renamed"

_Step = TypeVar("_Step", bound=ProcessingItemBase)
_Pipeline = TypeVar("_Pipeline", bound=ProcessingPipeline | None)
# A function pySigma calls after it writes each query, with the rule, the output format, the index of the condition or
# query, that condition or query, and the text written so far, which is None when the condition gave no query. The text
# it returns is used instead, and None leaves the query out (Backend.convert_rule and _convert_correlation_rule in
# sigma/conversion/base.py, the same in pySigma 2.4.1 and 2.5.0).
_ConversionCallback = Callable[[SigmaRule | SigmaCorrelationRule, str | None, int, Any, Any], Any]

# The value of SecOpsBackend.output_format_processing_pipeline. Everything that uses the class shares these pipelines.
_OUTPUT_FORMAT_PIPELINES = {
    "default": ProcessingPipeline(
        [
            ProcessingItem(DropEmptyTextTransformation(), identifier="default_drop_empty_text"),
            ProcessingItem(StarToExistsTransformation(), identifier="default_star_to_exists"),
        ]
    ),
    "yara_l": yara_l_pipeline(),
}

# This package's own steps in those pipelines, recognized by identity. A step someone adds to one of the pipelines
# later isn't in this tuple.
_OWN_STEPS: tuple[ProcessingItemBase, ...] = tuple(
    step for pipeline in _OUTPUT_FORMAT_PIPELINES.values() for step in (*pipeline.items, *pipeline.postprocessing_items)
)


def _is_own_step(step: ProcessingItemBase) -> bool:
    return any(step is own for own in _OWN_STEPS)


def _own_step_copied(step: _Step) -> _Step:
    """A copy of step, with a copy of its transformation, if it is one of _OWN_STEPS; otherwise step itself.

    The copy keeps what someone changed on the step in place, such as a rule condition added to it. The conditions
    themselves aren't copied.
    """
    if not _is_own_step(step):
        return step
    new = copy.copy(step)
    new.transformation = copy.copy(step.transformation)
    new.transformation.set_processing_item(new)
    return new


def _own_steps_copied(pipeline: _Pipeline) -> _Pipeline:
    """pipeline with each of _OWN_STEPS in it replaced by a copy, or pipeline itself if it holds none of them.

    The result has the same steps in the same order and the same other attributes (vars, finalizers, policy and so
    on). It is meant only as an operand of +, which attaches the steps to the pipeline it makes. Anything that isn't a
    pipeline (None, for one) is returned as it is, for + to handle.
    """
    if not isinstance(pipeline, ProcessingPipeline):
        return pipeline
    if not any(_is_own_step(step) for step in (*pipeline.items, *pipeline.postprocessing_items)):
        return pipeline
    new = copy.copy(pipeline)
    new.items = [_own_step_copied(step) for step in pipeline.items]
    new.postprocessing_items = [_own_step_copied(step) for step in pipeline.postprocessing_items]
    return new


def _take_steps_back(pipeline: ProcessingPipeline) -> None:
    """Attach every step of the pipeline, with its transformation and conditions, to the pipeline again.

    A step reads and writes the state of the pipeline it is attached to. pySigma's + detaches the steps of both
    pipelines and attaches them to the one it makes, so a later combination that reuses a step, such as a conversion by
    another backend object with the same secops_udm_pipeline(), takes it away from this pipeline
    (ProcessingPipeline.__add__, _clear_pipeline and set_pipeline in sigma/processing/pipeline.py, the same in pySigma
    2.4.1 and 2.5.0). The steps are detached first because set_pipeline refuses a step that is attached.
    """
    pipeline._clear_pipeline()
    pipeline.set_pipeline()


def _prepend_metadata_option(value: object) -> bool:
    """The prepend_metadata backend option as True or False, or a TypeError for any other value.

    True, False, 1, 0 and the words "true" and "false" in any letter case are read. sigma-cli passes -O
    prepend_metadata=1 as an int, another word as a string and a repeated option as a list. It catches only TypeError
    when it creates a backend, and shows what stands between the first two "'" of the message as the parameter that is
    not supported (sigma/cli/convert.py in 4.2.0), so the message quotes the option with its value first.
    """
    if isinstance(value, int) and value in (0, 1):  # True and False are ints too
        return bool(value)
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    text = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
    raise TypeError(f"SecOpsBackend() cannot use 'prepend_metadata={text}': the value must be true or false")


class SecOpsBackend(TextQueryBackend):
    """Google SecOps UDM backend.

    This backend converts Sigma rules into UDM queries with these considerations:
    - UDM search does not support IN operator, so we use eq_token with regex, except on enum, numeric and bool fields.
    - On a field whose type in the UDM schema is an enum (a fixed list of names), SecOps rejects a
      regular expression and nocase (#79, #33). The backend matches the rule's value against the
      field's names, with the RE2 engine for wildcards and |re, and writes the names it matches as
      field = "NAME", or (field = "A" OR field = "B") for several. A value list on an enum field
      becomes one such condition per value. A value that matches no name, or a value type other than
      strings, regular expressions, null and exists, is rejected. "" is never written on an enum
      field: the backend treats an unset one as holding its first-listed name, which null, an
      empty string and exists compare with (see _enum_condition).
    - On a numeric field (int32, int64, uint32, uint64, float or double in the UDM schema), SecOps rejects a quoted
      value and a regular expression (#83, confirmed on a tenant in #55). The backend writes every condition there as
      field <operator> <number>, with the number in plain decimal digits and never quoted, never a regex and never
      nocase; a value list becomes one = comparison per value. null, an empty string and exists compare with 0, the
      zero value of a number. A value that isn't a non-negative number the field's type can hold, and every other
      value type, is rejected (see _number_condition).
    - On a bool field, the backend writes field = true or field = false, never quoted, never !=, a regex or nocase
      (#93, confirmed on a tenant in #55). A negated condition is written with the opposite literal. true and the
      strings 'true' and 'false' (ASCII, any case) are those literals; false, null, an empty string and exists:
      false are field = false, the zero value of a bool; exists: true is field = true. Every other value is rejected
      (see _bool_condition).
    - A condition on a field that is a group of fields (principal, network.dns) or holds a time, bytes or a value of
      another type the backend can't write (see _refused_condition) is rejected (#94). A query expression from a
      pipeline is still written.
    - "*" alone, such as '*' or |contains: '', means that the field is set (#187). The output format pipelines turn it
      into exists: true (StarToExistsTransformation) before the backend reads it.
    - Forward slashes delimit regex in UDM, so values written inside a regex escape them.
    - The aim is to write nocase wherever Sigma's meaning is case-insensitive and SecOps allows it, so
      those comparisons don't depend on UDM search's case-sensitivity toggle (case-insensitive by default).
    - Negation is written without NOT in front of a group (_negation_of). A negated AND
      or OR is rewritten by De Morgan's laws (NOT (a AND b) is (NOT a) OR (NOT b), and NOT (a OR
      b) is (NOT a) AND (NOT b)), a double negation cancels, and a negated expansion such as
      |windash becomes an AND of its negated values. Each negated field condition is then
      written with the opposite operator (= and !=, < and >=, > and <=; exists and null swap
      = "" and != "", on an enum field = and != of its first name, and on a numeric field = 0 and != 0), a
      condition on a bool field with the opposite literal (= true and = false), a comparison that also needs
      field != 0 (an _AllOf) by De Morgan's law as the opposite comparisons joined with OR, a negated |cidr value
      as (NOT net.ip_in_range_cidr(...)), or in a UDM search on a field that can hold several values as != with a
      pattern (#199), and a negated value list on a string field as one != regex per value,
      joined with AND (an OR of values written value by value, as on an enum, numeric or bool field, is an AND of
      its negated values instead). A condition with no opposite form can't be written.
    - A negated condition on a field that can hold several values in one event has "all" in front of the field name
      (all target.ip != "A"), so that no value may match (#75, #199). null, an empty string and exists: false have
      "all" without a negation, because they mean that no value is set (see _Field and _is_repeated). In YARA-L the
      other conditions have "any" (any $event1.target.ip = "A"), so that different values can meet a rule's conditions
      (#179), and a |cidr value has "any" inside the call, negated or not. A UDM search tests each condition by itself,
      so there "any" isn't written. A comparison that also needs field != 0 has neither word, because one value must
      meet both parts, and a negated one can't be written on such a field and is refused.
    - A grouped alias such as ip or user is written as its member fields (_AnyMember): in YARA-L always (#145), and in
      a UDM search when the condition says that no member matches or that none is set (#199).
    - A negated data table lookup on a repeated field, which SecOps would test on one value at a time, is left out of
      the query and written as a join that covers the whole YARA-L rule (#195, see _negated_lookup). Where the exclusion
      doesn't hold for the whole rule, and in a UDM search, it is refused.
    - A field reference (|fieldref) is written as a comparison of the two fields, with conditions that keep a field
      that isn't set from counting as equal (#118, see _FieldComparison). Both must be text fields that hold one value,
      they must be two different UDM fields, and |contains, |startswith and |endswith are refused with it (see
      _field_comparison).
    - In a proxy or web server rule, most conditions on a part of the URL are written as a pattern for the whole URL
      (#228, #229). So is a uri or c-uri that follows the host in a rule for Zeek's HTTP log (#129). The secops_udm
      pipeline decides what each looks for (web.py), and _url_condition writes it.
    - With an EDR pipeline, a registry path is written as one pattern for the key and the name of the value, joined with
      strings.concat (#215). registry.py decides what it looks for, and _registry_condition writes it.
    - With the EDR pipeline of a product whose events have paths with the names of devices, one with a drive is written
      as a pattern for the path on any volume, and one on a network share as a pattern for the form they have (#214).
      device_paths.py decides what it looks for, and _device_path_condition writes it.
    - A correlation rule (#97) is converted to a YARA-L rule with a match: section (see convert_correlation_rule):
      every type but value_percentile (a temporal type only for the conditions _temporal_condition in
      correlation.py accepts). The backend doesn't write one as a UDM search, so the default format refuses it.
    - A rule the backend can't express (a keyword, a negated condition with no opposite form, a
      value_percentile correlation rule, and so on) raises SigmaFeatureNotSupportedByBackendError, which is
      collected when collect_errors is on, so sigma-cli's -s option skips the rule. pySigma raises that error for
      its own checks too (a boolean on a text field and so on).
    - The notes inherited from AttackIQ say that UDM search matches only the first condition
      under a NOT and gives inconsistent results for NOT compared with !=. That is why the
      backend writes != rather than NOT wherever it can, and splits a negated value list into
      one condition per value. Neither note has been checked on a SecOps tenant (#55, optional).
    - The backend's own writer doesn't call pySigma's public convert_condition_or, convert_condition_and,
      convert_condition_not and convert_condition_field_eq_val methods, so a subclass that overrides those hooks
      doesn't change how a rule is converted.
    - The one backend option is prepend_metadata (sigma-cli's -O prepend_metadata=false): False leaves the
      metadata.log_type, metadata.product_event_type (the kind of Zeek log) and metadata.event_type conditions out, and
      the one on the name an EDR product gives the event, and True writes them. It wins over the argument of
      secops_udm_pipeline() and over the state an earlier pipeline step set, and does nothing without that pipeline,
      which writes the conditions. Without it, the pipeline decides. Any other keyword argument is a TypeError, so a
      subclass with options of its own must handle them before it calls super().__init__().
    """

    name: ClassVar[str] = "Google SecOps UDM backend"
    identifier: ClassVar[str] = "secops"
    formats: dict[str, str] = {
        "default": "Plain UDM queries",
        "yara_l": "YARA-L 2.0 Detection Rules Output Format",
    }

    udm_schema: ClassVar[dict[str, Any]] = json.loads(
        resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
    )

    # Read whenever a pipeline is built: at each convert(), and in convert_rule() and convert_correlation_rule() when
    # there is no pipeline yet, when the kept one is for another format, and at each call from a conversion callback. A
    # change to this table or to a pipeline in it then also applies to existing backends.
    output_format_processing_pipeline: ClassVar[dict[str, ProcessingPipeline]] = _OUTPUT_FORMAT_PIPELINES

    requires_pipeline: bool = True

    correlation_methods: ClassVar[dict[str, str] | None] = {
        "default": "One YARA-L rule that groups the events over the timespan with a match: section"
    }

    precedence: ClassVar[tuple[type[ConditionItem], type[ConditionItem], type[ConditionItem]]] = (
        ConditionOR,
        ConditionAND,
        ConditionNOT,
    )

    group_expression: ClassVar[str] = "({expr})"

    token_separator: str = " "
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="
    ne_token: ClassVar[str] = "!="

    # A field condition is written by _field_condition as a _Comparison, a _BoolComparison, an _AnyOf, an _AllOf, a
    # _FieldComparison or a _FunctionCall, not through pySigma's expression templates. These two write each value of a
    # negated value list, the second one a |cased value: {regex} is a whole /.../ literal from _regex_literal,
    # delimiters included.
    re_not_expression: ClassVar[str] = "{field} != {regex} nocase"
    case_sensitive_re_not_expression: ClassVar[str] = "{field} != {regex}"
    re_escape_char: ClassVar[str] = "\\"
    re_escape: ClassVar[tuple[str]] = ('"', "/")

    compare_operators: ClassVar[dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = True
    # The second one writes a list of |cased values. {list} is a whole /.../ literal from _regex_literal, delimiters
    # included.
    field_in_list_expression: ClassVar[str] = "{field} {op} {list} nocase"
    case_sensitive_field_in_list_expression: ClassVar[str] = "{field} {op} {list}"
    or_in_operator: ClassVar[str] = "="
    list_separator: ClassVar[str] = "|"

    # Used by convert_condition_field_eq_val_cidr: {value} is the network in Python's notation.
    cidr_expression: ClassVar[str] = 'net.ip_in_range_cidr({field}, "{value}")'

    # The number of the event variable _field_text writes, set by _writing_event while a correlation rule's queries are
    # written, or None in an ordinary conversion.
    _event_number: int | None = None
    # What convert_correlation_rule worked out for the correlation rule being converted, or None.
    _correlation_plan: _CorrelationPlan | None = None
    # Whether convert() is running, and whether a conversion callback is. convert() sets the second one to False while
    # it converts its own rules, also when a callback called it. In a callback of convert(), the first one stays True
    # for a direct call of convert_rule(), which does no harm: _use_pipeline_for looks at _in_callback first and builds
    # a pipeline.
    _in_convert: bool = False
    _in_callback: bool = False

    def __init__(
        self,
        processing_pipeline: ProcessingPipeline | None = None,
        collect_errors: bool = False,
        *,
        prepend_metadata: bool | int | str | None = None,
    ):
        # An option that isn't given stays out of backend_options, so the pipeline decides.
        options: dict[str, Any] = {}
        if prepend_metadata is not None:
            options["prepend_metadata"] = _prepend_metadata_option(prepend_metadata)
        super().__init__(processing_pipeline, collect_errors, **options)

    def init_processing_pipeline(self, output_format: str | None = None) -> None:
        """Combine the backend's, the caller's and the output format's pipeline into the one this conversion uses.

        This repeats pySigma's method (Backend.init_processing_pipeline in sigma/conversion/base.py, the same in
        2.4.1 and 2.5.0), except that each conversion gets its own copies of this package's output format steps.
        pySigma's + detaches the steps of both pipelines and attaches them to the new one, and raises an error when
        another thread's conversion attached a step in between, so backends in different threads can't share a step.
        A step a subclass or a caller supplied isn't copied, so everything that uses it shares it.

        A subclass that overrides this method must call super() (this method), or its backends share this package's
        steps and conversions in different threads can fail.
        """
        output_format = output_format or self.default_format
        self.last_processing_pipeline = (
            _own_steps_copied(self.backend_processing_pipeline)
            + _own_steps_copied(self.processing_pipeline)
            + _own_steps_copied(self.output_format_processing_pipeline[output_format])
        )
        self.last_processing_pipeline.vars.update({f"backend_{key}": v for key, v in self.backend_options.items()})
        self.last_processing_pipeline.vars["backend"] = self.name
        self.last_processing_pipeline.vars["output_format"] = output_format

    def _use_pipeline_for(self, output_format: str | None) -> None:
        """Make sure the pipeline is usable and built for this output format, before a rule is converted (#5).

        pySigma's convert_rule builds a pipeline only when there is none, so without this a call for another format
        would keep the pipeline of the first. A pipeline is built when there is none, when the kept one is for another
        format, and at each call from a conversion callback, because the conversion that called it still needs its own
        (_own_pipeline_kept). An unknown format raises a KeyError.

        Otherwise the pipeline is kept. Its steps may have been taken since the last call, by another backend object
        that shares them or by a failed attempt to build a pipeline, so it takes them back. For the rules of a
        collection convert() has just built the pipeline, also in a callback, so nothing is built or taken back.

        A pipeline assigned by hand to last_processing_pipeline is replaced if its vars["output_format"] isn't this
        format, because that attribute is pySigma's own working state.
        """
        output_format = output_format or self.default_format
        current = getattr(self, "last_processing_pipeline", None)
        if current is None or current.vars.get("output_format") != output_format or self._in_callback:
            self.init_processing_pipeline(output_format)
        elif not self._in_convert:
            _take_steps_back(current)

    def _own_pipeline_kept(self, callback: _ConversionCallback | None) -> _ConversionCallback | None:
        """Wrap a conversion callback so that what it converts can't change the pipeline of this conversion.

        pySigma reads last_processing_pipeline again after the callback, to finish the query. So a conversion this
        backend starts in the callback gets a pipeline of its own (_use_pipeline_for). Afterwards, also when the
        callback raises, this conversion's pipeline is put back and takes its steps back, which that conversion, or one
        by another backend object that shares steps, may have taken.
        """
        if callback is None:
            return None

        def call(
            rule: SigmaRule | SigmaCorrelationRule, output_format: str | None, index: int, cond: Any, result: Any
        ) -> Any:
            pipeline, in_callback = self.last_processing_pipeline, self._in_callback
            self._in_callback = True
            try:
                return callback(rule, output_format, index, cond, result)
            finally:
                self._in_callback = in_callback
                self.last_processing_pipeline = pipeline
                _take_steps_back(pipeline)

        return call

    def convert(
        self,
        rule_collection: SigmaCollection,
        output_format: str | None = None,
        correlation_method: str | None = None,
        callback: _ConversionCallback | None = None,
    ) -> Any:
        """Convert a collection as pySigma does, noting meanwhile that convert() is running (_use_pipeline_for)."""
        before = self._in_convert, self._in_callback
        self._in_convert, self._in_callback = True, False
        try:
            return super().convert(rule_collection, output_format, correlation_method, callback)
        finally:
            self._in_convert, self._in_callback = before

    def convert_rule(
        self,
        rule: SigmaRule,
        output_format: str | None = None,
        callback: _ConversionCallback | None = None,
    ) -> list[Any]:
        """Convert one rule as pySigma does, after preparing the rule and the pipeline.

        The pipeline is the one for this output format, whatever format the backend converted to before
        (_use_pipeline_for), and a conversion the callback starts leaves it as it was (_own_pipeline_kept).

        The query texts finish_query records for the rule's previous conversion are forgotten first, and so is that
        conversion's result, so a correlation rule can tell that a rule it refers to failed this time (#97). For a
        rule that a correlation rule refers to, a copy from before the pipeline is kept (keep_original). A rule whose
        fields value isn't a list or tuple of strings is rejected before the pipeline runs, because pySigma's
        field mapping rebuilds that value by iterating it (a string would become one name per character). That error,
        and a pySigma error raised while the pipeline is built, gets the rule's file if it names none, and is collected
        when collect_errors is on, as pySigma does for its own errors (Backend.convert_rule in sigma/conversion/base.py,
        the same in pySigma 2.4.1 and 2.5.0).
        """
        clear_recorded_queries(rule)
        keep_original(rule)
        rule._conversion_result = None
        try:
            YaraLPostprocessingTransformation.check_fields_before_pipeline(rule)
            self._use_pipeline_for(output_format)
        except SigmaError as error:
            if error.source is None:
                error.source = rule.source
            if self.collect_errors:
                self.errors.append((rule, error))
                return []
            raise
        return super().convert_rule(rule, output_format, self._own_pipeline_kept(callback))

    def convert_correlation_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: str | None = None,
        method: str | None = None,
        callback: _ConversionCallback | None = None,
    ) -> list[Any]:
        """Convert a correlation rule to one YARA-L rule (#97).

        The rules it refers to must have been converted first, by this backend and in the yara_l format; convert() does
        that. The work has two parts:

        - _planned_correlation reads and checks the rule before pySigma's pipeline pass, which renames its group-by,
          alias and condition fields without knowing the log sources of the rules it refers to, and finds the UDM
          name each field has in each of those rules. Its errors get the rule's file, and are collected when
          collect_errors is on, as pySigma does for the errors of its own part (Backend.convert_correlation_rule in
          sigma/conversion/base.py, pySigma 2.5.0).
        - pySigma's method then runs the pipeline on the rule and calls convert_correlation_rule_from_template, which
          builds the rule's sections from the plan. YaraLPostprocessingTransformation puts them in the rule template.

        That pipeline pass leaves the rule without its own field names, so a rule that has been through it is refused.
        The result of an earlier conversion is forgotten first, and the callback is wrapped, as in convert_rule.
        """
        rule._conversion_result = None
        try:
            plan = self._planned_correlation(rule, output_format)
        except SigmaError as error:
            if error.source is None:
                error.source = rule.source
            if self.collect_errors:
                self.errors.append((rule, error))
                return []
            raise
        # The pipeline makes a new list of the steps it applied when it starts on a rule (ProcessingPipeline.apply in
        # sigma/processing/pipeline.py, the same in pySigma 2.4.1 and 2.5.0), so another list means that it started.
        applied_before = self.last_processing_pipeline.applied
        self._correlation_plan = plan
        try:
            return super().convert_correlation_rule(rule, output_format, method, self._own_pipeline_kept(callback))
        finally:
            self._correlation_plan = None
            if self.last_processing_pipeline.applied is not applied_before:
                setattr(rule, _RENAMED_ATTRIBUTE, True)

    def _planned_correlation(self, rule: SigmaCorrelationRule, output_format: str | None) -> _CorrelationPlan:
        """Check a correlation rule and find the UDM names of its fields, or raise a pySigma error.

        A temporal type has a slot for each group of rules its condition needs an event of (TemporalCondition), in the
        order of the rules, then one for the rules that must not match, if any. A group-by field may be another UDM
        field in each slot if the fields can be compared.
        Every other type looks at the events of all its rules together, so the rules share one slot. A group-by field or
        counted field must have one UDM name for all the rules of a slot.

        The pipeline runs once for each rule, for all the names it needs (_names_from_pipeline).
        """
        if (output_format or self.default_format) != "yara_l":
            raise SigmaFeatureNotSupportedByBackendError(
                "The SecOps backend converts correlation rules only to YARA-L rules, not to UDM searches: use the "
                "output format yara_l"
            )
        # The last conversion may have been in another format, or the rules may have been converted by another
        # backend object.
        self._use_pipeline_for(output_format)
        if getattr(rule, _RENAMED_ATTRIBUTE, False):
            raise SigmaTransformationError(
                "The correlation rule has been converted before, which renamed its fields, so it can't be converted "
                "again: load the rule file again for each conversion"
            )
        asked = checked_correlation(rule)
        for base in asked.rules:
            self._check_converted(base)
        positions = tuple(range(len(asked.rules)))
        if asked.temporal is not None:
            slots = tuple(_Slot(number, group) for number, group in enumerate(asked.temporal.required, start=1))
            if asked.temporal.absent:
                slots += (_Slot(len(slots) + 1, asked.temporal.absent, absent=True),)
        else:
            slots = (_Slot(1, positions),)
        self._check_look_up_size(asked)
        names = [self._names_from_pipeline(asked, position) for position in positions]
        groups: dict[tuple[str, ...], _Group] = {}
        for entry in asked.group_by:
            found = [
                (asked.rules[slot.positions[0]].label, *self._group_field(asked, entry, slot, names)) for slot in slots
            ]
            check_comparable(entry, found)
            fields = tuple(field for _, field, _ in found)
            # Two entries that are the same field everywhere (User and TargetUserName, say) group by it once.
            groups.setdefault(fields, _Group(entry, fields))
        counted = self._counted_field(asked, asked.field, slots[0], names) if asked.field is not None else None
        if asked.threshold is not None:
            check_reachable(asked.type, asked.threshold, counted[1] if counted is not None else None)
        own_fields = dict.fromkeys(
            (slot.number, name)
            for slot in slots
            if not slot.absent
            for position in slot.positions
            for name in names[position].own
        )
        return _CorrelationPlan(asked, slots, tuple(groups.values()), counted, tuple(own_fields))

    def _needed_names(self, asked: CorrelationInput, position: int) -> list[str]:
        """The group-by fields and the condition's field, as they are named for one of the rules, each once."""
        needed = dict.fromkeys(self._group_name(asked, entry, position) for entry in asked.group_by)
        if asked.field is not None:
            needed[asked.field] = None
        return list(needed)

    def _check_look_up_size(self, asked: CorrelationInput) -> None:
        """Refuse a correlation rule whose names to look up, added up over all its rules, are longer than
        MAX_LOOK_UP_CHARACTERS. Each name counts with the event variable in front."""

        def length(names: Iterable[str]) -> int:
            return sum(len(EVENT_VARIABLE_PREFIX) + len(name) for name in names)

        own = length(asked.fields)
        total = sum(own + length(self._needed_names(asked, position)) for position in range(len(asked.rules)))
        if total > MAX_LOOK_UP_CHARACTERS:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The names of the fields the correlation rule uses have {total:,} characters in all, counted once for "
                f"every rule it refers to ({len(asked.rules):,}), and the SecOps backend accepts at most "
                f"{MAX_LOOK_UP_CHARACTERS:,}: use fewer or shorter names in group-by, aliases, the condition's field "
                "and fields, or refer to fewer rules"
            )

    def _check_converted(self, base: BaseRule) -> None:
        """Refuse a rule that has no query of its own, or whose queries aren't what the backend writes for it.

        The correlation rule's query is written again from the base rule's condition (_slot_queries), so a base query
        that a conversion callback changed or left out would be lost without a word.
        """
        stored = base.rule._conversion_result
        if stored is None:
            raise SigmaTransformationError(
                f"The rule {base.label!r}, which the correlation rule refers to, couldn't be converted"
            )
        if not stored:
            raise SigmaTransformationError(
                f"The rule {base.label!r}, which the correlation rule refers to, has no query"
            )
        if not has_original(base.rule):
            raise SigmaTransformationError(
                f"The rule {base.label!r} was converted before a correlation rule referred to it: convert the "
                "correlation rule in one collection with the rules it refers to"
            )
        if any(self._exclusion_on(state) is not None for state in base.rule.get_conversion_states()):
            raise SigmaFeatureNotSupportedByBackendError(
                f"The rule {base.label!r}, which the correlation rule refers to, leaves out events with a data table "
                "on a field that can hold several values. That needs a match: section that groups by the event's ID, "
                "and a correlation rule groups by its own fields, so the rule can't be used in a correlation rule"
            )
        if [query for query, _ in self._slot_queries(base.rule, 1)] != stored:
            raise SigmaTransformationError(
                f"The query of the rule {base.label!r}, which the correlation rule refers to, isn't what the SecOps "
                "backend wrote in the yara_l format, so it can't be used in a correlation rule: a conversion callback "
                "must leave it unchanged"
            )

    def _names_from_pipeline(self, asked: CorrelationInput, position: int) -> _RuleNames:
        """The names the pipeline gives the fields the correlation rule needs in one of its rules.

        See field_lookup.py for how they are found: by running the pipeline once, on a copy of the rule from before
        its conversion. A group-by or condition field that is only a part of the URL in that rule is refused here,
        because its UDM name, target.url, no longer says so (#228, #229).
        """
        needed = self._needed_names(asked, position)
        # Each looked-up field is a list of its own, so what it became is known. The rule's own fields are one list.
        lists = [[name] for name in needed]
        if asked.fields:
            lists.append(list(asked.fields))
        base = asked.rules[position]
        mapped = mapped_lists(self.last_processing_pipeline, base.rule, base.label, lists)
        for name in (name for names in mapped for name in names):
            if not name.startswith(EVENT_VARIABLE_PREFIX):
                raise SigmaTransformationError(
                    f"The pipeline gave the field name {name!r} without the event variable {EVENT_VARIABLE_PREFIX!r}, "
                    "so it can't be used in a correlation rule"
                )
        plain = [[strip_event_variable(name) for name in names] for names in mapped]
        own = plain.pop() if asked.fields else []
        for name, found in zip(needed, plain, strict=True):
            if found == [URL] and is_url_part(base.rule, name):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"The correlation rule can't use {name!r} (in the rule {base.label!r}): Google's parsers store the "
                    f"whole URL in {URL}, and {name!r} is only a part of that. To use the whole URL, write {URL}"
                )
        return _RuleNames(dict(zip(needed, plain, strict=True)), own)

    @staticmethod
    def _group_name(asked: CorrelationInput, entry: str, position: int) -> str:
        """The field a group-by entry names in one of the rules: the entry itself, or what the alias says."""
        if entry not in asked.aliases:
            return entry
        name = asked.aliases[entry].get(position)
        if name is None:
            raise SigmaTransformationError(
                f"The alias {entry!r} names no field for the rule {asked.rules[position].label!r}"
            )
        return name

    def _group_field(
        self, asked: CorrelationInput, entry: str, slot: _Slot, names: Sequence[_RuleNames]
    ) -> tuple[str, UDMFieldType]:
        """The UDM field a group-by entry stands for in the slot's rules, the same in all of them, and its type.

        names has the names found in each rule.
        """
        found: dict[str, str] = {}
        types: dict[str, UDMFieldType] = {}
        for position in slot.positions:
            base = asked.rules[position]
            name = self._group_name(asked, entry, position)
            described = f"The group-by field {entry!r}"
            if entry in asked.aliases:
                described = f"The field {name!r} of the alias {entry!r}"
            use = FieldUse(name, f"{described} (in the rule {base.label!r})")
            field, types[field] = grouping_field(use, names[position].looked_up[name], self.udm_schema)
            found.setdefault(field, base.label)
        field = self._same_field(f"The group-by field {entry!r}", asked, slot, found)
        return field, types[field]

    def _counted_field(
        self, asked: CorrelationInput, name: str, slot: _Slot, names: Sequence[_RuleNames]
    ) -> tuple[str, UDMFieldType]:
        """The UDM field the condition's field stands for in the slot's rules, the same in all of them, and its type.

        names has the names found in each rule.
        """
        found: dict[str, str] = {}
        types: dict[str, UDMFieldType] = {}
        for position in slot.positions:
            base = asked.rules[position]
            use = FieldUse(name, f"The condition's field {name!r} (in the rule {base.label!r})")
            field, types[field] = counted_field(use, names[position].looked_up[name], self.udm_schema, asked.type)
            found.setdefault(field, base.label)
        field = self._same_field(f"The condition's field {name!r}", asked, slot, found)
        return field, types[field]

    @staticmethod
    def _same_field(described: str, asked: CorrelationInput, slot: _Slot, found: dict[str, str]) -> str:
        """The only key of found, which maps each UDM field to a rule of the slot it was found in, or raise.

        Only a slot with several rules can have several fields.
        """
        if len(found) > 1:
            listed = " and ".join(f"{field} in {label!r}" for field, label in found.items())
            reason = f"{asked.type} looks at the events of all its rules together, so it needs one field"
            if asked.temporal is not None:
                sharing = "the rules after 'not'" if slot.absent else "rules of which any one is enough"
                reason = (
                    f"{sharing} share one event variable, so they need one field: name the same field for them in "
                    "aliases"
                )
            raise SigmaFeatureNotSupportedByBackendError(
                f"{described} is a different UDM field in different rules ({listed}), and {reason}"
            )
        (field,) = found
        return field

    @contextmanager
    def _writing_event(self, number: int) -> Iterator[None]:
        """Have _field_text write $event<number> for the time of a with block, whatever happens in it."""
        previous = self._event_number
        self._event_number = number
        try:
            yield
        finally:
            self._event_number = previous

    def _slot_queries(self, base: SigmaRule, number: int) -> list[tuple[str, bool]]:
        """Write the queries of a rule that has been converted, one for each of its conditions, for $event<number>.

        Each comes with whether the backend proved that it has no OR outside parentheses. The conditions are written
        again from the condition tree, not from the rule's stored query text, in which a value could look like a
        field name. The base rule's own stored result and recorded query texts stay as they are.
        """
        queries: list[tuple[str, bool]] = []
        states = base.get_conversion_states()
        with self._writing_event(number), separate_record(base):
            for condition, old_state in zip(base.detection.parsed_condition, states, strict=True):
                # finish_query can write the pipeline's state into the text, from a subclass's query template.
                state = ConversionState(processing_state=dict(old_state.processing_state))
                written = self.convert_condition(condition.parsed, state)
                if written is None:
                    continue
                query = self.finish_query(base, written, state)
                queries.append((query, has_no_bare_or(base, query)))
        return queries

    def _slot_lines(self, asked: CorrelationInput, slot: _Slot) -> list[str]:
        """Write the events: lines that make $event<slot.number> an event any of the slot's rules matches.

        One query gets the lines an ordinary rule has (event_lines). Several, from several rules or from one with
        several conditions, are joined with OR on one line, each with its rule's metadata conditions
        (alternatives_line).
        """
        variable = event_variable(slot.number)
        alternatives: list[tuple[list[str], str, bool]] = []
        for position in slot.positions:
            base = asked.rules[position].rule
            metadata: list[str] = []
            # The base rule's own metadata conditions, written under the same condition as for the rule itself: the
            # prepend_metadata value in the state its conversion kept.
            if base.get_conversion_states()[0].processing_state.get("prepend_metadata") is True:
                metadata = PrependMetadataPostprocessingTransformation.metadata_conditions(base, slot.number)
            queries = self._slot_queries(base, slot.number)
            alternatives += [(metadata, query, no_bare_or) for query, no_bare_or in queries]
        if len(alternatives) > 1:
            return [alternatives_line(variable, [(metadata, query) for metadata, query, _ in alternatives])]
        [(metadata, query, no_bare_or)] = alternatives
        return event_lines(variable, metadata, query, no_bare_or)

    def convert_correlation_rule_from_template(
        self, rule: SigmaCorrelationRule, correlation_type: SigmaCorrelationTypeLiteral, method: str
    ) -> list[Any]:
        """Build the sections of a correlation rule from the plan convert_correlation_rule made.

        Every convert_correlation_<type>_rule method of pySigma's TextQueryBackend calls this one (sigma/conversion/
        base.py, pySigma 2.5.0). pySigma's templates aren't used: they paste the stored text of the base queries, which
        always has the variable $event1, and use the field names of the correlation rule's own pipeline pass. The
        text is recorded on the rule, and YaraLPostprocessingTransformation accepts only that text.

        rule.fields is set to the names its fields have in the base rules, for the meta: "fields" line, because the
        pipeline pass has mapped them without a log source. The fields that weren't looked up (MAX_LOOKED_UP_FIELDS)
        follow as the rule names them, without an event variable.
        """
        plan = self._correlation_plan
        if plan is None:
            raise SigmaFeatureNotSupportedByBackendError(
                "A correlation rule can be converted only through convert() or convert_correlation_rule()"
            )
        self.check_correlation_referenced_queries_length(rule)
        looked_up = [f"{event_variable(number)}.{name}" for number, name in plan.fields]
        rule.fields = [*looked_up, *plan.asked.other_fields]
        body = self._correlation_sections(plan, rule.level)
        record_correlation_body(rule, body)
        return [body]

    def _correlation_sections(self, plan: _CorrelationPlan, level: object) -> str:
        """Lay out events:, match:, outcome: and condition: for a correlation rule.

        - events: has each slot's lines, a line that leaves out events without the counted field, if there is one, and a
          line for each group-by field that gives its value to a placeholder. The slots of a temporal type share the
          placeholders, which joins their events. temporal_ordered then has a line for each two neighboring slots that
          puts their events in order, except for a slot whose event must be absent.
        - match: groups by the placeholders over the timespan. When an event must be absent, the window starts or ends
          at the event that must exist (CorrelationInput.temporal says which), so it covers the time in which the other
          event must not happen. SecOps chooses where any other window starts, so one of those could hold the first
          event and not the second although both happened within the timespan.
        - outcome: has the risk score, the counted value, and the fields the base rules and the correlation rule list,
          except the group-by fields, as far as MAX_OUTCOME_VARIABLES allows. A group-by field is in every result. The
          fields of an event that must be absent are left out: "any reference to fields on the event variable yields a
          zero value" (https://docs.cloud.google.com/chronicle/docs/yara-l/condition-syntax).
        - condition: compares the number of events or the counted value, or for a temporal type needs every slot's
          event, or its absence.

        Placeholders and outcome variables are both written $name, so all the names that come from the rule are kept
        apart in one set. Their prefixes, group_ and field_, keep them apart from $risk_score and the names in
        AGGREGATES.
        """
        asked = plan.asked
        taken: set[str] = set()
        placeholders = [placeholder_name(group.entry, taken) for group in plan.groups]
        present = [slot for slot in plan.slots if not slot.absent]
        absent = [slot.number for slot in plan.slots if slot.absent]
        events: list[str] = []
        for index, slot in enumerate(plan.slots):
            events += self._slot_lines(asked, slot)
            if plan.counted is not None:
                field, field_type = plan.counted
                events.append(field_is_set_line(slot.number, field, field_type.kind == "number"))
            events += [
                placeholder_line(name, slot.number, group.fields[index])
                for name, group in zip(placeholders, plan.groups, strict=True)
            ]
        if asked.type is SigmaCorrelationType.TEMPORAL_ORDERED:
            events += [event_order_line(slot.number) for slot in present[:-1]]
        outcome: list[str] = []
        if isinstance(level, SigmaLevel):
            outcome.append(risk_score_line(level, aggregated=True))
        if asked.threshold is None:
            condition = every_event_condition([slot.number for slot in present], absent)
        elif plan.counted is None:
            condition = event_count_condition(1, asked.threshold.op, asked.threshold.count)
        else:
            outcome.append(aggregate_line(asked.type, 1, plan.counted[0]))
            condition = aggregate_condition(asked.type, 1, asked.threshold.op, asked.threshold.count)
        listed = [
            (slot.number, strip_event_variable(name))
            for slot in present
            for position in slot.positions
            for name in YaraLPostprocessingTransformation.checked_fields(asked.rules[position].rule)
        ]
        grouped = [(slot.number, group.fields[index]) for index, slot in enumerate(plan.slots) for group in plan.groups]
        room = MAX_OUTCOME_VARIABLES - len(outcome)
        outcome += outcome_field_lines(
            [*listed, *plan.fields], room, taken, left_out=grouped, several_events=len(plan.slots) > 1
        )
        match = match_line(placeholders, asked.window)
        if asked.temporal is not None and asked.temporal.absent:
            match = match_line(placeholders, asked.window, present[0].number, asked.temporal.absent_before)
        return sections_text(events, [condition], match=[match], outcome=outcome)

    def convert_value_re(self, r: SigmaRegularExpression, state: ConversionState) -> str:
        r"""Write a |re pattern for the /.../ literal without changing what it matches.

        pySigma's version puts a backslash before every backslash, which changes the pattern; this version keeps
        each existing backslash pair and only adds a backslash before a `/` or `"` that isn't already escaped.
        """
        pattern = str(r.regexp)
        # A pattern that ends in a backslash with no partner is kept as it is: _regex_literal rejects it.
        out: list[str] = []
        i = 0
        while i < len(pattern):
            char = pattern[i]
            if char == self.re_escape_char and i + 1 < len(pattern):
                if pattern[i + 1] == "Q":
                    # In RE2, \Q...\E makes everything between literal, and a backslash there isn't an escape
                    # character, so this walk can't tell which / or " still need one.
                    raise SigmaFeatureNotSupportedByBackendError(
                        r"The regular expression escape \Q...\E isn't supported in a SecOps query; "
                        "escape the characters individually instead",
                        source=getattr(r, "source", None),
                    )
                out.append(pattern[i : i + 2])
                i += 2
                continue
            if char in self.re_escape:
                out.append(self.re_escape_char)
            out.append(char)
            i += 1
        escaped = "".join(out)
        if self.re_flag_prefix and r.flags:
            flags = "".join(sorted(SigmaRegularExpression.sigma_to_re_flag[flag] for flag in r.flags))
            return f"(?{flags}){escaped}"
        return escaped

    @staticmethod
    def _check_field_name(field_name: str, source: SigmaRuleLocation | None = None) -> None:
        """Reject a field name that could change the structure of the query.

        The backend writes field names into the query without quoting, so a name with
        spaces, quotes, operators or brackets could add conditions of its own. A map key at the end of the
        name, as in additional.fields["key"], is the one exception, because is_field_name accepts it only when it is
        quoted as quoted_string quotes it (#111). This check runs whatever processing pipeline was used, including none.

        It checks the form of the name only, not the UDM schema. So without the secops_udm pipeline, which does check
        the schema, a name with a key passes here even when its field isn't a map or isn't a UDM field at all.
        """
        variable = _LEADING_VARIABLE.match(field_name)
        if not is_field_name(field_name[variable.end() :] if variable else field_name):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field name {field_name!r} can't be used in a SecOps query: {FIELD_NAME_RULE}",
                source=source,
            )

    def escape_and_quote_field(self, field_name: str) -> str:
        """Check a field name before it is written into the query.

        The value writers (this backend's and pySigma 2.4.1's) pass field names through this
        method for every condition type except CIDR, including both fields of a field reference
        (fieldref). The CIDR conversion writes the field name through _field_text directly, so
        _field_written checks the name itself before dispatching.
        """
        self._check_field_name(field_name)
        return self._field_text(super().escape_and_quote_field(field_name))

    def _field_text(self, field_name: str) -> str:
        """Put the event variable being written into a field name: the only place that decides it in a query.

        In an ordinary conversion this returns the name as it is, in both formats: the yara_l pipeline has already put
        $event1. in front of it. While a correlation rule's queries are written (_writing_event), that prefix is
        replaced by $event<n>., and a name without it raises, because the field would belong to no event. So a name
        must go through here only once.

        Everything that writes a field name into a query calls this: escape_and_quote_field, and
        convert_condition_field_eq_val_cidr for its template. Before that, names keep $event1., which the schema
        lookups and _member_fields expect.
        """
        if self._event_number is None:
            return field_name
        if not field_name.startswith(EVENT_VARIABLE_PREFIX):
            raise SigmaTransformationError(
                f"The field name {field_name!r} has no event variable {EVENT_VARIABLE_PREFIX!r}, so it can't be used "
                "in a correlation rule"
            )
        return event_field(self._event_number, strip_event_variable(field_name))

    def convert_condition_field_eq_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState, negated: bool = False
    ) -> Any:
        """Write one field condition, or, when negated is true, a condition with the opposite meaning.

        The text comes from _field_written; see there.
        """
        written = self._field_written(cond, state, negated)
        return None if written is None else written.text

    def _field_written(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState, negated: bool
    ) -> _Written | None:
        """Write one field condition, or, when negated is true, a condition with the opposite meaning.

        This is the only place a field condition is negated. _field_condition returns the condition as a
        _Comparison, a _BoolComparison, an _AnyOf, an _AllOf, a _FieldComparison or a _FunctionCall without knowing
        about the negation, and this method writes it with the opposite operator (for an _AnyOf, != joined with AND; for
        an _AllOf, the opposite of each comparison joined with OR; for a _FieldComparison, that and a condition for
        each field that isn't set), a _BoolComparison with the opposite literal, or a function call with NOT in front of
        it. On a repeated field those texts also have "all", or in YARA-L "any" (see _Field), and a negated _AllOf is
        refused. None of those texts has an OR outside parentheses.
        A query expression (text a pipeline supplies) is written as it is when positive, and the backend can't tell
        whether it has an OR outside parentheses. A negated one is written only when it is a data table or reference
        list lookup on a field that holds one value (_negated_lookup, #119), or a data table lookup that can be
        written outside the query, which gives None here (#195). Any other text that can't be negated
        this way raises SigmaFeatureNotSupportedByBackendError instead of being written without its negation.

        In YARA-L a grouped alias (such as $event1.hash) is written as an _AnyMember of the same condition on each of
        its member fields (_member_condition, #145), and in a UDM search too when no member may match
        (_no_member_may_match, #199). The condition is first written for the alias itself, so a value
        the backend rejects is rejected with the alias's name, in both output formats.

        An expansion (|windash, |base64offset) stands for an OR of its values. Positive, it is written as that OR,
        built here as a ConditionOR with no parent, so that, as with pySigma 2.4.1's
        convert_condition_field_eq_expansion, it has no parentheses of its own; an AND that contains it adds them
        (#16, see _grouped_in). Negated, it is an AND of its negated values. An expansion of field references
        (|windash|fieldref) is refused: it would change the field's name, and pySigma's field mappings, the one that
        adds the event variable included, don't reach a field reference inside an expansion.
        """
        source = getattr(cond, "source", None)
        if isinstance(cond.value, SigmaExpansion):
            if any(isinstance(value, SigmaFieldReference) for value in cond.value.values):
                raise SigmaFeatureNotSupportedByBackendError(
                    "A field reference (|fieldref) can't be combined with a modifier that makes several values of one, "
                    "such as |windash",
                    source=source,
                )
            values = [ConditionFieldEqualsValueExpression(cond.field, value) for value in cond.value.values]
            if negated:
                return self._joined("AND", [self._field_written(value, state, True) for value in values])
            self._check_field_name(cond.field, source=source)
            return self._or_written(ConditionOR([*values], source), state)
        # pySigma's CIDR conversion (convert_condition_field_eq_val_cidr in pySigma 2.4.1)
        # writes cond.field without calling escape_and_quote_field, so check the field name
        # here, before any value-specific method runs. A condition that pySigma or this backend
        # builds during conversion, such as one value of a windash expansion, has no "source" attribute.
        self._check_field_name(cond.field, source=source)
        condition = self._field_condition(cond, state)
        members = self._member_fields(cond.field, cond.value, self._no_member_may_match(cond.value, negated))
        if members is not None:
            condition = self._member_condition(cond, state, members)
        if isinstance(
            condition, (_Comparison, _BoolComparison, _AnyOf, _AllOf, _FieldComparison, _FunctionCall, _AnyMember)
        ):
            if negated:
                self._check_negatable(cond, condition)
            return _Written(condition.text(negated), "NOT" if negated else "", False)
        if negated:
            if isinstance(cond.value, SigmaQueryExpression):
                lookup = self._negated_lookup(cond, state, condition, members)
                return None if lookup is None else _Written(lookup, "NOT", False)
            # No value type that pySigma 2.4.1 has gets here with this backend's settings. Raising keeps a negation
            # from being silently left out of the query.
            raise SigmaFeatureNotSupportedByBackendError(
                f"A negated {type(cond.value).__name__} condition isn't supported by the SecOps backend"
            )
        # The members' query expressions are each in parentheses and joined with OR inside another pair, so that
        # text has no OR outside parentheses; a query expression on any other field is text the backend can't read.
        return _Written(condition, "", members is None)

    def _negated_lookup(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: ConversionState,
        text: str,
        members: tuple[str, ...] | None,
    ) -> str | None:
        """Write a data table or reference list lookup under "not" (#119, #195), or refuse it.

        cond.value is a query expression, text is what the positive condition would be, and members are the member
        fields a grouped alias is written as in a YARA-L rule (None for any other field, and in the default format).

        It is accepted only when the expression is a whole lookup the backend knows (_LOOKUP_EXPRESSION and
        _LOOKUP_NAME). SecOps tests a lookup on one value of a repeated field at a time, in a rule and in UDM search,
        so with NOT an event would still match when only some of its values are in the list (#55, D4 and D5).

        - On a field that holds one value the lookup is written with NOT. So is one on a grouped alias whose members
          all hold one value: with the alias itself in the default format, where UDM search leaves out an event when
          any member is in the list (D12), and in YARA-L as the negated lookup on each member, joined with AND.
        - On a repeated field in YARA-L, the condition is left out of the query, which None says, and a TableExclusion
          is recorded on state. The rule then gets a join with the data table, which covers the whole rule
          (yara_l_sections.py). convert_condition decided before anything was written which conditions that is right
          for (_joinable).
        - Anything else on such a field is refused, with the reason. In a UDM search that is every such lookup.

        The errors name the field without the yara_l prefix. Both output formats give the same message, except that a
        UDM search says so when only the format is the reason.
        """
        value = cast(SigmaQueryExpression, cond.value)
        source = getattr(cond, "source", None)
        field = strip_event_variable(cond.field)
        lookup, name = _LOOKUP_EXPRESSION.fullmatch(value.expr), _LOOKUP_NAME.fullmatch(value.id)
        if lookup is None or name is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"A negated query expression on the field {field!r} isn't supported by the SecOps backend. Under "
                '"not" it writes only a data table or reference list lookup, with exactly the text "{field} in %{id}", '
                '"{field} in regex %{id}" (either can end in " nocase") or "{field} in cidr %{id}", and a list name of '
                'ASCII letters, digits and "_", with at most one "." before a column name',
                source=source,
            )
        alias = self._grouped_alias(cond.field)
        names = [field] if alias is None else self.udm_schema["GroupedFields"][alias]
        if alias is None and value_type(field, self.udm_schema) is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"A negated lookup can't be written on the field {field!r}, which the UDM schema doesn't have, so the "
                "backend can't tell whether it can hold several values",
                source=source,
            )
        repeated = next((member for member in names if is_repeated(member, self.udm_schema)), None)
        if repeated is not None:
            reason = self._no_join_reason(cond, state, alias, repeated, lookup, name)
            if reason is None:
                kind = "regex" if lookup["regex"] else "cidr" if lookup["cidr"] else "text"
                exclusion = TableExclusion(field, kind, name["table"], name["column"], lookup["nocase"] is not None)
                setattr(state, self._EXCLUSION_ATTRIBUTE, exclusion)
                return None
            subject = (
                f"the field {field!r}, which can hold several values"
                if alias is None
                else f"the grouped field {alias!r}, because its member {repeated!r} can hold several values"
            )
            raise SigmaFeatureNotSupportedByBackendError(
                f"A negated lookup can't be written on {subject}: SecOps tests one value at a time, so an event would "
                f"still match when only some of its values are in the list. {reason}",
                source=source,
            )
        if members is None:
            return _FunctionCall(text, self.not_token).text(True)
        parts = tuple(
            _FunctionCall(cast(str, self._field_condition(self._member_cond(cond, member), state)), self.not_token)
            for member in members
        )
        return _AnyMember(parts, False).text(True)

    def _no_join_reason(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: ConversionState,
        alias: str | None,
        repeated: str,
        lookup: re.Match[str],
        name: re.Match[str],
    ) -> str | None:
        """Why a negated lookup on a repeated field can't be written as a join with a data table, or None if it can.

        alias is the grouped alias the condition is on, if any, and repeated the repeated field, or the first such
        member of the alias. lookup and name are the matches of the expression and of the list's name.
        """
        if alias is not None:
            return f"Name one member field in the rule instead, such as {repeated!r}"
        if value_kind(repeated, self.udm_schema) != "string":
            return "Only on a field that holds text can the backend leave out such an event"
        if name["column"] is None:
            return (
                f"Only with a data table can the backend leave out such an event, and {name[0]!r} names no column, as "
                "in table.column, so it is a reference list"
            )
        if lookup["regex"] and lookup["nocase"]:
            return (
                "The backend can leave out such an event by joining the data table, but there SecOps doesn't accept "
                '"nocase" with a regular expression: remove it from the expression in the pipeline, and start the '
                "patterns in the data table with (?i) to ignore letter case"
            )
        joinable: tuple[object, ...] = getattr(state, self._JOINABLE_ATTRIBUTE, ())
        if not any(cond is other for other in joinable):
            return (
                "The backend can leave out such an event only for the whole rule, as in 'selection and not filter', "
                "and here the exclusion is only one of several ways to match, as in 'selection or not filter'"
            )
        if len(joinable) > 1:
            return "The backend can leave out such events with only one lookup in a rule, and this rule has several"
        if self._in_search(cond.field):
            return (
                "No UDM search is known that leaves out such an event, but a YARA-L rule can: use the output format "
                "yara_l"
            )
        return None

    @staticmethod
    def _check_negatable(
        cond: ConditionFieldEqualsValueExpression,
        condition: _Comparison | _BoolComparison | _AnyOf | _AllOf | _FieldComparison | _FunctionCall | _AnyMember,
    ) -> None:
        """Refuse a negated condition that SecOps can't express on a repeated field: an _AllOf (see there).

        The error names the field as the rule's condition does, so a grouped alias and not its member.
        """
        parts = condition.parts if isinstance(condition, _AnyMember) else (condition,)
        if any(isinstance(part, _AllOf) and part.field.repeated for part in parts):
            comparison = cast(SigmaCompareExpression, cond.value)
            raise SigmaFeatureNotSupportedByBackendError(
                f"The comparison |{comparison.op.name.lower()}: {comparison.number} can't be negated on the "
                f"field {strip_event_variable(cond.field)!r}, which can hold several values: its range includes 0, the "
                "value SecOps reads for a field that isn't set, and a SecOps query can't say that every value is "
                "either outside the range or 0",
                source=getattr(cond, "source", None),
            )

    def _is_repeated(self, field: str) -> bool:
        """Whether a condition on this field name needs "all" or "any" to be about its whole list (see _Field).

        True for a UDM field that can hold several values in one event (is_repeated in field_types.py), in both output
        formats; in YARA-L the name has the event variable $event1. in front. A grouped alias gives False: each of its
        members is asked about by itself. In a correlation rule the name still has $event1. here; _field_text replaces
        it afterwards.
        """
        return is_repeated(strip_event_variable(field), self.udm_schema)

    def _field_of(self, field: str) -> _Field:
        """The checked text of a field name for a condition, with what _Field needs to choose "all" or "any"."""
        return _Field(self.escape_and_quote_field(field), self._is_repeated(field), self._in_search(field))

    @staticmethod
    def _in_search(field: str) -> bool:
        """Whether the name is written in a UDM search: in a YARA-L rule the yara_l pipeline put $event1. in front."""
        return not field.startswith(EVENT_VARIABLE_PREFIX)

    def _grouped_alias(self, field: str) -> str | None:
        """The grouped alias a field name stands for, without the event variable, or None for any other field.

        An alias is a key of the schema's GroupedFields, such as hostname. In YARA-L it has the event variable in front
        ($event1.hostname).
        """
        name = field.partition(".")[2] if field.startswith("$") else field
        return name if name in self.udm_schema["GroupedFields"] else None

    def _member_fields(
        self, field: str, value: Any = None, no_member_may_match: bool = False
    ) -> tuple[str, ...] | None:
        """The member fields that a condition on a grouped alias is written with, or None to write the name as it is.

        They are the alias's list in the schema's GroupedFields, in its order, each with the event variable that the
        name has in front. This is the only place that decides whether an alias is written as its members:

        - in a YARA-L rule ($event1.hash, which the yara_l pipeline writes), always: a rule has no field for an alias
          (#145);
        - in a UDM search, only when no_member_may_match is true (see _no_member_may_match). There alias != "A" also
          finds an event in which one member is A and another isn't, and SecOps doesn't accept "all" with an alias
          (#55, #199). For any other condition the search has the alias, which UDM search accepts (#55, U1).

        A name that isn't an alias gives None.

        For the alias hash, a value whose algorithm _hash_value_algorithm finds goes only to the members for that
        algorithm: those whose name ends in .md5, .sha1 or .sha256. This assumes a digest of one algorithm is never
        kept in another algorithm's field. Any other value, or no value, goes to every member, as does a value whose
        algorithm no member has.
        """
        name = self._grouped_alias(field)
        in_rule = field.startswith("$")
        if name is None or not (in_rule or no_member_may_match):
            return None
        variable = field.partition(".")[0] + "." if in_rule else ""
        members = self.udm_schema["GroupedFields"][name]
        if name == _HASH_ALIAS and value is not None:
            algorithm = self._hash_value_algorithm(value)
            routed = [member for member in members if member.rsplit(".", 1)[-1] == algorithm]
            members = routed or members
        return tuple(variable + member for member in members)

    @classmethod
    def _no_member_may_match(cls, value: Any, negated: bool) -> bool:
        """Whether a condition on a grouped alias says something about every member: that none matches, or none is set.

        That is a negated condition, or null, an empty string and exists: false without a negation. Negated, those
        three say that some member is set, which alias != "" already means in a UDM search (#55, M2). A query expression
        is the pipeline's text, and _negated_lookup decides how a negated one is written.
        """
        return not isinstance(value, SigmaQueryExpression) and negated != cls._means_not_set(value)

    @staticmethod
    def _means_not_set(value: Any) -> bool:
        """Whether a value asks that the field isn't set: null, an empty string or exists: false."""
        return (
            isinstance(value, SigmaNull)
            or (isinstance(value, SigmaString) and not value.s)
            or (isinstance(value, SigmaExists) and not value)
        )

    @staticmethod
    def _hash_value_algorithm(value: Any) -> str | None:
        """The algorithm of a value on the alias hash: md5, sha1, sha256, or None when it can't be told.

        It is the algorithm the pipeline's hash step recorded from an MD5=, SHA1= or SHA256= prefix (or ALGO|), and
        otherwise, for a string without wildcards made only of hexadecimal digits, the algorithm whose digest has
        its length: 32 for MD5, 40 for SHA1 and 64 for SHA256 (#110). A |re pattern, a value with wildcards and any
        other length give None. A value the hash step didn't see, or that a later step rebuilt, has no recorded
        algorithm and falls back to its length or to every member, which can only widen the search.
        """
        recorded = hash_algorithm(value)
        if recorded is not None:
            return recorded
        if not isinstance(value, SigmaString) or not all(isinstance(part, str) for part in value.s):
            return None
        text = "".join(cast(list[str], value.s))
        if not all(char in _HEX_DIGITS for char in text):
            return None
        return _HASH_LENGTHS.get(len(text))

    @staticmethod
    def _member_cond(cond: ConditionFieldEqualsValueExpression, member: str) -> ConditionFieldEqualsValueExpression:
        """A copy of cond on the member field, with cond's value and source location."""
        member_cond = ConditionFieldEqualsValueExpression(member, cond.value)
        member_cond.source = getattr(cond, "source", None)
        return member_cond

    def _member_condition(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: ConversionState,
        members: tuple[str, ...],
    ) -> _AnyMember | str:
        """Write a condition on a grouped alias as the same condition on each member (see _AnyMember).

        A query expression is text the backend can't take apart: each member's text is put in parentheses and they
        are joined with OR, ((t1) OR (t2)); _negated_lookup writes the negated form. Every other value gives an
        _AnyMember whose parts come from _field_condition for each member (which writes every other value type itself,
        or raises), so a member whose type has a writer in _TYPED_WRITERS gets that writer. null, an empty string and
        exists: false hold when no member is set, and the others when any member matches (#55, M2).
        """
        parts = [self._field_condition(self._member_cond(cond, member), state) for member in members]
        if isinstance(cond.value, SigmaQueryExpression):
            return "(" + " OR ".join(f"({part})" for part in parts) + ")"
        return _AnyMember(tuple(cast(Any, parts)), self._means_not_set(cond.value))

    def _field_condition(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> _Comparison | _BoolComparison | _AnyOf | _AllOf | _FieldComparison | _FunctionCall | Any:
        """Write a field condition for each value type pySigma 2.4.1 has (see its convert_condition_field_eq_val).

        Timestamp parts are unsupported. For other values except query expressions, a field whose kind of value
        (see value_type in field_types.py) has a writer in _TYPED_WRITERS goes to that writer first: an enum field to
        _enum_condition, a numeric field to _number_condition and a bool field to _bool_condition; a group of fields,
        a timestamp, bytes or a field of another such type goes to _refused_condition, which raises. A number or a
        comparison on a string field (or a grouped field whose members are all strings) goes to
        _number_on_string_field. For other fields: strings, numbers, regular expressions, comparisons, null and
        exists become a _Comparison (so do a UrlPattern, a RegistryPath and a DevicePath, patterns that the pipeline
        made), CIDR values a _FunctionCall, and field references a _FieldComparison (_field_comparison). The other types
        keep pySigma's writers, which return plain text or raise: a boolean raises
        SigmaFeatureNotSupportedByBackendError (pySigma raises it since 2.4.1), because the backend defines no template
        for it, and a query expression returns its text. An expansion never gets here: _field_written writes it as an OR
        of its values, each of which comes back here.
        """
        value = cond.value
        # A timestamp part is a SigmaNumber, including inside a comparison such as |hour|gt. Writing just its
        # number would compare the whole field and silently discard the modifier (#64).
        operand = value.number if isinstance(value, SigmaCompareExpression) else value
        if isinstance(operand, SigmaTimestampPart):
            raise SigmaFeatureNotSupportedByBackendError(
                f"The SecOps backend doesn't support the timestamp modifier |{operand.timestamp_part.name.lower()}",
                source=getattr(cond, "source", None),
            )
        typed = self._typed_field_type(cond.field)
        if typed is not None and not isinstance(value, SigmaQueryExpression):
            # A query expression is text the operator's pipeline supplies.
            return self._TYPED_WRITERS[typed.kind](self, cond, typed)
        if isinstance(value, SigmaCasedString):
            return self._convert_field_eq_str(cond, case_sensitive=True)
        if isinstance(value, SigmaString):
            return self._convert_field_eq_str(cond, case_sensitive=False)
        field = self._field_of(cond.field)
        if isinstance(value, UrlPattern):
            return self._url_condition(field, value, getattr(cond, "source", None))
        if isinstance(value, RegistryPath):
            return self._registry_condition(cond, value, state)
        if isinstance(value, DevicePath):
            return self._device_path_condition(field, value, getattr(cond, "source", None))
        if isinstance(value, (SigmaNumber, SigmaCompareExpression)) and (
            value_kind(strip_event_variable(cond.field), self.udm_schema) == "string"
        ):
            return self._number_on_string_field(cond, field)
        if isinstance(value, SigmaNumber):
            # A number on a field with no typed writer that isn't a string field: a field the schema doesn't have (or
            # a grouped name whose members differ in type, which the bundled schema has none of).
            return _Comparison(field, "=", str(value))
        if isinstance(value, SigmaRegularExpression):
            # _regex_literal adds the / delimiters and rejects the patterns it can't write: see its docstring.
            # A regular expression is case-sensitive unless the rule gave the i flag (|re|i), so nocase follows
            # that flag (#76). convert_value_re also writes the flag inline as (?i).
            return _Comparison(
                field,
                "=",
                _regex_literal(self.convert_value_re(value, state), getattr(cond, "source", None)),
                SigmaRegularExpressionFlag.IGNORECASE in value.flags,
            )
        if isinstance(value, SigmaCIDRExpression):
            call = self.convert_condition_field_eq_val_cidr(cond, state)
            by_pattern = field.repeated and field.in_search
            return _FunctionCall(call, self.not_token, (field, value.network) if by_pattern else None)
        if isinstance(value, SigmaCompareExpression):
            return _Comparison(field, self.compare_operators[value.op], str(value.number))
        if isinstance(value, SigmaNull):
            return _Comparison(field, "=", '""', is_set=True)
        if isinstance(value, SigmaExists):
            return _Comparison(field, "!=" if value else "=", '""', is_set=True)
        if isinstance(value, SigmaBool):
            return self.convert_condition_field_eq_val_bool(cond, state)
        if isinstance(value, SigmaFieldReference):
            return self._field_comparison(cond, value)
        if isinstance(value, SigmaQueryExpression):
            return self.convert_condition_field_eq_query_expr(cond, state)
        # Only a value type that pySigma 2.4.1 doesn't have gets here (an expansion is written by _field_written).
        # Raising keeps the condition from being silently left out of the query.
        raise SigmaFeatureNotSupportedByBackendError(
            f"A {type(value).__name__} value isn't supported by the SecOps backend (field {cond.field!r})"
        )

    @staticmethod
    def _url_condition(field: _Field, value: UrlPattern, source: SigmaRuleLocation | None) -> _Comparison:
        """Write a condition on the URL that isn't searched for as it is written, in a proxy or web server rule (#228,
        #229) or a rule for Zeek's HTTP log (#129).

        web.py decides what it looks for. Only the values in it are a rule's text, and they are written by _regex_body,
        like any other value with wildcards.
        """
        texts: list[str] = []
        for text in value.values:
            pattern, leading, trailing = _regex_body(text, value.any_text, value.any_character)
            texts.append((value.any_text if leading else "") + pattern + (value.any_text if trailing else ""))
        joined = f"({'|'.join(texts)})" if len(texts) > 1 else "".join(texts)
        literal = _regex_literal(value.before + joined + value.after, source)
        return _Comparison(field, "!=" if value.absent else "=", literal, value.nocase)

    @staticmethod
    def _device_path_condition(field: _Field, value: DevicePath, source: SigmaRuleLocation | None) -> _Comparison:
        """Write a condition on a file path with a drive letter or of a network share, for a product whose events have
        the names of devices instead (#214).

        device_paths.py decides what to look for. Only what the rule has after the drive, or after the first backslash
        of a network path, is a rule's text, and it is written by _regex_body, like any other value with wildcards.
        """
        alternatives: list[str] = []
        for start, values in value.devices:
            rests: list[str] = []
            for rest in values:
                pattern, _, trailing = _regex_body(rest)
                rests.append(_anchored(pattern, True, trailing))
            alternatives.append(start.text + (f"({'|'.join(rests)})" if len(rests) > 1 else "".join(rests)))
        return _Comparison(field, "=", _regex_literal("|".join(alternatives), source), value.nocase)

    def _registry_condition(
        self, cond: ConditionFieldEqualsValueExpression, value: RegistryPath, state: ConversionState
    ) -> _Comparison:
        """Write a condition on a registry path that a product stores in two fields, the key and the name of the value.

        This is the only place that writes strings.concat. It joins the two with a backslash between them, as Sigma
        rules write a path. registry.py decides what to look for. Only the values in it are a rule's text, and they are
        written by _regex_body or convert_value_re, like any other value.
        """
        source = getattr(cond, "source", None)
        prefix = "" if self._in_search(cond.field) else EVENT_VARIABLE_PREFIX
        key, name = (self.escape_and_quote_field(field) for field in (cond.field, prefix + value.name_field))
        # Neither field can hold several values, and SecOps accepts "any" and "all" only in front of a field.
        separator = quoted_string("\\")
        joined = _Field(f"strings.concat({key}, {separator}, {name})", False, self._in_search(cond.field))
        if isinstance(value.pattern, SigmaRegularExpression):
            pattern = self.convert_value_re(value.pattern, state)
            nocase = SigmaRegularExpressionFlag.IGNORECASE in value.pattern.flags
        else:
            pattern = "|".join("".join(map(self._registry_text, row)) for row in value.pattern)
            nocase = value.nocase
        return _Comparison(joined, "=", _regex_literal(pattern, source), nocase)

    @staticmethod
    def _registry_text(piece: FixedPattern | SigmaString) -> str:
        """The pattern for one piece of a RegistryPath. A "*" at an end of a piece is one inside the rule's value."""
        if isinstance(piece, FixedPattern):
            return piece.text
        pattern, leading, trailing = _regex_body(piece)
        return (".*" if leading else "") + pattern + (".*" if trailing else "")

    def _field_comparison(
        self, cond: ConditionFieldEqualsValueExpression, reference: SigmaFieldReference
    ) -> _FieldComparison:
        """Write a comparison of two fields of one event (|fieldref, #118), or refuse it.

        A field that is an enum, holds a number or a bool, or is of a kind _refused_condition rejects never gets here as
        the condition's own field: its writer in _TYPED_WRITERS has rejected the field reference. A field that is only a
        part of the URL in a proxy or web server rule never gets here on either side: the pipeline has refused it
        (web.py). Otherwise both fields go through the same checks, the condition's own field first, and each must be a
        UDM field that holds text and stands for one value:

        - nocase needs text, and how SecOps compares other kinds of fields with each other isn't known;
        - a grouped alias such as user stands for several fields. This is asked about the alias before
          _field_written turns to its members, so both output formats give the same error;
        - how SecOps compares a field that can hold several values with another field isn't known.

        After that, two names for one UDM field are refused. Two Sigma fields can map to the same UDM field, such as
        ParentImage and ParentProcessImage in a process_creation rule, and a comparison of a field with itself holds
        for every event where the field is set. A rule that names one field twice (User|fieldref: User) is refused too,
        because only the UDM names are known here.

        |contains, |startswith and |endswith are refused, because the backend only compares whether two fields are
        equal. The errors name a field without the yara_l prefix, so both output formats give the same message, except
        the one for a name that isn't safe to write (_check_field_name).
        """
        source = getattr(cond, "source", None)
        self._check_field_name(reference.field, source=source)
        if reference.starts_with or reference.ends_with:
            raise SigmaFeatureNotSupportedByBackendError(
                "A field reference (|fieldref) can't be combined with |contains, |startswith or |endswith: the SecOps "
                "backend only compares whether two fields are equal",
                source=source,
            )
        for name in (cond.field, reference.field):
            field = strip_event_variable(name)
            if value_kind(field, self.udm_schema) is None:
                reason = "it isn't a UDM field"
            elif self._grouped_alias(name) is not None:
                reason = "it is a grouped field, which stands for several UDM fields"
            elif value_kind(field, self.udm_schema) != "string":
                reason = "it isn't a text field"
            elif is_repeated(field, self.udm_schema):
                reason = "it can hold several values in one event"
            else:
                continue
            raise SigmaFeatureNotSupportedByBackendError(
                f"The field {field!r} can't be compared with another field (|fieldref): {reason}", source=source
            )
        field = strip_event_variable(cond.field)
        if field == strip_event_variable(reference.field):
            raise SigmaFeatureNotSupportedByBackendError(
                f"The fields can't be compared (|fieldref): both are {field!r} in UDM", source=source
            )
        return _FieldComparison(
            self.escape_and_quote_field(cond.field),
            self.escape_and_quote_field(reference.field),
            nocase=not reference.cased,
        )

    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Any:
        """Write a field reference (|fieldref) as a rule's conversion does (_field_written).

        pySigma's version writes field_equals_field_expression, which this backend doesn't set, so it would say that
        field references aren't supported. The backend's own writer doesn't call this method.
        """
        return self.convert_condition_field_eq_val(cond, state)

    def _number_on_string_field(self, cond: ConditionFieldEqualsValueExpression, field: _Field) -> _Comparison:
        """Write a number, or a |lt, |lte, |gt or |gte comparison, on a string field (#84).

        A string field holds text, so SecOps has no number to compare a bare 4663 with. A number is written as the
        quoted string of its digits with nocase, exactly as the same digits quoted in the rule are written
        (EventID: 4663 and EventID: '4663' give the same query), through _string_literal so escaping is shared. A
        comparison has no meaning on text and is rejected.

        This is a branch of _field_condition, not an entry in _TYPED_WRITERS: a "string" entry would make
        decide_convert_condition_as_in_expression write every string list value by value, which makes a rule
        longer (against MAX_RULE_CHARACTERS) than the one regular expression a list is written as. Here only a single
        number is handled; a list of numbers keeps the list writers. A grouped field whose members are all strings
        (value_kind says "string") takes this branch too. Negation stays in _field_written, which writes the
        opposite operator.

        The number's text comes from _string_field_number_text, which rejects a number whose digits aren't the
        rule's. decide_convert_condition_as_in_expression makes the same check on each number of an OR of strings and
        numbers (#162).
        """
        value = cond.value
        source = getattr(cond, "source", None)
        described_field = strip_event_variable(cond.field)
        if isinstance(value, SigmaCompareExpression):
            raise SigmaFeatureNotSupportedByBackendError(
                f"A comparison (|{value.op.name.lower()}) can't be used on the string field {described_field!r}: "
                "SecOps compares a string field only as text, not by size",
                source=source,
            )
        text = self._string_field_number_text(cast(SigmaNumber, value), cond.field, source)
        return _Comparison(field, "=", _string_literal(SigmaString(text), source), True)

    @staticmethod
    def _string_field_number_text(number: SigmaNumber, field: str, source: SigmaRuleLocation | None) -> str:
        """The digits of a number on a string field, for a single number and for each number of a value list.

        The digits are the number's digits as pySigma read it, which match the rule's text for a plain decimal number.
        Where they can't, the number is rejected with a message that says to quote it: a whole number that pySigma
        read as an inexact float (9007199254740993, read as 9007199254740992.0; see _sigma_number_text), and a float
        that Python writes in exponent form (1e-07). Other spellings are changed before the backend sees them, and the
        backend can't tell: pySigma reads 10.0 as the whole number 10, and the YAML loader reads 0443 as 291, 0x10 as
        16, 1_000 as 1000 and 1.0e+30 as all its digits. Quote such values. The error names the field without the
        yara_l prefix, so both output formats give the same message.
        """
        described_field = strip_event_variable(field)
        text = str(number)
        if isinstance(number.number, float) and number.number.is_integer():
            raise SigmaFeatureNotSupportedByBackendError(
                f"Value {text!r} can't be used on the string field {described_field!r}: the number is too large for "
                "pySigma to hold as a whole number, so it was read as an inexact floating-point number; quote it in "
                "the rule so its exact digits are used",
                source=source,
            )
        if isinstance(number.number, float) and "e" in text:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Value {text!r} can't be used on the string field {described_field!r}: pySigma read the number as a "
                "floating-point number that Python writes in exponent form; quote it in the rule, in decimal digits, "
                "so its exact digits are used",
                source=source,
            )
        return text

    def _typed_field_type(self, field: str) -> UDMFieldType | None:
        """The type of the values the field holds, when _TYPED_WRITERS has a writer for its kind, else None.

        The yara_l pipeline's "$event1." prefix isn't part of the UDM field name, so it is removed first. A grouped
        name (such as process_id) takes its members' shared type (see value_type in field_types.py); in the bundled
        schema those are all strings, which keep the general writers. A field the schema doesn't have (for example,
        one converted without the SecOps pipeline) has no typed writer.
        """
        field_type = value_type(strip_event_variable(field), self.udm_schema)
        return field_type if field_type is not None and field_type.kind in self._TYPED_WRITERS else None

    def decide_convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> bool:
        """Decide whether to write an OR or AND of one field's values as one value list.

        pySigma's version is asked first. With this backend's settings it allows one list only for an OR, never an AND
        such as |all gives (convert_and_as_in is false), whose parts are all conditions on one and the same field with a
        string or a number as the value. Since 2.6.0 it also refuses a timestamp part, which is a number. Wildcards are
        allowed (in_expressions_allow_wildcards). So a list with null, a |re pattern, a |cidr value, an expansion or any
        other type of value, such as a UrlPattern (web.py), a RegistryPath (registry.py) or a DevicePath
        (device_paths.py), is written as its separate conditions, each through _field_written. So is a list with "*"
        alone, which is exists: true by then (StarToExistsTransformation, #187).
        On top of that, the same happens in these cases:

        - a value is a timestamp part, which _field_condition rejects;
        - some values are |cased and some aren't (a number counts as not cased), as when one condition ORs a |cased
          value with another value of the same field. One regular expression is case-sensitive or not as a whole, so
          each value is written with its own case rule instead (#29). A list whose values are all |cased stays a list,
          written without nocase;
        - the field's kind has a writer in _TYPED_WRITERS. On an enum, numeric or bool field, that is because the list
          writers write a regular expression, which SecOps rejects on an enum field (#79), on a numeric field (#83) and
          on a bool field (#93). On a group of fields, a timestamp, bytes and the other such types, the writer raises
          (_refused_condition, #94);
        - on a grouped alias, in both formats, a value is the empty string. On an alias it means that no member is
          set (#55, M2), which "^$" in a regular expression doesn't say, so it is written as it is alone (#161);
        - on a repeated field (_is_repeated), a value is the empty string. There too it means that no value is
          set, while "^$" matches when any one value is empty (#75);
        - on a grouped alias, which _list_written writes member by member in YARA-L and when negated: a member has a
          kind in _TYPED_WRITERS, for the same reason as above. In the bundled schema none has.

        In every case the whole list is written value by value, not only the value that caused it. Otherwise it is one
        list (one per member on an alias that is written as its members), which keeps a rule with a long list of hashes
        short, against the length SecOps accepts (MAX_RULE_CHARACTERS).

        On a string field, or a grouped alias whose members are all strings, each number of a list that pySigma's
        version allows gets the checks a single number gets (_string_field_number_text), before any of the list is
        written, whichever way that will be (#162). So in an OR of strings and numbers, a number that is rejected
        alone raises the same error. In any other list (an |all list, or one with another type of value), a number is
        checked when it is written, so an earlier value that can't be written raises its own error first.

        This method is the only way to the list writers: this backend's _written and _negation_of call them only when
        it returns True.
        """
        if not super().decide_convert_condition_as_in_expression(cond, state):
            return False
        # pySigma's checks above make sure every argument is a condition on one and the same field.
        args = cast(list[ConditionFieldEqualsValueExpression], cond.args)
        field = args[0].field
        if value_kind(strip_event_variable(field), self.udm_schema) == "string":
            for arg in args:
                # Before pySigma 2.6.0 a timestamp part gets here too, as a SigmaNumber, but it is always a whole number
                # that a float holds exactly (SigmaTimestampModifier in pySigma's sigma/modifiers.py), so it passes and
                # is rejected below.
                if isinstance(arg.value, SigmaNumber):
                    self._string_field_number_text(arg.value, field, getattr(arg, "source", None))
        # pySigma before 2.6.0 accepts timestamp parts as numbers in a list. Send each condition to _field_condition so
        # it can reject the modifier before the list becomes a regular expression, also under NOT.
        if any(isinstance(arg.value, SigmaTimestampPart) for arg in args):
            return False
        if len({isinstance(arg.value, SigmaCasedString) for arg in args}) > 1:
            return False
        if (self._grouped_alias(field) is not None or self._is_repeated(field)) and any(
            self._is_empty_string(arg.value) for arg in args
        ):
            return False
        members = self._member_fields(field, no_member_may_match=True)
        if members is not None and any(self._typed_field_type(member) is not None for member in members):
            return False
        return self._typed_field_type(field) is None

    @staticmethod
    def _is_empty_string(value: Any) -> bool:
        """Whether a value is the empty string: a string value with no wildcard, no placeholder and no text."""
        return isinstance(value, SigmaString) and all(part == "" for part in value.s)

    def _enum_condition(
        self, cond: ConditionFieldEqualsValueExpression, enum_type: UDMFieldType
    ) -> _Comparison | _AnyOf:
        """Write a condition on an enum field as = comparisons of the enum's names, never a regex and never nocase.

        SecOps rejects a regular expression (#79) and nocase (#33) on an enum field, in UDM search and YARA-L; both
        were confirmed on a tenant (#55). So the rule's value is matched here against the names the schema lists for
        the field, and the names it matches are written:

        - a string without wildcards matches the name that equals it ignoring case, for ASCII text only, so a
          value with any other character (such as the Kelvin sign, which lower-cases to "k") matches nothing;
          with |cased it must equal the name exactly;
        - a string with wildcards (including contains, startswith and endswith) is turned into an anchored
          pattern, as for other fields, and matches every name the pattern matches, ignoring case for ASCII text
          unless the value is |cased (without |cased, a value with any other character matches no name);
        - a |re pattern matches every name it finds a match in, as an unanchored search, case-sensitive unless
          the rule gives the i flag. Here the ASCII-only rule doesn't apply: the i, m and s flags mean what they
          mean in RE2, whose case-insensitive matching follows Unicode case folding (so |re|i with a long s,
          U+017F, matches names containing S).

        Plain values and wildcards are matched ignoring case for ASCII text only; |re follows RE2's semantics.

        The backend treats an enum field that isn't set as holding its first-listed name, never "": on a tenant,
        network.ip_protocol = "" doesn't compile, and network.ip_protocol = "UNKNOWN_IP_PROTOCOL" finds events that
        have no protocol (#55). Google documents that "When fields are omitted, they default to their zero values"
        (https://docs.cloud.google.com/chronicle/docs/detection/yara-l-best-practices) and that an enumerated
        type's zero value is "the value in position `0`"
        (https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax). Only network.ip_protocol was checked
        on a tenant; the backend applies the same rule to every enum field, using the first name the schema lists
        for it. So:

        - null and an empty string are written as field = "FIRST", and exists as field != "FIRST" (exists: false
          as field = "FIRST"), where FIRST is the field's first name in the schema;
        - a |re pattern that also matches the empty string, found by running the compiled pattern on "", matches
          the first name too, which is added unless the pattern already matched it. A pattern that matches only ""
          writes field = "FIRST" alone.

        Every pattern runs on the RE2 engine, which takes time in proportion to the length of the text and
        never backtracks, so a pattern from a rule can't make the conversion hang. Python's re would, for example
        on ([A-Z_]+)+! against the event type names.

        One matching name is written as field = "NAME", several as an _AnyOf, in the schema's order and each
        name once. The backend never writes "" on an enum field. Every other value
        type (numbers, comparisons, CIDR, booleans, field references, and any type a later pySigma adds) is
        rejected, as is a value that matches no name, with SigmaFeatureNotSupportedByBackendError. The error
        names the UDM field without the yara_l prefix, so both output formats give the same message.
        """
        value = cond.value
        source = getattr(cond, "source", None)
        field = self._field_of(cond.field)
        udm_field = strip_event_variable(cond.field)
        names = enum_type.enum_names
        if not names:
            # Every enum in the bundled schema has names; this keeps a schema without them from writing "".
            raise SigmaFeatureNotSupportedByBackendError(
                f"The enum field {udm_field!r} has no names in the UDM schema, so no condition on it can be written",
                source=source,
            )
        # The backend treats an unset enum field as holding its first-listed name (see the docstring).
        unset = quoted_string(names[0], source)
        if isinstance(value, SigmaNull):
            return _Comparison(field, "=", unset, is_set=True)
        if isinstance(value, SigmaExists):
            return _Comparison(field, "!=" if value else "=", unset, is_set=True)
        if isinstance(value, SigmaString) and not value.s:
            return _Comparison(field, "=", unset, is_set=True)
        if isinstance(value, SigmaRegularExpression):
            pattern = str(value.regexp)
            flags = 0
            for flag in value.flags:
                flags |= SigmaRegularExpression.sigma_to_python_flags[flag]
            described = f"Regular expression {pattern!r}"
            matching = self._enum_names_matching(pattern, flags, names, described, udm_field, source)
        elif isinstance(value, SigmaString):
            cased = isinstance(value, SigmaCasedString)
            literal_text = "".join(part for part in value.s if isinstance(part, str))
            if value.contains_special():
                described = f"Value {str(value)!r}"
                if not cased and not literal_text.isascii():
                    raise self._enum_non_ascii_error(described, udm_field, source)
                flags = 0 if cased else re.IGNORECASE
                pattern = _anchored(*_regex_body(value))
                # Ignoring case is for ASCII text only, on the names' side too: RE2's case-insensitive matching
                # follows Unicode case folding, so an ASCII pattern could match a name with, for example, the
                # Kelvin sign. Every name in the bundled schema is ASCII; this keeps that rule if one isn't.
                matching = self._enum_names_matching(
                    pattern, flags, names, described, udm_field, source, ascii_names_only=not cased
                )
            else:
                # convert() returns the text unchanged, and raises for a placeholder no pipeline replaced.
                literal_text = value.convert(wildcard_multi=None, wildcard_single=None)
                described = f"Value {literal_text!r}"
                if cased:
                    matching = [name for name in names if name == literal_text]
                else:
                    if not literal_text.isascii():
                        raise self._enum_non_ascii_error(described, udm_field, source)
                    # Both sides are ASCII here, so lower() changes only the letters A to Z.
                    matching = [name for name in names if name.isascii() and name.lower() == literal_text.lower()]
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                f"{_described_type(value)} can't be used on the enum field {udm_field!r}: the SecOps backend "
                "writes only strings, regular expressions, null and exists on a field that takes one of a fixed list "
                "of names",
                source=source,
            )
        if not matching:
            raise SigmaFeatureNotSupportedByBackendError(
                f"{described}{' (case-sensitive)' if isinstance(value, SigmaCasedString) else ''} matches none of the "
                f"names of the enum field {udm_field!r}, so it can't be written in a SecOps query",
                source=source,
            )
        quoted = tuple(quoted_string(name, source) for name in matching)
        if len(quoted) == 1:
            return _Comparison(field, "=", quoted[0])
        return _AnyOf(field, quoted)

    @staticmethod
    def _enum_non_ascii_error(
        described: str, udm_field: str, source: SigmaRuleLocation | None
    ) -> SigmaFeatureNotSupportedByBackendError:
        return SigmaFeatureNotSupportedByBackendError(
            f"{described} has a character outside ASCII, so it matches none of the names of the enum field "
            f"{udm_field!r} (a value is compared with the names ignoring case only for ASCII text)",
            source=source,
        )

    @staticmethod
    def _enum_names_matching(
        pattern: str,
        flags: int,
        names: tuple[str, ...],
        described: str,
        udm_field: str,
        source: SigmaRuleLocation | None,
        ascii_names_only: bool = False,
    ) -> list[str]:
        """The names a pattern from a rule finds a match in, using the RE2 engine (see _enum_condition).

        A pattern that also matches the empty string matches the first name too, because the backend treats an
        unset enum field as holding its first name (see _enum_condition). The result keeps the schema's order,
        each name once. With ascii_names_only, the pattern is tried only on names that are all ASCII; the first
        name is still added for a pattern that matches the empty string.

        flags are Python re flags (IGNORECASE, MULTILINE, DOTALL), which pySigma's RE2RegexEngine writes as an
        inline (?ims) prefix. A pattern RE2 can't compile raises SigmaFeatureNotSupportedByBackendError,
        and so does one that can't be encoded as UTF-8 (a lone surrogate, which the google-re2 binding would
        reject with UnicodeEncodeError).
        """
        try:
            pattern.encode("utf-8")
        except UnicodeEncodeError as error:
            raise SigmaFeatureNotSupportedByBackendError(
                f"{described} on the enum field {udm_field!r} contains a character that can't be encoded as UTF-8 "
                f"(a lone surrogate, {pattern[error.start]!r}), so it can't be matched against the field's names",
                source=source,
            ) from error
        try:
            compiled = _ENUM_PATTERN_ENGINE.compile(pattern, flags)
        except _ENUM_PATTERN_ENGINE.error as error:
            # google-re2 gives its message as bytes.
            detail = error.args[0]
            if isinstance(detail, bytes):
                detail = detail.decode("utf-8", "replace")
            raise SigmaFeatureNotSupportedByBackendError(
                f"{described} on the enum field {udm_field!r} can't be compiled by the RE2 engine, which the SecOps "
                f"backend uses to match it against the field's names: {detail}",
                source=source,
            ) from error
        matches_empty = compiled.search("") is not None
        return [
            name
            for position, name in enumerate(names)
            if (position == 0 and matches_empty)
            or ((not ascii_names_only or name.isascii()) and compiled.search(name) is not None)
        ]

    def _number_condition(
        self, cond: ConditionFieldEqualsValueExpression, field_type: UDMFieldType
    ) -> _Comparison | _AllOf:
        """Write a condition on a numeric field as field <operator> <number>: never quoted, a regex or nocase.

        Google documents number literals without quotes: "Integers and port numbers are written as literal digits
        without double quotes" (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference),
        and "YARA-L supports non-negative integers and floats, string, boolean, and regular expression literals."
        (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). On a SecOps tenant a quoted value and a
        regular expression on a numeric field are both rejected (#55, #83). So:

        - a number, or a string of digits such as '443', is written as field = 443 (negated, field != 443);
        - a |lt, |lte, |gt or |gte comparison is written with its operator and number (negated, the opposite
          operator), except where its range includes 0 (see _number_comparison): SecOps compares an unset numeric
          field as 0, and Sigma's comparison doesn't match a missing field, so such a comparison also requires
          field != 0, and one that could match only 0, or nothing, among the values the field's type can hold is
          rejected;
        - null, an empty string and exists: false are written as field = 0, and exists: true as field != 0. The
          match-syntax page gives "0 for numbers" as a number's zero value
          (https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax). On a SecOps tenant, target.port = 0
          finds events that have no target.port value and target.port != 0 finds every event that has one, in UDM
          search and in YARA-L (#55). field = 0 also matches a field that holds a real 0.

        The number text must be one the field's type can hold (see _number_text): non-negative, a whole number on
        an integer field, and no larger than the type's maximum. Every other value type (wildcards, including
        contains, startswith and endswith; |re; |cidr; booleans; field references; and any type a later pySigma
        adds) is rejected with SigmaFeatureNotSupportedByBackendError. The error names the UDM field without the
        yara_l prefix, so both output formats give the same message.
        """
        value = cond.value
        source = getattr(cond, "source", None)
        field = self._field_of(cond.field)
        described_field = f"the numeric field {strip_event_variable(cond.field)!r} ({field_type.schema_type})"
        if isinstance(value, SigmaNull):
            return _Comparison(field, "=", "0", is_set=True)
        if isinstance(value, SigmaExists):
            return _Comparison(field, "!=" if value else "=", "0", is_set=True)
        if isinstance(value, SigmaString):
            if not value.s:
                return _Comparison(field, "=", "0", is_set=True)
            if value.contains_special():
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Value {str(value)!r} has wildcards, which can't be used on {described_field}: SecOps compares a "
                    "numeric field only with a number",
                    source=source,
                )
            # convert() returns the text unchanged, and raises for a placeholder no pipeline replaced.
            text = value.convert(wildcard_multi=None, wildcard_single=None)
            return _Comparison(field, "=", self._number_text(text, field_type, described_field, source))
        if isinstance(value, SigmaNumber):
            return _Comparison(field, "=", self._sigma_number_text(value, field_type, described_field, source))
        if isinstance(value, SigmaCompareExpression):
            number = self._sigma_number_text(value.number, field_type, described_field, source, comparison=value.op)
            return self._number_comparison(field, value.op, number, field_type, described_field, source)
        raise SigmaFeatureNotSupportedByBackendError(
            f"{_described_type(value)} can't be used on {described_field}: the SecOps backend writes only "
            "numbers, strings of decimal digits, comparisons with a number, null, an empty string and exists on a "
            "numeric field",
            source=source,
        )

    def _number_comparison(
        self,
        field: _Field,
        op: CompareOperators,
        number: str,
        field_type: UDMFieldType,
        described_field: str,
        source: SigmaRuleLocation | None,
    ) -> _Comparison | _AllOf:
        """Write a |lt, |lte, |gt or |gte comparison on a numeric field, given the checked number text.

        On a SecOps tenant, target.port < 1 returns events that have no port, and target.port = 0 finds them too
        (#55): a comparison treats an unset numeric field as 0. In Sigma a comparison doesn't match an event that
        doesn't have the field. So the backend treats 0 as "not set" in a comparison, with one rule applied to the
        values the field's type can hold (from INTEGER_MINIMUMS and INTEGER_MAXIMUMS, or minus and plus the
        FLOAT_MAXIMUMS value for a float or double):

        - when the comparison's range includes 0, it is also given field != 0, so its negation (written by
          _AllOf.text, by De Morgan's law) includes field = 0. |lt: 1024 is (field < 1024 AND field != 0), negated
          (field >= 1024 OR field = 0). On an unsigned field (uint32, uint64), |gte: 0 is field != 0 alone,
          because its range is every value the type holds; on a signed field it is (field >= 0 AND field != 0),
          so negative values stay out of it;
        - when the only value the type can hold in the range is 0, or there is none, the comparison is rejected
          with SigmaFeatureNotSupportedByBackendError: with 0 treated as "not set" it could never match. On an
          unsigned field (uint32, uint64) that is |lt: 0 (nothing), |lt: 1 and |lte: 0 (only 0); on any field, a
          |gt of the type's largest value (nothing);
        - otherwise the comparison is written as it is.

        Signed fields (int32, int64, float, double) can hold negative values, even though the backend never writes
        a negative literal: |lt: 0 there is field < 0, and |lte: 0 is (field <= 0 AND field != 0). On an integer
        field the range is taken as whole numbers, so |lt: 1 and |lte: 0 are the same set. A field that holds a
        real 0 can't be told apart from an unset one, so these comparisons treat it as unset.
        """
        operator = self.compare_operators[op]
        integer_maximum = INTEGER_MAXIMUMS.get(field_type.schema_type)
        if integer_maximum is not None:
            # On an integer field the text fully matches _INTEGER_TEXT, so int() reads it exactly. The range is
            # the whole numbers from low to high, both included, clipped to what the type can hold: a strict limit
            # becomes the next whole number.
            value = int(number)
            lowest_held, highest_held = INTEGER_MINIMUMS[field_type.schema_type], integer_maximum
            low, high = {
                CompareOperators.LT: (lowest_held, value - 1),
                CompareOperators.LTE: (lowest_held, value),
                CompareOperators.GT: (value + 1, highest_held),
                CompareOperators.GTE: (value, highest_held),
            }[op]
            low, high = max(low, lowest_held), min(high, highest_held)
            includes_zero = low <= 0 <= high
            # Nothing, or only 0.
            unmatchable = low > high or low == high == 0
            holds_negatives = lowest_held < 0
        else:
            # Decimal compares the text's value exactly.
            value = Decimal(number)
            largest = FLOAT_MAXIMUMS[field_type.schema_type]
            # The range is an interval of real numbers within [-largest, largest]. The limit is non-negative and no
            # larger than largest (see _number_text), so only |gt: largest is empty, and every non-empty range
            # holds values other than 0.
            includes_zero = {
                CompareOperators.LT: value > 0,
                CompareOperators.LTE: True,
                CompareOperators.GT: False,
                CompareOperators.GTE: value == 0,
            }[op]
            unmatchable = op == CompareOperators.GT and value >= largest
            holds_negatives = True
        if unmatchable:
            reason = (
                "the only value the field's type can hold in that range is 0, and SecOps compares a numeric field "
                "that isn't set as 0, so a query can't tell the two apart; use null to match a field that is 0 or "
                "not set"
                if includes_zero
                else "no value the field's type can hold is in that range, so the condition could never match"
            )
            raise SigmaFeatureNotSupportedByBackendError(
                f"The comparison |{op.name.lower()}: {number} can't be used on {described_field}: {reason}",
                source=source,
            )
        if not includes_zero:
            return _Comparison(field, operator, number)
        if op == CompareOperators.GTE and not holds_negatives:
            # |gte: 0 on an unsigned field: field >= 0 holds for every value the type can hold, so only != 0 is left.
            # On a signed field the lower limit is kept, so negative values don't match.
            return _Comparison(field, "!=", "0")
        return _AllOf(field, ((operator, number), ("!=", "0")))

    def _bool_condition(self, cond: ConditionFieldEqualsValueExpression, field_type: UDMFieldType) -> _BoolComparison:
        """Write a condition on a bool field as field = true or field = false: never quoted, !=, a regex or nocase.

        Google documents "Boolean fields accept true or false (case-insensitive, no quotes required)"
        (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference) and lists boolean
        literals among YARA-L's literals (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). On a
        SecOps tenant network.is_proxy = "true" is rejected, network.is_proxy = true finds only events where it is
        true, and network.is_proxy = false finds events where it is unset as well as false (#55, #93). That matches
        the zero value the match-syntax page gives for a boolean, false
        (https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax). Only network.is_proxy was checked; on
        other bool fields the backend relies on Google's documented zero value. So:

        - true, and the string "true" in any ASCII case, is written as field = true; negated, field = false;
        - false, the string "false" in any ASCII case, null, an empty string and exists: false are written as
          field = false; negated, field = true;
        - exists: true is written as field = true; negated, field = false. This is a deliberate approximation: a
          bool field that is set to false is also "present", but SecOps can't tell it from an unset one;
        - a negated condition is written with the opposite literal, never with !=, so a negated field = false means
          "set to true";
        - every other value is rejected with SigmaFeatureNotSupportedByBackendError: numbers (including 0 and 1),
          other strings (including any spelling that isn't plain ASCII), wildcards, |re, |cidr, comparisons and
          field references. The error names the UDM field without the yara_l prefix, so both output formats give
          the same message.
        """
        value = cond.value
        field = self._field_of(cond.field)
        if isinstance(value, SigmaBool):
            return _BoolComparison(field, bool(value))
        if isinstance(value, SigmaNull):
            return _BoolComparison(field, False, is_set=True)
        if isinstance(value, SigmaExists):
            return _BoolComparison(field, bool(value), is_set=True)
        if isinstance(value, SigmaString):
            if not value.s:
                return _BoolComparison(field, False, is_set=True)
            if not value.contains_special():
                # convert() returns the text unchanged, and raises for a placeholder no pipeline replaced.
                text = value.convert(wildcard_multi=None, wildcard_single=None)
                # Only ASCII text can match, so a spelling with a look-alike letter is rejected.
                if text.isascii() and text.lower() in ("true", "false"):
                    return _BoolComparison(field, text.lower() == "true")
        # Only a string or a number is quoted in the message; the text of other values (a regular expression, a field
        # reference) would be a dump of pySigma's object, which differs between the two output formats.
        shown = f"Value {str(value)!r}" if isinstance(value, (SigmaString, SigmaNumber)) else _described_type(value)
        raise SigmaFeatureNotSupportedByBackendError(
            f"{shown} can't be used on the boolean field "
            f"{strip_event_variable(cond.field)!r}: the SecOps backend writes only true, false, the strings 'true' "
            "and 'false', null and exists on a boolean field",
            source=getattr(cond, "source", None),
        )

    @classmethod
    def _sigma_number_text(
        cls,
        number: SigmaNumber,
        field_type: UDMFieldType,
        described_field: str,
        source: SigmaRuleLocation | None,
        *,
        comparison: CompareOperators | None = None,
    ) -> str:
        """The text of a number pySigma parsed from the rule, checked by _number_text.

        pySigma 2.4.1 keeps a number as an int when the int and float readings of it are equal, and as a float
        otherwise (SigmaNumber in sigma/types.py). So a whole number too large for a float to hold exactly, such as
        9007199254740993 or 18446744073709551615, arrives as a float that has lost its last digits
        (9007199254740992.0, 1.8446744073709552e+19). A float with no fraction can only come from such a number,
        because pySigma turns every other whole-number float into an int; it is rejected on every numeric field.
        For an equality value the message suggests quoting it, because a quoted number reaches the backend as its
        exact digits. A float with a fraction that Python writes in exponent form (1e-07) is rejected here as well.
        comparison is the operator of a comparison (|lt, |lte, |gt, |gte), or None for an equality value. A
        comparison can't be quoted: pySigma 2.4.1's SigmaCompareModifier (sigma/modifiers.py) accepts only a
        SigmaNumber, so a quoted threshold fails in pySigma with SigmaTypeError. The messages for a comparison say
        so and suggest no remedy. A whole-number float written with an exponent in the rule, such as 1.0e+30, is
        kept by pySigma as an int and reaches the backend as all its digits (1000000000000000019884624838656), which
        _number_text checks like any other.
        """
        n = number.number
        text = str(n)
        if comparison is not None and isinstance(n, float) and (n.is_integer() or "e" in text):
            prefix = f"The comparison |{comparison.name.lower()}: {text} can't be used on {described_field}: "
            suffix = (
                "and a comparison accepts only an unquoted number, so the rule can't be converted with this threshold"
            )
            if n.is_integer():
                reason = (
                    "the number is too large for pySigma to hold as a whole number, so it was read as an inexact "
                    "floating-point number, "
                )
            else:
                reason = (
                    "pySigma read the number as a floating-point number that Python writes in exponent form, which "
                    "the backend doesn't write, "
                )
            raise SigmaFeatureNotSupportedByBackendError(prefix + reason + suffix, source=source)
        if isinstance(n, float) and n.is_integer():
            raise SigmaFeatureNotSupportedByBackendError(
                f"Value {text!r} can't be used on {described_field}: the number is too large for pySigma to hold "
                "as a whole number, so it was read as an inexact floating-point number; quote it in the rule so its "
                "exact digits are used",
                source=source,
            )
        if isinstance(n, float) and "e" in text:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Value {text!r} can't be used on {described_field}: pySigma read the number as a floating-point "
                "number that Python writes in exponent form, which the backend doesn't write; quote it in the rule, "
                "in decimal digits, so its exact digits are used",
                source=source,
            )
        return cls._number_text(text, field_type, described_field, source)

    @staticmethod
    def _number_text(
        text: str, field_type: UDMFieldType, described_field: str, source: SigmaRuleLocation | None
    ) -> str:
        """Check that text is a number the field's type can hold, and return it unchanged.

        On an integer field (int32, int64, uint32, uint64) the text must fully match _INTEGER_TEXT: ASCII digits
        with no sign, spaces, leading zeros, exponent, digit separators or "0x" prefix, so it is compared with the
        type's maximum without int(), which would also accept " 443", "+5", "1_000" and digits from other scripts.
        On a float or double field it must fully match _DECIMAL_TEXT, which also allows a "." and fraction, and be
        no larger than the largest finite value of the type. Negative numbers are rejected, because Google documents
        only non-negative number literals for YARA-L (see _number_condition).
        """
        integer_maximum = INTEGER_MAXIMUMS.get(field_type.schema_type)
        if integer_maximum is not None:
            if _INTEGER_TEXT.fullmatch(text) is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Value {text!r} can't be used on {described_field}: write a whole number from 0 to "
                    f"{integer_maximum} in decimal digits, without a sign, spaces or leading zeros",
                    source=source,
                )
            # A string of ASCII digits with no leading zero: a longer one is a larger number, and one of the same
            # length compares as text in the same order as its value.
            maximum_text = str(integer_maximum)
            too_large = (len(text), text) > (len(maximum_text), maximum_text)
        else:
            if _DECIMAL_TEXT.fullmatch(text) is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Value {text!r} can't be used on {described_field}: write a number in decimal digits, with an "
                    "optional decimal point and fraction, without a sign, an exponent, spaces or leading zeros",
                    source=source,
                )
            float_maximum = FLOAT_MAXIMUMS[field_type.schema_type]
            too_large = Decimal(text) > float_maximum
            # The maximum is a whole number of 39 or 309 digits; the message gives it as Python writes the float.
            maximum_text = str(float(float_maximum))
        if too_large:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Value {text!r} can't be used on {described_field}: it is larger than {maximum_text}, the largest "
                "value the field's type can hold",
                source=source,
            )
        return text

    def _refused_condition(self, cond: ConditionFieldEqualsValueExpression, field_type: UDMFieldType) -> NoReturn:
        """Refuse a condition on a field whose values the backend can't write (#94).

        The "message" kind is a group of fields, which isn't a value. The "other" kind is every type the backend has
        no way to write: timestamps, bytes, and the rest of what UDMFieldType lists. A type a later schema adds falls
        under it, so it is refused too. The error names the field without the yara_l prefix, so both output formats
        give the same message.
        """
        if field_type.kind == "message":
            reason = "it is a group of fields, not a value"
        elif field_type.schema_type == "google.protobuf.timestamp":
            reason = "it holds a time, which the backend can't compare"
        elif field_type.schema_type == "bytes":
            reason = "it holds bytes, and a Sigma value doesn't say how its text stands for them"
        else:
            reason = f"the backend can't write a condition on a field of its type ({field_type.schema_type})"
        raise SigmaFeatureNotSupportedByBackendError(
            f"The field {strip_event_variable(cond.field)!r} can't be used in a condition: {reason}",
            source=getattr(cond, "source", None),
        )

    # The writer for each kind of field (see value_type in field_types.py) whose values the backend writes in a way
    # of its own, or refuses (_refused_condition, which raises instead of writing). _field_condition sends a field
    # condition on such a field to its writer, and decide_convert_condition_as_in_expression keeps a value list on
    # such a field off the list writers, so each value comes back through the writer. Those two gates are the only
    # ways to a value writer.
    _TYPED_WRITERS: ClassVar[
        dict[
            FieldKind,
            Callable[
                ["SecOpsBackend", ConditionFieldEqualsValueExpression, UDMFieldType],
                "_Comparison | _BoolComparison | _AnyOf | _AllOf",
            ],
        ]
    ] = {
        "enum": _enum_condition,
        "number": _number_condition,
        "bool": _bool_condition,
        "message": _refused_condition,
        "other": _refused_condition,
    }

    def convert_condition(
        self,
        cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None,
        state: ConversionState,
    ) -> str | DeferredQueryExpression:
        """Write a condition, or None for one that a pipeline removed entirely. The text comes from _written.

        pySigma 2.4.1's convert_rule calls this once for each of the rule's conditions, with a new ConversionState for
        each, and then finish_query with the same state. The result is kept on the state for finish_query (see
        _WRITTEN_ATTRIBUTE). The backend's own writers don't call this method for the parts of a condition; if
        something did, the outermost call would still set the state last.

        Before anything is written, this finds the data table exclusions that hold for the whole condition (_joinable),
        for _negated_lookup. That happens only for the first call with a state, so a call for a part of the condition
        can't take the part for the whole. A rule that would have nothing but such an exclusion is refused, because a
        rule needs a condition that an event meets. In a correlation rule there is no place for the exclusion's join,
        and _check_converted has refused a base rule that has one.
        """
        if not hasattr(state, self._JOINABLE_ATTRIBUTE):
            setattr(state, self._JOINABLE_ATTRIBUTE, () if self._event_number is not None else self._joinable(cond))
        written = self._written(cond, state)
        if written is None and self._exclusion_on(state) is not None:
            raise SigmaFeatureNotSupportedByBackendError(
                "The rule has nothing but an exclusion with a data table, on a field that can hold several values. Add "
                "a condition that says which events the rule is about"
            )
        setattr(state, self._WRITTEN_ATTRIBUTE, written)
        # pySigma annotates the result as never None, but its own convert_condition returns None for a removed
        # condition, and convert_rule checks for it.
        return None if written is None else written.text  # pyright: ignore[reportReturnType]  # None: removed

    # Name of the plain Python attribute of a ConversionState that holds the _Written result of the whole condition.
    _WRITTEN_ATTRIBUTE: ClassVar[str] = "_secops_written"

    # Names of the plain Python attributes of a ConversionState that hold the conditions _joinable found, and the
    # TableExclusion that _negated_lookup recorded, if any.
    _JOINABLE_ATTRIBUTE: ClassVar[str] = "_secops_joinable"
    _EXCLUSION_ATTRIBUTE: ClassVar[str] = "_secops_table_exclusion"

    @classmethod
    def _exclusion_on(cls, state: ConversionState) -> TableExclusion | None:
        """The data table exclusion that was left out of the query converted with this state, or None."""
        return getattr(state, cls._EXCLUSION_ATTRIBUTE, None)

    def _joinable(
        self, cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None
    ) -> tuple[ConditionFieldEqualsValueExpression, ...]:
        """The negated lookups on repeated fields that every event the condition matches must pass (#195).

        This is the only place that decides it, from the whole condition tree. Such a lookup can be taken out of the
        query and written as a join that covers the whole rule. That is so for a condition reached from the top only
        through the parts of an AND, the parts of an OR that is negated (NOT (a OR b) is (NOT a) AND (NOT b)), and NOT.
        An AND or OR with only one part left, after a pipeline removed the others, is that part.

        The tuple has the conditions themselves, to be compared by identity: two equal conditions can have different
        places in the tree. An object that is in the tree more than once, which only a tree built in Python has, isn't
        in the tuple, because one of its places may be another kind.
        """
        found: list[tuple[ConditionFieldEqualsValueExpression, bool]] = []

        def visit(part: Any, negated: bool, always: bool) -> None:
            if isinstance(part, ConditionNOT):
                visit(part.args[0], not negated, always)
            elif isinstance(part, ConditionAND | ConditionOR):
                args = [arg for arg in part.args if arg is not None]
                always = always and (len(args) == 1 or isinstance(part, ConditionOR) is negated)
                for arg in args:
                    visit(arg, negated, always)
            elif isinstance(part, ConditionFieldEqualsValueExpression) and isinstance(part.value, SigmaQueryExpression):
                found.append((part, negated and always and self._is_repeated(part.field)))

        visit(cond, False, True)
        places = Counter(id(part) for part, _ in found)
        return tuple(part for part, joinable in found if joinable and places[id(part)] == 1)

    def finish_query(self, rule: SigmaRule | SigmaCorrelationRule, query: Any, state: ConversionState) -> Any:
        """Finish the query as pySigma 2.4.1 does, and record its text when it has no OR outside parentheses (#102).

        pySigma's convert_rule calls this after convert_condition, with the same state, for each condition that
        wrote a query. The text is recorded on the rule (grouping.py) only when the condition's _Written has
        bare_or false and pySigma's finish_query returned exactly its text, so a query template or deferred parts
        that change the text keep the parentheses. The postprocessing steps then leave the parentheses out only
        for a query that still has exactly that text.

        A rule with several conditions, each of which gives a query, is refused when one has a data table exclusion
        that was left out of the query (#195). pySigma pairs the queries with the states by position after it has
        dropped the conditions that gave no query (Backend.convert_rule), so the exclusion could go to another query.
        """
        if (
            self._exclusion_on(state) is not None
            and isinstance(rule, SigmaRule)
            and len(rule.detection.parsed_condition) > 1
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                "A rule with several conditions can't leave out events with a data table on a field that can hold "
                "several values. Make a rule of each condition"
            )
        finished = super().finish_query(rule, query, state)
        written = getattr(state, self._WRITTEN_ATTRIBUTE, None)
        if (
            isinstance(rule, SigmaRule)
            and isinstance(written, _Written)
            and not written.bare_or
            and finished == written.text
        ):
            record_query_without_bare_or(rule, finished)
        return finished

    def convert_condition_or(self, cond: ConditionOR, state: ConversionState) -> str | DeferredQueryExpression | None:
        """Write an OR condition. The text comes from _or_written."""
        written = self._or_written(cond, state)
        return None if written is None else written.text

    def convert_condition_and(self, cond: ConditionAND, state: ConversionState) -> str | DeferredQueryExpression | None:
        """Write an AND condition. The text comes from _and_written."""
        written = self._and_written(cond, state)
        return None if written is None else written.text

    def convert_condition_not(self, cond: ConditionNOT, state: ConversionState) -> str | None:
        """Write a NOT condition.

        The backend never writes NOT in front of a group: _negation_of rewrites the negated condition so that
        each negation applies to a single field condition or value list. Every NOT goes through _negation_of,
        from _written or from _and_written, which writes a NOT argument itself because it needs to know
        whether the result is an OR. The text is returned without parentheses around it; _or_written
        adds them, and at the top of the query none are needed. A negated condition that a pipeline removed
        entirely is None.
        """
        written = self._negation_of(cond.args[0], state)
        return None if written is None else written.text

    def _written(
        self,
        cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None,
        state: ConversionState,
    ) -> _Written | None:
        """Write cond as it is, with the operator at its top level and whether it has an OR outside parentheses.

        This is the one writer for every part of a condition: convert_condition and the convert_condition_* methods
        return the text it gives. A NOT goes to _negation_of, an AND or OR to the list writers (when
        decide_convert_condition_as_in_expression says so) or to _and_written and _or_written, and a field condition
        to _field_written. A value without a field, and anything else, goes to pySigma 2.4.1's convert_condition,
        which writes a query expression through convert_condition_val, rejects every other keyword, and raises
        TypeError for a type it doesn't know; the backend can't tell whether that text has an OR outside
        parentheses. A condition that a pipeline removed (None) is None.
        """
        if isinstance(cond, ConditionNOT):
            return self._negation_of(cond.args[0], state)
        if isinstance(cond, ConditionAND | ConditionOR):
            if self.decide_convert_condition_as_in_expression(cond, state):
                # One "field = /^a$|^b$/ nocase" comparison (without nocase for |cased values), or one per member of a
                # grouped alias in YARA-L.
                return self._list_written(cond, state, negated=False)
            if isinstance(cond, ConditionAND):
                return self._and_written(cond, state)
            return self._or_written(cond, state)
        if isinstance(cond, ConditionFieldEqualsValueExpression):
            return self._field_written(cond, state, negated=False)
        converted = super().convert_condition(cond, state)
        if converted is None:
            return None
        # This backend writes no deferred expressions (the parts pySigma adds after the main query), so the
        # result is text.
        return _Written(cast(str, converted), "", True)

    def _or_written(self, cond: ConditionOR, state: ConversionState) -> _Written | None:
        """Write an OR condition.

        An AND or NOT argument is put in parentheses (pySigma's compare_precedence is false for it). An OR with no
        parent, at the top of the query or built for an expansion, is written without parentheses of its own, and
        with more than one part its text has an OR outside parentheses; any other OR writes its own parentheses
        (see test_secops_or_expression_parens). A part that a pipeline removed (see _negation_of) is left out, and
        an OR with no parts left is None, as in pySigma 2.4.1's version.
        """
        parts: list[tuple[str, bool]] = []
        for arg in cond.args:
            written = self._written(arg, state)
            if written is None:
                continue
            if self.compare_precedence(cond, arg):
                parts.append((written.text, written.bare_or))
            else:
                parts.append((self.group_expression.format(expr=written.text), False))
        if not parts:
            return None
        converted = (self.token_separator + self.or_token + self.token_separator).join(text for text, _ in parts)
        if cond.parent is None:
            return _Written(converted, "OR", len(parts) > 1 or parts[0][1])
        return _Written(self.group_expression.format(expr=converted), "OR", False)

    def _and_written(self, cond: ConditionAND, state: ConversionState) -> _Written | None:
        """Write an AND condition.

        A NOT argument is written through _negation_of and goes to _grouped_in. Any other argument goes there only
        when its text has a bare OR: the OR built for a positive expansion (#16), or text the backend can't read,
        such as a query expression. An OR argument of the condition has already written its own parentheses (see
        _or_written), and _grouped_in, which looks at the operator at its top, would add a second pair. So the text
        never has an OR outside parentheses. A part that a pipeline removed is left out, and an AND with no parts
        left is None, as in pySigma 2.4.1's version.
        """
        parts: list[str] = []
        for arg in cond.args:
            negated = isinstance(arg, ConditionNOT)
            written = self._negation_of(arg.args[0], state) if negated else self._written(arg, state)
            if written is None:
                continue
            parts.append(self._grouped_in("AND", written)[0] if negated or written.bare_or else written.text)
        if not parts:
            return None
        return _Written((self.token_separator + self.and_token + self.token_separator).join(parts), "AND", False)

    def _negation_of(
        self,
        cond: ConditionItem | ConditionFieldEqualsValueExpression | ConditionValueExpression | None,
        state: ConversionState,
    ) -> _Written | None:
        """Write NOT cond as conditions that are each negated by themselves.

        - NOT (a AND b) becomes (NOT a) OR (NOT b), and NOT (a OR b) becomes (NOT a) AND (NOT b) (De Morgan's
          laws), applied again to each part.
        - NOT (NOT a) becomes a.
        - A negated field condition, including an expansion (such as |windash), is written by _field_written, and
          a negated value list that decide_convert_condition_as_in_expression sends to the list writers by
          convert_condition_as_in_not_expression, as one != regex per value in parentheses.
        - A condition that a pipeline removed (None, left by DropDetectionItemTransformation) is None, and so is
          an AND or OR whose parts were all removed. pySigma 2.4.1 leaves a removed condition out of the query
          whether or not it is negated (its convert_condition_not returns None for one), and the backend does
          the same: removing "sel" from "other and not sel" leaves "other", the same as removing it from
          "other and sel".
        """
        if cond is None:
            return None
        if isinstance(cond, ConditionNOT):
            return self._written(cond.args[0], state)
        if isinstance(cond, ConditionFieldEqualsValueExpression):
            return self._field_written(cond, state, negated=True)
        if isinstance(cond, ConditionValueExpression):
            # Every keyword except a query expression is rejected here (see
            # convert_condition_val). A query expression without a field isn't negated: _negated_lookup needs a field
            # to tell whether the lookup can be.
            self.convert_condition_val(cond, state)
            raise SigmaFeatureNotSupportedByBackendError(
                f"A negated {type(cond.value).__name__} value without a field isn't supported by the SecOps backend"
            )
        if isinstance(cond, ConditionOR):
            if self.decide_convert_condition_as_in_expression(cond, state):
                return self._list_written(cond, state, negated=True)
            return self._joined("AND", [self._negation_of(arg, state) for arg in cond.args])
        if isinstance(cond, ConditionAND):
            return self._joined("OR", [self._negation_of(arg, state) for arg in cond.args])
        # Only a condition type that pySigma 2.4.1 doesn't have gets here.
        raise SigmaFeatureNotSupportedByBackendError(
            f"A negated {type(cond).__name__} condition isn't supported by the SecOps backend"
        )

    def _list_written(self, cond: ConditionOR | ConditionAND, state: ConversionState, negated: bool) -> _Written:
        """Write a value list, or the opposite of one when negated is true.

        On any field that isn't written as the members of a grouped alias, this is convert_condition_as_in_expression
        (field = /^a$|^b$/ nocase) or, negated, convert_condition_as_in_not_expression
        ((field != /^a$/ nocase AND field != /^b$/ nocase)). A list of |cased values has no nocase, on any field and
        in either form; decide_convert_condition_as_in_expression keeps a list that mixes |cased and other values
        away from here (#29). On an alias in YARA-L, or in a UDM search when negated (_member_fields), each member
        gets a list of the values routed to it (on hash, a value with a known algorithm goes only to that algorithm's
        members; any other value goes to every member): positive, the members' lists joined with OR in parentheses,
        (m1 = /^a$|^b$/ nocase OR m2 = /^a$|^b$/ nocase); negated, the members' negated lists joined with AND. In
        each list every value is anchored and escaped as it is alone. None of these texts has an OR outside
        parentheses.
        """
        first = cast(ConditionFieldEqualsValueExpression, cond.args[0])
        members = self._member_fields(first.field, no_member_may_match=negated)
        if members is None:
            if negated:
                return _Written(self.convert_condition_as_in_not_expression(cond, state), "NOT", False)
            return _Written(cast(str, self.convert_condition_as_in_expression(cond, state)), "", False)
        self._check_field_name(first.field, source=getattr(first, "source", None))
        args = cast(list[ConditionFieldEqualsValueExpression], cond.args)
        # Each member gets the values routed to it (for hash, by algorithm, see _member_fields); a member no value
        # is routed to is left out.
        routed = [set(self._member_fields(arg.field, arg.value, negated) or members) for arg in args]
        pairs = list(zip(args, routed, strict=True))
        lists = [
            type(cond)([self._member_cond(arg, member) for arg, targets in pairs if member in targets])
            for member in members
            if any(member in targets for targets in routed)
        ]
        if negated:
            return _Written(
                " AND ".join(self.convert_condition_as_in_not_expression(member_list, state) for member_list in lists),
                "NOT",
                False,
            )
        texts = [cast(str, self.convert_condition_as_in_expression(member_list, state)) for member_list in lists]
        return _Written("(" + " OR ".join(texts) + ")", "", False)

    def _grouped_in(self, operator: Literal["AND", "OR"], part: _Written) -> tuple[str, bool]:
        """The text of part, in parentheses where it is one argument of an AND or OR (operator), and its bare_or.

        In an AND, a part gets them when its text is an OR or has a bare OR (#16). In an OR, an AND or a negated
        condition gets them, as _or_written does for an AND or NOT argument; they aren't needed there, but keep the
        output in the same style. Text in parentheses has no OR outside them.
        """
        needs_group = part.top == "OR" or part.bare_or if operator == "AND" else part.top in ("AND", "NOT")
        if needs_group:
            return self.group_expression.format(expr=part.text), False
        return part.text, part.bare_or

    def _joined(self, operator: Literal["AND", "OR"], parts: list[_Written | None]) -> _Written | None:
        """Join parts with an AND or OR (operator), adding parentheses where _grouped_in needs them.

        An AND's text never has an OR outside parentheses (see _grouped_in). An OR's does when it has more than one
        part, or when its part's text does. Parts that a pipeline removed (None) are left out; with none left, the
        result is None.
        """
        grouped = [self._grouped_in(operator, part) for part in parts if part is not None]
        if not grouped:
            return None
        joiner = self.token_separator + (self.and_token if operator == "AND" else self.or_token) + self.token_separator
        bare_or = operator == "OR" and (len(grouped) > 1 or grouped[0][1])
        return _Written(joiner.join(text for text, _ in grouped), operator, bare_or)

    def _convert_field_eq_str(self, cond: ConditionFieldEqualsValueExpression, case_sensitive: bool) -> _Comparison:
        """Write a field = string value condition, for |cased values (case_sensitive) and all other strings.

        A value without wildcards is written as a quoted string. A value with wildcards is written as a regular
        expression anchored the way the Sigma value is (see _anchored), so startswith becomes /^abc/, endswith /abc$/,
        contains /abc/ and a*b /^a.*b$/. Case-insensitive matching adds "nocase". Enum, numeric and bool fields never
        get here: _field_condition sends them to _enum_condition, _number_condition and _bool_condition, which write no
        nocase (#33, #83, #93). pySigma's own case-sensitive writer would put a quoted string inside its regular
        expression templates, which this replaces.
        """
        value = cast(SigmaString, cond.value)
        source = getattr(cond, "source", None)
        field = self._field_of(cond.field)
        if value.contains_special():
            literal = _regex_literal(_anchored(*_regex_body(value)), source)
        else:
            literal = _string_literal(value, source)
        return _Comparison(field, "=", literal, not case_sensitive, is_set=self._is_empty_string(value))

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Conversion of field matches CIDR (|cidr) value expressions.

        The same as pySigma 2.4.1's version for a backend with a cidr_expression template,
        except that a repeated field in YARA-L has "any" in front of its name (see _Field) and a
        network with an IPv6 scope ID is rejected. Python's ipaddress module
        accepts almost any text after the "%" of a scope ID and keeps it in str(network), so
        the scope ID could close the template's quotes. Other networks are written as digits,
        hex digits, ".", ":" and "/". _field_condition calls this before it hands the network to
        _FunctionCall, so a pattern (_network_pattern) is only made from a network that passed.
        """
        cidr = cast(SigmaCIDRExpression, cond.value)
        source = getattr(cond, "source", None)
        # The rule's text, which can carry a line break or a lone surrogate only inside a scope ID.
        _check_value_text(cidr.cidr, source)
        if isinstance(cidr.network, IPv6Network) and cidr.network.network_address.scope_id is not None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"CIDR value {cidr.cidr!r} has an IPv6 scope ID (the part after '%'), which the SecOps backend can't "
                "write into a query",
                source=source,
            )
        field = _Field(self._field_text(cond.field), self._is_repeated(cond.field), self._in_search(cond.field))
        return self.cidr_expression.format(field=field.modified("any"), value=str(cidr.network))

    _KEYWORD_ERROR: ClassVar[str] = (
        "Keyword searches (values without a field name) aren't supported by the SecOps backend"
    )

    def convert_condition_val(self, cond: ConditionValueExpression, state: ConversionState) -> Any:
        """Write a value without a field name (a keyword).

        Only a query expression (text a pipeline supplies for a placeholder, from |expand) is written, by pySigma's
        own convert_condition_query_expr. Every other value type is rejected as a keyword, because the backend has
        no way to search every field for a value. Checking for the one type the backend writes, rather than
        listing the types it rejects, means a value type that a later pySigma adds is rejected too, with the same
        message. pySigma 2.4.1's version, with this backend's settings, would refuse these keywords too, but with
        several different messages.
        """
        if not isinstance(cond.value, SigmaQueryExpression):
            raise SigmaFeatureNotSupportedByBackendError(self._KEYWORD_ERROR)
        return self.convert_condition_query_expr(cond, state)

    def convert_condition_query_expr(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Write a query expression without a field, as pySigma does, and check its variables (_checked_expression)."""
        return self._checked_expression(super().convert_condition_query_expr(cond, state))

    def convert_condition_field_eq_query_expr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Write a query expression on a field, as pySigma does, and check its variables (_checked_expression)."""
        return self._checked_expression(super().convert_condition_field_eq_query_expr(cond, state))

    def _checked_expression(self, text: str | DeferredQueryExpression) -> str | DeferredQueryExpression:
        """Return a query expression's text, or raise when a correlation rule can't use it.

        An expression is text from the operator's pipeline. _field_text puts the right event variable into its {field},
        but a variable the text itself names stays: $event1. in the query of the second rule would compare the first
        rule's event, and a placeholder in the queries of two rules would join their events. So while a correlation
        rule's queries are written, the only name after a "$" may be the event variable being written, also inside a
        string or a field name's map key, where another one would do no harm.
        """
        if self._event_number is None:
            return text
        own = event_variable(self._event_number)
        others = [name for name in _VARIABLE.findall(str(text)) if name != own]
        if others:
            raise SigmaFeatureNotSupportedByBackendError(
                f"A query expression from the pipeline names the variable {others[0]}, so it can't be used in a "
                "correlation rule, where the rule's event can have another variable. Use {field} for the field, or "
                "write a condition on another field as a separate detection item"
            )
        return text

    def convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field in value list conditions.

        Overridden since UDM doesn't support IN operator - we use eq_token with regex.
        The values are joined with "|" into one regex (see convert_value_for_in_expression). The regex is
        case-insensitive (nocase) unless the values are |cased; decide_convert_condition_as_in_expression makes sure
        that all of them are or none is, so the first one tells (#29). On a repeated field in YARA-L the field name has
        "any" in front (see _Field).
        """

        # Check here, before any value is written, with the source location the condition carries;
        # escape_and_quote_field is the fallback and has no location (pySigma fills in the rule's file then).
        first_arg = cast(ConditionFieldEqualsValueExpression, cond.args[0])
        self._check_field_name(first_arg.field, source=getattr(first_arg, "source", None))
        expression = (
            self.case_sensitive_field_in_list_expression
            if isinstance(first_arg.value, SigmaCasedString)
            else self.field_in_list_expression
        )
        return expression.format(
            field=self._field_of(first_arg.field).modified("any"),
            op=self.or_in_operator if isinstance(cond, ConditionOR) else self.and_in_operator,
            list=_regex_literal(
                self.list_separator.join(
                    self.convert_value_for_in_expression(cast(SigmaString | SigmaNumber, arg.value), state)
                    for arg in cond.args
                ),
                getattr(first_arg, "source", None),
            ),
        )

    def convert_condition_as_in_not_expression(self, cond: ConditionOR | ConditionAND, state: ConversionState) -> str:
        """Conversion of field in value list conditions for NOT expressions.

        Overridden since UDM doesn't support IN operator - we use eq_token with regex.
        We also separate each expression with AND instead of using | regex in one expression. A |cased value is
        written without nocase (#29). On a repeated field each comparison has "all" in front of the field
        name, so that no value of the field may match any value of the list (#75, #199, see _Field).
        """
        # Check here, before any value is written (see the in-list method).
        first_arg = cast(ConditionFieldEqualsValueExpression, cond.args[0])
        self._check_field_name(first_arg.field, source=getattr(first_arg, "source", None))
        field = self._field_of(first_arg.field).modified("all")
        joiner = self.token_separator + self.and_token + self.token_separator
        converted = [
            (
                self.case_sensitive_re_not_expression
                if isinstance(cast(ConditionFieldEqualsValueExpression, arg).value, SigmaCasedString)
                else self.re_not_expression
            ).format(
                field=field,
                regex=_regex_literal(
                    self.convert_value_for_in_expression(cast(SigmaString | SigmaNumber, arg.value), state),
                    getattr(arg, "source", None),
                ),
            )
            for arg in cond.args
        ]

        return self.group_expression.format(expr=joiner.join(converted))

    def convert_value_for_in_expression(self, value: SigmaString | SigmaNumber, state: ConversionState) -> str:
        """Write one value of a value list as a regular expression, without delimiters.

        SecOps has no IN operator, so the values of a list are joined with "|" into one regex
        (or, when negated, each becomes its own regex). The caller adds the delimiters with
        _regex_literal.

        Each value is written as its own anchored alternative, by _regex_body and _anchored, the
        helpers that write a single value with wildcards (#18, #28): every regex special character
        and "/" is escaped, "^" is added unless the value starts with a "*" wildcard and "$" unless
        it ends with one ('cmd' is ^cmd$, |endswith: 'cmd' is cmd$, |contains: 'cmd' is cmd). "|"
        binds less tightly than anything else in RE2, so each anchor belongs to its own alternative.
        An empty string is "^$", which matches only an empty value, and a value made only of "*"
        wildcards, which rarely gets here (see _anchored), is "^"; neither is ever an empty pattern.
        A number is written as the text str() gives it, escaped and anchored the same way; on a string field,
        decide_convert_condition_as_in_expression has already checked it as a single number is checked (#162).
        Whether the regex ignores case is decided by the callers (nocase, left out for |cased values, #29).
        """
        # pySigma 2.4.1's decide_convert_condition_as_in_expression only builds value lists
        # whose values are all strings or numbers, which is why the callers can cast.
        if not isinstance(value, SigmaString):
            value = SigmaString.from_str(str(value))
        pattern, leading, trailing = _regex_body(value)
        if not pattern and not leading:
            # Only an empty string has no pattern and no leading "*" (_regex_body ignores empty text parts); a
            # value made only of "*" has no pattern either, but has a leading "*".
            return "^$"
        return _anchored(pattern, leading, trailing)

    def finalize_query(
        self,
        rule: SigmaRule,
        query: Any,
        index: int,
        state: ConversionState,
        output_format: str,
    ):
        """
        Finalize query. Dispatches to format-specific method. The index parameter enumerates generated queries if the
        conversion of a Sigma rule results in multiple queries.

        This is the place where syntactic elements of the target format for the specific query are added,
        e.g. adding query metadata.

        A data table exclusion that _negated_lookup left out of the query is handed to the postprocessing steps on the
        rule object (exclusions.py), and only while they run. The finished rule must have its lines. Without that check
        an output format, a pipeline without the YARA-L step or a step that changes the rule would lose the exclusion,
        and the rule would report the events it is meant to leave out.
        """
        exclusion = self._exclusion_on(state)
        with handed_over(rule, exclusion):
            finished = self.__getattribute__("finalize_query_" + output_format)(rule, query, index, state)
        if exclusion is not None and not exclusion_is_written(finished, 1, exclusion):
            raise SigmaTransformationError(
                f"The rule leaves out events by the field {exclusion.field!r} with a data table, and the finished text "
                "doesn't have the lines for it: use the output format yara_l, whose own step must write the rule, and "
                "no step of a pipeline may change those lines"
            )
        return finished

    def finalize_query_default(self, rule: SigmaRule, query: Any, index: int, state: ConversionState) -> Any:
        """
        Finalize conversion result of a query. Handling of deferred query parts must be implemented by overriding
        this method.
        """
        return self.last_processing_pipeline.postprocess_query(rule, query)

    def finalize_query_yara_l(self, rule: SigmaRule, query: Any, index: int, state: ConversionState) -> Any:
        """
        Finalize conversion result of a query. Handling of deferred query parts must be implemented by overriding
        this method.
        """
        self.last_processing_pipeline.state["output_format"] = "yara_l"
        query = self.last_processing_pipeline.postprocess_query(rule, query)
        if isinstance(query, str) and len(query) > MAX_RULE_CHARACTERS:
            # SecOps rejects a longer rule (#55, M3). A grouped alias written as its members (#145) and long value
            # lists make the largest rules, so the message points to a data table lookup, which Google documents
            # for rules as "$e.target.hostname in %data_table_name.column_name"
            # (https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax). The backend doesn't
            # write such a lookup.
            raise SigmaFeatureNotSupportedByBackendError(
                f"The YARA-L rule is {len(query):,} characters long, more than the {MAX_RULE_CHARACTERS:,} characters "
                "SecOps accepts in a rule. Put long value lists in a SecOps data table and look them up with "
                "`in %table.column` instead",
                source=rule.source,
            )
        return query

    def finalize_output_yara_l(self, queries: list[Any]) -> Any:
        """
        Finalize output. Dispatches to format-specific method.
        """
        return queries
