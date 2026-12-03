import json
import re
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from ipaddress import IPv6Network
from typing import Any, ClassVar, cast

import re2

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionType,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaPlaceholderError, SigmaRuleLocation
from sigma.pipelines.secops.quoting import _check_no_line_break, quoted_string
from sigma.pipelines.secops.validators import udm_enum_values
from sigma.pipelines.secops.yara_l import yara_l_pipeline
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.types import (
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
    SigmaString,
    SpecialChars,
)

# A field name the backend may write into a query: dot-separated names made of ASCII letters,
# digits and underscores, each starting with a letter or underscore. The optional first
# part ("$event1.") is the event variable that the yara_l output pipeline puts in front
# of every field. Google's UDM search and YARA-L documentation describe no way to quote
# or escape a field name, so the backend rejects any other name instead of quoting it.
FIELD_NAME_PATTERN = re.compile(r"(?:\$[A-Za-z_][A-Za-z0-9_]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")

# Fields whose quoted string values are written without "nocase". This is the list of enumerated
# type names in udm_field_schema.json before it was regenerated in PR #67, and the backend
# compares a field's name with it. That comparison is a known bug: it misses an enum field
# whose name differs from its type's name, such as security_result.severity (type
# security_result.product_severity). The fix, deciding from the field's type, is tracked in
# issue #33. Until then this fixed list keeps every query the same as before the schema was
# regenerated, which added type names such as network.connection_state that are also field names.
NOCASE_EXEMPT_FIELDS = frozenset(
    {
        "asset.asset_type",
        "asset.deployment_status",
        "authentication.auth_type",
        "authentication.authentication_status",
        "authentication.mechanism",
        "cloud.cloud_environment",
        "dhcp.message_type",
        "dhcp.op_code",
        "file.file_type",
        "metadata.enrichment_state",
        "metadata.event_type",
        "network.application_protocol",
        "network.direction",
        "network.ip_protocol",
        "noun.platform",
        "permission.permission_type",
        "priority",
        "process.token_elevation_type",
        "reason",
        "reputation",
        "resource.resource_type",
        "role.type",
        "security_result.action",
        "security_result.alert_state",
        "security_result.association.association_type",
        "security_result.io_c_stats_type",
        "security_result.product_confidence",
        "security_result.product_priority",
        "security_result.product_severity",
        "security_result.security_category",
        "security_result.threat_status",
        "security_result.verdict_response",
        "security_result.verdict_type",
        "status",
        "threat_verdict",
        "user.account_type",
        "user.role",
        "verdict",
        "vulnerability.severity",
    }
)

# Where text from a rule's values is written into the query, so that a value can't close its
# quotes or its /.../ delimiters and add query syntax of its own:
# - a string value without wildcards: _string_literal, which writes it through quoted_string
#   (sigma/pipelines/secops/quoting.py);
# - a string value with wildcards: _regex_body and _anchored;
# - one value of a value list: SecOpsBackend.convert_value_for_in_expression (through
#   _regex_body for a value with wildcards);
# - a |re pattern: SecOpsBackend.convert_value_re, which keeps each backslash pair as written,
#   puts a backslash before a / or " that isn't already escaped, and adds a (?i) style prefix
#   for the |i, |m and |s flags;
# - a number: str() of the number, in convert_condition_field_eq_val_num and
#   convert_value_for_in_expression;
# - a |cidr value: SecOpsBackend.convert_condition_field_eq_val_cidr, which writes the network
#   in Python's notation and rejects an IPv6 scope ID.
# Every pattern reaches the query through _regex_literal, the only code that adds the /
# delimiters, and quoted strings and patterns are checked for line breaks (LINE_BREAK_CHARS in
# quoting.py).
#
# What Google documents, for both UDM search and YARA-L 2.0:
# - Quoted strings escape a backslash and a double quote with a backslash
#   (https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference).
# - A regular expression is written between forward slashes, /like this/, and runs on the
#   RE2 engine (same page). The page recommends anchoring patterns (/^pattern/), and its
#   unanchored examples, such as /winword.exe/, match part of a value. It doesn't say outright
#   that an unanchored pattern matches anywhere in the value; the backend assumes it does, as
#   the existing contains conversion always has, and adds ^ and $ for an exact match.
# - "//" starts a comment that runs to the end of the line, and "/*" starts a block comment
#   (same page, and https://docs.cloud.google.com/chronicle/docs/yara-l/expressions). So the
#   backend must never write an empty regex (//) or one whose pattern starts with "*".
# Neither page says how to write "/" inside a regex. The backend writes it as "\/", which RE2
# reads as a plain "/"; whether SecOps accepts it needs a test on a SecOps tenant.

# Characters that have a special meaning in a regular expression, plus the "/" delimiter.
# This is the set pySigma's SigmaString.to_regex() escapes (pySigma 2.2.0, sigma/types.py),
# with "/" added.
_REGEX_SPECIAL_CHARS = frozenset(".*+?^$[](){}\\|/")


def _string_literal(value: SigmaString, source: SigmaRuleLocation | None = None) -> str:
    """Write a value without wildcards as a double-quoted string, through quoted_string.

    A literal "*" or "?" is written as it is.
    """
    # The wildcard arguments are None because the value has none; a placeholder no pipeline
    # replaced raises pySigma's SigmaPlaceholderError. With no wildcards and nothing in
    # add_escaped, convert() returns the value's text unchanged, and quoted_string escapes it.
    return quoted_string(value.convert(wildcard_multi=None, wildcard_single=None), source)


def _regex_body(value: SigmaString) -> tuple[str, bool, bool]:
    """Turn a Sigma value with wildcards into an unanchored regular expression.

    Returns the pattern, and whether the value started and ended with a "*" wildcard. Those
    leading and trailing wildcards are left out of the pattern; the caller decides whether
    to anchor the other ends (see _anchored). Literal text has every regex special
    character and "/" escaped with a backslash; "*" becomes ".*" and "?" becomes ".".
    """
    parts = value.s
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
            pattern.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            pattern.append(".")
        else:
            # The same error SigmaString.convert() raises for a placeholder no pipeline replaced.
            raise SigmaPlaceholderError(f"Attempt to convert unhandled placeholder '{part.name}' into query.")
    return "".join(pattern), leading, trailing


def _anchored(pattern: str, leading: bool, trailing: bool) -> str:
    """Anchor a pattern from _regex_body so it matches the whole value, as the Sigma value does.

    "^" is added unless the value started with a "*" wildcard, and "$" unless it ended with
    one. A value made only of "*" wildcards matches anything and becomes "^", never an
    empty pattern.
    """
    if not pattern:
        return "^"
    return ("" if leading else "^") + pattern + ("" if trailing else "$")


def _regex_literal(pattern: str, source: SigmaRuleLocation | None = None) -> str:
    """Put a pattern between the / delimiters. This is the only place the backend adds them.

    An empty pattern would be written as "//" and a pattern starting with "*" as "/*", which
    both start a comment in UDM search and YARA-L, so both are rejected. A pattern whose last
    run of backslashes has an odd length is rejected too, because its last backslash would
    escape the closing "/".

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
    _check_no_line_break(pattern, source)
    if (len(pattern) - len(pattern.rstrip("\\"))) % 2 == 1:
        raise SigmaFeatureNotSupportedByBackendError(
            f"Regular expression {pattern!r} can't end in an unpaired backslash, because it would escape the closing /",
            source=source,
        )
    return f"/{pattern}/"


@dataclass
class ExpressionPair:
    positive: str | None
    negative: str | None


class SecOpsBackend(TextQueryBackend):
    """Google SecOps UDM backend.

    This backend converts Sigma rules into UDM queries with these considerations:
    - UDM search does not support IN operator, so we use eq_token with regex.
    - Forward slashes delimit regex in UDM, so values written inside a regex escape them.
    - UDM search is case-sensitive, so we add nocase operator when necessary.
    - In NOT operations, UDM matches only the first NOT condition, so we split
      NOT IN regex into multiple conditions.
    - NOT gives inconsistent results vs !=, so we use != instead of NOT.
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

    output_format_processing_pipeline: ClassVar[dict[str, ProcessingPipeline]] = {
        "default": ProcessingPipeline(),
        "yara_l": yara_l_pipeline(),
    }

    requires_pipeline: bool = True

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

    eq_expression: ClassVar[str] = "{field} {backend.eq_token} {value}"  # Expression for field = value
    ne_expression: ClassVar[str] = "{field} {backend.ne_token} {value}"  # Expression for field != value
    # {regex} is a whole /.../ literal from _regex_literal, delimiters included.
    re_not_expression: ClassVar[str] = "{field} != {regex} nocase"
    re_expression: ClassVar[str] = "{field} = {regex} nocase"
    re_escape_char: ClassVar[str] = "\\"
    re_escape: ClassVar[tuple[str]] = ('"', "/")

    compare_op_expression: ClassVar[str] = "{field} {operator} {value}"
    compare_operators: ClassVar[dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    field_null_expression: ClassVar[str] = '{field} = ""'
    field_exists_expression: ClassVar[str] = '{field} != ""'
    field_not_exists_expression: ClassVar[str] = '{field} = ""'

    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = True
    # {list} is a whole /.../ literal from _regex_literal, delimiters included.
    field_in_list_expression: ClassVar[str] = "{field} {op} {list} nocase"
    or_in_operator: ClassVar[str] = "="
    list_separator: ClassVar[str] = "|"

    # Used by convert_condition_field_eq_val_cidr: {value} is the network in Python's notation.
    cidr_expression: ClassVar[str] = 'net.ip_in_range_cidr({field}, "{value}")'

    def __init__(self, processing_pipeline=None, **kwargs):
        super().__init__(processing_pipeline, **kwargs)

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
        spaces, quotes, operators or brackets could add conditions of its own. This check
        runs whatever processing pipeline was used, including none.
        """
        if FIELD_NAME_PATTERN.fullmatch(field_name) is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field name {field_name!r} can't be used in a SecOps query: field names may contain only "
                "ASCII letters, digits and underscores, in dot-separated parts that don't start with a digit",
                source=source,
            )

    def escape_and_quote_field(self, field_name: str) -> str:
        """Check a field name before pySigma writes it into the query.

        pySigma 2.2.0 passes field names through this method for every condition type
        except CIDR, including both fields of a field reference (fieldref). The CIDR
        conversion writes the field name directly, so convert_condition_field_eq_val
        checks the name itself before dispatching.
        """
        self._check_field_name(field_name)
        return super().escape_and_quote_field(field_name)

    @contextmanager
    def _negated_expressions(self, negation: bool = False):
        """Context manager to temporarily swap expressions with their negated versions."""
        if not negation:
            yield
            return

        # Store original expressions
        original_expressions = {
            "eq_expression": self.eq_expression,
            "re_expression": self.re_expression,
        }

        # Swap to negated versions
        try:
            self.eq_expression = self.ne_expression
            self.re_expression = self.re_not_expression
            yield
        finally:
            # Restore original expressions
            self.eq_expression = original_expressions["eq_expression"]
            self.re_expression = original_expressions["re_expression"]

    def convert_condition(
        self, cond: ConditionType, state: ConversionState, parent_cond: ConditionType | None = None
    ) -> Any:
        """
        Convert query of Sigma rule into target data structure (usually query, see above).
        Dispatches to methods (see above) specialized on specific condition parse tree node objects.

        The state mainly contains the deferred list, which is used to collect query parts that are not
        directly integrated into the generated query, but added at a postponed stage of the conversion
        process after the conversion of the condition to a query is finished. This is done in the
        finalize_query method and must be implemented individually.
        """
        if isinstance(cond, ConditionOR):
            if self.decide_convert_condition_as_in_expression(cond, state):
                if isinstance(parent_cond, ConditionNOT):
                    return self.convert_condition_as_in_not_expression(cond, state)
                else:
                    return self.convert_condition_as_in_expression(cond, state)
            else:
                return self.convert_condition_or(cond, state)
        elif isinstance(cond, ConditionAND):
            if isinstance(parent_cond, ConditionNOT):
                return self.convert_condition_and(cond, state, negation=True)
            elif self.decide_convert_condition_as_in_expression(cond, state):
                return self.convert_condition_as_in_expression(cond, state)
            else:
                return self.convert_condition_and(cond, state)
        elif isinstance(cond, ConditionNOT):
            return self.convert_condition_not(cond, state)
        elif isinstance(cond, ConditionFieldEqualsValueExpression):
            negation = bool(isinstance(parent_cond, ConditionNOT))
            return self.convert_condition_field_eq_val(cond, state, negation)
        elif isinstance(cond, ConditionValueExpression):
            return self.convert_condition_val(cond, state)
        else:  # pragma: no cover
            raise TypeError("Unexpected data type in condition parse tree: " + cond.__class__.__name__)

    def convert_condition_field_eq_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState, negation: bool = False
    ) -> Any:
        """Conversion dispatcher of field = value conditions. Dispatches to value-specific methods."""
        # pySigma's CIDR conversion (convert_condition_field_eq_val_cidr in pySigma 2.2.0)
        # writes cond.field without calling escape_and_quote_field, so check the field name
        # here, before any value-specific method runs. A condition that pySigma builds during
        # conversion, such as one value of a windash expansion, has no "source" attribute.
        self._check_field_name(cond.field, source=getattr(cond, "source", None))
        enum_names = self._enum_names(cond.field)
        if enum_names is not None and self._is_enum_pattern(cond.value):
            return self._convert_enum_pattern(cond, enum_names, negation)
        with self._negated_expressions(negation):
            if isinstance(cond.value, SigmaCasedString):
                return self.convert_condition_field_eq_val_str_case_sensitive(cond, state)
            elif isinstance(cond.value, SigmaString):
                return self.convert_condition_field_eq_val_str(cond, state)
            elif isinstance(cond.value, SigmaNumber):
                return self.convert_condition_field_eq_val_num(cond, state)
            elif isinstance(cond.value, SigmaBool):
                return self.convert_condition_field_eq_val_bool(cond, state)
            elif isinstance(cond.value, SigmaRegularExpression):
                return self.convert_condition_field_eq_val_re(cond, state)
            elif isinstance(cond.value, SigmaCIDRExpression):
                return self.convert_condition_field_eq_val_cidr(cond, state)
            elif isinstance(cond.value, SigmaCompareExpression):
                return self.convert_condition_field_compare_op_val(cond, state)
            elif isinstance(cond.value, SigmaFieldReference):
                return self.convert_condition_field_eq_field(cond, state)
            elif isinstance(cond.value, SigmaNull):
                return self.convert_condition_field_eq_val_null(cond, state)
            elif isinstance(cond.value, SigmaQueryExpression):
                return self.convert_condition_field_eq_query_expr(cond, state)
            elif isinstance(cond.value, SigmaExists):
                return self.convert_condition_field_eq_val_exists(cond, state)
            elif isinstance(cond.value, SigmaExpansion):
                return self.convert_condition_field_eq_expansion(cond, state)
            else:  # pragma: no cover
                raise TypeError("Unexpected value type class in condition parse tree: " + cond.value.__class__.__name__)

    def convert_condition_or(
        self, cond: ConditionOR, state: ConversionState, negation: bool = False
    ) -> str | DeferredQueryExpression:
        """Conversion of OR conditions."""
        try:
            if (
                self.token_separator == self.or_token
            ):  # don't repeat the same thing triple times if separator equals or token
                joiner = self.or_token
            else:
                joiner = self.token_separator + self.or_token + self.token_separator

            converted = joiner.join(
                converted
                for converted in (
                    (
                        self.convert_condition(arg, state, parent_cond=cond.parent)
                        if self.compare_precedence(cond, arg) or negation
                        else self.convert_condition_group(arg, state)
                    )
                    for arg in cond.args
                )
                if converted is not None and not isinstance(converted, DeferredQueryExpression)
            )

            # Don't group OR conditions if they do not have a parent, i.e. we are at te root level of a detection
            # See backend test `test_secops_or_expression_parens` for example
            if cond.parent is None:
                return converted
            return self.group_expression.format(expr=converted)

        except TypeError as err:  # pragma: no cover
            raise NotImplementedError("Operator 'or' not supported by the backend") from err

    def convert_condition_and(
        self, cond: ConditionAND, state: ConversionState, negation: bool = False
    ) -> str | DeferredQueryExpression:
        """Conversion of AND conditions."""
        try:
            if (
                self.token_separator == self.and_token
            ):  # don't repeat the same thing triple times if separator equals and token
                joiner = self.and_token
            else:
                joiner = self.token_separator + self.and_token + self.token_separator

            converted_parts = [
                converted
                for converted in (
                    (
                        self.convert_condition(arg, state, parent_cond=cond.parent)
                        if self.compare_precedence(cond, arg) or negation or isinstance(arg, ConditionNOT)
                        else self.convert_condition_group(arg, state)
                    )
                    for arg in cond.args
                )
                if converted is not None and not isinstance(converted, DeferredQueryExpression)
            ]
            converted = joiner.join(converted_parts)
            return converted

        except TypeError as err:  # pragma: no cover
            raise NotImplementedError("Operator 'and' not supported by the backend") from err

    def convert_condition_not(self, cond: ConditionNOT, state: ConversionState) -> str | DeferredQueryExpression:
        """Conversion of NOT conditions."""
        arg = cond.args[0]
        try:
            # If the argument is an AND condition, we don't want to add extra parentheses
            # since the convert_condition_and method will handle the grouping
            expr = self.convert_condition(arg, state, parent_cond=cond)

            if isinstance(expr, DeferredQueryExpression):
                return expr.negate()
            return expr
        except TypeError as err:  # pragma: no cover
            raise NotImplementedError("Operator 'not' not supported by the backend") from err

    def _convert_field_eq_str(
        self, cond: ConditionFieldEqualsValueExpression, case_sensitive: bool
    ) -> str | DeferredQueryExpression:
        """Write a field = string value condition, with = or != depending on negation.

        A value without wildcards is written as a quoted string. A value with wildcards is
        written as a regular expression anchored the way the Sigma value is (see _anchored),
        so startswith becomes /^abc/, endswith /abc$/, contains /abc/ and a*b /^a.*b$/.
        Case-insensitive matching adds "nocase", except on a quoted string for a field in
        NOCASE_EXEMPT_FIELDS.
        """
        value = cast(SigmaString, cond.value)
        source = getattr(cond, "source", None)
        field_text = self.escape_and_quote_field(cond.field)
        if value.contains_special():
            literal = _regex_literal(_anchored(*_regex_body(value)), source)
            nocase = not case_sensitive
        else:
            literal = _string_literal(value, source)
            # Leave out nocase on the fields in NOCASE_EXEMPT_FIELDS (meant to be the enum
            # fields; see issue #33). The event variable prefix of YARA-L ("$event1.") isn't
            # part of the UDM field name.
            field = cond.field
            if field.startswith("$"):
                field = field.split(".", 1)[1]
            nocase = not case_sensitive and field not in NOCASE_EXEMPT_FIELDS
        query = self.eq_expression.format(field=field_text, value=literal, backend=self)
        return query + " nocase" if nocase else query

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = string value expressions (see _convert_field_eq_str)."""
        return self._convert_field_eq_str(cond, case_sensitive=False)

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of case-sensitive (|cased) field = string value expressions.

        The same as the case-insensitive conversion, without "nocase". This replaces pySigma's
        version, which puts a quoted string inside the regex templates.
        """
        return self._convert_field_eq_str(cond, case_sensitive=True)

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field matches regular expression (|re) value expressions.

        The same as pySigma 2.2.0's version, except that the escaped pattern goes through
        _regex_literal, which adds the / delimiters and rejects the patterns it can't write: see
        its docstring.
        """
        cond_value = cast(SigmaRegularExpression, cond.value)
        return self.re_expression.format(
            field=self.escape_and_quote_field(cond.field),
            regex=_regex_literal(self.convert_value_re(cond_value, state), getattr(cond, "source", None)),
            **self.get_flag_template(cond_value),
        )

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field matches CIDR (|cidr) value expressions.

        The same as pySigma 2.2.0's version for a backend with a cidr_expression template,
        except that a network with an IPv6 scope ID is rejected. Python's ipaddress module
        accepts almost any text after the "%" of a scope ID and keeps it in str(network), so
        the scope ID could close the template's quotes. Other networks are written as digits,
        hex digits, ".", ":" and "/".
        """
        cidr = cast(SigmaCIDRExpression, cond.value)
        source = getattr(cond, "source", None)
        # The rule's text, which can carry a line break only inside a scope ID.
        _check_no_line_break(cidr.cidr, source)
        if isinstance(cidr.network, IPv6Network) and cidr.network.network_address.scope_id is not None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"CIDR value {cidr.cidr!r} has an IPv6 scope ID (the part after '%'), which the SecOps backend can't "
                "write into a query",
                source=source,
            )
        return self.cidr_expression.format(field=cond.field, value=str(cidr.network))

    _KEYWORD_ERROR: ClassVar[str] = (
        "Keyword searches (values without a field name) aren't supported by the SecOps backend"
    )

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Keywords are rejected: the backend has no way to search every field for a value."""
        raise NotImplementedError(self._KEYWORD_ERROR)

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Keywords are rejected (see convert_condition_val_str)."""
        raise NotImplementedError(self._KEYWORD_ERROR)

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Keywords are rejected (see convert_condition_val_str)."""
        raise NotImplementedError(self._KEYWORD_ERROR)

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field = number value expressions
        Override to add
        """
        try:
            return (
                self.escape_and_quote_field(cond.field)
                + self.token_separator
                + self.eq_token
                + self.token_separator
                + str(cond.value)
            )
        except TypeError as err:  # pragma: no cover
            raise NotImplementedError(
                "Field equals numeric value expressions are not supported by the backend."
            ) from err

    def _enum_names(self, field: str) -> list[str] | None:
        """The names of the enum a field holds, or None if it isn't an enum field."""
        return udm_enum_values(field, self.udm_schema)

    @staticmethod
    def _is_enum_pattern(value: Any) -> bool:
        """Whether a value is one that matches by pattern: a |re value, or a string with wildcards."""
        return isinstance(value, SigmaRegularExpression) or (
            isinstance(value, SigmaString) and value.contains_special()
        )

    @staticmethod
    def _enum_matches(value: SigmaString | SigmaRegularExpression, names: list[str]) -> list[str]:
        """The enum names that a pattern value matches.

        YARA-L and UDM search can't compare an enum field with a regular expression, so the
        backend matches the pattern against the enum's names itself. Matching is
        case-insensitive, as the "nocase" the backend writes after other patterns is, unless the
        value is |cased. A |re value matches anywhere in the name, as it does in a query. A string
        with wildcards must match the whole name.
        """
        if isinstance(value, SigmaRegularExpression):
            pattern = str(value.regexp)
            flags = {SigmaRegularExpression.sigma_to_re_flag[flag] for flag in value.flags}
            prefix = "".join(sorted(flags | {"i"}))
        else:
            pattern = _anchored(*_regex_body(value))
            prefix = "" if isinstance(value, SigmaCasedString) else "i"
        # pySigma has already checked a |re pattern with RE2, and _regex_body builds a valid one.
        compiled = re2.compile(f"(?{prefix}){pattern}" if prefix else pattern)
        return [name for name in names if compiled.search(name)]

    def _enum_expression(self, field: str, names: list[str], negation: bool, source) -> str:
        """Write the names as separate comparisons: OR for equality, AND for inequality.

        Compared with a quoted string, an enum field takes neither a regular expression nor
        "nocase". Negation turns each "=" into "!=" and each OR into AND, which is
        what not (a or b) means.
        """
        if not names:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The pattern matches no name of the enum that field {field!r} holds, so the backend can't "
                "write it: UDM search and YARA-L don't allow a regular expression on an enum field",
                source=source,
            )
        template = self.ne_expression if negation else self.eq_expression
        field_text = self.escape_and_quote_field(field)
        joiner = self.token_separator + (self.and_token if negation else self.or_token) + self.token_separator
        parts = [
            template.format(field=field_text, value=quoted_string(name, source), backend=self)
            for name in dict.fromkeys(names)
        ]
        expression = joiner.join(parts)
        return self.group_expression.format(expr=expression) if len(parts) > 1 else expression

    def _convert_enum_pattern(self, cond: ConditionFieldEqualsValueExpression, names: list[str], negation: bool) -> str:
        """Conversion of a pattern value (|re or wildcards) on an enum field: see _enum_matches."""
        source = getattr(cond, "source", None)
        matches = self._enum_matches(cast(SigmaString | SigmaRegularExpression, cond.value), names)
        return self._enum_expression(cond.field, matches, negation, source)

    def _convert_enum_list(self, args: list[Any], names: list[str], negation: bool) -> str:
        """Conversion of a value list on an enum field: the values become separate comparisons.

        A value without wildcards is compared as it is; a value with wildcards stands for the
        enum names it matches (see _enum_matches).
        """
        first = cast(ConditionFieldEqualsValueExpression, args[0])
        source = getattr(first, "source", None)
        self._check_field_name(first.field, source=source)
        values: list[str] = []
        for arg in args:
            value = arg.value
            if not isinstance(value, SigmaString):
                value = SigmaString.from_str(str(value))
            if value.contains_special():
                values.extend(self._enum_matches(value, names))
            else:
                values.append(value.convert(wildcard_multi=None, wildcard_single=None))
        return self._enum_expression(first.field, values, negation, source)

    def convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field in value list conditions.

        Overridden since UDM doesn't support IN operator - we use eq_token with regex.
        The values are joined with "|" into one regex (see convert_value_for_in_expression).
        """

        # Check here, where the condition's source location is known, so the error names
        # the rule file; escape_and_quote_field is the fallback and has no location.
        first_arg = cast(ConditionFieldEqualsValueExpression, cond.args[0])
        self._check_field_name(first_arg.field, source=getattr(first_arg, "source", None))
        enum_names = self._enum_names(first_arg.field)
        if enum_names is not None and isinstance(cond, ConditionOR):
            return self._convert_enum_list(cond.args, enum_names, negation=False)
        return self.field_in_list_expression.format(
            field=self.escape_and_quote_field(first_arg.field),
            op=self.or_in_operator if isinstance(cond, ConditionOR) else self.and_in_operator,
            list=_regex_literal(
                self.list_separator.join(
                    self.convert_value_for_in_expression(cast(SigmaString | SigmaNumber, arg.value), state)
                    for arg in cond.args
                ),
                getattr(first_arg, "source", None),
            ),
        )

    def convert_condition_as_in_not_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Conversion of field in value list conditions for NOT expressions.

        Overridden since UDM doesn't support IN operator - we use eq_token with regex.
        We also separate each expression with AND instead of using | regex in one expression.
        """
        # Check here so the error carries the rule's source location (see the in-list method).
        first_arg = cast(ConditionFieldEqualsValueExpression, cond.args[0])
        self._check_field_name(first_arg.field, source=getattr(first_arg, "source", None))
        enum_names = self._enum_names(first_arg.field)
        if enum_names is not None:
            return self._convert_enum_list(cond.args, enum_names, negation=True)
        joiner = self.token_separator + self.and_token + self.token_separator
        converted = [
            self.re_not_expression.format(
                field=self.escape_and_quote_field(first_arg.field),
                regex=_regex_literal(
                    self._negated_list_pattern(cast(SigmaString | SigmaNumber, arg.value), state),
                    getattr(arg, "source", None),
                ),
            )
            for arg in cond.args
        ]

        return self.group_expression.format(expr=joiner.join(converted))

    def _negated_list_pattern(self, value: SigmaString | SigmaNumber, state: ConversionState) -> str:
        """The pattern for one value of a negated value list, which gets a regex of its own.

        convert_value_for_in_expression returns an empty pattern for an empty string or a value
        made only of "*" wildcards, which would be written as "//", the start of a comment. An
        empty string matches only an empty value ("^$"); a value of only "*" wildcards matches
        anything ("^", as _anchored writes it).
        """
        pattern = self.convert_value_for_in_expression(value, state)
        if pattern == "":
            return "^" if isinstance(value, SigmaString) and value.contains_special() else "^$"
        return pattern

    def convert_value_for_in_expression(self, value: SigmaString | SigmaNumber, state: ConversionState) -> str:
        """Write one value of a value list as part of a regular expression, without delimiters.

        SecOps has no IN operator, so the values of a list are joined with "|" into one regex
        (or, when negated, each becomes its own regex). The caller adds the delimiters with
        _regex_literal.

        - A value with wildcards is converted by _regex_body, without anchors.
        - A value without wildcards keeps the escaping the backend has always used (a
          backslash before backslashes, double quotes and literal "*" and "?"; other regex
          special characters aren't escaped), plus a backslash before "/" so the value can't
          close the regex.
        """
        # pySigma 2.2.0's decide_convert_condition_as_in_expression only builds value lists
        # whose values are all strings or numbers, which is why the callers can cast.
        if not isinstance(value, SigmaString):
            value = SigmaString.from_str(str(value))
        if value.contains_special():
            return _regex_body(value)[0]
        return value.convert(escape_char="\\", wildcard_multi="*", wildcard_single="?", add_escaped='"\\/')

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
        """
        backend_query = self.__getattribute__("finalize_query_" + output_format)(rule, query, index, state)

        return backend_query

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
        return query

    def finalize_output_yara_l(self, queries: list[Any]) -> Any:
        """
        Finalize output. Dispatches to format-specific method.
        """
        return queries
