import datetime
import json
import re
import uuid
from collections.abc import Iterable, Sequence
from enum import Enum
from importlib import resources
from typing import Any

from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops.event_types import event_source_of, log_types, product_event_types
from sigma.pipelines.secops.exclusions import TableExclusion, exclusion_of
from sigma.pipelines.secops.field_types import is_repeated, strip_event_variable, udm_field_type
from sigma.pipelines.secops.grouping import has_no_bare_or
from sigma.pipelines.secops.quoting import quoted_string
from sigma.pipelines.secops.yara_l_sections import (
    MAX_OUTCOME_VARIABLES,
    METADATA_NAMES,
    event_lines,
    event_variable,
    exclusion_condition,
    exclusion_lines,
    exclusion_match_line,
    field_values_line,
    field_variable_fits,
    metadata_field,
    risk_score_line,
    sections_text,
    without_literals,
)
from sigma.processing.postprocessing import QueryPostprocessingTransformation
from sigma.rule import (
    SigmaLevel,
    SigmaRelated,
    SigmaRelatedItem,
    SigmaRelatedType,
    SigmaRule,
    SigmaRuleTag,
    SigmaStatus,
)

# The bundled UDM field schema, for the kinds of the fields the outcome: section lists.
_UDM_SCHEMA: dict[str, Any] = json.loads(
    resources.files("sigma.pipelines.secops").joinpath("udm_field_schema.json").read_text(encoding="utf-8")
)

# The kinds of UDM field (field_types.py) whose values the outcome: section lists. Outcome field kinds:
# written for string, number and enum fields; left out for bool, message, grouped, other and unmapped fields. Bool is
# left out because a tenant check (#55) found that array_distinct of a bool field doesn't compile, and a bare
# assignment fails on a repeated field, which the backend doesn't look up here. tests/test_outcome_field_kinds.py
# checks every description of these kinds against this set.
_OUTCOME_FIELD_KINDS = frozenset({"string", "number", "enum"})

# The part before a grouped alias in the UDM field list's spelling, grouped.hash (#148).
_GROUPED_PREFIX = "grouped."

# What an error calls a name in the condition on each field of METADATA_NAMES.
_METADATA_NOUNS = ("SecOps log type", "kind of product log", "name of a product's event", "UDM event type")

# In the events: lines, without the text of their strings and regular expressions: a field of the event, with the "any"
# or "all" in front of it, if any, and the name of a data table or reference list, with the "in" in front of it, if any.
_NAMED_FIELD = re.compile(r"(?P<modifier>\b(?:any|all)\s+)?\$event1\.(?P<field>\w+(?:\.\w+)*)", re.I)
_NAMED_LIST = re.compile(r"(?P<lookup>\bin\s+(?:(?:regex|cidr)\s+)?)?%(?P<name>[\w.]+)", re.I)

# Characters a YARA-L rule name is built from. Google's YARA-L documentation gives no character
# set for rule names, only examples such as "rule failed_logins_from_new_location {"
# (https://docs.cloud.google.com/chronicle/docs/yara-l/meta-syntax) and
# "rule DailyFailedLoginAttempts" (https://docs.cloud.google.com/chronicle/docs/yara-l/getting-started),
# so the name is limited to lower-case ASCII letters, digits and underscores, starting with a
# letter or underscore.
# A SecOps tenant accepted such names up to 100 characters long, including ones that match a function
# name (#55). A second rule with the same name fails to save there, and nothing here makes names unique.
_RULE_NAME_OTHER_CHARS = re.compile(r"[^a-z0-9_]+")
_RULE_NAME_PREFIX = "sigma_"

# MITRE ATT&CK enterprise tactic IDs by Sigma tag name, for the meta: "tactic" line.
# - The first 12 entries are the slugs in the Sigma tags appendix, under "attack":
#   https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md
# - The other four slugs are ones SigmaHQ's rules use, taken from MITRE's enterprise tactics page
#   (https://attack.mitre.org/tactics/enterprise/). Three are tactics the appendix leaves out: reconnaissance
#   (TA0043), resource-development (TA0042) and defense-impairment (TA0112). "stealth" is MITRE's current name
#   for TA0005, which the appendix still calls defense-evasion, so both slugs map to TA0005.
ATTACK_TACTIC_IDS: dict[str, str] = {
    "initial-access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005",
    "credential-access": "TA0006",
    "discovery": "TA0007",
    "lateral-movement": "TA0008",
    "collection": "TA0009",
    "exfiltration": "TA0010",
    "command-and-control": "TA0011",
    "impact": "TA0040",
    "reconnaissance": "TA0043",
    "resource-development": "TA0042",
    "stealth": "TA0005",
    "defense-impairment": "TA0112",
}

# A technique or sub-technique ID, such as t1059 or t1059.001. [0-9], not \d, which also matches digits of
# other scripts.
_ATTACK_TECHNIQUE = re.compile(r"t[0-9]{4}(\.[0-9]{3})?")


class PrependMetadataPostprocessingTransformation(QueryPostprocessingTransformation):
    """Put the rule's metadata conditions in front of its query: its product's log types (#114), the kind of that
    product's log (#129), the names an EDR product gives its events (#215) and its event types.

    In the default format the result is "<log types> AND <kind of log or names of events> AND <event types> AND
    <query>", without the conditions the rule doesn't have. Several names in one condition are joined with OR in
    parentheses, and a single one has none. The query is put in parentheses unless the backend recorded that its exact
    text has no OR outside parentheses (grouping.py, #102), so an OR in the query can't group with the conditions. For
    YARA-L output the conditions and the query are written on lines of their own, separated by blank lines, for
    YaraLPostprocessingTransformation's events: section.
    """

    def apply(self, rule: SigmaRule, query: str) -> str:  # type: ignore
        yara_l = self._pipeline.state.get("output_format", "default") == "yara_l"
        conditions = self.metadata_conditions(rule, 1 if yara_l else None)
        if yara_l:
            return "\n\n".join([*conditions, query])
        if not conditions:
            # Nothing applies (for example an unmapped log source): write the query as it is, as with
            # prepend_metadata=False.
            return query
        if not has_no_bare_or(rule, query):
            query = f"({query})"
        return " AND ".join([*(f"({part})" if " OR " in part else part for part in conditions), query])

    @classmethod
    def metadata_conditions(cls, rule: SigmaRule, event: int | None) -> list[str]:
        """Write the conditions that go in front of the rule's query: its log types, the kind of its product's log, the
        names an EDR product gives its events, then its event types, each left out when the rule has none. This is the
        only code that writes them.

        A condition is metadata.event_type = "A" OR metadata.event_type = "B", without parentheses around it. event is
        the number of the YARA-L event variable to put in front of each field, or None for the default format. The
        backend calls this for each rule that a correlation rule refers to.

        The event types are in the rule's event_types custom attribute. Those that belong to names of events are only in
        its EventSource (SetRuleEventSourceTransformation).
        """
        values_of: dict[str, object] = dict.fromkeys(METADATA_NAMES, ())
        values_of["metadata.log_type"] = log_types(rule)
        values_of["metadata.product_event_type"] = product_event_types(rule)
        source = event_source_of(rule)
        if "event_types" in rule.custom_attributes:
            values_of["metadata.event_type"] = rule.custom_attributes["event_types"]
        elif source is not None and source.event_names is not None:
            values_of["metadata.event_type"] = source.event_types
            values_of[source.event_names.field] = source.event_names.names
        conditions: list[str] = []
        for (name, allowed), noun in zip(METADATA_NAMES.items(), _METADATA_NOUNS, strict=True):
            field = name if event is None else metadata_field(event_variable(event), name)
            names = cls._checked_names(values_of[name], allowed, noun)
            conditions.append(" OR ".join(f'{field} = "{value}"' for value in names))
        return [condition for condition in conditions if condition]

    @staticmethod
    def _checked_names(value: object, allowed: re.Pattern[str], noun: str) -> list[str]:
        """Return the names sorted and without repeats, or raise if allowed doesn't match the whole of each. noun is
        what the error calls a name.

        For event types this is the second check, after the pipeline's own check against the UDM enum, because the names
        are written between quotes. A bare string counts as one name. The sort makes the output independent of Python's
        string hashing (#3).
        """
        if isinstance(value, str):
            names: list[object] = [value]
        elif isinstance(value, list | tuple | set | frozenset):
            names = list(value)
        else:
            raise SigmaTransformationError(f"Invalid {noun}s: {value!r}")
        checked: set[str] = set()
        for name in names:
            if not isinstance(name, str) or not allowed.fullmatch(name):
                raise SigmaTransformationError(f"Invalid {noun}: {name!r}")
            checked.add(name)
        return sorted(checked)


# Name of the plain Python attribute that holds the sections the backend wrote for a correlation rule. It is not a
# custom attribute, because a rule file can set any custom attribute.
_CORRELATION_BODY_ATTRIBUTE = "_secops_correlation_body"


def record_correlation_body(rule: SigmaCorrelationRule, body: str) -> None:
    """Record the events:, match:, outcome: and condition: sections the backend wrote for a correlation rule (#97)."""
    setattr(rule, _CORRELATION_BODY_ATTRIBUTE, body)


def outcome_field_lines(
    fields: Iterable[tuple[int, str]],
    room: int,
    taken: set[str],
    left_out: Iterable[tuple[int, str]] = (),
    several_events: bool = False,
) -> list[str]:
    """Return the outcome: lines that list the values of fields, each given as its event's number and its name without
    the event variable (#116).

    Each becomes $field_<name> = array_distinct($event<n>.<field>), in the order given, or $field_<name>_event<n> in a
    rule with several_events. Outcome field kinds:
    written for string, number and enum fields; left out for bool, message, grouped, other and unmapped
    fields ("other" includes timestamps; "grouped" is a name such as "ip"; "unmapped" is a name the schema
    doesn't have). A tenant check (#55) compiled array_distinct on the enum field network.ip_protocol and rejected it
    on the bool field network.is_proxy. A field whose variable name, with any suffix it would need, would be
    longer than MAX_VARIABLE_NAME_LENGTH is left out too, and so is a field listed again or named in left_out.
    grouped.<alias> (such as grouped.hash) counts as the grouped field <alias> and is left out too (#148).

    At most room lines are returned. taken holds the variable names already used in the rule.
    """
    lines: list[str] = []
    seen = set(left_out)
    for event, name in fields:
        if len(lines) >= room:
            break
        field_type = udm_field_type(name, _UDM_SCHEMA)
        if (event, name) in seen or field_type is None or field_type.kind not in _OUTCOME_FIELD_KINDS:
            continue
        if name.startswith(_GROUPED_PREFIX) and name.removeprefix(_GROUPED_PREFIX) in _UDM_SCHEMA["GroupedFields"]:
            # grouped.<alias> is a string field in the schema, but it finds no events on a tenant (#55, G8, G9).
            # The secops_udm pipeline renames it to <alias> (#148), a grouped field; without that pipeline it is
            # left out here as a grouped field is.
            continue
        if not field_variable_fits(name, taken, event, several_events):
            continue
        seen.add((event, name))
        lines.append(field_values_line(event, name, taken, several_events))
    return lines


class YaraLPostprocessingTransformation(QueryPostprocessingTransformation):
    """Wrap a query in a YARA-L 2.0 rule: the rule name, a meta: block, events:, outcome: when it has lines, and
    condition:.

    When the backend handed over a data table exclusion (exclusions.py, #195), events: also has its join, the rule has
    a match: section, and condition: needs the table to have no joined row. An exclusion that wouldn't cover all the
    values of its field next to this query is refused (_check_exclusion_fits).

    For a correlation rule (#97) the "query" is the text of the sections after meta:, which the backend has already
    laid out and recorded with record_correlation_body. It is written only when it is exactly the recorded text, so a
    conversion callback or another postprocessing step that changes it gives an error. meta: comes from the
    correlation rule alone.

    Apart from the query, which the backend has already written, text from the rule reaches the
    output in three places only: the rule name, built by _rule_name, the meta values, each
    written by _meta_line, and the field names in outcome:, each written by event_field
    (yara_l_sections.py) only for a field of the UDM schema. Outcome field kinds: written for
    string, number and enum fields; left out for bool, message, grouped, other and unmapped fields.
    _meta_line writes only text, so each key's value is checked and turned into text first, and a
    value of a type its key can't write raises SigmaTransformationError naming the field. For a
    text, date, id, status or level key the type is checked before whether the value is empty,
    so a falsy value of the wrong type (0, False, [] or {}) raises instead of leaving the line out. An empty
    list is valid for a list key and leaves its line out.
    """

    # The item types of a list of text or numbers (references, falsepositives). A bool is excluded in _list_field.
    _TEXT_OR_NUMBER: tuple[type, ...] = (str, int, float)

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: str) -> str:  # type: ignore
        name = self._rule_name(rule.title, rule.source)

        if isinstance(rule, SigmaCorrelationRule):
            sections = self._correlation_sections(rule, query)
            meta_block = self._meta_block(rule)
        else:
            events = self._grouped_predicates(rule, query)
            meta_block = self._meta_block(rule)
            exclusion = exclusion_of(rule)
            fields = self._list_field(rule, "fields", (str,), "strings")
            outcome = self._outcome_lines(rule, fields, aggregated=exclusion is not None)
            if exclusion is None:
                sections = sections_text(events, [event_variable(1)], outcome=outcome)
            else:
                self._check_exclusion_fits(events, exclusion)
                events += exclusion_lines(1, exclusion)
                condition = exclusion_condition(1, exclusion, [*events, *outcome])
                sections = sections_text(events, [condition], match=[exclusion_match_line()], outcome=outcome)
        return f"rule {name} {{\n  meta:\n{meta_block}\n\n{sections}\n}}"

    @staticmethod
    def _correlation_sections(rule: SigmaCorrelationRule, query: object) -> str:
        """Return the sections the backend recorded for a correlation rule, or raise when query isn't that text."""
        body: object = getattr(rule, _CORRELATION_BODY_ATTRIBUTE, None)
        if not isinstance(body, str) or not isinstance(query, str) or query != body:
            raise SigmaTransformationError(
                "The text of the correlation rule isn't what the SecOps backend wrote, so it can't be put in a YARA-L "
                "rule: a conversion callback or a postprocessing step of a pipeline must leave it unchanged"
            )
        return body

    def _meta_block(self, rule: SigmaRule | SigmaCorrelationRule) -> str:
        """Return the lines of the meta: block, from the rule's own fields."""
        meta: list[tuple[str, object]] = [("rule_name", rule.title)]
        rule_id = self._id_value(rule)
        if rule_id:
            meta.append(("id", rule_id))
        related = self._related_value(rule)
        if related:
            meta.append(("related", related))
        sigma_name = self._text_field(rule, "name")
        if sigma_name:
            meta.append(("name", sigma_name))
        # pySigma gives a rule with no taxonomy the value "sigma", so that value says nothing.
        taxonomy = self._text_field(rule, "taxonomy")
        if taxonomy and taxonomy != "sigma":
            meta.append(("taxonomy", taxonomy))
        # The type is checked first, so a falsy wrong value (false, 0, [], {}) raises rather than being dropped.
        status = self._enum_field(rule, "status", SigmaStatus, "status").lower()
        if status:
            meta.append(("status", status))
        description = self._text_field(rule, "description")
        if description:
            meta.append(("description", description))
        rule_license = self._text_field(rule, "license")
        if rule_license:
            meta.append(("license", rule_license))
        author = self._text_field(rule, "author")
        if author:
            meta.append(("author", author))
        references = self._list_field(rule, "references", self._TEXT_OR_NUMBER, "strings or numbers")
        if references:
            meta.append(("reference", ", ".join(str(item) for item in references)))
        date = self._date_field(rule, "date")
        if date:
            meta.append(("date", date))
        modified = self._date_field(rule, "modified")
        if modified:
            meta.append(("modified", modified))
        tags = self._list_field(rule, "tags", (SigmaRuleTag, str), "tags or strings")
        if tags:
            meta.append(("tags", ", ".join(str(tag) for tag in tags)))
        severity = self._enum_field(rule, "level", SigmaLevel, "level").capitalize()
        if severity:
            meta.append(("severity", severity))
        tactics, techniques = self._attack_ids(tags)
        if tactics:
            meta.append(("tactic", ", ".join(tactics)))
        if techniques:
            meta.append(("technique", ", ".join(techniques)))
        fields = self._list_field(rule, "fields", (str,), "strings")
        if fields:
            meta.append(("fields", ", ".join(str(item) for item in fields)))
        false_positives = self._list_field(rule, "falsepositives", self._TEXT_OR_NUMBER, "strings or numbers")
        if false_positives:
            meta.append(("false_positives", ", ".join(str(item) for item in false_positives)))
        scope = self._list_field(rule, "scope", (str,), "strings")
        if scope:
            meta.append(("scope", ", ".join(str(item) for item in scope)))

        return "\n".join(self._meta_line(key, value, rule.source) for key, value in meta)

    @staticmethod
    def _check_exclusion_fits(events: Sequence[str], exclusion: TableExclusion) -> None:
        """Refuse a data table exclusion that the events: lines of the query would make look at only some values.

        Conditions that name a repeated field without "any" or "all" are tested on one entry of its list at a time, and
        one entry must meet them all (https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields). The join is
        such a condition. So next to "$event1.target.ip in %bad.ip" it would see only the addresses that are in bad.ip,
        and an event with another address, one that the exclusion lists, would be reported. The same goes for another
        field inside the same repeated message.

        A data table may be named in the query only after "in". Anything else, such as "$event1.principal.hostname =
        %table.column", which only a pipeline's own text can hold, is a second join. If it is on the same table, a row
        must match both, and #table = 0 would then hold for an event that the exclusion lists.

        The lines are read as text, because a pipeline's query expression and a conversion callback can write any.
        """
        parts = exclusion.field.split(".")
        prefixes = [".".join(parts[:count]) for count in range(1, len(parts) + 1)]
        shared = next((prefix for prefix in prefixes if is_repeated(prefix, _UDM_SCHEMA)), exclusion.field)
        for line in map(without_literals, events):
            for named in _NAMED_FIELD.finditer(line):
                field = named["field"]
                if named["modifier"] is None and f"{field}.".startswith(f"{shared}."):
                    raise SigmaFeatureNotSupportedByBackendError(
                        f"The rule can't leave out events by the field {exclusion.field!r} with a data table, because "
                        f"another condition of the rule, on {field!r}, is tested on one value of {shared!r} at a time. "
                        "The exclusion would then look only at the values that meet that condition"
                    )
            for named in _NAMED_LIST.finditer(line):
                if named["lookup"] is None:
                    raise SigmaFeatureNotSupportedByBackendError(
                        f"The rule can't leave out events by the field {exclusion.field!r} with a data table, because "
                        f"another condition of the rule already joins %{named['name']}. The backend writes only one "
                        "join in a rule"
                    )

    @staticmethod
    def _outcome_lines(rule: SigmaRule, fields: Sequence[object], aggregated: bool = False) -> list[str]:
        """Return the lines of the outcome: section, which may be none (#116).

        - $risk_score comes first, from the rule's level (RISK_SCORES in yara_l_sections.py). Only a level pySigma
          holds as one of its five SigmaLevel values gets one. A rule with no level, or with a level held as text
          (an unknown level kept with collect_errors=True, or text such as "high" assigned to a parsed rule), gets
          none, so SecOps's default applies; the text is still written to the meta "severity" line.
        - Then each of the rule's fields, as the pipeline's field mapping left them (with $event1. in front),
          becomes a line of outcome_field_lines, which says which fields are left out. Left-out fields stay in the
          meta "fields" line.
        - Google allows at most 20 outcome variables (MAX_OUTCOME_VARIABLES), $risk_score included, so fields
          after that are left out too.

        fields is the value _list_field returned for "fields", already checked to hold only strings. aggregated is
        for a rule with a match: section, where each outcome variable must be an aggregation (risk_score_line).
        """
        lines: list[str] = []
        if isinstance(rule.level, SigmaLevel):
            lines.append(risk_score_line(rule.level, aggregated))
        names = ((1, strip_event_variable(str(item))) for item in fields)
        lines.extend(outcome_field_lines(names, MAX_OUTCOME_VARIABLES - len(lines), set()))
        return lines

    @staticmethod
    def _grouped_predicates(rule: SigmaRule, query: str) -> list[str]:
        """Return the lines of the events: section: the metadata conditions, if any, then the query.

        PrependMetadataPostprocessingTransformation writes each metadata condition, a blank line (two line feeds) after
        each, and the query. With prepend_metadata=False, or when no condition applies, there is only the query. The
        parts are handed to event_lines (yara_l_sections.py), which decides which lines need parentheses (#102):
        the query line has none only when the backend recorded that its exact text has no OR outside parentheses
        (grouping.py). Any other text keeps them, including one that a callback or another postprocessing step
        changed, and every query when this step runs without the SecOps backend.

        What stands in front of the query must be exactly the conditions PrependMetadataPostprocessingTransformation
        writes for this rule. Anything else means that a step or a callback added a blank line, or changed, added or
        removed a condition, and this raises instead of writing lines that could change what the query means.
        """
        *conditions, text = query.split("\n\n")
        if conditions and conditions != PrependMetadataPostprocessingTransformation.metadata_conditions(rule, 1):
            raise SigmaTransformationError(
                "The text before the last blank line of the YARA-L query isn't exactly the conditions on the log type, "
                "the kind of log or event and the event type that the backend writes for this rule, so the query can't "
                "be put in the events: section"
            )
        return event_lines(event_variable(1), conditions, text, has_no_bare_or(rule, text))

    @staticmethod
    def _attack_ids(tags: Sequence[object]) -> tuple[list[str], list[str]]:
        """Return the ATT&CK tactic IDs and technique IDs named by the rule's tags, each in tag order without repeats.

        Each tag is read as the text that the "tags" line writes for it, str(tag), split at the first ".": the
        namespace before it and the name after it. A tag with no "." counts for neither list. Only tags in the
        "attack" namespace count, whatever the case of the namespace ("Attack.Execution" and "ATTACK.T1059" do). A
        tactic tag's name is lower-cased and has "_" turned into "-" before it is looked up in ATTACK_TACTIC_IDS. A
        technique tag is a name of the form t1234 or t1234.567, written in upper case. Other ATT&CK IDs (groups,
        software, data sources, mitigations, assets), unknown names, and tags from other namespaces are in neither
        list; they remain in the "tags" line.
        """
        tactics: list[str] = []
        techniques: list[str] = []
        # Sets beside the lists, so that a rule with very many tags doesn't take time that grows with the
        # square of the tag count.
        seen_tactics: set[str] = set()
        seen_techniques: set[str] = set()
        for tag in tags:
            namespace, dot, name = str(tag).partition(".")
            if not dot or namespace.lower() != "attack":
                continue
            name = name.lower().replace("_", "-")
            tactic = ATTACK_TACTIC_IDS.get(name)
            if tactic is not None:
                if tactic not in seen_tactics:
                    seen_tactics.add(tactic)
                    tactics.append(tactic)
            elif _ATTACK_TECHNIQUE.fullmatch(name):
                technique = name.upper()
                if technique not in seen_techniques:
                    seen_techniques.add(technique)
                    techniques.append(technique)
        return tactics, techniques

    @staticmethod
    def _meta_line(key: str, value: object, source: SigmaRuleLocation | None) -> str:
        """Write one line of the meta: block. This is the only code that writes a meta value.

        Google's meta section documentation says each line defines a key-value pair
        (https://docs.cloud.google.com/chronicle/docs/yara-l/meta-syntax), so the value is
        written as one double-quoted string, escaped by quoted_string, which also rejects line
        breaks and lone surrogates. Only text is accepted: str() of another type would write a
        Python representation, so the caller turns each value into text after checking its type, and
        anything else raises SigmaTransformationError. The keys are fixed names chosen by this class.
        """
        if not isinstance(value, str):
            raise SigmaTransformationError(
                f"Meta value for {key!r} must be a string, not {type(value).__name__}", source=source
            )
        label = f"Meta value for {key!r}"
        return f"    {key} = {quoted_string(value, source, label)}"

    @staticmethod
    def _text_field(rule: SigmaRule | SigmaCorrelationRule, name: str) -> str:
        """Return a text field of the rule (name, taxonomy, license, description or author) as text.

        None gives "", and a value that isn't text raises SigmaTransformationError.

        When a rule is parsed with collect_errors=True, pySigma keeps a value of the wrong type (a number for
        license, a list for author, say) and records an error, and a caller can assign any value to the field.
        Only text is written.
        """
        value: object = getattr(rule, name)
        if value is None:
            return ""
        if not isinstance(value, str):
            raise SigmaTransformationError(
                f"Rule field {name!r} must be a string, not {type(value).__name__}", source=rule.source
            )
        return value

    @staticmethod
    def _enum_field(rule: SigmaRule | SigmaCorrelationRule, name: str, enum_type: type[Enum], noun: str) -> str:
        """Return a rule field that pySigma stores as an enum (status or level) as text, "" for None, or raise.

        pySigma stores a member of enum_type, whose str() is its lower-case name. With collect_errors=True it keeps
        an unknown value as the text it was given, and a caller can assign any value. Only a member or text is
        accepted, and the caller changes the case. noun is how the error message names the enum.
        """
        value: object = getattr(rule, name)
        if value is None:
            return ""
        if isinstance(value, enum_type):
            return str(value)
        if isinstance(value, str):
            return value
        raise SigmaTransformationError(
            f"Rule field {name!r} must be a {noun} or a string, not {type(value).__name__}", source=rule.source
        )

    @staticmethod
    def _date_field(rule: SigmaRule | SigmaCorrelationRule, name: str) -> str:
        """Return a date field of the rule (date or modified) as text, "" for None, or raise.

        pySigma stores a date or datetime (or None); a caller can assign a string, and anything else is rejected.
        A date is written as YYYY-MM-DD and a datetime with its time, as str() writes them.
        """
        value: object = getattr(rule, name)
        if value is None:
            return ""
        if isinstance(value, datetime.date | str):
            return str(value)
        raise SigmaTransformationError(
            f"Rule field {name!r} must be a date or a string, not {type(value).__name__}", source=rule.source
        )

    @staticmethod
    def _id_value(rule: SigmaRule | SigmaCorrelationRule) -> str:
        """Return the rule's id as text, "" for None, or raise if it is neither a UUID nor text.

        pySigma stores a UUID, and since 2.4.1 it sets an id that isn't a UUID to None when it parses a rule
        (`from_dict_common_params` in sigma/rule/base.py). Text reaches this method only from a rule built with
        the constructor or an id assigned after parsing (the empty string included).
        """
        value: object = rule.id
        if value is None:
            return ""
        if isinstance(value, uuid.UUID | str):
            return str(value)
        raise SigmaTransformationError(
            f"Rule field 'id' must be a UUID or a string, not {type(value).__name__}", source=rule.source
        )

    @staticmethod
    def _related_value(rule: SigmaRule | SigmaCorrelationRule) -> str:
        """Return the rule's related rules as "<id> (<type>)" pairs joined with ", ", or "" for none.

        pySigma stores a SigmaRelated whose items have a UUID id and a type from a fixed list; with
        collect_errors=True it keeps the raw value of a wrong shape instead. Only a SigmaRelated is written,
        and each item must be a SigmaRelatedItem whose id is a UUID and whose type is a SigmaRelatedType.
        """
        value: object = rule.related
        if value is None:
            return ""
        if not isinstance(value, SigmaRelated) or not isinstance(value.related, list | tuple):
            raise SigmaTransformationError(
                f"Rule field 'related' must be parsed related rules (a SigmaRelated), not {type(value).__name__}",
                source=rule.source,
            )
        pairs: list[str] = []
        for item in value.related:
            if not isinstance(item, SigmaRelatedItem):
                raise SigmaTransformationError(
                    f"Rule field 'related' has an item that is a {type(item).__name__}, not a related rule",
                    source=rule.source,
                )
            if not isinstance(item.id, uuid.UUID):
                raise SigmaTransformationError(
                    f"Rule field 'related' must have items whose id is a UUID, but has one that is a "
                    f"{type(item.id).__name__}",
                    source=rule.source,
                )
            if not isinstance(item.type, SigmaRelatedType):
                raise SigmaTransformationError(
                    f"Rule field 'related' must have items whose type is a related type, but has one that is a "
                    f"{type(item.type).__name__}",
                    source=rule.source,
                )
            pairs.append(f"{item.id} ({item.type})")
        return ", ".join(pairs)

    @staticmethod
    def _list_field(
        rule: SigmaRule | SigmaCorrelationRule, name: str, item_types: tuple[type, ...], item_noun: str
    ) -> list[object] | tuple[object, ...]:
        """Return a list field of the rule (references, tags, fields, falsepositives or scope), or raise if not a list.

        None counts as empty, as it does for the other meta fields, so the line is left out. When a
        rule is parsed with collect_errors=True, pySigma keeps a value that isn't a list for references,
        falsepositives, fields and scope (it records an error and drops a tags value that isn't a list), and
        a caller can assign any value to any of the five. Joining a string would split it into its
        characters, joining a number raises TypeError, and a set's order depends on Python's string
        hashing, so anything but None, a list or a tuple is rejected.

        Each item must be an instance of one of item_types (a bool never is, though it is an int), because str()
        of a list, a dict or a bool would write a Python representation. item_noun names the allowed items in the
        error message. The items are
        - strings for fields and scope;
        - strings or numbers for references and falsepositives, which pySigma accepts numbers in;
        - SigmaRuleTag or strings for tags, which is checked before the tags are read for tactics and techniques.
          A SigmaRuleTag's namespace and name must both be strings, because str() of the tag joins them.
        """
        value: object = getattr(rule, name)
        if value is None:
            return ()
        if not isinstance(value, list | tuple):
            raise SigmaTransformationError(
                f"Rule field {name!r} must be a list, not {type(value).__name__}", source=rule.source
            )
        for item in value:
            if isinstance(item, bool) or not isinstance(item, item_types):
                raise SigmaTransformationError(
                    f"Rule field {name!r} must be a list of {item_noun}, but has an item that is a "
                    f"{type(item).__name__}",
                    source=rule.source,
                )
            if isinstance(item, SigmaRuleTag):
                for part in ("namespace", "name"):
                    part_value: object = getattr(item, part)
                    if not isinstance(part_value, str):
                        raise SigmaTransformationError(
                            f"Rule field {name!r} must be a list of {item_noun}, but has a tag whose {part} is a "
                            f"{type(part_value).__name__}",
                            source=rule.source,
                        )
        return value

    @staticmethod
    def check_fields_before_pipeline(rule: SigmaRule | SigmaCorrelationRule) -> None:
        """Raise SigmaTransformationError if the rule's fields value isn't a list or tuple of strings.

        pySigma's field-mapping step rebuilds rule.fields by iterating it, before any postprocessing step
        runs, so a string would be split into characters and a set written in hash order. The backend calls
        this before the pipeline runs. scope and the other list keys are not rewritten by pySigma and are
        checked when the meta: block is written.
        """
        YaraLPostprocessingTransformation.checked_fields(rule)

    @classmethod
    def checked_fields(cls, rule: SigmaRule | SigmaCorrelationRule) -> list[str]:
        """Return the rule's fields as a list, empty for None, or raise SigmaTransformationError as _list_field does."""
        return [str(name) for name in cls._list_field(rule, "fields", (str,), "strings")]

    @staticmethod
    def _rule_name(title: object, source: SigmaRuleLocation | None) -> str:
        """Build the YARA-L rule name from the rule title.

        The title is lower-cased, every run of characters other than ASCII letters, digits and
        "_" becomes one "_", and "_" is removed from both ends. "sigma_" is put in front if
        the result is empty, starts with a digit, or has no "_": a one-word name could be a
        YARA-L keyword, which "cannot be used as identifiers for queries", and Google's keyword
        list "is not exhaustive" (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions).
        The result always matches [a-z_][a-z0-9_]*.
        """
        if not isinstance(title, str):
            raise SigmaTransformationError(f"Rule title {title!r} isn't a string", source=source)
        name = _RULE_NAME_OTHER_CHARS.sub("_", title.lower()).strip("_")
        if not name or name[0].isdigit() or "_" not in name:
            name = _RULE_NAME_PREFIX + name
        return name
