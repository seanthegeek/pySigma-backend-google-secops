import datetime
import re
import uuid
from collections.abc import Sequence
from enum import Enum

from sigma.exceptions import SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops.grouping import has_no_bare_or
from sigma.pipelines.secops.quoting import LINE_BREAK_CHARS, quoted_string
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

# UDM event type names are upper-case letters, digits and underscores only.
_EVENT_TYPE_NAME = re.compile(r"[A-Z0-9_]+")

# The event-type condition that PrependMetadataPostprocessingTransformation writes for YARA-L output.
_EVENT_TYPE_CONDITION = re.compile(
    r'\$event1\.metadata\.event_type = "[A-Z0-9_]+"(?: OR \$event1\.metadata\.event_type = "[A-Z0-9_]+")*'
)
# The same condition for a single event type, which has no OR and needs no parentheses.
_SINGLE_EVENT_TYPE_CONDITION = re.compile(r'\$event1\.metadata\.event_type = "[A-Z0-9_]+"')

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
    """Put the rule's event types in front of its query, as a metadata.event_type condition.

    In the default format the result is "<event types> AND <query>". Several event types are joined with OR in
    parentheses, and a single one has none. The query is put in parentheses unless the backend recorded that its
    exact text has no OR outside parentheses (grouping.py, #102), so an OR in the query can't group with the event
    types. For YARA-L output the event types and the query are written on lines of their own, separated by a blank
    line, for YaraLPostprocessingTransformation's events: section.
    """

    def apply(self, rule: SigmaRule, query: str) -> str:  # type: ignore
        event_types = self._checked_event_types(rule.custom_attributes.get("event_types", set()))
        if not event_types:
            # No event type applies (for example an unmapped log source): write no prefix, as with
            # prepend_metadata=False. An empty prefix would be written as "() AND (...)", which is not valid UDM search.
            return query
        if self._pipeline.state.get("output_format", "default") == "yara_l":
            metadata_eventtype = " OR ".join(
                [f'$event1.metadata.event_type = "{event_type}"' for event_type in event_types]
            )
            return f"{metadata_eventtype}\n\n{query}"
        else:
            metadata_eventtype = " OR ".join([f'metadata.event_type = "{event_type}"' for event_type in event_types])
            if len(event_types) > 1:
                metadata_eventtype = f"({metadata_eventtype})"
            if not has_no_bare_or(rule, query):
                query = f"({query})"
            return f"{metadata_eventtype} AND {query}"

    @staticmethod
    def _checked_event_types(value: object) -> list[str]:
        """Return the event types sorted and without repeats, or raise if any is not a plain UDM event type name.

        This is the second check, after the pipeline's own check against the UDM enum, because the names are
        written between quotes. A bare string counts as one name. The sort makes the output independent of Python's
        string hashing (#3).
        """
        if isinstance(value, str):
            names: list[object] = [value]
        elif isinstance(value, list | tuple | set | frozenset):
            names = list(value)
        else:
            raise SigmaTransformationError(f"Invalid UDM event types: {value!r}")
        event_types: set[str] = set()
        for name in names:
            if not isinstance(name, str) or not _EVENT_TYPE_NAME.fullmatch(name):
                raise SigmaTransformationError(f"Invalid UDM event type: {name!r}")
            event_types.add(name)
        return sorted(event_types)


class YaraLPostprocessingTransformation(QueryPostprocessingTransformation):
    """Wrap a query in a YARA-L 2.0 rule: the rule name, a meta: block, events: and condition:.

    Apart from the query, which the backend has already written, text from the rule reaches the
    output in two places only: the rule name, built by _rule_name, and the meta values, each
    written by _meta_line. _meta_line writes only text, so each key's value is checked and turned into
    text first, and a value of a type its key can't write raises SigmaTransformationError naming the
    field. For a text, date, id, status or level key the type is checked before whether the value is empty,
    so a falsy value of the wrong type (0, False, [] or {}) raises instead of leaving the line out. An empty
    list is valid for a list key and leaves its line out.
    """

    # The item types of a list of text or numbers (references, falsepositives). A bool is excluded in _list_field.
    _TEXT_OR_NUMBER: tuple[type, ...] = (str, int, float)

    def apply(self, rule: SigmaRule, query: str) -> str:  # type: ignore
        name = self._rule_name(rule.title, rule.source)

        indented_query = "\n    ".join(self._grouped_predicates(rule, query))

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

        meta_block = "\n".join(self._meta_line(key, value, rule.source) for key, value in meta)

        return f"""rule {name} {{
  meta:
{meta_block}

  events:
    {indented_query}

  condition:
    $event1
}}"""

    @staticmethod
    def _grouped_predicates(rule: SigmaRule, query: str) -> list[str]:
        """Return the lines of the events: section: the event type, if any, then the query.

        PrependMetadataPostprocessingTransformation writes the event-type condition, a blank line (two line feeds)
        and the query. With prepend_metadata=False, or when no event type applies, there is only the query. Google
        documents that predicates on separate lines are joined with "and", and that a predicate on either side of
        an explicit "or" is grouped with it (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions,
        "Logical expressions"), but not how a line with an OR in the middle groups with the line before it (#40).
        So a line that could have an OR outside parentheses is written in parentheses, and the others aren't (#102):

        - the event-type line has none when it is a single event type, and keeps them for several, joined with OR;
        - the query line has none only when the backend recorded that its exact text has no OR outside parentheses
          (grouping.py). Any other text keeps them, including one that a callback or another postprocessing step
          changed, and every query when this step runs without the SecOps backend.

        The backend writes the query on one line, because values containing a line break are rejected
        (quoting.py). So a line break inside a part, or a first part that isn't an event-type condition, means an
        earlier check failed, and this raises instead of joining lines that could change what the query means.
        """
        parts = query.split("\n\n")
        if len(parts) > 2 or (len(parts) == 2 and not _EVENT_TYPE_CONDITION.fullmatch(parts[0])):
            raise SigmaTransformationError(
                "The YARA-L query has a blank line or a line break that the backend doesn't write, so it can't be "
                "put in the events: section"
            )
        for part in parts:
            if not part.strip() or any(c in LINE_BREAK_CHARS for c in part):
                raise SigmaTransformationError(
                    "The YARA-L query has a line break or is empty, so it can't be put in the events: section"
                )
        lines = [f"({part})" for part in parts]
        if len(parts) == 2 and _SINGLE_EVENT_TYPE_CONDITION.fullmatch(parts[0]):
            lines[0] = parts[0]
        if has_no_bare_or(rule, parts[-1]):
            lines[-1] = parts[-1]
        return lines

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
        breaks. Only text is accepted: str() of another type would write a Python representation,
        so the caller turns each value into text after checking its type, and anything else raises
        SigmaTransformationError. The keys are fixed names chosen by this class.
        """
        if not isinstance(value, str):
            raise SigmaTransformationError(
                f"Meta value for {key!r} must be a string, not {type(value).__name__}", source=source
            )
        label = f"Meta value for {key!r}"
        return f"    {key} = {quoted_string(value, source, label)}"

    @staticmethod
    def _text_field(rule: SigmaRule, name: str) -> str:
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
    def _enum_field(rule: SigmaRule, name: str, enum_type: type[Enum], noun: str) -> str:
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
    def _date_field(rule: SigmaRule, name: str) -> str:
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
    def _id_value(rule: SigmaRule) -> str:
        """Return the rule's id as text, "" for None, or raise if it is neither a UUID nor text.

        pySigma stores a UUID. With collect_errors=True it keeps an id that isn't a UUID as the text it was given
        (the empty string included).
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
    def _related_value(rule: SigmaRule) -> str:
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
        rule: SigmaRule, name: str, item_types: tuple[type, ...], item_noun: str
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
    def check_fields_before_pipeline(rule: SigmaRule) -> None:
        """Raise SigmaTransformationError if the rule's fields value isn't a list or tuple of strings.

        pySigma's field-mapping step rebuilds rule.fields by iterating it, before any postprocessing step
        runs, so a string would be split into characters and a set written in hash order. The backend calls
        this before the pipeline runs. scope and the other list keys are not rewritten by pySigma and are
        checked when the meta: block is written.
        """
        YaraLPostprocessingTransformation._list_field(rule, "fields", (str,), "strings")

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
