import re
from collections.abc import Sequence

from sigma.exceptions import SigmaRuleLocation, SigmaTransformationError
from sigma.pipelines.secops.quoting import LINE_BREAK_CHARS, quoted_string
from sigma.processing.postprocessing import QueryPostprocessingTransformation
from sigma.rule import SigmaRule

# UDM event type names are upper-case letters, digits and underscores only.
_EVENT_TYPE_NAME = re.compile(r"[A-Z0-9_]+")

# The event-type condition that PrependMetadataPostprocessingTransformation writes for YARA-L output.
_EVENT_TYPE_CONDITION = re.compile(
    r'\$event1\.metadata\.event_type = "[A-Z0-9_]+"(?: OR \$event1\.metadata\.event_type = "[A-Z0-9_]+")*'
)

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
            return f"({metadata_eventtype}) AND ({query})"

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
    written by _meta_line.
    """

    def apply(self, rule: SigmaRule, query: str) -> str:  # type: ignore
        name = self._rule_name(rule.title, rule.source)

        indented_query = "\n    ".join(self._grouped_predicates(query))

        meta: list[tuple[str, object]] = [("rule_name", rule.title)]
        if rule.id:
            meta.append(("id", rule.id))
        if rule.description:
            meta.append(("description", rule.description))
        if rule.author:
            meta.append(("author", rule.author))
        references = self._list_field(rule, "references")
        if references:
            meta.append(("reference", ", ".join(str(item) for item in references)))
        if rule.date:
            meta.append(("date", rule.date))
        tags = self._list_field(rule, "tags")
        if tags:
            meta.append(("tags", ", ".join(str(tag) for tag in tags)))
        if rule.level:
            meta.append(("severity", str(rule.level).capitalize()))
        tactics, techniques = self._attack_ids(tags)
        if tactics:
            meta.append(("tactic", ", ".join(tactics)))
        if techniques:
            meta.append(("technique", ", ".join(techniques)))
        false_positives = self._list_field(rule, "falsepositives")
        if false_positives:
            meta.append(("false_positives", ", ".join(str(item) for item in false_positives)))

        meta_block = "\n".join(self._meta_line(key, value, rule.source) for key, value in meta)

        return f"""
rule {name} {{
  meta:
{meta_block}

  events:
    {indented_query}

  condition:
    $event1
}}
    """

    @staticmethod
    def _grouped_predicates(query: str) -> list[str]:
        """Return the text for the events: section as parenthesised lines: the event type, if any, then the query.

        PrependMetadataPostprocessingTransformation writes the event-type condition, a blank line (two line feeds)
        and the query. With prepend_metadata=False, or when no event type applies, there is only the query. Each
        part is written as one line in parentheses, so a top-level OR inside it stays inside the group. Google
        documents that predicates on separate lines are joined with "and", and that a predicate on either side of
        an explicit "or" is grouped with it (https://docs.cloud.google.com/chronicle/docs/yara-l/expressions,
        "Logical expressions"), but not how a line with an OR in the middle groups with the line before it (#40).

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
        return [f"({part})" for part in parts]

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
        written with str() as one double-quoted string, escaped by quoted_string, which also
        rejects line breaks. The keys are fixed names chosen by this class.
        """
        label = f"Meta value for {key!r}"
        return f"    {key} = {quoted_string(str(value), source, label)}"

    @staticmethod
    def _list_field(rule: SigmaRule, name: str) -> list[object] | tuple[object, ...]:
        """Return a list field of the rule (references, tags or falsepositives), or raise if it isn't a list.

        None counts as empty, as it does for the other meta fields, so the line is left out. When a
        rule is parsed with collect_errors=True, pySigma keeps a references or falsepositives value
        that isn't a list (it records an error and drops a tags value that isn't a list), and a
        caller can assign any value to any of the three. Joining a string would split it into its
        characters, joining a number raises TypeError, and a set's order depends on Python's string
        hashing, so anything but None, a list or a tuple is rejected.
        """
        value: object = getattr(rule, name)
        if value is None:
            return ()
        if not isinstance(value, list | tuple):
            raise SigmaTransformationError(
                f"Rule field {name!r} must be a list, not {type(value).__name__}", source=rule.source
            )
        return value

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
