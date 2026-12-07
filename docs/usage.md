# Usage

## sigma-cli

Use with `sigma-cli` per [typical sigma-cli usage](https://github.com/SigmaHQ/sigma-cli#usage):

```bash
sigma convert -t secops -p secops_udm -f default -s ~/sigma/rules
```

`-f` picks the [output format](#output-formats): `-f default` (or no `-f`) writes UDM search queries, and `-f yara_l`
writes YARA-L 2.0 rules:

```bash
sigma convert -t secops -p secops_udm -f yara_l -s ~/sigma/rules
```

With `-s`, sigma-cli skips each rule that fails with a pySigma error, such as one with a field the pipeline can't map
to a UDM field, lists it, and converts the rest. That includes a rule that uses a feature the backend can't express
(keywords, field references, correlation rules): the backend reports it as a
`SigmaFeatureNotSupportedByBackendError`, which sigma-cli skips like any other pySigma error. When you convert in
Python with `collect_errors` on, `backend.errors` can hold a `SigmaCorrelationRule` as well as a `SigmaRule`.

## Python Script

Use the backend in a standalone Python script. The backend doesn't apply the SecOps pipeline by itself, so pass
`secops_udm_pipeline()` when you create it.

```python
from sigma.collection import SigmaCollection
from sigma.backends.secops import SecOpsBackend
from sigma.pipelines.secops import secops_udm_pipeline

# An example rule as a YAML string
rule_yaml = """
title: Mimikatz CommandLine
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine|contains: mimikatz.exe
    condition: sel
"""

# The backend needs the SecOps UDM pipeline, which maps Sigma fields to UDM fields
secops_backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())

# Convert the rule to a UDM search query
udm_query = secops_backend.convert(SigmaCollection.from_yaml(rule_yaml))[0]
print(udm_query)

# Convert it to a YARA-L 2.0 rule. The pipeline changes the rule it converts,
# so parse the YAML again for each conversion instead of reusing the parsed rule.
yara_l_rule = secops_backend.convert(SigmaCollection.from_yaml(rule_yaml), output_format="yara_l")[0]
print(yara_l_rule)
```

The UDM search query it prints:

```text
metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = /mimikatz\.exe/ nocase
```

The YARA-L 2.0 rule it prints:

```text
rule mimikatz_commandline {
  meta:
    rule_name = "Mimikatz CommandLine"
    status = "test"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    $event1.target.process.command_line = /mimikatz\.exe/ nocase

  condition:
    $event1
}
```

## YARA-L rule layout

Each rule starts at `rule` and ends at its closing `}`: the text has no blank line before it, no newline after it
and no trailing spaces. When sigma-cli prints the rules or writes them to one file (`-o`), it puts a blank line
between rules and a newline after the last one; a file it writes with `--output-dir` ends at the last `}`.

The `meta:` block has one line per key, and a key never repeats. A key is left out when the rule has no value for
it, except `rule_name`, which is always written. The keys come in this order:

1. `rule_name`: the rule's title.
2. `id`: the rule's UUID.
3. `related`: the related rules as `<id> (<type>)` pairs.
4. `name`: the rule's `name`.
5. `taxonomy`: the rule's `taxonomy`, left out when it is the default, `sigma`.
6. `status`: the rule's status, in lower case as Sigma writes it (`test`).
7. `description`: the rule's description.
8. `license`: the rule's license.
9. `author`: the rule's author.
10. `reference`: the rule's references.
11. `date`: the creation date, as `YYYY-MM-DD`, or with its time when a rule's date has one, like `modified`.
12. `modified`: the last modified date, as `YYYY-MM-DD`. A YAML timestamp with a time is written with its time
    (`2024-01-02 10:11:12`, or `2024-01-02 10:11:12+00:00` with a time zone).
13. `tags`: the rule's tags.
14. `severity`: the rule's level, with a capital first letter.
15. `tactic`: the MITRE ATT&CK tactic IDs found in the `attack.` tags.
16. `technique`: the MITRE ATT&CK technique IDs found in the `attack.` tags.
17. `fields`: the field names the rule lists in `fields`, after the pipeline's field mapping, each with `$event1.` in
    front (`CommandLine` is `$event1.target.process.command_line`). A name with no mapping is kept as written, with
    the prefix.
18. `false_positives`: the rule's false positives.
19. `scope`: the rule's scope.

A key that holds several values (`reference`, `tags`, `tactic`, `technique`, `fields`, `false_positives` and `scope`)
writes them in one line, joined with a comma and a space.

A value of a type its key can't write, such as a number for `description` or a list inside `tags`, is rejected with an
error that names the field.

The lines of `events:` are the event type, then the query. A line is put in parentheses unless it can't have an `OR`
outside them:

- The event type line has no parentheses when the rule has a single event type. With several, they are joined with
  `OR` and kept in parentheses.
- The query line has no parentheses only when the backend has checked that the query it wrote has no `OR` outside
  parentheses. Any other query keeps them, for example when a query callback or another postprocessing step changed
  it.
- The `default` format follows the same rule for the query after the `metadata.event_type` prefix.

## Output Formats

The SecOps backend supports the following output formats. Choose one with sigma-cli's `-f` option, or with the
`output_format` argument of `convert()` in Python:

- `default`: Google SecOps UDM search queries. This is what you get without `-f` or `output_format`.
- `yara_l`: YARA-L 2.0 rules (in beta).

## Processing Pipelines

The backend provides the following processing pipeline in `sigma.pipelines.secops`:

- `secops_udm_pipeline`: Converts Sigma rules into Google SecOps UDM (Unified Data Model) compatible format.

This pipeline performs the following transformations:

1. Determines the event types and field mappings from the rule's log source, and for some Windows logs its EventIDs (see [Event types](event-types.md))
2. Maps Sigma field names to their UDM equivalents
3. Validates mapped fields against the UDM schema
4. Applies necessary transformations for UDM compatibility
5. Prepends `metadata.event_type = <event_type> AND` to the query if `prepend_metadata` is `True` and an event type
   applies (several event types are joined with `OR` in parentheses, and the query keeps its parentheses unless the
   backend has checked that it has no `OR` outside parentheses; a query expression, or any text the backend didn't
   write itself, keeps them)

## Pipeline Args

- `prepend_metadata`: Prepends `metadata.event_type = <event_type> AND` to the query
  - Defaults to `True`
  - When `True` will prepend `metadata.event_type = <event_type> AND` to the query
  - When `True` and no event type applies to a rule (for example, its log source isn't mapped), no prefix is written
    and the query is the same as with `False`
  - When False, the `metadata.event_type` field/values will be excluded from the query
