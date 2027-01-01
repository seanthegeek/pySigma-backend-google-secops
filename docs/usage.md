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
(keywords, some [field references](#comparing-two-fields), some [correlation rules](correlation-rules.md)): the backend
reports it as a `SigmaFeatureNotSupportedByBackendError`, which sigma-cli skips like any other pySigma error. When you
convert in Python with `collect_errors` on, `backend.errors` can hold a `SigmaCorrelationRule` as well as a
`SigmaRule`.

## Backend options

The backend has one option, `prepend_metadata`. Pass it to sigma-cli with `-O` (`--backend-option`):

```bash
sigma convert -t secops -p secops_udm -O prepend_metadata=false rule.yml
```

In Python, pass it to the backend: `SecOpsBackend(secops_udm_pipeline(), prepend_metadata=False)`.

- `false` or `0` leaves the metadata conditions out of the queries: the `metadata.event_type` filter (see
  [Event types](event-types.md)), and the `metadata.log_type` condition of a rule that names a [product](products.md),
  with the one on the kind of log that a [Zeek](products.md#zeek) rule has, and the one on the product's name for the
  event that an [EDR pipeline](edr-pipelines.md) adds. `true` or `1` writes them, as happens without the option. `true`
  and `false` can be in any letter case.
- The option wins over the [pipeline argument](#pipeline-args) and over an earlier pipeline step that sets the
  `prepend_metadata` state.
- It does nothing without the `secops_udm` pipeline, because that pipeline writes the conditions.
- Any other value, the option given twice, and any option the backend doesn't know are errors. sigma-cli reports each
  as a parameter that is not supported, and in Python creating the backend raises a `TypeError`.

For a value of your own, don't use an option: define it under `vars:` in your own pipeline file. For example, this
`site.yml`, used with `-p secops_udm -p site.yml` and the default output format, limits every query to one namespace:

```yaml
vars:
  site: berlin
postprocessing:
  - type: template
    template: 'principal.namespace = "{{ pipeline.vars.site }}" AND ({{ query }})'
```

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
fields:
    - CommandLine
    - User
level: high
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
    severity = "High"
    fields = "$event1.target.process.command_line, $event1.target.user.userid"

  events:
    $event1.metadata.event_type = "PROCESS_LAUNCH"
    $event1.target.process.command_line = /mimikatz\.exe/ nocase

  outcome:
    $risk_score = 80
    $field_target_process_command_line = array_distinct($event1.target.process.command_line)
    $field_target_user_userid = array_distinct($event1.target.user.userid)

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

The lines of `events:` are the log type, when the rule names a [product](products.md) that has one, the kind of log in
a [Zeek](products.md#zeek) rule or the product's name for the event that an [EDR pipeline](edr-pipelines.md) adds, the
event type, then the query. A line is put in parentheses unless it can't have an `OR` outside them:

- The log type line and the event type line have no parentheses when they have a single type. Several types are joined
  with `OR` and kept in parentheses. The same is true of the line for the kind of Zeek log or
  for the name of the event.
- The query line has no parentheses only when the backend has checked that the query it wrote has no `OR` outside
  parentheses. Any other query keeps them, for example when a query callback or another postprocessing step changed
  it.
- The `default` format follows the same rules. There, the conditions the rule has (on the log type, the kind of Zeek
  log, the name of the event and the event type) and the query are joined with `AND`, in the same order.

In the query, a grouped field such as `hash` or `user` is written as each of its member fields, because a YARA-L rule
has no field for it (see [Grouped fields](grouped-fields.md)). A rule longer than 1,000,000 characters, which SecOps
rejects, is an error that suggests a SecOps data table for long value lists (see
[Google SecOps limitations](limitations.md)).

The sections come in this order: `meta:`, `events:`, `outcome:` and `condition:`, with a blank line between them.
`outcome:` is left out when it would have no lines, and it is only written in YARA-L; the `default` format has no
equivalent. Google's [outcome section page](https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax)
describes the section. Two kinds of rules also have a `match:` section, between `events:` and `outcome:`. One is a
[correlation rule](correlation-rules.md), whose `meta:`, `outcome:` and `condition:` lines differ as that page says.
The other is a rule that
[leaves out events with a data table](data-tables.md#exclusions-on-a-field-that-can-hold-several-values): it has more
lines in `events:` and more text in `condition:`. For a rule that isn't a correlation rule, the lines of `outcome:` are:

1. `$risk_score = <score>`, or `$risk_score = max(<score>)` in a rule that leaves out events with a data table, from
   the rule's `level` (see "Risk scores" below). Only a level pySigma holds as one of its five `SigmaLevel` values gets
   a `$risk_score`. A rule with no `level`, or with a level held as text (an
   unknown level pySigma keeps when it parses with `collect_errors=True`, or text such as `"high"` assigned to a
   parsed rule), gets none, so SecOps's default applies: Google's page says that is 40 for a rule that generates
   alerts and 15 for one that doesn't. The text is still written to the `meta:` `severity` line.
2. One variable for each field the rule lists in `fields`, in the rule's order:
   `$field_<name> = array_distinct($event1.<UDM field>)`. The UDM field is the field name after the pipeline's field
   mapping, as in the `meta:` `fields` line. `<name>` is that UDM field in lower case, with each run of characters
   other than ASCII letters, digits and `_` replaced by one `_` (`target.user.userid` gives `field_target_user_userid`).
   Two keys of a [map field](map-fields.md) can give the same name, such as `additional.fields["a.b"]` and
   `additional.fields["a b"]`. Then the second one ends in `_2`. No other two fields in the bundled schema do.
   `array_distinct` lists the field's distinct values; it is used for every field because a field that holds several
   values needs it, and the backend doesn't look up which fields do here. Google's page says the list is cut to 25
   values chosen at random in a rule.

Outcome field kinds: written for string, number and enum fields; left out for bool, message, grouped, other and
unmapped fields. A string field holds text and an enum field one name from a fixed list (such as
`network.ip_protocol`); the left-out kinds are explained in the list below. A test on a SecOps tenant
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)) found that
`array_distinct($event1.network.ip_protocol)`, an enumerated field, compiles, and that
`array_distinct($event1.network.is_proxy)`, a true/false field, doesn't. A true/false field could be assigned without
`array_distinct`, but that fails on a field that holds several values, and the backend doesn't look up which fields do
here, so true/false fields are left out.

Some fields are left out of `outcome:` and appear only in the `meta:` `fields` line:

- an unmapped field: a name that isn't a UDM field after mapping, such as a Sigma field with no mapping for the
  rule's log source;
- a grouped name such as `hostname`, `ip` or `hash` (`Hashes` maps to `hash`), also when the rule writes it as
  `grouped.hash` (see [Grouped fields](grouped-fields.md));
- a bool field, which holds true or false, such as `network.is_proxy`;
- a message field, which holds other fields, such as `principal.process`;
- a field of any other type, such as a timestamp;
- a field whose variable name would be longer than 64 characters, with any `_2` suffix it would need. This is the
  backend's own limit, since Google documents none: the UDM schema nests some fields inside themselves (a process's
  `parent_process` is a process), so a valid field name can be any length;
- a second field name that maps to a UDM field already written (`ParentImage` and `ParentProcessImage` both map to
  `principal.process.file.full_path` in a `process_creation` rule);
- every field after the 20th outcome variable, counting `$risk_score`, because Google's page says "You can define
  up to 20 outcome variables".

### Risk scores

`$risk_score` is the lowest score of the range Google's
[outcome section page](https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax) recommends for the
severity with the same name:

| Sigma `level` | `$risk_score` | Google's recommended range |
| --- | --- | --- |
| `critical` | 90 | Alerting - Critical, 90 - 100 |
| `high` | 80 | Alerting - High, 80 - 89 |
| `medium` | 50 | Alerting - Medium, 50 - 79 |
| `low` | 20 | Non-Alerting - Low, 20 - 49 |
| `informational` | 1 | Non-Alerting Observations, 1 - 19 |

The lowest score is used because a Sigma level claims less than Google's description of the same band, most of all
for `high`. Google describes its High band as "Active compromise of a single endpoint or entity. Should receive
immediate review." The
[Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
describes `high` as "Relevant event that should trigger an internal alert and requires a prompt review.", which
doesn't require a compromise; that is closer to Google's Medium band, "Potential security issue requiring
investigation. No confirmed compromise but escalation is possible." Google's page also says the score is stored in
the `security_result.risk_score` UDM field and is used for entity risk scores, so it affects more than the one rule.

## Output Formats

The SecOps backend supports the following output formats. Choose one with sigma-cli's `-f` option, or with the
`output_format` argument of `convert()` in Python:

- `default`: Google SecOps UDM search queries. This is what you get without `-f` or `output_format`.
- `yara_l`: YARA-L 2.0 rules.

## Testing whether a field is set

A value that is only `*` means that the field is set, on every field a condition can use and in both output formats
([#187](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/187)). It gives the same query as
`|exists: true`, and under `not` the same query as `|exists: true` under `not`:

| Rule | Query (`prepend_metadata=False`) | The same under `not` |
| --- | --- | --- |
| `principal.hostname: '*'` | `principal.hostname != ""` | `principal.hostname = ""` |
| `network.direction: '*'` | `network.direction != "UNKNOWN_DIRECTION"` | `network.direction = "UNKNOWN_DIRECTION"` |
| `target.port: '*'` | `target.port != 0` | `target.port = 0` |
| `network.is_proxy: '*'` | `network.is_proxy = true` | `network.is_proxy = false` |

- `'**'`, `|contains: ''` and a `|cased` value of only `*` mean the same. In a list, such a value is a condition of
  its own.
- A query can't tell a field that isn't set from one that holds an empty string, 0, `false` or the first name of an
  enum's list, so `'*'` doesn't find events with those values.
- A `|re` pattern that matches any text, such as `.*`, is still written as a pattern. To find events where a field
  isn't set, use `null`.
- On `c-uri-query` and `cs-uri-query` in a proxy or web server rule, it asks whether the
  [URL has a query string](web-and-dns-rules.md#conditions-on-the-url).
- On Sysmon's registry field [`EventType`](field-values.md#sysmon-eventtype-values), any wildcard is an error.

## Fields that can hold several values

Some UDM fields can hold several values in one event, such as `target.ip`, or `network.dns.questions.name`, because an
event can have several DNS questions. In Sigma, a condition on such a field is met when any of its values meets it, and
`not` means that none of them does. SecOps tests a condition with only the field name on one value at a time, so
`target.ip != "10.0.0.1"` also matches an event with that address and another one. In a YARA-L rule, one value must also
meet all such conditions, so a rule that asks for two addresses in `target.ip` would find nothing.

So on a field that can hold several values, the backend writes `all` in front of the field name when no value may match,
and in a YARA-L rule `any` when some value must. Google's pages on
[repeated fields in rules](https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields) and on
[UDM search](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search-best-practices) say that
conditions with these words look at all the values. A search needs no `any`, because it tests each condition by itself
([#75](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/75),
[#179](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/179),
[#199](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/199)):

| Rule on `target.ip` | UDM search | YARA-L |
| --- | --- | --- |
| `10.0.0.1` | `target.ip = "10.0.0.1" nocase` | `any $event1.target.ip = "10.0.0.1" nocase` |
| the same under `not` | `all target.ip != "10.0.0.1" nocase` | `all $event1.target.ip != "10.0.0.1" nocase` |
| `['::', '::1']` under `not` | `(all target.ip != /^::$/ nocase AND all target.ip != /^::1$/ nocase)` | `(all $event1.target.ip != /^::$/ nocase AND all $event1.target.ip != /^::1$/ nocase)` |
| `\|cidr: 10.0.0.0/8` | `net.ip_in_range_cidr(target.ip, "10.0.0.0/8")` | `net.ip_in_range_cidr(any $event1.target.ip, "10.0.0.0/8")` |
| `\|cidr: 10.0.0.0/8` under `not` | `all target.ip != /^10\./` | `(NOT net.ip_in_range_cidr(any $event1.target.ip, "10.0.0.0/8"))` |
| `null` | `all target.ip = ""` | `all $event1.target.ip = ""` |
| `null` under `not`, `\|exists: true` or `*` | `target.ip != ""` | `any $event1.target.ip != ""` |

- In a search, `not` with `|cidr` is written as a regular expression that matches the text of the addresses in the
  range, because the function has no form in a search that says that no address is in the range. It reads IPv6
  addresses in full and shortened with `::` (see [Google SecOps limitations](limitations.md) for the spellings it
  doesn't read).
- SecOps doesn't accept `all` with a [grouped field](grouped-fields.md) such as `ip`, so in a search the exclusion is
  written for each of its member fields.
- Different values can meet the conditions of a rule. That includes conditions on two fields of one list entry, such as
  the name and the type of a DNS question: a rule with both also finds an event in which one question has the name and
  another has the type.
- `null`, an empty string and `|exists: false` mean that no value is set, so they have `all` without `not`, and not with
  it.
- To find events where such a field isn't set, use `null`.
- A comparison that also adds `field != 0`, such as `network.dns.questions.type|lt: 5`, has neither word, because one
  value must meet both parts (see [Google SecOps limitations](limitations.md)). Under `not` it is an error.
- The line of such a field in `outcome:` can list values that didn't meet any condition.
- A [data table lookup](data-tables.md#exclusions-on-a-field-that-can-hold-several-values) under `not` is written as a
  join in a YARA-L rule, and is an error in a search.
- The backend finds these fields in the bundled UDM schema, which takes them from Google's UDM field list. A field with
  one value never gets the words, because SecOps rejects them there.

## Comparing two fields

`|fieldref` compares a field with another field of the same event
([#118](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/118)). In a `process_creation` rule, where
`User` is `target.user.userid` and `ParentUser` is `principal.user.userid`, `User|fieldref: ParentUser` is written:

```text
(target.user.userid = principal.user.userid nocase AND target.user.userid != "")
```

Under `not`, or with `|neq`, it is written:

```text
(target.user.userid != principal.user.userid nocase OR target.user.userid = "" OR principal.user.userid = "")
```

- A YARA-L rule has the same text, with `$event1.` in front of each field.
- For [Sysmon's](sysmon.md#limits) and [Defender's](edr-pipelines.md#refused-in-a-condition) events, comparing `User` is
  an error, because its domain and name are in two fields. For Defender's, so is comparing `Image` in a
  `process_creation` rule, because the path can be in [either of two fields](edr-pipelines.md#stored-elsewhere), and
  `TargetObject` or `NewName` in a registry rule, because the path is
  [split between two](edr-pipelines.md#registry-keys-and-values). For CrowdStrike Falcon's, comparing `TargetObject`,
  `LogonId`, `User` or a field that is [in either of two](edr-pipelines.md#falcon-fields-stored-elsewhere), such as
  `TargetFilename`, is an error too.
- In a proxy or web server rule, comparing a field for a part of the URL, such as `cs-uri-stem`, is an error (see
  [Conditions on the URL](web-and-dns-rules.md#conditions-on-the-url)).
- In Sigma a field that isn't set equals nothing, so the first form leaves out events where neither field is set, and
  the second finds events where only one is, or neither.
- `|cased|fieldref` leaves out `nocase`.
- A list of fields becomes one comparison for each, joined with `OR`, or with `AND` for `|all`.
- Both fields must hold text, and one value, and they must be two different UDM fields.
  [Limitations](limitations.md) lists what is refused.

## Processing Pipelines

To map more fields, limit queries to a log source or change values, add a pipeline of your own: see
[Writing your own pipeline](custom-pipelines.md).

The backend provides the following processing pipelines in `sigma.pipelines.secops`:

- `secops_udm_pipeline`: Converts Sigma rules into Google SecOps UDM (Unified Data Model) compatible format.
- `secops_sysmon_pipeline`: Maps the fields that Google's parser for Sysmon stores elsewhere. Add it in front of
  `secops_udm_pipeline` when Sysmon for Windows recorded the events (see [Sysmon](sysmon.md)).
- `secops_defender_pipeline` and `secops_crowdstrike_pipeline`: The same for Microsoft Defender for Endpoint and for
  CrowdStrike Falcon, instead of `secops_sysmon_pipeline` (see [EDR pipelines](edr-pipelines.md)).

`secops_udm_pipeline` performs the following transformations:

1. Removes the empty text parts that an earlier pipeline step left in string values, so a value converts as it
   does without them. The same step also runs at the start of each output format's pipeline, after every step of the
   pipelines before it. A step of your own that removes text from a value this pipeline converts, such as an integrity
   level or a hash with an algorithm prefix, must come before this pipeline
2. Determines the event types and field mappings from the rule's log source, and for some Windows logs its EventIDs
   (see [Event types](event-types.md)). An [EDR pipeline](edr-pipelines.md) in front of this one can choose other event
   types
3. Maps Sigma field names to their UDM equivalents, and treats `grouped.<name>` as the grouped field `<name>` (see
   [Grouped fields](grouped-fields.md)). For rules with `product: windows` and `service: sysmon`, this includes the
   mappings of `secops_sysmon_pipeline`, and for rules that name a [product](products.md) such as GitHub, the mappings
   of that product
4. Validates mapped fields against the UDM schema
5. Applies necessary transformations for UDM compatibility, such as removing the algorithm prefix from hash values
   (see [Field values](field-values.md#hashes)), or turning a condition on a path into a pattern for the whole URL (see
   [Conditions on the URL](web-and-dns-rules.md#conditions-on-the-url))
6. If `prepend_metadata` is `True`, prepends `metadata.log_type = <log_type> AND` to the query of a rule that names a
   [product](products.md) with a log type, `metadata.product_event_type = <kind of log> AND` to that of a
   [Zeek](products.md#zeek) rule, the condition on the product's name for the event that an
   [EDR pipeline](edr-pipelines.md) chose, and `metadata.event_type = <event_type> AND` when an event type applies
   (several types are joined with `OR` in parentheses, and the query keeps its parentheses unless the
   backend has checked that it has no `OR` outside parentheses; a query expression that isn't negated or part of an
   `and`, or text that a conversion callback, a query template or another postprocessing step changed, keeps them)

## Pipeline Args

`secops_udm_pipeline` has one argument, and the other pipelines have none. `prepend_metadata` can also be set as a
[backend option](#backend-options), which wins over this argument.

- `prepend_metadata`: whether the metadata conditions are written in front of the query
  - Defaults to `True`
  - When `True`, a rule that names a [product](products.md) with a log type gets `metadata.log_type = <log_type> AND`,
    a [Zeek](products.md#zeek) rule also gets `metadata.product_event_type = <kind of log> AND`, some rules get a
    condition on the product's name for the event from an [EDR pipeline](edr-pipelines.md), and a rule to which an
    event type applies gets `metadata.event_type = <event_type> AND`
  - When `True` and none applies to a rule (for example, its log source isn't mapped), no prefix is written and the
    query is the same as with `False`
  - When `False`, no such condition is written
