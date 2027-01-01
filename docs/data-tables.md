# Data table and reference list lookups

Google SecOps can compare a field with a list kept outside the rule: a column of a
[data table](https://docs.cloud.google.com/chronicle/docs/investigation/data-tables), or a reference list, which Google
[is retiring](https://docs.cloud.google.com/chronicle/docs/reference/reference-lists) in favor of data tables. In a
Sigma rule, such a list is a placeholder, written with `|expand`:

```yaml
title: Logon command from an account that isn't an administrator
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: logon
  filter_admins:
    User|expand: '%admins%'
  condition: selection and not filter_admins
```

A processing pipeline of your own says which list the placeholder stands for, with pySigma's
`query_expression_placeholders` step. Save this as `data-tables.yml`:

```yaml
name: SecOps data tables
priority: 100
transformations:
  - id: admins
    type: query_expression_placeholders
    include: [admins]
    expression: "{field} in %{id} nocase"
    mapping:
      admins: sigma_lists.admins
```

Then add it to the conversion with a second `-p`:

```bash
sigma convert -t secops -p secops_udm -p data-tables.yml rule.yml
sigma convert -t secops -p secops_udm -p data-tables.yml -f yara_l rule.yml
```

The first command writes:

```text
metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = /logon/ nocase AND (NOT target.user.userid in %sigma_lists.admins nocase)
```

Here `sigma_lists` is the data table and `admins` its column. For a reference list, give its name alone. Create the
list before you save a rule that names it.

Write a Windows path in a text column of a data table with single backslashes, as the event holds it, not doubled as in
a quoted string of a search. In a reference list of strings, double them (`C:\\Windows\\explorer.exe`), because
[a backslash there escapes the character after it](https://docs.cloud.google.com/chronicle/docs/reference/reference-lists#string_reference_lists).

## Which lookup to write

The `expression` is the text the backend writes, with the field's name in place of `{field}` and the list's name in place
of `{id}`. Google's
[reference list and data table syntax page](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax)
describes these forms:

| Expression | What the column or list holds |
| --- | --- |
| `{field} in %{id}` | Text values |
| `{field} in regex %{id}` | Regular expressions |
| `{field} in cidr %{id}` | Network ranges in CIDR notation |

The first two can end in `nocase`, which ignores letter case; the page documents it for string and regular expression
lists. Sigma compares text without regard to letter case, so the example above has it.

In a proxy or web server rule, a lookup on `c-uri` or `cs-uri` compares the whole URL with the list. So does one on
`uri` or `c-uri` in a rule for [Zeek's HTTP log](products.md#zeek), where the URL is the host and the URI together. The
pipeline that fills in the placeholder must then run before `secops_udm`, so give it a `priority` below 20. After it,
the placeholder is an error. In proxy and web server rules, a lookup on a field for a
[part of the URL](web-and-dns-rules.md#conditions-on-the-url), such as `cs-uri-stem`, is always an error.
So is one on `TargetObject` or `NewName` with an [EDR pipeline](edr-pipelines.md#registry-keys-and-values), because the
path is in two fields.

## Lookups under `not`

The backend writes a positive lookup exactly as your pipeline gives it. Under `not`, it writes only the three forms
above, with or without `nocase` as shown, and only when:

- the text is exactly one of them, with one space between the words and in lower case;
- the list name is made of ASCII letters, digits and `_`, with at most one `.` before a column name;
- the field holds one value, or the output is a YARA-L rule and
  [the next section](#exclusions-on-a-field-that-can-hold-several-values) says that it can be written.

Anything else is an error.

The grouped fields `file_path`, `process_id` and `namespace`, whose members each hold one value, are written. The
condition matches when no member's value is in the list. In a UDM search the grouped name is used, and in a YARA-L rule
each member gets its own negated lookup, joined with `AND`.

The other [grouped fields](grouped-fields.md) (`user`, `hostname`, `ip`, `domain`, `email` and `hash`) have a member
that can hold several values, and are refused in both formats: name one member field in the rule instead, such as
`target.ip`. A field that the UDM schema doesn't have is refused too, and so is a lookup without a field.

## Exclusions on a field that can hold several values

A field such as `target.ip` (where `DestinationIp` goes) can hold several values in one event, and SecOps looks at
[one value at a time](https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields). So `NOT ... in` would still
match an event when only some of its values are in the list. In a YARA-L rule, the backend joins the event with the data
table instead, and reports only events for which the table has no row. Google calls this a
[left anti-join](https://docs.cloud.google.com/chronicle/docs/investigation/outer-joins). A UDM search has no such form
that we know of, so there it is an error.

For example, this rule leaves out connections to known servers:

```yaml
title: Outbound SMB connection
status: test
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationPort: 445
  filter_known:
    DestinationIp|expand: '%file_servers%'
  condition: selection and not filter_known
level: high
```

With this pipeline:

```yaml
name: SecOps data tables
priority: 100
transformations:
  - id: file_servers
    type: query_expression_placeholders
    include: [file_servers]
    expression: "{field} in cidr %{id}"
    mapping:
      file_servers: known_servers.networks
```

it becomes:

```text
rule outbound_smb_connection {
  meta:
    rule_name = "Outbound SMB connection"
    status = "test"
    severity = "High"

  events:
    $event1.metadata.event_type = "NETWORK_CONNECTION"
    $event1.target.port = 445
    $event_id = $event1.metadata.id
    $listed = $event1.target.ip
    net.ip_in_range_cidr($listed, %known_servers.networks)

  match:
    $event_id over 5m

  outcome:
    $risk_score = max(80)

  condition:
    $event1 and #known_servers = 0
}
```

The two lines with `$event_id` make a group of each event, with all the values of `target.ip` in it, and
`#known_servers = 0` says that no row of the table belongs to any of them. An event whose field isn't set is reported.

Each lookup has its own line for the join:

| Expression | Join | Type of the column |
| --- | --- | --- |
| `{field} in %{id}` | `$listed = %table.column` | String |
| `{field} in %{id} nocase` | `$listed = %table.column nocase` | String |
| `{field} in regex %{id}` | `re.regex($listed, %table.column)` | Regular expression |
| `{field} in cidr %{id}` | `net.ip_in_range_cidr($listed, %table.column)` | CIDR |

Choose the type of the column when you create the table. A column's type, header and mapping, the primary key and which
columns are repeated
[can't be changed after the table is saved](https://docs.cloud.google.com/chronicle/docs/investigation/data-tables).
`nocase` can't be used with `in regex` here: start a pattern in the table with `(?i)` to ignore letter case.

### When the exclusion can be written

The join covers the whole rule, so the backend writes it only when:

- every event the rule finds must pass the exclusion, as in `selection and not filter`, `not (filter or other)` and
  `|neq`. In `selection or not filter` and `not (selection and filter)` it is only one of several ways to match;
- it is the only such lookup in the rule, and the rule has one condition;
- the rule has another condition too. The event type filter and the conditions on the log type, the
  kind of Zeek log and an [EDR product's name for the event](edr-pipelines.md) don't count;
- the list is a column of a data table, not a reference list;
- the field holds text, as an address or a name does;
- the table's name doesn't start with a digit, and isn't the name of a variable of the rule, such as `event1`,
  `event_id` or `risk_score`, in any letter case;
- no other condition of the rule is tested on one value of the same field, or of the same list of entries. A second
  lookup on `target.ip` is, for example, and so is `network.dns.questions.type|lt: 5` next to a lookup on
  `network.dns.questions.name`. The join would then see only the values that meet that condition. Most conditions on
  such a field don't get in the way, because they are
  [written with `any` or `all`](usage.md#fields-that-can-hold-several-values).

Otherwise the rule is an error that says which of these it is. A [correlation rule](correlation-rules.md) can't refer to
a rule with such an exclusion.

### What changes in the rule

- Google treats a rule with a data table join as a
  [multi-event rule](https://docs.cloud.google.com/chronicle/docs/investigation/data-tables), also when it is about one
  event.
- Such a rule
  [can't run in real time, and SecOps doesn't fetch every event sample](https://docs.cloud.google.com/chronicle/docs/investigation/data-tables#limitations)
  of its detections.
- It may run slowly. Google's
  [outer joins page](https://docs.cloud.google.com/chronicle/docs/investigation/outer-joins) recommends specific and
  narrow filters, so let the rest of the rule select few events.
- `$risk_score` is written as `max(80)` instead of `80`, because an `outcome:` variable of a rule with a `match:`
  section [needs an aggregation function](https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax).
- A step of a pipeline that changes the lines of the join, the `match:` line or the `condition:` line is an error,
  because the rule would then report the events it is meant to leave out.

## Limits

Google's
[syntax page](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax) limits the `in` lookups:

| | In a rule | In a search |
| --- | --- | --- |
| All `in` lookups | 10 | 7 |
| `in regex` | 5 | 4 |
| `in cidr` | 5 | 2 |

In a search, a lookup on a [grouped field](grouped-fields.md) counts as one. In a YARA-L rule, the backend writes one
for each member, so some lookups are over the limit by themselves:

| Grouped field | Lookups in a rule | Over the limit in a rule |
| --- | --- | --- |
| `hash` | 13 | always |
| `ip` | 11 | always |
| `domain` | 10 | with `in regex` or `in cidr` |
| `user` | 9 | with `in regex` or `in cidr` |
| `hostname`, `process_id` | 8 | with `in regex` or `in cidr` |
| `email`, `file_path` | 6 | with `in regex` or `in cidr` |
| `namespace` | 3 | no |

The backend doesn't count lookups, so it gives no error for this. To stay within the limit in a rule, look up one member
field by its UDM name, for example `target.process.file.sha256|expand: '%bad_hashes%'` instead of
`sha256|expand: '%bad_hashes%'`. The rule then searches only that field.
