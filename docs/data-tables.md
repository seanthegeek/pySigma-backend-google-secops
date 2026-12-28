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

## Lookups under `not`

The backend writes a positive lookup exactly as your pipeline gives it. Under `not`, it writes only the three forms
above, with or without `nocase` as shown, and only when:

- the text is exactly one of them, with one space between the words and in lower case;
- the list name is made of ASCII letters, digits and `_`, with at most one `.` before a column name;
- the field holds one value.

Anything else is an error.

A field that can hold several values in one event, such as `target.ip` (where `DestinationIp` goes), is refused. SecOps
looks at
[one value at a time](https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields), so `not` would still match
an event when only some of its values are in the list. The same goes for a
[grouped field](grouped-fields.md) with such a member: `user`, `hostname`, `ip`, `domain`, `email` and `hash`. A field
that the UDM schema doesn't have is refused too, and so is a lookup without a field.

The grouped fields `file_path`, `process_id` and `namespace`, whose members each hold one value, are written. The
condition matches when no member's value is in the list. In a UDM search the grouped name is used, and in a YARA-L rule
each member gets its own negated lookup, joined with `AND`.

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

## A field with several values in a rule

In a YARA-L rule, you can leave out an event when any of the values is in the list with an `outcome:` variable. The
backend doesn't write this yet
([#195](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/195)), so add it by hand: convert the rule
without the filter, then add the `outcome:` line (to the `outcome:` section if the rule has one) and `and $listed = 0`
to the `condition:`.

```text
  outcome:
    $listed = max(if($event1.target.ip in %sigma_lists.servers, 1, 0))
  condition:
    $event1 and $listed = 0
```

We know of no form for UDM search that does this and returns events.
