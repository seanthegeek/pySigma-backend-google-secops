# Grouped fields

UDM search has grouped fields: names such as `hash`, `ip` or `user` that search several UDM fields of a similar type
at once. Google's [YARA-L functions page](https://docs.cloud.google.com/chronicle/docs/yara-l/functions) says "In UDM
search, grouped fields are used to search across multiple fields of a similar type". The member fields of each come
from the "Types of grouped UDM fields" table in Google's
[search syntax reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference), as
the bundled schema lists them:

| Grouped field | Member fields |
| --- | --- |
| `domain` | `about.administrative_domain`, `about.asset.network_domain`, `network.dns.questions.name`, `network.dns_domain`, `principal.administrative_domain`, `principal.asset.network_domain`, `target.administrative_domain`, `target.asset.hostname`, `target.asset.network_domain`, `target.hostname` |
| `email` | `intermediary.user.email_addresses`, `network.email.from`, `network.email.to`, `principal.user.email_addresses`, `security_result.about.user.email_addresses`, `target.user.email_addresses` |
| `file_path` | `principal.file.full_path`, `principal.process.file.full_path`, `principal.process.parent_process.file.full_path`, `target.file.full_path`, `target.process.file.full_path`, `target.process.parent_process.file.full_path` |
| `hash` | `about.file.md5`, `about.file.sha1`, `about.file.sha256`, `principal.process.file.md5`, `principal.process.file.sha1`, `principal.process.file.sha256`, `security_result.about.file.sha256`, `target.file.md5`, `target.file.sha1`, `target.file.sha256`, `target.process.file.md5`, `target.process.file.sha1`, `target.process.file.sha256` |
| `hostname` | `intermediary.hostname`, `observer.hostname`, `principal.asset.hostname`, `principal.hostname`, `src.asset.hostname`, `src.hostname`, `target.asset.hostname`, `target.hostname` |
| `ip` | `intermediary.ip`, `observer.ip`, `principal.artifact.ip`, `principal.asset.ip`, `principal.ip`, `src.artifact.ip`, `src.asset.ip`, `src.ip`, `target.artifact.ip`, `target.asset.ip`, `target.ip` |
| `namespace` | `principal.namespace`, `src.namespace`, `target.namespace` |
| `process_id` | `principal.process.parent_process.pid`, `principal.process.parent_process.product_specific_process_id`, `principal.process.pid`, `principal.process.product_specific_process_id`, `target.process.parent_process.pid`, `target.process.parent_process.product_specific_process_id`, `target.process.pid`, `target.process.product_specific_process_id` |
| `user` | `about.user.userid`, `observer.user.userid`, `principal.user.user_display_name`, `principal.user.userid`, `principal.user.windows_sid`, `src.user.userid`, `target.user.user_display_name`, `target.user.userid`, `target.user.windows_sid` |

The common field mappings send several Sigma fields to a grouped field, for example `Hashes`, `md5`, `sha1` and
`sha256` to `hash`, and `ComputerName`, `User` and `IpAddress` to `hostname`, `user` and `ip` (see
[Field mappings](field-mappings.md)).

## The default format (UDM search)

A search writes the grouped field as it is when any member may match: `hash = "abc" nocase`. That finds the same events
as an `OR` of its member fields, and `hostname != ""` finds the events where some member is set.

When no member may match, or none may be set, the search has a condition for each member
([#199](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/199)), because `user != "A"` also finds an
event in which one member is `A` and another isn't, and SecOps doesn't accept
[`all`](usage.md#fields-that-can-hold-several-values) with a grouped field.

| Rule (`namespace`) | UDM search |
| --- | --- |
| `namespace: abc` | `namespace = "abc" nocase` |
| the same under `not` | `principal.namespace != "abc" nocase AND src.namespace != "abc" nocase AND target.namespace != "abc" nocase` |
| `namespace: null` | `(principal.namespace = "" AND src.namespace = "" AND target.namespace = "")` |
| `namespace\|exists: true`, or `null` under `not` | `namespace != ""` |

The conditions on the members are joined as in YARA-L, which the next section describes. A
[list lookup](data-tables.md) keeps the grouped field, also under `not`, where only `namespace`, `file_path` and
`process_id` can have one.

Google's UDM field list also names eight of the grouped fields (all but `namespace`) as fields of `grouped`, such as
`grouped.hash`. On a SecOps tenant, `grouped.hash = "<hash>"` was accepted but found no events, in UDM search and in a
YARA-L rule. So the pipeline treats a rule that writes `grouped.<name>` as if it wrote `<name>`, in both formats
([#148](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/148)). `grouped.namespace` isn't a UDM
field and is rejected.

## YARA-L

A YARA-L rule has no field for a grouped field: on a SecOps tenant, `$event1.hash` doesn't compile. So in YARA-L the
backend writes a condition on a grouped field as the same condition on each of its member fields
([#145](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/145)):

| Rule (`namespace`) | `events:` line |
| --- | --- |
| `namespace: abc` | `($event1.principal.namespace = "abc" nocase OR $event1.src.namespace = "abc" nocase OR $event1.target.namespace = "abc" nocase)` |
| the same under `not` | `$event1.principal.namespace != "abc" nocase AND $event1.src.namespace != "abc" nocase AND $event1.target.namespace != "abc" nocase` |
| `namespace: null` | `($event1.principal.namespace = "" AND $event1.src.namespace = "" AND $event1.target.namespace = "")` |
| `namespace\|exists: true` | `($event1.principal.namespace != "" OR $event1.src.namespace != "" OR $event1.target.namespace != "")` |
| `namespace\|contains: [a, b]` | `($event1.principal.namespace = /a\|b/ nocase OR $event1.src.namespace = /a\|b/ nocase OR $event1.target.namespace = /a\|b/ nocase)` |

- A value that any member may match (a string, a wildcard, `|re`, a number, `|cidr`, `|exists: true`) is an `OR` of
  the members. Negated, no member may match: an `AND` of the opposite conditions.
- `null`, an empty string and `|exists: false` hold when every member is empty: an `AND` of the members. Negated, some
  member is set: an `OR`.
- A value list that stays one list is written as one list per member, joined with `OR`. Each value of the list is
  anchored and escaped as it would be alone
  ([#18](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/18),
  [#28](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/28)). For `hostname: ['a', 'b.c']`, both
  formats write `/^a$|^b\.c$/ nocase`, on the grouped field in the default format and on each member in YARA-L. A list
  whose values are all `|cased` has no `nocase`
  ([#29](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/29)).
- Some lists are written value by value instead, so each value gets its own condition, written as it would be alone (an
  exact match for a string without wildcards). Among them are:
  - a list with a value that isn't a string or a number, such as `null`, or with a value of only `*`, which means that
    [the field is set](usage.md#testing-whether-a-field-is-set), in both formats and on any field.
    `namespace: ['a', null]` is
    `(namespace = "a" nocase OR (principal.namespace = "" AND src.namespace = "" AND target.namespace = ""))` in the
    default format;
  - a list with an empty value (`''`), in both formats. On a grouped field it means that no member is set, which `^$` in
    a regular expression doesn't say
    ([#161](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/161)).
    This also applies to any other field that can hold several values;
  - a list that mixes `|cased` and other values, in both formats and on any string field, because one regular expression
    either ignores case or doesn't (#29);
  - in YARA-L, a list on a grouped field with a member that holds numbers, an enum or true/false, which can't take a
    regular expression. No grouped field in the bundled schema has one.
- `|all` is an `AND` of the values, each an `OR` of the members.
- A value the backend rejects on the grouped field is rejected in both formats. For a single value the error is the
  same. For a list it can differ. For example, the error for a line break can quote the list's regular expression, and
  on `hash` the one YARA-L writes for a member leaves out the values that go only to other members. The errors for
  a comparison such as `|gt` and for a field reference name the grouped field; the error for a boolean, which comes from
  pySigma, names no field.
- A grouped field can't be [compared with another field](usage.md#comparing-two-fields) (`|fieldref`), in either format,
  because it stands for several fields.
- Some members can hold several values in one event, such as `principal.ip`, and others only one, such as
  `principal.artifact.ip`. Only the first kind has `any` or `all` in front of the field name. In YARA-L, `ip: 10.0.0.1`
  has `any $event1.principal.ip = "10.0.0.1" nocase` and `$event1.principal.artifact.ip = "10.0.0.1" nocase` among its
  conditions, and under `not` the first of them is `all $event1.principal.ip != "10.0.0.1" nocase`, or in a search
  `all principal.ip != "10.0.0.1" nocase`. See
  [Fields that can hold several values](usage.md#fields-that-can-hold-several-values)
  ([#75](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/75),
  [#179](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/179)).
- A grouped field gets no line in `outcome:`; it stays in the `meta:` `fields` line (see [Usage](usage.md)).

### Hash values

Where the members of `hash` are written, a value whose algorithm the backend can tell goes only to the members for that
algorithm: four `md5`, four `sha1` and five `sha256` fields. The algorithm comes from the value's `MD5=`, `SHA1=` or
`SHA256=` prefix (or the same name before `|`), or, for a value of only hexadecimal digits without wildcards, from its
length (32, 40 or 64). Any other value goes to all 13 members. An `IMPHASH=` value, and the Sigma fields `imphash` and
`Imphash`, go to `target.process.file.file_metadata.pe.import_hash` in both formats, or to another field with
[`secops_crowdstrike`](edr-pipelines.md#falcon-fields-stored-elsewhere). A search for SHA-512 on `hash`,
such as a value of 128 hexadecimal digits, is an error. The [Hashes section of Field values](field-values.md#hashes) has
the details. This assumes a digest of one algorithm is never stored in another algorithm's field.

### Rule size

Writing every member makes a rule longer: a condition on `hash` repeats its value up to 13 times. SecOps rejects a
rule longer than 1,000,000 characters, so the backend rejects one too (see
[Google SecOps limitations](limitations.md)). SigmaHQ's longest converted rule, `driver_load_win_vuln_drivers.yml`,
is about 82% of that limit. For a longer list, put the values in a SecOps data table and look them up with
`in %table.column`, as Google's
[reference lists and data tables page](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax)
describes. In a YARA-L rule, look up a single member field, such as `target.process.file.sha256`: a lookup on `hash`
itself is written 13 times, more than Google allows. See
[Data table and reference list lookups](data-tables.md#limits) for the limits and for how a pipeline writes a lookup.
