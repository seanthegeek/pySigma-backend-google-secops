# Field mappings

Field mappings are chosen as in version 1.0.0, apart from the changes the [changelog](../CHANGELOG.md) lists:

1. The rule's own `event_types` key, if it has one: each type's group, from the table `EVENT_TYPE_FIELD_GROUPS` in
   `sigma/pipelines/secops/event_types.py`. Types not in that table have no group.
2. Otherwise the category, the service or the product, the first found in the first table below. Each name is looked
   up only among names of its own kind.
3. Otherwise the EventIDs in sections whose names start with `sel`: in each, the first top-level `EventID` item with a
   value in the second table below. This ignores the condition and other sections, as 1.0.0 did, so that a rule keeps
   its field mappings whatever its filter. If that finds none, `EventID` items inside a list of maps in those sections
   count.

The groups are `process`, `file`, `network`, `registry`, `authentication` and `common`, from `mappings.py`. A group
maps Sigma field names to UDM fields for that kind of event, and the common mappings (shared by every kind) are
applied to the fields the group doesn't map. "common only" means the rule has no group of its own.
The `metadata.event_type` filter and the rule's `event_types` key are explained on [Event types](event-types.md).

When several EventIDs have different groups, the groups are merged. Where two groups map the same Sigma field
differently, the first of `file`, `network`, `process`, `registry`, `common` and `authentication` wins. That is the
order this fork's `main` used: it sorted the event types by name and let the first win. (Version 1.0.0 merged them in
an order that changed with Python's string hashing.) For a rule's own `event_types`, the group of the alphabetically
first type wins.

| Category, service or product | Field mappings |
| --- | --- |
| `category: process_creation` | `process` |
| `category: process_access` | `process` |
| `category: process_termination` | `process` |
| `category: image_load` | `process` |
| `category: file_event` | `file` |
| `category: file_change` | `file` |
| `category: file_rename` | `file` |
| `category: file_delete` | `file` |
| `category: file_access` | `file` |
| `category: registry_add` | `registry` |
| `category: registry_delete` | `registry` |
| `category: registry_set` | `registry` |
| `category: registry_event` | `registry` |
| `category: network_connection` | `network` |
| `category: dns_query` | `network` |
| `category: create_remote_thread` | `process` |
| `category: driver_load` | `process` |
| `category: create_stream_hash` | `file` |
| `category: pipe_created` | `file` |
| `category: dns` | `network` |
| `category: firewall` | `network` |
| `category: proxy` | `network` |
| `category: webserver` | `network` |
| `service: dns` | `network` |
| `service: wmi` | `process` |
| `service: powershell` | `process` |
| `service: apache` | `network` |
| `service: nginx` | `network` |
| `product: apache` | `network` |
| `product: nginx` | `network` |
| `product: mysql` | common only |
| `product: postgresql` | common only |

| Event ID, on any log | Field mappings |
| --- | --- |
| 1 | `process` |
| 3 | `network` |
| 4 | `common` |
| 5 | `process` |
| 6 | `process` |
| 7 | `process` |
| 8 | `process` |
| 9 | `file` |
| 10 | `process` |
| 11 | `file` |
| 12 | `registry` |
| 13 | `registry` |
| 14 | `registry` |
| 15 | `file` |
| 16 | `common` |
| 17 | `file` |
| 18 | `file` |
| 19 | `process` |
| 20 | `process` |
| 21 | `process` |
| 22 | `network` |
| 23 | `file` |
| 24 | `process` |
| 25 | `process` |
| 26 | `file` |
| 4624 | `authentication` |
| 4625 | `authentication` |
| 4688 | `process` |
| 4663 | common only |
| 5156 | `network` |
| 4656 | common only |
| 4660 | common only |
| 4657 | common only |
| 4697 | common only |
| 4720 | `authentication` |
| 4728 | common only |
| 4732 | common only |
| 4756 | common only |

## Grouped fields

Some Sigma fields map to a grouped field: a UDM search name that stands for several UDM fields, such as `hash`
(`Hashes`, `md5`, `sha1`, `sha256`, `sha512` and `imphash` map to it), `ip`, `hostname`, `user`, `file_path` or
`process_id`. Google's
[search syntax reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference#search-grouped-fields)
lists them under "Types of grouped UDM fields". A search on one looks for the value in each of its member fields.

The two output formats write a grouped field differently:

- The `default` format writes the grouped name alone, as UDM search expects: `hash = "abc" nocase`.
- A YARA-L rule writes it as `$event1.grouped.<name>`: `$event1.grouped.hash = "abc" nocase`. A SecOps tenant
  rejected `$event1.hostname` and compiled `$event1.grouped.<name>` in a comparison with a quoted string for each
  of `ip`, `domain`, `hostname`, `user`, `email`, `file_path`, `hash` and `process_id`. Other forms that compiled: a
  regular expression on `file_path` and on `hostname`, `!=` on `user`, `net.ip_in_range_cidr` (and `NOT` with it) on
  `ip`, `grouped.hostname` as a `match:` key, and `array_distinct` on `grouped.hash` in
  `outcome:`. Compiling doesn't show which events a rule matches
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55),
  [#145](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/145)). A rule that writes
  `grouped.hash` itself is treated as `hash`.
- SecOps rules have no `grouped.namespace`, so a YARA-L rule that uses `namespace` is rejected with an error that
  names its member fields, `principal.namespace`, `src.namespace` and `target.namespace`. Use one of those instead.

In a YARA-L rule, grouped fields are written in the `meta:` `fields` line but left out of `outcome:` (see
[Usage](usage.md#yara-l-rule-layout)). What `!=` means on a grouped field in a rule isn't confirmed (see
[Google SecOps limitations](limitations.md)).
