# Event types

When an event type applies, the query starts with a `metadata.event_type` filter, so that it only looks at the kind of
events the rule is about. For example, a `process_creation` rule gets
`metadata.event_type = "PROCESS_LAUNCH" AND ...`. Several event types are joined with `OR` in parentheses, and the
query is in parentheses when it could have an `OR` outside them, so that the `OR` can't group with the event types:
`metadata.event_type = "PROCESS_LAUNCH" AND (... OR ...)`. For a rule that names a [product](products.md) with a log
type of its own, a `metadata.log_type` condition comes before the event types, and for a [Zeek](products.md#zeek) rule
also one on the kind of log. With an [EDR pipeline](edr-pipelines.md), some rules get a condition on the product's own
name for the event, some of them in place of the event type.

The rule's field mappings (which UDM field each Sigma field becomes) are chosen separately, so a rule that gets no
filter keeps its field mappings. `resolve_event_types` and
`resolve_field_groups` in `sigma/pipelines/secops/event_types.py` make the two choices. A rule's own `event_types` key
replaces both; `SetRuleEventSourceTransformation` in `sigma/pipelines/secops/transformations.py` handles it. What that
means for a rename is under [Registry renames](field-mappings.md#registry-renames).

The field mappings are on [Field mappings](field-mappings.md), and the conversion of Sysmon `EventType` values is on
[Field values](field-values.md).

## How the filter is chosen

1. **The rule's own `event_types` key.** If the rule has a top-level `event_types` value (a name or a list of names
   from the UDM `metadata.event_type` list), it replaces everything below, and the field mappings follow the types it
   names, with those of a [product](products.md) in front. A [`service: netflow`](field-mappings.md#network-flow-logs)
   rule also keeps its `netflow` mappings, whatever the types are, and so does a
   [`category: network`](field-mappings.md#network-connections-and-dns-messages) rule with `service: connection` or
   `service: dns` its own. A [firewall](field-mappings.md#firewall-rules) rule
   and a [DNS, proxy or web server](web-and-dns-rules.md) rule keep the mappings of their category only when at least
   one of the types is a network type, such as `NETWORK_HTTP`. The conditions on the log type and the kind of Zeek log
   stay, but the one that an [EDR pipeline](edr-pipelines.md) adds on the product's name for the event doesn't. A name
   that isn't a UDM event type is an error. For example, `event_types: SERVICE_CREATION` gives most rules only the
   common field mappings, because no field group belongs to that type.
2. **Otherwise, the types that an [EDR pipeline](edr-pipelines.md) gives the rule's category**, if you use one and it
   applies to the rule. Some categories get only the product's name for the event and no type. The field mappings are
   chosen as below.
3. **Otherwise, the first of these that applies**, looked up in the tables below. A rule for one of the
   [Zeek logs](products.md#zeek) with mappings of its own gets none of them:
   1. the Windows category, for `product: windows`;
   2. the category, for any product, with the service for `category: network`;
   3. for `product: windows` with `service: sysmon` or one of the Windows channels in
      [Windows channel EventIDs](#windows-channel-eventids), the EventIDs the rule requires (for a channel, those of
      the provider the rule names or the channel's usual one);
   4. the service;
   5. the product.
4. **If none applies, no filter is written.** The query is then the same as with `prepend_metadata=False`, unless the
   rule names a [product](products.md) that has a log type. Then it still has the condition on the log type and, for
   Zeek, the one on the kind of log.

EventIDs count only when the rule's condition requires them, and only when every one of them is in the table for that
log:

- Every way the condition can match must test `EventID` against plain values, such as `EventID: 1` or
  `EventID: [4624, 4625]`. These don't count: a condition like `selection or other` where `other` doesn't test
  `EventID`, a `not`, a value with a wildcard, and a modifier such as `|re`.
- If one required EventID isn't in the table, none of them is used, and the service and then the product are tried.
  The field mappings don't change.
- If the EventIDs have several event types, the filter lists them joined with `OR`.
- EventIDs are read only for `service: sysmon` and the Windows channels in the table below, with `product: windows`,
  because the same number means something else on another log. `service: sysmon` with no product gets no filter from
  its EventIDs.
- On a Windows channel the same number also means different things for different providers, so the EventID is looked up
  under one provider (see [Windows channel EventIDs](#windows-channel-eventids)).

The event type tables follow Google's parser documentation:

- **Sysmon** follows the
  [WINDOWS_SYSMON parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon),
  "Field mapping reference: Event Identifier to Event Type". The Windows categories take the Sysmon EventIDs that the
  [Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
  gives them.
- **The Windows channels** follow the
  [WINEVTLOG parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog), "Field mapping
  reference: device event field to UDM field by EventID", which gives types by provider and EventID. Where a row names
  several types (EventID 4663, by object type), the filter lists all of them.

## Windows categories

For `product: windows`. `registry_add`, `registry_delete` and `registry_event` read Google's row for Sysmon EventID 12
as setting `metadata.event_type`. Google's text for that row names `target.resource.name` in two of its three
sentences, so EventID 12 isn't in the Sysmon EventID table below, and a `service: sysmon` rule for it gets no filter.
`create_remote_thread` gets `PROCESS_INJECTION` as well as Google's `PROCESS_MODULE_LOAD` for EventID 8, because a
remote thread is process injection and that is the type the category had before; a `service: sysmon` rule for EventID 8
follows Google's row alone and gets only `PROCESS_MODULE_LOAD`.

| Windows category | Sysmon event IDs | Event types |
| --- | --- | --- |
| `process_creation` | 1 | `PROCESS_LAUNCH` |
| `file_change` | 2 | `FILE_MODIFICATION` |
| `network_connection` | 3 | `NETWORK_CONNECTION` |
| `sysmon_status` | 4, 16 | `SETTING_MODIFICATION` |
| `process_termination` | 5 | `PROCESS_TERMINATION` |
| `driver_load` | 6 | `PROCESS_MODULE_LOAD` |
| `image_load` | 7 | `PROCESS_MODULE_LOAD` |
| `create_remote_thread` | 8 | `PROCESS_INJECTION`, `PROCESS_MODULE_LOAD` |
| `raw_access_thread` | 9 | `FILE_READ` |
| `process_access` | 10 | `PROCESS_OPEN` |
| `file_event` | 11 | `FILE_CREATION` |
| `registry_add` | 12 | `REGISTRY_CREATION` |
| `registry_delete` | 12 | `REGISTRY_DELETION` |
| `registry_event` | 12, 13, 14 | `REGISTRY_CREATION`, `REGISTRY_DELETION`, `REGISTRY_MODIFICATION` |
| `registry_set` | 13 | `REGISTRY_MODIFICATION` |
| `registry_rename` | 14 | `REGISTRY_MODIFICATION` |
| `create_stream_hash` | 15 | `FILE_CREATION` |
| `pipe_created` | 17, 18 | `PROCESS_UNCATEGORIZED` |
| `wmi_event` | 19, 20, 21 | `USER_RESOURCE_ACCESS` |
| `dns_query` | 22 | `NETWORK_DNS` |
| `file_delete` | 23 | `FILE_DELETION` |
| `clipboard_capture` | 24 | `RESOURCE_READ` |
| `process_tampering` | 25 | `PROCESS_LAUNCH` |
| `file_delete_detected` | 26 | `FILE_DELETION` |
| `sysmon_error` | 255 | `SERVICE_UNSPECIFIED` |
| `file_access` | none | `FILE_READ` |
| `file_rename` | none | `FILE_MOVE` |

## Sysmon EventIDs

For `product: windows` and `service: sysmon`, when the rule requires these EventIDs.

| Sysmon event ID | Event types |
| --- | --- |
| 1 | `PROCESS_LAUNCH` |
| 2 | `FILE_MODIFICATION` |
| 3 | `NETWORK_CONNECTION` |
| 4 | `SETTING_MODIFICATION` |
| 5 | `PROCESS_TERMINATION` |
| 6 | `PROCESS_MODULE_LOAD` |
| 7 | `PROCESS_MODULE_LOAD` |
| 8 | `PROCESS_MODULE_LOAD` |
| 9 | `FILE_READ` |
| 10 | `PROCESS_OPEN` |
| 11 | `FILE_CREATION` |
| 13 | `REGISTRY_MODIFICATION` |
| 14 | `REGISTRY_MODIFICATION` |
| 15 | `FILE_CREATION` |
| 16 | `SETTING_MODIFICATION` |
| 17 | `PROCESS_UNCATEGORIZED` |
| 18 | `PROCESS_UNCATEGORIZED` |
| 19 | `USER_RESOURCE_ACCESS` |
| 20 | `USER_RESOURCE_ACCESS` |
| 21 | `USER_RESOURCE_ACCESS` |
| 22 | `NETWORK_DNS` |
| 23 | `FILE_DELETION` |
| 24 | `RESOURCE_READ` |
| 25 | `PROCESS_LAUNCH` |
| 26 | `FILE_DELETION` |
| 255 | `SERVICE_UNSPECIFIED` |

## Windows channel EventIDs

For `product: windows` and one of these `service` values, when the rule requires EventIDs. Google's page gives an event
type by provider (the Windows component that wrote the event) and EventID, not by EventID alone: for example, EventID 16
is `REGISTRY_MODIFICATION` under Microsoft-Windows-Kernel-General and `SYSTEM_AUDIT_LOG_UNCATEGORIZED` under
Microsoft-Windows-HAL. The filter therefore looks the EventIDs up under one provider:

1. **The condition requires exactly one `Provider_Name`** (a plain value, in ASCII letters; case doesn't matter): that
   provider, on any of these channels. For example, `Provider_Name: Microsoft-Windows-Eventlog` with EventID 1102 on
   `service: security` gets `SYSTEM_AUDIT_LOG_WIPE`.
2. **No section of the rule mentions `Provider_Name`** (or `metadata.product_name`, the UDM field it becomes): the
   channel's default provider from the table below.
3. **Anything else gets no filter from the EventIDs:** two providers, a `Provider_Name` that is only in one branch of an
   `or`, under `not` or in a section the condition doesn't use, a value with a modifier such as `|contains`, or a name
   with non-ASCII letters.

`service: system` and `service: application` have no default provider, because many providers write to those
channels and reuse the same EventIDs. A rule for them needs a `Provider_Name`, or it gets no filter. For example,
`service: system` with `Provider_Name: Service Control Manager` and EventID 7045 gets `SERVICE_CREATION`. An EventID
that Google's page doesn't document for the chosen provider gives no filter. When a rule requires several EventIDs,
all of them must be documented for that provider.

| Service | Default provider | Documented EventIDs for the default provider |
| --- | --- | --- |
| `security` | Microsoft-Windows-Security-Auditing | 419 |
| `powershell` | Microsoft-Windows-PowerShell | 14 |
| `powershell-classic` | PowerShell | 4 |
| `taskscheduler` | Microsoft-Windows-TaskScheduler | 18 |
| `wmi` | Microsoft-Windows-WMI-Activity | 5 |
| `dns-client` | Microsoft-Windows-DNS-Client | 10 |
| `system` | required | none: depends on the provider |
| `application` | required | none: depends on the provider |

The types come from `sigma/pipelines/secops/winevtlog_event_types.json`, which `utils/get_winevtlog_event_types.py`
generates from Google's page (last updated 2026-12-01). It has 155 providers and 1,256 provider and
EventID pairs. It leaves out 26 more pairs that the page doesn't describe clearly enough to read safely; a rule for
one of them gets no filter. The file's `skipped` list gives the reason for each. The default providers come from
Microsoft's documentation of each channel; the `wmi` and `dns-client` choices are inferred from the channel names, and
wait for a SecOps tenant to confirm them
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)).

`service: powershell` is typed this way too. 1.0.0 gave every such rule `PROCESS_LAUNCH`, but Google gives that type
only to a few of the provider's EventIDs (4103, 4104 and 24577) and other types to the rest. A `powershell` rule that
requires no EventID, or one that Google doesn't document, gets no filter, and so does one with any product other than
`windows`. Its field mappings are unchanged.

## Other log sources

No Google parser table covers these. They keep the types of version 1.0.0, except where the
[changelog](../CHANGELOG.md) says otherwise (for example `service: wmi` without one of the five EventIDs that Google
documents for Microsoft-Windows-WMI-Activity, and `category: file_event`, have no type, and `category: webserver` has
`NETWORK_CONNECTION` too, the type of some events of load balancers and similar products in front of a server). The
Windows categories above come first for `product: windows`, so these rows are for other products, for rules with no
product, and for the five product-independent categories (`dns`, `firewall`, `proxy`, `webserver` and `network`), which
also apply on Windows.

Categories whose only Sysmon source is an event that exists only on Windows (the registry, named pipes, remote
threads, driver and image loads, alternate data streams, file creation time changes and DNS queries) have no type on
other products. Sysmon for Linux exists, but the Sigma taxonomy lists it only for `process_creation`,
`network_connection` and `file_event`.

| Log source | Event types |
| --- | --- |
| `category: process_creation` | `PROCESS_LAUNCH` |
| `category: process_access` | `PROCESS_OPEN` |
| `category: process_termination` | `PROCESS_TERMINATION` |
| `category: network_connection` | `NETWORK_CONNECTION` |
| `category: file_event` | none |
| `category: file_delete` | `FILE_DELETION` |
| `category: file_access` | `FILE_READ` |
| `category: file_rename` | `FILE_MOVE` |
| `category: image_load` | none |
| `category: driver_load` | none |
| `category: dns_query` | none |
| `category: file_change` | none |
| `category: create_stream_hash` | none |
| `category: registry_add` | none |
| `category: registry_delete` | none |
| `category: registry_set` | none |
| `category: registry_event` | none |
| `category: create_remote_thread` | none |
| `category: pipe_created` | none |
| `category: dns` | `NETWORK_DNS` |
| `category: firewall` | `NETWORK_CONNECTION`, `NETWORK_FLOW` |
| `category: proxy` | `NETWORK_HTTP` |
| `category: webserver` | `NETWORK_CONNECTION`, `NETWORK_HTTP` |
| `category: network`, `service: connection` | `NETWORK_CONNECTION`, `NETWORK_FLOW` |
| `category: network`, `service: dns` | `NETWORK_DNS` |
| `service: dns` | `NETWORK_DNS` |
| `service: netflow` | `NETWORK_CONNECTION`, `NETWORK_FLOW` |
| `service: apache` | `NETWORK_HTTP` |
| `service: nginx` | `NETWORK_HTTP` |
| `service: wmi` | none |
| `product: apache` | `NETWORK_HTTP` |
| `product: nginx` | `NETWORK_HTTP` |
| `product: mysql` | `RESOURCE_READ` |
| `product: postgresql` | `RESOURCE_READ` |

## Limits

- The tables follow Google's WINEVTLOG and WINDOWS_SYSMON parsers. WINEVTLOG_XML and POWERSHELL data aren't typed per
  EventID.
- The other Windows channels (such as bits-client, applocker and windefend) aren't typed by EventID yet, and a rule
  for System or Application needs a `Provider_Name` to get a filter
  ([#57](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/57)).
- Behaviour that Google's documentation doesn't settle, and that can only be confirmed on a Google SecOps tenant, is
  tracked in [#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55).
- Set `prepend_metadata=False` (see [Pipeline Args](usage.md#pipeline-args)), or with sigma-cli the
  [backend option](usage.md#backend-options) `-O prepend_metadata=false`, to write no filter at all. That also leaves
  out the conditions on the [log type and the kind of Zeek log](products.md), and on an
  [EDR product's name for the event](edr-pipelines.md).
