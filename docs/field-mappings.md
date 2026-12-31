# Field mappings

Field mappings are chosen as in version 1.0.0, apart from the changes the [changelog](../CHANGELOG.md) lists:

1. The rule's own `event_types` key, if it has one: each type's group, from the table `EVENT_TYPE_FIELD_GROUPS` in
   `sigma/pipelines/secops/event_types.py`. Types not in that table have no group. A
   [registry rename](#registry-renames) rule also gets `registry_rename` in front, an [image load](#image-loads) rule
   `image_load`, a [process creation](#process-creation) rule with the `process` group `process_creation`, a
   [firewall](#firewall-rules) rule with the `network` group `firewall`, a
   [DNS, proxy or web server rule](web-and-dns-rules.md) with the `network` group `dns`, `proxy` or `webserver`, a
   [`service: netflow`](#network-flow-logs) rule `netflow`, and a
   [`category: network`](#network-connections-and-dns-messages) rule `network_connections` or `network_dns`. A rule that
   names a product with mappings of its own gets that product's group in front of all others, here and in the next two
   steps (see [Products](products.md)).
2. Otherwise the category, the service or the product, the first found in the first table below. Each name is looked
   up only among names of its own kind.
3. Otherwise the EventIDs in sections whose names start with `sel`: in each, the first top-level `EventID` item with a
   value in the second table below. This ignores the condition and other sections, as 1.0.0 did, so that a rule keeps
   its field mappings whatever its filter. If that finds none, `EventID` items inside a list of maps in those sections
   count.

The groups are `process`, `process_creation`, `file`, `network`, `registry`, `registry_rename`, `image_load`,
`firewall`, `dns`, `proxy`, `webserver`, `netflow`, `network_connections`, `network_dns`, `authentication`, `common` and
one for each log source on [Products](products.md), such as `github`, from `mappings.py`. A group maps Sigma field names
to UDM fields for that kind of event, and the common mappings (shared by every kind) are applied to the fields the group
doesn't map. "common only" means the rule has no group of its own. The `metadata.event_type` filter and the rule's
`event_types` key are explained on [Event types](event-types.md), and the conditions on the log type and the kind of
Zeek log on [Products](products.md). [EDR pipelines](edr-pipelines.md) explains the one on a product's name for the
event.

For rules with `product: windows` and `service: sysmon`, and for more rules with the `secops_sysmon` pipeline, some
fields are mapped before the groups are used, to where Google's parser for Sysmon stores them. [Sysmon](sysmon.md) lists
them. The [`secops_defender` pipeline](edr-pipelines.md) does the same for the events of Microsoft Defender for
Endpoint, and also chooses their event types, which doesn't change the groups. Everything below is about the fields that
are left.

When several EventIDs have different groups, the groups are merged. Where two groups map the same Sigma field
differently, the first of `file`, `network`, `process`, `registry`, `common` and `authentication` wins. That is the
order this fork's `main` used: it sorted the event types by name and let the first win. (Version 1.0.0 merged them in
an order that changed with Python's string hashing.) For a rule's own `event_types`, the group of the alphabetically
first type wins.

## Registry renames

Sysmon EventID 14 records a registry key or value being renamed, from `TargetObject` to `NewName`. Google's
[WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
stores `TargetObject` in `src.registry.registry_key` for EventID 14 and in `target.registry.registry_key` for EventIDs
12 and 13, and stores `NewName` in `target.registry.registry_key`.

A registry rename rule is a rule that has the `registry` mappings and meets one of the conditions below. The mappings
can come from any of the three steps above:

- the log source: `category: registry_add`, `registry_delete`, `registry_set`, `registry_event` or `registry_rename`;
- EventID 12, 13 or 14 in the `sel...` sections;
- a registry type, such as `REGISTRY_MODIFICATION`, in the rule's own `event_types`.

A rule with its own `event_types` has the `registry` mappings only when one of those types is a registry type. Without
one, it gets no rename mapping, even with `category: registry_rename`.

The conditions are:

- the rule's category is `registry_rename`;
- its condition requires `EventID: 14` and no other ID;
- its condition requires `EventType: RenameKey` and no other type.

"Requires" is meant as for the [event-type filter](event-types.md#how-the-filter-is-chosen): every way the condition can
match tests the field against plain values, and `not` counts for nothing. So `EventID: [13, 14]`, `EventID: 14` in only
one branch of an `or` and `EventID|re: '^14$'` don't count, and neither does `EventID: [13, 14]` with 13 excluded by a
`not`, although some of these can only match renames.

In a registry rename rule, `TargetObject` maps to `src.registry.registry_key`. The `registry_rename` group holds that
one mapping and goes in front of the others. Every other rule with the `registry` mappings, including a `registry_event`
rule that covers EventIDs 12, 13 and 14 together, maps `TargetObject` to `target.registry.registry_key` (see
[Limitations](limitations.md)). With an [EDR pipeline](edr-pipelines.md#registry-keys-and-values), a path is searched in
two fields, the key and the name of the value.

## Image loads

An image load is a program loading a file, such as a DLL. Google's
[WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
stores the program's `Image` in `principal.process.file.full_path` for EventID 7. A rule is an image load rule when it
has the `process` mappings and:

- its category is `image_load`; or
- it is a `service: sysmon` rule whose category chooses no mappings, and its condition requires `EventID: 7` and no
  other ID ("requires" as under [Registry renames](#registry-renames)).

In an image load rule, the `image_load` group goes in front of the `process` group. It maps `Image` to
`principal.process.file.full_path`, `CommandLine` to `principal.process.command_line` (see
[Command lines](#command-lines)) and `OriginalFileName` to `target.file.exif_info.original_file`. The other fields are
mapped as in any rule with the `process` group.

## Loaded files, process access and remote threads

The `process` mappings, which image loads, driver loads, process access and remote thread rules have, map:

- `ImageLoaded`, the loaded file, to `target.process.file.full_path`;
- `SourceImage`, the program that does the access or starts the thread, to `principal.process.file.full_path`;
- `TargetImage`, the program it is done to, to `target.process.file.full_path`.

Google's [WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
and [Microsoft Defender for Endpoint page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint)
store these files and programs there (Defender also writes a loaded file to `target.file.full_path`). The pages for
[SentinelOne](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/sentinelone-cf),
[Cortex XDR](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/pan-cortex-xdr-events) and
[Symantec EDR](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/symantec-edr) store a module's
path in `target.process.file.full_path` too.

The [CrowdStrike page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cs-edr) is different, so
don't count on these mappings for CrowdStrike's module loads. It lists what changed in parser versions released after 10
December 2026. It puts the loaded file of `ModuleLoadV3DetectInfo`, `NetworkModuleLoadAttempt` and
`SuspiciousCredentialModuleLoad` events in `target.file.names` (`target.file.full_path` in earlier versions), and lists
the `target.process.file.full_path` of `ClassifiedModuleLoad` events as removed. Sysmon stores a driver load's file
elsewhere too (see [Sysmon](sysmon.md#what-changes)). These mappings haven't been checked on real events, and a parser
that isn't listed here may store a field elsewhere.

## Process creation

A rule with `category: process_creation` also has the `process_creation` mappings, in front of `process`, when it has
the `process` mappings (a rule's own `event_types` can leave them out)
([#108](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/108)):

- `Description` is `target.process.file.exif_info.file_description`;
- `Product` is `target.process.file.exif_info.product`;
- `Company` is `target.process.file.exif_info.company`.

The [Microsoft Defender for Endpoint page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint)
stores a new process's version information there. Sysmon stores it elsewhere (see [Sysmon](sysmon.md#what-changes)).
No other rule has these mappings. They haven't been checked on real events.

## Program, file and file name fields

Where `Image`, `TargetFilename` and `OriginalFileName` go depends on the mappings:

- With the `process` mappings, `Image` is the started program, `target.process.file.full_path`, and `OriginalFileName`
  is `target.process.file.exif_info.original_file`. Google's
  [UDM field list](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) describes `original_file` as
  "original filename.".
- With the `file` mappings, `Image` is the program that touched the file, `principal.process.file.full_path`.
  `TargetFilename` is the file, `target.file.full_path`, and `OriginalFileName` is
  `target.file.exif_info.original_file`.
- In an image load rule, they are as under [Image loads](#image-loads).

`CurrentDirectory` and `PipeName` aren't mapped by any group (see [Limitations](limitations.md)). For Sysmon's events,
several fields are where [Sysmon](sysmon.md#what-changes) says, and for Microsoft Defender for Endpoint's, where
[EDR pipelines](edr-pipelines.md#microsoft-defender-for-endpoint) says.

## Command lines

`CommandLine` is a process's command line:

- With the `process` mappings, it is the started program's, `target.process.command_line`.
- With the `file`, `network` or `registry` mappings, and in an [image load](#image-loads) rule, it is the command line
  of the program that acted, `principal.process.command_line`.

A rule whose event IDs or event types give it both the `process` mappings and the `file` or `network` mappings, such as
`EventID: [1, 3]`, gets the program that acted, as it does for `Image`. On a process creation that program is the
parent, so such a Sysmon rule searches the parent's command line there and doesn't find the new process's: write a
separate rule for process creations. A rule with the `process` and `registry` mappings, such as `EventID: [1, 13]`,
keeps `target.process.command_line`.

For the program that acted, the
[Microsoft Defender for Endpoint](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint),
[Cortex XDR](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/pan-cortex-xdr-events) and
[Symantec EDR](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/symantec-edr) pages store the
command line there, and so does the
[SentinelOne page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/sentinelone-cf) unless the
network direction is incoming. The
[WINDOWS_SYSMON page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) maps
`CommandLine` for EventID 1, not for Sysmon's file, pipe (EventIDs 17 and 18), network, DNS, registry or image load
events. So in Sysmon's events of those kinds, a condition that asks for a command line finds nothing, and an exclusion
on one leaves nothing out.

## Firewall rules

A `category: firewall` rule doesn't say which firewall recorded the events. Google's parsers for
[Palo Alto Networks](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/pan-firewall),
[FortiGate](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/fortinet-firewall),
[Check Point](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/checkpoint-firewall),
[Cisco ASA](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cisco-asa-firewall) and
[Cisco Firepower](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cisco-firepower-firewall) agree
on the addresses and ports ([#210](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/210)):

- `src_ip` is `principal.ip`, and `src_port` is `principal.port`;
- `dst_ip` is `target.ip`, and `dst_port` is `target.port`.

The `firewall` group has these mappings and goes in front of `network`. A rule that names a [product](products.md) with
mappings of its own, such as `product: fortigate` with `service: event`, doesn't have the group, even with
`category: firewall`. [Limitations](limitations.md) says which firewall events these rules don't find.

### `action` and `blocked`

Firewalls use different words for letting traffic through or stopping it. The parsers turn them into a few names in
`security_result.action`, so the query looks for those names:

- `ALLOW` for `action: allow`, `allowed`, `accept`, `accepted`, `forward`, `pass`, `passed`, `permit`, `permitted` or
  `passthrough`, and for `blocked: false`;
- `BLOCK` or `FAIL` for `action: deny`, `denied`, `block`, `blocked`, `drop`, `dropped`, `reject`, `rejected`, `reset`,
  `reset-both`, `reset-client` or `reset-server`, and for `blocked: true`.

`FAIL` is included because a reset connection can be stored as `FAIL`. This was checked on real events. Google doesn't
document what becomes of every word, so check the query against events of your own firewall.

Other values and names:

- **Any other `action`** is searched for as it is, in `security_result.action_details`, where a parser can keep the
  firewall's own word. So `action: timeout` is `security_result.action_details = "timeout" nocase`. This covers numbers,
  wildcards, `|re` and `|cased` too.
- **`action` with `null`, an empty string, `|exists` or `*` alone** asks whether `security_result.action` is set.
- **Any other `blocked`** is an error.
- **Letter case is ignored** in these words, and in `true` and `false`, which can also be quoted.
- **In a rule's `fields` and in correlation rules**, both names are `security_result.action`.

### `username`

`username` is an error, because the parsers don't agree on one field for a user's name. It can be in
`principal.user.userid`, the user who sends the traffic, or in `target.user.userid`, the one who receives it. In
the rule, write the UDM field that your firewall's events have.

## Network flow logs

A network flow log records which addresses and ports talked to each other. `category: firewall` rules and
`service: netflow` rules search `NETWORK_CONNECTION` and `NETWORK_FLOW` events. Google's
[Azure NSG Flow parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-nsg-flow)
gives its flow records the type `NETWORK_FLOW`. Google's pages for
[NETFLOW_OTEL](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/netflow-otel),
[AWS VPC flow logs](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/aws-vpc-flow) and
[Google Cloud VPC flow logs](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/gcp-vpc-flow)
don't clearly say which type their ordinary flow records get. If your flow logs have another type, list it in the rule's
own [`event_types`](event-types.md). In a `category: firewall` rule, keep `NETWORK_FLOW` or another network type in the
list, because its field mappings depend on it.

If the [Event types](event-types.md) page lists a `service: netflow` rule's category for its product, the category
decides the event types instead. For example, `category: dns` searches `NETWORK_DNS`. A category with no types there,
such as `file_event` for a product other than Windows, gives no event type filter.

In a `service: netflow` rule:

- `source.ip` is `principal.ip`, and `source.port` is `principal.port`;
- `destination.ip` is `target.ip`, and `destination.port` is `target.port`;
- `source.bytes` is `network.sent_bytes`, and `destination.bytes` is `network.received_bytes`
  ([#235](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/235)).

Google's [NETFLOW_OTEL parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/netflow-otel)
puts the source and destination addresses and ports in these UDM fields. It has no received bytes: it stores the total
in `network.sent_bytes`. The page for Google Cloud VPC flow logs has only sent bytes too. So a condition on
`destination.bytes` for a number above 0 finds none of those logs. One for 0 or `null`, or a negated one for a number
above 0, does, because a number that isn't set reads as 0.

**Some parsers don't count the bytes from the source's side.** For an inbound flow, the Azure NSG Flow page puts the
bytes that the destination sent in `network.sent_bytes`. The AWS page has one count for each record, in
`network.received_bytes` for inbound traffic and in `network.sent_bytes` for outbound traffic.

The `netflow` group has these mappings. A rule that [Products](products.md) covers, such as one with `product: github`,
doesn't have the group. The group maps no other names, so for other data, write the UDM field in the rule. A
`service: netflow` rule that also has `category: firewall`, `dns`, `proxy` or `webserver` has the mappings of both.

## Network connections and DNS messages

The
[Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
names the fields of rules with `category: network` and `service: connection` or `service: dns`
([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)). Connection rules search
`NETWORK_CONNECTION` and `NETWORK_FLOW` events, and DNS rules `NETWORK_DNS` events. The mappings need both the category
and the service, and a rule that names a [product](products.md) with mappings of its own has that product's instead:

| Service | Sigma field | UDM field |
| --- | --- | --- |
| `connection` | `source.ip` | `principal.ip` |
| `connection` | `source.port` | `principal.port` |
| `connection` | `destination.ip` | `target.ip` |
| `connection` | `destination.port` | `target.port` |
| `connection` | `source.bytes` | `network.sent_bytes` |
| `connection` | `destination.bytes` | `network.received_bytes` |
| `connection` | `source.packets` | `network.sent_packets` |
| `connection` | `destination.packets` | `network.received_packets` |
| `connection` | `network.transport` | `network.ip_protocol` |
| `connection` | `network.protocol` | `network.application_protocol` |
| `dns` | `source.ip` | `principal.ip` |
| `dns` | `source.port` | `principal.port` |
| `dns` | `destination.ip` | `target.ip` |
| `dns` | `destination.port` | `target.port` |
| `dns` | `dns.id` | `network.dns.id` |
| `dns` | `dns.question.name` | `network.dns.questions.name` |
| `dns` | `dns.question.type` | `network.dns.questions.type` |
| `dns` | `dns.question.class` | `network.dns.questions.class` |
| `dns` | `dns.answers.name` | `network.dns.answers.name` |
| `dns` | `dns.answers.type` | `network.dns.answers.type` |
| `dns` | `dns.answers.class` | `network.dns.answers.class` |
| `dns` | `dns.answers.data` | `network.dns.answers.data` |
| `dns` | `dns.answers.ttl` | `network.dns.answers.ttl` |
| `dns` | `dns.response.code` | `network.dns.response_code` |

- `network.community_id` is a UDM field already.
- `dns.header.flags` becomes a condition on a field for each flag, and names of record types, DNS classes, response
  codes and two protocols are changed to what SecOps stores. See [Field values](field-values.md#dnsheaderflags).
- `event.duration`, `network.type`, `network.state` and `network.history` are errors that say why
  ([Limitations](limitations.md)).
- The mappings follow Google's parser pages, such as those for
  [Zeek](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/bro-json),
  [Corelight](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/corelight) and
  [Windows DNS](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-dns). They haven't been
  checked on real events.
- Some logs have no received bytes, and some parsers count bytes from the other side (see
  [Network flow logs](#network-flow-logs)). The parser for Zeek's JSON logs keeps the packet counts in
  `additional.fields`, so a condition on `source.packets` for a number above 0 finds none of those.
- Some parsers, such as Corelight's, store DNS answers in `network.dns.answers.name`, where `dns.answers.data` doesn't
  look (see the [limits of DNS rules](web-and-dns-rules.md#limits)).

## PowerShell script and service fields

Three fields are among the common mappings. They follow Google's
[WINEVTLOG parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog):

- `ScriptBlockText` is `target.process.command_line`, where the page puts it for event 4104 of
  Microsoft-Windows-PowerShell;
- `ImagePath` is `target.process.file.full_path`, where the page puts it for event 7045 of Service Control Manager;
- `ServiceName` is `target.application`, where the page puts it for event 7045 and for all but one of the 15 other
  events that have it. For event 601, the page puts it in `target.process.command_line`.

[Limitations](limitations.md) says what this means for PowerShell script rules, and that these mappings haven't been
checked on real events.

## Tables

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
| `category: registry_rename` | `registry` |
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
