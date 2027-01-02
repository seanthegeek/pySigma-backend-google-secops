# EDR pipelines

Sigma's endpoint rules, such as `category: process_creation`, don't say which product recorded the events. Google's
parser for an endpoint detection and response (EDR) product stores some fields in other UDM fields than the ones the
`secops_udm` pipeline uses, and gives some events another event type. An EDR pipeline maps those fields to where that
parser stores them, searches the event types it uses, rewrites the file paths, registry paths and data that the product
writes in another form, and refuses what a query can't find
([#215](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/215),
[#214](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/214)).

| Product | Pipeline |
| --- | --- |
| [Microsoft Defender for Endpoint](#microsoft-defender-for-endpoint) | `secops_defender` |
| [CrowdStrike Falcon](#crowdstrike-falcon) | `secops_crowdstrike` |

## When to add one

Add the pipeline of the product that recorded your endpoint events, in front of `secops_udm`:

```bash
sigma convert -t secops -p secops_defender -p secops_udm rule.yml
```

This example is for Microsoft Defender for Endpoint. sigma-cli runs the pipelines in the right order, whichever comes
first in the command. In Python, put the EDR pipeline first, because it can't find the fields after `secops_udm` has
renamed them:

```python
from sigma.backends.secops import SecOpsBackend
from sigma.pipelines.secops import secops_defender_pipeline, secops_udm_pipeline

backend = SecOpsBackend(secops_defender_pipeline() + secops_udm_pipeline())
```

- **Use one EDR pipeline at a time, and never together with [`secops_sysmon`](sysmon.md).** The first one renames the
  fields for its own product. If you have events from two products, convert the rules once for each.
- **It doesn't limit the query to the product's logs.** To do that, add a condition
  [in a pipeline of your own](custom-pipelines.md#add-a-condition-to-every-query).
- **It changes only rules that don't say what recorded the events:** rules with one of the categories listed for the
  product, without a `service`, and without a [product](products.md) such as `github`. The operating system doesn't
  matter.
- **A rule's own [`event_types`](event-types.md#how-the-filter-is-chosen) key wins.** The query then searches only those
  types, without a condition on the product's name for the event, and the rule isn't refused because of its category.
  Its fields are still mapped or refused as below.
- **`prepend_metadata=False` leaves out** the event types and the product's name for the event.
- **Convert a saved rule with the same pipelines.** After a conversion, pySigma's `to_dict()` saves a rule with its new
  field names. Its event types are saved too, unless the query also has the product's name for the event. Then neither
  is saved, and only the same EDR pipeline adds both again.
- Each thread needs its own backend and its own pipelines.

## Microsoft Defender for Endpoint

These mappings follow Google's
[MICROSOFT_DEFENDER_ENDPOINT parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint),
as last updated on 2026-12-24. **They haven't been checked on real events.**

In the tables of fields, "all" means every category in the next two sections.
[Registry keys and values](#registry-keys-and-values) and [registry data](#registry-data) have sections of their own. A
field that isn't listed anywhere is mapped as `secops_udm` maps it.

### Which events a rule searches

The page gives each kind of Defender event a UDM event type. A rule searches these types, whatever its operating system,
in place of the [ones that `secops_udm` picks](event-types.md).

| Category | Event types | Defender's name for the event |
| --- | --- | --- |
| `process_creation` | `PROCESS_LAUNCH` | |
| `file_event`, `create_stream_hash` | `FILE_CREATION` | |
| `file_change` | `FILE_MODIFICATION` | |
| `file_rename` | `FILE_MOVE` | |
| `file_delete` | `FILE_DELETION` | |
| `file_access` | `FILE_READ` | |
| `registry_add` | `REGISTRY_CREATION` | |
| `registry_delete` | `REGISTRY_DELETION` | |
| `registry_set`, `registry_rename` | `REGISTRY_MODIFICATION` | |
| `registry_event` | `REGISTRY_CREATION`, `REGISTRY_DELETION`, `REGISTRY_MODIFICATION` | |
| `network_connection` | `NETWORK_CONNECTION` | |
| `dns_query` | `NETWORK_DNS` | |
| `image_load`, `driver_load` | `PROCESS_MODULE_LOAD` | |
| `process_access` | `PROCESS_OPEN` | |
| `create_remote_thread` | `PROCESS_UNCATEGORIZED` | `CreateRemoteThreadApiCall` |
| `pipe_created` | `PROCESS_UNCATEGORIZED` | `NamedPipeEvent` |
| `wmi_event` | `PROCESS_UNCATEGORIZED` | `WmiBindEventFilterToConsumer` |

The page gives `PROCESS_UNCATEGORIZED` to more than 20 kinds of event. So the last three also search for Defender's own
name for the event, which the parser stores in `security_result.summary`. For example, a `pipe_created` rule becomes:

```text
security_result.summary = "NamedPipeEvent" AND metadata.event_type = "PROCESS_UNCATEGORIZED" AND ...
```

In a YARA-L rule, that field has `any` in front of it, because it can hold several values.

### Refused as a whole

A rule in one of these categories is an error, whatever its fields, so sigma-cli's `-s` option skips it.

- **`raw_access_thread`, `process_tampering`:** Defender logs no such event.
- **`file_executable_detected`:** Defender has no separate event for a new program file. It logs a `FileCreated` event,
  and Google's parser sets `target.file.file_type` to `FILE_TYPE_PE_EXE`, which a `file_event` rule can search for.

To find new program files, use a `file_event` rule with `target.file.file_type: FILE_TYPE_PE_EXE`.

### Stored elsewhere

| Sigma field | Category | With `secops_udm` alone | With `secops_defender` |
| --- | --- | --- | --- |
| `Image` | `process_creation` | `target.process.file.full_path` | `target.file.full_path` or `target.process.file.full_path` |
| `IntegrityLevel` | `process_creation` | `target.process.integrity_level_rid` | `target.resource.attribute.labels["process_integrity_level"]` |
| `SourceCommandLine` | `create_remote_thread` | an error | `principal.process.command_line` |
| `ProcessId` | `image_load` | `target.process.pid` | `principal.process.pid` |
| `SourceFilename` | `file_rename` | an error | `src.file.full_path` |
| `FileName` | `file_access` | an error | `target.file.full_path` |
| `DestinationHostname` | `network_connection` | `target.hostname` | `target.url` |

- **`Image` in a process creation rule is searched in both fields.** The page puts the path of a new process in
  `target.file.full_path` for Defender's process table (`DeviceProcessEvents`), and in `target.process.file.full_path`
  for a process that was started through WMI (`ProcessCreatedUsingWmiQuery`). A condition matches when either field
  matches, and `null` only when neither is set. This hasn't been checked on real events either. It has two limits:
  - `Image` can't be compared with another field (`|fieldref`), and a [correlation rule](correlation-rules.md) can't use
    it in `group-by`, aliases or `field`, because each needs one field. Both are errors. In a correlation rule, write
    one of the two UDM fields instead. In a rule's `fields`, `Image` becomes both.
  - After a conversion, pySigma's `to_dict()` can't save a rule that has another condition next to `Image` in the same
    selection, or some lists on it with `|all` or `|neq`. It raises an error.
- **`IntegrityLevel` stays text.** The label holds a name such as `High`, so the names and SIDs in a rule aren't turned
  into [numbers](field-values.md#integritylevel). A SID such as `S-1-16-12288` finds nothing.
- **`DestinationHostname` can find a URL.** Defender logs a URL or a host name there, so `|endswith` with a domain
  misses a URL with a path.

### Registry keys and values

Sigma's registry rules are written for Sysmon, which logs the key and the name of the value as one text in
`TargetObject`, such as `HKLM\SOFTWARE\Foo\Bar`. Google's parser stores Defender's key and value name in two fields,
`target.registry.registry_key` and `target.registry.registry_value_name`. So a condition on `TargetObject` joins the
two, with a backslash between them. For example, `TargetObject|endswith: '\Services\WinDefend\Start'` becomes:

```text
strings.concat(target.registry.registry_key, "\\", target.registry.registry_value_name) = /\\Services\\WinDefend\\Start\\?$/ nocase
```

How Defender writes keys and data isn't on Google's page. It is taken from published samples of Defender's logs and
from Microsoft's sample queries, not from real events.

- **An event about a key has no value name,** so its joined text ends in a backslash. The optional one at the end of the
  pattern is for these events. It also means that a value ending in a backslash finds the key itself.
- **The root of the path has several spellings.** A root at the start of the rule's text, also after a `*`, finds the
  spellings in the next table. The ones that the rule doesn't have are found only at the start of the path. A rule may
  use any spelling in the table's rows, with the same result, except those with `SOFTWARE\Classes`. `MACHINE\` and
  `USER\` are only read as a root when the text has no `*` in front.
- **`CurrentControlSet` also finds `ControlSet001`** and other numbers, where it is a whole part of the path.
- **`HKCU` and `(Default)` are looked for as written.** Defender writes `HKEY_CURRENT_USER`, followed by the user's SID.
- **A list becomes one regular expression** with an alternative for each value. `|all` gives one condition per value,
  and `|cased` values, each `|re` pattern and `null` get their own conditions.
- **`|cased` is for the rule's own text.** The other spellings of the root and `ControlSet001` are found in any letter
  case.
- **A `|re` pattern isn't changed.** It is compared with the joined text, so it has to allow the backslash at the end
  for events about a key, and has to name the root as Defender does.
- **`null`, an empty string, `*` alone and `|exists` ask only about the key.**

| In the rule | Also found |
| --- | --- |
| `HKLM\` | `\REGISTRY\MACHINE\`, `MACHINE\`, `HKEY_LOCAL_MACHINE\` |
| `HKU\` | `\REGISTRY\USER\`, `USER\`, `HKEY_USERS\`, `HKEY_CURRENT_USER\` |
| `HKCR\` | `HKEY_CLASSES_ROOT\`, `HKLM\SOFTWARE\Classes\`, `\REGISTRY\MACHINE\SOFTWARE\Classes\`, `MACHINE\SOFTWARE\Classes\`, `HKEY_LOCAL_MACHINE\SOFTWARE\Classes\` |

`HKU\` finds `HKEY_CURRENT_USER\` because Defender writes the keys of a user as `HKEY_CURRENT_USER\S-1-5-21-...`, where
Sysmon has `HKU\S-1-5-21-...`.

**Renames:** `NewName` is the new path, in the same two fields. In a
[registry rename rule](field-mappings.md#registry-renames), such as one with `category: registry_rename`, `TargetObject`
is the old path, in `src.registry.registry_key` and `src.registry.registry_value_name`. In any other rule it is the
path in `target.registry`, so it doesn't find the old name of a renamed key.

**What can't be converted:** each of these is an error.

- Comparing `TargetObject` or `NewName` with another field (`|fieldref`), or with a number (`|gt` and the others).
- A `|expand` placeholder that is still in the value. Fill it in with values, in a pipeline that runs before
  `secops_defender`. A lookup in a [data table or reference list](data-tables.md) can't take its place.
- A [correlation rule](correlation-rules.md) that uses `TargetObject` or `NewName` in `group-by`, aliases or `field`,
  because each needs one field. Write `target.registry.registry_key` there to group by the key.

In a rule's `fields`, `TargetObject` and `NewName` become the names of both fields. After a conversion, pySigma's
`to_dict()` can't save a rule with a condition on a path, and raises an error, unless the condition asks only whether
the key is set.

### Registry data

`Details` is `target.registry.registry_value_data`. Sysmon and Defender write numbers and missing data in different
ways, so these values are converted:

| In the rule | What is searched |
| --- | --- |
| `DWORD (0x00000004)` | `4` |
| `QWORD (0x00000001-0x00000005)` | `4294967301` |
| `(Empty)` | events where the field isn't set |

- **A `QWORD` hasn't been seen in Defender's logs.** Sysmon writes its high 32 bits first. That Defender logs it as a
  decimal number, as it does a `DWORD`, is an assumption.
- **A whole number is always compared as a whole,** also with a wildcard modifier. `|contains: '0x00000001'` and
  `|endswith: 'DWORD (0x00000001)'` search for exactly `1`.
- **A part of a number is an error,** such as `|startswith: 'DWORD'`, `|endswith: '01)'` or `DWORD (0x0000000?)`,
  because a decimal number doesn't have the same parts. So is a number without all eight digits, such as `0x1`, and
  `0x00000001` without the word and without a wildcard modifier, which Sysmon never writes.
- **`Binary Data` is an error.** Sysmon writes it in place of the data.
- **A `|re` pattern is an error when it looks for one of these texts of Sysmon's.** Any other isn't changed.
- **Any other text is searched for as it is written,** including access rules such as `(A;;0x1;;;LA)`.

A list may mix these. With `(Empty)` in it, each value becomes a condition of its own, joined with `OR`.

### Refused in a condition

A rule with one of these fields in a condition, or compared with another field, is an error, so sigma-cli's `-s` option
skips it.

| Sigma field | Category | Why |
| --- | --- | --- |
| `User` | all but `process_creation` | Google's parser for Defender stores the domain and the name in two fields, `principal.administrative_domain` and `principal.user.userid` |
| `ParentUser` | `process_creation` | Google's parser for Defender stores the domain and the name in two fields, `principal.administrative_domain` and `principal.user.userid` |
| `SourceUser` | `process_access` | Google's parser for Defender stores the domain and the name in two fields, `principal.administrative_domain` and `principal.user.userid` |
| `User` | `process_creation` | Google's parser for Defender stores the domain and the name in two fields, `target.administrative_domain` and `target.user.userid` |
| `CurrentDirectory` | `process_creation` | Defender is known to log it only for Linux and macOS processes, and Google's parser stores it in `additional.fields["ProcessCurrentWorkingDirectory"]` |
| `LogonId` | `process_creation` | Defender logs a decimal number, such as 999, where Sigma rules have `0x3e7`. Google's parser stores it in `network.session_id` |
| `FileVersion` | `process_creation` | Defender logs the version of the product instead, which can differ. Google's parser stores it in `additional.fields["process_version_info_product_version"]` |
| `ProcessGuid` | `process_creation` | Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of a process in `additional.fields["ProcessUniqueId"]` |
| `ParentProcessGuid` | `process_creation` | Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of the process in `additional.fields["InitiatingProcessUniqueId"]` |
| `ProcessGuid` | `image_load` | Defender doesn't log Sysmon's GUID. Google's parser stores Defender's own ID of the process in `additional.fields["InitiatingProcessUniqueId"]` |
| `Provider_Name` | all | Defender's events don't come from a Windows event provider |
| `EventID` | all | Defender's events have no event ID. Google's parser stores the kind of event, such as `FileCreated`, in `security_result.summary` |
| `imphash`, `Imphash` | all | Defender doesn't log import hashes |
| `ParentImage` | all but `process_creation` | Defender logs the file name of the parent process, usually without its path. Google's parser stores it in `principal.process.parent_process.file.names` |
| `SourceParentImage` | `create_remote_thread` | Defender logs the file name of the parent process, usually without its path. Google's parser stores it in `principal.process.parent_process.file.names` |
| `ParentCommandLine` | all but `process_creation` | Defender doesn't log the command line of the parent process for these events |
| `Initiated` | `network_connection` | Google's page for the Defender parser gives a direction only for some connection events, and not for `ConnectionSuccess`. The kind of connection is in `security_result.summary` |
| `SourceIsIpv6` | `network_connection` | Google's page for the Defender parser has no field of its own for it |
| `QueryName` | `dns_query` | Google's parser for Defender stores the name in a `DnsQueryRequest` or `DnsQueryResponse` event, in `target.hostname`, only when the event names no device |
| `Image` | `dns_query` | Google's page for the Defender parser gives two fields for it, `principal.process.file.full_path` and `intermediary.process.file.full_path` |
| `Signed`, `SignatureStatus`, `Signature`, `OriginalFileName`, `Description`, `Product`, `Company` | `image_load` | Defender doesn't log it for a loaded file |
| `PipeName` | `pipe_created` | Defender writes `\Device\NamedPipe` in front of the name. Google's parser stores it in `target.file.full_path` |
| `StartModule`, `StartAddress`, `StartFunction`, `TargetParentProcessId` | `create_remote_thread` | Google's page for the Defender parser has no field of its own for it |
| `GrantedAccess` | `process_access` | Defender logs the access that was asked for, as a decimal number, such as 5136 for `0x1410`. Google's parser stores it in `additional.fields["DesiredAccess"]` |
| `CallTrace` | `process_access` | Google's page for the Defender parser has no field of its own for it |
| `TargetFilename` | `create_stream_hash` | Google's parser for Defender stores the file in `target.file.full_path` and the name of the stream in `additional.fields["FileStreamName"]`, where Sigma rules have both in one text |
| `Contents` | `create_stream_hash` | Google's page for the Defender parser has no field of its own for it |
| `Hash` | `create_stream_hash` | Sigma rules look for an import hash here, and Defender doesn't log one |
| `Destination` | `wmi_event` | Google's parser for Defender stores the WMI consumer in `additional.fields["Consumer"]`, and it isn't documented whether that has the command that Sigma rules look for here |

- **To search one of these anyway,** write the UDM field in the rule, with the value as Defender logs it, or map the
  Sigma field in a [pipeline of your own](custom-pipelines.md) that runs first.
- **Outside a condition they aren't refused.** In a rule's `fields`, and in the `group-by`, aliases and `field` of a
  [correlation rule](correlation-rules.md), they become what `secops_udm` maps them to, if anything. So `User` there is
  only the name, without the domain.

### Limits

- **The parser may add the file name to a path.** When Defender's folder doesn't include the file name, the page joins
  the two with `/` or `\`. So a condition on the end of a path, such as `|endswith: '\cmd.exe'`, can miss an event.
- **A `file_change` rule finds every modified file.** The page gives `FileModified` events the same type as the ones
  about a changed timestamp (`FileTimestampModificationEvent`).
- **`registry_set` and `registry_rename` rules search each other's events too.** The page gives `RegistryValueSet` and
  `RegistryKeyRenamed` events the same type, `REGISTRY_MODIFICATION`. A condition on `NewName` alone also finds a
  changed value with that path.
- **`image_load` and `driver_load` rules search each other's events too,** because both have the type
  `PROCESS_MODULE_LOAD`.
- **`wmi_event` rules find only events that bind a filter to a consumer.** Sysmon also logs a new filter and a new
  consumer.
- **`process_access` rules on `TargetImage` can miss events.** The page puts the path in `target.file.full_path` for the
  opened processes in Defender's process table (`DeviceProcessEvents`).
- **`dns_query` rules don't search `DnsConnectionInspected` events.** The page gives them the type
  `NETWORK_CONNECTION`.
- **`file_access` rules find only reads of files that Defender treats as sensitive.** `SensitiveFileRead` is the only
  kind of Defender event with the type `FILE_READ`.
- **Defender logs no import hashes.** `imphash` is refused, but an `IMPHASH=` value in `Hashes` is converted and finds
  nothing.

## CrowdStrike Falcon

These mappings follow Google's
[CS_EDR parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cs-edr), as last updated on
2026-12-21 (parser version 27.0), and what was checked on real events
([#214](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/214)). The page lists only what changed
between parser releases before and after 10 December 2026.

**Both versions of the parser are covered.** Events keep the mapping they were stored with. So where the page moves a
field, a query searches the old UDM field and the new one. Most events whose type changes, or isn't known, are found by
Falcon's own name for them, which stays the same.

In the tables of fields, "all" means every category in the next two sections. Registry rules have
[a section of their own](#registry-rules-with-falcon). A field that isn't listed anywhere is mapped as `secops_udm` maps
it. Of those, `Image`, `CommandLine`, `ParentImage` and `ParentCommandLine` in process creation rules, and `ImageLoaded`
in image load rules, were checked on real events. So was `DestinationHostname` in `network_connection` rules, which is
searched in `target.hostname`. A connection can have the name of the site there, but not every connection has one (see
[Limits with Falcon](#limits-with-falcon)).

### Falcon events that a rule searches

A rule searches a UDM event type or Falcon's names for the events, whatever its operating system, in place of the
[types that `secops_udm` picks](event-types.md).

| Category | Event types | Falcon's names for the events |
| --- | --- | --- |
| `process_creation` | `PROCESS_LAUNCH` | |
| `file_event` | `FILE_CREATION` | |
| `file_delete` | `FILE_DELETION` | |
| `file_change` | | `FileTimestampsModified` |
| `file_rename` | | `NewExecutableRenamed`, `FileRenameInfo` |
| `file_access` | | `FileOpenInfo`, `ClassifiedSensitiveFileAccess` |
| `file_executable_detected` | | `NewExecutableWritten`, `PeFileWritten` |
| `registry_add` | `REGISTRY_CREATION` | |
| `registry_delete` | `REGISTRY_DELETION` | |
| `registry_set` | `REGISTRY_MODIFICATION` | |
| `registry_event` | `REGISTRY_CREATION`, `REGISTRY_DELETION`, `REGISTRY_MODIFICATION` | |
| `network_connection` | `NETWORK_CONNECTION` | |
| `dns_query` | `NETWORK_DNS` | |
| `image_load` | `PROCESS_MODULE_LOAD` | |
| `driver_load` | | `DriverLoad` |
| `create_remote_thread` | | `InjectedThread` |
| `process_access` | | `PrivilegedProcessHandle`, `SuspiciousPrivilegedProcessHandle`, `PrivilegedProcessHandleFromUnsignedModule`, `LsassHandleFromUnsignedModule`, `FalconProcessHandleOpDetectInfo` |
| `wmi_event` | | `WmiFilterConsumerBindingEtw` |

The parser stores the name in `metadata.product_event_type`. For example, a `driver_load` rule becomes:

```text
metadata.product_event_type = "DriverLoad" AND ...
```

The types were checked on real events, except `REGISTRY_CREATION` and `REGISTRY_DELETION`. The
[parser's change log](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/cs-edr-changelog) says that
registry events get a `REGISTRY_` type by the kind of operation, and names only the numbers that mean
`REGISTRY_DELETION`. Whether creating or deleting a whole key gives these two types isn't confirmed.

### Categories refused for Falcon

A rule in one of these categories is an error, whatever its fields, so sigma-cli's `-s` option skips it.

- **`pipe_created`:** this pipeline has no confirmed event for a new named pipe.
- **`create_stream_hash`:** this pipeline has no confirmed event with the content or the hash of a stream.
- **`raw_access_thread`, `process_tampering`:** this pipeline has no confirmed fields for the values that Sysmon logs.
- **`registry_rename`:** this pipeline has no confirmed event for a renamed registry key.

So is a `registry_event` rule that is only about [renames](field-mappings.md#registry-renames).

### Falcon fields stored elsewhere

"Enrichment" means that SecOps fills in the field from the event about the start of the process, as
[Google's page about enrichment](https://docs.cloud.google.com/chronicle/docs/event-processing/data-enrichment)
describes. "Page" is the parser's page, and "events" means checked on real events.

| Sigma field | Category | With `secops_crowdstrike` | Source |
| --- | --- | --- | --- |
| `TargetFilename` | `file_event`, `file_change`, `file_rename`, `file_delete`, `file_access`, `file_executable_detected` | `target.file.full_path` or `target.file.names` | events (the first), page (the second) |
| `FileName` | `file_access` | `target.file.full_path` or `target.file.names` | events (the first), page (the second) |
| `SourceFilename` | `file_rename` | `src.file.full_path` or `src.file.names` | page |
| `OriginalFileName` | `file_event`, `file_executable_detected`, `driver_load` | `target.file.exif_info.original_file` or `principal.file.names` | page |
| `ImageLoaded` | `driver_load` | `principal.process.file.full_path` or `target.process.file.full_path` | events (the first), expected after the change (the second) |
| `OriginalFileName` | `image_load` | `target.process.file.exif_info.original_file` | events (the place of the module) |
| `Description` | `image_load` | `target.process.file.exif_info.file_description` | events (the place of the module) |
| `Product` | `image_load` | `target.process.file.exif_info.product` | events (the place of the module) |
| `Company` | `image_load` | `target.process.file.exif_info.company` | events (the place of the module) |
| `IntegrityLevel` | `process_creation` | `additional.fields["integrity_level"]` | events |
| `LogonId` | `process_creation` | `additional.fields["AuthenticationId"]` | events |
| `User` | `process_creation` | `principal.user.userid` or `principal.user.windows_sid`, [by the value](#users-with-falcon) | events |
| `Image` | `file_executable_detected` | `principal.process.file.full_path` | enrichment |
| `CommandLine` | `file_executable_detected` | `principal.process.command_line` | enrichment |
| `ParentImage` | all but `process_creation`, `driver_load` | `principal.process.parent_process.file.full_path` | enrichment |
| `ParentCommandLine` | all but `process_creation`, `driver_load` | `principal.process.parent_process.command_line` | enrichment |
| `ProcessId` | all but `process_creation`, `driver_load`, `create_remote_thread`, `process_access` | `principal.process.pid` | enrichment |
| `SourceProcessId` | `create_remote_thread`, `process_access` | `principal.process.pid` | enrichment |
| `TargetProcessId` | `create_remote_thread`, `process_access` | `target.process.pid` | enrichment |
| `SourceCommandLine` | `create_remote_thread` | `principal.process.command_line` | enrichment |
| `SourceParentImage` | `create_remote_thread` | `principal.process.parent_process.file.full_path` | enrichment |
| `TargetParentProcessId` | `create_remote_thread` | `target.process.parent_process.pid` | enrichment |
| `QueryName` | `dns_query` | `network.dns.questions.name` or `target.hostname` | page |
| `Destination` | `wmi_event` | `additional.fields["WmiConsumerCommandLine"]` or `about.process.command_line` | page |
| `imphash`, `Imphash` | `driver_load` | `target.process.file.pe_file.imphash` or `target.file.pe_file.imphash` | events |
| `imphash`, `Imphash` | all but `driver_load` | `target.process.file.pe_file.imphash` | events |

- **A field with two UDM fields is searched in both,** except `User`, whose value decides (see
  [Users with Falcon](#users-with-falcon)). A condition matches when either field matches, and `null` only
  when neither is set. Such a field has the same two limits as `Image` with
  [`secops_defender`](#stored-elsewhere):
  - It can't be compared with another field (`|fieldref`), and a [correlation rule](correlation-rules.md) can't use it
    in `group-by`, aliases or `field`, because each needs one field. So a correlation rule grouped by `TargetFilename`
    or `QueryName` is an error. Write one of the two UDM fields there instead. In a rule's `fields`, it becomes both.
  - After a conversion, pySigma's `to_dict()` can't save a rule that has another condition next to it in the same
    selection, or some lists on it with `|all` or `|neq`. It raises an error. In a `driver_load` rule, the same is true
    of `Hashes` with an import hash.
- **`IntegrityLevel` stays text.** The field holds a name such as `LOW`, so the names and SIDs in a rule aren't turned
  into [numbers](field-values.md#integritylevel). A SID such as `S-1-16-12288` finds nothing.
- **`LogonId` is converted,** because the events have it as a decimal number, and the system account's as `SYSTEM`. Both
  were checked on real events. A
  [public copy of CrowdStrike's event dictionary](https://github.com/straw-hat-kjones/cql-best-practices/blob/main/CrowdStrike%20CQL%20Knowledgebase/Event%20Dictionary/Windows_Events.md)
  also names the numbers 0, 996 and 997. Whether the events have those names wasn't checked, so these numbers are
  searched by name and by number (see the table below). Any other number is searched only in decimal. Text that isn't a
  number, such as `null`, is searched as it is. A number that isn't a logon ID is an error, and so is a value with a
  wildcard, a `|expand` placeholder, a `|re` pattern or `|cased`. It can't be compared with another field.
- **Import hashes** in `Hashes` (`IMPHASH=`) are searched in the same fields as `imphash`. Both fields have values in
  the `DriverLoad` events that were checked, so a `driver_load` rule searches both. Of the other events, only those
  about processes were checked. There the field is filled only when SecOps adds data from VirusTotal, which Google's
  page about enrichment says depends on the license. Values are read as under [Hashes](field-values.md#hashes).
- **`OriginalFileName`, `Description`, `Product` and `Company` of a loaded module** are where SecOps has the module
  itself, which was checked. Whether they are filled wasn't.

| `LogonId` in the rule | What is searched |
| --- | --- |
| `0x3e7`, `999` | `SYSTEM` or `999` |
| `0x3e5`, `997` | `LOCAL_SERVICE` or `997` |
| `0x3e4`, `996` | `NETWORK_SERVICE` or `996` |
| `0x0`, `0` | `INVALID_LUID` or `0` |
| `0x3e7a1`, `255905` | `255905` |
| `null` in quotes | `null` as text |

### Users with Falcon

In SecOps, Falcon's events have the name of a new process's user without a domain. For the system account of Windows,
the name is that of the computer with a `$`. The security identifier (SID), Windows' ID of an account, is in a field of
its own. This was checked on real events. Sigma rules look for `NT AUTHORITY\SYSTEM` or a part of it, so in
`process_creation` rules these values of `User` are searched as the SID, in any letter case:

| Modifier | `User` in the rule | What is searched in `principal.user.windows_sid` |
| --- | --- | --- |
| `contains` | `AUTHORI`, `AUTORI` | `S-1-5-18`, `S-1-5-19` or `S-1-5-20` |
| none | `NT AUTHORITY\SYSTEM` | `S-1-5-18` |
| `endswith` | `\SYSTEM`, `\Système`, `\СИСТЕМА` | `S-1-5-18` |
| none | `NT AUTHORITY\LOCAL SERVICE` | `S-1-5-19` |
| `endswith` | `\LOCAL SERVICE` | `S-1-5-19` |
| none | `NT AUTHORITY\NETWORK SERVICE` | `S-1-5-20` |
| `endswith` | `\NETWORK SERVICE` | `S-1-5-20` |

The SIDs are from Microsoft's page about
[security identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers).
Only `S-1-5-18` was checked on real events.

- **A whole name without a backslash,** such as `root`, is searched in `principal.user.userid` as it is in the rule. So
  is `SYSTEM` without a domain, which doesn't find the system account.
- **`null`, empty text and `|exists`** ask whether `principal.user.userid` is set.
- **Anything else is an error,** for rules about any operating system: a name with another domain, such as `CORP\alice`,
  any other wildcard, such as `|contains: TrustedInstaller`, a `|re` pattern and a `|expand` placeholder. A part of a
  name could be a part of the domain, which neither field has. With `|cased`, only a whole name can be used, because
  a SID doesn't say in which letter case Windows shows the name.
- **A list can search both fields.** Then the two conditions are joined with `OR`, or with `|all` with `AND`. After a
  conversion, pySigma's `to_dict()` can't save a rule that has another condition next to such a list in the same
  selection, or some lists with `|all` or `|neq`. It raises an error.
- **`User` can't be compared with another field** (`|fieldref`). In a rule's `fields` and in a
  [correlation rule](correlation-rules.md) it is `principal.user.userid`.

### File paths with Falcon

In SecOps, Falcon's events have a path with the name that Windows gives to the volume,
`\Device\HarddiskVolume3\Windows\...`, and not with a drive letter. A file on a network share, `\\server\share\...`, is
`\Device\Mup\server\share\...`, with the name of the
[part of Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/support-for-unc-naming-and-mup) that
handles network paths. Both were checked on real events. So a value that starts with a drive or with two backslashes is
looked for in that form, at the start of the path:

| Modifier | Value in the rule | What is searched |
| --- | --- | --- |
| `startswith` | `C:\Windows\` | `/^\\Device\\HarddiskVolume[0-9]+\\Windows\\/ nocase` |
| `contains` | `:\Users\` | `/^\\Device\\HarddiskVolume[0-9]+\\Users\\/ nocase` |
| `endswith` | `:\Windows\explorer.exe` | `/^\\Device\\HarddiskVolume[0-9]+\\Windows\\explorer\.exe$/ nocase` |
| none | `C:\Temp\a.exe` | `/^\\Device\\HarddiskVolume[0-9]+\\Temp\\a\.exe$/ nocase` |
| none | `?:\Temp\a*.dll` | `/^\\Device\\HarddiskVolume[0-9]+\\Temp\\a.*\.dll$/ nocase` |
| `startswith` | `\\\\` | `/^\\Device\\Mup\\/ nocase` |
| `contains` | `\\\\127.0.0` | `/^\\Device\\Mup\\127\.0\.0/ nocase` |
| none | `\\\\server\share\a.exe` | `/^\\Device\\Mup\\server\\share\\a\.exe$/ nocase` |

In a Sigma rule, `\\` stands for one backslash, so the two at the start of a network path are written as four.

The fields with a path are `Image`, `ParentImage`, `ParentProcessImage`, `GrandparentImage`, `SourceImage`,
`SourceParentImage`, `TargetImage`, `ImageLoaded`, `TargetFilename`, `FileName` and `SourceFilename`.

- **The drive letter is lost.** The paths don't have it, so any letter finds any volume: `D:\Temp\` also finds
  `C:\Temp\`, and in an exclusion leaves it out.
- **A path with a drive letter is looked for only on local volumes.** In Windows, a letter can also stand for a network
  share. How the events have a path that a program opened with such a letter wasn't checked.
- **A list becomes one regular expression** for the values with a drive and the network paths. The other values are a
  second condition, written as they are in any other rule. With `|all`, each value is a condition of its own.
- **`|cased` is for the rule's own text.** The name of the device is found in any letter case.
- **Any other value is searched as it is in the rule,** such as `\cmd.exe`, `/usr/bin/`, `.exe:Zone.Identifier`, one
  that already starts with `\Device\`, and `|contains: 'C:'`, which can only find the name of a stream.
- **A device with another kind of name isn't found,** because only the two forms above are looked for.
- **Command lines and registry data keep the drive letter,** and so does a UDM field that the rule names itself.

Each of these is an error, because the query could find nothing, or in an exclusion leave nothing out:

- **A path that starts with `\\?\` or `\\.\`,** which are Windows' prefixes for other forms of a path and not hosts. How
  the events have those wasn't checked. A `?` is a wildcard in Sigma, so two backslashes and one `?` are an error too,
  unless more of the name follows, as in `\\\\?erver\share`.
- **Two backslashes without the name of a host after them,** as in `|endswith: '\\\\'`, or with a third backslash.
- **A `|re` pattern with a drive or a network path,** such as `C:\\Users`, a colon and right after it an escaped
  backslash, or `^\\\\server`, two escaped backslashes in a row. Write the path as the events have it. One that is
  spelled in another way, such as `C:[\\]Users`, `C:.Users` or `^\\{2}server`, isn't recognized, and the query finds
  nothing. Any other `|re` pattern is searched as it is.
- **A drive without a backslash** at the start of a path, such as `C:/Users` or `|startswith: 'C:'`.
- **A `|expand` placeholder next to other text,** where the value has a drive, is a network path or starts with the
  placeholder. Fill it in with a pipeline that runs before `secops_crowdstrike`. Values that a later pipeline fills in
  aren't translated, and neither are the paths in a [data table or reference list](data-tables.md): write them as the
  events have them.

After a conversion, pySigma's `to_dict()` can't save a rule with a value that was translated. It raises an error.

### Registry rules with Falcon

The key, the name of the value and its data are in separate fields. What was checked on real events is the form of a key
under `HKLM\`, the name of a value, the two fields for the data and the empty name of a key's default value. The keys of
users and the form of a `QWORD` weren't.

- **`TargetObject` is searched as the key and the name of the value joined to one text,** as described in
  [Registry keys and values](#registry-keys-and-values). What it says about roots, `CurrentControlSet`, lists, `|cased`,
  `|re`, `null`, and what can't be converted is true here too. The events have a key as
  `\REGISTRY\MACHINE\SYSTEM\ControlSet001\...`, and the rule's `HKLM\` finds that spelling. In the same way, `HKU\`
  finds `\REGISTRY\USER\`.
- **`(Default)` at the end of a path also finds a value without a name,** because the events have the default value of a
  key that way.
- **`HKCU` is looked for as written.** If the events have the keys of a user in the same form, with `\REGISTRY\USER\`
  and the user's SID, it finds nothing.

`Details` is searched in `additional.fields["RegStringValue"]`, or for a number in Sysmon's form in
`additional.fields["RegNumericValue"]`:

| `Details` in the rule | What is searched | Field |
| --- | --- | --- |
| `DWORD (0x00000004)` | `4` | `additional.fields["RegNumericValue"]` |
| `QWORD (0x00000001-0x00000005)` | `4294967301` | `additional.fields["RegNumericValue"]` |
| `1` | `1` | `additional.fields["RegStringValue"]` |
| `(Empty)` | events where neither is set | both |

- **A plain number such as `1` is searched only in the text field,** which also held the number of a `DWORD`.
- **Whether a `QWORD` is written as a decimal number wasn't checked.**
- The other values are read as described in [Registry data](#registry-data), and the same ones are errors.
- **The data of an `AsepValueUpdate` event in `Data1` isn't searched.** The page moves it from
  `target.registry.registry_value_data` to `additional.fields["Data1"]`.

### Fields refused for Falcon

A rule with one of these fields in a condition, or compared with another field, is an error, so sigma-cli's `-s` option
skips it.

| Sigma field | Category | Why |
| --- | --- | --- |
| `User` | all but `process_creation` | This pipeline has no confirmed field for it in these events |
| `ParentUser`, `SourceUser`, `TargetUser` | all | This pipeline has no confirmed field for it in these events |
| `CurrentDirectory`, `LogonGuid`, `TerminalSessionId` | `process_creation` | This pipeline has no confirmed field for it in these events |
| `FileVersion` | `process_creation`, `image_load` | This pipeline has no confirmed field for it in these events |
| `IntegrityLevel`, `LogonId` | all but `process_creation` | This pipeline has no confirmed field for it in these events |
| `ProcessGuid`, `ParentProcessGuid`, `SourceProcessGuid`, `SourceProcessGUID`, `TargetProcessGuid`, `TargetProcessGUID` | all | These GUIDs are made by Sysmon. Falcon has its own IDs of processes |
| `Provider_Name` | all | This pipeline has no confirmed field for it in these events |
| `EventID` | all | Falcon tells its events apart by name, such as `ProcessRollup2`. Google's parser stores the name in `metadata.product_event_type` |
| `Image`, `CommandLine`, `ProcessId`, `ParentImage`, `ParentCommandLine` | `driver_load` | Google's parser for Falcon stores the driver where other events have the program that acts |
| `Description`, `Product`, `Company` | `driver_load` | This pipeline has no confirmed field for it in these events |
| `Signed`, `Signature`, `SignatureStatus` | `image_load`, `driver_load` | This pipeline has no confirmed field that has it in the form Sigma rules use |
| `SourceIsIpv6`, `DestinationIsIpv6` | `network_connection` | Falcon logs a connection over IPv6 as a `NetworkConnectIP6` event, and Google's parser stores that name in `metadata.product_event_type` |
| `SourcePortName`, `DestinationPortName` | `network_connection` | This pipeline has no confirmed field for it in these events |
| `QueryStatus` | `dns_query` | This pipeline has no confirmed field for it in these events |
| `CreationUtcTime`, `PreviousCreationUtcTime` | `file_event`, `file_change`, `file_rename`, `file_delete`, `file_access`, `file_executable_detected` | This pipeline has no confirmed field that has it in the form Sigma rules use |
| `IsExecutable`, `Archived` | `file_delete` | This pipeline has no confirmed field for it in these events |
| `NewName` | `registry_event`, `registry_add`, `registry_set`, `registry_delete`, `registry_rename` | This pipeline has no confirmed event for a renamed registry key |
| `GrantedAccess`, `CallTrace` | `process_access` | The events about process handles that were checked don't have it |
| `SourceThreadId` | `process_access` | This pipeline has no confirmed field for it in these events |
| `StartModule`, `StartAddress`, `StartFunction`, `NewThreadId` | `create_remote_thread` | This pipeline has no confirmed field that has it in the form Sigma rules use |
| `Operation`, `EventNamespace`, `Name`, `Query`, `Type`, `Consumer`, `Filter` | `wmi_event` | This pipeline has no confirmed field that has it in the form Sigma rules use |

[What to do instead](#refused-in-a-condition) is the same as with `secops_defender`: write the UDM field in the rule, or
map the field in a pipeline of your own. Outside a condition these fields aren't refused. In `process_creation` rules,
[some values of `User`](#users-with-falcon) are refused too.

### Limits with Falcon

- **Falcon logs some kinds of events only in certain cases.** A
  [public copy of its event dictionary](https://github.com/straw-hat-kjones/cql-best-practices/blob/main/CrowdStrike%20CQL%20Knowledgebase/Event%20Dictionary/Windows_Events.md)
  says that module loads are logged only when they are "interesting enough", that a handle is logged when it is to a
  privileged process "with special access rights", that `FileRenameInfo` is sent only as part of a detection, and that
  written files without an event for their type are logged only on removable disks. So a rule can find less than it does
  with Sysmon.
- **Some events about module loads aren't found by `ImageLoaded`.** The page has the module of
  `ModuleLoadV3DetectInfo`, `NetworkModuleLoadAttempt` and `SuspiciousCredentialModuleLoad` events in
  `target.file.full_path` or `target.file.names`.
- **The parent and the program that acts can be missing.** They are filled by enrichment, which needs the event about
  the start of that process.
- **For an incoming connection, the program isn't found.** The page puts the program that accepts a connection in
  `target.process`, and `Image` searches `principal.process`.
- **Some older events aren't found,** because the page gives them another type or field before the change. For example,
  `ExecutableDeleted` and `RegGenericKeyUpdate` events had the type `GENERIC_EVENT`, `RegCrowdstrikeValueUpdate` events
  had `REGISTRY_UNCATEGORIZED`, and a `FileRenameInfo` event had the old name of the file in `target.file.names`. For
  the same reason, `TargetFilename` in a `file_rename` rule can find that old name.
- **`wmi_event` rules find only events that bind a filter to a consumer.** Sysmon also logs a new filter and a new
  consumer.
- **A connection can lack the name of its destination.** A rule on `DestinationHostname` misses those connections, and
  how many have a name wasn't checked. A `dns_query` rule can look for the name that the program asked for.
- **Drive letters aren't told apart,** and a path with one isn't looked for on network shares (see
  [File paths with Falcon](#file-paths-with-falcon)).
