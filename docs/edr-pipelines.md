# EDR pipelines

Sigma's endpoint rules, such as `category: process_creation`, don't say which product recorded the events. Google's
parser for an endpoint detection and response (EDR) product stores some fields in other UDM fields than the ones the
`secops_udm` pipeline uses. An EDR pipeline maps those fields to where that parser stores them, and refuses the ones a
query can't find ([#215](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/215)).

| Product | Pipeline |
| --- | --- |
| [Microsoft Defender for Endpoint](#microsoft-defender-for-endpoint) | `secops_defender` |

## When to add one

Add the pipeline of the product that recorded your endpoint events, in front of `secops_udm`:

```bash
sigma convert -t secops -p secops_defender -p secops_udm rule.yml
```

sigma-cli runs the pipelines in the right order, whichever comes first in the command. In Python, put the EDR pipeline
first, because it can't find the fields after `secops_udm` has renamed them:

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
- Each thread needs its own backend and its own pipelines.

## Microsoft Defender for Endpoint

These mappings follow Google's
[MICROSOFT_DEFENDER_ENDPOINT parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint),
as last updated on 2026-12-24. **They haven't been checked on real events.**

- Defender logs events for `process_creation`, `file_event`, `file_change`, `file_rename`, `file_delete`, `file_access`,
  `create_stream_hash`, `registry_event`, `registry_add`, `registry_set`, `registry_delete`, `network_connection`,
  `dns_query`, `image_load`, `driver_load`, `pipe_created`, `create_remote_thread`, `process_access` and `wmi_event`.
- It has no event of its own for `raw_access_thread`, `process_tampering` and `file_executable_detected`. The fields of
  those rules that the second table lists are refused.

In the tables, "all" means the categories for which Defender logs events. A field that isn't listed is mapped as
`secops_udm` maps it.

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
| `TargetObject`, `NewName` | `registry_event`, `registry_add`, `registry_set`, `registry_delete` | Google's parser for Defender stores the key in `target.registry.registry_key` and the name of the value in `target.registry.registry_value_name`, and Defender writes `HKEY_LOCAL_MACHINE` where Sigma rules have `HKLM` |
| `Details` | `registry_event`, `registry_add`, `registry_set`, `registry_delete` | Defender logs a number as 1, where Sigma rules have `DWORD (0x00000001)`. Google's parser stores the data in `target.registry.registry_value_data` |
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
| `Image`, `Device` | `raw_access_thread` | Defender logs no such event |
| `Image`, `Type` | `process_tampering` | Defender logs no such event |
| `TargetFilename` | `file_executable_detected` | Defender has no separate event for a new program file. It logs a `FileCreated` event, and Google's parser sets `target.file.file_type` to `FILE_TYPE_PE_EXE` |

- **To search one of these anyway,** write the UDM field in the rule, with the value as Defender logs it, or map the
  Sigma field in a [pipeline of your own](custom-pipelines.md) that runs first.
- **To find new program files,** use a `file_event` rule with `target.file.file_type: FILE_TYPE_PE_EXE` in place of a
  `file_executable_detected` rule.
- **Outside a condition they aren't refused.** In a rule's `fields`, and in the `group-by`, aliases and `field` of a
  [correlation rule](correlation-rules.md), they become what `secops_udm` maps them to, if anything. So `User` there is
  only the name, without the domain.

### Limits

- **The parser may add the file name to a path.** When Defender's folder doesn't include the file name, the page joins
  the two with `/` or `\`. So a condition on the end of a path, such as `|endswith: '\cmd.exe'`, can miss an event.
- **`create_remote_thread` and `wmi_event` rules for Windows find nothing by default.** `secops_udm` limits them to the
  [event types](event-types.md) of Sysmon's events, and the page gives Defender's the type `PROCESS_UNCATEGORIZED`. In a
  `create_remote_thread` rule, add `event_types: PROCESS_UNCATEGORIZED`.
- **`process_access` rules on `TargetImage` can miss events.** The page puts the path in `target.file.full_path` for the
  opened processes in Defender's process table (`DeviceProcessEvents`).
- **`dns_query` rules don't search `DnsConnectionInspected` events.** The page gives them the type
  `NETWORK_CONNECTION`.
- **`file_access` rules find only reads of files that Defender treats as sensitive.** `SensitiveFileRead` is the only
  kind of Defender event with the type `FILE_READ`.
- **Defender logs no import hashes.** `imphash` is refused, but an `IMPHASH=` value in `Hashes` is converted and finds
  nothing.
