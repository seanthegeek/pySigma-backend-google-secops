# Sysmon

Google's parser for Sysmon stores some fields in other UDM fields than the ones the `secops_udm` pipeline uses. The
`secops_sysmon` pipeline maps those fields to where the
[WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
says they are, puts `SYSMON:` in front of [process GUIDs](#process-guids), and leaves the rest to `secops_udm`
([#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109),
[#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)).

The mappings follow that page, as last updated on 2026-12-21. They haven't been checked on real Sysmon events.

## When to add it

Add `secops_sysmon` when Sysmon for Windows recorded your process, file, registry, network and similar events. A rule
such as `category: process_creation` with `product: windows` doesn't say which program recorded the event, and other
programs' events have these fields elsewhere. So don't add it when another program recorded them. For Microsoft Defender
for Endpoint or CrowdStrike Falcon, add their [EDR pipeline](edr-pipelines.md) instead, never both.

```bash
sigma convert -t secops -p secops_sysmon -p secops_udm rule.yml
```

sigma-cli runs the pipelines in the right order, whichever comes first in the command. In Python, put
`secops_sysmon_pipeline()` first, because it can't find the fields after `secops_udm` has renamed them:

```python
from sigma.backends.secops import SecOpsBackend
from sigma.pipelines.secops import secops_sysmon_pipeline, secops_udm_pipeline

backend = SecOpsBackend(secops_sysmon_pipeline() + secops_udm_pipeline())
```

Each thread needs its own backend and its own pipelines.

### Which rules it changes

- Rules with `product: windows`, no service or `service: sysmon`, and a category that has Sysmon EventIDs in the
  category table on [Event types](event-types.md).
- Every rule with `product: windows` and `service: sysmon`. **For these rules `secops_udm` makes the same changes by
  itself**, because the rule says that Sysmon recorded the event. Adding `secops_sysmon` changes nothing more.

All other rules are left alone, such as those for Linux or macOS, for `service: security`, or without a product.

## What changes

| Sigma field | Sysmon events | With `secops_udm` alone | With `secops_sysmon` |
| --- | --- | --- | --- |
| `OriginalFileName` | process creation (EventID 1) | `target.process.file.exif_info.original_file` | `src.file.full_path` |
| `Image` | pipes (EventIDs 17 and 18) | `principal.process.file.full_path` | `target.process.file.full_path` |
| `CurrentDirectory` | process creation (EventID 1) | an error | `additional.fields["current_directory"]` |
| `Initiated` | all | `network.direction` | `additional.fields["Initiated"]` |
| `ParentUser` | all | `principal.user.userid` | `additional.fields["ParentUser"]` |
| `User` | all but clipboard changes (EventID 24) | `target.user.userid`, `principal.user.userid` or the grouped field `user`, by [field mappings](field-mappings.md) | `principal.administrative_domain` and `principal.user.userid` |
| `QueryStatus` | DNS query (EventID 22) | `network.dns.response_code` | an error that says what to write instead |
| `ImageLoaded` | driver load (EventID 6) | `target.process.file.full_path` | `principal.process.file.full_path` |
| `Description` | process creation and image load (EventIDs 1 and 7) | `target.process.file.exif_info.file_description` in a process creation, otherwise an error | `target.asset.software.description` |
| `Product` | process creation and image load | `target.process.file.exif_info.product` in a process creation, otherwise an error | `target.asset.software.name` |
| `Company` | process creation and image load | `target.process.file.exif_info.company` in a process creation, otherwise an error | `target.asset.software.vendor_name` |
| `FileVersion` | process creation and image load | an error | `target.asset.software.version` |
| `PipeName` | pipes (EventIDs 17 and 18) | an error | `target.resource.name` |
| `Signed`, `Signature`, `SignatureStatus` | driver and image load (EventIDs 6 and 7) | an error | `target.resource.attribute.labels["Signed"]` and so on |
| `CallTrace`, `StartModule`, `StartFunction`, `StartAddress` | all | an error | `additional.fields["CallTrace"]` and so on |
| `RuleName` | all | an error | `security_result.rule_name` |
| `SourceUser`, `TargetUser` | all | an error | `principal.user.userid`, `target.user.userid` |
| `LogonId` | all | an error | `principal.network.session_id` |
| `LogonGuid`, `TerminalSessionId`, `SchemaVersion`, `NewThreadId`, `SourcePortName`, `DestinationPortName`, `SourceIsIpv6`, `DestinationIsIpv6` | all | an error | `additional.fields["LogonGuid"]` and so on |
| `ProcessGuid` | 2, 3, 5, 7, 9, 11 to 15, 22, 23, 26 | `target.process.product_specific_process_id` with the `process` [field mappings](field-mappings.md), otherwise an error | `principal.process.product_specific_process_id` |
| `ProcessGuid` | 1, 17, 18, 24, 25 | the same | `target.process.product_specific_process_id` |
| `ParentProcessGuid` | 1 | `principal.process.product_specific_process_id` with the `process` mappings, otherwise an error | `principal.process.product_specific_process_id` |
| `SourceProcessGuid`, `TargetProcessGuid` | remote thread (8) | an error | `principal` and `target` `.process.product_specific_process_id` |
| `SourceProcessGUID`, `TargetProcessGUID` | process access (10) | an error | `principal` and `target` `.process.product_specific_process_id` |
| `SourceProcessId` | remote thread (8) | an error | `principal.process.pid` |
| `TargetProcessId` | 8, 10 | an error | `target.process.pid` |
| `ProcessId` | image load (7) | `target.process.pid` | `principal.process.pid` |
| `ProcessId` | 24, 25 | the grouped field `process_id` | `principal.process.pid` |
| `TargetFilename` | 2, 11, 15, 23, 26 | `target.file.full_path` with the `file` mappings, otherwise an error | `target.file.full_path` |
| `Hash` | 1, 6, 7, 15, 16, 23, 24, 26 | an error | the grouped field `hash`, as for `Hashes` |
| `ConfigurationFileHash` | configuration change (16) | an error | the grouped field `hash`, as for `Hashes` |
| `CreationUtcTime` | 2, 15 | an error | `target.resource.attribute.labels["CreationUtcTime"]` |
| `CreationUtcTime` | file creation (11) | an error | `target.resource.name` |
| `PreviousCreationUtcTime` | 2 | an error | `target.resource.attribute.labels["PreviousCreationUtcTime"]` |
| `Archived` | 23, 24 | an error | `target.resource.attribute.labels["Archived"]` |
| `IsExecutable` | 23, 26 | an error | `target.resource.attribute.labels["IsExecutable"]` |
| `State`, `Version` | service state change (4) | an error | `target.resource.name`, `metadata.product_version` |
| `Device` | raw disk read (9) | an error | `target.file.full_path` |
| `EventNamespace`, `Query` | WMI filter (19) | an error | `target.file.full_path`, `target.resource.name` |
| `Name` | 19 | an error | `target.application` |
| `Name`, `Type` | WMI consumer (20) | an error | `target.resource.attribute.labels["Name"]` and `["Type"]` |
| `Destination` | 20 | an error | `target.resource.name` |
| `Consumer`, `Filter` | WMI binding (21) | an error | `target.resource.attribute.labels["Consumer"]`, `target.resource.name` |
| `Operation` | 19, 20, 21 | an error | `target.resource.attribute.labels["Operation"]` |
| `Type` | process tampering (25) | an error | `additional.fields["Type"]` |
| `ID` | error (255) | an error | `security_result.summary` |
| `Description` | 255 | an error | `security_result.description` |

- **A field with events in its row changes only in rules about those events**, except `CurrentDirectory`, `User` and
  `QueryStatus`. A rule is about the events of its category, and if there are several, about those whose EventID its
  condition requires. A `service: sysmon` rule without such a category is about the EventIDs its condition requires. All
  of the rule's events must be in one row. So a `wmi_event` rule, which is about EventIDs 19, 20 and 21, can use
  `Operation` but not `Destination`: add `EventID: 20` to it. The fields marked "all", and those three, change in every
  rule the pipeline changes, also where the page gives only the event in the row. In a rule about other events, a field
  is left to `secops_udm`, except a process GUID, which is an error in a condition. If `secops_udm` doesn't map the
  field either, the error says which events to limit the rule to.
- **For errors, use `category: sysmon_error` rather than `EventID: 255`.** The page stores the ID of these events as
  `Error - [255]`, which a condition on `EventID: 255` doesn't match. This hasn't been checked on real events.
- **A `sysmon_status` rule can use `State`, `Version` and `ConfigurationFileHash`**, although it is about EventIDs 4 and
  16. Each belongs to only one of the two events, and the page stores nothing in its UDM field for the other.
- **`ImageLoaded` needs a rule about one kind of load.** The page stores it in
  `principal.process.file.full_path` for a driver load and in `target.process.file.full_path` for an image load. So a
  Sysmon rule with a condition on it about anything else, such as `EventID: [6, 7]` or no EventID at all, is an error.
- **`ImageLoaded` outside a condition can miss driver loads.** In a Sysmon rule with the `process`
  [field mappings](field-mappings.md) that isn't limited to one of EventIDs 6 and 7, such as `EventID: [6, 7]`,
  `ImageLoaded` in the rule's `fields` (so also in the YARA-L `outcome:` line) and in the `group-by`, aliases and
  `field` of a correlation rule becomes `target.process.file.full_path`, which is wrong for a driver load.
- **Booleans on `Signed`, `Initiated`, `SourceIsIpv6`, `DestinationIsIpv6`, `Archived` and `IsExecutable` become
  text**, because labels and `additional.fields` hold text: `Signed: true` is
  `target.resource.attribute.labels["Signed"] = "true" nocase`.
- **The page stores no `Description`, `Product`, `Company` or `FileVersion` whose value is `-`**, which Sysmon writes
  for a missing one, so a rule that looks for `-` finds nothing.
- **`target.asset.software` can hold several values**, so these four get `any` or `all` in YARA-L (see
  [Fields that can hold several values](usage.md#fields-that-can-hold-several-values)).
- **`OriginalFileName` in an image load** (EventID 7) stays as `secops_udm` maps it, because the page doesn't say where
  the parser stores it.
- **`Initiated`** is text there, so `true` and `'true'` both become `"true"`:
  `additional.fields["Initiated"] = "true" nocase`. `Inbound` and `Outbound` aren't converted, and match nothing.
- **`QueryStatus`** is stored inside a sentence. To search for a status, write the sentence in the rule:
  `security_result.summary: 'QueryStatus: 0'`.
- In a rule's `fields`, and in the `group-by`, aliases and `field` of a [correlation rule](correlation-rules.md), `User`
  becomes only `principal.user.userid`, without the domain, and `QueryStatus` becomes `security_result.summary`.
- **`SourceUser` and `TargetUser` aren't split.** The page stores the whole value in one field.

## Process GUIDs

The page stores a process GUID as `SYSMON:` and the GUID. So in the rules this pipeline changes, a condition on
`ProcessGuid`, `ParentProcessGuid`, `SourceProcessGuid`, `SourceProcessGUID`, `TargetProcessGuid` or
`TargetProcessGUID` gets the prefix: `ProcessGuid: '{a}'` is
`target.process.product_specific_process_id = "SYSMON:{a}" nocase` in a process creation rule.

These stay as written:

- a value with `*` in front, such as with `|contains` and `|endswith`;
- a value that starts with `SYSMON:`;
- a regular expression, so don't anchor one with `^` at the start of the GUID;
- a number, `null`, an empty string, `|exists`, `*` alone, `|base64` and `|base64offset`;
- a placeholder at the start of a value, so a data table for it has to hold the prefix.

A GUID can be compared only with another GUID (`|fieldref`). With `secops_udm` alone, a rule without `service: sysmon`
gets no prefix.

## How `User` is split

Sysmon writes a user as `DOMAIN\name`. Google's parser stores the two parts in two fields, so the pipeline splits the
value of a condition at its backslash:

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `User: 'NT AUTHORITY\SYSTEM'` | `principal.administrative_domain = "NT AUTHORITY" nocase AND principal.user.userid = "SYSTEM" nocase` |
| `User\|endswith: '\SYSTEM'` | `principal.user.userid = "SYSTEM" nocase` |
| `User\|startswith: 'NT AUTHORITY\'` | `principal.administrative_domain = "NT AUTHORITY" nocase` |
| `User\|contains: '\'` | `principal.administrative_domain != ""` |
| `User: SYSTEM` | `principal.user.userid = "SYSTEM" nocase` |
| `User\|endswith: TEM` | `principal.user.userid = /TEM$/ nocase` |
| `User\|startswith: NT` | `principal.administrative_domain = /^NT/ nocase` |
| `User\|contains: AUTHORI` | `(principal.administrative_domain = /AUTHORI/ nocase OR principal.user.userid = /AUTHORI/ nocase)` |
| `User: null` | `principal.user.userid = ""` |

- **Lists, `|all`, `|cased`, `|neq` and `not` keep their meaning.** `not` with the first row is
  `(principal.administrative_domain != "NT AUTHORITY" nocase) OR (principal.user.userid != "SYSTEM" nocase)`. A list
  becomes one list for each field where that means the same.
- **These are errors**, because no pair of conditions is sure to mean the same: a regular expression, a number, a
  boolean, a field reference, `|cidr`, `|windash`, `|base64offset`, a comparison, a placeholder that no earlier pipeline
  replaced, a data table lookup, more than one backslash, nothing on one side of the backslash (`\SYSTEM` without
  `|endswith`), and a value without a backslash that has a `*` or `?` inside its text (`NT*SYSTEM`) or a `?` anywhere.
- **Write `'CORP\\*'` for any name in a domain.** In Sigma, `'CORP\*'` is the text `CORP*` with a plain star.

## Limits

- **`GrantedAccess` can't be used in a condition**, with or without this pipeline. The page writes the name of a right,
  such as `PROCESS_VM_READ`, in `target.resource.name`, and only when the mask is one of the few values it lists, such
  as `0x0010`. It doesn't store the number, so a query for a mask such as `0x1410` would find nothing.
- **A name without a domain finds that user in every domain.** `User: SYSTEM` finds `NT AUTHORITY\SYSTEM`, although the
  two texts differ.
- **A user that Sysmon wrote without a domain** has only a name in SecOps. `User|startswith` doesn't find it, and
  `User|endswith: '\SYSTEM'` also finds a user that is only `SYSTEM`.
- **`User` can't be compared with another field.** `User|fieldref: ParentUser` is an error, because `ParentUser` holds
  the whole `DOMAIN\name` and no field holds the whole `User`. With `secops_udm` alone, a rule without
  `service: sysmon` still converts.
- **These fields are errors in a condition**, because the page doesn't say where it stores them, or splits them:
  `ClientInfo`, `Configuration`, `Contents`, `Session`, `SourceThreadId`, and `EventType` outside registry rules. The
  page has no events 27 to 29 either.
- **`RuleName` and `ID` can't be asked whether they are set** (`null`, an empty string, `|exists` or `*` alone), because
  the parser writes other text in the same UDM field. It writes `EventID: 1` next to the rule name, so a value of
  `RuleName` that matches that text finds every such event. A correlation rule that groups by `RuleName`, or counts its
  values, probably gets that text as a value too.
- **`ProcessId` may not be found.** For many events, the page stores `ExecutionProcessID` instead of `ProcessId` when
  the event has one.
- **`QueryResults` holds less than Sysmon writes.** The page stores the parts it reads out of it in
  `network.dns.answers`, so match a part of it with `|contains`.
- **A condition on `User` in a clipboard rule is an error** (`category: clipboard_capture`, or only EventID 24). For
  these events the page stores the user's domain, but not the name.
- **Only text is found in `additional.fields`** ([Map fields](map-fields.md#limits)). If the parser stored `Initiated`
  as a true or false value and not as text, a condition on it would find nothing.
- **Some converted rules can't be saved.** pySigma's `to_dict()` raises an error for a rule in which a section has a
  `User` split into two fields next to other fields, and for some lists with `|all` or `|neq` split that way. Save the
  rule before converting it.
