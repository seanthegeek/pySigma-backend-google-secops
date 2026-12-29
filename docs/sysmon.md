# Sysmon

Google's parser for Sysmon stores some fields in other UDM fields than the ones the `secops_udm` pipeline uses. The
`secops_sysmon` pipeline maps those fields to where the
[WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
says they are, and leaves the rest to `secops_udm`
([#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109)).

The mappings follow that page, as last updated on 2026-12-21. They haven't been checked on real Sysmon events.

## When to add it

Add `secops_sysmon` when Sysmon for Windows recorded your process, file, registry, network and similar events. A rule
such as `category: process_creation` with `product: windows` doesn't say which program recorded the event, and other
programs' events have these fields elsewhere. So don't add it when another program recorded them. For Microsoft Defender
for Endpoint, add [`secops_defender`](edr-pipelines.md) instead, never both.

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

- **A field with events in its row changes only in rules about those events**, except `CurrentDirectory`, `User` and
  `QueryStatus`. A rule is about the events of its category. A `service: sysmon` rule without such a category is about
  the EventIDs its condition requires, and all of them must be in the row. The fields marked "all", and those three,
  change in every rule the pipeline changes, also where the page gives only the event in the row.
- **`ImageLoaded` needs a rule about one kind of load.** The page stores it in
  `principal.process.file.full_path` for a driver load and in `target.process.file.full_path` for an image load. So a
  Sysmon rule with a condition on it about anything else, such as `EventID: [6, 7]` or no EventID at all, is an error.
- **`ImageLoaded` outside a condition can miss driver loads.** In a Sysmon rule with the `process`
  [field mappings](field-mappings.md) that isn't limited to one of EventIDs 6 and 7, such as `EventID: [6, 7]`,
  `ImageLoaded` in the rule's `fields` (so also in the YARA-L `outcome:` line) and in the `group-by`, aliases and
  `field` of a correlation rule becomes `target.process.file.full_path`, which is wrong for a driver load.
- **Booleans on `Signed` and `Initiated` become text**, because labels and `additional.fields` hold text:
  `Signed: true` is `target.resource.attribute.labels["Signed"] = "true" nocase`.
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
- **A condition on `User` in a clipboard rule is an error** (`category: clipboard_capture`, or only EventID 24). For
  these events the page stores the user's domain, but not the name.
- **Only text is found in `additional.fields`** ([Map fields](map-fields.md#limits)). If the parser stored `Initiated`
  as a true or false value and not as text, a condition on it would find nothing.
- **Some converted rules can't be saved.** pySigma's `to_dict()` raises an error for a rule in which a section has a
  `User` split into two fields next to other fields, and for some lists with `|all` or `|neq` split that way. Save the
  rule before converting it.
