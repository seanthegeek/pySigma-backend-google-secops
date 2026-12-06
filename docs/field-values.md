# Field values

How the backend converts the values of particular Sigma fields, one `##` section per field.

## Sysmon `EventType` values

Sysmon registry events have a field named `EventType` (`SetValue`, `CreateKey` and so on). For a rule with the
`registry` field mappings, its values are replaced with UDM event types, because the `registry` group maps the field
to `metadata.event_type`, which only holds UDM names. A `registry_set` rule with `EventType: SetValue` therefore gets
`(metadata.event_type = "REGISTRY_MODIFICATION") AND (metadata.event_type = "REGISTRY_MODIFICATION" AND ...)`.
How a rule gets the `registry` field mappings is on [Field mappings](field-mappings.md).

- `CreateKey` and `CreateValue` become `REGISTRY_CREATION`.
- `DeleteKey` and `DeleteValue` become `REGISTRY_DELETION`.
- `SetValue` and `RenameKey` become `REGISTRY_MODIFICATION`.
- A list of values becomes each type once, also with `|all`: `EventType|all: [SetValue, RenameKey]` becomes one
  `REGISTRY_MODIFICATION` condition. For example, `[CreateKey, CreateValue, DeleteKey]` tests for `REGISTRY_CREATION` or
  `REGISTRY_DELETION`.
- Case doesn't matter, as everywhere in Sigma, but only ASCII letters count.
- Any other value (another name, a wildcard, a regular expression, the `cased` modifier, a number, an empty list, or a
  spelling with non-ASCII letters) is an error.
- A negated `EventType` (`|neq`, `not`, or a section that a `not` in the condition excludes) is an error, because
  several words give one type: excluding `REGISTRY_MODIFICATION` would also exclude `RenameKey` events when the rule
  meant only `SetValue`. A double negation (`not (not selection)`) is rejected too.
- A match is also wider than the Sysmon word: `EventType: SetValue` matches `RenameKey` events too, and
  `CreateKey` matches `CreateValue` events.
- The converted value is joined to the log source's filter with AND, as the rule says. A `registry_add` rule that
  tests `EventType: SetValue` (which is a different event) gets `REGISTRY_CREATION` and `REGISTRY_MODIFICATION`
  together and can't match.

The source of the first four words is Google's
[WINDOWS_SYSMON parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) page,
EventID 12 in "Field mapping reference: Event Identifier to Event Type". `SetValue` and `RenameKey` have no source:
Microsoft's [Sysmon page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) doesn't give the words, and
Google's page maps Sysmon EventIDs 13 and 14 (value set, key and value rename) to `REGISTRY_MODIFICATION`. Treat these
two as unverified until a SecOps tenant confirms them ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)).

## IntegrityLevel

UDM stores a process's integrity level as a number, the RID (the last part of the level's SID), in
`target.process.integrity_level_rid`, a `uint64` field. Sigma rules write a name or a SID instead. The pipeline turns
the names and SIDs below into that number on any field whose name ends in `integrity_level_rid`: `IntegrityLevel`, or
the UDM field written directly (`principal.process.integrity_level_rid`, for example). The number is then written as
on any other numeric field ([Numeric and boolean fields](numeric-and-boolean-fields.md)). So `IntegrityLevel: High`
gives `target.process.integrity_level_rid = 12288`.

Google's [WINDOWS_SYSMON parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
page sets the field from the Sysmon `IntegrityLevel` value: "if the IntegrityLevel log field value matches the regular
expression pattern (?i)(Untrusted) then, the target.process.integrity_level_rid UDM field is set to 0", and likewise for
the other five names:

| Name | Number |
| --- | --- |
| `Untrusted` | 0 |
| `Low` | 4096 |
| `Medium` | 8192 |
| `High` | 12288 |
| `System` | 16384 |
| `Protected` | 20480 |

A SID is the level's number after `S-1-16-`. Microsoft's
[event 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
page lists these as the values of "Mandatory Label", and the
[Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids) page gives their RIDs:

| SID | Number |
| --- | --- |
| `S-1-16-0` | 0 |
| `S-1-16-4096` | 4096 |
| `S-1-16-8192` | 8192 |
| `S-1-16-8448` | 8448 |
| `S-1-16-12288` | 12288 |
| `S-1-16-16384` | 16384 |
| `S-1-16-20480` | 20480 |

`S-1-16-8448` is Microsoft's `SECURITY_MANDATORY_MEDIUM_PLUS_RID` ("Medium high integrity."). Google's page has no row
for it, so UDM may never hold 8448, and a rule that asks for it may match nothing.

- Case doesn't matter, as everywhere in Sigma, but only ASCII letters count.
- Values in one list that stand for the same number become one condition, in the order they first appear, also with
  `|all`. A name, a SID, a number and a string of plain digits all count: `[High, S-1-16-12288, 12288, '12288']`
  becomes a single `= 12288`. A digit string is compared by its whole-number value, and one too large for the field
  is not merged and gets the numeric field's own error.
- A number, a string of plain digits (`'12288'`), `''` (cased or not), `null` and `|exists` go on to the numeric
  writer unchanged, and so do comparisons (`IntegrityLevel|gte: 12288` gives `>= 12288`). Only the values above, which
  stand for a number, are merged; these others are not.
- Negation works. A name and its SID give one number, so `not High` is `!= 12288`.
- These are errors: any other name (`AppContainer`, `Medium Plus`), any other SID, a wildcard (also from `|contains`,
  `|startswith` and `|endswith`), the `cased` modifier on any text but `''`, a placeholder, a number with a leading
  zero or a sign, and non-ASCII text. The message lists what is accepted. Other value kinds (`|re`, `|cidr`,
  booleans, field references) get the numeric field's own error.

**`Untrusted` also matches events that have no integrity level.** It is written `= 0`, and an unset numeric field
reads as 0 ([the caveat on the numeric page](numeric-and-boolean-fields.md)). Those events include `PROCESS_LAUNCH`
events from sources that never set the field, and processes whose level has no row in Google's table. Google's own
sample Sysmon log shows `"IntegrityLevel": "AppContainer"`, which none of the six patterns matches. `not Untrusted`
(`!= 0`) leaves those events out, and so do `|lt` and `|lte` comparisons, which add `!= 0` when their range includes 0
([the comparison caveat on the numeric page](numeric-and-boolean-fields.md)). Microsoft's
[Mandatory Integrity Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)
page says "Windows defines four integrity levels: low, medium, high, and system", so Untrusted isn't one of those four,
and "Standard users receive medium, elevated users receive high."

**SIDs come from Security event 4688, but the field is filled from Sysmon.** The SID form is how event 4688's
Mandatory Label field writes the level. Google's
[WINEVTLOG parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog) page maps
`MandatoryLabel` for event 4688 to `target.labels` and `additional.fields`, not to `integrity_level_rid`. So a
converted condition matches the events Google's Sysmon parser fills, and event 4688 events are not expected to match.

Unverified, until a SecOps tenant confirms them
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)):

- Which words Sysmon writes in `IntegrityLevel`. Microsoft's
  [Sysmon page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) doesn't list them, so the six names
  come from Google's patterns alone.
- Whether Google's patterns match the whole value or part of it: `(?i)(Medium)` has no anchors, so `Medium Plus` may
  be stored as 8192.
- What the field holds for `AppContainer`.
- Whether event 4688 events ever fill `integrity_level_rid`.
- Whether `integrity_level_rid = 0` finds events that have no level. Only `target.port` was checked on a tenant.
