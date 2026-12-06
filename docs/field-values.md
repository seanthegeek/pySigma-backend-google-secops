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
