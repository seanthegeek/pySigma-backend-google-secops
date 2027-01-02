# Field values

How the backend converts the values of particular Sigma fields, one `##` section per field or kind of value. The
conditions on the URL fields of proxy and web server rules, and of rules for [Zeek's HTTP log](products.md#zeek), are on
[DNS, proxy and web server rules](web-and-dns-rules.md#conditions-on-the-url). Those on `TargetObject`, `NewName` and
`Details` in registry rules are searched for as they are written, except with an EDR pipeline, which
[rewrites them](edr-pipelines.md#registry-keys-and-values).

## Sysmon `EventType` values

Sysmon registry events have a field named `EventType` (`SetValue`, `CreateKey` and so on). For a rule with the
`registry` field mappings, its values are replaced with UDM event types, because the `registry` group maps the field
to `metadata.event_type`, which only holds UDM names. A `registry_set` rule with `EventType: SetValue` therefore gets
`metadata.event_type = "REGISTRY_MODIFICATION" AND metadata.event_type = "REGISTRY_MODIFICATION" AND ...`.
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

## Initiated

The `secops_udm` pipeline maps Sysmon's `Initiated` field to `network.direction`, an [enum field](enum-fields.md), and
turns its values into that field's names:

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `Initiated: true` or `Initiated: 'TRUE'` | `network.direction = "OUTBOUND"` |
| `Initiated: false` | `network.direction = "INBOUND"` |

Microsoft's [Sysmon page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) doesn't define `Initiated`.
Reading `false` as an incoming connection rests on a comment in
[a SigmaHQ rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_remote_access_tools_anydesk_incoming_connection.yml):
"If the network connection is initiated remotely (incoming), the field is set to false." Treat this meaning as
unverified.

- `true` and `false` can be written with or without quotes, in any case
  ([#89](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/89)). With the `cased` modifier or as a
  `|re` pattern, the quoted text `true` or `false` must be in lower case. With `|windash`, `true` and `false` aren't
  turned into names, so `Initiated|windash: 'true'` is an error (`Initiated|windash: Outbound` converts).
- `Inbound`, `Outbound` and `Broadcast` are accepted too.
- A rule that writes `network.direction` directly gets the same values. A boolean on any other enum field is an error.
- Any other value is treated as on any [enum field](enum-fields.md).

**For Sysmon logs, add the [`secops_sysmon` pipeline](sysmon.md)**, which maps `Initiated` to
`additional.fields["Initiated"]` as text. `secops_udm` does the same by itself for a rule with `product: windows` and
`service: sysmon`. Without it, the result may not match what the rule means. Google's
[WINDOWS_SYSMON parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) page
says it stores `Initiated` in `additional.fields[Initiated]`, and sets `network.direction` to `OUTBOUND` for every
event 3 (network connection). By that page, `Initiated: false` finds nothing on Sysmon logs, and `Initiated: true` also
finds incoming connections ([#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109)). This
comes from the page and hasn't been checked on a tenant.

## QueryStatus

The `secops_udm` pipeline maps Sysmon's `QueryStatus` field to `network.dns.response_code`, for the log sources that get
the `network` field mappings (see [Field mappings](field-mappings.md)). Google's
[WINDOWS_SYSMON parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) page says
that Sysmon's status is stored elsewhere, inside a sentence in `security_result.summary`. So for Sysmon logs, write the
sentence in the rule: `security_result.summary: 'QueryStatus: 0'`. With the
[`secops_sysmon` pipeline](sysmon.md#what-changes), and in a rule with `product: windows` and `service: sysmon`, a
condition on `QueryStatus` is an error that says so.

## IntegrityLevel

UDM stores a process's integrity level as a number, the RID (the last part of the level's SID), in
`target.process.integrity_level_rid`, a `uint64` field. Sigma rules write a name or a SID instead. The pipeline turns
the names and SIDs below into that number on any field whose name ends in `integrity_level_rid`: `IntegrityLevel`, or
the UDM field written directly (`principal.process.integrity_level_rid`, for example). The number is then written as
on any other numeric field ([Numeric and boolean fields](numeric-and-boolean-fields.md)). So `IntegrityLevel: High`
gives `target.process.integrity_level_rid = 12288`.

With the [`secops_defender`](edr-pipelines.md#stored-elsewhere) and
[`secops_crowdstrike`](edr-pipelines.md#falcon-fields-stored-elsewhere) pipelines, the field holds the name, and the
value stays as the rule writes it.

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
- Names, SIDs, numbers and strings of plain digits that stand for the same number are written once, in the order
  they first appear, also with `|all`: `[High, S-1-16-12288, 12288, '12288']` becomes a single `= 12288`. A digit
  string is compared by its whole-number value, and one too large for the field still reaches the numeric field's
  own error. `''` and `*` alone (cased or not), `null`, `|exists` and comparisons (`IntegrityLevel|gte: 12288`
  gives `>= 12288`) are written as on any numeric field and are never merged. `*` alone means that
  [the field is set](usage.md#testing-whether-a-field-is-set).
- Negation works. A name and its SID give one number, so `not High` is `!= 12288`.
- These are errors: any other name (`AppContainer`, `Medium Plus`), any other SID, a wildcard (also from `|contains`,
  `|startswith` and `|endswith`) except `*` alone, the `cased` modifier on any text but `''` and `*` alone, a
  placeholder, a quoted number with a leading zero or a sign, and non-ASCII text. The message lists what is accepted.
  Other value kinds (`|re`, `|cidr`, booleans, field references) get the numeric field's own error. A value written
  without quotes is read by YAML first: `-5` gets the numeric field's own error, `+5` is `= 5`, `017` is `= 15` and
  `0x3000` is `= 12288`.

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
- Whether `integrity_level_rid = 0` finds events that have no level.

## AccessMask

A Windows object access event records the rights that were asked for or used as one number, the access mask. UDM
stores it in `principal.process.access_mask`, a `uint64` field, and the pipeline maps `AccessMask` to it. Google's
[WINEVTLOG parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog) page does that for
events 4656, 4659, 4662, 4663, 5140 and 5145. Microsoft's
[event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
page gives the mask as a "hexadecimal mask", and its
[event 4674](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4674)
page says the value of "Desired Access" "is in decimal format". So a rule may write either. On any field whose name ends
in `access_mask` (`AccessMask`, or the UDM field written directly), the pipeline turns text made of `0x` or `0X` and
hexadecimal digits into its number:

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `AccessMask: '0x10000'` | `principal.process.access_mask = 65536` |
| `AccessMask: 65536` | `principal.process.access_mask = 65536` |
| `AccessMask: ['0x2', 2, '0x6']` | `(principal.process.access_mask = 2 OR principal.process.access_mask = 6)` |
| `AccessMask\|neq: '0x10000'` | `principal.process.access_mask != 65536` |

- **The whole mask is compared, not a single right in it.** `AccessMask: '0x2'` doesn't match an event whose mask is
  `0x6`, so a rule lists every mask it wants.
- **Some events aren't found.** Google's page stores the mask of events 4661, 4674 and 4691 in `additional.fields`, so a
  condition on this field may not find them. Some 4674 events keep the mask as text elsewhere, which this field doesn't
  find.
- A number or a string of digits is written as on any [numeric field](numeric-and-boolean-fields.md), and so are `null`,
  `|exists` and comparisons (`AccessMask|gte: 16`, with the number unquoted). `0` and `'0x0'` also match events that
  have no mask. `*` alone means that [the field is set](usage.md#testing-whether-a-field-is-set).
- Values that stand for the same number are written once: `['0x6', 6, '6']` becomes a single `= 6`.
- These are errors: a wildcard (also from `|contains`, `|startswith` and `|endswith`) except `*` alone, the `cased`
  modifier on any text but `''` and `*` alone, a placeholder, any other text (such as `0x`, `x10` or `-0x10`), and a
  number above 18446744073709551615, the largest the field can hold. Other value kinds (`|re`, `|cidr`, booleans, field
  references) get the numeric field's own error.
- YAML reads an unquoted `0x10000` as the number 65536, which gives the same query. Above 9007199254740992 (2^53),
  quote the value: pySigma can't hold every such number exactly.

## record_type and dns.answers.type

Sigma's DNS rules name the record type a query asks for (`record_type: TXT`), and UDM stores its number (16) in
`network.dns.questions.type`, a `uint32` field. For the log sources that get the `network` field mappings (see
[Field mappings](field-mappings.md)), the pipeline maps `record_type` to that field, and `answers` and `answer` to
`network.dns.answers.data`. In a [`category: network`](field-mappings.md#network-connections-and-dns-messages) rule with
`service: dns`, `dns.question.type` is the same field, and `dns.answers.type`, the type of an answer, is
`network.dns.answers.type`. On both UDM fields, also when a rule writes their names directly, the pipeline turns a
record type name into its number:

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `record_type: TXT` | `network.dns.questions.type = 16` |
| `record_type: [txt, AAAA]` | `(network.dns.questions.type = 16 OR network.dns.questions.type = 28)` |
| `record_type: 'NULL'` | `network.dns.questions.type = 10` |
| `record_type: NULL` | `all network.dns.questions.type = 0` |
| `record_type: 255` | `network.dns.questions.type = 255` |
| `network.dns.answers.type: AAAA` | `network.dns.answers.type = 28` |

**Quote `'NULL'`.** Without quotes, YAML reads `NULL` as "no value", so the rule asks for events whose record type
isn't set, which is written `all network.dns.questions.type = 0`.

An event can have several DNS questions and answers, so under `not`, conditions on these fields have `all` in front of
the field name, and in YARA-L the others have `any`, except a comparison that adds `field != 0` (see
[Fields that can hold several values](usage.md#fields-that-can-hold-several-values)).

The names and numbers are those of IANA's
[Resource Record (RR) TYPEs](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml) registry, as last
updated on 2026-12-07. Its temporary registrations are left out, because their numbers can be given to another type when
they expire. Google's
[Windows DNS parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-dns) page sets a
question's type from the record type name with the same numbers. Whether parsers for other DNS logs do the same is
unverified ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)).

- Case doesn't matter, as everywhere in Sigma.
- A number, quoted or not, is written as on any [numeric field](numeric-and-boolean-fields.md).
- Names, numbers and strings of plain digits that stand for the same number are written once: `[TXT, 16]` becomes a
  single `= 16`.
- These are errors: an unknown name, `ANY` and `ALL` (write 255), a wildcard (also from `|contains`, `|startswith` and
  `|endswith`) except `*` alone ([the field is set](usage.md#testing-whether-a-field-is-set)), the `cased` modifier on
  any text but `''` and `*` alone, a placeholder, a quoted number with a leading zero or a sign, and non-ASCII text. A
  number written without quotes is read by YAML first: `020` is `= 16`, `+16` is `= 16`, and `-16` gets the numeric
  field's own error.
- The other record type fields, `network.dns.authority.type` and `network.dns.additional.type`, take numbers only.

## DNS classes and response codes

UDM also stores the class of a DNS question or answer and the response code as numbers
([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)). The pipeline turns the names in
IANA's [DNS registry](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml), as last updated on
2026-12-07, into their numbers:

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `dns.question.class: IN` | `network.dns.questions.class = 1` |
| `dns.response.code: NXDOMAIN` | `network.dns.response_code = 3` |
| `dns.response.code: [SERVFAIL, 5]` | `(network.dns.response_code = 2 OR network.dns.response_code = 5)` |

- The classes are `IN`, `CH`, `HS`, `NONE` and `ANY`, on `network.dns.questions.class` and `network.dns.answers.class`.
  The response codes are all assigned ones, on `network.dns.response_code`. Both also work when a rule writes the UDM
  field directly.
- **`NOERROR` also matches events that have no response code.** It is written `= 0`, and an unset numeric field reads as
  0 ([the caveat on the numeric page](numeric-and-boolean-fields.md)). `not NOERROR` (`!= 0`) leaves those events out.
- `BADVERS` and `BADSIG` are both 16 in the registry.
- Case, numbers, lists and errors are as for [`record_type`](#record_type-and-dnsanswerstype).

## dns.header.flags

In a [`category: network`](field-mappings.md#network-connections-and-dns-messages) rule with `service: dns`, a condition
on the flags of a DNS message becomes conditions on true/false fields, one for each flag
([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)):

| Flag | UDM field |
| --- | --- |
| `AA` | `network.dns.authoritative` |
| `TC` | `network.dns.truncated` |
| `RD` | `network.dns.recursion_desired` |
| `RA` | `network.dns.recursion_available` |

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `dns.header.flags: AA` | `network.dns.authoritative = true` |
| `dns.header.flags: [AA, TC]` | `(network.dns.authoritative = true OR network.dns.truncated = true)` |
| `dns.header.flags\|all: [RD, RA]` | `network.dns.recursion_desired = true AND network.dns.recursion_available = true` |
| `dns.header.flags\|neq: [AA, TC]` | `network.dns.authoritative = false AND network.dns.truncated = false` |

- Case doesn't matter. Any other flag or kind of value is an error, such as `AD`, a wildcard, `|re`, `null` or a number.
- **`not` and `|neq` also match events from logs that don't record the flag**, because an unset true/false field reads
  as `false`.
- **In a rule's `fields`, in a correlation rule's `group-by`, and in any other rule**, write the UDM fields instead. No
  one UDM field has all the flags.
- A rule with several flags can't always be saved with `to_dict()` after it was converted: pySigma then gives an error.

## network.protocol

In a [`category: network`](field-mappings.md#network-connections-and-dns-messages) rule with `service: connection`,
`network.protocol` is `network.application_protocol`, an [enum field](enum-fields.md). `krb`, `krb_tcp` and `kerberos`
become its name `KRB5`, and `dce_rpc` its name `DCERPC`, in any case. All but `kerberos` are names that Zeek's
connection log uses. Any other value is treated as on any enum field.

## Hashes

Sigma rules write Sysmon's `Hashes` values as `ALGO=value` (`MD5=09D2...`, `IMPHASH=AAAA`), and some as `ALGO|value`.
UDM keeps each digest alone in a field for its algorithm, so the pipeline removes the prefix from the values of every
field mapped to the grouped field `hash` (`Hashes`, `md5`, `sha1`, `sha256`, and `hash` or
`grouped.hash` written directly) ([#110](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/110)):

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `Hashes: 'MD5=0123abcd'` | `hash = "0123abcd" nocase` |
| `Hashes\|contains: 'SHA256=0123abcd'` | `hash = /0123abcd/ nocase` |
| `Hashes: 'MD5\|0123abcd'` | `hash = "0123abcd" nocase` |
| `Hashes: 'IMPHASH=0123abcd'` | `target.process.file.file_metadata.pe.import_hash = "0123abcd" nocase` |
| `Hashes: ['MD5=aa', 'IMPHASH=bb']` | `(hash = "aa" nocase OR target.process.file.file_metadata.pe.import_hash = "bb" nocase)` |

- `MD5=`, `SHA1=`, `SHA256=` and `IMPHASH=` are removed, and the wildcards that `|contains`,
  `|startswith` and `|endswith` add are kept. Any other `ALGO=` prefix, such as `FOO=`, is an error that names
  the algorithm. So is a value with nothing after its prefix.
- An algorithm name is read in any case, and `-` and `_` after its first character are ignored, with `=` or `|`:
  `SHA-256`, `sha_256` and `SHA256` are the same name
  ([#176](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/176)). Before `=`, a name is an ASCII
  letter or digit followed by ASCII letters, digits, `-` and `_`, so `SHA 256=abc` is searched for as it is written.
- `ALGO|value` keeps the part after the last `|`, whatever the text before it, unless that text is `SHA512`.
- `hash` covers only MD5, SHA1 and SHA256 fields, so a search for SHA-512 there is an error
  ([#158](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/158)): a `SHA512=` or `SHA512|`
  prefix, and a value of 128 hexadecimal digits, the length of a SHA-512 digest, with or without `*`
  before and after them, also after another prefix such as `MD5=` is removed. An import hash (`IMPHASH=`, below)
  goes to its own field and isn't checked for its length. See [SHA-512](#sha-512).
- An `IMPHASH` value goes to `target.process.file.file_metadata.pe.import_hash`, as do the values of the Sigma
  fields `imphash` and `Imphash` (the field mappings send them there), because Google's
  [WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
  says "IMPHASH extracted field is mapped to the target.process.file.file_metadata.pe.import_hash UDM field", and the
  grouped field `hash` has no import hash member. That isn't checked on a tenant yet
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). A list that mixes import hashes
  with other hashes becomes two conditions joined with `OR` (with `|all`, joined with `AND`; negated, the other way
  round). On `imphash` and `Imphash` the prefixes are removed as on `Hashes`: `IMPHASH=`, and with `|` the text before
  the last `|`, which is removed without an error unless it names MD5, SHA1, SHA256 or SHA512. A prefix that names
  one of those four, with `=` or `|`, is an error, because the field holds only import hashes, and so is any other
  `ALGO=` prefix, as on `Hashes`.
- With the [`secops_crowdstrike`](edr-pipelines.md#falcon-fields-stored-elsewhere) pipeline, an import hash goes to
  `target.process.file.pe_file.imphash` instead, and in a `driver_load` rule to that field and
  `target.file.pe_file.imphash`, joined with `OR` (negated, with `AND`). Everything else is the same.
- A regular expression (`|re`), a number, `null` and `|exists` are left as they are, and so are the values of
  `|windash` and `|base64offset`, which keep their prefix: `Hashes|windash: 'MD5=-abc'` is compared with
  `"MD5=-abc"`, and `|base64offset` encodes the prefix with the rest. None of these is checked for SHA-512.

Where the backend [writes the members of `hash`](grouped-fields.md), in YARA-L and in a search that excludes a hash, the
prefix also chooses the members the value is compared with: `MD5=` the four `md5` fields,
`SHA1=` the four `sha1` fields and `SHA256=` the five `sha256` fields. A value without a prefix of only hexadecimal
digits and no wildcards is told by its length: 32 for MD5, 40 for SHA1 and 64 for SHA256. Any other value is compared
with all 13 members.

### SHA-512

The Sigma field `sha512` isn't mapped to a UDM field, so a rule that matches on it is an error. UDM has `sha512`
fields, but of Google's 843 default parser pages (read 2026-12-24), only the
[OCSF parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/ocsf) names one,
`principal.process.file.sha512`. If the parser of your log source fills a `sha512` field, there are two ways to
search it:

- Write the UDM field in the rule, such as `principal.process.file.sha512`.
- Keep `sha512` in the rule, and map it with a [processing pipeline of your own](custom-pipelines.md) that runs before
  `secops_udm`. Its `priority` must be lower than 20, the priority of `secops_udm`. Save this as `sha512.yml`:

```yaml
name: Map sha512 to the UDM field the parser fills
priority: 5
transformations:
  - id: sha512_to_udm_field
    type: field_name_mapping
    mapping:
      sha512: principal.process.file.sha512
```

Then convert with both pipelines:

```bash
sigma convert -t secops -p sha512.yml -p secops_udm rule.yml
```
