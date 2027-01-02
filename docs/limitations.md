# Google SecOps limitations

Most of these come from how Google SecOps stores and searches events, not from this backend, so a converted query
can't work around them.

- **A `registry_event` rule doesn't find a rename by its old name, unless it is a registry rename rule.** Google's
  [WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
  stores `TargetObject` in `target.registry.registry_key` for Sysmon EventIDs 12 and 13, but in
  `src.registry.registry_key` for EventID 14, a rename. A `registry_event` rule covers all three, and this backend
  writes one UDM field for each Sigma field. Unless it is a [registry rename](field-mappings.md#registry-renames) rule,
  it writes `target.registry.registry_key`, so a rule with `TargetObject: X` doesn't find a rename whose old name is X.
  It does find a rename whose new name is X, because Google stores `NewName` in `target.registry.registry_key`. To match
  old names, write a registry rename rule.
- **A PowerShell script rule can also find an ordinary process.** `ScriptBlockText` is
  [`target.process.command_line`](field-mappings.md#powershell-script-and-service-fields), which is also where a
  `process_creation` rule's `CommandLine` looks, and a `category: ps_script` rule has no event type filter. So it can
  also find a process whose command line has the text the rule looks for. To narrow the rule to script block events,
  require `EventID: 4104` in it. Google's
  [WINEVTLOG parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog) names only
  Windows PowerShell, so where PowerShell 7's events are stored isn't documented.
- **A broad rule can also find another product's events.** Only a rule that names a [product](products.md) is limited
  to that product's logs. A rule for an operating system or a category, such as `category: process_creation`,
  searches the events of every product, so one that tests only common values can match events it wasn't written for. To
  limit such rules to a log type, add a condition
  [in a pipeline of your own](custom-pipelines.md#add-a-condition-to-every-query).
- **An Okta rule that excludes IDs from `actor.alternateId` doesn't exclude all of them.** Google's
  [Okta parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/okta) stores names that
  aren't e-mail addresses in `principal.user.userid`, and the backend maps `actor.alternateId` to
  `principal.user.email_addresses`. So SigmaHQ's `okta_password_in_alternateid_field` rule doesn't exclude IDs that
  start with `0oa`, and can give extra results ([Okta](products.md#okta)).
- **Some Microsoft Entra ID audit rules convert to a search that finds nothing.** The search looks for the text that the
  rule gives. If Entra never writes that text as the activity's name, or the rule asks for two names in one event,
  nothing matches. SigmaHQ's `azure_guest_to_member` rule, for example, gives a changed property where most rules give
  the activity's name. Compare your rule with Microsoft's
  [list of audit activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
  ([Entra ID audit logs](products.md#entra-id-audit-logs)).
- **Most fields of Microsoft Entra ID sign-in rules can't be converted.** Google has two parsers for those logs, and
  they store many fields in different places or without a named key. A rule converts when it tests only the mapped
  fields, and most of SigmaHQ's sign-in log rules test others. See
  [Entra ID sign-in logs](products.md#entra-id-sign-in-logs).
- **Zeek rules search only Zeek's logs with the log type `BRO_JSON`**, not those with `BRO_TSV` or `CORELIGHT`. For
  about half of the mapped fields, Google's pages for the parsers of those two give another UDM field or none. Also,
  some `smb_files` events have no `target.file.full_path`, so a rule that looks for text in `path` doesn't find them.
  See [Zeek](products.md#zeek).
- **The PowerShell script and service fields haven't been checked on real events.** The mappings of `ScriptBlockText`,
  `ImagePath` and `ServiceName` follow Google's parser page.
- **A UDM search doesn't find a value that SecOps added by aliasing.** SecOps can show a value it added from its
  asset or user data (aliasing), such as `principal.hostname`, on an event that didn't contain it. A UDM
  search on that field matches only values stored in the event itself, so it doesn't find events whose value came only
  from aliasing. This affects the Sigma fields this backend maps to hostname fields, such as `ComputerName`,
  `Hostname`, `SourceHostname` and `WorkstationName`. This was seen on a SecOps tenant
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)); whether YARA-L rules behave the
  same way hasn't been checked. Google's
  [UDM search page](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search) describes searching
  directly on the paths of some enriched fields, such as geolocation, but doesn't cover aliased values.
- **A YARA-L rule can be at most 1,000,000 characters long.** A SecOps tenant rejected a longer rule with
  "compilation error parsing human rule: provided string is too long: 2908030, max rule characters: 1000000"
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). Google's
  [service limits page](https://docs.cloud.google.com/chronicle/docs/reference/service-limits) doesn't list this
  limit; for a retrohunt it says "The combined text size of all rules must not exceed 1 MB." Whether SecOps counts
  characters or UTF-8 bytes is unverified
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), check M7). The backend counts
  characters, so if SecOps counts bytes, a rule with non-ASCII text could pass the backend's check and be rejected by
  SecOps. The backend rejects a longer YARA-L rule with an error, so sigma-cli's `-s` option skips it. The longest
  rules come from long value lists and from [grouped fields](grouped-fields.md), which YARA-L writes as each of their
  members. The error suggests putting long value lists in a SecOps data table and looking them up with
  `in %table.column`, the syntax Google's
  [reference lists and data tables page](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax)
  documents (`$e.target.hostname in %data_table_name.column_name`). A long list of wildcard or `|contains` values
  needs the regular expression form on the same page, `in regex %table.column`. The backend doesn't write such a
  lookup itself. In a YARA-L rule, a lookup on `hash` counts once per member field, 13 in all, which is
  [over Google's limit of 10](data-tables.md#limits). UDM search has no known limit, so the default format has no
  check.
- **`CurrentDirectory` is converted only for Sysmon's events.** SecOps has no single field for a process's working
  directory, because Google's parsers store it in different places. The
  [WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
  stores it in `additional.fields.current_directory`, and the
  [Microsoft Defender for Endpoint page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint)
  stores one of its working directory fields in `additional.fields[ProcessCurrentWorkingDirectory]`. When Sysmon
  recorded the events, add the [`secops_sysmon` pipeline](sysmon.md); a `product: windows` rule with `service: sysmon`
  doesn't need it. Any other rule that tests the field, or a correlation rule that groups by it, is an error, so
  sigma-cli's `-s` option skips the rule
  ([#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109)). For another parser, write the UDM
  field it fills in the rule, or map `CurrentDirectory` to it in a
  [processing pipeline of your own](custom-pipelines.md) that runs before `secops_udm`. A rule's `fields` list keeps
  an unmapped name as written.
- **With the [`secops_defender` pipeline](edr-pipelines.md#refused-in-a-condition), many fields can't be used in a
  condition**, such as `User`, `Initiated`, `QueryName` and `ParentImage`. Microsoft Defender for Endpoint doesn't log
  them, or its events hold them in another form or in two fields. Rules in the categories `raw_access_thread`,
  `process_tampering` and `file_executable_detected` are [refused as a whole](edr-pipelines.md#refused-as-a-whole),
  because Defender has no such event. `Image` in a `process_creation` rule can be used in a condition, but it can't be
  compared with another field, and a correlation rule can't group by it or count its values, because it is
  [in either of two fields](edr-pipelines.md#stored-elsewhere). The same is true of `TargetObject` and `NewName` in
  [registry rules](edr-pipelines.md#registry-keys-and-values), whose path is split between two fields, and some values
  of `Details`, such as `Binary Data` or a part of a number, [can't be converted](edr-pipelines.md#registry-data). None
  of the pipeline's mappings has been checked on real events.
- **With the [`secops_crowdstrike` pipeline](edr-pipelines.md#fields-refused-for-falcon), some fields can't be used in a
  condition**, such as `ParentUser`, `EventID` and `GrantedAccess`, and rules in the categories `pipe_created`,
  `create_stream_hash`, `raw_access_thread`, `process_tampering` and `registry_rename` are
  [refused as a whole](edr-pipelines.md#categories-refused-for-falcon)
  ([#214](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/214)). `TargetFilename`, `QueryName` and
  some others are [in either of two fields](edr-pipelines.md#falcon-fields-stored-elsewhere), so they can't be compared
  with another field, and a correlation rule can't group by them or count their values. Registry paths and data have the
  same limits as with `secops_defender`. In file paths, [any drive letter](edr-pipelines.md#file-paths-with-falcon)
  finds every volume, and `|re` patterns with a drive or a network path are refused. In a `process_creation` rule,
  `User` can be the name of a user without a domain or a system account of Windows, and
  [any other value](edr-pipelines.md#users-with-falcon) is refused. Falcon logs some kinds of events only in certain
  cases (see [Limits with Falcon](edr-pipelines.md#limits-with-falcon)).
- **`Image` in a pipe rule needs the `secops_sysmon` pipeline to match Sysmon's events.** With `secops_udm` alone, a
  `category: pipe_created` rule has the `file` mappings, so its `Image` is `principal.process.file.full_path`. Google's
  [WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
  stores `Image` in `target.process.file.full_path` for the pipe events (EventIDs 17 and 18), and the
  [`secops_sysmon` pipeline](sysmon.md) maps it there.
- **`PipeName` is converted only for Sysmon's events.** SecOps has no single field for a pipe's name. The
  [WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
  and the [SentinelOne page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/sentinelone-cf)
  store it in `target.resource.name`, the
  [Microsoft Defender for Endpoint page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint)
  in `target.file.full_path`, and the
  [CrowdStrike page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cs-edr) in
  `additional.fields` (a label in parser versions released before 10 December 2026). When Sysmon recorded the events,
  add the [`secops_sysmon` pipeline](sysmon.md)
  ([#108](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/108)).
- **`Signed`, `SignatureStatus`, `CallTrace`, `FileVersion`, `StartModule`, `StartFunction` and `StartAddress` are
  converted only for Sysmon's events**, and `Signature`, which antivirus rules use for something else, too. When Sysmon
  recorded the events, add the [`secops_sysmon` pipeline](sysmon.md). A `product: windows` rule with `service: sysmon`
  doesn't need it. With `secops_udm` alone, `Description`, `Product` and `Company` are converted in process creation
  rules, and in `service: sysmon` rules about process creations or image loads (EventIDs 1 and 7), `Description` also in
  those about errors (EventID 255).
- **Many fields are converted only for Sysmon's events**, such as `RuleName`, `LogonId`, `SourceUser`, `TargetFilename`
  outside file rules and the WMI fields
  ([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)). In rules that may be about Sysmon's
  events, the error says where Google's parser for Sysmon stores the field and, when the Sysmon mappings apply
  already, which events to limit the rule to. See [Sysmon](sysmon.md). With `secops_udm` alone, `LogonId`,
  `LogonGuid` and `TerminalSessionId` are errors in rules that don't name Sysmon, apart from `LogonGuid` in rules with
  the `authentication` [field mappings](field-mappings.md), such as `service: security` with `EventID: 4624`.
- **`UtcTime`, and `date` and `time` in web server rules, can't be used in a condition**, because they are the event's
  time. Choose the time range where you run the search or the rule.
- **Some fields of [network connection rules](field-mappings.md#network-connections-and-dns-messages) are errors**
  ([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)):
  - `event.duration`: SecOps keeps a duration as seconds and nanoseconds, and the backend can't write a condition on
    that yet;
  - `network.type`: SecOps has no field for it that Google's parsers are known to fill;
  - `network.state` and `network.history`: Google's parsers for Zeek write the state in `metadata.description`, one of
    them as a sentence, and store the history in different places.
- **`GrantedAccess` can't be used in a condition.** Google's
  [WINDOWS_SYSMON parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon)
  doesn't store the number (see [Sysmon](sysmon.md#limits)). If another program recorded the events, write the UDM field
  its parser fills in the rule, or map `GrantedAccess` to it in a processing pipeline of your own.
- **The image load, thread, pipe and file description mappings haven't been checked on real events.** They follow
  Google's parser pages. A parser that the [field mappings page](field-mappings.md) doesn't name may store a field
  elsewhere.
- **A [firewall rule](field-mappings.md#firewall-rules) doesn't find every firewall event**
  ([#210](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/210)):
  - The query asks for `NETWORK_CONNECTION` and `NETWORK_FLOW` events. The parsers give some firewall events another
    type, for example `NETWORK_HTTP` or, for the connection events of
    [Cisco Firepower](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/cisco-firepower-firewall),
    `NETWORK_DNS`. To find those too, list the types in the rule's own [`event_types`](event-types.md), such as
    `event_types: [NETWORK_CONNECTION, NETWORK_FLOW, NETWORK_HTTP, NETWORK_DNS]`.
  - An `action` that isn't one of the [known words](field-mappings.md#action-and-blocked) is searched for in
    `security_result.action_details`, which not every firewall event has.
  - An `action` list with both known and other words can become two conditions. Such a rule can't always be saved with
    `to_dict()` after it was converted: pySigma then gives an error.
- **Some [flow logs](field-mappings.md#network-flow-logs) don't record whether traffic was allowed**, so a rule that
  also asks for an `action` or `blocked` value doesn't find them. For example, the field table on Google's
  [NETFLOW_OTEL parser page](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/netflow-otel) has no
  `security_result.action`.
- **Some logs have no received bytes or no packet counts**, so a rule that asks for a number above 0 doesn't find those
  events. **Some parsers count bytes from the destination's side**, so sent and received are the other way round. See
  [Network flow logs](field-mappings.md#network-flow-logs) and
  [Network connections and DNS messages](field-mappings.md#network-connections-and-dns-messages).
- **DNS, proxy and web server rules don't find every event of such products.** Some parsers give their events another
  type or store a field elsewhere, and some logs don't have the whole URL. See the
  [limits of these rules](web-and-dns-rules.md#limits).
- **A condition can't use a field that holds a time, bytes or a group of fields.** The backend rejects such a
  condition with `SigmaFeatureNotSupportedByBackendError`, so sigma-cli's `-s` option skips the rule
  ([#94](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/94)):
  - a group of fields, such as `principal` or `network.dns`, isn't a value;
  - the backend can't compare a time, such as `metadata.event_timestamp`. Google's
    [search best practices page](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search-best-practices)
    gives a timestamp compared with text as an invalid query;
  - a Sigma value doesn't say how its text stands for bytes, such as `metadata.id`. On a SecOps tenant, a rule
    comparing `metadata.id` with a quoted string or a regular expression didn't compile
    ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), checks F1 to F3). Google's
    [UDM search page](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search) shows
    `metadata.id = "..."` but doesn't say how to write the value, so the backend rejects it in both formats;
  - the backend can't write a condition on the other such types either: `google.protobuf.struct`,
    `google.type.latlng`, `google.type.interval`, `id`, `id.namespace` and `entity_risk`. One value of a
    `google.protobuf.struct` field can be used with its key (see [Map fields](map-fields.md)).

  This applies to every value, including `null` and `|exists`. A query expression from your own processing pipeline is
  still written; under `not`, only a [data table or reference list lookup](data-tables.md#lookups-under-not) is.
- **A negated list lookup on a field that can hold several values is written only in some YARA-L rules.** SecOps tests a
  lookup on [one value at a time](https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields). So on a field
  such as `target.ip`, `not` with a lookup is an error in a UDM search. In a YARA-L rule it becomes a join with the data
  table when every event the rule finds must pass it. Such a rule can't run in real time, and SecOps doesn't fetch every
  event sample of its detections (see
  [Data table and reference list lookups](data-tables.md#exclusions-on-a-field-that-can-hold-several-values)). On a
  grouped field with a member that can hold several values, it is an error in both formats.
- **A map field gives one text value for a key.** When an event has several values for the key, SecOps looks only at the
  first, and in some map fields it finds only text (see [Map fields](map-fields.md#limits)).
- **Only text fields that hold one value can be compared with each other.** The backend refuses
  [`|fieldref`](usage.md#comparing-two-fields) when either field:
  - doesn't hold text, such as a number, an enum, a boolean or a time;
  - is a [grouped field](grouped-fields.md), such as `hash` or `user`, which stands for several fields;
  - can hold several values in one event, such as `target.ip`;
  - is only a part of the URL in a proxy or web server rule, such as `cs-uri-query` or `cs-uri-stem`, because SecOps
    stores the [whole URL](web-and-dns-rules.md#conditions-on-the-url) in one field.

  It also refuses `|fieldref` together with `|contains`, `|startswith` or `|endswith`, or with `|windash` or
  `|base64offset`.
- **Two Sigma fields that map to one UDM field can't be compared.** In a `process_creation` rule, `ParentImage` and
  `ParentProcessImage` are both `principal.process.file.full_path`, so `ParentImage|fieldref: ParentProcessImage` would
  compare that field with itself and find every event where it is set. The backend refuses it. It also refuses a field
  compared with itself, such as `User|fieldref: User`, because it sees only the UDM names.
- **A match window is from 1 minute to 48 hours.** Google's
  [match section page](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax) gives these limits, so a
  [correlation rule](correlation-rules.md) with a shorter or longer `timespan` is refused.
- **A match variable's zero values are filtered out.** The same page says SecOps "implicitly filters out zero values
  for all placeholders that are used in the match section", so events without a value for a group-by field are not
  counted.
- **A condition compares whole numbers only.** A SecOps tenant compiled `> 500` and rejected `> 500.5`
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), checks T5 and C5).
- **An excluded IPv6 range reads two spellings of an address in a UDM search.** On a field that can hold several values,
  `not` with `|cidr` is [written as a regular expression](usage.md#fields-that-can-hold-several-values)
  ([#199](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/199)). It reads an IPv6
  address in full, such as `fe80:0:0:0:0:0:0:1`, and shortened, such as `fe80::1`. It doesn't read one with leading
  zeros (`fe80:0000:...`) or one that ends in an IPv4 address (`::ffff:192.0.2.1`), so an event with such an address in
  the range is still found.
- **Some negated comparisons can't be written on a field that can hold several values.** SecOps reads a numeric field
  that isn't set as 0, so `not` with `|lt: 5` means that every value is either at least 5 or 0. `all` applies to one
  comparison, not to a choice between two, so the backend refuses it on such a field, for example
  `network.dns.questions.type`, in both formats
  ([#75](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/75)). The same goes for any other
  comparison under `not` that also adds `field != 0` (see [Numeric and boolean fields](numeric-and-boolean-fields.md)
  and [Fields that can hold several values](usage.md#fields-that-can-hold-several-values)).
- **The same comparisons, without `not`, are tested on one list entry at a time in YARA-L.** `|lt: 5` on such a field is
  written `(field < 5 AND field != 0)`, and one value must meet both parts, so the backend can't write `any`, which
  applies to one comparison. Such a comparison can limit which values of the list the rest of the rule uses, including a
  correlation rule's groups and counted values
  ([#179](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/179)). A UDM search tests the two parts by
  themselves, so it also finds an event in which one entry has no value and another is 5 or more.
- **`or` and "N of" work between two events only.** On a SecOps tenant, a rule with two events compiled `or` and
  `and !` in `condition:`, and one with three events compiled neither `or` nor `2 of`
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), check C6). So the backend writes
  rules that a temporal correlation joins with `or` as one event, which has no such limit, and refuses the
  [conditions](correlation-rules.md#conditions) that need `or` or "N of" between events.
- **A missing event is looked for on one side of another event.** A YARA-L window can start or end at an event, so the
  backend converts a [rule that must not match](correlation-rules.md#rules-that-must-not-match) only in
  `temporal_ordered`, where the order of the rules says which side. When that is the time after
  the event, one event that matches both the rule that must match and the one that must not isn't reported.
