# Changelog

All notable changes to this project are documented in this file.

## 2.0.0 (unreleased)

First release of the maintained fork, published as `pysigma-backend-google-secops`. Earlier versions were published
by AttackIQ as `pysigma-backend-secops`.

### Changed

- A backend option the backend doesn't know, or a value `prepend_metadata` can't be, is an error. 1.0.0 accepted
  every option, so a misspelled `-O` option went unnoticed. A pipeline of your own that read such an option as
  `pipeline.vars.backend_<name>` needs its value under `vars:` in the pipeline file instead
  ([#117](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/117)).
- The event types the pipeline stores on a converted rule (`rule.custom_attributes["event_types"]`) are a sorted
  list, and the attribute is missing when there are none, or when the query also has a condition on a product's own
  name for the event, as in `pipe_created` rules with `secops_defender`. 1.0.0 stored a Python `set`, also an empty
  one, so Python code that expects a set needs updating. `to_dict()` saves a list or nothing, and a rule saved after a
  conversion to the default format isn't refused for its saved `event_types` when it is converted again
  ([#189](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/189)).
- The README is an overview. Installation, usage, event types, field mappings, field values, enum fields, numeric
  and boolean fields, and limitations are pages under `docs/`.
- The package is published as `pysigma-backend-google-secops`. The Python modules (`sigma.backends.secops`,
  `sigma.pipelines.secops`) and the sigma-cli names (`-t secops`, `-p secops_udm`) are unchanged. Both packages
  install the same files, so uninstall `pysigma-backend-secops` before installing this one.
- Requires Python 3.11 to 3.15 ([#8](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/8)).
  Python 3.10 is no longer supported.
- Requires pySigma 2.4.1 or newer (below 3.0), the first pySigma release that declares Python 3.15
  ([#151](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/151)). pySigma 1.x is no longer
  supported. Version 1.0.0 capped pySigma below 2.0, so pip installed the much older 0.1.4 alongside current
  sigma-cli, which failed with `ImportError: cannot import name 'DetectionItemTransformation'`
  ([AttackIQ#8](https://github.com/AttackIQ/pySigma-backend-secops/issues/8)).
- pySigma 2.x checks rule regular expressions with Google's RE2 engine by default, which rejects some Python regex
  features such as lookarounds and backreferences. Rules using them converted with 1.0.0 (on pySigma 1.x) and now
  fail to convert.
- YARA-L `meta:` has a new layout ([#22](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/22),
  [#101](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/101),
  [#141](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/141)).
  1.0.0 wrote `id`, `title`, `description`, `author`, `reference`, `date`, `tags`, `severity` and `falsepositives`,
  with `"None"` or `""` for fields the rule doesn't set, and `falsepositives = "Unknown"` when a rule listed none.
  Now:
  - the keys, in this order, are `rule_name`, `id`, `related`, `name`, `taxonomy`, `status`, `description`,
    `license`, `author`, `reference`, `date`, `modified`, `tags`, `severity`, `tactic`, `technique`, `fields`,
    `false_positives` and `scope`: every field of a Sigma rule that is metadata, with `tactic` and
    `technique` read from the tags. The keys follow the order of the Sigma specification's sections, except that
    `tags`, `severity`, `tactic` and `technique` stay together. `title` is now `rule_name`, `falsepositives`
    is now `false_positives`, and `rule_name` is written first, before `id`. A key never appears twice;
  - a key is left out when the rule doesn't set it (AttackIQ#6, by @Anwesh-Mahapatra);
  - `status` is in lower case, as Sigma writes it (`test`);
  - `related` lists each related rule as `<id> (<type>)`, joined with a comma and a space;
  - `taxonomy` is left out when it is `sigma`, because pySigma gives every rule that value unless the rule names
    another;
  - `modified` is written like `date`, as `YYYY-MM-DD`; a YAML timestamp with a time is written with its time
    (`2024-01-02 10:11:12`, or `2024-01-02 10:11:12+00:00` with a time zone);
  - `fields` and `scope` list their values joined with a comma and a space. `fields` holds the names after the
    pipeline's field mapping, each with `$event1.` in front (`CommandLine` is
    `$event1.target.process.command_line`); a name with no mapping is kept as written, with the prefix. A `fields`
    or `scope` value that isn't a list of strings is rejected, `fields` before the pipeline runs, because pySigma's
    field mapping would otherwise split a string into one name per character;
  - `logsource` and `detection` aren't metadata and aren't written;
  - `severity` is capitalized: `High` instead of `high`;
  - `tactic` lists the MITRE ATT&CK tactic IDs of the rule's `attack.` tags, in tag order and without repeats
    (`attack.execution` gives `TA0002`, so `attack.persistence` and `attack.execution` give `TA0003, TA0002`);
  - `technique` lists the technique and sub-technique IDs of the `attack.` tags in upper case (`attack.t1059.001`
    gives `T1059.001`);
  - `tags` still lists every tag as written. Other ATT&CK IDs (groups, software, data sources, mitigations,
    assets), unknown `attack.` names and tags from other namespaces appear only there;
  - each key writes only the types it can hold, and any other value raises `SigmaTransformationError` naming the
    field. A falsy value of the wrong type (`0`, `False`, `{}`) raises too, rather than leaving the line out; an empty
    list is valid and leaves the line out. The rule's `id` accepts a UUID or text; `description`, `author`, `name`,
    `taxonomy` and `license` text; `status` and `level` a Sigma value or text; `date` and `modified` a date or text;
    `references` and `falsepositives` lists of text or numbers (not `true` or `false`); `tags` a list of text or of
    tags whose namespace and name are text; `related` items with a UUID id and a related type; and `fields` and
    `scope` lists of text.

  The tactic names are the 12 in the Sigma tags appendix, plus `reconnaissance` (TA0043), `resource-development`
  (TA0042), `stealth` (TA0005, MITRE's current name for what the appendix calls `defense-evasion`) and
  `defense-impairment` (TA0112), which SigmaHQ's rules use. A tag's name is lower-cased, and `_` is read as `-`,
  before it is looked up; the `attack` namespace may be in any case.
- Each YARA-L rule starts at `rule` and ends at its closing `}`, with no blank line before it and no newline or
  spaces after it ([#19](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/19)).
- Removed the unused `importlib-resources` dependency.
- The UDM field schema (`udm_field_schema.json`) is regenerated from Google's
  [UDM field list](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) as of 2026-12-01. 1.0.0
  shipped the schema generated in October 2024. Every field name and value 1.0.0 accepted is still accepted. Newly
  accepted:
  - two `metadata.event_type` names, `ENTITY_RISK_CHANGE` and `TRIAGE_AGENT_UPDATE_INVESTIGATION`, for a rule's own
    `event_types` value ([#50](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/50));
  - fields Google added since 2024, for example `network.connection_state`, `network.is_proxy`,
    `security_result.variables`, `principal.process.working_directory`, `principal.file.sha512`,
    `metadata.base_labels.log_types` and the new `extensions` such as `extensions.windows_event_log`;
  - 24 more enumerated types (63 in all) and new values in existing ones, such as the `file.file_type` values
    `FILE_TYPE_BAT` and `FILE_TYPE_HTA`.

  Google's page now spells three values in two types differently: `asset.deployment_status` lists `DECOMISSIONED`
  and `PENDING_DECOMISSION`, and `noun.platform` lists `GCP` where the 2024 page had `Google Cloud`. The schema
  accepts both spellings, because which one SecOps stores hasn't been checked
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). The schema's `hash` grouped field
  also lists `target.process.file.sha256`, as Google's search syntax reference does. The validator checks only
  grouped-field names, so this changes no output.

  Which fields get `nocase` is decided from each field's type in this schema, as the "Fixed" entry on enum fields
  below describes ([#33](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/33)).
- Development: the `beautifulsoup4` dev dependency is removed, since the schema generator no longer uses it. With it
  goes the `soupsieve` dependency that needed Python 3.11.5, so a development environment works on any Python 3.11.
- Documentation: the installation instructions are on a page of their own (`docs/installation.md`), which the README
  links to. They install sigma-cli and this package together in a new virtual environment, which works whatever
  sigma-cli and other pySigma packages are already installed elsewhere. The page also covers installing into an
  existing environment, including how to undo it
  ([#11](https://github.com/seanthegeek/pySigma-backend-google-secops/pull/11)).
- `is_valid_udm_field_value` and `check_value_type` in `sigma.pipelines.secops.validators`, which 1.0.0 had and
  nothing in the package called, are not part of the package. `is_valid_udm_field` remains.

### Fixed

- A condition on a field that holds a time, bytes or a group of fields, such as `metadata.event_timestamp`,
  `metadata.id` or `principal`, raises `SigmaFeatureNotSupportedByBackendError`
  ([#94](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/94)). So do the fields of the types
  `google.protobuf.struct`, `google.type.latlng`, `google.type.interval`, `id`, `id.namespace` and `entity_risk`.
  1.0.0 converted conditions on the fields of these types that it knew, writing the value as text, a number or a
  regular expression. A SecOps tenant rejected a rule that compared `metadata.id` with a quoted string or a regular
  expression ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). A query expression from
  your own processing pipeline is still written.
- `convert_rule()` uses the output format of each call
  ([#5](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/5)). In 1.0.0 a backend object kept the
  pipeline of its first conversion, so `yara_l` after `default` returned a bare query with no `rule` around it, and
  `default` after `yara_l` returned a YARA-L rule. A correlation rule can also be converted after a `default`
  conversion on the same backend. An output format that doesn't exist raises `KeyError`, as `convert()` does, and the
  backend can still be used. `convert()`, which sigma-cli uses, wasn't affected by the format of an earlier call.
  Backend objects that share one `secops_udm_pipeline()` can also take turns with `convert_rule()`; in 1.0.0 one
  backend's conversion could spoil another's next one. A conversion callback can convert other rules, in any output
  format and with the same backend object or one that shares its pipeline, without changing the result of the conversion
  that called it.
- A DNS rule that uses `record_type`, `answers` or `answer` converts
  ([#98](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/98)). With the `network` field mappings,
  `record_type` is `network.dns.questions.type`, and `answers` and `answer` are `network.dns.answers.data`; 1.0.0
  rejected them as unknown UDM fields. A record type name from IANA's registry, such as `TXT`, becomes its number (16),
  because the field is a number. The names of answer types, DNS classes and response codes become their numbers too, on
  `network.dns.answers.type`, `network.dns.questions.class`, `network.dns.answers.class` and `network.dns.response_code`
  ([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)).
- A `|windash` or `|base64offset` value combined with another condition by `and` keeps its meaning
  ([#16](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/16)). Such a value stands for an `OR` of
  its variants, which 1.0.0 wrote without parentheses inside the `AND`, so `image AND -c OR /c` also matched every
  event with `/c`, whatever its image. It is now written `image AND (-c OR /c)`. A query expression, the text a
  processing pipeline supplies for a `|expand` placeholder, is put in parentheses inside an `AND` for the same reason:
  the backend can't tell whether it has an `OR`.
- A string value that an earlier pipeline step left with an empty text part (a step that removes `Q` turns `'Q'` into
  one empty part and `'Q*MD5=<hex>'` into an empty part, `*` and `MD5=<hex>`) converts as the same value without it:
  it is the empty string on enum, numeric, bool, integrity level and grouped fields, and the hash algorithm prefix is
  removed ([#164](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/164),
  [#165](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/165)). The step that leaves the empty part
  can be in the backend's or your own pipeline, before or after `secops_udm`, except for the values `secops_udm`
  converts itself, such as integrity levels and hash algorithm prefixes: for those it must come before `secops_udm`. A
  step added to an output format pipeline after that pipeline's first step isn't covered. If you put a pipeline of your
  own in place of one of the backend's output format pipelines, an empty part left after `secops_udm` is covered only if
  your pipeline includes the step that removes them (`DropEmptyTextTransformation`).
- Threads that each create their own `SecOpsBackend` and pass it their own `secops_udm_pipeline()` can convert rules
  at the same time, in both output formats: each conversion uses its own copies of the output format steps this
  package supplies. In 1.0.0 all backends shared those steps, and a `yara_l` conversion could fail with
  `Pipeline for processing item was already set.` or a `KeyError` when another thread was converting. A step you add
  to `SecOpsBackend.output_format_processing_pipeline`, or that a subclass supplies there, is shared by all the
  backends that use it.
- A string value with a lone surrogate (half of a UTF-16 pair, such as the YAML escape `"\uD800"`) that would be
  written into a query raises `SigmaFeatureNotSupportedByBackendError` naming the value and the code point, because no
  UTF-8 query can contain it ([#90](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/90)). So does
  one in a value list or in the text of a YARA-L rule's `meta:` section.
- Each value of a list of values on a string field is anchored and escaped as it is alone
  ([#18](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/18),
  [#28](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/28)). SecOps has no `IN` operator, so the
  list is one regular expression with its values joined by `|`, and each value in it is anchored and escaped as a single
  value with wildcards is: `^` in front unless the value starts with `*`, `$` at the end unless it ends with `*`, and
  every regular expression character escaped. So `Image|endswith: ['\a.exe', '\b.exe']` is
  `/\\a\.exe$|\\b\.exe$/ nocase`, which doesn't match `C:\a.exe.bak`; `Image: ['a.exe', 'b.exe']` is
  `/^a\.exe$|^b\.exe$/ nocase`, in which `.` is only a dot; and `EventID: [4624, 4625]` is `/^4624$|^4625$/ nocase`,
  which doesn't match `14624`. An empty string in a list is `^$`, except on a field that can hold several values, where
  it gets a condition of its own (#75, #199). A negated list is one `!=` per value, each written the same way.
- A value of only `*` (`'*'`, `'**'`, `|contains: ''`) means that the field is set, on every field a condition can use
  and in both output formats ([#187](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/187)). It is
  written like `|exists: true`, for example `principal.hostname != ""` or `target.port != 0`, and under `not` as
  `principal.hostname = ""` or `target.port = 0`. In a list it is a condition of its own. 1.0.0 wrote a single `*` as
  the regular expression `/^/`. A `|re` pattern keeps its meaning.
- A list of `|cased` values is case-sensitive
  ([#29](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/29)). 1.0.0 wrote it with `nocase`:
  `CommandLine|cased: ['Abc', 'Def']` gave `/Abc|Def/ nocase`, and is now `/^Abc$|^Def$/`, or one `!=` per value without
  `nocase` when negated. When an `OR` joins `|cased` and other values of the same field, each value is a condition of
  its own and keeps its own case rule: `CommandLine|cased: Abc` or `CommandLine: Def` is
  `target.process.command_line = "Abc" OR target.process.command_line = "Def" nocase`.
- An empty value in a list on a grouped field means that no member is set, as it does alone, in both formats
  ([#161](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/161)). 1.0.0 wrote
  `hostname: ['', 'b']` as `hostname = /|b/ nocase`, which matches any host name. Each value is now a condition of its
  own: `= ""` for each member field, joined with AND, or `hostname = "b" nocase`, which in YARA-L is also written for
  each member field.
- Timestamp modifiers (`|minute`, `|hour`, `|day`, `|week`, `|month` and `|year`) raise
  `SigmaFeatureNotSupportedByBackendError` in UDM search and YARA-L, also in lists, under `not` and in comparisons
  such as `|hour|gt` ([#64](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/64)). 1.0.0 dropped
  the modifier and compared the whole field with the number: `EventID|hour: 1` gave
  `metadata.product_event_type = 1`.
- The names `noun` and `noun.<field>` (for example `noun.hostname`) are rejected as field names in both output
  formats, including inside a value list. `noun` is the schema's internal name for the fields that `principal`,
  `target`, `src` and the other nouns share. It isn't a UDM field, and a `fields` entry such as `noun.hostname` gets no
  YARA-L `outcome:` line ([#146](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/146)).
- In YARA-L, a grouped field (`domain`, `email`, `file_path`, `hash`, `hostname`, `ip`, `namespace`, `process_id`,
  `user`) is written as its member fields, because a rule has no field for the alias: `$event1.hash` doesn't compile
  ([#145](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/145)). A condition matches when any
  member matches, joined with OR; a negated one is an AND of the negated member conditions; `null`, `''` and
  `|exists: false` need every member empty. A value list written as one
  regular expression is written once per member, each value anchored and escaped as it is alone (#18, #28). Some lists,
  such as one with an empty value (#161) or one that mixes `|cased` and other values (#29), are written value by value
  instead. The `default` format keeps the grouped field where any member may match (`user = "a" nocase`), and also
  writes the member fields where none may match or none may be set, because `user != "a"` finds an event in which only
  some members differ, and SecOps doesn't accept `all` with a grouped field
  ([#199](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/199)). See
  [Grouped fields](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/grouped-fields.md).
- `grouped.<alias>` (for example `grouped.hash` in a rule's detection or `fields`) is read as the grouped field
  `<alias>` in both formats, because SecOps accepts `grouped.hash` but finds no events with it
  ([#148](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/148)). `grouped.namespace` is rejected
  as an unknown UDM field.
- Hash values ([#110](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/110)): the prefixes `MD5=`,
  `SHA1=`, `SHA256=`, `IMPHASH=` and `ALGO|` are removed, keeping wildcards and `|cased`. An algorithm name is read in
  any case, and `-` and `_` after its first character are ignored, so `SHA-256=` and `sha_256|` name SHA256
  ([#176](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/176)). 1.0.0 removed only `ALGO|`, and
  lost the leading wildcard of `|contains`, so `Hashes|contains: 'SHA256|abc'` became `hash = /^abc/ nocase`
  ([#15](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/15)). An IMPHASH value, and the values of
  the Sigma fields `imphash` and `Imphash`, are searched for in `target.process.file.file_metadata.pe.import_hash`,
  where Google's WINDOWS_SYSMON parser puts the import hash, in both formats, with an `IMPHASH=` or `IMPHASH|` prefix
  removed there too; 1.0.0 mapped `imphash` to `hash` and rejected `Imphash`. On `imphash` and `Imphash`, a prefix that
  names MD5, SHA1, SHA256 or SHA512, with `=` or `|`, raises `SigmaFeatureNotSupportedByBackendError`. Any other
  `ALGO=` prefix, and a value with nothing after its prefix, raise `SigmaFeatureNotSupportedByBackendError`. `hash`
  covers only MD5, SHA1 and SHA256 fields, so a search for SHA-512 there raises it too: a `SHA512=` or `SHA512|`
  prefix, or 128 hex digits (the length of a SHA-512 digest) with or without `*` around them. The Sigma field `sha512`
  isn't mapped to a UDM field, so a rule that matches on it is rejected; 1.0.0 mapped it to `hash`, which covers no
  `sha512` field ([#158](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/158)). To search for
  SHA-512, write the UDM field that the log source's parser fills, such as `principal.process.file.sha512`, or map
  `sha512` to it with a pipeline of your own, as
  [Field values](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-values.md#sha-512)
  shows. In YARA-L, and in a search that excludes it (#199), a hash is compared only with the members for its algorithm
  (from its prefix, or from its length when it is 32, 40 or 64 hex digits without wildcards), and with all 13 members
  otherwise. After a conversion to the default format, `to_dict()` saves a value whose prefix named MD5, SHA1 or SHA256
  with that prefix (`hash|contains: '*MD5=abc*'`), so a YARA-L rule made from the saved rule searches the same fields.
  Convert the saved rule with `secops_udm`, which removes the prefix
  ([#191](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/191)). A `|re` pattern on a hash field
  is a regular expression; 1.0.0 matched it as plain text
  ([#87](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/87)). A number, `null` or `|exists` on a
  hash field converts; 1.0.0 failed with an `AttributeError`
  ([#95](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/95)).
- A YARA-L rule longer than 1,000,000 characters, the most SecOps accepts in one rule, raises
  `SigmaFeatureNotSupportedByBackendError`, because SecOps would reject it. The message suggests putting long value
  lists in a SecOps data table and looking them up with `in %table.column`
  ([Google's syntax page](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax)). Whether SecOps
  counts characters or UTF-8 bytes is unverified
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), M7), and the backend counts
  characters. See
  [Limitations](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/limitations.md).
- `not` was dropped, or applied to the wrong part of a condition, in many rule shapes, so the query matched events
  the rule excludes. 1.0.0 did the same
  ([#30](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/30),
  [AttackIQ#7](https://github.com/AttackIQ/pySigma-backend-secops/issues/7)). For example:
  - `not filter`, where `filter` tests two fields, was written without any negation:
    `principal.process.file.full_path = "a.exe" nocase AND target.port = 80`;
  - `not (a and b)` was written as `a != ... AND b != ...`, and `not (a or b)` as `a != ... OR b != ...`, without
    swapping AND and OR, so `not 1 of filter_*` excluded only events that every filter matched;
  - `not (not a)` was written as `not a`;
  - the negation was lost on numbers, `|cidr`, `|exists`, `null`, `|lt`, `|lte`, `|gt` and `|gte` values, lists of
    `|re` or `|cidr` values, and `|contains|all`, so `not sel` with `DestinationPort: 80` gave `target.port = 80`;
  - a negated `|windash` or `|base64offset` value was written as one `!=` per variant joined with OR, which matches
    any event that lacks at least one of the variants.

  The backend now negates by the structure of the condition. `not (a and b)` is written as `(not a) or (not b)` and
  `not (a or b)` as `(not a) and (not b)` (De Morgan's laws), a double negation cancels, and a negated `|windash` or
  `|base64offset` value becomes an AND of its negated values. Each negated condition is then written with the
  opposite operator (`=` and `!=`, `<` and `>=`, `>` and `<=`; for `|exists` and `null`, `= ""` and `!= ""`, or on an
  enum field `=` and `!=` of its first name), and a negated `|cidr` value as
  `(NOT net.ip_in_range_cidr(field, "..."))`, except in a UDM search on a field that can hold several values. A negated
  query expression (the text a placeholder pipeline puts in for `|expand`) is converted when it is a data table or
  reference list lookup on a field that holds one value, and in some YARA-L rules when it is a data table lookup on a
  field that can hold several. Any other negated query expression raises
  `SigmaFeatureNotSupportedByBackendError`. A keyword (a value without a field name) of any value type other than a
  query expression, including one with `|windash`, `|lt`, `|fieldref` or `null`, raises
  `SigmaFeatureNotSupportedByBackendError` with one message, negated or not. Every feature the backend can't express
  (keywords, some field references, most negated query expressions, a negated `EventType`, some correlation rules and
  the like) is reported as a `SigmaFeatureNotSupportedByBackendError` with the rule's file named once in the message, so
  sigma-cli's `-s` option skips the rule and converts the rest
  ([#136](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/136),
  [#151](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/151)).
  A condition that a pipeline removes (for example with pySigma's `DropDetectionItemTransformation`) is left out of
  the query whether or not it is negated, as pySigma's base backend does, and so is an `and` or `or` whose
  conditions were all removed. A SecOps tenant accepts `NOT` in front of `net.ip_in_range_cidr(...)` in UDM search
  and YARA-L ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). A negated condition on a
  field that can hold several values, such as `target.ip`, is written with `all` in both formats
  (`all target.ip != "10.0.0.1" nocase`), so no value may match, and `null`, an empty string and `|exists: false` are
  `all target.ip = ""`. In a UDM search, a negated `|cidr` value on such a field is a regular expression for the
  addresses in the range: `all target.ip != /^10\./` for `10.0.0.0/8`. In YARA-L, the other conditions on such a field
  are written with `any` (`any $event1.target.ip = "10.0.0.1" nocase`), so different values can meet the conditions of a
  rule, and a `|cidr` value is `net.ip_in_range_cidr(any $event1.target.ip, "...")`, with `NOT` in front when negated. A
  comparison that also adds `field != 0`, such as `|lt: 5` on a numeric field, has neither word, and with `not` it is an
  error on such a field, because SecOps can't express it
  ([#75](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/75),
  [#179](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/179),
  [#199](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/199)). See
  [Fields that can hold several values](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/usage.md#fields-that-can-hold-several-values).
- `|re` values no longer have every backslash doubled, so `\d+` is written as `/\d+/` instead of `/\\d+/`
  ([#27](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/27)). Each backslash pair is kept as
  written, and a backslash is added only before a `/` or `"` that isn't already escaped. A pattern with `\Q...\E`
  is rejected, because the text between them isn't escaped the same way. On SigmaHQ's `rules/` directory 108 of
  6,328 conversions change, all inside `/regex/` literals.
- `|re` values were all written with `nocase`, so a pattern matched without regard to case even though Sigma regular
  expressions are case-sensitive unless the rule has the `i` flag
  ([#76](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/76)). `nocase` is now written only for
  `|re|i`, which also keeps its inline `(?i)`. On SigmaHQ's `rules/` directory 106 conversions change (53 rules in
  each output format), each only by losing the word `nocase` after a regular expression.
- Conditions on enum fields, the fields that hold one name from a fixed list such as `network.ip_protocol`
  (Sigma's `Protocol`), were written in ways SecOps rejects, or not in the schema's spelling. Google SecOps rejects a
  regular expression ([#79](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/79)) and `nocase`
  ([#33](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/33)) on an enum field, in UDM search and
  YARA-L, as a SecOps tenant showed
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). The backend now finds an enum field
  from its type in the UDM schema and matches the rule's value against the field's names itself:
  - a value is written as `field = "NAME"` in the schema's spelling, so `Protocol: tcp` is written
    `network.ip_protocol = "TCP"` where it was `"tcp"`
    ([#77](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/77));
  - a list of values, a wildcard value (`contains`, `startswith`, `endswith`, `*`, `?`; not a value of only `*`, #187)
    and a `|re` pattern are written as `(field = "A" OR field = "B")` for the names they match, or as
    `field != "A" AND field != "B"` when negated, instead of one regular expression such as `/A|B/ nocase`;
  - no `nocase` is written on an enum field. 1.0.0 left `nocase` out only of a quoted value without wildcards, and
    only when the field's name was the name of one of the schema's enumerated types, which missed enum fields whose
    type has a different name, such as `security_result.severity`; its regular expressions, `contains`,
    `startswith`, `endswith` and value lists always had `nocase`;
  - `""` is never written on an enum field. On a SecOps tenant `network.ip_protocol = ""` doesn't compile, and
    `network.ip_protocol = "UNKNOWN_IP_PROTOCOL"` finds events that have no protocol (#55); Google documents that
    "When fields are omitted, they default to their zero values"
    ([yara-l-best-practices](https://docs.cloud.google.com/chronicle/docs/detection/yara-l-best-practices)) and
    that an enumerated type's zero value is "the value in position `0`"
    ([match-syntax](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)). So `null`, an empty string
    and `|exists` compare with the field's first name in the schema, and a `|re` pattern that also matches the empty
    string matches that first name too. Only `network.ip_protocol` was checked on a tenant; the backend
    uses each enum field's first name the same way;
  - a value that matches none of the field's names, a plain or wildcard value with a non-ASCII character that isn't
    `|cased` (a `|re` pattern follows RE2's matching instead), and a number, comparison, boolean, `|cidr` or field
    reference value on an enum field raise `SigmaFeatureNotSupportedByBackendError` (a boolean on
    `network.direction` is converted, as the next entry says).

  On SigmaHQ's `rules/` directory, two rules change: `net_connection_win_office_outbound_non_local_ip.yml` and
  `net_connection_win_rdp_outbound_over_non_standard_tools.yml`, where `network.ip_protocol != "tcp"` or `"udp"`
  becomes `"TCP"` or `"UDP"`, in both output formats.
- `true` and `false` on `network.direction` (Sigma's `Initiated`) are written as `"OUTBOUND"` and `"INBOUND"`, with or
  without quotes and in any case ([#89](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/89)). 1.0.0
  refused them without quotes, and wrote `network.direction = "True"` for `'True'`. With `|cased` or `|re`, the quoted
  text must be in lower case. A `|windash` value is matched with the field's names, and a comparison, `|cidr` or field
  reference value is refused with the message for enum fields. SigmaHQ's
  `net_connection_win_adws_unusual_connection.yml`, which writes `Initiated: true`, converts. On Sysmon logs, Google's
  parser page says `network.direction` is `OUTBOUND` for every network connection event, so use the `secops_sysmon`
  pipeline (see Added), which looks in `additional.fields["Initiated"]`
  ([field values](docs/field-values.md#initiated),
  [#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109)).
- Conditions on numeric fields, the fields whose type in the UDM schema is `int32`, `int64`, `uint32`, `uint64`,
  `float` or `double`, such as `target.port` (Sigma's `DestinationPort`), are written as `field <operator> <number>`,
  in plain decimal digits, never quoted, never as a regular expression and never with `nocase`
  ([#83](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/83)). Google SecOps rejects a quoted
  value and a regular expression on a numeric field, as a SecOps tenant showed
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)), and Google's search syntax
  reference says "Integers and port numbers are written as literal digits without double quotes"
  ([search-syntax-reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference)).
  1.0.0 wrote `= "443"` for a quoted number, `= ""` for `null` and `|exists`, and a regular expression for a list of
  numbers. So:
  - a number, or a string of digits such as `'443'`, is written `target.port = 443`;
  - a comparison is written with its operator, such as `target.port > 1024`, except where its range includes 0. On a
    SecOps tenant a comparison treats an unset numeric field as 0 (`target.port < 1` returns events without a port,
    #55), while a Sigma comparison doesn't match a missing field. So `|lt: 1024` is written
    `(target.port < 1024 AND target.port != 0)` (negated, `(target.port >= 1024 OR target.port = 0)`), `|lte` the
    same way, and `|gte: 0` as `(target.port >= 0 AND target.port != 0)` (`field != 0` alone on an unsigned field,
    which holds no negative values). A field that holds a real 0 is treated as unset by these
    comparisons. A comparison that could match only 0, or nothing, among the values the field's type can hold
    raises `SigmaFeatureNotSupportedByBackendError`: on an unsigned field (`uint32`, `uint64`) `|lt: 0`, `|lt: 1`
    and `|lte: 0`, and on any numeric field `|gt` of the type's largest value. A signed field (`int32`, `int64`,
    `float`, `double`) can hold negative values, so `|lt: 0` there is written `target.port < 0`, `|lte: 0` as
    `(target.port <= 0 AND target.port != 0)`, and a negative value doesn't match `|gte: 0`;
  - a list of numbers is written `(target.port = 80 OR target.port = 443)`, and
    `target.port != 80 AND target.port != 443` when negated. 1.0.0's `/80|443/ nocase` also matched 8080
    ([AttackIQ#10](https://github.com/AttackIQ/pySigma-backend-secops/issues/10));
  - `null`, an empty string and `|exists: false` are written `field = 0`, and `|exists: true` as `field != 0`, using
    the zero value Google gives for numbers ("`0` for numbers",
    [match-syntax](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)). On a SecOps tenant,
    `target.port = 0` finds events that have no `target.port` value and `target.port != 0` every event that has one,
    in UDM search and YARA-L (#55). `field = 0` also matches a real 0;
  - a value that isn't a non-negative number the field's type can hold raises
    `SigmaFeatureNotSupportedByBackendError`: text with a sign, spaces, leading zeros, an exponent or digits from
    other scripts, a fraction on an integer field, and a number above the type's largest value. Google's YARA-L
    documentation lists only "non-negative integers and floats"
    ([expressions](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions)). An unquoted whole number above
    2^53 that pySigma reads as an inexact float (`9007199254740993` becomes `9007199254740992.0`) is rejected on
    every numeric field. The message for an equality value suggests quoting it; a comparison can't be quoted, because
    pySigma accepts only an unquoted number there, so its message says the threshold can't be used
    ([#103](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/103)). An unquoted number with a
    decimal point and no fraction, such as `12345678901234567890.0`, reaches the backend as pySigma's whole number
    (12345678901234567168) and isn't rejected; the documentation says to quote an equality value. A comparison
    threshold written this way can't be quoted, so it must be a number a floating-point number holds exactly;
  - a wildcard (including `contains`, `startswith` and `endswith`, but not a value of only `*`, #187), `|re`, `|cidr`,
    boolean or field reference value on a numeric field raises `SigmaFeatureNotSupportedByBackendError`.

  On SigmaHQ's `rules/` directory at commit 9688134, 72 conversions change (36 rules, in both output formats). In 10
  rules a list of ports on `target.port` is written as `=` or `!=` comparisons instead of regular expressions. 26 rules
  that test `IntegrityLevel` (`High`, `System`, `Medium`), which is mapped to the `uint64` field
  `target.process.integrity_level_rid`, are written as number comparisons instead of quoted strings or regular
  expressions that SecOps rejects: the names and SIDs become their RID numbers
  ([#92](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/92)). No rule there uses `|lt`, `|lte`,
  `|gt` or `|gte`, so the handling of comparisons changes none of them.
- A number on a string field, and on a grouped field whose members are all strings, is written as a quoted string
  of its digits with `nocase`, exactly as the same digits quoted in the rule are
  ([#84](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/84)). 1.0.0 wrote the bare number, such
  as `metadata.product_event_type = 4663`, which compares text with a number. So `EventID: 4663` and
  `EventID: '4663'` both give `metadata.product_event_type = "4663" nocase`, and `ProcessId: 4` gives
  `process_id = "4" nocase`. A comparison (`|lt`, `|lte`, `|gt`, `|gte`) on a string field, a number that
  Python writes in exponent form (`0.0000001`, which pySigma reads as `1e-07`), and a whole number above 2^53 that
  pySigma reads as an inexact float (`9007199254740993`, read as `9007199254740992.0`) raise
  `SigmaFeatureNotSupportedByBackendError`: quote the value for the last two. Some spellings are changed before the
  backend sees them, so quote them too: pySigma reads `10.0` as 10, and the YAML loader reads `0443` as 291, `0x10`
  as 16 and `1_000` as 1000. A list of numbers on a string field is a regular expression in which each number is
  anchored, `/^4624$|^4625$/ nocase` (#28, #18). A list with a number that is rejected alone is rejected too, with
  the same error in both formats unless another value in it can't be written either
  ([#162](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/162)); 1.0.0 wrote
  `EventID: [9007199254740993, 1]` as `/9007199254740992.0|1/ nocase`.
  On SigmaHQ's `rules/` directory at commit 9688134, the text changes in 67 rules:
  66 test `EventID` (one of them also tests `ProcessId`) and one tests a registry value's data.
- Conditions on boolean fields, the fields whose type in the UDM schema is `bool`, such as `network.is_proxy`, are
  written as `field = true` or `field = false`, never quoted, never with `!=`, never as a regular expression and never
  with `nocase`
  ([#93](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/93)). Google's search syntax reference
  says "Boolean fields accept true or false (case-insensitive, no quotes required)"
  ([search-syntax-reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference)),
  and a SecOps tenant rejected `network.is_proxy = "true"`
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). So:
  - `true`, and the strings `'true'` and `'false'` in any ASCII case, are written as that literal; a negated
    condition is written with the opposite literal;
  - `false`, `null`, an empty string and `|exists: false` are written `field = false`, and `|exists: true` as
    `field = true`, using the zero value Google gives for booleans
    ([match-syntax](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)). On a SecOps tenant
    `network.is_proxy = false` finds events where it is unset as well as false and `= true` finds only events where
    it is true (#55); other boolean fields weren't checked. `|exists: true` doesn't match a field set to `false`;
  - a list of values is written as `=` conditions joined with OR (AND under `not`);
  - any other value raises `SigmaFeatureNotSupportedByBackendError`: a number (including `0` and `1`), another
    string, a wildcard (but not a value of only `*`, #187), `|re`, `|cidr`, a comparison, a field reference, or a
    spelling of `true` or `false` that isn't plain ASCII.

  No rule in SigmaHQ's `rules/` directory at commit 9688134 reaches a boolean field, so no conversion there changes.
- The `default` output format wrote `() AND (query)`, which isn't valid UDM search, for a rule with no event type, such
  as one with an unmapped log source. 1.0.0 did the same. Now the query is written without a prefix, the same as
  with `prepend_metadata=False`
  ([#4](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/4)).
- Sysmon registry rules that test `EventType` (`SetValue`, `CreateKey`, `DeleteValue` and so on) wrote the Sysmon word
  into `metadata.event_type` as it was, next to the event type from the log source, so the query could never match:
  `(metadata.event_type = "REGISTRY_MODIFICATION") AND (metadata.event_type = "SetValue" AND ...)`. 1.0.0 did the same.
  The value is now converted: `CreateKey` and `CreateValue` to `REGISTRY_CREATION`, `DeleteKey` and `DeleteValue` to
  `REGISTRY_DELETION`, and `SetValue` and `RenameKey` to `REGISTRY_MODIFICATION`
  ([#49](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/49)). Google's WINDOWS_SYSMON parser
  page gives the first four; no source names `SetValue` and `RenameKey`, so those two are unverified. The match is
  wider than the Sysmon word, because several words give one type: `SetValue` also matches `RenameKey` events. Two
  kinds of rule now raise an error instead of writing a query that could not match: one with any other value (a
  different name, a wildcard, a regular expression, the `cased` modifier, a number, an empty list), which raises `SigmaTransformationError`, and one with a
  negated `EventType` (`|neq`, `not`, or a section that the condition excludes), which raises
  `SigmaFeatureNotSupportedByBackendError`, because excluding one type would also exclude the other words that give
  it. Of the nine SigmaHQ rules that use
  `EventType`, eight now convert to a query that can match, and `registry_event_shell_open_keys_manipulation` fails with
  the negation error, because it excludes events with a `filter_main_exefile_default` section that tests
  `EventType: SetValue`.
- YARA-L `events:` wrote the event-type condition and the rule's query on separate lines without parentheses. When
  the query had a top-level `OR`, Google's documentation doesn't say whether that means
  `type AND (a OR b)` or `(type AND a) OR b`, which would match every event type for `b`. Google says only that
  predicates on separate lines are joined with `and` and that an explicit `or` groups the predicates around it
  ([expressions](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions), "Logical expressions"). A line
  is now written in parentheses unless it can't have an `OR` outside them
  ([#40](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/40),
  [#102](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/102)):
  - the event-type line has none for a single event type, and keeps them for several, which are joined with `OR`. The
    same goes for the log type line of a rule that names a product. The lines for the kind of Zeek log and for an EDR
    product's name for the event never have them;
  - the query line has none only when the backend wrote it from the rule's condition and knows its text has no `OR`
    outside parentheses. It keeps them when the text has one (such as an `OR` of two selections, or a `|windash` or
    `|base64offset` value on its own), when the backend can't tell (a query expression that isn't part of an `and`),
    and when a conversion callback, a query template or another postprocessing step changed the text.

  For example, the rule `a or b` gives `$event1.metadata.event_type = "PROCESS_LAUNCH"` followed by
  `($event1.target.process.file.full_path = "x.exe" nocase OR $event1.target.process.command_line = "y" nocase)`,
  and `a and b` gives both lines without parentheses. The default format's prefix follows the same rule: 1.0.0 wrote
  `(metadata.event_type = "PROCESS_LAUNCH") AND (target.process.command_line = /mimikatz\.exe/ nocase)`, and the
  output is now `metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = /mimikatz\.exe/ nocase`,
  with parentheses around several event types or log types and around a query that could have an `OR` outside them.
  Whether SecOps accepts the new `meta:` keys, and whether an unparenthesised query line under an unparenthesised
  event-type line compiles and gives the same results, aren't confirmed on a tenant yet (#55).
- YARA-L output used the section keyword `conditions:`; YARA-L 2.0 uses `condition:` (AttackIQ#5, by
  @ryanplasma; fixes AttackIQ#3).
- Loading the UDM field schema no longer raises a `DeprecationWarning` on Python 3.11 and 3.12.
- Documentation: the Python example said the backend applies the SecOps pipeline by itself, which it doesn't; it now
  passes the pipeline explicitly. The installation instructions now explain the upgrade from `pysigma-backend-secops`,
  and warn that `sigma plugin install secops` installs AttackIQ's old package over this one.
- A field name could add structure of its own to the generated query, in both output formats. The UDM field check
  stopped at the first string or enum field it recognised and ignored the rest of the name, and the backend writes
  field names into the query unchanged. So the rule field `'principal.hostname.x = "a" OR principal.hostname'`
  passed the check and produced a query containing `principal.hostname.x = "a" OR principal.hostname = "evil" nocase`.
  Two checks now prevent this:
  - `secops_udm_pipeline()` checks every part of a field name against the UDM schema, so a name that continues after
    a field with no fields of its own, such as `principal.hostname.x`, fails with `InvalidUDMFieldError`;
  - the backend itself rejects any field name that isn't dot-separated parts made of ASCII letters, digits and
    underscores, where no part starts with a digit (optionally after one `$name.` event variable, such as the `$event1.`
    that YARA-L output adds), with `SigmaFeatureNotSupportedByBackendError`. This applies whatever processing pipeline
    is used. The one other form it accepts is a quoted key at the end, as in `additional.fields["key"]`
    ([#111](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/111)). Custom pipelines that map fields
    to any other name, such as one with a hyphen, fail at the backend instead of producing a query.
- Keywords (values without a field name) were quoted twice in UDM output (`""foo""`), so a keyword could add
  conditions of its own to the query, and in YARA-L output they became a search on a field named `$event1.None`.
  Keywords now raise `SigmaFeatureNotSupportedByBackendError` in both formats, because the backend has no way to
  search every field for a value. This affects 71 SigmaHQ rules, whose output was invalid before
  ([#25](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/25)).
- Values could close their quotes or their `/.../` regular expression and add conditions of their own to the
  generated query, in both output formats. Every regular expression is now written by one helper,
  `_regex_literal` in `sigma/backends/secops/secops.py`, which adds the `/` delimiters. AGENTS.md's "Escaping" bullet
  lists the code that escapes each kind of value. Fixed:
  - in a list of values, `/` is now escaped as `\/`, so `['a/ OR principal.user.userid = /root', 'c']` stays inside
    one regular expression. Five SigmaHQ rules with paths in value lists, such as the sudoers rule that was written
    `= //etc/sudoers|...`, are affected
    ([#24](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/24));
  - a value with a wildcard in the middle, such as `a*b` or `a?b`, was written as an undelimited pattern
    (`= a.*b nocase`). It is now a regular expression anchored the way the value is: `/^a.*b$/`, and `/a.*b/` for
    `*a*b*` ([#17](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/17));
  - `|cased` values with `contains`, `startswith` or `endswith` were quoted, then put inside a regular expression
    without escaping `/` (`/"abc"/`). They are now converted like other values, without `nocase`, so the literal
    quotes reported in [#29](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/29) are gone too.
    A `|cased` value without wildcards now converts to a quoted string without `nocase` instead of raising an
    error, and `not` is kept for all `|cased` values instead of being dropped (the `|cased` part of
    [#30](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/30))
    ([#35](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/35));
  - several values were written as the empty regular expression `//`, which starts a comment in UDM search and
    YARA-L: a value of two or more `*` wildcards, an empty `|re` pattern, and an empty string or a value of only `*`
    wildcards in a negated list. Now a value of only `*` wildcards means that the field is set (#187);
    an empty `|re` pattern raises `SigmaFeatureNotSupportedByBackendError` (with a flag, `|re|i: ''` is written as
    `/(?i)/` and still converts); and an empty string in a negated list is
    written as `/^$/`. Five SigmaHQ rules with an empty string in a negated list are affected
    ([#36](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/36));
  - a value containing a line break was written unchanged, so rule text could start a new line of the query. A value
    containing any character Python's `str.splitlines()` treats as a line boundary now raises
    `SigmaFeatureNotSupportedByBackendError`: line feed, carriage return, U+000B (line tabulation), U+000C (form
    feed), U+001C to U+001E (file, group and record separators), U+0085 (next line), U+2028 (line separator) and
    U+2029 (paragraph separator) ([#36](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/36));
  - a value with a literal `*` or `?` (escaped in the rule) and no wildcards was written without quotes. It is now a
    quoted string, with only backslashes and double quotes escaped. One SigmaHQ rule is affected;
  - a `|cidr` value with an IPv6 scope ID (the part after `%`, such as `fe80::%eth0/64`) was written inside the
    quotes of `net.ip_in_range_cidr(field, "...")` unchanged, so `fe80::%x") OR principal.hostname = ("y/64` added
    a condition and a scope ID could hold a line break. Python's `ipaddress` module accepts almost any text in a
    scope ID. CIDR values with a scope ID now raise `SigmaFeatureNotSupportedByBackendError`; other CIDR values
    convert as before ([#38](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/38)).
- YARA-L `meta:` values were written between double quotes without escaping, so a `"` in a title, description,
  author, reference, tag or false positive ended the string early, and the rest of the text became part of the
  rule. For example, `description: Detects "svchost" renamed` gave `description = "Detects "svchost" renamed"`.
  Every `meta:` value is now written by one helper, which puts a backslash before each `\` and `"`
  (`"Detects \"svchost\" renamed"`, and `C:\Users` becomes `C:\\Users`). This also covers `level`, which pySigma
  doesn't check when a rule is parsed with `collect_errors=True`, and an `id` set on a rule object. A value containing
  a line break (any character in the list above) now raises `SigmaFeatureNotSupportedByBackendError`, whose message
  names the meta key (`Meta value for 'severity' ...`). When pySigma reads a rule file, it
  removes line breaks from the other fields (since 2.6.0, each one in `description` or `falsepositives` becomes a space
  instead), but not from `level`. Nor does it change a field set on a rule object after parsing (an `id` of `abc" x`
  followed by a line break would start a new line of the rule); a parsed rule's invalid `id` is dropped by pySigma
  2.4.1 and later.
  The `meta:` block of 594 of the 1,889 YARA-L rules converted from SigmaHQ's rules changes, mostly in
  `description`. Google documents these escapes for quoted strings in searches and YARA-L expressions, but not for
  the `meta:` section, but a SecOps tenant accepts `\"` and `\\` in `meta:` strings, reading them back as `"` and
  `\`, and also accepts raw tab, NUL and ESC characters
  ([#44](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/44)).
- YARA-L rule names were the title lower-cased with spaces replaced by `_`, so they kept the title's other
  punctuation, such as `(`, `/`, `-`, `"` and `{`: `Rename (svchost) via cmd/powershell - test` gave
  `rule rename_(svchost)_via_cmd/powershell_-_test`. The name is now built from lower-case ASCII letters, digits and
  `_` only: each run of other characters becomes one `_`, and `_` is removed from both ends, giving
  `rename_svchost_via_cmd_powershell_test`. Letters outside ASCII are dropped too (`Café au lait` gives
  `caf_au_lait`). The name gets a `sigma_` prefix when it would otherwise be empty, start with a digit, or be a
  single word, which could be a YARA-L keyword: the title `Test` now gives `sigma_test`, not `test`. 821 of the
  1,889 YARA-L rules converted from SigmaHQ's rules get a different name. More titles now give the same
  name: `a/b`, `a b` and `A-B` all give `a_b`. No two SigmaHQ rules share a name. Google doesn't document which
  characters a rule name may contain or how long it may be, or what happens to rules with the same name. A test on
  a SecOps tenant accepted names made of `a-z`, `0-9` and `_`, up to 100 characters (SigmaHQ's longest is 97) and
  also names that match function names such as `array_distinct`. A second rule with the same name fails to save, and
  the backend doesn't make names unique
  ([#43](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/43)).
- In YARA-L output, a number in a rule's `references` or `falsepositives` list raised `TypeError`; it is now written
  as text. When one of these fields isn't a list at all (pySigma keeps such a value when a rule is parsed with
  `collect_errors=True`), a number raised `TypeError` and a string was split into its characters
  (`references: 'abc'` gave `reference = "a, b, c"`). Such a value now raises `SigmaTransformationError`
  (`Rule field 'references' must be a list, not str`), and so does a `tags` value that isn't a list, which can only
  be assigned to a parsed rule (pySigma drops one when it reads a rule). `None` in any of the three still leaves the
  line out, and a tuple is accepted; anything else, a set included, is rejected. A title that isn't a string
  raised `AttributeError`; it now raises `SigmaTransformationError`. (sigma-cli doesn't reach either case: it stops
  at pySigma's own checks of these fields.)
- A rule's own top-level `event_types` value was written into the query unescaped, so it could close the quotes and
  add conditions of its own (query injection), in both output formats
  ([#26](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/26)). For example,
  `event_types: 'X") OR (principal.hostname = "y'` produced a query that started with
  `(metadata.event_type = "X") OR (principal.hostname = "y")`. Each value must now be one of the 103 names in the
  UDM `metadata.event_type` list. Anything else raises `SigmaTransformationError`: an unknown name, a number, a
  mapping, and also an empty list, an empty string, `0` and `false`. The rule's own value is
  kept on the rule object, where rule files can't set it, so the check holds on every conversion of a parsed rule.
  Only a missing `event_types` key, or one set to `null`, means the rule sets none. The names are also checked against
  `[A-Z0-9_]+` just before they are written.
  Event types the pipeline works out itself are checked against the list too (see the entry on Google's parser
  tables). The internal class `SetRuleEventSourceTransformation` (not exported by the package), which replaces
  1.0.0's `SetRuleEventTypeFromLogsourceTransformation` and `SetRuleEventTypeFromEventIDTransformation`, needs the
  UDM schema as its `udm_schema` argument.
- A list as a rule's `event_types` value raised `TypeError` in 1.0.0; it now works
  ([#21](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/21)).
- The `metadata.event_type` alternatives are written in sorted order. In 1.0.0 their order changed from one Python
  process to the next, so the same rule could convert to differently ordered text
  ([#3](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/3)). When a rule has several event types
  whose field mappings map the same field differently (for example `Image` for a file event and for a process event),
  whether from its own `event_types` or from several event IDs, the mapping of the alphabetically first event type now
  always wins. In 1.0.0 the winner depended on the same process-to-process ordering.

- The `metadata.event_type` filter now names the types that Google's parsers store, so queries no longer ask for a
  type the events don't have. The filter is joined to the query with AND, so a wrong type made the query match
  nothing (judging by Google's parser documentation; not yet tested on a SecOps tenant). Sysmon log sources follow
  Google's WINDOWS_SYSMON parser
  ([table](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon), "Field mapping
  reference: Event Identifier to Event Type"), and the built-in Windows channels follow the WINEVTLOG parser
  ([table](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog), "Field mapping
  reference: device event field to UDM field by EventID"; see the entry on Windows channels below). Where the tables
  give no type, no filter is written and the rest of the query selects the events. Compared with 1.0.0
  ([#48](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/48),
  [#31](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/31)):
  - Windows `file_event`: `FILE_UNCATEGORIZED` is now `FILE_CREATION`. `registry_event`: `REGISTRY_UNCATEGORIZED` is
    now `REGISTRY_CREATION`, `REGISTRY_DELETION` and `REGISTRY_MODIFICATION`. `pipe_created`: `FILE_CREATION` is now
    `PROCESS_UNCATEGORIZED`. `create_remote_thread`: `PROCESS_INJECTION` and Google's `PROCESS_MODULE_LOAD`.
  - `wmi_event`, `sysmon_status`, `raw_access_thread`, `registry_rename`, `clipboard_capture`, `process_tampering`,
    `file_delete_detected` and `sysmon_error` now get the types of their Sysmon event IDs (with `product: windows`).
  - No filter for `file_event` on Linux, macOS or any product other than Windows (1.0.0: `FILE_UNCATEGORIZED`), which
    no Google parser page documents.
  - No filter on any product other than Windows, including none, for the categories whose only Sysmon source is an
    event that exists only on Windows: `registry_add`, `registry_delete`, `registry_set`, `registry_event`,
    `pipe_created`, `create_remote_thread`, `image_load`, `driver_load`, `dns_query`, `file_change` and
    `create_stream_hash` (1.0.0 gave them their Windows types). Sysmon for Linux exists, but the Sigma taxonomy lists
    it only for `process_creation`, `network_connection` and `file_event` (the maintainer's decision on
    [#63](https://github.com/seanthegeek/pySigma-backend-google-secops/pull/63)).
  - Sysmon event IDs, for `product: windows` and `service: sysmon`, where Google's type differs from 1.0.0's: 4 is
    `SETTING_MODIFICATION` (was `STATUS_UNCATEGORIZED`); 8 is `PROCESS_MODULE_LOAD` (was `PROCESS_INJECTION`); 13 and
    14 are `REGISTRY_MODIFICATION` (was `REGISTRY_UNCATEGORIZED`); 16 is `SETTING_MODIFICATION` (was `STATUS_UPDATE`);
    17 and 18 are `PROCESS_UNCATEGORIZED` (was `FILE_CREATION` and `FILE_OPEN`); 19, 20 and 21 are
    `USER_RESOURCE_ACCESS` (was `PROCESS_LAUNCH`); 24 is `RESOURCE_READ` (was `PROCESS_UNCATEGORIZED`); 25 is
    `PROCESS_LAUNCH` (was `PROCESS_TAMPERING`, which isn't a UDM type). 2 (`FILE_MODIFICATION`) and 255
    (`SERVICE_UNSPECIFIED`) are new. 1, 3, 5, 6, 7, 9, 10, 11, 15, 22, 23 and 26 are unchanged.
  - A `service: sysmon` rule for event ID 12 gets no filter, because Google's row 12 is unreadable (two of its three
    sentences set `target.resource.name`; 1.0.0: `REGISTRY_UNCATEGORIZED`).
  - Security event IDs that 1.0.0 gave names outside the UDM list (all the Security event IDs are now looked up as
    described in the Windows channels entry below): 4697 is `SERVICE_UNSPECIFIED` (was
    `SERVICE_INSTALL`); 4663 is `FILE_OPEN`, `PROCESS_OPEN`, `REGISTRY_UNCATEGORIZED` and `USER_RESOURCE_ACCESS`,
    because Google's type depends on the object type (was `FILE_ACCESS`); 4656 is `USER_RESOURCE_ACCESS` (was
    `FILE_ACCESS`); 4660 is `USER_RESOURCE_DELETION` (was `FILE_DELETE`); 4657 is `REGISTRY_MODIFICATION` (was
    `REGISTRY_CHANGE`); 4728, 4732 and 4756 are `GROUP_MODIFICATION` (was `GROUP_MEMBER_ADD`). Every type from the
    pipeline's tables is now checked against the UDM list, like a rule's own `event_types`.
  - Unchanged from 1.0.0: `file_access` (`FILE_READ`) and `file_rename` (`FILE_MOVE`) on every product.
  - **Field mappings are chosen separately from the filter, with 1.0.0's lookup**, so a rule that no longer gets a filter
    keeps its field mappings. They come from the log source's category, service or product, or else from the
    `EventID` values of sections whose names start with `sel`, with 1.0.0's tables, and the field groups of several
    event IDs are merged in sorted order (see #3 above). The only changes are those that entries below
    describe. A test checks every log source and event-ID combination 1.0.0 knew, and partly known, unknown,
    `or`-joined and random sets of event IDs, against a copy of 1.0.0's tables.

  In SigmaHQ's rules (commit 9688134), 231 rules change in each output format, all only in the event-type filter:
  163 `file_event` rules, 32 `registry_event` rules, 18 Security 4697 rules, 10 Linux and macOS `file_event` rules,
  4 rules whose event IDs are on another log or only partly in the tables (now no filter), and 4 others
  (`pipe_created`, `wmi_event` and `sysmon` rules, and a Security 4697 rule whose event ID is in a section not named
  `sel...`, which now gets `SERVICE_UNSPECIFIED`).

  The internal lookup functions in `sigma/pipelines/secops/utils.py` (`determine_event_type_logsource`,
  `determine_event_type_event_id`, `get_category_mapping`, `get_service_mapping`, `get_product_mapping`,
  `get_windows_event_id_mapping` and `get_field_mapping_type`) and `get_field_mappings_by_event_type` in
  `mappings.py` are removed. `sigma/pipelines/secops/event_types.py` replaces them.
- Windows event IDs get an event type from Google's WINEVTLOG parser page by provider (the Windows component that wrote
  the event) and event ID, because the page gives a different type to the same number under different providers
  ([#57](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/57)). The types are in
  `sigma/pipelines/secops/winevtlog_event_types.json`, which `utils/get_winevtlog_event_types.py` generates from the
  page (last updated 2026-12-01): 1,256 provider and event ID pairs from 155 providers. A further 26 pairs that the
  page doesn't describe clearly enough to read are left out, and a rule for one of them gets no filter. 1.0.0 had 13
  Security event IDs, some with names outside the UDM list.
  - The channels are `security`, `system`, `application`, `powershell`, `powershell-classic`, `taskscheduler`, `wmi`
    and `dns-client`, with `product: windows`. The provider is the one the rule requires in `Provider_Name`, when it
    requires exactly one (letter case doesn't matter, but a name with non-ASCII letters doesn't count). When no
    section of the rule mentions `Provider_Name` or `metadata.product_name`, it is the channel's default provider:
    Microsoft-Windows-Security-Auditing (419 event IDs), Microsoft-Windows-PowerShell (14), PowerShell for
    `powershell-classic` (4), Microsoft-Windows-TaskScheduler (18), Microsoft-Windows-WMI-Activity (5) and
    Microsoft-Windows-DNS-Client (10). The `wmi` and `dns-client` defaults are inferred from the channel names and
    are unconfirmed ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). Anything else
    (two providers, a provider in only one branch of an `or`, under `not` or in a section the condition doesn't use,
    `Provider_Name|contains`) gets no filter from the event IDs.
  - `service: system` and `service: application` have no default provider, because many providers write to them and
    reuse the same numbers. Their rules need a `Provider_Name` to get a filter: with
    `Provider_Name: Service Control Manager`, event ID 7045 gives `SERVICE_CREATION`; without it, no filter. The same
    holds for any channel with an event ID the page doesn't document for the chosen provider.
  - `service: powershell` no longer gets `PROCESS_LAUNCH` on every rule, which 1.0.0 gave it. Google gives that type
    only to event IDs 4103, 4104 and 24577 under Microsoft-Windows-PowerShell, and `STATUS_UPDATE` or `SERVICE_START`
    to others. With `product: windows` the rule gets the types of the event IDs it requires, and with none, or one the
    page doesn't document, or any other product, no filter. Its field mappings are unchanged.
- Windows event IDs were looked up by number alone, whatever log the rule was for, so Sysmon's numbering was applied
  to every log: an Application, System or RPC Firewall rule for event 1, 3 or 16 got a Sysmon type
  ([#46](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/46)). Now an event ID gives a type only
  with `product: windows` and `service: sysmon` (Google's WINDOWS_SYSMON table) or a Windows channel with WINEVTLOG
  rows (see the Windows channels entry above). Event IDs on other logs, with `product: windows` and no service, or
  with `service: sysmon` and no product, give no type; the log source's service and product are still looked up.
  Field mappings don't change.
- When only some of a rule's event IDs had a known type, the filter listed only those types, so events with the
  other IDs were excluded ([#47](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/47)). Now any
  event ID that isn't in this backend's table for its log means no filter, even where Google's page has a row for it
  that the table leaves out. The known event IDs' field mappings still apply.
- Event types from event IDs ignored the rule's condition
  ([#56](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/56)). In `selection or other`, the type
  of `selection`'s event ID also filtered `other`'s events, and in `selection and not selfilter` the excluded event
  ID's type was required. Now the filter's event IDs come from the parsed condition: only IDs that every event the
  rule matches must have count (an `or` counts only if every branch names event IDs, and `not` counts for nothing),
  whatever the sections are called and however they are written. Field mappings still come from the `sel...`
  sections, as in 1.0.0, so they don't change.
- An `EventID` inside a list of maps was ignored, so such a rule got neither a type nor field mappings, and failed
  with `InvalidUDMFieldError` ([#20](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/20)). Now
  the filter reads it from the condition, and the field mappings read it when the `sel...` sections have no top-level
  `EventID` with a known value.
- A top-level `EventID` whose value has no plain form, written with `|gt`, `|gte`, `|lt`, `|lte` or `|cidr`, in a
  section whose name starts with `sel`, raised `SigmaValueError` ("can't be converted into a plain representation")
  when the log source's category, service and product were all unknown to the lookup, for example
  `{product: windows, service: security}`, `{product: windows}` or `{product: linux, service: auditd}`. Such a value
  can't name an event type, so it is now skipped: `EventID|gte: 4624` converts to
  `metadata.product_event_type >= 4624`, with no filter. `EventID|fieldref` converts too, when the other field can be
  compared with it.
- The `wmi` service got `PROCESS_LAUNCH`, a type Google's parser never gives WMI-Activity events, and category,
  service and product names were looked up in one merged table, so a product named `dns` or a service named
  `process_creation` got a type and field mappings
  ([#51](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/51)). Now the three are looked up
  separately. `dns`, `firewall`, `proxy` and `webserver` are categories, as in the Sigma taxonomy's "Other" table;
  the entries for [#210](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/210),
  [#227](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/227),
  [#228](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/228),
  [#229](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/229),
  [#232](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/232) and
  [#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236) describe their types and mappings.
  `firewall`, `proxy` and `webserver` no longer give a type or mappings as services, and `dns` still does. In a Zeek
  rule, `service: dns` gives mappings but no event type (see the Zeek entry under Added). `service: apache` and
  `service: nginx`, which got `NETWORK_HTTP` only through the product table, keep it as service entries. `wmi` gets no
  filter from its service and keeps the process field mappings. Its event IDs are typed with the other Windows channels'
  (see the Windows channels entry above).
- Fields under `security_result.about` were rejected as unknown, for example `security_result.about.file.sha256`,
  and so were the fields under a noun's `network` and `security_result` (`principal.network.application_protocol`,
  `target.security_result.summary`)
  ([#14](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/14)). The schema listed those types
  with no fields. They now have the fields Google's page gives them.
- The schema generator, `utils/get_field_schema_from_docs.py`, read no tables from Google's current page and wrote an
  almost empty schema ([#50](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/50)). It now reads
  the tables however they are nested, stops without writing anything when the page lacks the tables it needs, and
  sends its progress messages to a logger. `--html FILE` reads a saved copy of the page and `--output FILE` writes
  the schema elsewhere. It also stops when an enumerated type's first row on the page isn't the one the page's "Enum
  Number" column numbers 0, or when a number can't be read, because the backend writes an enum field's first value
  where a rule asks for an unset field (`null`, an empty string or `|exists`).
- Field mappings from one rule carried over to the next rule converted by the same pipeline, so a rule's output
  depended on what was converted before it, and a field with no mapping for a rule could be accepted
  ([#32](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/32)). Each rule now gets only its own
  field mappings.
- `AccessMask` is mapped to `principal.process.access_mask`, where Google's
  [WINEVTLOG parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog) page puts the
  mask of events such as 4656 and 4663. 1.0.0 mapped it to `target.process.access_mask`. A mask written in hexadecimal,
  such as `'0x10000'`, becomes its number (65536), also on any other field ending in `access_mask`; 1.0.0 wrote it as a
  quoted string. Other text, such as a value with wildcards, and a number above the largest the field can hold are
  errors ([#100](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/100)). See
  [Field values](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-values.md#accessmask).
- `IntegrityLevel` values are written as the number UDM stores in `target.process.integrity_level_rid`: the names
  Untrusted, Low, Medium, High, System and Protected and the SIDs `S-1-16-0` to `S-1-16-20480` become 0, 4096, 8192,
  12288, 16384 and 20480 (and 8448 for `S-1-16-8448`), whatever the case, on that field or on any other field ending
  in `integrity_level_rid`
  ([#92](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/92)). Any other name or SID is an error.
  `Untrusted` is written `= 0`, which also matches events that have no integrity level recorded, so `not Untrusted`
  leaves those events out; see
  [Field values](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-values.md#integritylevel).
- A field that the pipeline can't map to a UDM field is reported as a pySigma error that names the field and, when
  the rule was loaded from a file, the rule file, so sigma-cli prints one line, and `sigma convert -s` skips that
  rule and converts the rest
  ([#107](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/107)). The error is
  `InvalidUDMFieldError`, a `SigmaTransformationError`.
- A field that only the common mappings have, such as `EventID` or `Hashes`, wasn't mapped in a `|fieldref` condition
  when it was the field compared, and neither was such a field as the one it is compared with. The error said that
  `EventID` "is not a valid UDM field" ([#65](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/65)).
  Now one pipeline step, `secops_event_type_field_mappings`, maps every field. The step `secops_common_field_mappings`
  is gone, which matters only to a pipeline of your own that names it. A field compared with `|fieldref` that isn't a
  UDM field after mapping is reported as `InvalidUDMFieldError`, whichever of the two it is.
- Rules on a process's or a file's program and names look in the UDM fields that hold them
  ([#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109)):
  - `OriginalFileName` is `target.process.file.exif_info.original_file` in a process rule, and
    `target.file.exif_info.original_file` in an image load or file rule (1.0.0: `target.process.file.names` and
    `target.file.names`);
  - `TargetFilename` in a file rule is `target.file.full_path` (1.0.0: `target.file.names`);
  - `Image` in a file or image load rule is the program that acts, `principal.process.file.full_path` (1.0.0:
    `target.process.file.full_path`);
  - `CommandLine` in a file, network, DNS, registry or image load rule is the command line of the program that acts,
    `principal.process.command_line` (1.0.0: an error, except in an image load rule, where it was
    `target.process.command_line`). So is it in a rule whose event IDs or event types give it both process and file or
    network mappings (for event IDs, 1.0.0: `target.process.command_line`). See
    [Command lines](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md#command-lines)
    ([#224](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/224));
  - `CurrentDirectory` is an error, because SecOps has no single field for it (1.0.0:
    `target.process.file.full_path`, the program's own path).

  For events recorded by Sysmon, `OriginalFileName`, `Image` and `CurrentDirectory` can be elsewhere: see
  `secops_sysmon` under Added.

  See [Field mappings](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md#program-file-and-file-name-fields).
- Registry rename rules convert, and look for the old name where Google stores it. `category: registry_rename` had no
  registry field mappings, so a rule for it that used `TargetObject` or `NewName` failed with `InvalidUDMFieldError`
  ([#68](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/68)), and `TargetObject` was always
  written as `target.registry.registry_key`, the field of the new name on a rename
  ([#69](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/69)). In a registry rename rule it is
  `src.registry.registry_key`. Which rules those are is under
  [Registry renames](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md#registry-renames).
- `ServiceName` is `target.application`, where Google's
  [WINEVTLOG parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog) page puts a
  service's name for events such as 4697 and 7045. 1.0.0 mapped it to `target.process.file.names`, a field for file
  names ([#58](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/58)).

### Added

- A documentation page about
  [writing your own pipeline](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/custom-pipelines.md): when
  you need one, when it runs, and examples
- A rule that names a product searches only that product's logs
  ([#114](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/114)), and `secops_udm` maps the fields of
  that product's log ([#127](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/127)). GitHub is the
  first product: a rule with `product: github` gets `metadata.log_type = "GITHUB"` in front of its query, and `action`,
  `actor`, `actor_ip`, `actor_location.country_code`, `user`, `org`, `repo`, `user_agent`, `oauth_application` and
  `hashed_token` are mapped. `prepend_metadata=false` leaves out the log type condition, the condition on the
  kind of log that a Zeek rule has, the one on the name an EDR product gives the event, and the event type filter. Rules
  for operating systems, categories and services get no log type condition. The mappings follow Google's parser page.
  See [Products](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/products.md).
- Rules for OneLogin, Cisco Duo and FortiGate search only that product's logs and have their fields mapped
  ([#132](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/132),
  [#130](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/130)): `product: onelogin` with
  `service: onelogin.events` (`event_type_id`), `product: cisco` with `service: duo` (`event_type` and `reason`, Duo's
  authentication logs only) and `product: fortigate` with `service: event` (`action` and `cfgpath`). The mappings follow
  Google's parser pages and haven't been checked on real events.
- Rules for Okta and Microsoft Entra ID search only that product's logs and have their fields mapped
  ([#121](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/121),
  [#122](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/122),
  [#123](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/123)): `product: okta` with
  `service: okta`, and `product: azure` with `service: auditlogs` or `signinlogs`. Sign-in rules search both of
  Google's sign-in log types, and only `userAgent` and `ClientApp` are mapped there. The sign-in mappings haven't
  been checked on real events. For many of the fields of these rules that can't be mapped, and for `riskEventType` in
  `riskdetection` and `pim` rules, the error says why. See
  [Products](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/products.md).
- Rules with `category: firewall` convert whichever firewall recorded the events
  ([#210](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/210),
  [#211](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/211),
  [#212](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/212),
  [#213](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/213)). 1.0.0 had no mapping for their
  fields. `src_ip`, `src_port`, `dst_ip` and `dst_port` are mapped. `action` and `blocked` become a condition on whether
  the traffic was let through: `action: accept` and `blocked: false` are `security_result.action = "ALLOW"`, and
  `action: deny` and `blocked: true` look for `BLOCK` or `FAIL`. An `action` that isn't a known word is searched for in
  `security_result.action_details`. `username` is an error that says why. See
  [Firewall rules](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md#firewall-rules).
- The fields of rules with `category: dns`, `proxy` or `webserver` are mapped
  ([#227](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/227),
  [#228](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/228),
  [#229](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/229),
  [#235](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/235),
  [#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)). 1.0.0 had no mapping for most of
  their fields. SecOps has one field for the URL, so most conditions on a path, a query string or a file extension
  become a pattern that finds it in `target.url`, whether that holds a full URL, one without the scheme or only the
  path: `c-uri: /a.php` is `target.url = /^([a-z]+:\/\/)?[^\/?]*\/a\.php$/ nocase`. Web server rules search
  `NETWORK_CONNECTION` events as well as `NETWORK_HTTP`. In proxy rules, `cs-bytes` is `network.sent_bytes` and
  `sc-bytes` is `network.received_bytes`. `cs-cookie`, `cs-version` and `cs-content-type`, and in web server rules
  `cs-host`, `cs-bytes`, `sc-bytes`, `time-taken`, `c-win32-status`, `date` and `time`, are errors that say why. See
  [DNS, proxy and web server rules](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/web-and-dns-rules.md).
- Rules for Zeek search only Zeek's logs with the log type `BRO_JSON`, and only the kind of log that the rule names, and
  the fields that the Products page lists are mapped
  ([#129](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/129),
  [#235](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/235)): `product: zeek` with
  `service: conn`, `dce_rpc`, `dns`, `http`, `kerberos`, `rdp`, `smb_files` or `x509`. For example, a rule with
  `service: dns` gets `metadata.log_type = "BRO_JSON" AND metadata.product_event_type = "dns"` in front of its query.
  These rules get no event type filter, unless they set their own `event_types`. For the fields `Z`,
  `client_header_names` and `request_body_len`, the error says why they aren't mapped. See
  [Products](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/products.md#zeek).
- Network flow logs are searched ([#232](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/232),
  [#235](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/235)). Rules with `category: firewall` and
  rules with `service: netflow` search `NETWORK_CONNECTION` and `NETWORK_FLOW` events. In a `service: netflow` rule,
  `source.ip`, `source.port`, `source.bytes`, `destination.ip`, `destination.port` and `destination.bytes` are mapped,
  unless the rule names a product with mappings of its own. See
  [Network flow logs](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md#network-flow-logs).
- Rules with `category: network` and `service: connection` or `service: dns` convert with the fields that Sigma's
  taxonomy gives them ([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)). 1.0.0 had no
  mapping for them. Connection rules search `NETWORK_CONNECTION` and `NETWORK_FLOW` events, and DNS rules `NETWORK_DNS`
  events. `dns.header.flags` becomes a condition on a field for each flag: `[AA, TC]` is
  `(network.dns.authoritative = true OR network.dns.truncated = true)`. `event.duration`, `network.type`,
  `network.state` and `network.history` are errors that say why. The mappings follow Google's parser pages and haven't
  been checked on real events. See
  [Network connections and DNS messages](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md#network-connections-and-dns-messages).
- The other fields that Sysmon writes for its events, such as `RuleName`, `LogonId`, `SourceUser`, `TargetFilename`,
  `Version` and the WMI fields, convert in rules about the events for which Google's parser page places them
  ([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)). A process GUID gets the `SYSMON:`
  that the parser stores it with. Fields that the page splits or doesn't place are errors that say why. So is `UtcTime`,
  and so are `LogonId`, `LogonGuid` and `TerminalSessionId` in other rules, except `LogonGuid` in rules with the
  `authentication` field mappings, such as `service: security` with `EventID: 4624`. The fields that every
  Windows log has, such as `Computer`, aren't part of this
  ([#239](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/239)). See
  [Sysmon](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/sysmon.md).
- Image load, driver load, process access, remote thread and file description fields convert
  ([#108](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/108)). 1.0.0 had no mapping for them.
  With `secops_udm` alone, `ImageLoaded`, `SourceImage` and `TargetImage` are mapped, and `Description`, `Product` and
  `Company` in process creation rules. The `secops_sysmon` pipeline also maps `PipeName`, `FileVersion`, `Signed`,
  `Signature`, `SignatureStatus`, `CallTrace` and the `Start*` fields to where Google's parser for Sysmon stores them.
  `GrantedAccess` stays an error, with the reason. The mappings follow Google's parser pages and haven't been checked
  on real events. See
  [Field mappings](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md) and
  [Sysmon](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/sysmon.md).
- `ScriptBlockText` is mapped to `target.process.command_line` and `ImagePath` to `target.process.file.full_path`, so
  PowerShell script rules and service installation rules that test them convert. 1.0.0 had no mapping for either. A
  `ps_script` rule has no event type filter, so it can also find an ordinary process's command line. The mappings
  follow Google's parser page and haven't been checked on real events
  ([#58](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/58)). See
  [Limitations](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/limitations.md).
- The `secops_sysmon` pipeline, for events recorded by Sysmon for Windows
  ([#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109)). It maps the fields that Google's
  parser for Sysmon stores in other places than `secops_udm` looks in: `OriginalFileName` in process creations, `Image`
  in pipe events, `CurrentDirectory`, `Initiated`, `ParentUser` and `User`, whose value is split into a domain and a
  name. `QueryStatus` is an error that says what to write instead. Use it together with `secops_udm`
  (`-p secops_sysmon -p secops_udm`). For rules with `product: windows` and `service: sysmon`, `secops_udm` makes the
  same changes by itself. The mappings follow Google's parser page and haven't been checked on real Sysmon events. See
  [Sysmon](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/sysmon.md).
- The `secops_defender` pipeline, for events recorded by Microsoft Defender for Endpoint
  ([#215](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/215)). It maps the fields that Google's
  parser for Defender stores in other places than `secops_udm` looks in, such as `IntegrityLevel` in process creations,
  and searches `Image` there in both fields that the parser may store it in. In registry rules, a condition on
  `TargetObject` or `NewName` searches the key and the name of the value as one path, joined with `strings.concat`, in
  every spelling of the root (`HKLM`, `HKEY_LOCAL_MACHINE` and others) and with `ControlSet001` for `CurrentControlSet`.
  `Details` searches `DWORD (0x00000004)` as `4` and `(Empty)` as no data. A field that Defender doesn't log, or logs in
  another form than Sigma rules expect, such as `LogonId`, is an error that says why. The pipeline searches the event
  types that Google's parser gives Defender's events, on every operating system. Rules in the categories
  `create_remote_thread`, `pipe_created` and `wmi_event` also search for Defender's own name for the event, such as
  `security_result.summary = "NamedPipeEvent"`, because the parser gives their event type to more than 20 kinds of
  event. Rules in the categories `raw_access_thread`, `process_tampering` and `file_executable_detected` are errors,
  because Defender has no such event. A rule's own `event_types` wins over all three. Use it together with `secops_udm`
  (`-p secops_defender -p secops_udm`), and not with `secops_sysmon`. The mappings follow Google's parser page and
  haven't been checked on real Defender events. See
  [EDR pipelines](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/edr-pipelines.md).
- The `secops_crowdstrike` pipeline, for events recorded by CrowdStrike Falcon
  ([#214](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/214)). It covers Google's parser for
  Falcon both before and after the change of its mappings announced for 10 December 2026: a field that moves, such as
  `TargetFilename`, is searched in the old UDM field and the new one. Like `secops_defender`, it maps the fields that
  the parser stores elsewhere, converts registry paths and data, and refuses the fields and categories for which it has
  no confirmed field or event, such as `ParentUser`, `QueryStatus` and rules in the category `pipe_created`. `LogonId`
  is converted to the forms that the events can have, such as `SYSTEM` or `999` for `0x3e7`. Import hashes are searched
  in `target.process.file.pe_file.imphash`, and in `driver_load` rules also in
  `target.file.pe_file.imphash`. The pipeline searches the event types of Falcon's events or, where the type changes or
  isn't known, Falcon's own names for them, such as `metadata.product_event_type = "DriverLoad"`. The paths
  in the events have the name of a device in place of a drive letter, so in fields that hold a file path, such as
  `Image`, `C:\Windows\` is searched as `\Device\HarddiskVolume`, a number and `\Windows\`, whatever the letter, and
  `\\server\share\` as `\Device\Mup\server\share\`. `|re` patterns with a drive or a network path are refused there. In
  a `process_creation` rule, a `User` value that stands for a system account of Windows, such as `NT AUTHORITY\SYSTEM`
  or `AUTHORI` with `|contains`, is searched as the account's security identifier, such as `S-1-5-18`, in
  `principal.user.windows_sid`, and a name without a domain in `principal.user.userid`. Any other value of `User` is
  refused. Use it together with `secops_udm` (`-p secops_crowdstrike -p secops_udm`), and not with `secops_sysmon` or
  `secops_defender`. Some of the mappings were checked on real events, and the others follow Google's pages. See
  [EDR pipelines](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/edr-pipelines.md).
- `not` in front of a data table or reference list lookup, which a pipeline's `query_expression_placeholders` step
  writes for a `|expand` placeholder, is converted on a field that holds one value
  ([#119](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/119)). On a field that can hold several
  values, such as `target.ip`, a data table lookup that every event must pass, as in `selection and not filter`, becomes
  a join with the table in a YARA-L rule, which leaves out an event when any of its values is in the table
  ([#195](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/195)). Anywhere else on such a field, and
  with any other text, `not` in front of a lookup is an error. See
  [Data table and reference list lookups](docs/data-tables.md).
- The backend option `prepend_metadata`, so sigma-cli can leave out the `metadata.event_type` filter, the
  `metadata.log_type` condition and the conditions on the kind of Zeek log and on an EDR product's name for the event
  with `-O prepend_metadata=false`. It wins over the argument of `secops_udm_pipeline()`
  ([#117](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/117),
  [#114](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/114),
  [#129](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/129)).
- Sigma correlation rules convert to YARA-L rules with a `match:` section
  ([#97](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/97)): `event_count`, `value_count`,
  `value_sum`, `value_avg`, `value_median`, `temporal` and `temporal_ordered`. A temporal condition can need every
  referenced rule, any one of them, or a mix such as `a and (b or c)`, and `temporal_ordered` also converts
  `a and not b`: no `b` within the timespan after `a`, or before it, as the order of the rules says
  ([#173](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/173)). `value_percentile`, `not` in
  `temporal`, "at least 2 of 3", `or` between anything but rule names, correlations of correlations, group-by fields
  that stand for several UDM fields (such as `ComputerName`, or `TargetObject` with `secops_defender`) or for a part of
  the URL (such as `cs-uri-stem`), more than 20 group-by entries, processing pipelines that rearrange a rule's `fields`
  or refuse unknown names, and the `default` format are refused. See
  [Correlation rules](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/correlation-rules.md).
- Map fields with a key, such as `additional.fields["key"]` and `target.labels["key"]`, can be used in rules,
  correlation rules and your own pipelines, in both formats
  ([#111](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/111)). They are written as text fields
  that hold one value. Of the package's own mappings, those for Sysmon and for some
  [products](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/products.md) use them. See
  [Map fields](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/map-fields.md).
- `|fieldref`, which compares two fields of one event, converts in both formats
  ([#118](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/118)). `User|fieldref: ParentUser`
  in a `process_creation` rule is
  `(target.user.userid = principal.user.userid nocase AND target.user.userid != "")`, and `not` and `|neq` also find
  events where either field isn't set. Fields that don't hold text, grouped fields, fields that can hold several values,
  fields for a part of the URL (such as `cs-uri-stem`), two Sigma fields that map to one UDM field (such as
  `ParentImage` and `ParentProcessImage` in a `process_creation` rule), and `|contains`, `|startswith`, `|endswith`,
  `|windash` and `|base64offset` with `|fieldref` are refused. See
  [Usage](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/usage.md#comparing-two-fields).
- YARA-L rules have an `outcome:` section between `events:` and `condition:`
  ([#116](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/116)). It holds `$risk_score`, from
  the rule's `level` (critical 90, high 80, medium 50, low 20, informational 1: the lowest score of the range Google
  recommends for the band with the same name), and one `$field_<name> = array_distinct($event1.<UDM field>)` line
  for each field the rule lists in `fields`, in the rule's order, up to Google's limit of 20 outcome variables and
  with variable names of at most 64 characters. Outcome field kinds: written for string, number and enum fields;
  left out for bool, message, grouped, other and unmapped fields. A
  SecOps tenant compiles `array_distinct` on an enumerated field and rejects it on a true/false field, so true/false
  fields are left out ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). Only a level
  pySigma holds as one of its five `SigmaLevel` values gets a `$risk_score`; a rule with no `level`, or with a level
  held as text (an unknown level kept with `collect_errors=True`, or text such as `"high"` assigned to a parsed
  rule), gets none. A rule with nothing to write gets no `outcome:` section. The `default` format has no `outcome:`. See
  [Usage](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/usage.md#yara-l-rule-layout).
- `SECURITY.md`, `CHANGELOG.md` and `AGENTS.md`.
- `utils/compare_conversions.py`, for checking that a change doesn't alter the generated queries.
- `utils/compare_udm_schemas.py`, for reviewing a regenerated UDM schema: it lists every field name, enumerated type
  and value that one schema accepts and the other doesn't, and each enumerated type whose first value changed.
- `utils/docs_tables.py`, which reads the headings and tables of Google's documentation pages for the generator.

## 1.0.0 (2025-11-28)

Released by AttackIQ as `pysigma-backend-secops`.

- Support for pySigma 1.0. Requires pySigma 1.x and Python 3.10 or newer.

## 0.1.4 (2024-11-06)

- Fixed parenthesis grouping for conditions.

## 0.1.3 (2024-11-04)

- Negated conditions are written with `!=` instead of `NOT`.

## 0.1.2 (2024-11-01)

- Added hash-algorithm and grandparent field mappings.
- Fixed escaping in regular expressions and value lists, escaped forward slashes, and removed leading and trailing
  `.*` from regular expressions.

## 0.1.1 (2024-10-28)

- Fixed the YARA-L output format when used through sigma-cli.

## 0.1.0 (2024-10-25)

- Added the YARA-L 2.0 output format.
- Added `metadata.event_type` mappings, grouped UDM fields, and the `prepend_metadata` pipeline option.

## 0.0.2 (2024-10-17)

- First release on PyPI.
