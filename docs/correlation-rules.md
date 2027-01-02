# Correlation rules

A [Sigma correlation rule](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
looks at several events over time, for example "10 failed logons from one address in 5 minutes". The backend converts
one to a single YARA-L rule that groups events with a `match:` section. It converts correlation rules only to YARA-L:
the `default` format refuses them, because the backend doesn't write them as UDM searches.

## Converting a correlation rule

The correlation rule and the rules it refers to (its base rules) must be converted together. Put them in one file as
separate YAML documents, or give sigma-cli every file in one command. Choose the `yara_l` format:

```bash
sigma convert -t secops -p secops_udm -f yara_l brute_force.yml
```

`brute_force.yml`:

```yaml
title: Failed logon
name: failed_logon
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
fields:
    - TargetUserName
---
title: Many failed logons from one address
correlation:
    type: event_count
    rules:
        - failed_logon
    group-by:
        - principal.ip
    timespan: 5m
    condition:
        gte: 10
level: high
```

The output:

```text
rule many_failed_logons_from_one_address {
  meta:
    rule_name = "Many failed logons from one address"
    severity = "High"

  events:
    $event1.metadata.event_type = "USER_LOGIN"
    $event1.metadata.product_event_type = "4625" nocase
    $group_principal_ip = $event1.principal.ip

  match:
    $group_principal_ip over 5m

  outcome:
    $risk_score = max(80)
    $field_target_user_userid = array_distinct($event1.target.user.userid)

  condition:
    #event1 >= 10
}
```

In Python, pass the whole collection to `convert()`:

```python
from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline

# The correlation rule and the rules it refers to, in one collection
with open("brute_force.yml") as file:
    rules = SigmaCollection.from_yaml(file.read())

backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())
for yara_l_rule in backend.convert(rules, output_format="yara_l"):
    print(yara_l_rule)
```

With sigma-cli's `-s` option, a correlation rule that can't be converted is skipped and listed, like any other rule.

## What each type becomes

Every correlation rule gets the same kind of `match:` section: one variable for each `group-by` entry, over the
rule's `timespan`. The types differ in what `condition:` checks.

| Sigma type | What the YARA-L rule writes |
| --- | --- |
| `event_count` | `#event1 >= 10` for `gte`, `#event1 > 10` for `gt`; `$event1 and #event1 < 10` and so on for `lt`, `lte`, `eq` and `neq` |
| `value_count` | `$value_count = count_distinct($event1.<field>)` in `outcome:`, and `$event1 and $value_count >= 100` |
| `value_sum` | `$value_sum = sum($event1.<field>)`, compared in the same way |
| `value_avg` | `$value_avg = window.avg($event1.<field>, true)`, compared in the same way |
| `value_median` | `$value_median = window.median($event1.<field>, true)`, compared in the same way |
| `temporal` | one event variable for each base rule, joined by the group variables, and `$event1 and $event2`; base rules joined with `or` share one event variable |
| `temporal_ordered` | as `temporal`, plus a line that compares the times of each two neighboring events; a rule after `not` gives `$event1 and !$event2` |

`value_percentile` can't be converted, because YARA-L has no percentile function. `value_median` is the 50th
percentile.

The four types that look at a field's values also add a line to `events:` that leaves out events without the field,
`$event1.<field> != ""` for text and `!= 0` for a number (see [Limits](#limits)).

## Temporal correlations

This rule finds a logon followed within 10 minutes by a `whoami` command of the same user. The Windows logon event
and the process event name the user with different Sigma fields, so `aliases` gives one group name to both:

```yaml
title: Logon
name: logon
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
    condition: selection
---
title: Whoami
name: whoami
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: whoami
    condition: selection
fields:
    - CommandLine
---
title: Logon followed by whoami
correlation:
    type: temporal_ordered
    rules:
        - logon
        - whoami
    group-by:
        - account
    aliases:
        account:
            logon: TargetUserName
            whoami: User
    timespan: 10m
level: medium
```

The output:

```text
rule logon_followed_by_whoami {
  meta:
    rule_name = "Logon followed by whoami"
    severity = "Medium"

  events:
    $event1.metadata.event_type = "USER_LOGIN"
    $event1.metadata.product_event_type = "4624" nocase
    $group_account = $event1.target.user.userid
    $event2.metadata.event_type = "PROCESS_LAUNCH"
    $event2.target.process.command_line = /whoami/ nocase
    $group_account = $event2.target.user.userid
    $event1.metadata.event_timestamp.seconds <= $event2.metadata.event_timestamp.seconds

  match:
    $group_account over 10m

  outcome:
    $risk_score = max(50)
    $field_target_process_command_line_event2 = array_distinct($event2.target.process.command_line)

  condition:
    $event1 and $event2
}
```

The order of `temporal_ordered` is the order of `rules`. If a rule has no `rules`, it is the order of the names in its
condition.

### Conditions

Without a condition, every base rule must match. A condition can be a number of rules or an expression that names all
the rules:

| Condition | Example for the rules `a`, `b` and `c` | Event variables |
| --- | --- | --- |
| every rule must match | `a and b and c`, or a number only all of them meet, such as `gte: 3` | one for each rule |
| any one rule is enough | `a or b or c`, or a number any of them meets, such as `gte: 1` (`temporal` only) | one for all the rules |
| a mix: parts joined with `and`, each a rule or several rules joined with `or` | `a and (b or c)` | one for each part |
| one part must match, and other rules must not (`temporal_ordered` only) | `a and not b`, `a and not (b or c)`, `(a or b) and not c` | one for the part that must match, one for all the rules after `not` |

Rules joined with `or` share one event variable, as several base rules of an `event_count` do. With the logon and
process rules above and a network rule named `smb` (`DestinationPort: 445`), this condition finds a logon followed by
either of the other two:

```yaml
    type: temporal_ordered
    rules:
        - logon
        - whoami
        - smb
    condition: logon and (whoami or smb)
```

The lines for the second event, when the rules group by `principal.ip`:

```text
((($event2.metadata.event_type = "PROCESS_LAUNCH") AND ($event2.target.process.command_line = /whoami/ nocase)) OR (($event2.metadata.event_type = "NETWORK_CONNECTION") AND ($event2.target.port = 445)))
$group_principal_ip = $event2.principal.ip
```

- **In `temporal_ordered`, a group of rules joined with `or` takes one place in the order,** so its rules must be next
  to each other in `rules`. With `logon and (whoami or smb)`, `[logon, whoami, smb]` and `[smb, whoami, logon]` work
  and `[whoami, logon, smb]` is refused. A condition without `not` that any one of several rules meets, such as
  `gte: 1` or an `or` of all the rules, leaves nothing to put in order and is refused: use `temporal`.
- **`or` works between rule names only.** `(a and b) or c` is refused, because SecOps accepts `or` between events only
  in a rule with two events ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), check C6).
  No condition is rewritten to an equal one: write a correlation rule for each side of such an `or` instead.

### Rules that must not match

In a `temporal_ordered` rule, `not` finds an event that isn't followed, or preceded, by another within the `timespan`.
This rule finds a logon with no `whoami` command of the same user in the 10 minutes after it, with the base rules
above:

```yaml
title: Logon not followed by whoami
correlation:
    type: temporal_ordered
    rules:
        - logon
        - whoami
    group-by:
        - account
    aliases:
        account:
            logon: TargetUserName
            whoami: User
    timespan: 10m
    condition: logon and not whoami
level: medium
```

The sections after `meta:`:

```text
  events:
    $event1.metadata.event_type = "USER_LOGIN"
    $event1.metadata.product_event_type = "4624" nocase
    $group_account = $event1.target.user.userid
    $event2.metadata.event_type = "PROCESS_LAUNCH"
    $event2.target.process.command_line = /whoami/ nocase
    $group_account = $event2.target.user.userid

  match:
    $group_account over 10m after $event1

  outcome:
    $risk_score = max(50)

  condition:
    $event1 and !$event2
```

- **The order of the rules says which time `not` covers.** When the rules after `not` come after the others in `rules`
  (as here), it is the `timespan` after the event that must exist, written `after $event1`. When they come before the
  others, it is the `timespan` before that event, written `before $event1`. An event on the other side doesn't count:
  the rule above also reports a logon that comes just after a `whoami`. If a rule has no `rules`, the order is the one
  of the names in its condition, so `logon and not whoami` and `not whoami and logon` cover different times.
- **All the rules after `not` must be on one side.** With `a and not (b or c)`, `[a, b, c]` and `[b, c, a]` work and
  `[b, a, c]` is refused, because a YARA-L window covers one side of an event only.
- **`temporal` refuses `not`,** because it has no order that says when the missing event would come.
- **Exactly one part without `not`** must be in the condition. `a and b and not c` and `not a` are refused.
- **Detections come at least an hour later.** Google's
  [condition section page](https://docs.cloud.google.com/chronicle/docs/yara-l/condition-syntax) says: "For
  non-existence queries, the detection engine adds a 1 hour delay to the expected latency (based on the query's run
  frequency) to allow for late-arriving data."
- **An event without a value for a group-by field doesn't count as present.** SecOps can't tell which group it belongs
  to, so a `whoami` event with no user doesn't stop the rule above from reporting a logon.
- **One event that matches both sides isn't reported** when `not` covers the time after it. In `a and not b`, with `b`
  listed after `a`, an event that matches both counts as the unwanted `b`. For example, with a rule for any logon
  and another for logons of `admin`, `any_logon and not admin_logon` doesn't report a logon of `admin`, even when no
  other event follows it. A SecOps tenant showed this for `after $event1`: the window includes the timestamp of the
  event it is tied to, so a `b` event with the same timestamp as the `a` event counts too
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), check C16). It wasn't tested for
  `before $event1`.
- **Only the event that must exist has outcome variables,** and the `meta:` `fields` line names only its fields.
- **Both sides were checked on a SecOps tenant** with three events of one host about a minute apart: the first and last
  matched `$event1` and the middle one `$event2`. With `over 5m after $event1` the rule reported only the last event,
  and with `over 5m before $event1` only the first, as it should
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), checks C13 and C15). The form
  is the one in Google's
  [example of a missing event](https://docs.cloud.google.com/chronicle/docs/yara-l/yara-l-2-0-examples), "Detection of
  missing sequential events".

## Group-by fields

Each `group-by` entry becomes one variable in the `match:` section, so it must stand for one UDM field. An entry can
be a Sigma field (mapped as in a base rule), a UDM field such as `principal.hostname`, or a name defined in `aliases`.
The field must hold text, a whole number or one of a fixed list of names. A rule can have at most 20 entries.

A variable's name can have at most 64 characters. It is `group_` and the entry's name in lower case, with each run of
characters other than ASCII letters, digits and `_` replaced by one `_` (and `_2` and so on added when two entries
would get the same name). For a longer name, group by a short name defined in `aliases`.

Some Sigma fields map to a [grouped field](grouped-fields.md), a name that stands for several UDM fields, and a
YARA-L rule has no single field for it. These are refused. Which Sigma fields map to a grouped name depends on the log
source (see [Field mappings](field-mappings.md)): `ComputerName` and `Hostname` usually do, and so do `User` and
`IpAddress` for some log sources. The Windows security rule above accepts `principal.ip` or `IpAddress`, and grouping
it by `ComputerName` gives this error:

```text
The group-by field 'ComputerName' (in the rule 'failed_logon') maps to 'hostname', which covers several UDM fields
(intermediary.hostname, observer.hostname, principal.asset.hostname, principal.hostname, src.asset.hostname,
src.hostname, target.asset.hostname, target.hostname), and a YARA-L rule needs one field here. Use one of them in
group-by, or in aliases, such as principal.hostname
```

Fix it by writing the UDM field you mean:

```yaml
    group-by:
        - principal.hostname
```

or by naming a field for each base rule in `aliases`:

```yaml
    group-by:
        - host
    aliases:
        host:
            failed_logon: principal.hostname
```

Several examples in the Sigma specification group by `ComputerName` or `User`, and its
[failed-logins example](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md#failed-logins-followed-by-successful-login)
also nests one correlation inside another. With this backend's field mappings, those group-by entries are refused for
most log sources, and nested correlations are always refused.

When an event holds several values in a group-by field, such as `target.ip`, each value is a group of its own. Google's
[repeated fields page](https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields) says that a variable in the
`match:` section takes each value of the field in turn. A base rule's condition on the same field chooses events, not
values, so it doesn't limit the groups. For example, this base rule grouped by `DestinationIp`

```yaml
detection:
    selection:
        DestinationIp: 10.0.0.1
    condition: selection
```

gives these lines:

```text
any $event1.target.ip = "10.0.0.1" nocase
$group_destinationip = $event1.target.ip
```

An event whose `target.ip` holds `10.0.0.1` and `10.0.0.2` counts in the group of `10.0.0.1` and in the group of
`10.0.0.2` ([#179](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/179)). The field that a
`value_count`, `value_sum`, `value_avg` or `value_median` condition names works the same way: a base rule's condition on
that field doesn't limit which of an event's values are used. A comparison that adds `field != 0` can limit both (see
[Google SecOps limitations](limitations.md)).

In a `temporal` or `temporal_ordered` rule, one entry can stand for a different UDM field in each event variable, as
`account` does above, but the fields must be of a kind that can be equal: all text, all whole numbers, or all with the
same list of names. Base rules that share an event variable need one field: an entry must be the same UDM field in all
the rules joined with `or` (or in all the rules, when any one is enough), and in all the rules after `not`. The other
types look at all their base rules'
events together, so there an entry (and the condition's `field`) must be the same UDM field in every base rule.

## Several base rules, meta and outcome

- **Several base rules in a count or value type** share `$event1`. Their queries are joined with `OR` on one
  `events:` line, each with its own event type, with its own log type (and kind of log, for Zeek) when it names a
  [product](products.md), and with the product's name for the event when an [EDR pipeline](edr-pipelines.md) adds one:

  ```text
  ((($event1.metadata.event_type = "USER_LOGIN") AND ($event1.metadata.product_event_type = "4625" nocase)) OR (($event1.metadata.event_type = "USER_LOGIN") AND ($event1.metadata.product_event_type = "4771" nocase)))
  ```

- **`generate`:** by default only the correlation rule is written. With `generate: true` in the `correlation` section,
  each base rule is also written as its own YARA-L rule.
- **`meta:` and `level`** come from the correlation rule only. Its `level` gives `$risk_score`, written as
  `max(<score>)`, with the scores in [Risk scores](usage.md#risk-scores). Without a `level` there is no
  `$risk_score` line.
- **`fields`:** `outcome:` lists the distinct values of the fields named by each base rule and by the correlation
  rule, except the group-by fields, which are in every result, and the fields of an event that must not exist. In a
  rule with several events, a variable's name ends with its event, such as `_event2`. The `meta:` `fields` line lists
  only the correlation rule's own fields. Only the first 100 of them (a repeated name counts once) are mapped to UDM
  fields. Any others stay at the end of the `meta:` line as the rule names them, without `$event1.`, and aren't in
  `outcome:`. The field kinds that can be written, and the limit of 20 outcome variables, are as for any rule (see
  [Usage](usage.md#yara-l-rule-layout)).

## What is refused

Each of these raises an error that says why. Most errors about the condition of a `temporal` or `temporal_ordered` rule
also list conditions that convert:

- the `default` output format;
- `value_percentile`;
- a `temporal` condition with `not`, and a `temporal_ordered` one with `not` in front of anything but a rule or several
  rules joined with `or`, with no part or several parts that must match, or with rules after `not` on both sides of the
  part that must match;
- a `temporal` or `temporal_ordered` condition that needs some but not all of the rules, such as `gte: 2` of three,
  that needs a number of rules not to match, such as `eq: 1`, or that is met by some numbers of matching rules and not
  by others, such as `neq: 2` of three;
- `or` between anything but rule names, and a rule named twice, except a rule on its own that is repeated with `and`;
- in `temporal_ordered`, a condition without `not` that any one of several rules meets, and rules joined with `or`
  that aren't next to each other in the order;
- no `group-by`, more than 20 `group-by` entries, or an entry whose variable name would be longer than 64 characters
  (see [Group-by fields](#group-by-fields));
- field names with more than 10,000,000 characters in all. For each base rule, this counts the fields `group-by` and the
  condition name (for an alias, the field it stands for) and the first 100 of `fields`, each with `$event1.` in front.
  A name in both groups counts twice;
- a correlation of correlations, the same rule listed twice, or an `event_types` key on the correlation rule (set it
  on the base rules);
- a base rule that failed to convert or has no query, or whose query a conversion callback changed;
- a base rule that
  [leaves out events with a data table](data-tables.md#exclusions-on-a-field-that-can-hold-several-values) on a field
  that can hold several values, because it needs a `match:` section of its own;
- a group-by or condition field that isn't a UDM field, is a grouped name, maps to several fields (such as
  `TargetObject` with an [EDR pipeline](edr-pipelines.md#registry-keys-and-values), or `TargetFilename` with
  [`secops_crowdstrike`](edr-pipelines.md#falcon-fields-stored-elsewhere)), or has a kind that
  can't be used (a group-by field that holds true or false, a decimal number, a time or other fields; a counted field
  that isn't text or a number, or for a sum, average or median, not a number);
- a group-by or condition field that is only a part of the URL in a proxy or web server rule, such as `cs-uri-stem`,
  because SecOps stores the whole URL in one field (see
  [Conditions on the URL](web-and-dns-rules.md#conditions-on-the-url));
- an alias used as the condition's `field`, or a condition that names more than one field;
- a threshold that is negative or has a fraction, or that no group of events can meet;
- a `timespan` outside the limits below;
- a query expression from your own processing pipeline that names a YARA-L variable other than the event it is
  written for;
- any correlation rule, when a step of your own processing pipeline rearranges a base rule's `fields` list or refuses
  names it doesn't know (see [Your own pipeline](#your-own-pipeline));
- a correlation rule object that was converted before. In Python, load the rules again for each conversion.

## Your own pipeline

To find the UDM field of a `group-by` entry, the condition's `field` and the correlation rule's own `fields`, the
backend adds these names to the `fields` list of a copy of each base rule and runs the whole processing pipeline on the
copy. It puts marker names between them, so it can tell what each name became. Field mappings of your own work as they
do for the base rule. These steps can't be used on the base rules of a correlation rule, and the error names the base
rule:

- a step that changes the `fields` list as a whole, such as pySigma's `set_field`, or one that sorts the names, drops
  repeated ones or rewrites every name, for example to title case (adding a prefix to every name works);
- a step that raises an error for a name it doesn't know, such as a field mapping with `strict: true` for every field.
  A step of your own that raises something other than a pySigma error, such as a `KeyError`, ends the conversion with
  that error, which shows a name that starts with `secops_field_lookup_marker`.

**Postprocessing steps don't reach the base rules inside a correlation rule.** pySigma puts a base rule's query into the
correlation rule before those steps run. So a postprocessing step limited to ordinary rules (`is_sigma_rule`) that adds
a filter such as `$event1.metadata.log_type = "WINEVTLOG" AND` to the query text changes a base rule's own output, with
`generate: true`, but the filter is missing from the correlation rule, and there is no error. A postprocessing step that
also changes the correlation rule's text is refused. Add the filter with a processing step instead, such as pySigma's
`add_condition`, which works in both:

```yaml
name: Only Windows logs
priority: 5
transformations:
    - type: add_condition
      conditions:
          metadata.log_type: WINEVTLOG
```

## Limits

- **Thresholds are whole numbers.** `0.5` is refused. A SecOps tenant compiled `> 500` and rejected `> 500.5` and
  `> 500.0` ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), checks T5 and C5). A rule
  that says `500.0` still converts, because pySigma reads it as 500.
- **Windows overlap.** Google's
  [windowing page](https://docs.cloud.google.com/chronicle/docs/yara-l/windowing-logic) says queries with a `match:`
  section "use hop windows to correlate multiple events over time", which are fixed, overlapping time intervals. Only a
  rule with `not` has another kind, a window that starts or ends at one event (see
  [Rules that must not match](#rules-that-must-not-match)).
- **Windows are whole minutes, from 1 minute to 48 hours.** A `timespan` in seconds must be a multiple of 60. Google's
  [match section page](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax) gives "Min: `1m` / Max:
  `48h`".
- **`lt`, `lte` and `eq` need at least one event.** YARA-L reports only on events that happened, so a condition only
  zero events could meet, such as `lt: 1`, is refused. Google's
  [condition section page](https://docs.cloud.google.com/chronicle/docs/yara-l/condition-syntax) requires that "at
  least one UDM event must exist".
- **Events without the field are skipped.** `value_count`, `value_sum`, `value_avg` and `value_median` leave out
  events where the field is missing or empty, or 0 for a number, because SecOps can't tell a missing number from 0.
  A field that really holds 0 is left out too. Without this, `value_count` would count "not set" as a value: Google's
  [statistics page](https://docs.cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search)
  says that `count_distinct` "counts the default zero value as an additional item".
- **The median of an even number of values is one of the middle two,** not their mean. Google's
  [functions page](https://docs.cloud.google.com/chronicle/docs/yara-l/functions) says of `window.median`: "If there are
  2 median values, only 1 will be non-deterministically chosen as the return value." So a `value_median` rule whose
  threshold lies between those two values may match or not.
- **Events without a group-by field never form a group,** so they are not counted. Google's
  [match section page](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax) says SecOps "implicitly
  filters out zero values for all placeholders that are used in the match section", which are `""`, 0 and an enum's
  first value.
- **Group values that differ only in letter case:** it isn't known whether SecOps groups or joins events whose values
  differ only in that way, such as `Alice` and `alice`
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), check C9).
- **Events in the same second** match `temporal_ordered` in either order, except with `not` (see
  [Rules that must not match](#rules-that-must-not-match)).
- **One event can satisfy both sides.** No line requires `$event1` and `$event2` to be different events, so an event
  that matches two base rules can satisfy both.
- **Compiling isn't detecting.** Except for a rule with `not` (see
  [Rules that must not match](#rules-that-must-not-match)), tenant checks so far show that these forms compile
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55), the T and C checks), not that they
  find the right events. Test a converted rule on your own data.
