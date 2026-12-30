# Numeric and boolean fields

Some UDM fields hold a number: `int32`, `int64`, `uint32`, `uint64`, `float` or `double` in the bundled UDM schema,
such as `target.port` (Sigma's `DestinationPort`). Google's search syntax reference says "Integers and port numbers
are written as literal digits without double quotes"
([search-syntax-reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference)), and
on a Google SecOps tenant a quoted value and a regular expression on a numeric field are both rejected
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55),
[#83](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/83)). So on a numeric field the backend
writes every condition as `field <operator> <number>`, never quoted, never a regular expression and never with
`nocase`. On a numeric or boolean
[field that can hold several values](usage.md#fields-that-can-hold-several-values), a condition that no value may meet
has `all` in front of the field name, and in YARA-L the others have `any`, except a comparison that adds `field != 0`.

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `DestinationPort: 443` or `DestinationPort: '443'` | `target.port = 443` |
| `DestinationPort: [443, 8443]` | `(target.port = 443 OR target.port = 8443)` |
| `DestinationPort: [443, 8443]` under `not` | `target.port != 443 AND target.port != 8443` |
| `DestinationPort\|lt: 1024` | `(target.port < 1024 AND target.port != 0)` |
| `DestinationPort\|lt: 1024` under `not` | `(target.port >= 1024 OR target.port = 0)` |
| `DestinationPort\|lte: 1024` | `(target.port <= 1024 AND target.port != 0)` |
| `DestinationPort\|gte: 0` (`target.port` is a signed `int32`) | `(target.port >= 0 AND target.port != 0)` |
| `DestinationPort\|gte: 0` under `not` | `(target.port < 0 OR target.port = 0)` |
| `network.dns.id\|gte: 0` (`network.dns.id` is an unsigned `uint32`) | `network.dns.id != 0` |
| `DestinationPort\|lt: 0` | `target.port < 0` |
| `network.dns.id\|lt: 1` | error: only 0 is in the range |
| `DestinationPort\|gt: 1024` or `DestinationPort\|gte: 1024` | `target.port > 1024` or `target.port >= 1024` |
| `DestinationPort: null`, `DestinationPort: ''` or `DestinationPort\|exists: false` | `target.port = 0` |
| `DestinationPort\|exists: true` | `target.port != 0` |

- A value must be a number the field's type can hold. On an integer field (`int32`, `int64`, `uint32`, `uint64`)
  that is a whole number from 0 to the type's largest value, written in plain decimal digits (`0` to `9`) without a
  sign, spaces or leading zeros. So `'0443'`, `' 443'`, `'+5'`, `'1e3'`, `'0x10'`, `'1_000'`, digits from other
  scripts, negative numbers, fractions such as `1.5`, and anything above the type's largest value are errors. On a
  `float` or `double` field a decimal point and fraction are allowed too (`1.5`), but not an exponent.
- Negative numbers are rejected because Google's YARA-L documentation lists only "non-negative integers and floats"
  among its literals ([expressions](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions)).
- **Quote numbers above 2^53 (9007199254740992) in an equality value.** pySigma reads an unquoted whole number that a
  floating-point number can't hold exactly as a floating-point number, which loses its last digits
  (`9007199254740993` becomes `9007199254740992.0`, and `18446744073709551615` becomes `1.8446744073709552e+19`), so
  the backend rejects it on every numeric field and suggests quoting it. A quoted number, such as
  `'18446744073709551615'`, keeps every digit. Very small unquoted floats, which pySigma holds in exponent form
  (`0.0000001` becomes `1e-07`), are rejected the same way; write them quoted in decimal digits (`'0.0000001'`).
  **A comparison (`|lt`, `|lte`, `|gt`, `|gte`) can't be quoted:** pySigma accepts only an unquoted number there, and
  fails on a quoted one before the backend runs. So a comparison with a threshold of either kind is an error that says
  the threshold can't be used. A whole number that a floating-point number holds exactly, such as
  `9007199254740994`, does work as a threshold. **An unquoted number with a decimal point and no fraction loses
  its digits without an error:** YAML reads `12345678901234567890.0` as a floating-point number, and pySigma turns
  it into the whole number 12345678901234567168, which the backend can't tell from one the rule wrote. For an
  equality value, quote it, or leave out the `.0`. For a comparison, neither works:
  `network.sent_bytes|gte: 9007199254740993.0` converts without an error to `>= 9007199254740992`, which is a
  different threshold; quoting it fails in pySigma, and leaving out the `.0` gives the error above. The only
  thresholds that work are numbers a floating-point number holds exactly, such as `9007199254740994`.
- `null`, an empty string and `|exists` compare with 0, the zero value Google's YARA-L documentation gives for
  numbers ("`0` for numbers", [match-syntax](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)). On
  a SecOps tenant, `target.port = 0` finds events that have no `target.port` value and `target.port != 0` finds
  every event that has one, in UDM search and in YARA-L
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). **`field = 0` also matches an
  event whose field holds a real 0**, and `|exists: true` (`field != 0`) doesn't match one, because a query can't tell
  an unset numeric field from one set to 0.
- **A comparison treats an unset numeric field as 0** in SecOps: on a SecOps tenant `target.port < 1` returns events
  that have no `target.port` value
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). In Sigma a comparison doesn't
  match an event that doesn't have the field. So the backend treats 0 as "not set" in a comparison:
  - A comparison whose range includes 0 also requires `field != 0`: `|lt` with a number above 0, `|lte` and
    `|gte: 0` add `AND field != 0`, and under `not` they include `field = 0`. On an unsigned field `|gte: 0` is
    written `field != 0` alone, because every value the field can hold is at least 0. A comparison that adds
    `AND field != 0` can't be negated on a
    [field that can hold several values](usage.md#fields-that-can-hold-several-values) and is an error.
  - **A field that holds a real 0 is treated as unset** by these comparisons, because a query can't tell the two
    apart. On a field where 0 is an ordinary value this matters: `target.resource.scheduled_task.hour|lt: 6`
    becomes `(target.resource.scheduled_task.hour < 6 AND target.resource.scheduled_task.hour != 0)`, which leaves
    out midnight.
  - A comparison that could match only 0, or nothing, among the values the field's type can hold is an error. On an
    unsigned field (`uint32`, `uint64`), that is `|lt: 0` (nothing is below 0), and `|lt: 1` and `|lte: 0` (only 0).
    On any numeric field, it is `|gt` of the type's largest value. Write `field: null` to match a field that is 0
    or unset.
  - A signed field (`int32`, `int64`, `float`, `double`) can hold negative values, even though a rule can't write a
    negative number: `|lt: 0` is written `field < 0`, `|lte: 0` is `(field <= 0 AND field != 0)`, and `|gte: 0`
    keeps its lower limit, `(field >= 0 AND field != 0)`, so a negative value doesn't match it.
  - `|gt`, and `|gte` with a number above 0, are written as they are.
- These are errors (`SigmaFeatureNotSupportedByBackendError`): a value with wildcards (including `contains`,
  `startswith` and `endswith`), except one of only `*`, which means that
  [the field is set](usage.md#testing-whether-a-field-is-set), and a `|re`, `|cidr`, boolean or field reference value.
- `IntegrityLevel` (`target.process.integrity_level_rid`) is a numeric field: its names and SIDs become numbers, as
  [Field values](field-values.md#integritylevel) describes.
- `AccessMask` (`principal.process.access_mask`) is a numeric field too: hexadecimal text such as `'0x10000'` becomes
  its number, as [Field values](field-values.md#accessmask) describes.
- DNS record types, classes and response codes, such as `record_type` (`network.dns.questions.type`), are numeric fields
  too: their names become numbers, as [Field values](field-values.md#record_type-and-dnsanswerstype) describes.
- A list of values on a numeric field is written as separate `=` conditions, not as one regular expression: a
  regular expression such as `/80|443/` would also match `8080`
  ([AttackIQ#10](https://github.com/AttackIQ/pySigma-backend-secops/issues/10)).
- **Quote numbers written with a leading zero, a prefix or a separator.** The YAML loader reads them before the
  backend sees the rule: unquoted, `0443` is read as 291 (an octal number), `0x10` as 16 and `1_000` as 1000. Quoted,
  they reach the backend as written, where a numeric field rejects them and a string field keeps the text. A
  comparison can't be quoted: `DestinationPort|lt: 0443` is written as `(target.port < 291 AND target.port != 0)`, and
  `'0443'` fails in pySigma, so write a comparison's threshold in plain decimal digits.

A number on a **string** field is the other way round: SecOps has no number to compare it with, so the backend writes
the number's digits as a quoted string with `nocase`, the same as those digits quoted in the rule
([#84](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/84)). That covers a grouped field such as
`process_id` (Sigma's `ProcessId`), whose members are all strings. In YARA-L a grouped field is written as each of its
members, so the quoted number is compared with each member (see [Grouped fields](grouped-fields.md)).

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `EventID: 4663` or `EventID: '4663'` | `metadata.product_event_type = "4663" nocase` |
| `EventID: 4663` under `not` | `metadata.product_event_type != "4663" nocase` |
| `ProcessId: 4` | `process_id = "4" nocase` |
| `EventID: 1.5` | `metadata.product_event_type = "1.5" nocase` |

- A comparison (`|lt`, `|lte`, `|gt`, `|gte`) on a string field is an error
  (`SigmaFeatureNotSupportedByBackendError`), because it would compare text, not size.
- **Quote version-like values.** pySigma reads an unquoted `10.0` as the whole number 10, so `EventID: 10.0` is
  written `"10"`. Write `'10.0'` to keep the text. A number that Python writes in exponent form (`0.0000001`,
  which pySigma holds as `1e-07`), and a whole number above 2^53 that pySigma reads as an inexact
  floating-point number (`9007199254740993`), are errors that tell you to quote the value. A list with such a
  number is rejected too, with the same error unless another value in it can't be written either
  ([#162](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/162)).
- A list of numbers on a string field is written as one regular expression in which each number is anchored at both
  ends (`/^4624$|^4625$/ nocase`), so it matches `4624` and `4625` but not `14624`
  ([#28](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/28),
  [#18](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/18)).

**Timestamp modifiers** (`|minute`, `|hour`, `|day`, `|week`, `|month` and `|year`) raise
`SigmaFeatureNotSupportedByBackendError` in both output formats
([#64](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/64)). For example,
`metadata.event_timestamp|hour: 6` asks for the hour of the event. The backend can't extract that part of a timestamp,
so it rejects the rule. This also applies to lists, negated conditions and comparisons such as `|hour|gt`. Without one
of these modifiers, a condition on a timestamp field is rejected too: see [Limitations](limitations.md).

A **boolean** field (type `bool` in the bundled UDM schema, such as `network.is_proxy`) takes the literals `true` and
`false`. Google's search syntax reference says "Boolean fields accept true or false (case-insensitive, no quotes
required)"
([search-syntax-reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference)). On a
SecOps tenant `network.is_proxy = "true"` is rejected
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55),
[#93](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/93)). So the backend writes
`field = true` or `field = false`, never quoted, never `!=`, never a regular expression and never with `nocase`.
Few Sigma fields are mapped to a boolean field: `securityContext.isProxy` in [Okta](products.md#okta) rules, and the
flags in [`dns.header.flags`](field-values.md#dnsheaderflags). Otherwise a rule names the UDM field directly.

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `network.is_proxy: true` or `network.is_proxy: 'true'` (any case) | `network.is_proxy = true` |
| the same under `not` | `network.is_proxy = false` |
| `network.is_proxy: false` or `'false'`, `null`, `''` or `\|exists: false` | `network.is_proxy = false` |
| the same under `not` | `network.is_proxy = true` |
| `network.is_proxy\|exists: true` | `network.is_proxy = true` |
| `network.is_proxy\|exists: true` under `not` | `network.is_proxy = false` |
| `network.is_proxy: [true, false]` | `(network.is_proxy = true OR network.is_proxy = false)` |

- A negated condition is written with the opposite literal, because a bool field is never compared with `!=`.
- `null`, an empty string and `|exists` compare with `false`, the zero value Google's YARA-L documentation gives for
  booleans ([match-syntax](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)). On a SecOps tenant,
  `network.is_proxy = false` finds events where the field is unset as well as events where it is false, and
  `network.is_proxy = true` finds only events where it is true (#55). Only `network.is_proxy` was checked; on other
  boolean fields the backend relies on Google's documented zero value. **`|exists: true` is written as
  `field = true`**, so it doesn't match an event where the field is set to `false`: a query can't tell that from an
  unset field.
- These are errors (`SigmaFeatureNotSupportedByBackendError`): a number (including `0` and `1`), any other string, a
  value with wildcards (including `contains`, `startswith` and `endswith`), except one of only `*`, which means that
  [the field is set](usage.md#testing-whether-a-field-is-set), a spelling of `true` or `false` that isn't plain ASCII,
  and a `|re`, `|cidr`, comparison or field reference value.
