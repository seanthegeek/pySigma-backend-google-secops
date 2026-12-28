# Enum fields

Some UDM fields hold one name from a fixed list, such as `network.ip_protocol` (Sigma's `Protocol`), which holds `TCP`,
`UDP`, `ICMP` and so on. The backend finds these fields from the type the bundled UDM schema gives them. On a Google
SecOps tenant, a regular expression on one of them is rejected in UDM search and YARA-L
([#79](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/79)), and so is `nocase`
([#33](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/33)). So on an enum field the backend
doesn't write either. It compares the rule's value with the field's names in the schema and writes each name that
matches as `field = "NAME"`, in the schema's order, in parentheses joined with `OR` when several match. On a
[field that can hold several values](usage.md#fields-that-can-hold-several-values), a condition that no value may meet
has `all` in front of the field name, and in YARA-L the others have `any`.

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `Protocol: tcp` | `network.ip_protocol = "TCP"` |
| `Protocol: [tcp, udp]` | `(network.ip_protocol = "TCP" OR network.ip_protocol = "UDP")` |
| `Protocol\|startswith: ic` | `(network.ip_protocol = "ICMP" OR network.ip_protocol = "ICMP6")` |
| `Protocol\|re: 'TCP\|^$'` | `(network.ip_protocol = "UNKNOWN_IP_PROTOCOL" OR network.ip_protocol = "TCP")` |
| `Protocol: null` | `network.ip_protocol = "UNKNOWN_IP_PROTOCOL"` |
| `Protocol: [tcp, udp]` under `not` | `network.ip_protocol != "TCP" AND network.ip_protocol != "UDP"` |

- A value is compared with the names ignoring case, so `tcp` is written as `"TCP"`. With the `cased` modifier it must
  equal a name exactly. Without `cased`, a value that contains a character outside ASCII is an error: case is
  ignored only for ASCII text, so look-alikes such as the Kelvin sign (which lower-cases to `k`) match no name.
- Wildcards and `contains`, `startswith` and `endswith` match every name the pattern matches, in the same way. A
  value of only `*` means that [the field is set](usage.md#testing-whether-a-field-is-set).
- A `|re` pattern matches every name it finds a match in anywhere in the name, case-sensitively unless it has the `i`
  flag. The pattern runs on pySigma's RE2 engine, the same one pySigma uses to check rule patterns by default, and its
  flags mean what they mean in RE2: `i` follows RE2's Unicode case folding, so the ASCII-only rule above doesn't apply.
- The backend never writes `""` on an enum field. It treats an enum field that isn't set as holding the first name
  its list gives, such as `UNKNOWN_IP_PROTOCOL`: on a SecOps tenant, `network.ip_protocol = ""` doesn't compile, and
  `network.ip_protocol = "UNKNOWN_IP_PROTOCOL"` finds events that have no protocol
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). Google's YARA-L documentation says
  "When fields are omitted, they default to their zero values"
  ([yara-l-best-practices](https://docs.cloud.google.com/chronicle/docs/detection/yara-l-best-practices)), and gives an
  enumerated type's zero value as "the value in position `0`"
  ([match-syntax](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)). Only `network.ip_protocol` was
  checked on a tenant; the backend uses each enum field's first name in the bundled schema the same way. So:
  - `null` and an empty string write `field = "FIRST"`, and `|exists: true` writes `field != "FIRST"` (`false` writes
    `field = "FIRST"`), where `FIRST` is the field's first name;
  - a `|re` pattern that also matches the empty string matches the first name too, so `.*` writes every name once,
    and `^$` writes only `field = "FIRST"`.
- These are errors (`SigmaFeatureNotSupportedByBackendError`): a value that
  matches none of the field's names, and a number, comparison (`|lt`, `|gt` and so on), boolean, `|cidr` or field
  reference value. The one exception is a boolean on `network.direction`, which Sysmon's `Initiated` field maps to
  without the [`secops_sysmon` pipeline](sysmon.md) (see [Initiated](field-values.md#initiated)).
- A list of values on an enum field is written as separate conditions, not as one regular expression.
