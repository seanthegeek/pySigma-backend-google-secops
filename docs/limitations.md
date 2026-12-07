# Google SecOps limitations

These come from how Google SecOps stores and searches events, not from this backend, so a converted query can't work
around them.

- **A UDM search doesn't find a value that SecOps added by aliasing.** SecOps can show a value it added from its
  asset or user data (aliasing), such as `principal.hostname`, on an event that didn't contain it. A UDM
  search on that field matches only values stored in the event itself, so it doesn't find events whose value came only
  from aliasing. This affects the Sigma fields this backend maps to hostname fields, such as `ComputerName`,
  `Hostname`, `SourceHostname` and `WorkstationName`. This was seen on a SecOps tenant
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)); whether YARA-L rules behave the
  same way hasn't been checked. Google's
  [UDM search page](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search) describes searching
  directly on the paths of some enriched fields, such as geolocation, but doesn't cover aliased values.
- **What `!=` means on a grouped field in a YARA-L rule isn't confirmed.** A grouped field, such as `hash`, `ip` or
  `user`, stands for several UDM fields, and a YARA-L rule writes it as `$event1.grouped.<name>` (see
  [Field mappings](field-mappings.md#grouped-fields)). A tenant check
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)) showed that
  `$event1.grouped.user != "x" nocase` compiles, but not which events it matches. Google's
  [repeated fields page](https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields) says that "an
  unmodified expression on a single repeated field evaluates to `true` if any element satisfies the condition". If
  SecOps reads a grouped field the same way, a negated condition on it can match an event where only one of the
  member fields differs from the value, where Sigma means that none of them holds it
  ([#75](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/75)). Whether a rule with
  `$event1.grouped.hash` matches the same events as a UDM search on `hash` isn't confirmed either.
