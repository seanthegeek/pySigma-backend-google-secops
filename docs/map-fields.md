# Map fields

Some UDM fields are maps: they hold many values, each found by a key. Google's parsers put log values there that have no
UDM field of their own. A rule or a processing pipeline can name one value with its key, in both output formats
([#111](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/111)).

## Writing a map field

Google's [expressions page](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions) says that "YARA-L supports
maps for the Struct and Label data types". Each type has its own form:

| Type of the field | Form | Examples |
| --- | --- | --- |
| Struct | `.fields["key"]` after the field's name | `additional.fields["key"]`, `target.url_metadata.last_http_response_headers.fields["key"]` |
| Label | `["key"]` directly after the field's name | `target.labels["key"]`, `security_result.detection_fields["key"]` |

Google's [UDM field list](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) gives each field's
type.

```yaml
detection:
    selection:
        additional.fields["pod_name"]|startswith: kube-
    condition: selection
```

This gives `additional.fields["pod_name"] = /^kube-/ nocase`, with `$event1.` in front in a YARA-L rule.

- Write one key, in double quotes, at the end of the name. In the key, write `"` as `\"` and `\` as `\\`.
- A key can't be empty or hold a line break.
- A key that holds a `|` can't be written in the field name of a condition, because pySigma reads what follows it as
  a modifier. Map a Sigma field to it in a pipeline instead.
- In the value of `|fieldref`, Sigma reads `\\` as one backslash, so write `\\\\` there for each backslash in the key.
  A key that holds a `*` or `?` can't be written there, because Sigma reads them as wildcards. Map a Sigma field to it
  in a pipeline and refer to that field instead.
- A key after any other field is an error.

## Mapping a Sigma field to a map field

Which key a value has depends on the parser, so the `secops_udm` pipeline maps a Sigma field to a map field only in
rules that name Sysmon for Windows or some of the [products](products.md), such as Zeek. The
[`secops_sysmon` pipeline](sysmon.md) has the same mappings for other rules, and [`secops_defender`](edr-pipelines.md)
maps `IntegrityLevel` to a label for Microsoft Defender for Endpoint. Add the mappings for other logs in a
[pipeline of your own](custom-pipelines.md):

```yaml
name: My parser
priority: 5
transformations:
    - type: field_name_mapping
      mapping:
          CallTrace: additional.fields["CallTrace"]
```

```bash
sigma convert -t secops -p my_parser.yml -p secops_udm rule.yml
```

Your pipeline must run before `secops_udm`, which refuses names that aren't UDM fields. pySigma runs pipelines given
with `-p` in the order of their `priority`, lowest first, and `secops_udm` has priority 20. In Python, put yours first:
`my_pipeline + secops_udm_pipeline()`.

## How conditions are written

A map field with a key is a text field that holds one value, so every modifier works as on any text field, and `|lt`,
`|lte`, `|gt` and `|gte` are errors.

- **A missing key reads as an empty string.** So `null` is written `= ""` and `|exists: true` is written `!= ""`, and a
  negated value also finds events that don't have the key.
- **YARA-L never gets `any` or `all` in front of a map field.** Google's
  [expressions page](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions) lists that as unsupported.
- In a [correlation rule](correlation-rules.md), a map field can be a `group-by` field, the field of an alias or the
  `field` of a `value_count` condition. The types that calculate with a field's values, such as `value_sum`, need a
  field that holds numbers.

## Limits

- **Only the first of several values is looked at.** An event can have several values for one key when the key is
  repeated, or when the map is inside a field that can hold several values, such as `security_result`. Google's
  [expressions page](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions) says that then "the map access
  will deterministic return the first value".
- **Only text values are found in a Struct field.** The same page says that "the map syntax can only access keys whose
  values are strings", so a condition doesn't find a number or a true or false value there.
