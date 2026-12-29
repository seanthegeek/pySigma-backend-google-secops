# Writing your own pipeline

A processing pipeline is a list of steps that change a rule before it becomes a query. `secops_udm` holds the steps
every rule needs. When your logs need something else, put those steps in a pipeline file of your own and add it to the
conversion with another `-p`. You don't have to change this package.

## When to add one

| You want to | Do this |
| --- | --- |
| Convert a rule that fails because a field isn't mapped | [Map the field](#map-a-field) |
| Search another UDM field, because your parser stores the value there | [Map the field](#map-a-field) |
| Search only one log type, customer namespace or other source | [Add a condition](#add-a-condition-to-every-query) |
| Change values that your events write differently than the rule does | [Change a value](#change-a-value) |
| Fill in a placeholder such as `'%admins%'` from a list in SecOps | Write a [data table lookup](data-tables.md) |

You don't need one when:

- **This package has a pipeline for the product that recorded the events.** Add that one, such as
  [`secops_sysmon`](sysmon.md) for Sysmon for Windows. Write your own steps only for what it doesn't cover.
- **Only one rule needs the change.** Write the UDM field in the rule itself, for example
  `target.process.file.full_path|endswith: '\cmd.exe'`. `secops_udm` leaves the names of UDM fields as they are.
- **You only want to leave out the event type filter.** Use the [`prepend_metadata` option](usage.md#backend-options).

If a mapping in `secops_udm` is wrong or missing for the parsers of several products, please
[open an issue](https://github.com/seanthegeek/pySigma-backend-google-secops/issues) so that everyone gets the fix.

To find the UDM field, search SecOps for an event that has the value and look at its UDM fields, or read the page of
your parser in Google's
[list of default parsers](https://docs.cloud.google.com/chronicle/docs/ingestion/parser-list/supported-default-parsers).

## When your pipeline runs

**Give your pipeline a `priority` below 10**, such as the 5 in the examples here. sigma-cli runs the pipelines in the
order of their `priority`, lowest first, whatever their order in the command. `secops_sysmon` has priority 10 and
`secops_udm` has 20, so yours runs before both. It sees the rule as it was written, with Sigma's field names, such as
`CommandLine`, and the rule's own values.

A later step can miss its field, because `secops_sysmon` or `secops_udm` has already renamed it, or change a value after
they have read it. Either can give a wrong query without an error.

The exception is a step that needs the names of UDM fields. Give a pipeline with such steps a priority above 20. The
example on the [data tables page](data-tables.md) also runs after `secops_udm`.

- **The first mapping wins.** Once your step has renamed a field, `secops_udm` no longer finds its Sigma name, so it
  leaves yours in place.
- **`secops_udm` checks every field name** against the UDM fields it knows, and a name that isn't one is an error. It
  can't check what a later pipeline adds, so a typing mistake there ends up in the query.
- **Never write `$event1.`** in front of a field in a step under `transformations:`. The `yara_l` output format adds it
  after those steps, so one pipeline works for both formats. Steps under `postprocessing:` change the finished text,
  where `$event1.` is already written, so a query template that names a field works for one format only. To add a
  condition, use `add_condition`, as [below](#add-a-condition-to-every-query).

## Map a field

Save this as `acme.yml`:

```yaml
name: Acme firewall
priority: 5
transformations:
  - id: acme_fields
    type: field_name_mapping
    mapping:
      SessionId: network.session_id
      Rule: security_result.rule_name
      Zone: additional.fields["zone"]
    rule_conditions:
      - type: logsource
        product: acme
```

`rule_conditions` limits the step to the rules it is about, here those with `product: acme`. Without it, the mapping
applies to every rule you convert, and names such as `Rule` can mean something else in another product's rules. The step
can match on `product`, `service` and `category`.

```bash
sigma convert -t secops -p acme.yml -p secops_udm rule.yml
sigma convert -t secops -p acme.yml -p secops_udm -f yara_l rule.yml
```

`additional.fields["zone"]` is a [map field](map-fields.md), which holds a parser's extra values by name.

Map each field to one UDM field. pySigma also takes a list of fields, and then searches for the value in any of them.
That makes every query longer, and under `not` none of the fields may match.

### Fields that secops_udm also reads

**A field you map yourself is yours to convert.** `secops_udm` no longer changes its values or uses it to choose the
event type. For these fields nothing warns you:

- **`Hashes`:** `secops_udm` [removes a prefix](field-values.md#hashes) such as `SHA256=`, which the UDM hash fields
  don't hold. If you map the field, remove the prefix in the same pipeline, or the query finds nothing.
- **`EventID` and `Provider_Name`:** `secops_udm` uses them to choose the [event type filter](event-types.md). If you
  map one of them, the query can lose the filter and search more events.

This pipeline maps `Hashes` for a parser that stores only the SHA-256 hash of the program that started. It changes
process creation rules only, because a rule about files needs another field:

```yaml
name: SHA-256 hashes
priority: 5
transformations:
  - id: remove_sha256_prefix
    type: replace_string
    regex: '(?i)^(\*?)SHA256='
    replacement: '\1'
    field_name_conditions:
      - type: include_fields
        fields:
          - Hashes
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: sha256_field
    type: field_name_mapping
    mapping:
      Hashes: target.process.file.sha256
    rule_conditions:
      - type: logsource
        category: process_creation
```

The first step also finds the prefix after the `*` that `|contains` puts in front. A hash of another kind, such as
`MD5=...`, keeps its prefix and finds nothing, because the field holds only SHA-256 hashes.

## Add a condition to every query

This pipeline limits rules for the Windows Security log to one log type:

```yaml
name: Windows Security log
priority: 5
transformations:
  - id: windows_log_type
    type: add_condition
    conditions:
      metadata.log_type: WINEVTLOG
    rule_conditions:
      - type: logsource
        product: windows
        service: security
```

A rule with that log source gets `metadata.log_type = "WINEVTLOG" nocase` joined to its query with `AND`, in both output
formats. The rules that a [correlation rule](correlation-rules.md#your-own-pipeline) refers to get it too.

Limit a rule to a source only when it is about that source. A rule for `category: process_creation` works with every
product whose process events SecOps stores as UDM, and a log type would leave the others out.

## Change a value

This pipeline removes a domain that the rules have and the events don't:

```yaml
name: Short host names
priority: 5
transformations:
  - id: short_host_names
    type: replace_string
    regex: '^([\w-]+)\.corp\.example\.com$'
    replacement: '\1'
    field_name_conditions:
      - type: include_fields
        fields:
          - DestinationHostname
```

`field_name_conditions` limits the step to conditions on these fields. The names are Sigma names, because the step runs
before `secops_udm`.

Let the regular expression match only what you mean to change. This one changes complete host names and leaves a value
with a wildcard alone. One that matched `.corp.example.com` by itself would turn
`DestinationHostname|endswith: .corp.example.com` into a condition that every event with a host name meets, without an
error.

## In Python

Load the file and put the pipelines in the order they should run. Python doesn't sort them by priority when you join
them with `+`:

```python
from pathlib import Path

from sigma.backends.secops import SecOpsBackend
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingPipeline

acme = ProcessingPipeline.from_yaml(Path("acme.yml").read_text())
backend = SecOpsBackend(acme + secops_udm_pipeline())
```

## Check the result

Convert one rule with your pipeline and one that it shouldn't change, in the output format you use. Then run the query
in SecOps on a time range in which you know there is a matching event. A mapping to the wrong field gives no error: the
query is accepted and finds nothing.

pySigma's [guide to processing pipelines](https://sigmahq-pysigma.readthedocs.io/en/latest/guides/processing_pipelines.html)
describes the other steps and conditions a pipeline can use.
