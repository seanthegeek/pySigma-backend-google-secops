# Usage

## sigma-cli

Use with `sigma-cli` per [typical sigma-cli usage](https://github.com/SigmaHQ/sigma-cli#usage):

```bash
sigma convert -t secops -p secops_udm -f default -s ~/sigma/rules
```

With `-s`, sigma-cli skips each rule that fails with a pySigma error, such as one with a field the pipeline can't map
to a UDM field, lists it, and converts the rest. That includes a rule that uses a feature the backend can't express
(keywords, field references, correlation rules): the backend reports it as a
`SigmaFeatureNotSupportedByBackendError`, which sigma-cli skips like any other pySigma error. When you convert in
Python with `collect_errors` on, `backend.errors` can hold a `SigmaCorrelationRule` as well as a `SigmaRule`.

## Python Script

Use the backend in a standalone Python script. The backend doesn't apply the SecOps pipeline by itself, so pass
`secops_udm_pipeline()` when you create it.

```python
from sigma.collection import SigmaCollection
from sigma.backends.secops import SecOpsBackend
from sigma.pipelines.secops import secops_udm_pipeline

# An example rule as a YAML string
rule_yaml = """
title: Mimikatz CommandLine
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine|contains: mimikatz.exe
    condition: sel
"""

# The backend needs the SecOps UDM pipeline, which maps Sigma fields to UDM fields
secops_backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())

# Convert the rule to a UDM search query
print("UDM query:")
print(secops_backend.convert(SigmaCollection.from_yaml(rule_yaml))[0])

# Convert it to a YARA-L 2.0 rule. The pipeline changes the rule it converts,
# so parse the YAML again for each conversion instead of reusing the parsed rule.
print("\nYARA-L 2.0 rule:")
print(secops_backend.convert(SigmaCollection.from_yaml(rule_yaml), output_format="yara_l")[0])
```

Output:

```text
UDM query:
(metadata.event_type = "PROCESS_LAUNCH") AND (target.process.command_line = /mimikatz\.exe/ nocase)

YARA-L 2.0 rule:

rule mimikatz_commandline {
  meta:
    rule_name = "Mimikatz CommandLine"
    status = "test"

  events:
    ($event1.metadata.event_type = "PROCESS_LAUNCH")
    ($event1.target.process.command_line = /mimikatz\.exe/ nocase)

  condition:
    $event1
}
```

## Output Formats

The SecOps backend supports the following output formats:

- `default`: Plain Google SecOps UDM queries
- `yara_l`: YARA-L v2.0 output format (In Beta)

## Processing Pipelines

The backend provides the following processing pipeline in `sigma.pipelines.secops`:

- `secops_udm_pipeline`: Converts Sigma rules into Google SecOps UDM (Unified Data Model) compatible format.

This pipeline performs the following transformations:

1. Determines the event types and field mappings from the rule's log source, and for some Windows logs its EventIDs (see [Event types](event-types.md))
2. Maps Sigma field names to their UDM equivalents
3. Validates mapped fields against the UDM schema
4. Applies necessary transformations for UDM compatibility
5. Prepends `(metadata.event_type = <event_type>) AND` to the query if `prepend_metadata` is `True` and an event type applies

## Pipeline Args

- `prepend_metadata`: Prepends `(metadata.event_type = <event_type>) AND` to the query
  - Defaults to `True`
  - When `True` will prepend `(metadata.event_type = <event_type>) AND` to the query
  - When `True` and no event type applies to a rule (for example, its log source isn't mapped), no prefix is written
    and the query is the same as with `False`
  - When False, the `metadata.event_type` field/values will be excluded from the query
