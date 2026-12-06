# pySigma Google SecOps (Chronicle) Backend (Beta)

![Tests](https://github.com/seanthegeek/pySigma-backend-google-secops/actions/workflows/test.yml/badge.svg)
![Status](https://img.shields.io/badge/Status-pre--release-orange)
![PyPI version](https://badge.fury.io/py/pysigma-backend-google-secops.svg)
![Python versions](https://img.shields.io/pypi/pyversions/pysigma-backend-google-secops.svg)
![pySigma version](https://img.shields.io/badge/pySigma-2.2%2B-blue)
![License](https://img.shields.io/github/license/seanthegeek/pySigma-backend-google-secops.svg)

## Contents

- [pySigma Google SecOps (Chronicle) Backend (Beta)](#pysigma-google-secops-chronicle-backend-beta)
  - [📖 Overview](#-overview)
  - [🚀 Quick Start](#-quick-start)
  - [🛠️ Advanced Features](#️-advanced-features)
  - [Google SecOps limitations](#google-secops-limitations)
  - [Development Status](#development-status)
  - [🚀 Latest Features](#-latest-features)
  - [🔧 Processing Pipelines](#-processing-pipelines)
  - [📤 Output Formats](#-output-formats)
  - [🗺️ Field Mappings](#️-field-mappings)
  - [🤝 Contributing](#-contributing)
  - [📄 License](#-license)

## 📖 Overview

The **pySigma SecOps Backend** transforms Sigma Rules into UDM queries and YARA-L 2.0 for Google SecOps, formerly Chronicle.

This is the maintained fork of AttackIQ's
[pySigma-backend-secops](https://github.com/AttackIQ/pySigma-backend-secops).
It is published on PyPI as `pysigma-backend-google-secops`. The Python modules (`sigma.backends.secops` and
`sigma.pipelines.secops`) and the sigma-cli target name (`secops`) are unchanged.

### 🔑 Key Features

- **Backend**: `sigma.backends.secops` with `SecOpsBackend` class
- **Pipelines**: Provides `secops_udm_pipeline` for query tables and field renames
- **Output**: Query strings in Google SecOps UDM (Unified Data Model) format and YARA-L 2.0 Detection Rules format

**This backend is currently in development and not yet complete.**

### 🧑‍💻 Maintainer

This fork is maintained by [Sean Whalen](https://github.com/seanthegeek).

It was originally developed by Stephen Lincoln at AttackIQ. See the
[original project](https://github.com/AttackIQ/pySigma-backend-secops).

## 🚀 Quick Start

1. Install sigma-cli and the package in a new virtual environment. The package needs Python 3.11 to 3.14 and
   pySigma 2.2 or newer, so first check that `python3 --version` (on Windows, `py --version`) shows 3.11 to 3.14. If
   it doesn't, use a supported interpreter in the first command below, for example `python3.12` (on Windows,
   `py -3.12`).

   ```bash
   python3 -m venv secops-env
   source secops-env/bin/activate      # fish: activate.fish; csh: activate.csh
   pip install --upgrade sigma-cli pysigma-backend-google-secops
   ```

   On Windows, create the environment with `py -m venv secops-env` and activate it with `secops-env\Scripts\activate`.
   PowerShell may first need `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` to allow the
   activation script to run. Activate the environment again in each new terminal before running `sigma` or your own
   Python scripts.

   To use the backend only from Python, `pip install pysigma-backend-google-secops` in the new environment is enough.

   A new environment matters because all pySigma packages in one environment, such as backends and pipelines, share
   a single pySigma, and some still need an older one. To install into an existing environment instead, read
   [Installing into an existing environment](#installing-into-an-existing-environment) first.

   > **Warning:** Don't manage this backend with sigma-cli's plugin commands. pySigma's plugin directory still points
   > `secops` at the old AttackIQ package, so `sigma plugin install secops` replaces this package with an old release
   > of that one. With pySigma 2.x, sigma-cli then fails with an `ImportError` on every command, including
   > `sigma plugin uninstall`. `sigma plugin upgrade` doesn't update this package either. Install and upgrade it with pip.
   > If `sigma plugin install secops` has already been run, restore this package with:
   >
   > ```bash
   > pip uninstall pysigma-backend-secops
   > pip install --force-reinstall --no-deps pysigma-backend-google-secops
   > ```

   **Note:** pySigma checks regular expressions with Google's RE2 engine by default, which rejects some Python regex features such as lookaheads (`(?=...)`). Python 3.15 is not supported yet because pySigma's `google-re2` dependency has no build for it (see [issue #8](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/8)).

2. Convert a Sigma rule to Google SecOps UDM query using sigma-cli:

   ```bash
   sigma convert -t secops -p secops_udm path/to/your/rule.yml
   ```

3. Or use in a Python script:

   ```python
   from sigma.rule import SigmaRule

   from sigma.backends.secops import SecOpsBackend
   from sigma.pipelines.secops import secops_udm_pipeline

   # Load your Sigma rule
   rule = SigmaRule.from_yaml(
       """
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
   )

   # Convert the rule
   udm_pipeline = secops_udm_pipeline()
   backend = SecOpsBackend(processing_pipeline=udm_pipeline)
   print(backend.convert_rule(rule)[0])
   ```

   Output:

   ```text
   (metadata.event_type = "PROCESS_LAUNCH") AND (target.process.command_line = /mimikatz\.exe/ nocase)
   ```

### Installing into an existing environment

The install command upgrades the environment's sigma-cli and pySigma, or adds them, which can break other pySigma
packages installed there, such as backends and pipelines. First save the list of installed packages, so you can
undo the install:

```bash
pip freeze > before.txt
```

If the environment has AttackIQ's `pysigma-backend-secops`, uninstall it next. The two packages contain the same
files, so uninstalling the old one after installing this one deletes this package's files too. This package's
backend is still selected with `-t secops` in sigma-cli.

```bash
pip uninstall pysigma-backend-secops
```

Then install, and check the result:

```bash
pip install --upgrade sigma-cli pysigma-backend-google-secops
pip check
```

pip may print a dependency-conflict error during the install; the install still completes. If `pip check` lists
another pySigma package, such as a backend or pipeline, the installed version of that package doesn't work with the
pySigma this package needs. Undo the install, and use a new environment for this package instead, as in
[Quick Start](#-quick-start).

To undo, uninstall this package (and sigma-cli, if `before.txt` doesn't list it), then reinstall the saved versions.
This also brings back AttackIQ's package if you had it. Dependencies the install added stay installed, which is
harmless.

```bash
pip uninstall pysigma-backend-google-secops
pip install -r before.txt
```

If you installed without saving `before.txt`, set up a new environment for your other pySigma packages instead of
repairing this one. Install them there together with sigma-cli, if you use it, so pip picks versions that work with
them, and use that environment for them from now on. For example:

```bash
python3 -m venv other-env
source other-env/bin/activate      # fish: activate.fish; csh: activate.csh
pip install sigma-cli pysigma-backend-elasticsearch
```

On Windows, create and activate the environment as described in [Quick Start](#-quick-start).

If you uninstalled AttackIQ's package after installing this one, restore this package's files with:

```bash
pip install --force-reinstall --no-deps pysigma-backend-google-secops
```

### 🖥️ sigma-cli

Use with `sigma-cli` per [typical sigma-cli usage](https://github.com/SigmaHQ/sigma-cli#usage):

```bash
sigma convert -t secops -p secops_udm -f default -s ~/sigma/rules
```

### 🐍 Python Script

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

  events:
    ($event1.metadata.event_type = "PROCESS_LAUNCH")
    ($event1.target.process.command_line = /mimikatz\.exe/ nocase)

  condition:
    $event1
}
```

## 🛠️ Advanced Features

### 🔄 Pipeline Args

- `prepend_metadata`: Prepends `(metadata.event_type = <event_type>) AND` to the query
  - Defaults to `True`
  - When `True` will prepend `(metadata.event_type = <event_type>) AND` to the query
  - When `True` and no event type applies to a rule (for example, its log source isn't mapped), no prefix is written
    and the query is the same as with `False`
  - When False, the `metadata.event_type` field/values will be excluded from the query

### Event types

When an event type applies, the query starts with a `metadata.event_type` filter, so that it only looks at the kind of
events the rule is about. For example, a `process_creation` rule gets
`(metadata.event_type = "PROCESS_LAUNCH") AND (...)`. The rule's field mappings (which UDM field each Sigma field
becomes) are chosen separately, so a rule that gets no filter keeps its field mappings. `resolve_event_types` and
`resolve_field_groups` in `sigma/pipelines/secops/event_types.py` make the two choices. A rule's own `event_types` key
replaces both; `SetRuleEventSourceTransformation` in `sigma/pipelines/secops/transformations.py` handles it.

#### How the filter is chosen

1. **The rule's own `event_types` key.** If the rule has a top-level `event_types` value (a name or a list of names
   from the UDM `metadata.event_type` list), it replaces everything below, and the field mappings follow the types it
   names. A name that isn't a UDM event type is an error. For example, `event_types: SERVICE_CREATION` gives only the
   common field mappings, because no field group belongs to that type.
2. **Otherwise, the first of these that applies**, looked up in the tables below:
   1. the Windows category, for `product: windows`;
   2. the category, for any product;
   3. for `product: windows` with `service: sysmon` or one of the Windows channels in
      [Windows channel EventIDs](#windows-channel-eventids), the EventIDs the rule requires (for a channel, those of
      the provider the rule names or the channel's usual one);
   4. the service;
   5. the product.
3. **If none applies, no filter is written.** The query is then the same as with `prepend_metadata=False`.

EventIDs count only when the rule's condition requires them, and only when every one of them is in the table for that
log:

- Every way the condition can match must test `EventID` against plain values, such as `EventID: 1` or
  `EventID: [4624, 4625]`. These don't count: a condition like `selection or other` where `other` doesn't test
  `EventID`, a `not`, a value with a wildcard, and a modifier such as `|re`.
- If one required EventID isn't in the table, none of them is used, and the service and then the product are tried.
  The field mappings don't change.
- If the EventIDs have several event types, the filter lists them joined with `OR`.
- EventIDs are read only for `service: sysmon` and the Windows channels in the table below, with `product: windows`,
  because the same number means something else on another log. `service: sysmon` with no product gets no filter from
  its EventIDs.
- On a Windows channel the same number also means different things for different providers, so the EventID is looked up
  under one provider (see the next section).

The event type tables follow Google's parser documentation:

- **Sysmon** follows the
  [WINDOWS_SYSMON parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon),
  "Field mapping reference: Event Identifier to Event Type". The Windows categories take the Sysmon EventIDs that the
  [Sigma taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
  gives them.
- **The Windows channels** follow the
  [WINEVTLOG parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog), "Field mapping
  reference: device event field to UDM field by EventID", which gives types by provider and EventID. Where a row names
  several types (EventID 4663, by object type), the filter lists all of them.

#### Sysmon `EventType` values

Sysmon registry events have a field named `EventType` (`SetValue`, `CreateKey` and so on). For a rule with the
`registry` field mappings, its values are replaced with UDM event types, because the `registry` group maps the field
to `metadata.event_type`, which only holds UDM names. A `registry_set` rule with `EventType: SetValue` therefore gets
`(metadata.event_type = "REGISTRY_MODIFICATION") AND (metadata.event_type = "REGISTRY_MODIFICATION" AND ...)`.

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

#### Windows categories

For `product: windows`. `registry_add`, `registry_delete` and `registry_event` read Google's row for Sysmon EventID 12
as setting `metadata.event_type`. Google's text for that row names `target.resource.name` in two of its three
sentences, so EventID 12 isn't in the Sysmon EventID table below, and a `service: sysmon` rule for it gets no filter.
`create_remote_thread` gets `PROCESS_INJECTION` as well as Google's `PROCESS_MODULE_LOAD` for EventID 8, because a
remote thread is process injection and that is the type the category had before; a `service: sysmon` rule for EventID 8
follows Google's row alone and gets only `PROCESS_MODULE_LOAD`.

| Windows category | Sysmon event IDs | Event types |
| --- | --- | --- |
| `process_creation` | 1 | `PROCESS_LAUNCH` |
| `file_change` | 2 | `FILE_MODIFICATION` |
| `network_connection` | 3 | `NETWORK_CONNECTION` |
| `sysmon_status` | 4, 16 | `SETTING_MODIFICATION` |
| `process_termination` | 5 | `PROCESS_TERMINATION` |
| `driver_load` | 6 | `PROCESS_MODULE_LOAD` |
| `image_load` | 7 | `PROCESS_MODULE_LOAD` |
| `create_remote_thread` | 8 | `PROCESS_INJECTION`, `PROCESS_MODULE_LOAD` |
| `raw_access_thread` | 9 | `FILE_READ` |
| `process_access` | 10 | `PROCESS_OPEN` |
| `file_event` | 11 | `FILE_CREATION` |
| `registry_add` | 12 | `REGISTRY_CREATION` |
| `registry_delete` | 12 | `REGISTRY_DELETION` |
| `registry_event` | 12, 13, 14 | `REGISTRY_CREATION`, `REGISTRY_DELETION`, `REGISTRY_MODIFICATION` |
| `registry_set` | 13 | `REGISTRY_MODIFICATION` |
| `registry_rename` | 14 | `REGISTRY_MODIFICATION` |
| `create_stream_hash` | 15 | `FILE_CREATION` |
| `pipe_created` | 17, 18 | `PROCESS_UNCATEGORIZED` |
| `wmi_event` | 19, 20, 21 | `USER_RESOURCE_ACCESS` |
| `dns_query` | 22 | `NETWORK_DNS` |
| `file_delete` | 23 | `FILE_DELETION` |
| `clipboard_capture` | 24 | `RESOURCE_READ` |
| `process_tampering` | 25 | `PROCESS_LAUNCH` |
| `file_delete_detected` | 26 | `FILE_DELETION` |
| `sysmon_error` | 255 | `SERVICE_UNSPECIFIED` |
| `file_access` | none | `FILE_READ` |
| `file_rename` | none | `FILE_MOVE` |

#### Sysmon EventIDs

For `product: windows` and `service: sysmon`, when the rule requires these EventIDs.

| Sysmon event ID | Event types |
| --- | --- |
| 1 | `PROCESS_LAUNCH` |
| 2 | `FILE_MODIFICATION` |
| 3 | `NETWORK_CONNECTION` |
| 4 | `SETTING_MODIFICATION` |
| 5 | `PROCESS_TERMINATION` |
| 6 | `PROCESS_MODULE_LOAD` |
| 7 | `PROCESS_MODULE_LOAD` |
| 8 | `PROCESS_MODULE_LOAD` |
| 9 | `FILE_READ` |
| 10 | `PROCESS_OPEN` |
| 11 | `FILE_CREATION` |
| 13 | `REGISTRY_MODIFICATION` |
| 14 | `REGISTRY_MODIFICATION` |
| 15 | `FILE_CREATION` |
| 16 | `SETTING_MODIFICATION` |
| 17 | `PROCESS_UNCATEGORIZED` |
| 18 | `PROCESS_UNCATEGORIZED` |
| 19 | `USER_RESOURCE_ACCESS` |
| 20 | `USER_RESOURCE_ACCESS` |
| 21 | `USER_RESOURCE_ACCESS` |
| 22 | `NETWORK_DNS` |
| 23 | `FILE_DELETION` |
| 24 | `RESOURCE_READ` |
| 25 | `PROCESS_LAUNCH` |
| 26 | `FILE_DELETION` |
| 255 | `SERVICE_UNSPECIFIED` |

#### Windows channel EventIDs

For `product: windows` and one of these `service` values, when the rule requires EventIDs. Google's page gives an event
type by provider (the Windows component that wrote the event) and EventID, not by EventID alone: for example, EventID 16
is `REGISTRY_MODIFICATION` under Microsoft-Windows-Kernel-General and `SYSTEM_AUDIT_LOG_UNCATEGORIZED` under
Microsoft-Windows-HAL. The filter therefore looks the EventIDs up under one provider:

1. **The condition requires exactly one `Provider_Name`** (a plain value, in ASCII letters; case doesn't matter): that
   provider, on any of these channels. For example, `Provider_Name: Microsoft-Windows-Eventlog` with EventID 1102 on
   `service: security` gets `SYSTEM_AUDIT_LOG_WIPE`.
2. **No section of the rule mentions `Provider_Name`** (or `metadata.product_name`, the UDM field it becomes): the
   channel's default provider from the table below.
3. **Anything else gets no filter from the EventIDs:** two providers, a `Provider_Name` that is only in one branch of an
   `or`, under `not` or in a section the condition doesn't use, a value with a modifier such as `|contains`, or a name
   with non-ASCII letters.

`service: system` and `service: application` have no default provider, because many providers write to those
channels and reuse the same EventIDs. A rule for them needs a `Provider_Name`, or it gets no filter. For example,
`service: system` with `Provider_Name: Service Control Manager` and EventID 7045 gets `SERVICE_CREATION`. An EventID
that Google's page doesn't document for the chosen provider gives no filter. When a rule requires several EventIDs,
all of them must be documented for that provider.

| Service | Default provider | Documented EventIDs for the default provider |
| --- | --- | --- |
| `security` | Microsoft-Windows-Security-Auditing | 419 |
| `powershell` | Microsoft-Windows-PowerShell | 14 |
| `powershell-classic` | PowerShell | 4 |
| `taskscheduler` | Microsoft-Windows-TaskScheduler | 18 |
| `wmi` | Microsoft-Windows-WMI-Activity | 5 |
| `dns-client` | Microsoft-Windows-DNS-Client | 10 |
| `system` | required | none: depends on the provider |
| `application` | required | none: depends on the provider |

The types come from `sigma/pipelines/secops/winevtlog_event_types.json`, which `utils/get_winevtlog_event_types.py`
generates from Google's page (last updated 2026-12-01). It has 155 providers and 1,256 provider and
EventID pairs. It leaves out 26 more pairs that the page doesn't describe clearly enough to read safely; a rule for
one of them gets no filter. The file's `skipped` list gives the reason for each. The default providers come from
Microsoft's documentation of each channel; the `wmi` and `dns-client` choices are inferred from the channel names, and
wait for a SecOps tenant to confirm them
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)).

`service: powershell` is typed this way too. 1.0.0 gave every such rule `PROCESS_LAUNCH`, but Google gives that type
only to a few of the provider's EventIDs (4103, 4104 and 24577) and other types to the rest. A `powershell` rule that
requires no EventID, or one that Google doesn't document, gets no filter, and so does one with any product other than
`windows`. Its field mappings are unchanged.

#### Other log sources

No Google parser table covers these. They keep the types of version 1.0.0, except where the
[changelog](CHANGELOG.md) says otherwise (for example `service: wmi` without one of the five EventIDs that Google
documents for Microsoft-Windows-WMI-Activity, and `category: file_event`, have no type). The
Windows categories above come first for `product: windows`, so these rows are for other products, for rules with no
product, and for the four product-independent categories (`dns`, `firewall`, `proxy`, `webserver`), which also apply
on Windows.

Categories whose only Sysmon source is an event that exists only on Windows (the registry, named pipes, remote
threads, driver and image loads, alternate data streams, file creation time changes and DNS queries) have no type on
other products. Sysmon for Linux exists, but the Sigma taxonomy lists it only for `process_creation`,
`network_connection` and `file_event`.

| Log source | Event types |
| --- | --- |
| `category: process_creation` | `PROCESS_LAUNCH` |
| `category: process_access` | `PROCESS_OPEN` |
| `category: process_termination` | `PROCESS_TERMINATION` |
| `category: network_connection` | `NETWORK_CONNECTION` |
| `category: file_event` | none |
| `category: file_delete` | `FILE_DELETION` |
| `category: file_access` | `FILE_READ` |
| `category: file_rename` | `FILE_MOVE` |
| `category: image_load` | none |
| `category: driver_load` | none |
| `category: dns_query` | none |
| `category: file_change` | none |
| `category: create_stream_hash` | none |
| `category: registry_add` | none |
| `category: registry_delete` | none |
| `category: registry_set` | none |
| `category: registry_event` | none |
| `category: create_remote_thread` | none |
| `category: pipe_created` | none |
| `category: dns` | `NETWORK_DNS` |
| `category: firewall` | `NETWORK_CONNECTION` |
| `category: proxy` | `NETWORK_HTTP` |
| `category: webserver` | `NETWORK_HTTP` |
| `service: dns` | `NETWORK_DNS` |
| `service: apache` | `NETWORK_HTTP` |
| `service: nginx` | `NETWORK_HTTP` |
| `service: wmi` | none |
| `product: apache` | `NETWORK_HTTP` |
| `product: nginx` | `NETWORK_HTTP` |
| `product: mysql` | `RESOURCE_READ` |
| `product: postgresql` | `RESOURCE_READ` |

#### Field mappings

Field mappings are chosen as in version 1.0.0, apart from the changes the [changelog](CHANGELOG.md) lists:

1. The rule's own `event_types` key, if it has one: each type's group, from the table `EVENT_TYPE_FIELD_GROUPS` in
   `sigma/pipelines/secops/event_types.py`. Types not in that table have no group.
2. Otherwise the category, the service or the product, the first found in the first table below. Each name is looked
   up only among names of its own kind.
3. Otherwise the EventIDs in sections whose names start with `sel`: in each, the first top-level `EventID` item with a
   value in the second table below. This ignores the condition and other sections, as 1.0.0 did, so that a rule keeps
   its field mappings whatever its filter. If that finds none, `EventID` items inside a list of maps in those sections
   count.

The groups are `process`, `file`, `network`, `registry`, `authentication` and `common`, from `mappings.py`. A group
maps Sigma field names to UDM fields for that kind of event, and the common mappings (shared by every kind) are
applied to the fields the group doesn't map. "common only" means the rule has no group of its own.

When several EventIDs have different groups, the groups are merged. Where two groups map the same Sigma field
differently, the first of `file`, `network`, `process`, `registry`, `common` and `authentication` wins. That is the
order this fork's `main` used: it sorted the event types by name and let the first win. (Version 1.0.0 merged them in
an order that changed with Python's string hashing.) For a rule's own `event_types`, the group of the alphabetically
first type wins.

| Category, service or product | Field mappings |
| --- | --- |
| `category: process_creation` | `process` |
| `category: process_access` | `process` |
| `category: process_termination` | `process` |
| `category: image_load` | `process` |
| `category: file_event` | `file` |
| `category: file_change` | `file` |
| `category: file_rename` | `file` |
| `category: file_delete` | `file` |
| `category: file_access` | `file` |
| `category: registry_add` | `registry` |
| `category: registry_delete` | `registry` |
| `category: registry_set` | `registry` |
| `category: registry_event` | `registry` |
| `category: network_connection` | `network` |
| `category: dns_query` | `network` |
| `category: create_remote_thread` | `process` |
| `category: driver_load` | `process` |
| `category: create_stream_hash` | `file` |
| `category: pipe_created` | `file` |
| `category: dns` | `network` |
| `category: firewall` | `network` |
| `category: proxy` | `network` |
| `category: webserver` | `network` |
| `service: dns` | `network` |
| `service: wmi` | `process` |
| `service: powershell` | `process` |
| `service: apache` | `network` |
| `service: nginx` | `network` |
| `product: apache` | `network` |
| `product: nginx` | `network` |
| `product: mysql` | common only |
| `product: postgresql` | common only |

| Event ID, on any log | Field mappings |
| --- | --- |
| 1 | `process` |
| 3 | `network` |
| 4 | `common` |
| 5 | `process` |
| 6 | `process` |
| 7 | `process` |
| 8 | `process` |
| 9 | `file` |
| 10 | `process` |
| 11 | `file` |
| 12 | `registry` |
| 13 | `registry` |
| 14 | `registry` |
| 15 | `file` |
| 16 | `common` |
| 17 | `file` |
| 18 | `file` |
| 19 | `process` |
| 20 | `process` |
| 21 | `process` |
| 22 | `network` |
| 23 | `file` |
| 24 | `process` |
| 25 | `process` |
| 26 | `file` |
| 4624 | `authentication` |
| 4625 | `authentication` |
| 4688 | `process` |
| 4663 | common only |
| 5156 | `network` |
| 4656 | common only |
| 4660 | common only |
| 4657 | common only |
| 4697 | common only |
| 4720 | `authentication` |
| 4728 | common only |
| 4732 | common only |
| 4756 | common only |

#### Limits

- The tables follow Google's WINEVTLOG and WINDOWS_SYSMON parsers. WINEVTLOG_XML and POWERSHELL data aren't typed per
  EventID.
- The other Windows channels (such as bits-client, applocker and windefend) aren't typed by EventID yet, and a rule
  for System or Application needs a `Provider_Name` to get a filter
  ([#57](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/57)).
- Behaviour that Google's documentation doesn't settle, and that can only be confirmed on a Google SecOps tenant, is
  tracked in [#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55).
- Set `prepend_metadata=False` (see [Pipeline Args](#-pipeline-args)) to write no filter at all.

### Enum fields

Some UDM fields hold one name from a fixed list, such as `network.ip_protocol` (Sigma's `Protocol`), which holds `TCP`,
`UDP`, `ICMP` and so on. The backend finds these fields from the type the bundled UDM schema gives them. On a Google
SecOps tenant, a regular expression on one of them is rejected in UDM search and YARA-L
([#79](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/79)), and so is `nocase`
([#33](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/33)). So on an enum field the backend
doesn't write either. It compares the rule's value with the field's names in the schema and writes each name that
matches as `field = "NAME"`, in the schema's order, in parentheses joined with `OR` when several match.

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
- Wildcards and `contains`, `startswith` and `endswith` match every name the pattern matches, in the same way.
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
  - a wildcard or `|re` pattern that also matches the empty string (such as `*`, `|contains: ''`, `.*` or `^$`)
    matches the first name too, so `*` writes every name once, and `^$` writes only `field = "FIRST"`.
- These are errors (`SigmaFeatureNotSupportedByBackendError`): a value that
  matches none of the field's names, and a number, comparison (`|lt`, `|gt` and so on), boolean, `|cidr` or field
  reference value.
- A list of values on an enum field is written as separate conditions, not as one regular expression.

### Numeric and boolean fields

Some UDM fields hold a number: `int32`, `int64`, `uint32`, `uint64`, `float` or `double` in the bundled UDM schema,
such as `target.port` (Sigma's `DestinationPort`). Google's search syntax reference says "Integers and port numbers
are written as literal digits without double quotes"
([search-syntax-reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference)), and
on a Google SecOps tenant a quoted value and a regular expression on a numeric field are both rejected
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55),
[#83](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/83)). So on a numeric field the backend
writes every condition as `field <operator> <number>`, never quoted, never a regular expression and never with
`nocase`.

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
- **Quote numbers above 2^53 (9007199254740992).** pySigma reads an unquoted whole number that a floating-point number
  can't hold exactly as a floating-point number, which loses its last digits (`9007199254740993` becomes
  `9007199254740992.0`, and `18446744073709551615` becomes `1.8446744073709552e+19`), so the backend rejects it on every
  numeric field and suggests quoting it. A quoted number, such as `'18446744073709551615'`, keeps every digit. Very
  small unquoted floats, which pySigma holds in exponent form (`0.0000001` becomes `1e-07`), are rejected the same way;
  write them quoted in decimal digits (`'0.0000001'`). **An unquoted number with a decimal point and no fraction loses
  its digits without an error:** YAML reads `12345678901234567890.0` as a floating-point number, and pySigma turns
  it into the whole number 12345678901234567168, which the backend can't tell from one the rule wrote. Quote it, or
  leave out the `.0`.
- `null`, an empty string and `|exists` compare with 0, the zero value Google's YARA-L documentation gives for
  numbers ("`0` for numbers", [match-syntax](https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax)). On
  a SecOps tenant, `target.port = 0` finds events that have no `target.port` value and `target.port != 0` finds
  every event that has one, in UDM search and in YARA-L
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). Only `target.port` was checked
  on a tenant; on other numeric fields the backend relies on Google's documented zero value. **`field = 0` also
  matches an event whose field holds a real 0**, and `|exists: true` (`field != 0`) doesn't match one, because a
  query can't tell an unset numeric field from one set to 0.
- **A comparison treats an unset numeric field as 0** in SecOps: on a SecOps tenant `target.port < 1` returns events
  that have no `target.port` value
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). In Sigma a comparison doesn't
  match an event that doesn't have the field. So the backend treats 0 as "not set" in a comparison:
  - A comparison whose range includes 0 also requires `field != 0`: `|lt` with a number above 0, `|lte` and
    `|gte: 0` add `AND field != 0`, and under `not` they include `field = 0`. On an unsigned field `|gte: 0` is
    written `field != 0` alone, because every value the field can hold is at least 0.
  - **A field that holds a real 0 is treated as unset** by these comparisons, because a query can't tell the two
    apart. On a field where 0 is an ordinary value this matters: `target.resource.scheduled_task.hour|lt: 6`
    becomes `(target.resource.scheduled_task.hour < 6 AND target.resource.scheduled_task.hour != 0)`, which leaves
    out midnight.
  - A comparison that could match only 0, or nothing, among the values the field's type can hold is an error. On an
    unsigned field (`uint32`, `uint64`), that is `|lt: 0` (nothing is below 0), and `|lt: 1` and `|lte: 0` (only 0).
    On any numeric field, it is `|gt` of the type's largest value. Write `field: 0` to match a field that is 0 or
    unset.
  - A signed field (`int32`, `int64`, `float`, `double`) can hold negative values, even though a rule can't write a
    negative number: `|lt: 0` is written `field < 0`, `|lte: 0` is `(field <= 0 AND field != 0)`, and `|gte: 0`
    keeps its lower limit, `(field >= 0 AND field != 0)`, so a negative value doesn't match it.
  - `|gt`, and `|gte` with a number above 0, are written as they are.
- These are errors (`SigmaFeatureNotSupportedByBackendError`): a value with wildcards (including `contains`,
  `startswith` and `endswith`), and a `|re`, `|cidr`, boolean or field reference value.
- A list of values on a numeric field is written as separate `=` conditions, not as one regular expression: a
  regular expression such as `/80|443/` would also match `8080`
  ([AttackIQ#10](https://github.com/AttackIQ/pySigma-backend-secops/issues/10)).
- **Quote numbers written with a leading zero, a prefix or a separator.** The YAML loader reads them before the
  backend sees the rule: unquoted, `0443` is read as 291 (an octal number), `0x10` as 16 and `1_000` as 1000. Quoted,
  they reach the backend as written, where a numeric field rejects them and a string field keeps the text.

A number on a **string** field is the other way round: SecOps has no number to compare it with, so the backend writes
the number's digits as a quoted string with `nocase`, the same as those digits quoted in the rule
([#84](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/84)). That covers a grouped field such as
`process_id` (Sigma's `ProcessId`), whose members are all strings.

| Rule | Query (`prepend_metadata=False`) |
| --- | --- |
| `EventID: 4663` or `EventID: '4663'` | `metadata.product_event_type = "4663" nocase` |
| `EventID: 4663` under `not` | `metadata.product_event_type != "4663" nocase` |
| `ProcessId: 4` | `process_id = "4" nocase` |
| `EventID: 1.5` | `metadata.product_event_type = "1.5" nocase` |

- A comparison (`|lt`, `|lte`, `|gt`, `|gte`) on a string field is an error
  (`SigmaFeatureNotSupportedByBackendError`), because it would compare text, not size.
- **Quote version-like values.** pySigma reads an unquoted `10.0` as the whole number 10, so `EventID: 10.0` is
  written `"10"`. Write `'10.0'` to keep the text. A single number that Python writes in exponent form (`0.0000001`,
  which pySigma holds as `1e-07`), and a single whole number above 2^53 that pySigma reads as an inexact
  floating-point number (`9007199254740993`), are errors that tell you to quote the value.
- A list of numbers on a string field is still written as one regular expression (`/4624|4625/ nocase`), which also
  matches `14624`
  ([#28](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/28),
  [#18](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/18)). The checks on a single number
  don't apply in a list: `EventID: [9007199254740993, 1]` is written `/9007199254740992.0|1/ nocase`, so quote the
  values.
- A timestamp part such as `EventID|hour: 1` is a number to pySigma, so it is written `= "1" nocase` and compared with
  the whole field, not the hour (the known bug
  [#64](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/64)).

A **boolean** field (type `bool` in the bundled UDM schema, such as `network.is_proxy`) takes the literals `true` and
`false`. Google's search syntax reference says "Boolean fields accept true or false (case-insensitive, no quotes
required)"
([search-syntax-reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference)). On a
SecOps tenant `network.is_proxy = "true"` is rejected
([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55),
[#93](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/93)). So the backend writes
`field = true` or `field = false`, never quoted, never `!=`, never a regular expression and never with `nocase`.
None of the backend's field mappings points at a boolean field, so a rule names the UDM field directly.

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
  value with wildcards (including `contains`, `startswith` and `endswith`), a spelling of `true` or `false` that
  isn't plain ASCII, and a `|re`, `|cidr`, comparison or field reference value.

## Google SecOps limitations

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

## Development Status

This backend is currently under development. The following features are planned or in progress:

- [x] Customize backend to use regex for contains, startswith, endswith, etc.
- [x] Implement `nocase` for case insensitive matching in backend
- [x] Imply rule `event_type` using more robust category, service, product matching, and from EventID/EventCodes to determine appropriate field mappings
- [x] Pipeline testing
- [x] Backend testing
- [x] Confirm current field mapping and add more mappings for rule coverage
- [x] Add YARA-L v2.0 output format/converter in backend
- [ ] Add more robust field mapping logic
- [ ] Add $selection and $filter variables to YARA-L condition, and break out events into multiple lines based on $selection and $filter detection items for better readability

## 🚀 Latest Features

### Field Mapping Enhancements

- Introduced new field mappings for different event types
- Added separate mapping functions for common, process, network, file, authentication, and registry fields
- Improved flexibility and accuracy in field translations

### UDM Schema Validation

- Implemented `is_valid_udm_field` function to validate fields against the UDM schema
- Ensures that all mapped fields conform to the Universal Data Model (UDM) standard

### Pipeline Simplification

- Removed unnecessary transformations and postprocessing items
- Streamlined the pipeline to focus on core functionality

### Improved Error Handling

- Added `InvalidUDMFieldError` for better error reporting when encountering invalid UDM fields

### Code Optimization

- Refactored and optimized various utility functions
- Improved overall code structure and readability

### Testing Improvements

- Updated and expanded test cases to cover new functionality
- Enhanced test coverage for field mappings and UDM validation

These new features and improvements enhance the backend's ability to accurately convert Sigma rules to UDM-compliant queries, with better event type determination and more precise field mappings.

## 🔧 Processing Pipelines

The backend provides the following processing pipeline in `sigma.pipelines.secops`:

- `secops_udm_pipeline`: Converts Sigma rules into Google SecOps UDM (Unified Data Model) compatible format.

This pipeline performs the following transformations:

1. Determines the event types and field mappings from the rule's log source, and for some Windows logs its EventIDs (see [Event types](#event-types))
2. Maps Sigma field names to their UDM equivalents
3. Validates mapped fields against the UDM schema
4. Applies necessary transformations for UDM compatibility
5. Prepends `(metadata.event_type = <event_type>) AND` to the query if `prepend_metadata` is `True` and an event type applies

## 📤 Output Formats

The SecOps backend supports the following output formats:

- `default`: Plain Google SecOps UDM queries
- `yara_l`: YARA-L v2.0 output format (In Beta)

## 🗺️ Field Mappings

The backend includes comprehensive field mappings for various event types:

- Common fields (applicable to all event types, includes grouped fields)
- Process event fields
- Network event fields
- File event fields
- Authentication event fields
- Registry event fields
- DNS event fields
- Authentication event fields

These mappings ensure that Sigma rule fields are correctly translated to their UDM counterparts.

## 🤝 Contributing

Contributions to this backend are welcome. Please ensure your contributions align with the overall design of pySigma. Here are some ways you can contribute:

- Adding support for new event types
- Expanding field mappings
- Improving UDM schema validation
- Enhancing the YARA-L output format
- Writing additional tests

## 📄 License

This project is licensed under the LGPLv3 license.
