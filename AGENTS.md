# AGENTS.md

This file gives AI agents and other contributors the project facts and rules for working in this repository.

## Project overview

A [pySigma](https://github.com/SigmaHQ/pySigma) backend that converts Sigma detection rules into queries for Google
SecOps (formerly Chronicle). It has two output formats: UDM search queries (`default`) and YARA-L 2.0 rules (`yara_l`).

**Goal:** a backend as close to, as good as or better than pySigma's Splunk backend, subject to the differences of
YARA-L and UDM search.

This repository is the maintained fork of
[AttackIQ/pySigma-backend-secops](https://github.com/AttackIQ/pySigma-backend-secops), which has had no commits
since 2025-11-28. These names are easy to mix up:

| What | Name |
| --- | --- |
| PyPI package (this fork) | `pysigma-backend-google-secops` |
| PyPI package (AttackIQ's) | `pysigma-backend-secops` |
| Python modules (both packages) | `sigma.backends.secops`, `sigma.pipelines.secops` |
| sigma-cli backend and pipelines | `-t secops`, `-p secops_udm`, `-p secops_sysmon`, `-p secops_defender` and `-p secops_crowdstrike` (this fork only) |

Both PyPI packages install the same module files, so installing or uninstalling one changes the other. pySigma's
plugin directory still maps `secops` to AttackIQ's package, so `sigma plugin install secops` installs the old package
over this one. The installation page (`docs/installation.md`) explains both to users. Keep it accurate.

Work lands on this fork's `main` through pull requests. Issues and PRs already filed on the AttackIQ repository are
kept as a record. Don't open new PRs on AttackIQ's repository unless AttackIQ becomes active again.

## Supported Python and pySigma versions

- Python 3.11–3.15 ([#8](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/8)). Python 3.15 needs
  `google-re2` 1.1.20261208 or newer, the first release of that pySigma dependency with 3.15 wheels; `poetry.lock`
  pins it.
- pySigma `>=2.4.1,<3.0.0`
  ([#151](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/151)). 2.4.1 is the first pySigma release
  that declares Python 3.15 (its classifiers), and the first in which `SigmaFeatureNotSupportedByBackendError` is also
  a `NotImplementedError` and pySigma raises, locates and collects it itself. sigma-cli 4.2.0 requires
  `pysigma>=2.4.0`, so the floor is stricter than sigma-cli's.
- CI runs the tests on the locked pySigma, on the newest 2.x and on 2.4.1
  (`.github/workflows/test.yml`; change that version together with the requirement in `pyproject.toml`).

## Commands

Poetry 2.5.2 manages the environment and the lock file, and CI pins it to that version. Run it through `uv` with an
explicit Python, because `uvx` otherwise picks the newest installed Python, which may be 3.15. CI uses 3.14 for
linting and releases:

```bash
uvx --python 3.14 --from 'poetry==2.5.2' poetry install
uvx --python 3.14 --from 'poetry==2.5.2' poetry run python -W error::DeprecationWarning -m pytest
uvx --python 3.14 --from 'poetry==2.5.2' poetry run ruff check .
uvx --python 3.14 --from 'poetry==2.5.2' poetry run ruff format --check .
uvx --python 3.14 --from 'poetry==2.5.2' poetry run pyright
uvx --python 3.14 --from 'poetry==2.5.2' poetry check --lock
npx -y markdownlint-cli@0.45.0 --disable MD013 -- *.md docs
```

- **Tests** run from the repository root (pytest's `pythonpath = ["."]` is set in `pyproject.toml`). CI runs them
  with `-W error::DeprecationWarning`, so a new deprecation warning fails the build.
- **Ruff** is pinned to an exact version in the dev dependencies, because its formatting changes between versions.
  Use the pinned one, through Poetry, not a globally installed ruff.
- **Pyright** is also pinned. CI doesn't run it yet: see "Python coding standards" for its status.
- **CodeQL** runs in `.github/workflows/codeql.yml` on pushes and pull requests to `main` and weekly, scanning the
  Python code and the workflow files. Its results appear as code scanning alerts in the repository's Security tab.
- **Lock file:** the Poetry lock range is `python = ">=3.11,<4.0"` (in `[tool.poetry.dependencies]`). It matches the
  published `requires-python = ">=3.11"` apart from the upper bound, which Poetry needs in order to lock.
- **Updating dependencies for a security fix:** plain `poetry lock` keeps existing pins where they still satisfy the
  constraints. Use `poetry lock --regenerate` to pick up newer versions. Then check the lock with pip-audit:

  ```bash
  d=$(mktemp -d)
  python3 -c "import tomllib; print(''.join(f\"{p['name']}=={p['version']}\n\" for p in tomllib.load(open('poetry.lock','rb'))['package']))" > "$d/lock-reqs.txt"
  uvx pip-audit --no-deps --disable-pip -r "$d/lock-reqs.txt"
  ```

## Architecture

- `sigma/backends/secops/secops.py`: `SecOpsBackend`, a pySigma `TextQueryBackend`.
  - Options (#117): the constructor names its parameters (`processing_pipeline`, `collect_errors` and, by keyword
    only, `prepend_metadata`) and takes no `**kwargs`, so any other option is Python's `TypeError`.
    `_prepend_metadata_option` turns the option's value into `True` or `False`, or raises a `TypeError`. The option is
    handed to pySigma's constructor only when it is given, and `init_processing_pipeline` passes it to the pipeline as
    the variable `backend_prepend_metadata`. A subclass with options of its own must handle them before it calls
    `super().__init__()`.
  - It builds the query text: quoting, escaping, regular expressions and negation.
  - Unsupported features: `convert_rule` calls pySigma's and lets any `SigmaError` pass through unchanged, because
    pySigma has already filled in the rule's file and, under `collect_errors`, collected it (so a file is named once).
    Both also locate and collect the pySigma errors raised before they call pySigma's method. Nothing else is caught
    (see "Errors" under "Python coding standards").
  - Correlation rules (#97), in YARA-L only: every type but `value_percentile`. For `event_count`, `value_count`,
    `value_sum`, `value_avg` and `value_median`, all the rules a correlation rule refers to share the event variable
    `$event1`. For the temporal types (`TEMPORAL_TYPES`), each group of rules the condition needs an event of has its
    own (`_Slot`), numbered in the order of `rules`, or of the names in the condition when the rule has no `rules`. The
    rules that must not match share one more slot, the last.
    - `_temporal_condition` in `correlation.py` is the only reader of a temporal rule's condition (#173). It returns a
      `TemporalCondition` of positions in the rules: `required` has groups of rules, each of which needs an event that
      any one of its rules matches, and `absent` the rules that must not match. It accepts by shape and refuses
      everything else, and it rewrites nothing:
      - no condition, or a number (`_counted_rules`): every rule when only the count of all the rules meets it, or one
        group of all the rules when every count does. The count is from 1 to the number of rules, because YARA-L
        reports only on events;
      - an expression (`_named_rules`): parts joined with `and`, each a rule or several rules joined with `or`, which
        name all the rules once. A rule on its own may be repeated (`a and b and a`). A part may have `not` in front;
        then exactly one part must have none.

      "At least k of N" for 1 < k < N, counts that need a rule not to match, any other count that some of the numbers
      from 1 to N meet and others don't (`neq: 2` of three), and `or` or `not` over anything but rule names (a `not`
      also takes several joined with `or`) are refused. SecOps accepts `or` and "N of" between events
      only in a rule with two events (#55, C6), so the backend writes neither: rules joined with `or` share one slot
      and are written as `event_count` writes its rules (`alternatives_line`).
    - A temporal condition that asks for something the backend doesn't convert is refused with `_not_converted`: a
      short fact about what isn't converted, which must be true of every condition that reaches that refusal, then one
      fixed text per type that lists conditions that convert. The fixed text is built from `CONVERTIBLE_CONDITIONS`,
      and `tests/test_correlation_errors.py` converts every example in it. Don't put advice or a reason in the fact.
      A condition that can't be read as one is refused without the list: a number that is negative, too large or not
      whole (`whole_number_text`), a key that doesn't belong, such as `percentile`, and a tree changed in Python.
    - For `temporal_ordered`, `_check_order` also refuses a condition that is one group of several rules with no
      `not`, and a group whose rules aren't next to each other among all the rules, because a group takes one place in
      the order.
    - `not` converts only in `temporal_ordered` (the maintainer's decision, #173). The absent rules must all come after,
      or all before, the required ones in the order of the rules, and `match_line` ties the window to the required
      event: `over 5m after $event1` or `over 5m before $event1` (`TemporalCondition.absent_before`). Never write `not`
      with a window that isn't tied to an event: SecOps chooses where such a window starts, so it could hold the one
      event and miss the other. The absent slot has its queries and its group lines, and no order line, outcome lines
      or `meta:` `fields` names. Both forms compile (#55, C11) and found the right events on a tenant (C13,
      C15). The window after `$event1` includes its own timestamp (C16), so an event that matches both sides isn't
      reported; `before` wasn't tested for that.
    - `CorrelationInput.threshold` is `None` for the temporal types and `temporal` is `None` for the others.
      `every_event_condition` writes `$event1 and $event2`, or `$event1 and !$event2`, from the slot numbers. One slot
      alone gives `$event1`.
    - `tests/test_temporal_conditions.py` compares what each accepted condition asks for with what the written rule
      finds, for every small set of events, and pins the accepted conditions.
    - The slots of a temporal rule give their group-by fields to the same placeholders, which joins their events. A
      group-by field may be another UDM field in each slot, but `check_comparable` refuses fields that can't be equal:
      they must all be strings, all whole numbers, or all of one enumerated type. Inside a slot with several rules (a
      temporal group, or any other type) `_same_field` requires one UDM field for all of them.
    - `temporal_ordered` also gets an `event_order_line` for each two neighboring slots, which compares
      `metadata.event_timestamp.seconds` with `<=`, so two events in the same second match in either order.
    - In a rule with several event variables, a field's outcome variable ends with its event
      (`$field_target_ip_event2`).
    - `convert_correlation_rule` first makes a `_CorrelationPlan` (`_planned_correlation`), before pySigma's pipeline
      pass renames the rule's fields without a log source. `checked_correlation` (`correlation.py`) checks every value
      of the rule and copies it into an immutable `CorrelationInput`, and what the backend writes of the rule's
      correlation section comes only from that. pySigma still reads the section: its method for a correlation rule reads
      `type` and `condition` to choose which of its methods to call, all of which call
      `convert_correlation_rule_from_template`, and its `check_correlation_referenced_queries_length` reads
      `referenced_rules` to add up the lengths of the base queries. Since pySigma 2.6.0, the method also reads
      `referenced_rules` to refuse a correlation rule that refers to a rule with an invalid detection, and resolving the
      rule references, which `convert()` does, reads `aliases`.
    - `_check_converted` refuses a base rule that failed to convert, has no query, or whose stored queries aren't what
      the backend writes for it (a callback changed or dropped one), and one with a data table exclusion (#195).
      `convert_rule` clears a rule's earlier result first, so a failed conversion can't leave an old one behind.
    - `_names_from_pipeline` finds the UDM names of the correlation rule's fields in a base rule with one pipeline run
      per base rule, however many names there are (`field_lookup.py`). `convert_rule` calls `keep_original`, which
      keeps a copy of a rule from before its conversion, detection included, on a plain attribute, only when a
      correlation rule refers to it (`_backreferences`). `mapped_lists` runs the pipeline on a copy of that copy, with
      the wanted names in `fields`, because pySigma maps `fields` as it maps detection fields. So a step that depends
      on the rule's detection gives a group-by field the name it gives the rule's own fields.
      - Markers with a random token are put around the names, and what is between two markers is what became of the name
        there. The correlation rule's own `fields` count as one name, because only the whole list is needed. The result
        is used only when the markers come back as they were put there. Otherwise a step changed the list as a whole
        (`set_field`, or a step that sorts, drops or repeats names, or rewrites every name, for example to title case;
        one that adds a prefix works), and the correlation rule is refused with a `SigmaTransformationError` that names
        the base rule. There is no second way to find the names. A
        name with nothing between its markers was dropped or moved, and is refused too (`_checked_udm_field`).
      - It refuses a group-by or condition field that is only a part of the URL in the base rule (`is_url_part` in
        `web.py`, #228, #229), because its UDM name, `target.url`, no longer says so.
      - An error a step raises isn't caught. Only a `SigmaError` about a marker, such as a strict field mapping's, is
        replaced by one that explains the marker, with the original as its cause. So a pipeline that refuses every name
        it doesn't know can't convert correlation rules. None of this package's steps does any of that; keep it so when
        adding a step.
      - One difference remains: a step whose condition looks in the rule's `fields` also finds the looked-up names.
      - The names are looked up in every base rule, so their number is limited: more than `MAX_GROUP_BY` (20) `group-by`
        entries are refused before any look-up, and only the first `MAX_LOOKED_UP_FIELDS` (100) of the correlation
        rule's own fields, repeats not counted, are looked up. The rest (`CorrelationInput.other_fields`) follow in the
        `meta:` `fields` line as the rule names them, without an event variable, and aren't in `outcome:`.
      - Also before any look-up, `_check_look_up_size` refuses a correlation rule whose names to look up have more than
        `MAX_LOOK_UP_CHARACTERS` (10,000,000) characters, added up over its base rules, each name with `$event1.` in
        front. An alias counts as the field it names in each base rule. `check_group_name` refuses a group-by name that
        is too long.
      - The copy of the first conversion is kept when a rule is converted again, for example to YARA-L after the default
        format. It is replaced after a failed conversion or when the rule has another detection object. A rule edited in
        place after a successful conversion isn't noticed.
      - A base rule that was converted before any correlation rule referred to it has no copy and is refused.
      - pySigma's pipeline pass renames a correlation rule's own fields, so `convert_correlation_rule` marks the rule
        (`_RENAMED_ATTRIBUTE`) when that pass has started and refuses a marked rule. A rule refused before the pass can
        be converted again.
    - Postprocessing steps of a caller's pipeline don't reach the base rules' queries in a correlation rule. This is a
      documented limit. pySigma leaves the queries of a rule a correlation rule refers to unfinalized (`convert_rule` in
      `sigma/conversion/base.py`), and `_slot_queries` writes them again from the condition. So a step limited to
      ordinary rules that adds a filter to the query text changes only a base rule's own output (`generate: true`),
      without an error, and one that also changes the correlation rule's text is refused. A processing step that adds
      the filter to the rule's condition, such as `add_condition`, reaches both.
    - `grouping_field` and `counted_field` (`correlation.py`) then accept only a field in the UDM schema of a supported
      kind, and refuse a grouped alias, because `$event1.hostname` doesn't compile, `$event1.grouped.hostname` finds no
      events, and a match variable can't be assigned inside an `or` (#55, C1).
    - For the four types that look at a field's values, `field_is_set_line` adds `$event1.<field> != ""` (or `!= 0`) to
      `events:`, because an event without the field reads as `""` or 0 (#55): a group whose events all lack it would
      meet a condition such as `lt: 100`. Events that really hold 0 are left out too. So on an unsigned field the
      smallest sum, average or median is 1, and `check_reachable` refuses a condition only a smaller number meets.
    - `_slot_queries` writes a base rule's conditions again from its condition tree for `$event<n>`, inside
      `_writing_event`, which sets the event number and always resets it. `_field_text` is the only place that puts that
      number into a field name in a query. Both paths that write a field name go through it: `escape_and_quote_field`
      and the `|cidr` template. In an ordinary conversion it returns the name unchanged. A query expression from the
      operator's pipeline is text that `_field_text` can't change, so `_checked_expression` refuses one that names any
      variable but the event being written. It also looks inside the key of a map field, so an expression on
      `additional.fields["$name"]` is refused in a correlation rule (a known limit, #111).
    - `convert_correlation_rule_from_template`, which all of pySigma's methods for the types call, lays out the
      sections (`_correlation_sections`) and records the text on the rule. `YaraLPostprocessingTransformation` writes
      only that exact text, so a callback or postprocessing step that changes it is an error.
    - Tests: `tests/yara_l_checker.py` reads a whole rule and lists what is wrong with its form (section order,
      undeclared or repeated variables, an event that isn't joined or isn't in `condition:`, and so on). The only code
      of this package it uses is `is_repeated()`, to report an `all` or `any` that isn't in front of a repeated field
      (it doesn't report a missing one), and to find the repeated message that the field of a data table exclusion is
      in, whose other fields a line may not name without `any` or `all`. The backend that `new_backend` in
      `tests/correlation_helpers.py` returns checks every YARA-L rule it writes this way, so use it for new correlation
      tests.
  - Condition writers: one recursive writer, `_written`, writes the whole condition tree, with `_and_written`,
    `_or_written`, `_field_written` and `_negation_of`. Each returns a `_Written`: the text, the operator at its
    top level, which tells the caller where to add parentheses, and `bare_or`, whether the text has an OR outside
    parentheses or the backend can't tell. `bare_or` is false for a single comparison or function call, for a
    condition that writes its own parentheses (an `_AnyOf`, an `_AllOf`, a `_FieldComparison`, a negated `|cidr` call,
    a negated lookup, an OR below the top of the tree), for a negated `_AnyOf`, for a value list and a negated one, and
    for every AND; it is true for an OR without parentheses of more than one part, or of one part that has a bare OR,
    and for plain text from pySigma's writers (a query expression).
    `convert_condition` and the public `convert_condition_or`, `convert_condition_and`, `convert_condition_not` and
    `convert_condition_field_eq_val` return the text it gives.
    A positive expansion (`|windash`, `|base64offset`) is built in `_field_written` as an OR of its values with no
    parent, so, as in pySigma, it has no parentheses of its own.
  - Parentheses in an AND (#16): `_and_written` and `_joined("AND", ...)` put the arguments of an AND in parentheses
    through `_grouped_in`, which adds them to a part that has a bare OR (a positive expansion with more than one
    value, or a query expression) or whose top operator is OR. `_and_written` sends it only a `not` argument and a
    part with a bare OR, because an OR argument of the condition has already written its own parentheses and would
    get a second pair. The other ANDs the backend writes are inside the text of one field condition or value list,
    and join parts that have no OR outside parentheses.
  - Parentheses around the query (#102): the `convert_condition` override keeps the `_Written` of each of the
    rule's conditions on its `ConversionState` (a plain attribute), and the `finish_query` override records the
    finished text on the rule, through `grouping.py`, when `bare_or` is false and pySigma's `finish_query` left the
    text unchanged. The `convert_rule` override clears the record first. The postprocessing steps leave out the
    parentheses around a query only when its exact text is recorded (see `postprocessing.py` and
    `yara_l_sections.py` below).
  - Negation: `_written` (and `_and_written`, for a `not` argument) hands the negated part of
    the condition to `_negation_of`, which never writes `NOT` in front of a group. It swaps AND and OR under a `not`
    (De Morgan's laws), cancels a double negation, and turns a negated expansion (`|windash`, `|base64offset`) into
    an AND of negated values, until each negation applies to one field condition or one value list.
    `_field_written(cond, state, negated)` is the only place a field condition is negated: the value
    writers in `_field_condition` return a `_Comparison`, written with the opposite operator when negated, a
    `_BoolComparison` (a bool field), written with the opposite literal, an `_AnyOf` (several names on an enum field),
    written as `(field = "A" OR field = "B")` and when negated as `field != "A" AND field != "B"`, an `_AllOf` (a
    comparison on a numeric field that also needs `field != 0`), written as `(field < N AND field != 0)` and when
    negated as `(field >= N OR field = 0)`, a `_FieldComparison` (`|fieldref`, see "Field references" below), or a
    `_FunctionCall` (`|cidr`), written as `(NOT ...)`. These texts differ on a field that can hold several values (see
    "Repeated fields" below). A negated query expression (the pipeline's text) goes to `_negated_lookup`
    (see "Negated lookups" below). A negated value list goes
    through `convert_condition_as_in_not_expression`. A condition a pipeline removed (`None` in the tree) is left out,
    negated or not, as pySigma's base backend does.
  - Negated lookups (#119): pySigma's `query_expression_placeholders` step turns a `|expand` placeholder into a query
    expression, the pipeline's text with `{field}` and `{id}` in it, which the backend writes as it is when positive.
    `_field_written` sends a negated one to `_negated_lookup`, after the positive text was built, so the errors of the
    positive condition come first. It writes it only when:
    - the expression is, in full, `{field} in %{id}`, `{field} in regex %{id}` (each may be
      followed by a space and `nocase`) or `{field} in cidr %{id}` (`_LOOKUP_EXPRESSION`), and the name fits
      `_LOOKUP_NAME` (a list, or a table and a column, in ASCII letters, digits and `_`);
    - the field is in the schema and holds one value (`is_repeated`, in both formats), or can be written as an
      exclusion (see "Data table exclusions" below). A grouped alias is judged by all
      its members in the schema. In the bundled schema only `file_path`, `process_id` and `namespace` have no repeated
      member (`tests/test_negated_lookups.py` checks that list against the schema). A map field with a key holds one
      value.

    It is written as a `_FunctionCall`, `(NOT ...)`; a grouped alias keeps its name in the default format, and in
    YARA-L is an `_AnyMember` of one negated lookup per member. A negated query expression without a field is
    refused in `_negation_of`. No list name is built by the backend: it is in the pipeline's text, or is the rule's
    placeholder name when the pipeline has no mapping for it.
  - Data table exclusions (#195): in YARA-L, a negated data table lookup on a repeated field is left out of the query
    and written as a join with the table, grouped by the event's ID: `$event_id = $event1.metadata.id`,
    `$listed = $event1.<field>`, the join of `$listed` with `%table.column`, `$event_id over 5m` in `match:` and
    `and #table = 0` in `condition:` (#55, D13 to D24).
    - `_joinable` is the only code that decides which lookups that is right for. `convert_condition` calls it on the
      whole condition tree before anything is written. The join covers the whole rule, so it takes only lookups that
      every matching event must pass: those reached from the top through the parts of an AND, the parts of a negated OR,
      and NOT. It returns the condition objects, and `_no_join_reason` compares them by identity. An object that is in
      the tree twice isn't returned. Every other lookup on such a field, those in a negated value list, a negated `|all`
      or an expansion included, is refused by `_negated_lookup`, with the reason from `_no_join_reason`. So are more
      than one such lookup, a grouped alias, a field that isn't text, a reference list, `in regex` with `nocase`, and
      every one in the default format.
    - `_negated_lookup` records a `TableExclusion` (`exclusions.py`) as a plain attribute of the `ConversionState`, and
      `_field_written` returns `None`, as for a condition a pipeline removed. `convert_condition` refuses a rule that
      has nothing else, whatever event type it gets. `finish_query` refuses a rule with several conditions, because
      pySigma pairs queries and states by position after it has dropped the conditions without a query.
    - `finalize_query` puts the record on the rule object only while the postprocessing steps run (`handed_over`), and
      then raises an error unless the finished text has the lines of the exclusion (`exclusion_is_written`), in every
      output format. This is what keeps an exclusion from being lost: a pipeline without the YARA-L step, or a step that
      changes those lines, gives an error. A callback can change the query, but not the exclusion.
    - `YaraLPostprocessingTransformation._check_exclusion_fits` reads the finished `events:` lines and refuses a
      condition that names the joined field, or a field of the same repeated message, without `any` or `all`. SecOps
      tests all such names on one entry of the list, the join included, so the join wouldn't see the other entries. It
      also refuses another join with a data table, which only a pipeline's own text can hold.
    - A correlation rule has its own `match:` section, so `_check_converted` refuses a base rule with an exclusion. The
      base rule's own output (`generate: true`) has it.
    - Tests: `tests/test_data_table_exclusions.py` has the whole rules, the errors and the ways to lose an exclusion.
      `tests/test_data_table_exclusion_meaning.py` compares each condition tree of up to three parts with its rule on
      sample events. `tests/yara_l_checker.py` checks the form of the join.
  - Repeated fields (#75, #179, #199): SecOps tests a condition with a bare field name on one value of a repeated field
    at a time, in a UDM search and in a YARA-L rule. So `!=` also matches an event where only some values differ. In a
    rule, one value must also meet all such conditions, so two conditions can't be met by two values. `any` and `all` in
    front of the name look at the whole list. A `_Comparison`, a `_BoolComparison`, an `_AnyOf` and an `_AllOf` hold a
    `_Field` (a `_FunctionCall` holds the finished call, and the list writers make a `_Field`): the name's text,
    `repeated`, which `_is_repeated` sets in both formats when `is_repeated()` finds the UDM field in the schema, and
    `in_search`, which `_in_search` sets for a name without `$event1.`. Both are decided from the condition's field
    name, before `_field_text` puts another event number in, and never from finished text. `_Field.modified` is the only
    code that writes `all` or `any` in a query (`metadata_field` writes `any` in a condition in front of it), and only
    when `repeated` is true: SecOps rejects them on a field with one value. It never writes `any` in a search, where
    each condition is tested by itself and the bare name already means that some value matches. So the texts below with
    `any` are those of YARA-L, and a search has them without it.
    - Positive: `any field = "A"`, also for each comparison of an `_AnyOf` and inside a `_FunctionCall`
      (`net.ip_in_range_cidr(any field, "...")`), and for a value list `any field = /^a$|^b$/`. It is written also when
      a rule has only one condition on the field.
    - Negated: `all field != "A"`, also for each comparison of an `_AnyOf` and of a value list. A bool flips its
      literal, `all field = false`. A `_FunctionCall` keeps its `any` in YARA-L:
      `(NOT net.ip_in_range_cidr(any field, "..."))`.
    - Negated `|cidr` in a search: there the call is tested on one value at a time, with `NOT` and with `any` too, so a
      `_FunctionCall` on a repeated field also holds the network (`excluded`) and is written `all field != /pattern/`,
      with `nocase` for IPv6. `_network_pattern` makes the pattern from the parsed network. An IPv4 pattern is written
      from the octets. An IPv6 pattern comes from pySigma's `SigmaCIDRExpression.expand()`, asked about one part of the
      range at a time, whose prefix ends with a whole hex digit, because `expand()` leaves out patterns that a wider one
      covers. `_ipv6_pattern` limits the number of groups after `::`, where `expand()`'s pattern would also match
      addresses outside the range. The pattern reads an address in full (as SecOps stores it) or as RFC 5952 shortens
      it, without leading zeros and without an IPv4 address at the end. `tests/test_search_exclusions.py` compares it
      with Python's `ipaddress`.
    - `null`, an empty string and `|exists` ask only whether the field is set, which the writers record as `is_set` on
      the `_Comparison` or `_BoolComparison`. "Not set" is `all field = ""` (or 0, `false`, or the enum's first name)
      and "set" is `any field != ""`, whether or not the rule negates it. An explicit 0, `false` or first enum name
      isn't `is_set`: it is a value like any other.
    - A negated `_AllOf` is refused by `_check_negatable`, because `all` applies to one comparison and not to an OR of
      two. A double negation isn't, because nothing is negated in the end.
    - Each member of a grouped alias decides for itself.
    - A map field with a key (#111) is never repeated, also under a repeated field such as `security_result`: Google's
      expressions page says that a map gives the first value, and that `any` and `all` can't be used with one.
    - A negated condition that an empty value also matches (a `|re` that matches the empty string, an explicit 0,
      `false` or first enum name) is written like any other negated condition, with no special case. "Sources of
      truth" says what is known about these conditions on an event where the field isn't set.
    - These write the bare name of a repeated field on purpose, so one value at a time is tested: an `_AllOf`
      (`(field < 5 AND field != 0)`), whose two comparisons must be about the same value; the correlation lines in
      `yara_l_sections.py` (the group variable, the counted field and its `!= ""` or `!= 0` line); an `outcome:` line;
      and a query expression, which is the operator's text. A `_FieldComparison` refuses a repeated field.
    - Known limits: in YARA-L, a positive `_AllOf` is tested on one entry of the list at a time, so it can limit which
      entries the rest of the rule uses. In a search, two entries can meet its two comparisons.
    - Tests: `tests/test_repeated_fields.py` has the written text of each form, and `tests/test_search_exclusions.py`
      whole searches. The first also runs random rules
      (`tests/random_rules.py`) through `tests/query_oracle.py`, whose events can hold lists, and compares what the
      query finds with what the rule means. `tests/repeated_fields.py` lists the repeated fields the tests use by hand,
      so the tests don't take them from the schema.
  - Enum fields: `_field_condition` sends a condition on a field whose type in the UDM schema is an enum (looked up with
    `value_type`) to `_enum_condition`, which never writes a regular expression or `nocase`. It matches the rule's value
    against the field's enum names and writes each matching name as `field = "NAME"`, in the schema's order, in
    parentheses joined with OR when there are several. A value list on an enum field is kept off the list writers by the
    `decide_convert_condition_as_in_expression` override, so each value comes back through `_enum_condition`. An
    expansion (`|windash`, `|base64offset`) isn't sent there itself: `_field_written` writes it as an OR of its values,
    and each value comes back through `_enum_condition`. A query expression keeps pySigma's writer. `""` is never
    written on an enum field: `null`, an empty string and `|exists` compare with the field's first name in the schema,
    and a `|re` pattern that also matches the empty string matches that first name too, because the backend treats an
    unset enum field as holding its first name. That rests on a tenant check of `network.ip_protocol` only (#55: `= ""`
    doesn't compile, and `= "UNKNOWN_IP_PROTOCOL"` finds events with no protocol) and on Google's pages, quoted in
    `_enum_condition`'s docstring.
  - Numeric fields: `_field_condition` sends a condition on a field whose type in the UDM schema is `int32`,
    `int64`, `uint32`, `uint64`, `float` or `double` to `_number_condition`, which writes
    `field <operator> <number>` in plain decimal digits, never quoted, a regular expression or `nocase`: SecOps
    rejects a quoted value and a regular expression there (#55, #83). The number text must fully match
    `_INTEGER_TEXT` (or `_DECIMAL_TEXT` on a float or double field) and lie within the type's range
    (`INTEGER_MAXIMUMS` and `FLOAT_MAXIMUMS` in `field_types.py`); negative numbers are rejected, and so are whole
    numbers above 2^53 that pySigma read as inexact floats and floats it holds in exponent form (`1e-07`). For those
    last two, an equality value's message says to quote the number; a comparison's says the threshold can't be used,
    because `SigmaCompareModifier` accepts only an unquoted number (#103). `null`, an empty string and `|exists`
    compare with 0, the zero value Google documents for numbers; a tenant check of `target.port` (#55) confirmed
    that `= 0` finds events without the field and `!= 0` every event with it, in UDM search and YARA-L. The same
    tenant check showed that a comparison treats an unset field as 0 (`target.port < 1` returns events without a port),
    while a Sigma comparison doesn't match a missing field. So `_number_comparison` treats 0 as "not set", using the
    values the field's type can hold (`INTEGER_MINIMUMS` and `INTEGER_MAXIMUMS`, or plus and minus `FLOAT_MAXIMUMS`): a
    comparison whose range includes 0 gets an extra `field != 0` (an `_AllOf`; `field != 0` alone for `|gte: 0` on an
    unsigned field only), and one whose range holds only 0, or nothing, is rejected (on an unsigned field `|lt: 0`,
    `|lt: 1` and `|lte: 0`; on any field `|gt` of the type's largest value). Signed fields can hold negative values, so
    `|lt: 0` there is `field < 0` and `|gte: 0` is `(field >= 0 AND field != 0)`. Value lists and expansions go value by
    value, as on enum fields.
  - Boolean fields (#93): `_field_condition` sends a condition on a `bool` field to `_bool_condition`, which returns
    a `_BoolComparison` (`field = true` or `field = false`). Negation flips the literal, because `!=` is never written
    with a bool; `_field_written` is still the only place that negates. `true` and the strings
    `'true'` and `'false'` (ASCII, any case) are those literals; `false`, `null`, an empty string and
    `|exists: false` are `= false`, Google's documented zero value for a bool, and `|exists: true` is `= true`. A
    tenant check of `network.is_proxy` (#55) confirmed that `= false` finds events where it is unset, `= true` finds
    only events where it is true, and a quoted `"true"` is rejected. Every other value is rejected. Lists and
    expansions go value by value. Of the field mappings, only Okta's `securityContext.isProxy` targets a `bool` field;
    `dns.header.flags` becomes conditions on four of them (`network.py`, #236).
  - A number on a string field, or a grouped field whose members are all strings (#84): `_field_condition` sends a
    `SigmaNumber` or `SigmaCompareExpression` on a field whose `value_kind` is `"string"` to
    `_number_on_string_field`, which writes the digits as a quoted string with `nocase`, like the same digits quoted in
    the rule, and rejects a comparison. The digits come from `_string_field_number_text`, which rejects a float Python
    writes in exponent form or one pySigma read inexactly from a whole number above 2^53. In an OR of strings and
    numbers on such a field, each number gets the same check, with the same error in both formats, from
    `decide_convert_condition_as_in_expression`, before any of the list is written (#162). In any other list (an `|all`
    list, or one with another type of value), a number is checked when it is written, so an earlier value that can't be
    written gives its own error first. `_number_on_string_field` is a branch, not a `_TYPED_WRITERS` entry, because a
    `"string"` entry would also take string lists off the list writers (#28, #18).
  - Value lists: `decide_convert_condition_as_in_expression` is the one place that decides whether an OR of one field's
    values is written as one list (by `_list_written`) or value by value (each value through `_field_written`). The
    values of one expansion aren't sent there: `_field_written` always writes them one by one. This is the complete list
    of the cases in which it has a whole list written value by value:
    - pySigma's own method, which it asks first, says no. With this backend's settings that is an AND, such as `|all`
      gives (`convert_and_as_in` is false); parts that aren't all conditions on one and the same field; a value that
      isn't a string or a number, such as `null`, a `|re` pattern, a `|cidr` value, `|exists` (which `*` alone is by
      then, see `output_format_processing_pipeline` below), an expansion, a `UrlPattern` (`web.py`), a
      `RegistryPath` (`registry.py`), a `DevicePath` (`device_paths.py`) or a query expression; or, since pySigma 2.6.0,
      a timestamp part. Strings with other wildcards are allowed (`in_expressions_allow_wildcards`);
    - a value is a timestamp part, which is then rejected. Only pySigma before 2.6.0 lets one get this far;
    - some values are `|cased` and some aren't, a number counting as not cased (#29). One regular expression has one
      case rule, so each value keeps its own by itself. Inline `(?i:...)` groups aren't used, because no tenant check
      has shown that SecOps accepts them;
    - the field has a typed writer (`_TYPED_WRITERS`), which may be the one that refuses the field (#94);
    - the field is a grouped alias (`_grouped_alias`, from the schema's `GroupedFields`), in either format, and a value
      is the empty string, which on an alias means no member is set (M2), not that one member is empty (#161);
    - the field is repeated (`_is_repeated`), in either format, and a value is the empty string, which means that no
      value is set, not that one value is empty (#75, #199). On any other field the empty string stays in the list as
      `^$`;
    - on an alias, in either format, a member has a typed writer.

    Otherwise it is one list, with `nocase` unless its values are all `|cased` (#29): the two list writers use the
    `case_sensitive_` templates for a `|cased` value.
  - Field references (#118): `_field_condition` sends a `SigmaFieldReference` on a field without a typed writer to
    `_field_comparison`, which returns a `_FieldComparison` of two checked names:
    `(a = b nocase AND a != "")`, and negated `(a != b nocase OR a = "" OR b = "")`, both in their own parentheses. A
    text field that isn't set reads as `""`, and in Sigma it equals nothing, so the first form needs `a != ""` and the
    negated one both `= ""` conditions. `|cased` leaves out `nocase` on the comparison.
    - Refused, with the same error in both formats: `|contains`, `|startswith` and `|endswith` with `|fieldref`, and a
      comparison in which either field isn't in the schema, is a grouped alias, doesn't hold text or can hold several
      values, checked in that order for the condition's own field and then for the other. A typed writer refuses a field
      reference on its field before that, with its own error. A grouped alias is refused before `_field_written` turns
      to its members.
    - Refused before those checks, by the pipeline, on either side: a field that is only a part of the URL in a proxy or
      web server rule (`web.py`, #228, #229), and with an EDR pipeline a field that its table refuses or that stands for
      two UDM fields or whose values are stored in a form of their own (`edr.py`, #215, #214).
    - Refused after those checks: two names for one UDM field (the maintainer's decision). In a `process_creation`
      rule, `ParentImage|fieldref: ParentProcessImage` would compare `principal.process.file.full_path` with itself,
      which finds every event where the field is set. `User|fieldref: User` is refused too, because the backend sees
      only the UDM names.
    - `_field_written` refuses an expansion of field references (`|windash|fieldref`): pySigma's field mappings, the
      step that adds `$event1.` included, don't reach a reference inside an expansion.
    - pySigma never puts a field reference in a value list (see "Value lists").
    - `tests/test_field_references.py` compares the queries with the rules on sample events, with both possible
      answers of `!=` for an event where only one field is set (see "Sources of truth").
  - Refused fields (#94): `_refused_condition` raises `SigmaFeatureNotSupportedByBackendError` for every condition on a
    field of kind `message` (a group of fields, such as `principal`) or `other` (a timestamp, bytes and the other
    types `UDMFieldType` lists), so nothing is written for one. A query expression from a pipeline is still written
    (negated, only a lookup, see "Negated lookups"),
    and the timestamp modifier error (#64) comes first. A field the schema doesn't have keeps the general writers.
  - The enum, numeric, bool, message and other kinds are dispatched through `_TYPED_WRITERS` (field kind to writer,
    which writes the condition or, for message and other, raises). It is read by
    the only two gates to a value writer: the top of `_field_condition` and
    `decide_convert_condition_as_in_expression`, which
    returns False for every kind in the table. A grouped name such as `process_id` takes its members' shared kind
    (`value_type` and `value_kind` in `field_types.py`); in the bundled schema all members are strings.
  - Grouped aliases (#145, #199): a YARA-L rule has no field for a grouped alias such as `hash` or `user`
    (`$event1.hash` doesn't compile, and `$event1.grouped.hash` compiles but finds no events, #55 G8 and G9).
    UDM search accepts the bare alias (U1), but there `alias != "A"` also finds an event in which only some members
    differ, and `all` isn't accepted with an alias. `_member_fields` is the one place that decides whether an alias is
    written as its member fields, which come from the schema's `GroupedFields`: always for a name with an event variable
    (`$event1.<alias>`, which each member then has in front too), and in a search only when no member may match or none
    may be set (`_no_member_may_match`: a negated condition, or `null`, an empty string and `|exists: false` when not
    negated). Any other condition in a search has the alias, so `not null` is `alias != ""`. `_field_written` first
    writes the condition for the alias itself (so a rejected value names the alias in both formats), then
    `_member_condition` writes it for each member through `_field_condition` and returns an `_AnyMember`: positive
    `(m1 ... OR m2 ...)`, negated an AND of the opposite conditions without parentheses; for `null`, an empty string and
    `|exists: false` (`every`) positive `(m1 = "" AND m2 = "")`, negated `(m1 != "" OR m2 != "")`. A query expression is
    `((t1) OR (t2))`; negated, only a lookup is written (see "Negated lookups"). `_list_written` is the one place a
    value list is written: on an alias that is written as its members, each member gets its own list, joined with OR,
    and negated each member's negated list joined with AND. "Value lists" above says which lists are written value by
    value instead; in those, each value has the form it has alone on the alias. None of these texts has an OR outside
    parentheses.
    A negated every-form inside an OR gets a second pair of parentheses from `_or_written`, as a negated `_AllOf` does.
  - Hash routing (#110): on the alias `hash`, `_member_fields` sends a value only to the members for its algorithm
    (`_hash_value_algorithm`): the one the pipeline recorded (`hash_algorithm` in `hashes.py`), or for a string of
    only hex digits without wildcards, the one its length gives (32 MD5, 40 SHA1, 64 SHA256). Members are matched by
    the last part of their name (`md5`, `sha1`, `sha256`). Any other value, or a value a later step rebuilt (which
    loses the recorded algorithm), goes to all 13 members. This assumes a digest of one algorithm is never kept in
    another algorithm's field.
  - Rule length: `finalize_query_yara_l` rejects a finished YARA-L rule longer than `MAX_RULE_CHARACTERS`
    (1,000,000, in `yara_l_sections.py`) with `SigmaFeatureNotSupportedByBackendError`; a tenant rejected a longer
    rule (#55, M3); whether that limit counts characters or UTF-8 bytes is unverified (M7), and the backend counts
    characters. The message ends by suggesting a SecOps data table looked up with `in %table.column` for long
    value lists (Google's reference list syntax page documents `in %data_table_name.column_name`, and
    `in regex %table.column` for regular expressions); the backend doesn't write such a lookup itself. The default
    format has no check.
  - `output_format_processing_pipeline` has a pipeline for each format. Each starts with `DropEmptyTextTransformation`
    and then `StarToExistsTransformation`, so in these pipelines both run after every step of the backend's and the
    caller's pipelines; `yara_l` adds the YARA-L pipeline's own steps after them. An empty part or a `*` left by a step
    added after them in an output format pipeline isn't covered, a pipeline put in the table in place of one of these
    has the two steps only if it includes them, and a value built in Python and given to a writer method without a
    pipeline isn't covered either.
    - `StarToExistsTransformation` (#187) is the only place that gives `*` alone (a string of only `*`: `'*'`, `'**'`,
      `|contains: ''`, `|cased` or not) its meaning: it replaces the value with `|exists: true`, also inside an
      expansion. So the writers never see `*` alone from a rule. It leaves keywords and `|re` patterns alone. Steps
      before it see the `*`: Sysmon's registry `EventType` and `Hashes: 'MD5=*'` stay errors, and on a URL's query
      string the URL step (`web.py`) reads it as any query string. `to_dict()` still gives the `*`: the step leaves
      `original_value` alone, and the new value (`_ExistsFromStar`, a `SigmaExists`) is itself saved as the text it
      replaced, because another step may copy the item's values into `original_value`, for example one that changes
      another value of the item when the rule is converted again.
    The class attribute is a plain table, read whenever a pipeline is built: at each `convert()`, and in
    `convert_rule()` and `convert_correlation_rule()` when there is no pipeline yet, when the kept one is for another
    format, and at each call from a conversion callback. So a step appended to one of its pipelines, a pipeline assigned
    into it or a replaced table then applies to every backend object that uses the table, whenever the object was
    created.
    Backends in different threads can't share a step: pySigma's `ProcessingPipeline.__add__`, which combines the
    pipelines for each conversion, detaches each step and attaches it to the combined pipeline, and raises "Pipeline
    for processing item was already set." when another thread attached it in between. So the `init_processing_pipeline`
    override, which otherwise repeats pySigma's method, gives each conversion copies of this package's own steps
    (`_OWN_STEPS`, recognized by identity), wherever they are in the three pipelines it combines
    (`_own_steps_copied`). `tests/test_output_format_pipelines.py` compares the combined pipeline with the one
    pySigma's method makes. A step that a caller or subclass supplies isn't copied, and neither is a condition someone
    adds to one of this package's steps: everything that uses it shares it. The steps of `secops_udm_pipeline()`,
    `secops_sysmon_pipeline()`, `secops_defender_pipeline()` and `secops_crowdstrike_pipeline()` aren't copied either,
    so each thread needs its own backend and its own pipelines. (The Sysmon and EDR steps also keep the mapping of the
    rule they are working on, and the URL step its field group.) A subclass that overrides `init_processing_pipeline`
    must call `super()` (`SecOpsBackend`'s method), or its backends share this package's steps and conversions in
    different threads can fail.
  - It does not add the SecOps pipeline by itself (`requires_pipeline = True`). Callers pass
    `secops_udm_pipeline()`, or `-p secops_udm` in sigma-cli.
- **Design rule for pipelines (the maintainer's decision):** `secops_udm` stays generic. It maps each Sigma field to
  exactly one UDM field, and holds the mappings Google's parsers agree on. When a rule itself names the product that
  recorded the event (for example `product: okta`), that product's mappings go in `secops_udm`, which applies them by
  itself (the maintainer's decision, 2026-12-28; so far Sysmon's, for `product: windows` with `service: sysmon`,
  GitHub's, OneLogin's, Duo's, FortiGate's, Okta's, Microsoft Entra ID's audit and sign-in logs' and Zeek's). Entra
  ID's sign-in logs have two parsers, so only fields that both store alike are mapped. Google has
  three default parsers for Zeek logs (`BRO_JSON`, `BRO_TSV` and `CORELIGHT`), and only `BRO_JSON` is searched, because
  for about half of the mapped fields Google's pages for the other two give another UDM field or none (#129). A rule
  that names a product such as GitHub also gets a condition on the product's log type in front of its query
  ([#114](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/114)). Only products do (the maintainer's
  decision): operating systems, Windows logs (Sysmon's included), Linux services and categories don't. A Zeek rule also
  gets a condition on the kind of log (`metadata.product_event_type`), because the log type holds all kinds of Zeek log.
  A product is added with a row in `PRODUCT_SOURCES` (`event_types.py`), keyed by product and service, the field group
  the row names in `mappings.py`, and a table on `docs/products.md`. A separate pipeline is for products that differ
  where the rule doesn't name them, such as Sysmon or an EDR behind `category: process_creation`. An operating system
  (`product: windows`) doesn't name the recording product. So mappings that belong to one parser (fields that live in a
  map, such as `additional.fields[...]`, and fields a parser fills differently, see
  [#109](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/109)) and that the rule doesn't name go in
  separate pipelines for that parser, as Sysmon's do in `secops_sysmon` and those of EDR products in `edr.py`. Where a
  rule may name the product or not, one function makes the steps for both pipelines (`sysmon_items`), so they can't
  differ. Users add such a pipeline with sigma-cli's `-p` only for the products they ingest, as pySigma's Splunk backend
  does (`splunk_windows`, `splunk_cim`). A Sigma field with no one UDM field, such as `CurrentDirectory`, is left
  unmapped and refused with the reason (`UNMAPPED_FIELD_REASONS` in `mappings.py`, #109). No Sigma field maps to a list
  of UDM fields by default, because pySigma turns a list into an OR of the alternatives in every rule that uses the
  field (`FieldMappingTransformationBase.apply_detection_item` in pySigma 2.4.1's
  `sigma/processing/transformations/base.py` builds a `SigmaDetection` with `item_linking=ConditionOR`; since 2.6.0 the
  alternatives of a `|neq` item are joined with AND). A condition on
  `metadata.log_type` for rules that don't name the product belongs in the user's own pipeline
  (`docs/custom-pipelines.md`). One exception, also the maintainer's decision: in YARA-L the backend writes a grouped
  alias (`hash`, `user` and the others) as an OR of its member fields. The alias is Google's own and that OR is what it
  means in UDM search (#55, U2); a rule has no field for it (#145). This is how the backend writes an alias, not a
  mapping choice. The default format keeps the alias, except where no member may match or none may be set (#199).
  Another is `User` in Sysmon's events: Google's parser stores the two parts of `DOMAIN\name` in two fields, so a
  condition on it is split between them (#109). Another is `Image` in process creation rules with `secops_defender`:
  Google's parser stores it in one of two fields, depending on the event, so a condition on it searches both (#215).
  Another is the fields that Google's parser for CrowdStrike Falcon moved in December 2026, such as `TargetFilename`:
  stored events keep the old field, so with `secops_crowdstrike` a condition searches the old and the new one (#214).
  Another is the import hash in driver load rules with `secops_crowdstrike`: the events have values in two fields, so a
  condition searches both (#214).
  Another is `User` in process creation rules with `secops_crowdstrike`: the events have the name without a domain in
  one field and the security identifier in another, so the value decides which one a condition searches (`accounts.py`,
  #214).
  Another is `TargetObject` and `NewName` in registry rules with an EDR pipeline: Google's parsers store the key and
  the name of the value in two fields, so a condition searches the two joined (`registry.py`, #215).
  Another is `action` in firewall rules: a word that `firewall.py` knows is searched as a name in
  `security_result.action`, and any other text or number in `security_result.action_details` (#210). The last is
  `dns.header.flags`: UDM has a field for each of the flags it accepts (#236).
- **Map every field that Sigma and SecOps both support (the maintainer's rule),** whether or not a SigmaHQ rule uses it.
  Take the fields to map from Sigma's
  [taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md) as well
  as from SigmaHQ's rules, and look each one up on Google's parser pages. A field that can't be mapped is refused with
  the reason
  ([#236](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/236)).
- `sigma/backends/secops/correlation.py`: reads and checks a correlation rule for the backend (`checked_correlation`,
  `check_reachable`, `grouping_field`, `check_comparable` and `counted_field`), and holds the messages for what can't
  be converted. It imports nothing from `secops.py`.
- `sigma/backends/secops/field_lookup.py`: finds the names a pipeline gives to fields in a base rule of a correlation
  rule (`keep_original` and `mapped_lists`). It imports nothing from `secops.py`.
- `sigma/pipelines/secops/secops.py`: `secops_udm_pipeline(prepend_metadata=True)`. In order, it:
  1. removes the empty text parts earlier steps left in string values (`DropEmptyTextTransformation`, #164, #165):
     pySigma's `map_str_parts` keeps a part whose new text is `""`, and this package reads a value's parts expecting
     none. The same step is also the first step of both output format pipelines, so the backend reads no empty part
     that a step of the backend's or the caller's pipelines left after `secops_udm` (one left by a step added after it
     in an output format pipeline isn't covered). That is too late for the values `secops_udm` converts itself, such as
     integrity levels and hash prefixes: a step that empties part of one must come before `secops_udm`;
  2. records whether the metadata conditions (log types, kind of log, names of events and event types) are written
     (`SetPrependMetadataTransformation`): the backend option `prepend_metadata` if given, else a state an earlier step
     set, else the pipeline's argument. It is the only place that decides this; the postprocessing step and the
     correlation code read the state it sets;
  3. sets the event types, from the log source and, for `product: windows` with `service: sysmon` or one of the
     channels in `CHANNEL_PROVIDERS` (Security, System, Application, PowerShell and four others), the event IDs the
     rule's condition requires (looked up under the provider the rule pins in `Provider_Name`, or else the channel's
     default; System and Application have none), and separately the field-mapping groups, chosen as in 1.0.0
     (`SetRuleEventSourceTransformation`, using `resolve_event_types` and `resolve_field_groups` in
     `event_types.py`). A registry rename rule gets the `registry_rename` group in front, which maps
     `TargetObject`, the old name, to `src.registry.registry_key` (`add_registry_rename_group`, #68, #69). Which rules
     those are is under [Registry renames](docs/field-mappings.md#registry-renames) (`is_registry_rename_rule`, which
     `edr.py` asks too). An image load rule gets the
     `image_load` group in front of `process` (`add_image_load_group`, #109; see
     [Image loads](docs/field-mappings.md#image-loads)). A process creation rule gets the `process_creation` group in
     front of `process` (`add_process_creation_group`, #108), which maps `Description`, `Product` and `Company`, so no
     other rule gets them. A `category: firewall` rule gets the `firewall` group in front of `network`
     (`add_firewall_group`, #210), `category: dns`, `proxy` and `webserver` rules get the group with that name in the
     same way (`add_web_group`, #227, #228, #229), a `service: netflow` rule gets the `netflow` group
     (`add_netflow_group`, #232), and a `category: network` rule with `service: connection` or `dns` gets
     `network_connections` or `network_dns` (`add_network_category_group`, #236), in all these cases unless its log
     source is in `PRODUCT_SOURCES`. The rules with `category: firewall`, with `service: netflow`, and with
     `category: network` and `service: connection` search `NETWORK_CONNECTION` and `NETWORK_FLOW` (#232, #236), but a
     rule for a kind of Zeek log in `PRODUCT_SOURCES` gets no types, whatever its category (#129). A rule whose log
     source is in `PRODUCT_SOURCES` gets that product's group in front of all of these (`add_product_group`, #127). The
     step stores the types in the rule's `event_types` custom attribute as a sorted list, and removes it when there are
     none (#189). When the pipeline of an EDR product recorded which of its events the rule is about
     (`events_of_recorder`, see `edr.py` below, #215), their types replace those of the log source, and the groups stay.
     `to_dict()` saves the attribute, and converting the saved rule reads it as the rule's own value: a filter that
     came from event IDs would otherwise be lost, because the field mappings have renamed `EventID` by then;
  4. for a rule with the `registry` field group, replaces the values of Sysmon's `EventType` field (`SetValue`,
     `CreateKey` and so on) with UDM event types, because the registry field mappings map `EventType` to
     `metadata.event_type` (`ConvertSysmonRegistryEventTypeTransformation`, using `sysmon_registry_event_types` in
     `mappings.py`). Any other value is an error. A negated `EventType` is an error too, because several Sysmon
     words give one UDM type, so excluding one would exclude the others;
  5. for a rule with `product: windows` and `service: sysmon`, maps the fields that Google's parser for Sysmon stores
     elsewhere (`sysmon_items(named=True)`, see `sysmon.py` below, #109). It must run before step 8, which renames the
     same fields;
  6. for a rule with the `firewall` field group, turns conditions on `action` and `blocked` into conditions on
     `security_result.action` and `security_result.action_details` (`FirewallActionTransformation`, see `firewall.py`
     below, #210);
  7. for a rule with the `proxy`, `webserver` or `zeek_http` field group, turns the values of conditions on the URL and
     its parts into patterns to look for in `target.url`, except those that are searched for as they are written
     (`UrlConditionTransformation`, see `web.py` below, #228, #229, #129). Then, for a rule with the `zeek_dns` field
     group, turns booleans on `rejected` into text (`ZeekBooleanTransformation`, see `zeek.py` below, #129). Then, for a
     rule with the `network_dns` or `network_connections` field group, turns `dns.header.flags` into conditions on the
     flags' own fields, and the names of two protocols in `network.protocol` into those SecOps has
     (`NetworkCategoryValueTransformation`, see `network.py` below, #236). All three must run before step 8, which
     renames the same fields, and before step 10, which refuses `dns.header.flags`;
  8. maps Sigma field names to UDM fields, both fields of a `|fieldref` condition included. One step
     (`EventTypeFieldMappingTransformation`) maps every field, with the rule's field groups over the common mappings.
     Keep it one step: pySigma counts a `|fieldref` condition as mapped once a mapping step has looked at the field it
     refers to, so a later step that runs only on conditions no earlier step mapped skips it (#65);
  9. renames `grouped.<alias>` to `<alias>` for the eight aliases in both `TopLevelFields["grouped"]` and
     `GroupedFields` (`GroupedAliasFieldNameTransformation`, #148): on a tenant `grouped.hash` is accepted but finds
     no events (#55, U5, G8, G9). It covers detection fields, field references and `rule.fields`.
     `grouped.namespace` is left as it is and the next step rejects it;
  10. checks field names against the UDM schema, and the names `|fieldref` refers to. For a field in
     `UNMAPPED_FIELD_REASONS` (`CurrentDirectory`, `PipeName`, `GrantedAccess` and others) the error says why it isn't
     mapped (#109, #108, #236), in an image load rule it says so for `Description`, `Product` and `Company` too
     (`IMAGE_LOAD_UNMAPPED_FIELD_REASONS`), in a rule about events Sysmon records for the fields in
     `SYSMON_UNMAPPED_FIELD_REASONS` (#236; when the step for Sysmon's fields ran on the rule, its own reasons for the
     fields in `SYSMON_FIELDS` come before all others, see `sysmon.py` below), in an `image_load` or `driver_load`
     category for `Signature` (`LOAD_UNMAPPED_FIELD_REASONS`), in a firewall rule for `username`
     (`FIREWALL_UNMAPPED_FIELD_REASONS`, #210), in a proxy or web server rule for `cs-cookie` and others (#228, #229,
     #235, #236), in a rule with `category: network` and `service: connection` for `event.duration` and others (#236;
     `CATEGORY_UNMAPPED_FIELD_REASONS` holds the reasons of each field group), and in a rule whose product and service
     are in `PRODUCT_UNMAPPED_FIELD_REASONS` for that log source's fields (#121, #122, #123, #129). That last table has
     rows for `azure` `riskdetection` and `pim` too, which get no log type and no mappings. A mapping in an earlier
     pipeline of the operator's, or step 5, renames the field first, so it isn't refused;
  11. on a field whose name ends in `integrity_level_rid` (`IntegrityLevel`, or the UDM field written directly), turns
     the six integrity level names and seven `S-1-16-` SIDs into the number UDM stores, ignoring case
     (`ConvertIntegrityLevelTransformation`, using `integrity_level_rids` in `mappings.py`), and writes names, SIDs,
     numbers and strings of plain digits that stand for the same number once (an exact whole number only; a float
     is never merged). `''`, `*` alone, `null`, `|exists` and comparisons are passed on and are never merged; any other
     string is an error;
  12. on a field whose name ends in `access_mask` (`AccessMask`, or the UDM field written directly), turns text made
     of `0x` or `0X` and ASCII hex digits into its number (`ConvertAccessMaskTransformation`, #100). A hex number above
     the largest uint64 is an error, found from the number of hex digits before the number is made. It handles other
     values as step 11 does. A converted number a `SigmaNumber` can't hold exactly (above 2^53) is stored as its digits
     (`_number_value`), which the backend writes on a numeric field as they are;
  13. turns names from IANA's DNS registry into their numbers, ignoring case, in three steps, each with a table in
     `mappings.py`: record types on `network.dns.questions.type` and `network.dns.answers.type`
     (`ConvertDnsRecordTypeTransformation`, `dns_record_types`, #98, #236), classes on `network.dns.questions.class` and
     `network.dns.answers.class` (`ConvertDnsClassTransformation`, `dns_classes`, #236), and response codes on
     `network.dns.response_code` (`ConvertDnsResponseCodeTransformation`, `dns_response_codes`, #236). A Sigma field
     mapped to one of these, such as `record_type`, and the UDM field written directly are treated alike. They handle
     other values as step 11 does, because the classes of steps 11, 12 and 13 are all subclasses of
     `_ConvertNamesToNumbersTransformation`;
  14. converts enum values (`ConvertEnumValueTransformation`, using `enum_mappings` in `mappings.py`, which has only
     `network.direction`, Sysmon's `Initiated`): a boolean is looked up as `"true"` or `"false"` (#89), a plain string
     ignoring case, and a `|cased` string or `|re` pattern by its exact text. Any other value type goes on to the
     backend;
  15. in string values of the field `hash` (mapped from `Hashes`, `md5`, `sha1` and `sha256`, or written as `hash` or
     `grouped.hash`), removes the algorithm prefix (`RemoveHashAlgoFromValueTransformation`, #110), working on the
     value's parts so wildcards, `|cased` and escapes are kept (#15): `ALGO|value` keeps the part after the last `|`,
     and `MD5=`, `SHA1=`, `SHA256=` and `IMPHASH=` (after any leading `*`) are removed. A name is read in any case and
     without its `-` and `_` (`_compared_name`, #176), so `SHA-256` is `SHA256`; before `=` it is an ASCII letter or
     digit followed by ASCII letters, digits, `-` and `_`. The algorithm (MD5, SHA1, SHA256 or IMPHASH, from either
     form) is recorded on the value as a plain attribute (`with_hash_algorithm` in `hashes.py`). `to_dict()` saves a
     value recorded as MD5, SHA1 or SHA256 as `ALGO=value`, with the prefix after any leading `*` (`_saved_hash_value`
     puts it in `original_value`, #191), so converting the saved rule records the algorithm again. An import hash is
     saved without a prefix. So are the values of an item that a later step built on pySigma's `ValueTransformation`,
     such as `replace_string`, changes, because such a step puts the item's current values in `original_value`, which is
     what gets saved. Any other `ALGO=` prefix, and a value with nothing left after its prefix (a `|expand` placeholder
     counts as something after it), raise `SigmaFeatureNotSupportedByBackendError`; the error repeats at most 64
     characters of the value. `hash` covers no sha512 field, so a `SHA512=` or `SHA512|` prefix raises too, and so does
     a `hash` value, not an import hash, that leaves 128 hex digits to search for with only `*` around them (#158). The
     Sigma field `sha512` isn't mapped to any UDM field. Values that aren't strings (`|re`, numbers, `null`, `|exists`)
     are left alone (#87, #95). An IMPHASH value goes to `IMPORT_HASH_FIELD`
     (`target.process.file.file_metadata.pe.import_hash`, from Google's WINDOWS_SYSMON parser page; #55 M6): an item of
     only import hashes is renamed, and a mixed one is split in two, joined with OR (AND for `|all`, swapped for
     `|neq`). This step decides where an `IMPHASH=` value goes, in both formats; the field mappings (step 8) send the
     Sigma fields `imphash` and `Imphash` to the same field. The step also runs on `IMPORT_HASH_FIELD` itself, where it
     removes an `IMPHASH=` or `IMPHASH|` prefix, rejects a prefix naming MD5, SHA1, SHA256 or SHA512 (and any unknown
     `ALGO=`), and never moves or splits the item. The pipeline of an EDR product can name other fields for the rule's
     import hashes (`import_hash_fields_of` in `hashes.py`, #214), which then take the place of `IMPORT_HASH_FIELD` for
     the values from `hash` and are read in the same way. So far that is `VIRUSTOTAL_IMPORT_HASH_FIELD`
     (`target.process.file.pe_file.imphash`) for CrowdStrike Falcon, and in `driver_load` rules also
     `TARGET_FILE_IMPORT_HASH_FIELD` (`target.file.pe_file.imphash`). With two fields, `_in_either_field` writes the
     condition on the import hashes for both, and a mixed item is split into that and the rest. In any other rule these
     are fields like any other.

  When `prepend_metadata` is true (the default), a postprocessing step adds the metadata conditions in front of each
  query, joined to it with AND: first `metadata.log_type = ...` when the rule's log source is in `PRODUCT_SOURCES`
  (#114), then `metadata.product_event_type = ...` when that row names a kind of log (Zeek's do, #129), then the
  condition on the product's own name for the event that the pipeline of an EDR product chose (#215), then
  `metadata.event_type = ...` when it has event types, as in
  `metadata.event_type = "PROCESS_LAUNCH" AND <query>`. Several names in one condition are joined with OR in
  parentheses, and the query is put in parentheses unless the backend recorded that its text has no OR outside them
  (#102). When a rule has none of them (for example, an unmapped log source), it adds nothing, so the output equals the
  `prepend_metadata=False` output.
- `sigma/pipelines/secops/yara_l.py`: the YARA-L output pipeline. It prefixes fields with `$event1.`, and
  `YaraLPostprocessingTransformation` wraps the query in the rule template.
- `sigma/pipelines/secops/`:
  - `transformations.py`: the pipeline's transformations, among them `DropEmptyTextTransformation`, which removes
    empty text parts from string values (also inside `|windash` and `|base64offset` expansions) and keeps the value's
    type and recorded hash algorithm, and `StarToExistsTransformation`, which replaces `*` alone with `|exists: true`;
  - `postprocessing.py`: the metadata conditions in front of the query, which only `metadata_conditions` writes, for
    ordinary rules in both formats and for the base rules of a correlation rule. It reads the log types and the kind
    of log from the rule's log source each time, and the names of events from the rule's `EventSource`, and stores
    nothing on the rule. Also the YARA-L rule: the rule name
    built by `_rule_name`, the `meta:` block, each line written by `_meta_line`, and the sections after it, laid out by
    `yara_l_sections.py`. `_grouped_predicates` splits the metadata conditions from the query, rejecting any text in
    front of the query that isn't exactly what `metadata_conditions` writes for this rule, and hands both to
    `event_lines`. The query after the default format's prefix is put
    in parentheses unless its exact text is recorded by the backend (`grouping.py`), as in `events:`. The `meta:` keys
    are, in this order (the Sigma specification's section order, except that `tags`, `severity`, `tactic` and
    `technique` stay together):
    `rule_name`, `id`, `related`, `name`, `taxonomy`, `status`, `description`, `license`, `author`, `reference`,
    `date`, `modified`, `tags`, `severity`, `tactic`, `technique`, `fields`, `false_positives` and `scope`, each left
    out when the rule has no value, except `rule_name`, which is always written. A key never repeats.
    For a correlation rule (#97) `meta:` is written the same way, from the correlation rule alone, and the sections
    after it are the text the backend recorded with `record_correlation_body`.
    `_outcome_lines` builds the `outcome:` lines (#116), written only in YARA-L, and `outcome_field_lines` its field
    lines, which the backend also calls for a correlation rule: `$risk_score` only when
    `rule.level` is a `SigmaLevel` member (none for no level or a level held as text, including a caller-assigned
    `"high"`), then `$field_<name> = array_distinct($event1.<field>)` for each `rule.fields` entry, in order, whose
    name with `$event1.` removed has a kind in `_OUTCOME_FIELD_KINDS` by `udm_field_type` (outcome field kinds:
    written for string, number and enum fields; left out for bool, message, grouped, other and unmapped fields) and
    whose variable name, with any `_2` suffix, fits `MAX_VARIABLE_NAME_LENGTH` (64, the backend's own limit; the
    schema is recursive, so field names have no length bound, checked by `field_variable_fits`). Left-out fields stay
    in the `meta:` `fields` line. `tests/test_outcome_field_kinds.py` checks every description of these kinds,
    listed there, against `_OUTCOME_FIELD_KINDS` and `FieldKind`; a new description must use the same sentence and be
    added to that list. A tenant check
    (#55) compiled `array_distinct` on the enum field `network.ip_protocol` and rejected it on the bool field
    `network.is_proxy`; a bare assignment of a bool compiles but would fail on a repeated field, which the backend
    doesn't look up here. One line per UDM field, up to `MAX_OUTCOME_VARIABLES` (20) lines in all. A rule with no
    lines gets no `outcome:` section. `fields` holds
    the rule's field names after the pipeline's field mapping, each with `$event1.` in front in YARA-L; a name with
    no mapping is kept as written, with the prefix. `status` is in
    lower case, `related` is `<id> (<type>)` pairs, `taxonomy` is left out when it is `sigma` (pySigma gives a rule
    with none that value), `modified` is written like `date`, and a key that holds several values (`reference`,
    `tags`, `tactic`, `technique`, `fields`, `false_positives`, `scope`) joins them with `", "`. `logsource` and
    `detection` aren't written under a key: the log source becomes the metadata conditions and the detection becomes
    the rest of `events:`. `custom_attributes` aren't written, because a
    rule could then choose meta keys, and the other `SigmaRule` fields (`source`, `errors`, `policy`,
    `applied_processing_items`) aren't metadata. `tests/test_yara_l_meta_layout.py` lists every `SigmaRule` field as
    written under a key or not written for a stated reason, so a field a later pySigma adds fails the test.
    `ATTACK_TACTIC_IDS` maps the `attack.` tactic tags to MITRE tactic IDs for `tactic`,
    and `_attack_ids` also finds the `technique` IDs;
  - `yara_l_sections.py`: the only code that lays out the sections after `meta:` (`sections_text`: `events:`, then
    `match:` and `outcome:` when they have lines, then `condition:`, with a blank line between them, and it rejects a
    line containing a character in `LINE_BREAK_CHARS`). In the section layout and the outcome lines it is the only
    writer of an event variable (`event_variable`, `$event<N>`), of the `events:` lines (`event_lines`), of a field
    outside the query (`event_field`,
    `$event<N>.<field>`), of an outcome variable name (`variable_name`), of the `$risk_score` line (`risk_score_line`,
    from the fixed table `RISK_SCORES` keyed by `SigmaLevel` members: critical 90, high 80, medium 50, low 20,
    informational 1) and of a field's outcome line (`field_values_line`). For a correlation rule it is also the only
    writer of the `events:` line for several alternative queries (`alternatives_line`), of the group variables
    (`placeholder_name`, `placeholder_line`), of the `match:` line (`match_line`, with the window from `window_text`,
    1 minute to 48 hours, and `after` or `before` one event's number when it is given one), of the counted value
    (`aggregate_line`, from the fixed table `AGGREGATES`), of the line that puts two events in order
    (`event_order_line`) and of the `condition:` line (`event_count_condition`, `aggregate_condition`, with the fixed
    operators in `COMPARISONS` and a whole number from `whole_number_text`, and `every_event_condition`). For a data
    table exclusion (#195) it is the only writer of the join (`exclusion_lines`), its `match:` line
    (`exclusion_match_line`) and its `condition:` line (`exclusion_condition`), and `exclusion_is_written` says whether
    a finished rule has them. A line of
    `events:` is put in parentheses unless it can't have an OR outside them (#40, #102): the line of a metadata
    condition has none when it has a single name
    and keeps them for several; the query has none only when its exact text is recorded by the backend
    (`grouping.py`), so a query that a callback, a query template or another postprocessing step changed keeps them,
    and so does every query when the steps run without this backend. `event_lines` and
    `alternatives_line` reject an empty query, one with a line break, and conditions that `are_metadata_conditions`
    doesn't accept: at most one on each field of `METADATA_FIELDS`, in that order, with names that fit the field's
    pattern in `METADATA_NAMES`. `metadata_field` writes the field, with `any` in front of those in
    `REPEATED_METADATA_FIELDS` (`security_result.summary`) and of no other. The `$event1.` prefix inside the
    query isn't written here: it comes from the yara_l pipeline (`PrependEventVariableTransformation`, and
    `PrependMetadataPostprocessingTransformation` for the metadata conditions), and `EVENT_VARIABLE_PREFIX` in
    `field_types.py` holds the same text. `MAX_RULE_CHARACTERS` is the longest rule SecOps accepts, which the backend
    checks. It imports nothing from the backend;
  - `quoting.py`: `quoted_string`, which writes text between double quotes for both the backend and the YARA-L
    `meta:` block, and `LINE_BREAK_CHARS`. It imports nothing from the backend, so the pipeline modules can use it;
  - `grouping.py`: the record of query texts the backend proved have no OR outside parentheses (#102): the name of
    the plain attribute on the rule that holds it (a `frozenset` of exact texts), `record_query_without_bare_or`, which
    the backend's `finish_query` calls, `has_no_bare_or`, which the postprocessing steps call, and `separate_record`,
    which keeps a base rule's own record while the backend writes its queries for a correlation rule. Like `quoting.py`,
    it imports nothing from the backend;
  - `exclusions.py`: `TableExclusion`, the immutable record of a data table exclusion (#195), and `handed_over` and
    `exclusion_of`, which put it on the rule object as a plain attribute while the postprocessing steps run and read it
    there. It imports nothing from the backend;
  - `hashes.py`: `IMPORT_HASH_FIELD`, `KNOWN_ALGORITHMS`, and `with_hash_algorithm` and `hash_algorithm`, which
    record and read the algorithm of a hash value as a plain attribute of the value (#110). Also
    `VIRUSTOTAL_IMPORT_HASH_FIELD` and `TARGET_FILE_IMPORT_HASH_FIELD`, and `record_import_hash_fields` and
    `import_hash_fields_of`, which record and read a rule's own fields for import hashes as a plain attribute of the
    rule (#214). It imports nothing from the backend;
  - `sysmon.py`: `secops_sysmon_pipeline()` and the one step it shares with `secops_udm` (#109), made by
    `sysmon_items(named)`. `SYSMON_FIELDS` is the only list of the fields that Google's WINDOWS_SYSMON page stores
    elsewhere, each with the quote it rests on and the Sysmon events it is about. A field can have several rows, for
    different events (#236). The step
    (`SysmonFieldMappingTransformation`) runs on the rules `IsSysmonRuleCondition` accepts, builds its mapping for each
    rule from that list, and changes nothing when it runs a second time. A row with Sysmon events applies only to a
    rule whose events are all among them, or in its `not_in`: events that don't have the field and for which the page
    has nothing in the UDM field (`State`, `Version` and `ConfigurationFileHash` in `sysmon_status` rules).
    `ImageLoaded` is also refused unless the rule is about one of EventID 6 and 7 only, because the other one's field is
    where `secops_udm` maps it (#108). `GrantedAccess` is refused in every Sysmon rule, and booleans on the fields in
    `_TEXT_BOOLEAN_FIELDS` become text.
    - `sysmon_event_ids` (`event_types.py`) finds the rule's events: those whose `EventID` its condition requires. If
      its category has Sysmon events, only those of the category count, or all of them when it requires none of them.
    - For a field that has rows but none for the rule's events, the step leaves a reason in the pipeline's state
      (`SYSMON_STEP_REASONS`), which says which events to limit the rule to. pySigma empties the state before each rule.
      The check of field names (step 10) uses it when `secops_udm` doesn't map the field either. The reasons for
      these fields in `mappings.py` say to add `secops_sysmon`, which is wrong once the step ran.
    - A condition on a process GUID (`_GUID_FIELDS`) gets the `SYSMON:` that the parser stores it with
      (`_with_guid_prefix`, on the value's parts, also in what `to_dict()` saves). A value with a leading `*`, one that
      already starts with the prefix, a leading placeholder and anything that isn't text stay. It is refused in a rule
      whose events have no row, and it can be compared only with another GUID.
    - `RuleName` and `ID` are refused when asked whether they are set (`_UNSET_REASONS`), because the parser writes
      other text in the same UDM field.
    - `_split_user` splits a condition on `User` between `principal.administrative_domain` and `principal.user.userid`.
      It works on the parts of the value, so wildcards, escapes and `|cased` are kept. `_user_condition` decides what
      one value asks of each field and refuses what it can't split for certain. `tests/test_sysmon_pipeline.py`
      compares random rules on `DOMAIN\name` with the queries, and lists the cases in which they differ.
    - pySigma can't save a detection that mixes conditions and groups of conditions, so a rule in which `User` was
      split next to other fields can't be saved, as with a mixed `Hashes` list. Neither can some lists with `|all` or
      `|neq`, which become several groups joined with AND.
  - `edr.py`: the pipelines of endpoint detection and response (EDR) products (#215), so far
    `secops_defender_pipeline()` for Microsoft Defender for Endpoint and `secops_crowdstrike_pipeline()` for CrowdStrike
    Falcon (#214). One step (`EdrFieldMappingTransformation`) does the work for every product. Each product has one
    table (`EdrProduct`), which has only what differs from `secops_udm`: `stored`, the fields that Google's page for its
    parser stores elsewhere, `refused`, those that a condition can't use, with the reason, `events`, the UDM event types
    of the product's events, `not_logged`, the categories for which it has no event or none that is confirmed, whose
    rules are refused as a whole, `registry`, the fields of its registry events, `import_hash`, the field of its import
    hashes when it isn't Sysmon's, `device_paths`, the Sigma fields with a file path that the events have with the name
    of a device, and `accounts`, the two fields for the user of a new process. Each row names the Sigma categories it is
    about and has the quote it rests on in a comment, or says that the page has none. The step builds its mapping for
    each rule from the rows for the rule's category, and changes nothing when it runs a second time.
    - `IsEndpointRuleCondition` accepts a rule with one of the table's categories that doesn't say what recorded the
      events: `names_recorder` (`event_types.py`) is true for a rule with any `service`, or with a product in
      `PRODUCT_SOURCES`.
    - A `stored` row with `or_udm` is about a field that the events have in either of two UDM fields, or in both
      (`Image` in `process_creation` rules for Defender, and the fields that the parser for Falcon moved and the import
      hash of a driver). `_in_either_field` (`transformations.py`) writes a condition on it for both: joined with OR,
      but with AND for one that asks whether the field isn't set, which pySigma's own mapping to a list of fields gets
      wrong. Such a field can't be compared with another one, a rule's `fields` get both names, and the correlation code
      refuses the two names itself (`_checked_udm_field`). pySigma can't save a rule in which it is next to another
      condition in one selection, or some of its lists with `|all` or `|neq`. `tests/test_edr_pipelines.py` and
      `tests/test_crowdstrike_pipeline.py` compare random conditions on one with the queries.
    - A `stored` row with `read` is about a field whose values are stored in a form of their own, so far `LogonId` for
      Falcon (`_read_logon_id`): decimal text, and `SYSTEM` for the system account's 0x3e7. `_LOGON_ID_NAMES` is the
      only list of the numbers that are searched by name and by number. Only `SYSTEM` was checked on real events, and
      the other names are from CrowdStrike's event dictionary. `_read_item` replaces each value with the ones to look
      for, any of which is enough. `null` and the other values that only ask whether the field is set stay, and any
      other value that can't be read is refused. No number is made from text with more digits than a uint64 has.
      `LogonId` text that isn't meant as a number, such as `null`, stays too.
    - The values of a field in `device_paths` are translated first (`_translate_paths`, with `device_paths.py`), and
      then mapped like any other. A list in which only some values have a device becomes two conditions, so that the
      others stay one list. No pipeline but `secops_crowdstrike` has such fields.
    - `accounts` (`AccountFields`) has the fields for `User` in a process creation rule. `accounts.py` reads the values.
      In a rule's `fields` and in a correlation rule `User` is the field of the name, and it can't be compared with
      another field. No pipeline but `secops_crowdstrike` has it.
    - `registry` (`RegistryFields`) names the fields for the path, for the old path of a rename and for the data, the
      categories, and what differs between products: the field for numbers, and `default_is_unnamed`, for a parser that
      stores the default value of a key with an empty name. `registry.py` reads the values. In a rule's `fields` a path
      becomes the names of the key and the value's name, so the correlation code refuses it as it refuses `Image`. A
      product without `old_key` and `old_name` has no confirmed event for renames (Falcon). Then a rule that is only
      about renames is refused as a whole, and the table refuses `NewName`.
    - `import_hash`: the field of `imphash` and `Imphash` in every category without a row for them in `stored`
      (`driver_load` has rows with `or_udm` for Falcon). The step records where it maps `imphash` on every rule it runs
      on (`record_import_hash_fields` in `hashes.py`, a plain attribute), and step 15 of `secops_udm` moves the
      `IMPHASH=` values there. So both always search the same fields.
    - A refused field is an error only in a condition, compared fields (`|fieldref`) included. In a rule's `fields` and
      in a correlation rule it gets the name `secops_udm` gives it.
    - Each category has one row in `events` or in `not_logged`. A row in `events` also has the product's own names of
      the events (`names`) when the page gives their type to many others too, or names alone when the type isn't known
      or differs between versions of the parser. `event_name_field` is the UDM field that has those names:
      `metadata.product_event_type`, or `security_result.summary` for Defender.
    - The step only records the choice, as a `RecordedEvents` in a plain attribute of the rule
      (`record_events_of_recorder`, `event_types.py`). `SetRuleEventSourceTransformation` puts it in the rule's
      `EventSource`, and `metadata_conditions` writes it. So `prepend_metadata=False` leaves out the names too.
    - A rule with its own `event_types` (`own_event_types`, `transformations.py`) gets no types, no names and no refusal
      of its category. Its fields are still mapped and refused.
    - Types that have names aren't put in the rule's `event_types` custom attribute, because `to_dict()` would save them
      without the names, and converting the saved rule would then find every event of the type. The same pipelines find
      both again. A saved rule that is converted without the EDR pipeline gets the types `secops_udm` picks.
    - A pipeline adds no log type condition.
    - Google's page for Falcon's parser lists only what a change in December 2026 moved. A comment in the table says for
      each row whether it rests on that page, on a check of real events or on SecOps filling in the process from the
      event about its start ("enrichment").
    - `tests/test_edr_pipelines.py` and `tests/test_crowdstrike_pipeline.py` have their own lists of the rows, so change
      both, and compare the tables on `docs/edr-pipelines.md` with the code.
  - `registry.py`: what a condition on a registry path or on registry data looks for when an EDR product's parser stores
    the key and the name of the value in two fields (#215). `edr.py` calls it for the rules whose category is in the
    product's `RegistryFields`. `secops_udm` and `secops_sysmon` don't use it.
    - `PathReader` turns the values of `TargetObject` or `NewName` into `RegistryPath` values on the field of the key.
      `SecOpsBackend._registry_condition` writes one as
      `strings.concat(<key>, "\\", <value name>) = /.../ nocase`, and is the only code that writes `strings.concat`.
    - The joined text ends in a backslash when the event is about a key, so the end of a pattern is `\\?$`: a backslash
      at the end of the text doesn't count.
    - `_ROOTS` is the only list of the spellings of a root. The rule's own spelling is looked for where the rule looks
      for it. The others are tied to the start of the path with `^`, so `HKU\` doesn't find `CurrentUser\`. `MACHINE`
      and `USER` are ordinary words, so they are a root only at the start of a text without a `*` in front.
    - The plain values of a list become one pattern and the `|cased` ones another, with an anchor for each value. With
      `|all`, each value has its own. A `|re` pattern is unchanged. A `|cased` pattern has no `nocase`, so its fixed
      text has both cases of each letter (`[Hh][Kk]...`), except the rule's own.
    - No text from a rule becomes pattern text here: a `RegistryPath` holds `FixedPattern` pieces from this module and
      the rule's own `SigmaString` pieces, which only the backend writes. It has no form that a rule can be saved in, so
      `to_dict()` raises pySigma's error for such a rule.
    - `read_data` converts `Details`: a whole number in Sysmon's form to decimal digits, `(Empty)` to `null`, and it
      refuses `Binary Data` and any part of a number.
    - `tests/test_registry_rules.py` compares random paths, in every spelling and split into key and value name at each
      place, with the queries, and the tables on `docs/edr-pipelines.md` with the code.
  - `accounts.py`: what a condition on the user of a new process looks for when an EDR product's stored events have
    the name without a domain (#214). `edr.py` calls it for the categories in the product's `AccountFields`.
    - `SYSTEM_ACCOUNTS` is the only list of the values that stand for a system account of Windows, each with the
      security identifiers (SIDs) it is searched as. No text of such a value reaches the query.
    - A whole name without a backslash and a value that only asks whether there is a user go to the field of the name.
      Anything else is refused, because a part of a name could be a part of the domain. A `|cased` value is never a SID.
    - `read_user` keeps one condition in place. A list that needs both fields, and some with `|all`, become groups,
      which pySigma can't always save.
    - `tests/test_accounts.py` has its own list of the values, so change both, compares the table on
      `docs/edr-pipelines.md` with it, and compares random conditions with the queries.
  - `device_paths.py`: what a condition on a file path looks for when an EDR product's stored events have
    `\Device\HarddiskVolume3\...` where Sigma rules have `C:\...`, and `\Device\Mup\server\...` for `\\server\...`
    (#214). `edr.py` calls it for the fields in the product's `device_paths`.
    - A drive is one letter, a `?` or nothing, and then `:\`, at the start of a value or after a `*` there. A network
      path is two backslashes and the name of a host, in the same place. `DevicePathReader` turns the values with one of
      them into a `DevicePath`: for each kind of device the fixed pattern, tied to the start of the path with `^`, and
      what the rule has after it. The plain values of a list become one `DevicePath`, and the `|cased` ones another,
      whose fixed text has both cases of each letter. With `|all`, each value has its own.
      `SecOpsBackend._device_path_condition` is the only code that writes one.
    - Refused: two backslashes without the name of a host after them, or with what is or may be the `?` or `.` of `\\?\`
      and `\\.\` (`_check_host`), a drive at the start without a backslash, a placeholder that may hold the device or
      stands after it, and a `|re` pattern with a colon and right after it an escaped backslash, or with two escaped
      backslashes in a row (`_device_in`, which reads over groups such as `(?:` and character classes). Don't add more
      spellings to `_device_in`: the page says that they aren't recognized.
    - No text from a rule becomes pattern text here: a `DevicePath` holds `FixedPattern` pieces from this module and the
      rule's own `SigmaString` values, which only the backend writes. `to_dict()` raises pySigma's error for such a
      rule, because the saved rule would have the UDM field, whose values aren't translated.
    - `tests/test_device_paths.py` compares random paths with the queries, in a field of its own and in either of two
      fields, and the table on `docs/edr-pipelines.md` with the code.
  - `firewall.py`: what `action` and `blocked` mean in a `category: firewall` rule that names no product with mappings
    of its own (#210 to #213). `ACTION_WORDS` and `BLOCKED_WORDS` are the only place that says which names of
    `security_result.action` a word stands for, each with what Google's pages say about it.
    `FirewallActionTransformation` runs on the rules with the `firewall` field group, which only `add_firewall_group`
    (`event_types.py`) gives.
    - A known word becomes its names, and a list has each name once. Any other value goes to
      `security_result.action_details` as it is. A value that asks only whether `action` is set (`null`, an empty
      string, `|exists` or `*` alone) stays on `action`, which the field mapping sends to `security_result.action`.
      So does a comparison with another field (`|fieldref`), which the backend refuses. `blocked` takes only true and
      false.
    - The new conditions are joined with OR, or with AND for `|all`, the other way round for `|neq`. With `|all`, a word
      with two names is a list of its own, so pySigma can't save some of those rules, nor one in which a list with both
      known and other values is next to another condition.
    - No text from a rule is written here: only names from the tables, and values that the backend's writers write.
    - `tests/test_firewall_rules.py` has its own list of the words, so change both, compares the page's lists with the
      code, and compares random rules with their queries.
  - `web.py`: what a condition on the URL means in a `category: proxy` or `webserver` rule that names no product with
    mappings of its own (#228, #229), and what one on `uri` or `c-uri` means in a rule for Zeek's HTTP log (#129),
    because `target.url` holds the whole URL, with or without the scheme and the host.
    `_PARTS` lists the fields and the part of the URL each stands for. `UrlConditionTransformation` runs on the rules
    with the `proxy` or `webserver` field group, which only `add_web_group` (`event_types.py`) gives, or with
    `zeek_http`, which only `add_product_group` gives. `_Reader` decides what one value looks for, or refuses it.
    - A condition that isn't searched for as it is written gets a `UrlPattern` as its value: fixed pattern text from
      this module and the rule's own values. No text from a rule becomes pattern text here.
      `SecOpsBackend._url_condition` writes the values with `_regex_body` and the whole with `_regex_literal`.
    - A pattern with values is written with `nocase`, and never with `(?i)`. For a `|cased` value there is no `nocase`,
      so the optional scheme has both cases. The test for a query string, `/\?./`, has no letters and no `nocase`.
    - `_HOST_NOT_SCHEME` is used where the text after the first `/` can itself start with `/`. With `_HOST` there,
      `http:` could pass for the host of `http://example.com`, which would then have the extension `com`.
    - The extensions in a list become one pattern, but with `|all` each has its own. Any other list that has a
      `UrlPattern` is written value by value.
    - A `UrlPattern` has no form that a rule can be saved in, so `to_dict()` raises pySigma's error for such a rule.
    - A correlation rule can't group by or count a field that is only a part of the URL (`is_url_part`, in
      `SecOpsBackend._names_from_pipeline`).
    - Such a field can't be compared with another one either, on either side of `|fieldref`: `_Reader.read` refuses it
      as the condition's own field, and `UrlConditionTransformation.apply_detection_item` as the other. `c-uri`,
      `cs-uri` and Zeek's `uri` can be compared.
    - `tests/test_web_rules.py` compares random rules with their queries on URLs in all three forms, and the tables and
      queries on `docs/web-and-dns-rules.md` with the code.
  - `zeek.py`: `ZeekBooleanTransformation`, which turns a boolean on `rejected` in a rule for Zeek's DNS log into the
    text `true` or `false`, because `additional.fields` holds text (#129). `tests/test_zeek_rules.py` has the queries of
    every Zeek field;
  - `network.py`: `NetworkCategoryValueTransformation`, for two fields of rules with `category: network` (#236). It runs
    on the rules with the `network_dns` or `network_connections` field group, which only `add_network_category_group`
    (`event_types.py`) gives.
    - `dns.header.flags` takes only the four flags in `DNS_FLAGS`, as plain text. Each becomes `= true` on its field,
      joined with OR, or with AND for `|all`, the other way round for `|neq`, where each is also negated. A condition on
      one flag is changed in place, so the rule can be saved. pySigma can't save some rules in which there are several.
    - The field is in no field group, so in `fields`, in a correlation rule and in any other rule the field check
      (step 10) sees its Sigma name. `UNMAPPED_FIELD_REASONS` says why it is refused.
    - `network.protocol` has only the names in `PROTOCOL_NAMES` changed, for two protocols, and a list has each new name
      once. The field mapping renames the field.
    - No text from a rule is written here. `tests/test_network_rules.py` compares random conditions on the flags with
      their queries, and `tests/test_taxonomy_fields.py` has a list of the fields in Sigma's taxonomy by log source, and
      fails when one has neither a mapping nor a reason of its own (antivirus is left out, #131);
  - `mappings.py`: field mappings, `sysmon_registry_event_types`, `integrity_level_rids` (the integrity level
    names and SIDs, with the numbers they stand for), `dns_record_types` (DNS record type names and numbers, read
    from `dns_record_types.json`), `dns_classes` and `dns_response_codes`;
  - `event_types.py`: three separate decisions. `resolve_event_types` chooses the `metadata.event_type` filter from
    tables that follow Google's WINDOWS_SYSMON and WINEVTLOG parser pages (`CHANNEL_PROVIDERS` lists the Windows
    channels and their default providers, and `_winevtlog_provider` chooses the provider). `resolve_field_groups`
    chooses the field-mapping groups from 1.0.0's tables, with the changes that the module's docstring lists, so the
    filter decision never removes field mappings; `tests/test_event_sources_1_0_0.py` enforces that. The docstring is
    the only place that lists them: point to it rather than copy the list. A rule's own top-level
    `event_types` value replaces both; `SetRuleEventSourceTransformation` in `transformations.py` handles that value.
    The pipeline of an EDR product replaces only the types (`RecordedEvents`, #215).
    A [registry rename](docs/field-mappings.md#registry-renames) rule gets `registry_rename` in front,
    an [image load](docs/field-mappings.md#image-loads) rule `image_load` (#109), a
    [process creation](docs/field-mappings.md#process-creation) rule `process_creation` (#108), a
    [firewall](docs/field-mappings.md#firewall-rules) rule `firewall` (#210), and a
    [DNS, proxy or web server](docs/web-and-dns-rules.md) rule `dns`, `proxy` or `webserver` (#227, #228, #229). With
    its own `event_types`, such a rule or a firewall rule gets its group only when those types give it the `network`
    group. A [`service: netflow`](docs/field-mappings.md#network-flow-logs) rule gets `netflow` (#232), and a
    [`category: network`](docs/field-mappings.md#network-connections-and-dns-messages) rule with `service: connection`
    or `dns` gets `network_connections` or `network_dns` (#236), whatever its own `event_types`.
    `product_source` finds the rule's product and service in `PRODUCT_SOURCES`, the only place that says which log
    sources have a source condition (#114), and `log_types` and `add_product_group` both use it. A rule in the table,
    with its exact names, gets the log type condition and the field group in front of all others (#127), whatever its
    own `event_types`. A row with a `product_event_type` (Zeek's) also limits the rule to that kind of log
    (`product_event_types`), and `resolve_event_types` gives such a rule no event types, because one kind can have
    events of more than one type (checked on real events, #129). `tests/test_products.py` compares both tables with
    `docs/products.md`;
  - `utils.py`: `get_rule_detection_fields`;
  - `field_types.py`: `udm_field_type()`, which finds a UDM field's type (string, number, enum, and so on) in the
    schema, and the `$event1.` prefix helper; `validators.py` uses it to check field names. `value_type()` and
    `value_kind()` give a grouped name its members' shared type, and the backend uses them to find enum, numeric,
    bool and string fields, and the fields it refuses (#94). `INTEGER_MAXIMUMS` and `FLOAT_MAXIMUMS` give each numeric
    type's largest value.
    `split_map_key()` is the only code that reads a map field with its key, such as `additional.fields["key"]` (#111).
    It accepts a key only when it is written exactly as `quoted_string` writes it. The schema walk behind
    `udm_field_type()` and `is_repeated()` asks it, and gives such a name the type string when `_takes_map_key()` finds
    from the schema that the field is a map: a Label field, or `fields` after a Struct field. An event field that the
    schema lists without fields (`additional`, `extracted`) counts as a Struct, because the schema has no type for event
    fields. `is_field_name()` checks only the text of a name, for `SecOpsBackend._check_field_name` and `event_field`.
    Code that needs to know about map fields asks these functions; don't look for brackets anywhere else.
    `_top_level_key()` is the only code that chooses the entry of `TopLevelFields` for a name's first part (#146), and
    `top_level_fields_of()` returns that entry: the shared noun fields for a name in `Nouns`, the entry for any other
    event field, and `None` for anything else, including `noun`. `noun` is the schema's internal key for the fields the
    nouns share, not a field SecOps has, so `noun.hostname` is rejected. Find the other code that reads `TopLevelFields`
    with `grep -rn 'TopLevelFields' sigma utils`.
    `is_repeated()` says whether a field name can stand for several values in one event: the field, or any part of its
    name, is repeated (`intermediary.hostname`, because `intermediary` is). It reads the same walk of the schema as
    `udm_field_type()`. It is false for a grouped alias, whose members are asked one by one, for a map field with a
    key, because SecOps reads only the first value, and for a name the schema doesn't have, including one that still
    carries `$event1.`;
  - `validators.py`: UDM field-name checks;
  - `errors.py`: `InvalidUDMFieldError`, a `SigmaTransformationError` that names the field, and the rule file when
    the rule was loaded from a file, and says why for a field in `UNMAPPED_FIELD_REASONS`, or with the reason the
    pipeline gives (`IMAGE_LOAD_UNMAPPED_FIELD_REASONS`, `LOAD_UNMAPPED_FIELD_REASONS`,
    `CATEGORY_UNMAPPED_FIELD_REASONS`, `PRODUCT_UNMAPPED_FIELD_REASONS`, `SYSMON_UNMAPPED_FIELD_REASONS`, or those of
    the step for Sysmon's fields). The correlation checks (`_checked_udm_field`) add only the
    `UNMAPPED_FIELD_REASONS` reasons, not these per-rule ones.
- `udm_field_schema.json`: the UDM field schema. `utils/get_field_schema_from_docs.py` generates it from Google's
  UDM field list page (`--html FILE` reads a saved copy, `--output FILE` writes elsewhere). It stops without
  writing anything when the page lacks the sections or tables it expects, and when an enumerated type's first row
  isn't numbered 0 in the page's "Enum Number" column (or a number can't be read), because `_enum_condition` treats
  each type's first value as the value of an unset field.
  - It records the repeated fields (fields that can hold several values), which the page marks `repeated` in each
    field table's "Label" column (#75), under `RepeatedEventFields` (the event fields), `RepeatedTopLevelFields` and
    `RepeatedFields` (laid out like `TopLevelFields` and `Subtypes`, listing only names that have any).
    `TopLevelFields` gets its own list because it holds copies of types' fields under other names. It stops, writing
    nothing, at a field table without a "Label" column or at a label that isn't empty, `optional` or `repeated`.
  - `utils/docs_tables.py` reads the page: each heading, with the tables that follow it up to the next heading,
    however the tables are nested, and the visible text just before each table (`Table.lead`). It reads the page
    as a stream of tags rather than an element tree, because the page wraps each table in a paragraph that is never
    closed and puts stray `</p>` tags inside cells. Other scripts that read Google's documentation pages should use
    it too. `tests/files/udm_field_list_2024.html` and `udm_field_list_2026.html` are trimmed copies of the page in
    its old and current layouts.
  - Before committing a regenerated schema, compare it with the bundled one:
    `utils/compare_udm_schemas.py OLD NEW` lists every field name, enumerated type or value that one accepts and the
    other doesn't, each enumerated type whose first value changed, and each field that starts or stops being repeated
    (`changed_repeated`; a schema that records none counts as marking none). It exits with 1 when the new schema
    rejects anything the old one accepted; explain each such removal in the PR. A change in repeated fields doesn't
    change the exit status.
  - Two things in the schema don't come from the field list page. `KEPT_ENUM_VALUES` in the generator keeps the old
    spellings of three enumerated values, in two types, that the page renamed (`DECOMMISSIONED`,
    `PENDING_DECOMMISSION`, `Google Cloud`) until a tenant shows which spelling SecOps stores
    ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). `add_grouped_fields` writes the
    grouped fields by hand, from the "Types of grouped UDM fields" table in Google's search syntax reference, because
    the field list page names the aliases without the fields each covers.
- `sigma/pipelines/secops/dns_record_types.json`: the DNS record type names and numbers in IANA's "Resource Record
  (RR) TYPEs" registry, generated by `utils/get_dns_record_types.py` (`--csv FILE` with `--xml FILE` reads saved
  copies, `--output FILE` writes elsewhere). It leaves out the rows with no type, `*` and temporary registrations, and
  writes nothing when the CSV or XML isn't in the expected form. `tests/test_dns_record_types_table.py` pins what the
  bundled file says and compares it with the names on Google's Windows DNS parser page.
- `sigma/pipelines/secops/winevtlog_event_types.json`: the event types of each provider and event ID on Google's
  WINEVTLOG parser page, generated by `utils/get_winevtlog_event_types.py` (same `--html` and `--output` options; it
  writes nothing when the page lacks the sections or tables it expects). `event_types.py` loads it into
  `WINEVTLOG_EVENT_TYPES`, keyed by the provider's name in lower case, and uses those names only to look up the
  provider a rule pins; no text from the file but the event type names reaches a query.
  - It keys pairs by the provider's name in lower case and the event ID, and merges every table of a pair (versions,
    Windows releases, repeated sections). A pair is kept only when every cell that names an event type, in every one
    of its tables, reads cleanly; the others are listed under `skipped` with the reason. A table that names an event
    type but no provider skips every provider of its event ID.
  - Each cell is read twice: once for names in the positions the page uses to set a type (`metadata.event_type =`,
    `set metadata.event_type to`, `metadata.event_type UDM field is set to`, and `NAME (ObjectType = ...)`), and
    once for every UDM event type name anywhere in the cell. The two readings must agree, so a cell written in a new
    way is skipped, not guessed at. Names outside the UDM enum or in lower case are skipped, not corrected.
  - `tests/files/winevtlog_2026.html` is a trimmed copy of the page with one section per shape the generator handles.
    `tests/test_winevtlog_event_types_table.py` pins what the bundled file says, so a regenerated file's changes show
    up there for review.
- `utils/compare_conversions.py`: converts a directory of Sigma rules with a base revision and with the working
  directory, and reports every difference (see "Verifying a change").

## Behaviour worth knowing before changing anything

- **Write `nocase` wherever Sigma's meaning is case-insensitive and SecOps allows it,** so a case-insensitive
  comparison doesn't depend on UDM search's case-sensitivity toggle. Google's
  [UDM search page](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search) says a case-insensitive
  search is the default; the toggle itself was confirmed on a tenant
  ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)). SecOps rejects `nocase` on enum
  fields ([#33](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/33)), so the backend writes none
  on a field whose type in the schema is an enum (see "Enum fields" under Architecture).
- **Pipelines change the rule objects they convert.** Parse a rule again for each conversion instead of reusing a
  converted `SigmaRule` or `SigmaCollection`.
- **Each conversion uses a usable pipeline for its own output format**
  ([#5](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/5)). pySigma's `convert_rule` builds a
  pipeline only when there is none, so `convert_rule` and `convert_correlation_rule` first call `_use_pipeline_for`,
  which builds one when the format changes. A new method that calls pySigma's version of either, rather than the
  backend's own, must call it first too. `convert()` doesn't call it, because it converts each rule through the
  backend's own two methods.
  - pySigma's `+` detaches the steps it combines and attaches them to the new pipeline, so another conversion can take
    a kept pipeline's steps (two backend objects sharing one `secops_udm_pipeline()`, for example). The backend doesn't
    try to detect that: a kept pipeline takes its steps back at each direct call (`_take_steps_back`). For the rules of
    a collection it doesn't, because `convert()` has just built the pipeline.
  - pySigma reads `last_processing_pipeline` again after a conversion callback, to finish the query. So a conversion
    that the same backend starts in a callback gets a pipeline of its own, and `_own_pipeline_kept`, in which
    `convert_rule` and `convert_correlation_rule` wrap the callback, puts the first conversion's pipeline and its steps
    back afterwards, also when the callback raises. A new method that passes a callback to pySigma's version of either
    must wrap it too. `convert()` passes the callback on as it is, because those two wrap it.
  - A pySigma error raised while the pipeline is built is collected by `convert_rule` and `convert_correlation_rule`
    when `collect_errors` is on. `convert()` raises it, because it builds the pipeline before it starts on a rule.
- **Negation is written by structure** (see "Negation" under Architecture), and the backend writes `!=` rather than
  `NOT` wherever it can (see the class docstring). `tests/test_negation.py` pins the output for each value shape
  under each kind of negated condition, and checks each query against the rule on sample events
  (`tests/query_oracle.py`). Known limits:
  - A negated value list on a string field is one `!=` regular expression per value; an OR of values written value
    by value (see "Value lists" under Architecture) is an AND of its negated values.
  - A negated data table or reference list lookup on a field that can hold several values is refused in a UDM search,
    and in a YARA-L rule unless it is the only one, holds for the whole rule and is in a data table (see "Data table
    exclusions" under Architecture,
    [#195](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/195)).
  - A negated `_AllOf`, such as `not` with `|lt: 5`, is refused on a field that can hold several values, in both formats
    (see "Repeated fields" under Architecture and Google's
    [repeated fields](https://docs.cloud.google.com/chronicle/docs/yara-l/repeated-fields) page)
    ([#75](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/75),
    [#199](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/199)).
  - In a UDM search, an excluded IPv6 range on a field that can hold several values doesn't recognize an address written
    with leading zeros or with an IPv4 address at the end (#199).
  - Confirmed on a SecOps tenant (listed in
    [#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55) under "Negation (#78, for #30)"):
    `NOT net.ip_in_range_cidr(...)` is accepted in UDM search and YARA-L, alone, in parentheses and joined with
    `AND` or `OR`; in UDM search `NOT` binds tighter than `AND` and `OR` (it applies only to the next comparison
    unless that group is in parentheses), as the YARA-L expressions page says for `not`; and `!=` with an unquoted
    number (`target.port != 80`) works in both formats. The backend still puts the negated call in parentheses.
- **A value list on a string field is one regular expression whose values are each anchored and escaped as they are
  alone:** `convert_value_for_in_expression` writes each value through `_regex_body` and `_anchored`, so
  `EventID: [4624, 4625]` on `metadata.product_event_type` becomes `/^4624$|^4625$/ nocase`, which doesn't match 14624,
  and an endswith list keeps its `$` ([#28](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/28),
  [#18](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/18)). An empty string is `^$`. A list of
  `|cased` values has no `nocase`. Some lists are written value by value instead, such as one that mixes `|cased` and
  other values, one with `*` alone, or one with an empty string on a grouped alias or on a field that can hold several
  values ([#29](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/29),
  [#161](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/161); see "Value lists" under
  Architecture). `tests/test_value_lists.py` checks each list shape against the OR of its values on sample events, and
  `tests/test_value_list_values.py` the `|cased`, empty and rejected values. On a numeric field a list is written as one
  `=` comparison per value instead (see "Numeric fields" under Architecture), which fixed
  [AttackIQ#10](https://github.com/AttackIQ/pySigma-backend-secops/issues/10).
- **YARA-L's section keyword is `condition:`** (singular), per Google's YARA-L 2.0 syntax documentation.

## Sources of truth

Check the official reference documentation and the source code before relying on any fact about Google SecOps,
Sigma, pySigma or sigma-cli, or about the logs a rule is written for. Don't work from memory, from inference, or
from what similar systems do. Training data, earlier conversations, blog posts and AI-written summaries are at most
pointers to these sources, not evidence.

Research in this order: the installed source first, the official documentation second, the projects' GitHub issues
third. Read the detail page, not only an overview, because overviews leave out edge cases.

- **Google SecOps** (the target query languages):
  - [UDM field list](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list): which fields exist and
    their types. `utils/get_field_schema_from_docs.py` builds `udm_field_schema.json` from this page.
  - [UDM search](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search): the `default` output format's
    syntax.
  - YARA-L 2.0, the `yara_l` output format:
    [getting started and rule structure](https://docs.cloud.google.com/chronicle/docs/yara-l/getting-started),
    [expressions and operators](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions), and the
    [meta section](https://docs.cloud.google.com/chronicle/docs/yara-l/meta-syntax).
  - Where the documentation doesn't answer a question, say so and treat the behaviour as unverified rather than
    guessing; only a test on a SecOps tenant settles it, and the maintainer tracks these in
    [#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55). Known open questions: which
    characters a rule name may contain beyond the lower-case ASCII letters, digits and `_` the backend writes
    (Google's examples are `rule failed_logins_from_new_location {` on the meta section page and
    `rule DailyFailedLoginAttempts` on the getting-started page; whether SecOps requires exactly that is untested),
    whether these conditions match an event where the repeated field isn't set: `all $event1.field != 0`, `any` or `all`
    with an explicit `true` or `false` on a bool field, and with the first name on an enum field (#75, #179), which
    events a UDM search condition on a repeated field finds with `<`, `<=`, `>`, `>=`, `= 0` or a bool, and with `all`
    in front in any form but `!=` and a regular expression (#75, #199),
    whether UDM search's case-sensitivity toggle applies to a `/regex/` literal (#55), whether SecOps accepts the eight
    `meta:` keys added in #101 (`related`, `name`, `taxonomy`, `status`, `license`, `modified`, `fields`, `scope`),
    whether SecOps's
    1,000,000 rule limit counts characters or UTF-8 bytes (M7 in #55; the backend counts characters, so a rule with
    non-ASCII text could pass it and be rejected by SecOps if SecOps counts bytes), whether
    an unparenthesized query line, with no `OR` outside parentheses, under an unparenthesized event-type line
    compiles and gives the same results as the parenthesized form (#102), and whether events join when their group
    values differ only in letter case (C9; all tracked in #55).
  - Settled on a SecOps tenant (#55): `!=` with a `/regex/` literal works in UDM search and YARA-L; an unanchored
    regular expression matches anywhere in the value (a substring match); `\/` inside a `/regex/` literal is read as
    a plain `/`; `//` inside a double-quoted string doesn't start a comment; and rule names made of lower-case ASCII
    letters, digits and `_` are accepted, up to at least 100 characters (SigmaHQ's longest converted name is 97), also
    when they match a function name such as `array_distinct`, and a second rule with an already used name fails to
    save; `\"` and `\\` inside `meta:` strings are accepted and read back as `"` and `\`, as are raw tab, NUL and ESC
    characters; in UDM search `NOT` binds tighter than `AND` and `OR`; and in a YARA-L `events:` line, a single
    parenthesized comparison, `nocase` inside parentheses and several event types on one line followed by the query line
    all compile.
  - Settled on a SecOps tenant for repeated fields in YARA-L rules (#55): on an event with address A and another one,
    `!= "A"` and `not ... = "A"` find the event and `all ... != "A"` doesn't. `all ... != X`, with a string or a regular
    expression, and `not net.ip_in_range_cidr(any ...)` find an event where the field isn't set. `all` on a field with
    one value doesn't compile ("cannot apply any/all on non-repeated fields"), but `all` compiles on a field with one
    value inside a repeated message (`network.dns.questions.name` and `.type`, `intermediary.hostname`,
    `security_result.about.file.sha256`) and on `intermediary.ip`, where both are repeated, and so does
    `net.ip_in_range_cidr(any ...)` on `intermediary.ip`. `all` compiles with `=` and `!=` on two enum fields
    (`security_result.action` and `.category`), with `= ""` on `src.ip`, with `= 0`, `<`, `<=`, `>` and `>=` on
    `network.dns.questions.type`, and with `= true` and `= false` on the bool field
    `security_result.verdict_info.pwn`. `any` compiles in front of a repeated field with `=` and a string, a regular
    expression, a number, an enum name and `true`, with `!= ""`, `>` and `nocase`, in
    `net.ip_in_range_cidr(any ..., ...)`, twice on one field, inside an `or`, and next to a condition on the same field
    without `any`. On an event whose `principal.ip` holds addresses A and B, a rule with
    `any $event1.principal.ip = "A"` and `any $event1.principal.ip = "B"` finds the event, and the same two lines
    without `any` find nothing. A UDM search with `principal.ip = "A" AND principal.ip = "B"` finds such an event
    (2026-12-26, #179). On events where `src.ip` isn't set (`all $event1.src.ip = ""` finds them),
    neither `any $event1.src.ip = /^/ nocase` (#179) nor `all $event1.src.ip != /^/ nocase` (#75) finds anything. On
    events where `network.dns.questions.type` isn't set, `any $event1.network.dns.questions.type = 0` finds them, and so
    does `all $event1.network.dns.questions.type = 0` (#179; all 2026-12-26).
  - Settled on a SecOps tenant for repeated fields in UDM search (2026-12-28, #199): a condition is tested on one value
    at a time. On events whose `principal.ip` holds address A and others, `principal.ip != "A"`, `principal.ip !=` with
    a regular expression that matches A, and `NOT net.ip_in_range_cidr(principal.ip, "A/32")` all find events, the last
    one also with `any` inside the call. An earlier conclusion that `!=` means "no value matches" there was wrong.
    `all principal.ip !=` with a regular expression that matches A finds nothing, and with one that matches none of the
    addresses it finds events. `src.ip = ""` joined by `AND` to `all src.ip !=` with such a pattern finds events, so
    a condition with `all` also finds an event where the field isn't set. `ip !=` with a regular expression that matches
    A, on the grouped alias, finds events too, and `all` in front of `ip` isn't accepted. IPv6 addresses are stored in
    full (`fe80:0:0:0:...`), and `net.ip_in_range_cidr(principal.ip, "fe80::/10")` joined by `AND` to
    `all principal.ip != /^fe[89ab][0-9a-f]:/ nocase` finds nothing. One search with `all` in front of a string with
    `!=` and `nocase`, `= ""`, `!=` and a number, `!=` and an enum name, and `= false` is accepted; which events it
    finds wasn't checked. In a rule, `any $event1.principal.ip = "A"` with
    `NOT net.ip_in_range_cidr(any $event1.principal.ip, "A/32")` finds nothing on those events, as it should. In UDM
    search, the written-out exclusion of a range on the grouped field `ip` (11 member fields, three of them with
    `(NOT net.ip_in_range_cidr(...))`) is accepted, finds nothing on events with an address in the range, and finds
    events when no address is in it. The complete converted search of SigmaHQ's
    `net_connection_win_regasm_network_activity.yml` is accepted (it found no events, so only acceptance was checked).
    Google's
    [search best practices page](https://docs.cloud.google.com/chronicle/docs/investigation/udm-search-best-practices)
    documents `any` and `all` in a search, and that a condition without either means `any`.
  - Settled on a SecOps tenant for grouped aliases (#55): UDM search accepts the bare aliases (`hash`, `hostname`,
    `user`, `ip`, `namespace`) with `=`, `!=`, a regular expression, `nocase`, `net.ip_in_range_cidr` and its `NOT`
    form, `= ""` and `!= ""` (U1); `hash = "<sha256>" nocase` finds the same events as an OR of the five sha256
    members (U2); `!=` on an alias is tested on one value at a time (the 2026-12-28 results above correct U3);
    `hostname = ""` means every member is empty and
    `hostname != ""` that some member is set (M2); `grouped.hash` is accepted in UDM search but finds no events (U5),
    and in a rule `$event1.grouped.hash` compiles but finds no events while the member field finds them (G8, G9). In
    a rule, an OR of all 13 hash members compiles and runs (M1), `!=` with `nocase` on a member field works (G10),
    and a rule over 1,000,000 characters is rejected ("provided string is too long: 2908030, max rule characters:
    1000000", M3).
  - Settled on a SecOps tenant for correlation rules (#55; compile checks, except C13, C15 and C16): a group variable
    assigned inside an `or` doesn't compile (C1); a `strings.coalesce` assignment to a group variable compiles (C3; the
    backend doesn't use it); IP address, port and enum group variables compile (C4); a fractional threshold doesn't
    compile (T5, C5); `or` and `and !` between events compile in a rule with two events, and `or` and N OF don't compile
    with three (C6); two events joined by a group variable compile, with and without the line comparing their
    timestamps (T6); three events joined by one group variable compile (C7); `$event1 and !$event2` compiles with
    `over 5m after $event1` and with `over 5m before $event1` (C11); an event whose line joins two rules' queries with
    `OR` compiles alone and next to another event (C10, C12); a group variable shared by two events compiles when it
    is an `int32` field in one and a `uint64` field in the other, and when it is an enum field in both (C8); and two
    complete `temporal_ordered` rules compile, one with an `or` group and one with `not` and an `or` group (C14).
    `$event1 and !$event2` was also run on three events of one host about a minute apart, A, B, A, where `$event1`
    matches A and `$event2` matches B: with `over 5m after $event1` it reported only the second A (C13), and with
    `over 5m before $event1` only the first A (C15), as it should. When `$event1` and `$event2` both match the same
    single event, the rule with `over 5m after $event1` reports nothing, so that window includes the timestamp of the
    event it is tied to (C16; not tested with `before`).
  - Settled on a SecOps tenant for comparing two fields of one event (#55, #118, 2026-12-26): a rule with
    `$event1.a = $event1.b nocase` compiles, and so does the negated form, `(a != b nocase OR a = "" OR b = "")` with
    `$event1.` in front of each field, in the full YARA-L output of SigmaHQ's cross-user process rule
    (`proc_creation_win_susp_cross_user_process_spawn.yml`). In UDM search, `a = b nocase` finds events whose two values
    match (checked with `principal.hostname` and `principal.asset.hostname`), `a != b nocase` finds events where both
    are set and differ (checked with `metadata.vendor_name` and `metadata.product_name`), and `= ""` finds events where
    a text field isn't set (checked with `target.url`). In UDM search and in a rule, `a != b nocase` also finds events
    where only `a` is set (checked with `metadata.vendor_name` and `target.url`).
  - Settled on a SecOps tenant for map fields (#55, K1 to K5, #111, 2026-12-27): a rule with a string and `nocase`,
    regular expressions, `!=` and `= ""` compiles on `additional.fields["key"]`, `target.labels["key"]`,
    `target.resource.attribute.labels["key"]` and `security_result.detection_fields["key"]`, without the `udm.` that
    Google's expressions page puts in front of `additional`. For labels SecOps adds the warning "labels field is
    deprecated and might not populate as expected." (K1). `net.ip_in_range_cidr` on a map field, and a key with an
    escaped quote and backslash (`["a\"b\\c"]`), compile in a rule and are accepted in UDM search (K2). An event without
    the key reads as an empty string: in UDM search `= ""` and `!= "x" nocase` find the same events and `!= ""` finds
    none, and a rule with both `= ""` and `!= "x" nocase` gives detections; `!= ""` wasn't run in a rule (K3).
    `extracted.fields["key"]` and `target.url_metadata.last_http_response_headers.fields["key"]` compile in a rule; the
    key directly after a Struct field's name wasn't tested, so the backend refuses it (K4). A rule that compares
    `additional.fields["a"]` with `target.hostname`, and uses map fields for a group variable, in `count_distinct` and
    in `array_distinct`, compiles, and UDM search accepts the comparison; the keys were made up, so nothing was found
    (K5).
  - Settled on a SecOps tenant for bytes fields (#55, F1 to F3): in a rule, `metadata.id` compared with a quoted
    string, with or without `nocase`, or with a regular expression doesn't compile. Google's YARA-L
    [functions page](https://docs.cloud.google.com/chronicle/docs/yara-l/functions) documents `bytes.to_base64` and
    `strings.from_base64`; the backend writes neither.
  - Settled on a SecOps tenant for data table lookups (#55, D1 to D12, #119, 2026-12-27). In a rule, a negated lookup
    compiles joined with `AND` to a field comparison on one line, and so do two lookups joined with `AND` and two
    negated ones joined with `OR` (D1, D2; a rule can't be compiled before its table exists). UDM search accepts the
    negated forms (D3). On a repeated field a lookup tests one value at a time, in a rule and in UDM search: `in` and
    `NOT ... in` both find an event with one address in the table (D4, D5), and `any` doesn't compile with a lookup. A
    rule with `$listed = max(if($event1.principal.ip in %table.column, 1, 0))` and `condition: $event1 and $listed = 0`
    leaves such an event out (D6). In UDM search an `outcome:` and `condition:` after the query make a statistics
    search that returns no events (D8). `nocase` compiles after a data table lookup, without and with `NOT`, and a
    positive lookup with it matches the other letter case (D9). Joining a repeated field's values with
    `arrays.join_string` doesn't compile in a search (D10; not tried in a rule). A SQL search (public preview) can
    leave out an event when any address is in a table, but returns only the selected columns (D11; the backend writes
    no SQL). In UDM search, `NOT file_path in %table.column` leaves out an event when one member is in the table, and a
    Windows path in the table must have single backslashes (D12).
  - Settled on a SecOps tenant for joining an event with a data table to leave it out, `#table = 0` in `condition:`
    (#55, D13 to D24, #195, D13 and D14 2026-12-27, the others 2026-12-28; the backend writes the forms of D14, D16,
    D18, D20 and D24):
    - Grouped by the joined field itself, the rule tests one value at a time (D13). Grouped by `metadata.id`, it leaves
      out an event when any value of the field is in the table (D14), and still reports one whose field isn't set (D15).
    - `nocase` works after `$x = %table.column` (D16).
    - `net.ip_in_range_cidr($event1.field, %table.column)`, with the field itself, doesn't leave the event out (D17).
      With a placeholder that has the field's value it does (D18), and an event with no address in the ranges is still
      reported (D19). The column must have the type CIDR: a STRING column doesn't compile.
    - `re.regex($x, %table.column)` works. With `nocase` after it the rule doesn't compile. A pattern in the table that
      starts with `(?i)` ignores case (D20).
    - A complete rule with an event type line, ordinary conditions with `all ... !=`, the join with `nocase`, `match:`,
      `$risk_score = max(80)`, an `array_distinct` line and the condition compiles (D21).
    - A complete rule that the converter wrote compiles (D24): an event type line, a line with an `OR` in parentheses
      joined to `all $event1.target.ip != /^127\./ nocase`, the three join lines with `nocase`,
      `$event_id over 5m` in `match:`, `$risk_score = max(80)`, two `array_distinct` lines and
      `$event1 and #table = 0`.
    - The same table can be used with `in` on one column and in the join on another, and `#table` counts only the joined
      rows (D22): an event with an address in the joined column is left out, and events without it are still reported
      (D23).
    - A column's type, header and mapping, the primary key and which columns are repeated can't be changed after the
      table is saved (SecOps says so when a table is created).
  - Settled on a SecOps tenant for access masks (#55, #100, 2026-12-28): Windows events 4656, 4663, 4674 and 5140
    store `AccessMask` in `principal.process.access_mask`, and none sets `target.process.access_mask`. `0x10000` is
    stored as 65536 (checked on 4663). In some 4674 events `principal.process.access_mask` is 0, and one of these had
    the mask as text with Windows' `%%` codes in `additional.fields["AccessMask"]`.
  - Settled on a SecOps tenant for process and file fields (#55, #109, 2026-12-28). Process events are found with
    `target.process.file.exif_info.original_file != ""`. File creation events have the full path in
    `target.file.full_path` and, in those looked at, no `target.file.names`. `principal.process.file.full_path` is
    filled in file creation events, and `target.process.file.full_path` there holds the path of the written file.
  - Settled on a SecOps tenant for URL patterns (#55, #228, #229): in UDM search,
    `target.url = /^([a-z]+:\/\/)?[^\/?]*\/api\// nocase` is accepted and finds events. The pattern for
    `c-uri-extension: [exe, vbs, bat]`,
    `target.url = /^([a-z]+:\/\/)?([^\/?]*[^\/?:])?\/[^?]*\.(exe|vbs|bat)(\?.*)?$/ nocase`, is accepted too and finds
    URLs with and without a query string.
  - Confirmed by the maintainer: a YARA-L `meta:` key can't repeat, so the backend writes one line per key and joins
    several values in that line with a comma and a space (`", "`).
- **Sigma** (the input format): the [Sigma specification](https://github.com/SigmaHQ/sigma-specification) is the
  source of truth, in particular
  [rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md),
  [modifiers](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md),
  [taxonomy](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md),
  [filters](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md) and
  [correlation rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md).
  Two pages on sigmahq.io are secondary references: [About Sigma](https://sigmahq.io/docs/guide/about.html) and
  [Rules](https://sigmahq.io/docs/basics/rules.html). Where they omit something or disagree with the specification,
  the specification wins. The rules page doesn't mention `name`, `related`, `taxonomy`, `fields` or `scope`; it says
  the `author` field holds "the singular author", where the specification allows several, separated by commas; and it
  shows `references` as a single string (as well as a list), where pySigma 2.4.1 requires a list
  (`sigma/rule/base.py`: "Sigma rule references must be a list").
- **pySigma and sigma-cli** (the libraries this backend builds on): read the source of the versions actually
  installed, because behaviour changes between releases (pySigma 2.0, for example, changed the default regex engine).
  Find the installed pySigma with:

  ```bash
  uvx --python 3.14 --from 'poetry==2.5.2' poetry run python -c "import sigma.conversion.base as m; print(m.__file__)"
  ```

  Then use the [pySigma documentation](https://sigmahq-pysigma.readthedocs.io/en/latest/) and the
  [pySigma](https://github.com/SigmaHQ/pySigma) and [sigma-cli](https://github.com/SigmaHQ/sigma-cli) repositories at
  the matching release tag. For example, which errors sigma-cli reports cleanly comes from `sigma/cli/convert.py` in
  the installed sigma-cli, not from memory.
- **The product that writes the log:** when work depends on which values a log field can hold, or what they mean,
  read the documentation of the vendor whose product writes that log. For Windows event logs and Sysmon fields such
  as `IntegrityLevel`, that is Microsoft's documentation. Google's parser pages say which UDM field a log field is
  copied to, and sometimes how its value is changed. They don't say what the original value means or list every
  value it can take. Read both. Where neither answers, or they disagree, treat the behaviour as unverified and add it
  to [#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55).
- **Cite what you relied on.** When a change, a comment or documentation depends on one of these facts, name the
  page or the source file and version in the PR description or the code comment, so a reviewer can check it. In a
  `docs/` page, link the vendor's page (or Google's) inline, in the sentence that relies on it.

## Documentation layout

- **The README is the overview and the PyPI page.** PyPI shows only the README, so its links to `docs/` pages and
  to anything else in the repository are full GitHub URLs (the repository's
  `https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/` prefix), never relative
  paths. Links between `docs/` pages are relative.
- **The README has no installation instructions, only a link to `docs/installation.md`.** PyPI keeps the README of the
  last release until the next one, so an instruction there can go out of date, for example when pySigma's plugin
  directory changes. The linked page is always the one on `main`.
- **Each `docs/` page covers one subject.** Conversions by field type go in the type pages
  (`docs/enum-fields.md`, `docs/numeric-and-boolean-fields.md`). Conversions of one named Sigma field's values go in
  `docs/field-values.md`, one `##` section per field; a section over about 100 lines moves to its own page under
  `docs/field-values/`. Those of the URL fields are on `docs/web-and-dns-rules.md`, with what differs for Zeek's `uri`
  on `docs/products.md`.
- **Tests that read the pages:** `tests/test_event_types_pages.py` compares the tables in `docs/event-types.md` and
  `docs/field-mappings.md` with the tables in `event_types.py`; `test_page_tables_match_the_code` reads every table
  on those two pages, so any other table added to them fails it. `tests/test_products.py` does the same for
  `docs/products.md`, and `tests/test_web_rules.py` for `docs/web-and-dns-rules.md`. `tests/test_doc_links.py` checks
  that the inline links and `#anchor`s it reads in the README and `docs/` resolve, that the README has no relative
  links, that links to this repository's files use `blob/main`, and that each `docs/` page is linked (see below). It
  reads inline links and images, an image inside a link, and links to this repository in the forms it accepts. It
  reports as unreadable a leftover `](` (a title in single quotes or parentheses, brackets inside link text, a target in
  angle brackets that contains a space), reference-style links and definitions in the usual form, and HTML `<a href>`
  and `<img src>`. It is a pattern-based checker, not a full Markdown parser, so other shapes aren't checked (reference
  definitions without a space after the colon, autolinks and bare URLs, other HTML tags). Use only inline links, in the
  plain `[text](target "title")` form.
- **Every `docs/` page has at least one link and is linked from its parent page.** The README links each page
  directly under `docs/`; a page under `docs/field-values/` is linked from `docs/field-values.md`, not from another
  page. `tests/test_doc_links.py` checks both (`unlinked_pages`).
- **markdownlint covers `docs/`:** run it over `*.md docs` (the command descends into subdirectories of `docs/`), as
  in "Commands". CI runs it in the `lint` job.

## Verifying a change

- **Follow the testing standards below.** Every change ships with a test that fails on the old code.
- **Prove that unrelated output didn't change.** Clone [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) and run
  `utils/compare_conversions.py` on its `rules/` directory:

  ```bash
  git fetch origin
  uvx --python 3.14 --from 'poetry==2.5.2' poetry run python utils/compare_conversions.py /path/to/sigma/rules
  ```

  - **What it compares:** it converts every rule in both output formats twice, once with the code of the `--base`
    revision and once with your working directory, uncommitted changes included. It lists every conversion that
    differs. Explain every difference in the PR.
  - **Exit status:** 0 when everything matches, 1 when anything differs, 2 for a usage or setup error (for example, git
    missing), and 3 when a conversion run failed, so nothing was compared.
  - **Base revision:** the default is `origin/main`, so fetch first. A local `main` may be out of date. The script
    prints the commit it compared against.
  - **Your checkout is untouched:** the base revision is checked out into a temporary git worktree, which is removed
    afterwards, also on Ctrl-C, SIGTERM or SIGHUP. If removing it fails, the script prints the command that removes it.
    If the script is killed outright, find a leftover with `git worktree list` and remove it with
    `git worktree remove --force --force <path>`. The script's git commands run without hooks and without the
    environment variables that tie git to a particular repository (the ones `git rev-parse --local-env-vars` lists).
  - **Platforms:** the script supports Linux and macOS; CI runs it on Linux.
  - **Fair comparison:** both conversions run with the same Python and dependencies, and the script sets
    `PYTHONHASHSEED` itself, as a precaution against any other output that depends on hashing. A conversion
    refuses to run if any of the package's modules came from the wrong tree. Because both sides share the installed
    dependencies, a dependency change isn't compared this way.
  - **A closer look:** `--report FILE` saves both sets of results as JSON, with the Python and pySigma versions each
    conversion actually used.
- **Keep comparison environments free of installed copies of this package.** The Poetry environment is fine: it
  installs this project in editable mode, which points at the working tree. Don't `pip install` a built wheel, or a
  package from PyPI, into an environment used for comparisons. pip then resolves the dependencies again and can
  silently change the pySigma version; this once turned a 1.x-versus-2.x comparison into 1.x versus 1.x.
- **Test claims about pip or sigma-cli behaviour in fresh virtual environments, on every supported pySigma version,
  before writing them into the README or a `docs/` page.** Two versions of the README's plugin warning were wrong
  because they described one pySigma version's behaviour as universal.
- **Give every issue its own closing keyword, and check after merging.** GitHub's
  [linking documentation](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/linking-a-pull-request-to-an-issue)
  asks for the full syntax for each issue (`Fixes #1, fixes #2`); `Fixes #1, #2` isn't the documented form. GitHub
  closes linked issues a few seconds after the merge, so check again after that before closing any by hand.
- **When mappings are incomplete for lack of data, the issue stays open** (the maintainer's rule). It gets a comment
  that lists what is complete, what is missing and how others can help, and the "help wanted" label. The PR says "Part
  of #N", and no commit message has a closing keyword for that issue.
- **Handle bugs found along the way.** When work on one thing turns up a different bug (in a review, while
  planning, or a type-checker error that turns out to be a real bug), first decide whether to raise it at all.
  Security problems always go to the maintainer (step 1). For everything else (steps 2 to 6), before raising, filing
  or adding to a bug, ask whether it would ever happen and check real rules, such as SigmaHQ's. If it realistically
  wouldn't, don't. When you raise one, say who would run into it and how. Then handle it by the first of these that
  applies:
  1. **Anything security-related goes to the maintainer privately.** That covers a possible vulnerability in this
     package or in a dependency such as pySigma or sigma-cli (see the
     [Security triage profile](#security-triage-profile): for example, a rule that escapes the generated query's
     quoting or structure, or a hang while converting one rule), and anything that restates, adds to or reopens a
     known security issue. Report it and stop there: the maintainer decides what is filed, where, and how it is
     fixed.
     - **How to report it:** in an agent session the maintainer runs, tell them in the session (a subagent tells
       the agent that started it, which relays it). Otherwise use GitHub's private vulnerability reporting, as
       `SECURITY.md` describes.
     - **Until the maintainer decides,** keep the details out of issues, PRs, review comments, commit messages,
       code, tests, changelog entries and branch names, in this repository, in AttackIQ's repository and in
       dependencies' repositories, and don't fix it in the PR that turned it up. Keep any reproduction outside the
       repository ("Validation setup" in the profile).
     - **What happens next:** before the first release, a confirmed vulnerability is normally filed and fixed in
       public once the maintainer agrees (see "Until the first release" in the profile's "Supported versions").
  2. **A bug in a dependency** such as pySigma or sigma-cli (not AttackIQ's repository, which this fork replaces):
     search that project's issues, then check with the maintainer before filing there or adding to an issue there.
  3. **A bug that a PR you are reviewing adds** (in that PR's diff): report it as a finding in that review. A bug
     the review turns up that is already on `main` goes on to the next items.
  4. **A bug already filed or being fixed here:** search this repository's issues (open and closed) and open PRs, and
     follow an issue closed as a duplicate to the one it points to. Then take the first of these that applies:
     - if an open PR already fixes it, add what you found to that PR;
     - otherwise, if an open issue covers it, add what you found there. If it's in code your own PR already changes, you
       may also fix it there and reference the issue ("Fixes #N");
     - otherwise, if the issue was closed because the bug was fixed and it has come back, file a new issue that links
       the old one. If it's in code your own PR already changes, you may also fix it there and reference the new issue;
     - otherwise, if the issue was closed for another reason (for example as not planned), add what you found there and
       tell the maintainer. Don't fix it unless the maintainer agrees.
  5. **A bug in code your own PR already changes:** fix it in that PR, with its own test and, where the changelog
     rule applies, a changelog entry.
  6. **Otherwise, if it would realistically happen, file it here,** after reproducing it on the current `main`, with
     the steps, the actual and expected output, the cause if known, where it was found, and the commit and pySigma
     version you reproduced it with. If AttackIQ's issues already have it, link to theirs; don't comment on
     AttackIQ's repository without checking with the maintainer. Don't fix it silently inside an unrelated PR, and
     don't leave it only in a review comment or a PR description.

## Python coding standards

These apply to all Python code in the repository, including tests and `utils/`.

- **Supported versions:** support every currently supported Python version. Today that is 3.11–3.15.
- **Ruff** for formatting and linting, at the version pinned in the dev dependencies. Run CI's literal commands from
  the repository root, `ruff check .` and `ruff format --check .`: ruff also formats Python code blocks in Markdown
  files, so checking only `sigma/` misses them.
- **Pyright** for type checking, at the latest version (pinned in the dev dependencies and updated with each new
  release), over the package, the tests and `utils/` alike. The code has 45 known errors, which a planned
  typing change will fix before CI enforces pyright. New code adds no new errors. A targeted
  `# pyright: ignore[<rule>]` is acceptable only for a mistake in a third-party annotation, or where the backend
  deliberately differs from a pySigma annotation (as `convert_condition` does, for the `None` pySigma returns for a
  removed condition), with the reason on the same line.
- **Modern type annotations** throughout: `X | None`, built-in generics (`list[str]`, `dict[str, int]`). Use a
  `TypedDict` or a dataclass for structured results, not a plain `dict[str, object]`.
- **pytest** for tests. The package builds with Poetry (`poetry-core`), which this project already uses.
- **Logging:** one module-level logger per module, `logger = logging.getLogger(__name__)`. Library code doesn't
  `print`; scripts in `utils/` print only their results to standard output and send progress and warnings through
  their logger.
  - Existing code doesn't follow this yet: the `sigma/` modules have no loggers. The planned typing change will fix
    that. Don't copy it as a pattern.
- **Errors:** raise pySigma's own error types, for example `sigma.exceptions.SigmaTransformationError`, rather than
  plain `Exception`. This project deliberately departs from the general rule that project-defined errors subclass
  `RuntimeError`: sigma-cli catches only `SigmaError` and `NotImplementedError` and turns them into a clean message,
  and anything else reaches the user as a traceback. Raising an error is better than writing a query that means
  something different from the rule.
  - **Unsupported Sigma features:** backend and pipeline code raise `SigmaFeatureNotSupportedByBackendError` for
    what can't be expressed, never a plain `NotImplementedError`. pySigma's `collect_errors` (and so sigma-cli's
    `-s`) collects only `SigmaError`. pySigma's `convert_rule` and `convert_correlation_rule` fill in the rule's file
    and collect the error, so the backend's overrides don't catch it and the file is named once. The pipeline's checks
    on a detection item pass the item's location as `source=`. For a mistake in a filter kept in its own file, that
    names the filter's file only while no earlier step has parsed the condition, because parsing gives every item the
    rule file's location. These rules are parsed by then:
    - a `product: windows` rule with `service: sysmon` or a channel in `CHANNEL_PROVIDERS`, whatever fields it tests,
      unless it has a category the event-type tables know or its own `event_types`;
    - a rule that tests `EventID` and that the step for Sysmon's fields runs on (`is_sysmon_rule`), unless its category
      has exactly one Sysmon event (`sysmon_event_ids`), also with its own `event_types`;
    - a rule with the `registry` field mappings that tests `EventID` or `EventType` (in the category
      `registry_rename`, only one that tests `EventType`). With an EDR pipeline this is true from its own step on.

    The backend's own errors name the rule's file.
    A plain `NotImplementedError` from someone else's pipeline step isn't translated: it propagates, like any other
    exception.
  - **Wrong backend options** raise `TypeError`, not a pySigma error (#117). sigma-cli 4.2.0 (`sigma/cli/convert.py`)
    catches only `TypeError` when it creates the backend, so a pySigma error raised there would show as a traceback.
    It reports what stands between the first two `'` of the message as the parameter that isn't supported, so the
    message for a bad value quotes `'option=value'` first.
- **Don't catch `Exception` broadly.** Catch only the exception types there is a recovery path for. Where a broad
  catch is deliberate, mark it with `# noqa: BLE001` and a reason (see `utils/compare_conversions.py`). Ruff doesn't
  enforce `BLE` rules today, so the marker documents intent.
- **Plain language** in comments, docstrings, commit messages and PR descriptions: describe what the code does in
  words a non-specialist would understand, and gloss a domain term the first time it appears.
- **PR descriptions say what was proven, not how many tests.** Leave out test totals and how many tests fail when
  a fix is reverted or a check removed; a later commit that adds tests makes those numbers wrong (both review rounds
  of #72 found them stale). Say instead that each new test fails without the change it guards and that the CI
  commands pass. Counts of data the tests assert, such as rows in a generated table or the files a conversion
  comparison lists, are fine.
- **Docs move with behaviour, in the same commit.** Where the same fact appears in two places (the README or a
  `docs/` page and the code, a docstring and AGENTS.md), update both.
- **Markdown** (the root `*.md` files and every page under `docs/`) passes markdownlint's default rules with MD013
  (line length) disabled. Keep each inline code span and each link's `[text](target)` on one line.
- **Changelog:** a change users would notice (behaviour, output, supported versions, dependencies, documented
  usage) adds an entry to the top section of `CHANGELOG.md` in the same PR, under Added, Changed or Fixed.
  The top section stays marked `(unreleased)` until the release.

### Handling rule input safely

These rules come from bugs that reviews found in this package.

- **Keep the backend's own state where a rule can't reach it.** pySigma puts every unknown top-level YAML key into
  `rule.custom_attributes`, so a rule can set any key there. Don't store bookkeeping in `custom_attributes`, in
  detection items, or in any other map a rule's YAML fills, unless the code checks or replaces the value on every
  pass (as it does for `event_types`). Use a plain Python attribute on the object (as
  `_secops_own_event_types` in `transformations.py` does, and the record of query texts in `grouping.py`, which a
  rule key of the same name doesn't touch) or a separate store.
- **Save a snapshot, not a reference.** A value kept for a later conversion is stored as an immutable copy (a tuple
  or a `frozenset`; a shallow copy is enough while the items are strings), so a caller changing the original object
  can't change later output.
- **The code that writes quotes or delimiters enforces its own rules.** Don't rely on pySigma, the regex engine or
  any other dependency having rejected an input: the regex engine is chosen by the caller's `SigmaPolicy`, and
  whether a pattern is valid is a different question from whether it can sit safely between `/` delimiters.
  `_regex_literal`, the only code that writes the `/` delimiters, makes its own checks (listed under "Escaping" in
  the security profile) rather than trusting every caller; add a check there when a new way to break the delimiters
  is found. `quoted_string` does the same for double quotes: it rejects line breaks itself, so a value pySigma
  didn't clean, such as a `level` from a rule parsed with `collect_errors=True`, can't start a new line.
- **Reject by what the backend can write, not by a list of what it can't.** When a method takes any Sigma value
  type, check for the types it writes and reject everything else, so a type nobody listed (or one a later pySigma
  adds) gets a clean error rather than a `TypeError` that sigma-cli shows as a traceback.
  `SecOpsBackend.convert_condition_val` writes a keyword only when it is a query expression and rejects
  every other value type with `SigmaFeatureNotSupportedByBackendError`; it once rejected only expansions, and
  keywords with `|lt`, `|fieldref` or `null` reached sigma-cli as a bare `TypeError`. `tests/test_negation.py` builds a
  keyword of every `SigmaType` subclass that the installed pySigma and this package have, and
  `test_every_value_type_has_a_keyword_case` fails for a type that has no case yet, so a new type is noticed but
  someone still has to add its case.
- **Before writing that a code path puts no rule text into the output, trace the value through the parser that
  made it.** CIDR values looked like they wrote no text from the rule, but Python's `ipaddress` keeps an IPv6 scope
  ID (`%...`) of almost any characters in `str(network)` (#38).

## Testing standards

- **Every change ships with the test that proves it.** A bug fix comes with a test that fails on the old code and
  passes on the new.
- **Prove a regression test against the unfixed code:** revert the fix, watch the test fail, restore it, watch it
  pass. Confirm the revert actually happened; a stash with nothing to stash succeeds quietly and proves nothing.
  Revert the whole fix, and check that the test fails for the bug's reason, not a side effect such as a
  `TypeError` from a constructor whose arguments the fix changed.
- **A test that sets the environment of a child process proves the child saw it.** The child prints what depends
  on the setting (for example a probe value of `hash()`, compared across two runs with the same seed) and its module
  path, and the test asserts both. Don't run
  the child Python with `-I` or `-E`, which ignore `PYTHONHASHSEED` and `PYTHONPATH`; use `-s` and `-P` instead.
- **Assert on observable behaviour,** not on whether a mock was called. Mock only at the boundary where the code
  hands off to an external system (for example `git` in `tests/test_compare_conversions.py`), then assert on what was
  sent or returned. For this backend that means the generated query or YARA-L text: compare whole strings, not
  substrings (a template layout bug once passed every substring test).
  - Many existing tests in `tests/test_backend_secops.py` and `tests/test_secops_postprocessing.py` check substrings
    (for example `assert "condition:" in output[0]`). Don't copy that pattern; new and changed tests compare whole
    strings.
- **A test named for an exclusive claim proves both halves.** "Only", "never" and "exactly once" each assert a
  negative as well as a positive. If the shared setup can't observe the negative half, build a fresh one.
- **A test that compares two values pins down what they may agree on.** Assert against the expected value directly,
  not only that two outputs match each other.
- **A test of how the code chooses between alternatives uses alternatives that give different output.** If either
  choice would produce the same query, the test passes whichever one the code picks. #72's first two-provider test
  named a provider with no row for the rule's event ID, so code that picked the wrong provider still wrote no filter
  and passed; the fix uses two providers that both document event ID 16, with different types.
- **No coverage padding:** no `# pragma: no cover`, no widening the coverage `omit` list, no trivial passthrough
  tests. Delete an unreachable branch; write the test for a reachable but awkward one. If a branch can only be
  reached by faking it, accept the honest lower coverage and say where the effort stopped.
- **Tests are hermetic:** no real network, credentials or sleeps, and no dependence on the host's accounts, the uid
  the suite runs as, or the umask. Tests that run `git` remove every `GIT_*` environment variable and ignore the
  host's global and system git config (hooks, templates, signing), as `tests/test_compare_conversions.py` does;
  otherwise a test started from a git hook can write into the developer's real repository.
- **Build fixtures with what the usual samples lack:** optional fields, oversized values, malformed input,
  unreadable files, and rules that use every modifier and condition shape under test.
- **Confirm an end-to-end run executes the working tree:** check the module's file path before trusting the result
  (see "Keep comparison environments free of installed copies" above).

## Releases

- Release by version tag `vX.Y.Z`, with a GitHub Release titled `X.Y.Z`. Publishing the release runs
  `.github/workflows/release.yml`. It:
  - checks that `poetry.lock` matches `pyproject.toml`, and that the tag matches the version;
  - runs the tests on the locked pySigma and on the latest 2.x;
  - builds the package;
  - publishes to PyPI through trusted publishing (environment `pypi`);
  - attaches the wheel and sdist to the release.
- Before tagging, replace `(unreleased)` in the top `CHANGELOG.md` heading with the release date.
- **Before tagging the first release (2.0.0):**
  - Fix the known public security issues (the profile's "Known public issues"), or ask the maintainer whether to
    release with any of them unfixed. Then update the "Known public issues" entries in this file and in
    `SECURITY.md` to match.
  - In a PR of its own, merged just before tagging, remove the pre-release exceptions to the private security
    process, so vulnerabilities go through security advisories from then on:
    - in this file, the "What happens next" sub-bullet of step 1 of "Handle bugs found along the way", and the
      "Until the first release" bullet in the security triage profile's "Supported versions";
    - in `SECURITY.md`, the paragraph of "Disclosure process" that begins "Until the first release";
    - in both files, the sentences that begin "No release of this fork has been published yet. Once one is", which
      become "Only the latest release and `main` receive security fixes." in this file and "Security fixes go into
      the latest release and the `main` branch." in `SECURITY.md`;
    - this whole "Before tagging the first release" bullet, both sub-bullets included.
- Every release needs the maintainer's explicit permission.

## Security triage profile

### Trust boundary

- **Attacker-controlled:** Sigma rule files (YAML) when an application converts rules it didn't write, for example
  a service that converts user-uploaded rules or rules pulled from a shared repository. Every part of the rule
  counts: field names, values, modifiers, conditions, detection names and metadata (title, description, author,
  references, tags, false positives).
- **Trusted:** the operator; the installed pySigma, sigma-cli and Python; the bundled `udm_field_schema.json`,
  `winevtlog_event_types.json`, `dns_record_types.json` and field mappings; processing-pipeline code shipped in this
  package.
- **In scope:** a rule that makes the generated UDM query or YARA-L rule escape its quoting, regular-expression
  delimiters or rule structure, so the rule changes the output's structure rather than only its values (query
  injection). This matters because applications use the converter as a boundary: they review or restrict a rule's
  detection logic, then deploy the generated query or YARA-L rule automatically. Also in scope: a hang or unbounded
  memory or CPU use in this package's own code while converting one rule.
- **Out of scope:**
  - a raised exception while converting a rule, including an uncaught non-pySigma exception: report it as a
    regular bug. Rejecting a rule with an error is the intended behaviour;
  - a query that matches different events than the rule intended, with no escape from quoting or structure:
    report it as a regular bug, like the negation issue;
  - slow regular expressions when Google SecOps runs a query: the query runs in Google's service, not here;
  - pySigma or sigma-cli vulnerabilities: they aren't this package's to fix, but an agent still tells the maintainer
    privately, and the maintainer decides whether to report them through that project's private channel.

### Public entry points

- `SecOpsBackend.convert()` and `SecOpsBackend.convert_rule()`, with `secops_udm_pipeline()` applied, alone or after
  `secops_sysmon_pipeline()`, `secops_defender_pipeline()` or `secops_crowdstrike_pipeline()`
  (`sigma/backends/secops/secops.py`, `sigma/pipelines/secops/secops.py`, `sigma/pipelines/secops/sysmon.py`,
  `sigma/pipelines/secops/edr.py`).
- `sigma convert -t secops -p secops_udm <rule>` in sigma-cli, with or without `-p secops_sysmon`,
  `-p secops_defender` or `-p secops_crowdstrike`, in both output formats.

### Supported versions

- No release of this fork has been published yet. Once one is, only the latest release and `main` receive
  security fixes. AttackIQ's `pysigma-backend-secops` releases (1.0.0 and earlier) aren't maintained. See
  `SECURITY.md`, which also tells reporters to use GitHub's private vulnerability reporting.
- **Advisories:** vulnerabilities go through a GitHub security advisory and a temporary private fork. An agent
  reports a possible vulnerability privately first, and the maintainer decides for each report.
- **Until the first release:** no released version is affected, so once the maintainer agrees, a confirmed
  vulnerability is normally filed and fixed in a public issue and PR instead of an advisory.

### Limits and guards worth knowing

- **No size limits or timeouts:** the package has no limits on rule size or conversion time, apart from rejecting a
  finished YARA-L rule longer than `MAX_RULE_CHARACTERS`, the length SecOps accepts, and three limits on a correlation
  rule, whose fields are looked up in every rule it refers to: it is rejected when it has more than `MAX_GROUP_BY` (20)
  `group-by` entries, or when the names to look up have more than `MAX_LOOK_UP_CHARACTERS` (10,000,000) characters,
  added up over its base rules (`_check_look_up_size`), and only the first `MAX_LOOKED_UP_FIELDS` (100) of its own
  `fields` are looked up. Each look-up is one pipeline run on a copy of the base rule, one for each reference from a
  correlation rule. The access mask step makes no number from hexadecimal text with more significant digits than a
  uint64 has (`ConvertAccessMaskTransformation`), and the reader of logon IDs (`_logon_id` in `edr.py`) none from longer
  text, because Python can't write an int of more than 4300 digits as text.
- **Regular expressions:** pySigma 2.x compiles every rule regex with the RE2 engine by default (`SigmaPolicy`),
  which rejects syntax RE2 doesn't support, such as lookarounds and backreferences. RE2 doesn't reject patterns that
  would backtrack heavily in other engines; those pass through to the query unchanged. The one place this package
  runs a pattern from a rule is `SecOpsBackend._enum_names_matching`: on an enum field, a wildcard value or a `|re`
  pattern is matched against the schema's enum names (and the empty string) with pySigma's `RE2RegexEngine`, not
  Python's `re`. A pattern that engine can't compile, or that can't be encoded as UTF-8 (a lone surrogate), raises
  `SigmaFeatureNotSupportedByBackendError`. Elsewhere the package's own regexes have fixed patterns:
  `_LEADING_VARIABLE`, `_VARIABLE`, `_LOOKUP_EXPRESSION` and `_LOOKUP_NAME` in `sigma/backends/secops/secops.py`,
  `_PLAIN_FIELD_NAME` and `_ESCAPED_CHAR` in `sigma/pipelines/secops/field_types.py`, `_RULE_NAME_OTHER_CHARS`,
  `_ATTACK_TECHNIQUE`, `_NAMED_FIELD` and `_NAMED_LIST` in
  `sigma/pipelines/secops/postprocessing.py`, `_EVENT_VARIABLE`, `_VARIABLE_NAME`, `_VARIABLE_NAME_OTHER_CHARS`,
  `_TIMESPAN`, `_TABLE_NAME`, `_COLUMN_NAME`, `_LITERAL`, `_ANY_VARIABLE`, the patterns in `METADATA_NAMES`, the match
  window that `match_line` checks and the metadata conditions that `_is_condition_on` builds from an event variable in
  `sigma/pipelines/secops/yara_l_sections.py`, `_PLAIN_NUMBER`, `_HEX_NUMBER`, `_HASH_PREFIX` and `_SHA512_DIGITS` in
  `sigma/pipelines/secops/transformations.py`, `_FIRST_PARTS`, `_CONTROL_SET_PART`, `_DWORD`, `_QWORD`,
  `_PART_OF_A_NUMBER` and `_END_OF_A_NUMBER` in `sigma/pipelines/secops/registry.py`, `_DRIVE`, `_DRIVE_ALONE` and
  `_PATTERN_PART` in `sigma/pipelines/secops/device_paths.py`, and `_INTEGER_TEXT` and `_DECIMAL_TEXT` in
  `sigma/backends/secops/secops.py`.
- **Escaping:** the code that writes text from a rule's values into the query, all in
  `sigma/backends/secops/secops.py` unless noted (the same list is in a comment above the helpers there):
  - a string value without wildcards: `_string_literal`, a double-quoted string escaping `\` and `"`, written by
    `quoted_string` (`sigma/pipelines/secops/quoting.py`);
  - a string value with wildcards: `_regex_body`, which escapes regex special characters and `/`, and `_anchored`,
    which adds `^` and `$` where the value has no leading or trailing `*`;
  - one value of a value list: `SecOpsBackend.convert_value_for_in_expression`, through `_regex_body` and `_anchored`
    as for a single value with wildcards (an empty string is `^$`). A list written value by value (see "Value lists"
    under Architecture) doesn't get here: each value is written as a single value;
  - a value on a URL field of a proxy or web server rule (#228, #229) or a rule for Zeek's HTTP log (#129) that isn't
    searched for as it is written:
    `SecOpsBackend._url_condition`, through `_regex_body`, between the fixed pattern text of a `UrlPattern`
    (`sigma/pipelines/secops/web.py`), which also says what a wildcard becomes;
  - a value on the path of a registry key and value that a product stores in two fields (#215):
    `SecOpsBackend._registry_condition`, through `_regex_body`, between the fixed pattern text (`FixedPattern`) of a
    `RegistryPath` (`sigma/pipelines/secops/registry.py`), or through `convert_value_re` for a `|re` pattern;
  - a value with a drive or the path of a network share, on a file path that a product's events have with the names of
    devices (#214): `SecOpsBackend._device_path_condition`, through `_regex_body` and `_anchored`, after the fixed
    pattern text (`FixedPattern`) of a `DevicePath` (`sigma/pipelines/secops/device_paths.py`);
  - a `|re` pattern: `SecOpsBackend.convert_value_re`, which keeps each existing backslash pair as written and puts a
    backslash before a `"` or `/` that isn't already escaped; it rejects `\Q...\E`;
  - a value on an enum field: `SecOpsBackend._enum_condition`, which writes only names from the field's list in
    `udm_field_schema.json`, through `quoted_string`, and never `""`;
  - a value on a numeric field: `SecOpsBackend._number_condition`, which writes only text that fully matches
    `_INTEGER_TEXT` or `_DECIMAL_TEXT` (ASCII digits and at most one `.`), never quotes, a regex or `nocase`, and `0`
    for `null`, an empty string and `|exists`;
  - a value on a bool field: `SecOpsBackend._bool_condition`, which writes only the fixed text `true` or `false`;
  - a number on a string field (including a grouped one): `SecOpsBackend._number_on_string_field`, which writes the
    number's text through `_string_literal`; `_string_field_number_text` rejects a float in exponent form and an inexact
    whole number, alone and in a value list;
  - a number on any other field with no typed writer (a field the schema doesn't have): `str()` of the number; a
    number in a value list written as one regular expression, on such a field or a string field: `str()` of the number,
    escaped and anchored as regex text. A list on an enum, numeric or bool field goes value by value to that field's
    typed writer;
  - a group of fields, a timestamp, bytes or a field of another such type: nothing, because
    `SecOpsBackend._refused_condition` raises (#94);
  - a `|cidr` value: `SecOpsBackend.convert_condition_field_eq_val_cidr`, which writes the network in Python's
    notation and rejects an IPv6 scope ID. Negated in a UDM search on a repeated field, the value is a regular
    expression that `_network_pattern` makes from the parsed network, after that check, and never from the rule's text:
    hex digits, `:` and escaped dots, with fixed regular expression syntax;
  - a `|expand` placeholder that a pipeline turns into a query expression: pySigma puts the pipeline's mapped name,
    or without a mapping the rule's placeholder name (ASCII letters, digits, `_`, `.` and `-`), in the pipeline's text,
    which is written as it is. Under `not`, `SecOpsBackend._negated_lookup` also requires a whole lookup and a plain
    name (`_LOOKUP_EXPRESSION`, `_LOOKUP_NAME`). A data table exclusion (#195) is written outside the query, by
    `exclusion_lines`, `exclusion_match_line` and `exclusion_condition`
    (`sigma/pipelines/secops/yara_l_sections.py`): the names of the table and the column after they are matched again
    against `_TABLE_NAME` and `_COLUMN_NAME`, the field through `event_field`, and everything else as fixed text. A rule
    can choose the table's name when the pipeline has no mapping for its placeholder, and `#name` in `condition:` counts
    a variable as well as a table, so `exclusion_condition` refuses a table with the name of any variable in the rule's
    `events:` and `outcome:` lines, in any letter case, or a name SecOps reads in a special way in `outcome:`;
  - a `|fieldref` value, the name of a field: `SecOpsBackend._field_comparison`, which writes it only after finding it
    in the UDM schema, through `escape_and_quote_field` (see "Field names" below);
  - a condition on a grouped alias that is written as its members: `SecOpsBackend._member_condition` and
    `_list_written`, which write the value on each member field through the writers above; the member names come from
    the schema's `GroupedFields`, and `_AnyMember.text` adds only AND, OR and parentheses;
  - a YARA-L `outcome:` line (`sigma/pipelines/secops/yara_l_sections.py`): `risk_score_line` writes only a number
    from `RISK_SCORES`; `field_values_line` writes a field name from `rule.fields` only after
    `outcome_field_lines` (`postprocessing.py`) found it in the UDM schema (outcome field kinds: written for string,
    number and enum fields; left out for bool, message, grouped, other and unmapped fields), and `event_field` checks it
    again with `is_field_name` (`field_types.py`), as the backend does (see "Field names" below); the variable name
    comes from `variable_name`, which keeps only `[a-z0-9_]` and checks the result against `[a-z][a-z0-9_]*`, the
    64-character limit and the names SecOps reads in a special way. `sections_text` rejects any section line with a
    character in `LINE_BREAK_CHARS`;
  - a correlation rule's `match:` and `condition:` lines, group variables and counted value
    (`sigma/pipelines/secops/yara_l_sections.py`): a group-by entry or alias reaches the text only through
    `placeholder_name`, which uses `variable_name`; its field, and the condition's field, only after the field its name
    maps to was found in the UDM schema, through `event_field`; the timespan as a number and one of `m`, `h` and `d`
    (`window_text`), and the event it is tied to as `after` or `before` and the event's number (`match_line`); the
    condition of a temporal rule as event numbers, `and` and `!` (`every_event_condition`), never a name from it; the
    threshold as the decimal digits of a whole number from 0 to 2^63 - 1 (`whole_number_text`); operators and functions
    from fixed tables. The base rules' queries are written by the writers above.

  Every pattern goes through `_regex_literal`, the only code that adds the `/` delimiters. It rejects an empty
  pattern and one starting with `*`, which would be written as the comment starts `//` and `/*`, and one ending in an
  odd number of backslashes, whose last backslash would escape the closing `/` (the other helpers double every
  backslash, but a `|re` pattern keeps its own, so this check is what rejects a trailing backslash with no partner; a
  `/` inside the pattern is still escaped by the caller).
  `_regex_literal`, `quoted_string` and the CIDR conversion reject values containing a character in
  `LINE_BREAK_CHARS` (in `quoting.py`): every character Python's `str.splitlines()` treats as a line boundary
  (U+000A to U+000D, U+001C to U+001E, U+0085, U+2028 and U+2029). `_regex_literal` checks for a line break
  before the trailing backslash, so a pattern with both reports the line break. Google doesn't document which
  characters SecOps treats as the end of a line. The same check (`_check_value_text` in `quoting.py`) rejects a lone
  surrogate (U+D800 to U+DFFF), which can't be encoded as UTF-8
  ([#90](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/90)).
  Keywords (values without a field) are rejected (the backend raises `SigmaFeatureNotSupportedByBackendError`),
  whatever their value type, except a query expression (see "Handling rule input safely").
  Google doesn't document how to write `/` inside a regex; the backend writes `\/`, which a test on a SecOps tenant
  confirmed is read as a plain `/` ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)).
- **Field names:** the backend writes field names into the query without quoting or escaping, because Google's UDM
  search and YARA-L documentation describe no way to quote one. The one part that is quoted is the key of a map field,
  such as `additional.fields["key"]` (#111), and it must already be written as `quoted_string` writes it
  (`split_map_key` in `field_types.py`), or the name is refused. Two checks keep a field name from adding query
  structure:
  - **Pipeline:** `EnsureValidUDMFieldsTransformation` (`transformations.py`) checks every field name, those `|fieldref`
    values refer to included, with `is_valid_udm_field` (`validators.py`), which requires each dot-separated part to
    name a field at its level of `udm_field_schema.json`. A field whose type has no fields of its own (a string, number,
    enum or timestamp) ends the name. A key is accepted only after a map field. A failure raises `InvalidUDMFieldError`,
    a pySigma error, so sigma-cli reports it in one line and `-s` skips the rule. This check runs only when
    `secops_udm_pipeline()` is applied.
  - **Backend:** `SecOpsBackend._check_field_name` (`sigma/backends/secops/secops.py`) raises
    `SigmaFeatureNotSupportedByBackendError` unless `is_field_name` accepts the name: dot-separated parts of ASCII
    letters, digits and underscores, each starting with a letter or underscore, with at most one quoted key at the end,
    optionally after one `$name.` event variable (the yara_l pipeline adds `$event1.`). It checks the text and not the
    schema, so without `secops_udm_pipeline()` a key is accepted after any field name. It runs whatever pipeline is
    used, from six places:
    - the `escape_and_quote_field` override, which the value writers (the backend's and pySigma 2.4.1's) call for
      every condition type except CIDR (field references included);
    - `_field_comparison`, for the field a `|fieldref` value refers to, before asking the schema about it;
    - `_field_written`, before any value writer runs, because pySigma's `convert_condition_field_eq_val_cidr` writes
      the field name without calling `escape_and_quote_field`;
    - `convert_condition_as_in_expression` and `convert_condition_as_in_not_expression`, which check the name before
      building a list of values, so a bad name is rejected before any value is written. They pass the location the
      condition carries; the `escape_and_quote_field` override has none, and for an error with no location pySigma
      fills in the rule's file when it handles the error.
    - `_list_written`, which checks a grouped alias's name in YARA-L before writing a list for each of its members,
      so a bad name is reported as the rule wrote it, not as one of the member names built from it.
  - **Correlation rules:** the group-by, alias and condition fields aren't detection fields, so neither check above
    sees them. `_checked_udm_field` (`correlation.py`) accepts only a name in `udm_field_schema.json`, and
    `event_field` checks it again when it is written.
  - **Outside the query:** the names in `rule.fields` aren't checked by either of those (the pipeline checks only
    detection fields). They reach the `meta:` `fields` line through `quoted_string`, and the YARA-L `outcome:`
    section only for a field in `udm_field_schema.json` (outcome field kinds: written for string, number and enum
    fields; left out for bool, message, grouped, other and unmapped fields), checked again by
    `event_field` (see "Escaping").
- **Event types:** a rule's own top-level `event_types` value, and every event type the pipeline takes from its own
  tables, must be a name from the UDM `metadata.event_type` enum (`SetRuleEventSourceTransformation`), and
  `PrependMetadataPostprocessingTransformation` checks each name against `[A-Z0-9_]+` again before writing it.
- **Log types:** a rule's `product` and `service` only choose a row of `PRODUCT_SOURCES`, and never reach the query. The
  names in the row get the same `[A-Z0-9_]+` check, and the kind of log in a Zeek row is checked against
  `[A-Za-z0-9_]+` (`METADATA_NAMES`).
- **Names of events:** a rule's `category` only chooses a row of an EDR product's table (`edr.py`), and never reaches
  the query. The names in the row are checked against `[A-Za-z0-9_]+` (`METADATA_NAMES`). The choice is kept in plain
  attributes of the rule, which a rule file can't set.
- **Reading the metadata conditions again:** the YARA-L step gets the conditions and the query as one text, with a blank
  line after each condition. It compares the text in front of the query with the conditions `metadata_conditions` writes
  for the rule, so text of a rule can't pass as a condition, and a value can't hold a blank line (`LINE_BREAK_CHARS`).
- **YARA-L rule names and `meta:` values** (`YaraLPostprocessingTransformation` in `postprocessing.py`):
  - `_meta_line` is the only code that writes a `meta:` value. It writes only a `str` (a value of any other type
    raises `SigmaTransformationError` naming the key, because `str()` of it would write a Python representation),
    through `quoted_string`, so `\` and `"` are escaped and a line break or a lone surrogate raises
    `SigmaFeatureNotSupportedByBackendError` naming the meta key. List fields (references, tags, fields, false
    positives, scope) are joined with `", "` first.
    `None` counts as empty and leaves the line out; any other value that isn't a list or tuple (a set included, since
    its order depends on string hashing) raises `SigmaTransformationError`, and so does a `fields` or `scope` item
    that isn't a `str`. pySigma's field mapping rebuilds `rule.fields` by iterating it before any postprocessing step
    runs (a string would become one name per character), so `SecOpsBackend.convert_rule` checks `fields` first, in
    both formats, through `YaraLPostprocessingTransformation.check_fields_before_pipeline`; the error is collected
    when `collect_errors` is on. No other list key is rewritten before postprocessing. The text keys (`name`,
    `taxonomy`,
    `license`, `description`, `author`) accept only a `str`, `id` a `UUID` or a `str`, `status` a `SigmaStatus` or a
    `str`, `level` a `SigmaLevel` or a `str`, `date` and `modified` a date or a `str`, and `related` only a
    `SigmaRelated` of `SigmaRelatedItem`s with a `UUID` id and a `SigmaRelatedType` type. List items: `fields` and
    `scope` take a `str`; `references` and `falsepositives` take a `str`, `int` or `float`, never a `bool`; `tags`
    take a `str` or a `SigmaRuleTag` whose `namespace` and `name` are both `str`. A value of another type, such as
    the raw value pySigma keeps under `collect_errors=True`, raises `SigmaTransformationError` naming the field. The
    type of a text, date, id, status or level key is checked before whether the value is empty, so a falsy value of
    the wrong type (`0`, `False`, `[]`, `{}`) raises instead of leaving the line out; an empty list is valid for a
    list key and leaves its line out (#141). The keys are fixed names.
  - `_rule_name` builds the rule name from the title: lower-cased, each run of characters other than ASCII letters,
    digits and `_` replaced by one `_`, and `_` removed from both ends. It adds `sigma_` in front when the result is
    empty, starts with a digit or has no `_` (a one-word name could be a YARA-L keyword). The name always matches
    `[a-z_][a-z0-9_]*`. A title that isn't a string raises `SigmaTransformationError`. Different titles can give the
    same name (`a/b`, `a b` and `A-B` all give `a_b`); nothing makes names unique.
  - Confirmed on a SecOps tenant ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)):
    `//` inside a quoted string isn't read as a comment, and rule names made of `[a-z0-9_]` are accepted.
  - Also confirmed (#55): `\"` and `\\` work inside `meta:` strings (Google documents them for quoted strings in
    search and expressions, but the meta section page doesn't mention escapes) and are read back as `"` and `\`; tab,
    NUL and ESC characters are accepted there; a rule name of 100 characters is accepted, and so is one that matches a
    function name that contains `_` (such as `array_distinct`). A second rule with the same name fails to save in
    SecOps, and the backend doesn't make names unique, so converting two rules whose titles give one name produces
    rules that can't all be saved.

### Earlier advisories

- No security advisories have been published.
- **Known public issues:** these are already public. The intake stage treats an outside report that only
  restates one of them, while it is still unfixed on `main`, as a duplicate. A new way to trigger one, or one that
  comes back after a fix, is a new report. (Agents that find something that restates, adds to or reopens one of
  these follow step 1 of "Handle bugs found along the way".)
  - every issue in this repository labelled
    [`security`](https://github.com/seanthegeek/pySigma-backend-google-secops/issues?q=label%3Asecurity) that is
    still open or was closed without a fix (a bug that came back after a fix is a new report, as above).

### Validation setup

- **Proof-of-concept directory:** `~/security-pocs/pySigma-backend-secops/`, outside the repository.
- **Confirming the working tree is under test:** inside the proof of concept, print the module's location, and
  run it with `PYTHONPATH` set to the checkout:

  ```python
  import sigma.backends.secops

  print(sigma.backends.secops.__file__)  # must be inside the checkout, not site-packages
  ```

- **Advisory fork naming:** GitHub names temporary private forks `pySigma-backend-google-secops-ghsa-xxxx-xxxx-xxxx`.
