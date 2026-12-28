"""Hand a data table exclusion from the backend to the step that writes the YARA-L rule (#195).

SecOps tests a lookup in a data table on one value of a field at a time, so on a field that can hold several values
"not in the table" also matches an event when only some of its values are in it. In a YARA-L rule such an exclusion is
written as a join that covers the whole rule, in lines outside the query (yara_l_sections.py). So
SecOpsBackend._negated_lookup leaves the condition out of the query and records a TableExclusion on the ConversionState
of that conversion. SecOpsBackend.finalize_query puts it on the rule object only while the postprocessing steps run,
because they are given the rule and not the state, and afterwards checks that the finished rule has it.

On the rule it is a plain Python attribute, never a custom attribute: pySigma puts every unknown top-level key of a rule
file into custom_attributes, so a rule could set a custom attribute of this name itself.

This module imports nothing from the backend, so the pipeline modules can use it without a circular import.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Literal

from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

# Name of the plain Python attribute of a rule that holds the exclusion while its postprocessing steps run.
EXCLUSION_ATTRIBUTE = "_secops_table_exclusion"


@dataclass(frozen=True)
class TableExclusion:
    """An event is left out when any value of field is in a column of a data table.

    field is a UDM field's name without the event variable. kind says what the column holds: text, regular expressions
    or network ranges. nocase ignores letter case, and is for text only.
    """

    field: str
    kind: Literal["text", "regex", "cidr"]
    table: str
    column: str
    nocase: bool = False


@contextmanager
def handed_over(rule: SigmaRule | SigmaCorrelationRule, exclusion: TableExclusion | None) -> Iterator[None]:
    """Put exclusion, or None for a rule without one, on the rule for the time of a with block.

    What was there before is put back at the end, so a conversion of the same rule that a postprocessing step starts
    doesn't change this one.
    """
    previous = exclusion_of(rule)
    setattr(rule, EXCLUSION_ATTRIBUTE, exclusion)
    try:
        yield
    finally:
        setattr(rule, EXCLUSION_ATTRIBUTE, previous)


def exclusion_of(rule: SigmaRule | SigmaCorrelationRule) -> TableExclusion | None:
    """The exclusion the YARA-L rule being written must have, or None."""
    return getattr(rule, EXCLUSION_ATTRIBUTE, None)
