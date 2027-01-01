"""Remember which query texts the backend proved have no OR outside parentheses (#102).

The YARA-L events: section and the default format's prefix of metadata conditions put the rule's query in parentheses,
so that an OR in it can't group with a metadata condition (on the log type, the kind of log, the name of the event or
the event type). They leave the parentheses out only for a query whose exact text the backend recorded here, after it
wrote that text from the condition tree and knew it had no OR outside parentheses (SecOpsBackend.finish_query).

The record is a plain Python attribute of the rule object, never a custom attribute: pySigma puts every unknown
top-level key of a rule file into custom_attributes, so a rule could set a custom attribute of this name itself. It
holds a frozenset of exact texts, one for each of the rule's conditions that qualified, and the check is exact string
equality. So any text the backend didn't write in that form keeps its parentheses: a query that a conversion callback
or an operator's postprocessing step changed, a query of one of a rule's several conditions that doesn't qualify itself,
and every query when the postprocessing steps run without this backend.

This module imports nothing from the backend, so the pipeline modules can use it without a circular import.
"""

from collections.abc import Iterator
from contextlib import contextmanager

from sigma.rule import SigmaRule

# Name of the plain Python attribute of a SigmaRule that holds the recorded texts.
RECORDED_QUERIES_ATTRIBUTE = "_secops_queries_without_bare_or"


def clear_recorded_queries(rule: SigmaRule) -> None:
    """Forget every text recorded for the rule, at the start of a conversion."""
    setattr(rule, RECORDED_QUERIES_ATTRIBUTE, frozenset())


def record_query_without_bare_or(rule: SigmaRule, query: str) -> None:
    """Record that the backend wrote query, exactly as given, and that it has no OR outside parentheses."""
    recorded = getattr(rule, RECORDED_QUERIES_ATTRIBUTE, None)
    setattr(rule, RECORDED_QUERIES_ATTRIBUTE, (recorded if isinstance(recorded, frozenset) else frozenset()) | {query})


def has_no_bare_or(rule: SigmaRule, query: str) -> bool:
    """Whether the backend recorded exactly this text for the rule, so it needs no parentheses around it."""
    recorded = getattr(rule, RECORDED_QUERIES_ATTRIBUTE, None)
    return isinstance(recorded, frozenset) and query in recorded


@contextmanager
def separate_record(rule: SigmaRule) -> Iterator[None]:
    """Put the rule's own record back at the end, whatever is recorded for it meanwhile.

    The backend writes a rule's queries again when a correlation rule refers to it (#97). What it records meanwhile
    mustn't stay with the rule, which keeps the record of its own conversion.
    """
    recorded = getattr(rule, RECORDED_QUERIES_ATTRIBUTE, frozenset())
    try:
        yield
    finally:
        setattr(rule, RECORDED_QUERIES_ATTRIBUTE, recorded)
