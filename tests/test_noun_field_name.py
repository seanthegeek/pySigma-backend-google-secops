"""The schema's internal "noun" entry is not a UDM field name (#146).

``noun`` holds the fields shared by the noun types (principal, target, src and the others). SecOps has no field
``noun.hostname``, so a rule that names one is rejected in both output formats.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError

RULE = """
title: t
status: test
logsource:
    product: nosuchproduct
detection:
    sel:
{sel}
    condition: sel
"""

ERROR = "Field 'noun.hostname' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


def _convert(sel: str, output_format: str) -> str:
    queries = SecOpsBackend(secops_udm_pipeline()).convert(
        SigmaCollection.from_yaml(RULE.format(sel=sel)), output_format
    )
    assert len(queries) == 1
    return queries[0]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    "sel",
    ["        noun.hostname: x", "        noun.hostname:\n            - x\n            - y"],
    ids=["value", "value list"],
)
def test_noun_field_is_rejected(sel: str, output_format: str):
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(sel, output_format)
    assert str(error.value) == ERROR


def test_a_noun_name_is_still_written():
    assert _convert("        principal.hostname: x", "default") == 'principal.hostname = "x" nocase'
