"""In YARA-L, a value on the alias hash goes only to the members for its algorithm (#110, #145).

The pipeline's hash step records MD5, SHA1 or SHA256 from a value's prefix. Without a prefix, a value of only hex
digits with no wildcards is told by its length: 32 for MD5, 40 for SHA1, 64 for SHA256. Any other value goes to all
13 members. The default format keeps the bare alias for all of them.
"""

from dataclasses import dataclass

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations.base import StringValueTransformation
from sigma.rule import SigmaRule
from sigma.types import SigmaString
from tests.query_oracle import Event, disagreements
from tests.repeated_fields import every_value

RULE = """
title: Routing
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        {sel}
    condition: {condition}
"""

HASH_MEMBERS: list[str] = SecOpsBackend.udm_schema["GroupedFields"]["hash"]
MD5 = "0123456789abcdef0123456789ABCDEF"
SHA1 = "0123456789abcdef0123456789abcdef01234567"
SHA256 = "0123456789abcdef" * 4
IMPORT_HASH = "$event1.target.process.file.file_metadata.pe.import_hash"


def _members(algorithm: str | None) -> list[str]:
    return [
        f"$event1.{member}" for member in HASH_MEMBERS if algorithm is None or member.rsplit(".", 1)[-1] == algorithm
    ]


def _any(algorithm: str | None, text: str) -> str:
    return "(" + " OR ".join(f"{member} {text}" for member in _members(algorithm)) + ")"


def _none(algorithm: str | None, text: str) -> str:
    return every_value(" AND ".join(f"{member} {text}" for member in _members(algorithm)))


def _rule_text(line: str) -> str:
    return (
        'rule sigma_routing {\n  meta:\n    rule_name = "Routing"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        f"    {line}\n\n  condition:\n    $event1\n}}"
    )


def _yara_l(sel: str, condition: str = "sel", pipeline: ProcessingPipeline | None = None) -> str:
    backend = SecOpsBackend(secops_udm_pipeline() + pipeline if pipeline else secops_udm_pipeline())
    queries = backend.convert(SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition)), "yara_l")
    assert len(queries) == 1
    return queries[0]


def test_the_members_by_algorithm():
    assert [len(_members(algorithm)) for algorithm in ("md5", "sha1", "sha256", None)] == [4, 4, 5, 13]


@pytest.mark.parametrize(
    ("sel", "algorithm", "text"),
    [
        ("Hashes: 'MD5=aa'", "md5", '"aa" nocase'),
        ("Hashes: 'sha1=aa'", "sha1", '"aa" nocase'),
        ("Hashes: 'SHA256=aa'", "sha256", '"aa" nocase'),
        ("Hashes|contains: 'MD5=aa'", "md5", "/aa/ nocase"),
        ("Hashes: 'MD5|aa'", "md5", '"aa" nocase'),
        (f"Hashes: '{MD5}'", "md5", f'"{MD5}" nocase'),
        (f"md5: '{MD5}'", "md5", f'"{MD5}" nocase'),
        (f"sha1: '{SHA1}'", "sha1", f'"{SHA1}" nocase'),
        (f"sha256: '{SHA256}'", "sha256", f'"{SHA256}" nocase'),
        # Not told apart: another length, a character that isn't a hex digit, wildcards, a regular expression.
        (f"Hashes: '{MD5}0'", None, f'"{MD5}0" nocase'),
        (f"Hashes: '{MD5[:-1]}g'", None, f'"{MD5[:-1]}g" nocase'),
        (f"Hashes|contains: '{MD5}'", None, f"/{MD5}/ nocase"),
        (f"Hashes|re: '{MD5}'", None, f"/{MD5}/"),
        ("Hashes: 'FOO|aa'", None, '"aa" nocase'),
        # A wildcard inside the text before "|" means it doesn't name an algorithm; the text is still removed.
        ("Hashes: 'M*D5|aa'", None, '"aa" nocase'),
    ],
)
def test_a_value_goes_to_the_members_for_its_algorithm(sel: str, algorithm: str | None, text: str):
    assert _yara_l(sel) == _rule_text(_any(algorithm, f"= {text}"))
    assert _yara_l(sel, "not sel") == _rule_text(_none(algorithm, f"!= {text}"))


def test_the_default_format_keeps_the_alias():
    collection = SigmaCollection.from_yaml(RULE.format(sel="Hashes: 'MD5=aa'", condition="sel"))
    assert SecOpsBackend(secops_udm_pipeline()).convert(collection) == [
        'metadata.event_type = "PROCESS_LAUNCH" AND hash = "aa" nocase'
    ]


def test_a_list_gives_each_member_its_own_values_and_the_unrouted_ones():
    def values(member: str) -> str:
        algorithm = member.rsplit(".", 1)[-1]
        return {"md5": "aa|cc", "sha1": "bb|cc", "sha256": "cc"}[algorithm]

    positive = "(" + " OR ".join(f"$event1.{m} = /{values(m)}/ nocase" for m in HASH_MEMBERS) + ")"
    negated = " AND ".join(
        "(" + " AND ".join(f"$event1.{m} != /{v}/ nocase" for v in values(m).split("|")) + ")" for m in HASH_MEMBERS
    )
    sel = "Hashes|contains: ['MD5=aa', 'SHA1=bb', 'cc']"
    assert _yara_l(sel) == _rule_text(positive)
    assert _yara_l(sel, "not sel") == _rule_text(every_value(negated))


def test_a_list_of_one_algorithm_leaves_the_other_members_out():
    sel = "Hashes: ['MD5=aa', 'md5=bb']"
    assert _yara_l(sel) == _rule_text(_any("md5", "= /^aa$|^bb$/ nocase"))


QUOTED_AA = '"aa" nocase'


@pytest.mark.parametrize(
    ("condition", "line"),
    [
        ("sel", f'({_any("md5", "= " + QUOTED_AA)} OR {IMPORT_HASH} = "bb" nocase)'),
        ("not sel", f'{_none("md5", "!= " + QUOTED_AA)} AND {IMPORT_HASH} != "bb" nocase'),
    ],
)
def test_an_import_hash_goes_to_its_own_field(condition: str, line: str):
    assert _yara_l("Hashes: ['MD5=aa', 'IMPHASH=bb']", condition) == _rule_text(line)


@dataclass
class _RebuildStrings(StringValueTransformation):
    """Builds a new string object for each value, as a later pipeline step might, so the recorded algorithm is lost."""

    def apply_string_value(self, field: str | None, val: SigmaString) -> SigmaString:
        rebuilt = SigmaString()
        rebuilt.s = list(val.s)
        return rebuilt


REBUILD = ProcessingPipeline(items=[ProcessingItem(_RebuildStrings())], priority=30)


@pytest.mark.parametrize(
    ("sel", "algorithm", "text"),
    [
        # The recorded algorithm is lost, so the value goes to every member: wider, still correct.
        ("Hashes: 'MD5=aa'", None, '"aa" nocase'),
        # A value told by its length is still told by its length.
        (f"Hashes: 'MD5={MD5}'", "md5", f'"{MD5}" nocase'),
    ],
)
def test_a_rebuilt_value_falls_back_to_its_length_or_every_member(sel: str, algorithm: str | None, text: str):
    assert _yara_l(sel, pipeline=REBUILD) == _rule_text(_any(algorithm, f"= {text}"))


def _events_line(rule_text: str) -> str:
    """The query line of a rule's events: section, after the event-type line."""
    return rule_text.split("\n  events:\n    ")[1].split("\n\n  condition:")[0].split("\n    ", 1)[1]


@pytest.mark.parametrize("condition", ["sel", "not sel"])
def test_a_list_with_an_empty_string_is_written_value_by_value(condition: str):
    # The empty string means no member is set, so it goes to all 13 members as an AND, while the SHA1 digest goes to
    # the four sha1 members. Written as one list per member, the md5 and sha256 members would get only the empty
    # value, which can't be written as a regular expression.
    sel = f"hash: ['{SHA1}', '']"
    sha1 = f'"{SHA1}" nocase'
    if condition == "sel":
        every_empty = "(" + _none(None, '= "" nocase') + ")"
        line = f"({_any('sha1', '= ' + sha1)} OR {every_empty})"
    else:
        some_set = "(" + " OR ".join(f'{member} != "" nocase' for member in _members(None)) + ")"
        line = f"{_none('sha1', '!= ' + sha1)} AND {some_set}"
    collection = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
    rule_text = SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l")[0]
    assert rule_text == _rule_text(line)
    rule = collection.rules[0]
    assert isinstance(rule, SigmaRule)
    members = tuple(HASH_MEMBERS)
    empty: Event = dict.fromkeys(members, "")
    events: list[Event] = [
        empty,
        {**empty, "target.process.file.sha1": SHA1},
        {**empty, "target.process.file.md5": MD5},
        {**empty, "target.process.file.md5": MD5, "about.file.sha1": SHA1},
    ]
    tree = rule.detection.parsed_condition[0].parsed
    assert list(disagreements(tree, _events_line(rule_text), events, {"hash": members})) == []


IMPORT_BB = (f"{IMPORT_HASH} = /bb/ nocase", f"{IMPORT_HASH} != /bb/ nocase")


def _lists(patterns: dict[str, list[str]]) -> tuple[str, str]:
    """The positive and negated text of one list per member, from the patterns each algorithm's members hold."""

    def values(member: str) -> list[str]:
        return patterns[member.rsplit(".", 1)[-1]]

    positive = " OR ".join(f"$event1.{m} = /{'|'.join(values(m))}/ nocase" for m in HASH_MEMBERS)
    negated = " AND ".join(
        "(" + " AND ".join(f"$event1.{m} != /{v}/ nocase" for v in values(m)) + ")" for m in HASH_MEMBERS
    )
    return positive, every_value(negated)


_STAR_ABC = _lists({"md5": ["^", "^abc$"], "sha1": ["^"], "sha256": ["^"]})
_CONTAINS_ABC = _lists({"md5": ["^", "abc"], "sha1": ["^"], "sha256": ["^"]})
_AA_STAR = _lists({"md5": ["aa", "^"], "sha1": ["^"], "sha256": ["^"]})


@pytest.mark.parametrize(
    ("sel", "positive", "negated"),
    [
        ("hash: ['*', 'MD5=abc']", f"({_STAR_ABC[0]})", _STAR_ABC[1]),
        ("hash|contains: ['', 'MD5=abc']", f"({_CONTAINS_ABC[0]})", _CONTAINS_ABC[1]),
        (
            "Hashes|contains: ['MD5=aa', 'IMPHASH=bb', '']",
            f"(({_AA_STAR[0]}) OR {IMPORT_BB[0]})",
            f"{_AA_STAR[1]} AND {IMPORT_BB[1]}",
        ),
    ],
)
def test_a_value_made_only_of_wildcards_gives_every_member_a_pattern(sel: str, positive: str, negated: str):
    # '*' and |contains: '' are "^" in a list. Routing sends 'MD5=abc' to the MD5 members only, so the other members
    # hold just "^": never an empty regular expression. The lists match the same events as the rule.
    members = (*HASH_MEMBERS, IMPORT_HASH.removeprefix("$event1."))
    empty: Event = dict.fromkeys(members, "")
    events: list[Event] = [
        empty,
        {**empty, "target.file.md5": "xabcx"},
        {**empty, "target.file.sha1": "aa"},
        {**empty, IMPORT_HASH.removeprefix("$event1."): "bb"},
    ]
    for condition, line in (("sel", positive), ("not sel", negated)):
        collection = SigmaCollection.from_yaml(RULE.format(sel=sel, condition=condition))
        rule_text = SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l")[0]
        assert rule_text == _rule_text(line)
        rule = collection.rules[0]
        assert isinstance(rule, SigmaRule)
        tree = rule.detection.parsed_condition[0].parsed
        assert list(disagreements(tree, _events_line(rule_text), events, {"hash": tuple(HASH_MEMBERS)})) == []
