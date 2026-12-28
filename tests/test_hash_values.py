"""Algorithm prefixes on hash values, and where an import hash goes (#110, #15, #87, #95).

Sigma rules write Sysmon's Hashes values as ``ALGO=value`` and sometimes ``ALGO|value``. UDM keeps each digest alone,
so the pipeline's hash step removes the prefix, keeping the value's wildcards, and records MD5, SHA1, SHA256 or
IMPHASH on the value. An IMPHASH value goes to ``target.process.file.file_metadata.pe.import_hash``, the field
Google's WINDOWS_SYSMON parser writes it to. Any other ``ALGO=`` prefix is rejected. Values that aren't strings are
left for the backend.
"""

from pathlib import Path
from typing import Any

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.hashes import hash_algorithm, with_hash_algorithm
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import ValueListPlaceholderTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString
from tests.repeated_fields import any_value, every_value, search_text

RULE = """
title: Hash values
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        {detection}
    condition: {condition}
"""

PREFIX = 'metadata.event_type = "PROCESS_LAUNCH" AND '
IMPORT_HASH = "target.process.file.file_metadata.pe.import_hash"


def _convert(detection: str, condition: str = "sel", output_format: str = "default") -> str:
    rule = RULE.format(detection=detection, condition=condition)
    queries = SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), output_format)
    assert len(queries) == 1
    return queries[0]


HASH_MEMBERS: list[str] = SecOpsBackend.udm_schema["GroupedFields"]["hash"]


def _members(algorithm: str | None, text: str) -> list[str]:
    """One comparison for each member of hash that holds algorithm's digests, or for every member for None."""
    return [
        f"$event1.{member} {text}"
        for member in HASH_MEMBERS
        if algorithm is None or member.rsplit(".", 1)[-1] == algorithm
    ]


def _any(algorithm: str | None, text: str) -> str:
    return any_value("(" + " OR ".join(_members(algorithm, text)) + ")")


def _none(algorithm: str | None, text: str) -> str:
    return every_value(" AND ".join(_members(algorithm, text)))


def _none_in_search(algorithm: str | None, text: str) -> str:
    """The same in a UDM search, which has the short name hash only where no exclusion is about it (#199)."""
    return search_text(_none(algorithm, text))


@pytest.mark.parametrize(
    ("detection", "query"),
    [
        ("Hashes: 'MD5=0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: 'sha1=0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: 'Sha256=0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: 'IMPHASH=0123abcd'", f'{IMPORT_HASH} = "0123abcd" nocase'),
        ("Hashes|contains: 'MD5=0123abcd'", "hash = /0123abcd/ nocase"),
        ("Hashes|contains: 'IMPHASH=0123abcd'", f"{IMPORT_HASH} = /0123abcd/ nocase"),
        ("Hashes|startswith: 'SHA1=0123'", "hash = /^0123/ nocase"),
        ("Hashes|endswith: 'SHA256=abcd'", "hash = /abcd$/ nocase"),
        ("Hashes|contains: 'MD5=ab\\*c'", "hash = /ab\\*c/ nocase"),
        ("Hashes|cased: 'MD5=AbCd'", 'hash = "AbCd"'),
        ("md5: '0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: ['MD5=aa', 'SHA1=bb']", "hash = /^aa$|^bb$/ nocase"),
        ("Hashes: ['MD5=aa', 'IMPHASH=bb']", f'(hash = "aa" nocase OR {IMPORT_HASH} = "bb" nocase)'),
        (
            "Hashes|contains: ['MD5=aa', 'SHA1=cc', 'IMPHASH=bb']",
            f"(hash = /aa|cc/ nocase OR {IMPORT_HASH} = /bb/ nocase)",
        ),
        (
            "Hashes|contains|all: ['MD5=aa', 'IMPHASH=bb']",
            f"hash = /aa/ nocase AND {IMPORT_HASH} = /bb/ nocase",
        ),
        (
            "Hashes|neq: ['MD5=aa', 'IMPHASH=bb']",
            f"""{_none_in_search("md5", '!= "aa" nocase')} AND {IMPORT_HASH} != "bb" nocase""",
        ),
        # A value without a prefix stays with the other hashes when the import hashes are split off.
        ("Hashes: ['IMPHASH=aa', 'bb']", f'(hash = "bb" nocase OR {IMPORT_HASH} = "aa" nocase)'),
        (
            "Hashes|neq: ['IMPHASH=aa', 'bb']",
            f"""{_none_in_search(None, '!= "bb" nocase')} AND {IMPORT_HASH} != "aa" nocase""",
        ),
    ],
)
def test_algorithm_prefix_is_removed_and_imphash_goes_to_its_field(detection: str, query: str):
    assert _convert(detection) == PREFIX + query


@pytest.mark.parametrize(
    ("condition", "query"),
    [
        ("not sel", f"""{_none_in_search("md5", '!= "aa" nocase')} AND {IMPORT_HASH} != "bb" nocase"""),
        (
            "sel and not other",
            f'(hash = "aa" nocase OR {IMPORT_HASH} = "bb" nocase) AND ' + _none_in_search("sha1", '!= "cc" nocase'),
        ),
    ],
)
def test_a_split_imphash_condition_is_negated_by_de_morgan(condition: str, query: str):
    detection = "Hashes: ['MD5=aa', 'IMPHASH=bb']\n    other:\n        Hashes: 'SHA1=cc'"
    assert _convert(detection, condition) == PREFIX + query


@pytest.mark.parametrize(
    ("detection", "query"),
    [
        # #15: the wildcards that |contains adds are kept around the value after the prefix.
        ("Hashes|contains: 'SHA256|abc'", "hash = /abc/ nocase"),
        ("Hashes: 'MD5|abc'", 'hash = "abc" nocase'),
        ("Hashes: 'FOO|abc'", 'hash = "abc" nocase'),
        # Everything up to the last "|" is removed.
        ("Hashes: 'MD5|x|abc'", 'hash = "abc" nocase'),
        # An ALGO= prefix is an ASCII letter or digit, then ASCII letters, digits, "-" and "_": full-width letters, a
        # "-" or "_" in front and a space don't make one, so the value is kept as it is.
        ("Hashes: '\uff2d\uff24\uff15=abc'", 'hash = "\uff2d\uff24\uff15=abc" nocase'),
        ("Hashes: '-=abc'", 'hash = "-=abc" nocase'),
        ("Hashes: '_=abc'", 'hash = "_=abc" nocase'),
        ("Hashes: '-MD5=abc'", 'hash = "-MD5=abc" nocase'),
        ("Hashes: 'SHA 256=abc'", 'hash = "SHA 256=abc" nocase'),
        ("Hashes: 'SHA.256=abc'", 'hash = "SHA.256=abc" nocase'),
        ("Hashes: 'SHA\uff12=abc'", 'hash = "SHA\uff12=abc" nocase'),
        # #87: a regular expression is left as it is, and written as one.
        ("Hashes|re: 'MD5=[a-f0-9]{32}|x'", "hash = /MD5=[a-f0-9]{32}|x/"),
        # #95: a number, null and exists reach the backend unchanged.
        ("Hashes: 12345678", 'hash = "12345678" nocase'),
        ("Hashes: null", "(" + _none_in_search(None, '= ""') + ")"),
        ("Hashes|exists: true", 'hash != ""'),
        # An expansion isn't a string: each of its values keeps the prefix.
        (
            "Hashes|windash: 'MD5=-abc'",
            '(hash = "MD5=-abc" nocase OR hash = "MD5=/abc" nocase OR hash = "MD5=\u2013abc" nocase OR '
            'hash = "MD5=\u2014abc" nocase OR hash = "MD5=\u2015abc" nocase)',
        ),
    ],
)
def test_other_values_keep_their_meaning(detection: str, query: str):
    assert _convert(detection) == PREFIX + query


@pytest.mark.parametrize(
    ("value", "algorithm"),
    [
        ("'MD5=aa'", "md5"),
        ("'sha1=aa'", "sha1"),
        ("'SHA256=aa'", "sha256"),
        ("'Imphash=aa'", "imphash"),
        ("'MD5|aa'", "md5"),
        ("'sha256|aa'", "sha256"),
        ("'IMPHASH|aa'", "imphash"),
        ("'FOO|aa'", None),
        ("'MD5|x|aa'", None),
        ("'M*D5|aa'", None),
        ("'aa'", None),
    ],
)
def test_the_algorithm_is_recorded_on_the_value(value: str, algorithm: str | None):
    rule = SigmaRule.from_yaml(RULE.format(detection=f"Hashes: {value}", condition="sel"))
    secops_udm_pipeline().apply(rule)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    assert [str(v) for v in item.value] == ["aa"]
    assert hash_algorithm(item.value[0]) == algorithm


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("value", "message"),
    [
        (
            "'SHA512=aa'",
            "The hash value 'SHA512=aa' names the algorithm 'SHA512', but the grouped field hash covers only MD5, SHA1 "
            "and SHA256 fields. To search for SHA-512, write the UDM field that the log source's parser fills, such as "
            "principal.process.file.sha512",
        ),
        (
            "'foo=aa'",
            "The hash value 'foo=aa' names the algorithm 'foo', which the SecOps backend can't search for: UDM "
            "keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in "
            "target.process.file.file_metadata.pe.import_hash",
        ),
        (
            "'MD5='",
            "The hash value 'MD5=' has nothing after its algorithm prefix, so it can't be searched for",
        ),
    ],
)
def test_an_unknown_or_empty_prefix_is_rejected(value: str, message: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(f"Hashes: {value}", output_format=output_format)
    assert str(error.value) == message


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_an_unknown_prefix_is_collected_with_collect_errors(output_format: str):
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    rule = RULE.format(detection="Hashes|contains: 'FOO=aa'", condition="sel")
    assert backend.convert(SigmaCollection.from_yaml(rule), output_format) == []
    assert [(type(error), str(error)) for _, error in backend.errors] == [
        (
            SigmaFeatureNotSupportedByBackendError,
            "The hash value '*FOO=aa*' names the algorithm 'FOO', which the SecOps backend can't search for: "
            "UDM keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in "
            "target.process.file.file_metadata.pe.import_hash",
        )
    ]


@pytest.mark.parametrize("field", ["imphash", "Imphash"])
@pytest.mark.parametrize(
    ("output_format", "query"),
    [
        ("default", f'{PREFIX}{IMPORT_HASH} = "0123abcd" nocase'),
        (
            "yara_l",
            'rule hash_values {\n  meta:\n    rule_name = "Hash values"\n    status = "test"\n\n  events:\n'
            '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
            f'    $event1.{IMPORT_HASH} = "0123abcd" nocase\n\n  condition:\n    $event1\n}}',
        ),
    ],
)
def test_the_imphash_fields_map_to_the_import_hash_field(field: str, output_format: str, query: str):
    assert _convert(f"{field}: '0123abcd'", output_format=output_format) == query


H_VALUES = ProcessingPipeline(
    items=[ProcessingItem(ValueListPlaceholderTransformation())], vars={"h": ["aa", "bb"]}, priority=30
)


@pytest.mark.parametrize(
    ("output_format", "query"),
    [
        ("default", f"{PREFIX}hash = /^aa$|^bb$/ nocase"),
        (
            "yara_l",
            'rule hash_values {\n  meta:\n    rule_name = "Hash values"\n    status = "test"\n\n  events:\n'
            '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n    ('
            + any_value(" OR ".join(f"$event1.{member} = /^aa$|^bb$/ nocase" for member in HASH_MEMBERS))
            + ")\n\n  condition:\n    $event1\n}",
        ),
    ],
)
def test_a_placeholder_after_the_prefix_is_something_to_search_for(output_format: str, query: str):
    # The placeholder is filled in after the hash step, which builds new values; they lose the recorded algorithm, so
    # in YARA-L they go to every member of hash.
    rule = RULE.format(detection="Hashes|expand: 'MD5=%h%'", condition="sel")
    backend = SecOpsBackend(secops_udm_pipeline() + H_VALUES)
    assert backend.convert(SigmaCollection.from_yaml(rule), output_format) == [query]


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (
            "FOO=" + "a" * 100,
            f"The hash value {'FOO=' + 'a' * 60!r}... names the algorithm 'FOO', which the SecOps backend "
            "can't search for: UDM keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash "
            "(IMPHASH) in target.process.file.file_metadata.pe.import_hash",
        ),
        (
            "X" * 100 + "=aa",
            f"The hash value {'X' * 64!r}... names the algorithm {'X' * 64!r}..., which the SecOps backend "
            "can't search for: UDM keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash "
            "(IMPHASH) in target.process.file.file_metadata.pe.import_hash",
        ),
        (
            "SHA1=" + "*" * 70,
            f"The hash value {'SHA1=' + '*' * 59!r}... has nothing after its algorithm prefix, so it can't be "
            "searched for",
        ),
    ],
)
def test_an_error_repeats_at_most_64_characters_of_the_value(value: str, message: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(f"Hashes: '{value}'")
    assert str(error.value) == message


@pytest.mark.parametrize("value", ["'SHA512=aa'", "'MD5='"])
def test_a_rejected_hash_value_names_the_rule_file(tmp_path: Path, value: str):
    # As for the backend's errors, pySigma 2.5.0 fills in the same file for an error raised without a location.
    path = tmp_path / "rule.yml"
    path.write_text(RULE.format(detection=f"Hashes: {value}", condition="sel"), encoding="utf-8")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([path]))
    assert error.value.source is not None
    assert error.value.source.path == path


def test_a_changed_item_is_marked_and_can_still_be_saved():
    # pySigma's conditions on applied processing items read the mark, and to_dict() reads original_value, which holds
    # the values as the modifiers left them, with their algorithm prefix (#191); reading the saved rule applies
    # |contains again, which changes nothing.
    rule = SigmaRule.from_yaml(RULE.format(detection="Hashes|contains: 'MD5=aa'", condition="sel"))
    secops_udm_pipeline().apply(rule)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    assert item.was_processed_by("secops_remove_hash_algo_from_hashes")
    assert rule.to_dict()["detection"]["sel"] == {"hash|contains": "*MD5=aa*"}
    reloaded = SigmaRule.from_dict(rule.to_dict()).detection.detections["sel"].detection_items[0]
    assert isinstance(reloaded, SigmaDetectionItem)
    assert [str(value) for value in reloaded.value] == ["*MD5=aa*"]


def test_a_split_item_keeps_its_modifiers_once():
    # Each half of a split item keeps the item's modifiers without applying them again to values that already
    # carry them, and each half is marked as processed by the hash step.
    rule = SigmaRule.from_yaml(RULE.format(detection="Hashes|contains: ['MD5=aa', 'IMPHASH=bb']", condition="sel"))
    secops_udm_pipeline().apply(rule)
    split = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(split, SigmaDetection)
    halves = [half for half in split.detection_items if isinstance(half, SigmaDetectionItem)]
    assert [
        (half.field, [str(value) for value in half.value], half.was_processed_by("secops_remove_hash_algo_from_hashes"))
        for half in halves
    ] == [("hash", ["*aa*"], True), (IMPORT_HASH, ["*bb*"], True)]


class _NotAString:
    """An object that isn't a SigmaString, with the attribute the hash step uses to record an algorithm."""

    _secops_hash_algorithm = "md5"


def test_an_algorithm_is_read_only_from_a_string_and_only_a_known_one():
    assert hash_algorithm(with_hash_algorithm(SigmaString("aa"), "md5")) == "md5"
    assert hash_algorithm(_NotAString()) is None
    assert hash_algorithm(with_hash_algorithm(SigmaString("aa"), "sha512")) is None
    assert hash_algorithm(SigmaString("aa")) is None


YARA_L_IMPORT_HASH = (
    'rule hash_values {{\n  meta:\n    rule_name = "Hash values"\n    status = "test"\n\n  events:\n'
    '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
    "    $event1.{line}\n\n  condition:\n    $event1\n}}"
)


@pytest.mark.parametrize(
    ("detection", "line"),
    [
        ("Imphash: 'IMPHASH=ABC'", f'{IMPORT_HASH} = "ABC" nocase'),
        ("imphash: 'IMPHASH|ABC'", f'{IMPORT_HASH} = "ABC" nocase'),
        ("imphash|contains: 'imphash=abc'", f"{IMPORT_HASH} = /abc/ nocase"),
        # The values stay together on the field: a value without a prefix is an import hash there too.
        ("Imphash: ['IMPHASH=aa', 'bb']", f"{IMPORT_HASH} = /^aa$|^bb$/ nocase"),
        ("Imphash: 'ABC'", f'{IMPORT_HASH} = "ABC" nocase'),
        # As on Hashes, any other text before the last "|" is removed without an error.
        ("imphash: 'FOO|abc'", f'{IMPORT_HASH} = "abc" nocase'),
    ],
)
@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_an_imphash_prefix_is_removed_on_the_import_hash_field(detection: str, line: str, output_format: str):
    expected = PREFIX + line if output_format == "default" else YARA_L_IMPORT_HASH.format(line=line)
    assert _convert(detection, output_format=output_format) == expected


@pytest.mark.parametrize(
    ("detection", "message"),
    [
        (
            "Imphash: 'MD5=abc'",
            "The hash value 'MD5=abc' names the algorithm 'MD5', but its field, "
            f"{IMPORT_HASH}, holds only import hashes (IMPHASH)",
        ),
        (
            "imphash: 'sha1|abc'",
            "The hash value 'sha1|abc' names the algorithm 'SHA1', but its field, "
            f"{IMPORT_HASH}, holds only import hashes (IMPHASH)",
        ),
        (
            "Imphash: 'SHA512=abc'",
            "The hash value 'SHA512=abc' names the algorithm 'SHA512', but its field, "
            f"{IMPORT_HASH}, holds only import hashes (IMPHASH). To search for SHA-512, write the UDM field that the "
            "log source's parser fills, such as principal.process.file.sha512",
        ),
    ],
)
@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_another_algorithm_on_the_import_hash_field_is_rejected(detection: str, message: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(detection, output_format=output_format)
    assert str(error.value) == message


def _yara_l_rule(line: str) -> str:
    return (
        'rule hash_values {\n  meta:\n    rule_name = "Hash values"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        f"    {line}\n\n  condition:\n    $event1\n}}"
    )


YARA_L_IMPORT = f"$event1.{IMPORT_HASH}"
AA = '"aa" nocase'
NOT_ABC = '!= "abc" nocase'


@pytest.mark.parametrize(
    ("detection", "condition", "default", "yara_l"),
    [
        # #176: "-" and "_" in an algorithm name are ignored, with "=" and with "|".
        ("Hashes: 'SHA-256=abc'", "sel", 'hash = "abc" nocase', _any("sha256", '= "abc" nocase')),
        ("Hashes: 'sha_256=abc'", "sel", 'hash = "abc" nocase', _any("sha256", '= "abc" nocase')),
        ("Hashes: 'SHA-256|abc'", "sel", 'hash = "abc" nocase', _any("sha256", '= "abc" nocase')),
        ("Hashes: 'sha_1|abc'", "sel", 'hash = "abc" nocase', _any("sha1", '= "abc" nocase')),
        ("Hashes: 'S-H-A-1=abc'", "sel", 'hash = "abc" nocase', _any("sha1", '= "abc" nocase')),
        ("Hashes: 'M_D_5=abc'", "sel", 'hash = "abc" nocase', _any("md5", '= "abc" nocase')),
        ("Hashes: 'MD5-=abc'", "sel", 'hash = "abc" nocase', _any("md5", '= "abc" nocase')),
        ("Hashes: '_MD5_|abc'", "sel", 'hash = "abc" nocase', _any("md5", '= "abc" nocase')),
        ("Hashes|contains: 'Sha-1=abc'", "sel", "hash = /abc/ nocase", _any("sha1", "= /abc/ nocase")),
        ("Hashes|contains: 'sha-256|abc'", "sel", "hash = /abc/ nocase", _any("sha256", "= /abc/ nocase")),
        ("Hashes: 'SHA-256=abc'", "not sel", _none_in_search("sha256", NOT_ABC), _none("sha256", NOT_ABC)),
        ("Hashes: 'SHA_256|abc'", "not sel", _none_in_search("sha256", NOT_ABC), _none("sha256", NOT_ABC)),
        # A name that has nothing but "-" before "|" names no algorithm; it is removed, as any other text is.
        ("Hashes: '-|abc'", "sel", 'hash = "abc" nocase', _any(None, '= "abc" nocase')),
        (
            "Hashes: 'IMP-HASH=abc'",
            "sel",
            f'{IMPORT_HASH} = "abc" nocase',
            f'{YARA_L_IMPORT} = "abc" nocase',
        ),
        (
            "Hashes: 'imp_hash|abc'",
            "sel",
            f'{IMPORT_HASH} = "abc" nocase',
            f'{YARA_L_IMPORT} = "abc" nocase',
        ),
        (
            "Hashes: ['SHA-256=aa', 'imp_hash=bb']",
            "sel",
            f'(hash = "aa" nocase OR {IMPORT_HASH} = "bb" nocase)',
            f'({_any("sha256", f"= {AA}")} OR {YARA_L_IMPORT} = "bb" nocase)',
        ),
        (
            "Hashes: ['SHA-256=aa', 'imp_hash=bb']",
            "not sel",
            f'{_none_in_search("sha256", f"!= {AA}")} AND {IMPORT_HASH} != "bb" nocase',
            f'{_none("sha256", f"!= {AA}")} AND {YARA_L_IMPORT} != "bb" nocase',
        ),
    ],
)
def test_a_hyphen_or_underscore_in_an_algorithm_name_is_ignored(
    detection: str, condition: str, default: str, yara_l: str
):
    assert _convert(detection, condition) == PREFIX + default
    assert _convert(detection, condition, "yara_l") == _yara_l_rule(yara_l)


def _unknown(value: str, name: str) -> str:
    return (
        f"The hash value '{value}' names the algorithm '{name}', which the SecOps backend can't search for: UDM "
        "keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in "
        "target.process.file.file_metadata.pe.import_hash"
    )


def _sha512(value: str, name: str) -> str:
    return (
        f"The hash value '{value}' names the algorithm '{name}', but the grouped field hash covers only MD5, SHA1 "
        "and SHA256 fields. To search for SHA-512, write the UDM field that the log source's parser fills, such as "
        "principal.process.file.sha512"
    )


def _not_an_import_hash(value: str, algorithm: str) -> str:
    return (
        f"The hash value '{value}' names the algorithm '{algorithm}', but its field, {IMPORT_HASH}, holds only import "
        "hashes (IMPHASH)"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("detection", "message"),
    [
        ("Hashes: 'SHA-512=abc'", _sha512("SHA-512=abc", "SHA-512")),
        ("Hashes: 'sha_512|abc'", _sha512("sha_512|abc", "sha_512")),
        ("Imphash: 'SHA-256=abc'", _not_an_import_hash("SHA-256=abc", "SHA256")),
        ("imphash: 'sha_256|abc'", _not_an_import_hash("sha_256|abc", "SHA256")),
        ("Hashes: 'SHA3-256=abc'", _unknown("SHA3-256=abc", "SHA3-256")),
        ("Hashes: 'foo_1=abc'", _unknown("foo_1=abc", "foo_1")),
        # A name may start with a digit, and may be one character long.
        ("Hashes: '3DES=abc'", _unknown("3DES=abc", "3DES")),
        ("Hashes: 'A=abc'", _unknown("A=abc", "A")),
    ],
)
def test_a_name_of_another_algorithm_is_refused(detection: str, message: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(detection, output_format=output_format)
    assert str(error.value) == message


# A converted rule is saved with to_dict() and converted again (#191). Each row is the rule's detection item, the
# selection to_dict() gives after a conversion, and the default query and the YARA-L line of both the rule and the
# saved rule.
SavedRow = tuple[str, object, str, str]
SHA1_DIGEST = "0123456789abcdef0123456789abcdef01234567"

SAVED_WITH_THE_ALGORITHM: list[SavedRow] = [
    ("Hashes: 'MD5=abc'", {"hash": "MD5=abc"}, 'hash = "abc" nocase', _any("md5", '= "abc" nocase')),
    ("Hashes: 'SHA1=abc'", {"hash": "SHA1=abc"}, 'hash = "abc" nocase', _any("sha1", '= "abc" nocase')),
    ("Hashes: 'SHA256=abc'", {"hash": "SHA256=abc"}, 'hash = "abc" nocase', _any("sha256", '= "abc" nocase')),
    # The name is saved in one spelling, whichever the rule used, and with "=".
    ("Hashes: 'sha-256=abc'", {"hash": "SHA256=abc"}, 'hash = "abc" nocase', _any("sha256", '= "abc" nocase')),
    ("Hashes: 'MD5|abc'", {"hash": "MD5=abc"}, 'hash = "abc" nocase', _any("md5", '= "abc" nocase')),
    ("Hashes: 'Sha_1|abc'", {"hash": "SHA1=abc"}, 'hash = "abc" nocase', _any("sha1", '= "abc" nocase')),
    # The prefix goes after a leading *, which |contains and |endswith find again when the saved rule is read.
    (
        "Hashes|contains: 'MD5=abc'",
        {"hash|contains": "*MD5=abc*"},
        "hash = /abc/ nocase",
        _any("md5", "= /abc/ nocase"),
    ),
    (
        "Hashes|contains: 'MD5|abc'",
        {"hash|contains": "*MD5=abc*"},
        "hash = /abc/ nocase",
        _any("md5", "= /abc/ nocase"),
    ),
    (
        "Hashes|startswith: 'SHA1=abc'",
        {"hash|startswith": "SHA1=abc*"},
        "hash = /^abc/ nocase",
        _any("sha1", "= /^abc/ nocase"),
    ),
    (
        "Hashes|endswith: 'SHA256=abc'",
        {"hash|endswith": "*SHA256=abc"},
        "hash = /abc$/ nocase",
        _any("sha256", "= /abc$/ nocase"),
    ),
    ("Hashes|cased: 'MD5=AbC'", {"hash|cased": "MD5=AbC"}, 'hash = "AbC"', _any("md5", '= "AbC"')),
    (
        "Hashes|contains|cased: 'MD5=AbC'",
        {"hash|contains|cased": "*MD5=AbC*"},
        "hash = /AbC/",
        _any("md5", "= /AbC/"),
    ),
    ("Hashes|neq: 'MD5=abc'", {"hash|neq": "MD5=abc"}, _none_in_search("md5", NOT_ABC), _none("md5", NOT_ABC)),
    # Wildcards, also at the start of the text after the prefix, and escaped characters.
    ("Hashes: 'MD5=*abc'", {"hash": "*MD5=abc"}, "hash = /abc$/ nocase", _any("md5", "= /abc$/ nocase")),
    ("Hashes: 'MD5=?abc'", {"hash": "MD5=?abc"}, "hash = /^.abc$/ nocase", _any("md5", "= /^.abc$/ nocase")),
    ("Hashes: 'MD5=a*c'", {"hash": "MD5=a*c"}, "hash = /^a.*c$/ nocase", _any("md5", "= /^a.*c$/ nocase")),
    ("Hashes: 'MD5=\\*a\\?c'", {"hash": "MD5=\\*a\\?c"}, 'hash = "*a?c" nocase', _any("md5", '= "*a?c" nocase')),
    # The value is one backslash and then a wildcard.
    (
        "Hashes: 'MD5=\\\\*'",
        {"hash": "MD5=\\\\*"},
        "hash = /^\\\\/ nocase",
        _any("md5", "= /^\\\\/ nocase"),
    ),
    # Text after the prefix that looks like another prefix.
    ("Hashes: 'MD5=FOO=abc'", {"hash": "MD5=FOO=abc"}, 'hash = "FOO=abc" nocase', _any("md5", '= "FOO=abc" nocase')),
    (
        "Hashes: 'MD5=SHA1=abc'",
        {"hash": "MD5=SHA1=abc"},
        'hash = "SHA1=abc" nocase',
        _any("md5", '= "SHA1=abc" nocase'),
    ),
    # A full digest keeps its algorithm too, also when its length is that of another one.
    (
        f"Hashes: 'SHA1={SHA1_DIGEST}'",
        {"hash": f"SHA1={SHA1_DIGEST}"},
        f'hash = "{SHA1_DIGEST}" nocase',
        _any("sha1", f'= "{SHA1_DIGEST}" nocase'),
    ),
    (
        f"Hashes: 'MD5={SHA1_DIGEST}'",
        {"hash": f"MD5={SHA1_DIGEST}"},
        f'hash = "{SHA1_DIGEST}" nocase',
        _any("md5", f'= "{SHA1_DIGEST}" nocase'),
    ),
    # Lists: a value without an algorithm is saved as it is.
    (
        "Hashes|contains|all: ['MD5=aa', 'SHA1=bb', 'cc']",
        {"hash|contains|all": ["*MD5=aa*", "*SHA1=bb*", "*cc*"]},
        "hash = /aa/ nocase AND hash = /bb/ nocase AND hash = /cc/ nocase",
        " AND ".join([_any("md5", "= /aa/ nocase"), _any("sha1", "= /bb/ nocase"), _any(None, "= /cc/ nocase")]),
    ),
    (
        "Hashes: ['MD5=aa', 'md5|bb']",
        {"hash": ["MD5=aa", "MD5=bb"]},
        "hash = /^aa$|^bb$/ nocase",
        _any("md5", "= /^aa$|^bb$/ nocase"),
    ),
    # Lists that the step splits in two, because some of their values are import hashes.
    (
        "Hashes|contains: ['MD5=aa', 'IMPHASH=bb']",
        [{"hash|contains": "*MD5=aa*"}, {f"{IMPORT_HASH}|contains": "*bb*"}],
        f"(hash = /aa/ nocase OR {IMPORT_HASH} = /bb/ nocase)",
        f"({_any('md5', '= /aa/ nocase')} OR {YARA_L_IMPORT} = /bb/ nocase)",
    ),
    (
        "Hashes|contains|all: ['MD5=aa', 'IMPHASH=bb']",
        [{"hash|contains|all": "*MD5=aa*", f"{IMPORT_HASH}|contains|all": "*bb*"}],
        f"hash = /aa/ nocase AND {IMPORT_HASH} = /bb/ nocase",
        f"{_any('md5', '= /aa/ nocase')} AND {YARA_L_IMPORT} = /bb/ nocase",
    ),
    (
        "Hashes|neq: ['SHA1=aa', 'IMPHASH=bb']",
        [{"hash|neq": "SHA1=aa", f"{IMPORT_HASH}|neq": "bb"}],
        f'{_none_in_search("sha1", f"!= {AA}")} AND {IMPORT_HASH} != "bb" nocase',
        f'{_none("sha1", f"!= {AA}")} AND {YARA_L_IMPORT} != "bb" nocase',
    ),
]

SAVED_WITHOUT_AN_ALGORITHM: list[SavedRow] = [
    ("Hashes: 'IMPHASH=abc'", {IMPORT_HASH: "abc"}, f'{IMPORT_HASH} = "abc" nocase', f'{YARA_L_IMPORT} = "abc" nocase'),
    (
        "Imphash|contains: 'IMPHASH=abc'",
        {f"{IMPORT_HASH}|contains": "*abc*"},
        f"{IMPORT_HASH} = /abc/ nocase",
        f"{YARA_L_IMPORT} = /abc/ nocase",
    ),
    ("Hashes: 'FOO|abc'", {"hash": "abc"}, 'hash = "abc" nocase', _any(None, '= "abc" nocase')),
    ("Hashes|contains: 'abc'", {"hash|contains": "abc"}, "hash = /abc/ nocase", _any(None, "= /abc/ nocase")),
    ("md5|contains: 'abc'", {"hash|contains": "abc"}, "hash = /abc/ nocase", _any(None, "= /abc/ nocase")),
    ("Hashes|re: 'MD5=a+'", {"hash|re": "MD5=a+"}, "hash = /MD5=a+/", _any(None, "= /MD5=a+/")),
    ("Hashes: 12", {"hash": 12}, 'hash = "12" nocase', _any(None, '= "12" nocase')),
]


def _saved_after(rules: SigmaCollection, conversions: int = 1) -> dict[str, Any]:
    """The rule of rules as to_dict() gives it after it was converted to the default format, once or more often."""
    for _ in range(conversions):
        SecOpsBackend(secops_udm_pipeline()).convert(rules)
    rule = rules.rules[0]
    assert isinstance(rule, SigmaRule)
    return rule.to_dict()


@pytest.mark.parametrize(
    ("detection", "saved", "default", "yara_l"), [*SAVED_WITH_THE_ALGORITHM, *SAVED_WITHOUT_AN_ALGORITHM]
)
def test_a_saved_rule_searches_for_the_same_hashes(detection: str, saved: object, default: str, yara_l: str):
    expected = {"default": PREFIX + default, "yara_l": _yara_l_rule(yara_l)}
    text = RULE.format(detection=detection, condition="sel")
    for output_format, query in expected.items():
        assert _convert(detection, output_format=output_format) == query

    saved_rule = _saved_after(SigmaCollection.from_yaml(text))
    assert saved_rule["detection"] == {"sel": saved, "condition": "sel"}
    for output_format, query in expected.items():
        backend = SecOpsBackend(secops_udm_pipeline())
        assert backend.convert(SigmaCollection.from_dicts([saved_rule]), output_format) == [query]

    # Converting the saved rule and saving it again changes nothing more.
    assert _saved_after(SigmaCollection.from_dicts([saved_rule])) == saved_rule


@pytest.mark.parametrize(
    ("detection", "saved"),
    [
        ("Hashes|contains: 'MD5=aa'", {"hash|contains": "*MD5=aa*"}),
        (
            "Hashes: ['SHA1|aa', 'IMPHASH=bb', 'cc']",
            [{"hash": ["SHA1=aa", "cc"]}, {IMPORT_HASH: "bb"}],
        ),
    ],
)
def test_a_rule_object_converted_twice_is_saved_with_one_prefix(detection: str, saved: object):
    rules = SigmaCollection.from_yaml(RULE.format(detection=detection, condition="sel"))
    assert _saved_after(rules, conversions=2)["detection"] == {"sel": saved, "condition": "sel"}


def test_a_placeholder_is_saved_with_the_algorithm():
    # The rule is saved before a pipeline fills in the placeholder, and the saved rule is converted with one that does.
    rule = SigmaRule.from_yaml(RULE.format(detection="Hashes|contains|expand: 'MD5=%h%'", condition="sel"))
    secops_udm_pipeline().apply(rule)
    saved = rule.to_dict()
    assert saved["detection"] == {"sel": {"hash|contains|expand": "*MD5=%h%*"}, "condition": "sel"}
    backend = SecOpsBackend(H_VALUES + secops_udm_pipeline())
    assert backend.convert(SigmaCollection.from_dicts([saved]), "yara_l") == [
        _yara_l_rule(_any("md5", "= /aa|bb/ nocase"))
    ]
