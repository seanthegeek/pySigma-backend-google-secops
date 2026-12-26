"""The grouped field hash covers no sha512 field, so a search for SHA-512 there is refused (#158).

The Sigma field sha512 isn't mapped to a UDM field. A rule searches SHA-512 by writing the UDM field, or with the
pipeline on the field values page, which these tests read from the page.
"""

import re
from pathlib import Path

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaTransformationError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import ValueListPlaceholderTransformation
from tests.repeated_fields import any_value

PAGE = Path(__file__).resolve().parent.parent / "docs" / "field-values.md"

RULE = """
title: Sha512 values
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        {detection}
    other:
        CommandLine: x
    condition: {condition}
"""

DIGEST = "0123456789abcdefABCDEF0123456789" * 4
MD5 = "0123456789abcdef" * 2
PREFIX = 'metadata.event_type = "PROCESS_LAUNCH" AND '
IMPORT_HASH = "target.process.file.file_metadata.pe.import_hash"
UDM_FIELD = "principal.process.file.sha512"

SEARCH = (
    "To search for SHA-512, write the UDM field that the log source's parser fills, such as "
    "principal.process.file.sha512"
)
HASH = f"the grouped field hash covers only MD5, SHA1 and SHA256 fields. {SEARCH}"


def _shown(value: str) -> str:
    return repr(value) if len(value) <= 64 else repr(value[:64]) + "..."


def _named(value: str, name: str) -> str:
    return f"The hash value {_shown(value)} names the algorithm {name!r}, but {HASH}"


def _length(value: str) -> str:
    return (
        f"The hash value {_shown(value)} has 128 hex digits to search for, the length of a SHA-512 digest, but {HASH}"
    )


def _convert(
    detection: str, condition: str = "sel", output_format: str = "default", pipeline: ProcessingPipeline | None = None
) -> str:
    rule = RULE.format(detection=detection, condition=condition)
    full = pipeline + secops_udm_pipeline() if pipeline else secops_udm_pipeline()
    queries = SecOpsBackend(full).convert(SigmaCollection.from_yaml(rule), output_format)
    assert len(queries) == 1
    return queries[0]


def _yara_l(line: str) -> str:
    return (
        'rule sha512_values {\n  meta:\n    rule_name = "Sha512 values"\n    status = "test"\n\n  events:\n'
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        f"    {line}\n\n  condition:\n    $event1\n}}"
    )


REFUSED = [
    ("Hashes: 'SHA512=aa'", _named("SHA512=aa", "SHA512")),
    ("Hashes: 'sha512=aa'", _named("sha512=aa", "sha512")),
    ("Hashes|contains: 'Sha512=aa'", _named("*Sha512=aa*", "Sha512")),
    ("Hashes: 'SHA512|aa'", _named("SHA512|aa", "SHA512")),
    ("Hashes|contains: 'sha512|aa'", _named("*sha512|aa*", "sha512")),
    ("md5: 'FOO|SHA512=aa'", _named("FOO|SHA512=aa", "SHA512")),
    (f"Hashes: '{DIGEST}'", _length(DIGEST)),
    (f"md5: '{DIGEST.upper()}'", _length(DIGEST.upper())),
    (f"sha1: '{DIGEST.lower()}'", _length(DIGEST.lower())),
    (f"sha256: '{DIGEST}'", _length(DIGEST)),
    (f"hash: '{DIGEST}'", _length(DIGEST)),
    (f"grouped.hash: '{DIGEST}'", _length(DIGEST)),
    (f"Hashes|contains: '{DIGEST}'", _length(f"*{DIGEST}*")),
    (f"Hashes|startswith: '{DIGEST}'", _length(f"{DIGEST}*")),
    (f"Hashes|endswith: '{DIGEST}'", _length(f"*{DIGEST}")),
    (f"Hashes: '**{DIGEST}**'", _length(f"**{DIGEST}**")),
    (f"Hashes|cased: '{DIGEST}'", _length(DIGEST)),
    (f"Hashes: 'MD5={DIGEST}'", _length(f"MD5={DIGEST}")),
    (f"Hashes|contains: 'SHA256|{DIGEST}'", _length(f"*SHA256|{DIGEST}*")),
    (f"Hashes: 'FOO|{DIGEST}'", _length(f"FOO|{DIGEST}")),
    # A list is refused as a whole.
    (f"Hashes: ['MD5={MD5}', 'SHA512={DIGEST}']", _named(f"SHA512={DIGEST}", "SHA512")),
    (f"Hashes: ['MD5={MD5}', 'IMPHASH=bb', '{DIGEST}']", _length(DIGEST)),
    (f"Hashes|contains|all: ['{MD5}', '{DIGEST}']", _length(f"*{DIGEST}*")),
]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("condition", ["sel", "not sel"])
@pytest.mark.parametrize(("detection", "message"), REFUSED)
def test_a_search_for_sha512_on_hash_is_refused(detection: str, message: str, condition: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(detection, condition, output_format)
    assert str(error.value) == message


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("prefix", ["SHA512=", "sha512|"])
@pytest.mark.parametrize("field", ["imphash", "Imphash", IMPORT_HASH])
def test_a_sha512_prefix_on_the_import_hash_field_is_refused(field: str, prefix: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(f"{field}: '{prefix}aa'", output_format=output_format)
    assert str(error.value) == (
        f"The hash value '{prefix}aa' names the algorithm '{prefix[:-1]}', but its field, {IMPORT_HASH}, holds only "
        f"import hashes (IMPHASH). {SEARCH}"
    )


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_refused_value_is_collected_with_collect_errors(output_format: str):
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    rule = RULE.format(detection=f"Hashes: '{DIGEST}'", condition="sel")
    assert backend.convert(SigmaCollection.from_yaml(rule), output_format) == []
    assert [(type(error), str(error)) for _, error in backend.errors] == [
        (SigmaFeatureNotSupportedByBackendError, _length(DIGEST))
    ]


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize("condition", ["sel", "not sel"])
def test_the_sigma_field_sha512_is_not_mapped(condition: str, output_format: str):
    with pytest.raises(SigmaTransformationError) as error:
        _convert(f"sha512: '{DIGEST}'", condition, output_format)
    assert str(error.value) == "Field 'sha512' isn't a UDM field, and the secops_udm pipeline didn't map it to one"


@pytest.mark.parametrize(
    ("detection", "field", "text"),
    [
        (f"Hashes: '{DIGEST[:-1]}'", "hash", f'= "{DIGEST[:-1]}" nocase'),
        (f"Hashes: '{DIGEST}0'", "hash", f'= "{DIGEST}0" nocase'),
        (f"Hashes: '{DIGEST[:-1]}g'", "hash", f'= "{DIGEST[:-1]}g" nocase'),
        # A wildcard inside the digits, or ?, leaves the length unknown.
        (f"Hashes: '{DIGEST[:64]}*{DIGEST[64:]}'", "hash", f"= /^{DIGEST[:64]}.*{DIGEST[64:]}$/ nocase"),
        (f"Hashes: '{DIGEST}?'", "hash", f"= /^{DIGEST}.$/ nocase"),
        (f"Hashes: '?{DIGEST}'", "hash", f"= /^.{DIGEST}$/ nocase"),
        (f"Hashes|re: '{DIGEST}'", "hash", f"= /{DIGEST}/"),
        (f"Imphash: '{DIGEST}'", IMPORT_HASH, f'= "{DIGEST}" nocase'),
        (f"Hashes: 'IMPHASH={DIGEST}'", IMPORT_HASH, f'= "{DIGEST}" nocase'),
    ],
)
def test_values_of_another_shape_still_convert(detection: str, field: str, text: str):
    assert _convert(detection) == f"{PREFIX}{field} {text}"
    if field == "hash":
        members = SecOpsBackend.udm_schema["GroupedFields"]["hash"]
        line = any_value("(" + " OR ".join(f"$event1.{member} {text}" for member in members) + ")")
    else:
        line = f"$event1.{field} {text}"
    assert _convert(detection, output_format="yara_l") == _yara_l(line)


def _documented_pipeline() -> ProcessingPipeline:
    """The pipeline in the SHA-512 section of the field values page."""
    section = PAGE.read_text(encoding="utf-8").split("\n### SHA-512\n", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"^```yaml\n(.*?)^```$", section, flags=re.MULTILINE | re.DOTALL)
    assert len(blocks) == 1
    return ProcessingPipeline.from_yaml(blocks[0])


def test_the_documented_pipeline_runs_before_secops_udm():
    assert _documented_pipeline().priority < secops_udm_pipeline().priority == 20


@pytest.mark.parametrize(
    ("condition", "default", "yara_l"),
    [
        ("sel", f'{UDM_FIELD} = "{DIGEST}" nocase', f'$event1.{UDM_FIELD} = "{DIGEST}" nocase'),
        ("not sel", f'{UDM_FIELD} != "{DIGEST}" nocase', f'$event1.{UDM_FIELD} != "{DIGEST}" nocase'),
    ],
)
@pytest.mark.parametrize("spelling", ["udm_field", "documented_pipeline"])
def test_both_ways_to_search_sha512(spelling: str, condition: str, default: str, yara_l: str):
    if spelling == "udm_field":
        field, pipeline = UDM_FIELD, None
    else:
        field, pipeline = "sha512", _documented_pipeline()
    detection = f"{field}: '{DIGEST}'"
    assert _convert(detection, condition, pipeline=pipeline) == PREFIX + default
    assert _convert(detection, condition, "yara_l", _documented_pipeline() if pipeline else None) == _yara_l(yara_l)


def _placeholder_pipeline(priority: int) -> ProcessingPipeline:
    """A pipeline that fills the placeholder %h% with a value of 128 hex digits."""
    item = ProcessingItem(ValueListPlaceholderTransformation())
    return ProcessingPipeline(items=[item], vars={"h": [DIGEST]}, priority=priority)


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_placeholder_filled_before_secops_udm_is_checked(output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert("Hashes|expand: '%h%'", output_format=output_format, pipeline=_placeholder_pipeline(10))
    assert str(error.value) == _length(DIGEST)


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_a_placeholder_filled_after_secops_udm_is_not_checked(output_format: str):
    rule = RULE.format(detection="Hashes|expand: '%h%'", condition="sel")
    backend = SecOpsBackend(secops_udm_pipeline() + _placeholder_pipeline(30))
    members = SecOpsBackend.udm_schema["GroupedFields"]["hash"]
    expected = {
        "default": f'{PREFIX}hash = "{DIGEST}" nocase',
        "yara_l": _yara_l(any_value("(" + " OR ".join(f'$event1.{m} = "{DIGEST}" nocase' for m in members) + ")")),
    }
    assert backend.convert(SigmaCollection.from_yaml(rule), output_format) == [expected[output_format]]


def test_sha512_in_the_fields_list_is_no_error():
    rule = RULE.format(detection="md5: 'aa'", condition="sel") + "fields:\n    - sha512\n"
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule)) == [
        f'{PREFIX}hash = "aa" nocase'
    ]
    assert SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), "yara_l") == [
        'rule sha512_values {\n  meta:\n    rule_name = "Sha512 values"\n    status = "test"\n'
        '    fields = "$event1.sha512"\n\n  events:\n    $event1.metadata.event_type = "PROCESS_LAUNCH"\n    ('
        + any_value(
            " OR ".join(f'$event1.{m} = "aa" nocase' for m in SecOpsBackend.udm_schema["GroupedFields"]["hash"])
        )
        + ")\n\n  condition:\n    $event1\n}"
    ]
