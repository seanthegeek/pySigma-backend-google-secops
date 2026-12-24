"""Every description of which field kinds the YARA-L outcome: section writes agrees with the code (#116).

Each description uses one fixed sentence, "Outcome field kinds: written for ... fields; left out for ... fields",
which this test finds and reads. The written kinds must be _OUTCOME_FIELD_KINDS, and the left-out kinds every other
FieldKind (field_types.py) plus "unmapped", a name the schema doesn't have. A new FieldKind, a change to
_OUTCOME_FIELD_KINDS, or an edit to one description that adds or drops a kind fails the test.
"""

import pathlib
import re
from typing import get_args

import pytest

from sigma.pipelines.secops.field_types import FieldKind
from sigma.pipelines.secops.postprocessing import _OUTCOME_FIELD_KINDS

REPO = pathlib.Path(__file__).resolve().parent.parent

# Every file that describes the outcome field kinds, with the number of descriptions in it. A new description must
# use the fixed sentence and be counted here; test_no_description_outside_the_listed_places finds one that isn't.
PLACES: dict[str, int] = {
    # the comment above _OUTCOME_FIELD_KINDS, the YaraLPostprocessingTransformation docstring, outcome_field_lines
    "sigma/pipelines/secops/postprocessing.py": 3,
    # the outcome: part of "YARA-L rule layout"
    "docs/usage.md": 1,
    # the postprocessing.py architecture entry, the "Escaping" list and "Field names" in the security profile
    "AGENTS.md": 3,
    # the Added entry for #116
    "CHANGELOG.md": 1,
}

# The files searched for descriptions that aren't in PLACES.
SEARCHED = ["README.md", "AGENTS.md", "CHANGELOG.md", "SECURITY.md", "docs", "sigma", "utils"]

# The word each FieldKind is written as in the descriptions.
KIND_WORDS: dict[str, str] = {
    "string": "string",
    "number": "number",
    "enum": "enum",
    "bool": "bool",
    "message": "message",
    "group": "grouped",
    "other": "other",
}
UNMAPPED = "unmapped"

_MARKER = re.compile(r"outcome field kinds:", re.IGNORECASE)
_SENTENCE = re.compile(
    r"outcome field kinds: written for (?P<written>[a-z]+(?:, [a-z]+)* and [a-z]+) fields; "
    r"left out for (?P<left>[a-z]+(?:, [a-z]+)* and [a-z]+) fields",
    re.IGNORECASE,
)


def _normalized(text: str) -> str:
    """The text with Python comment markers at line starts removed and every run of whitespace made one space, so a
    sentence wrapped over several lines of a comment, docstring or Markdown paragraph reads as one line."""
    return re.sub(r"\s+", " ", re.sub(r"\n[ \t]*#[ \t]?", " ", text))


def _kinds(listing: str) -> list[str]:
    return re.split(r", | and ", listing)


def _descriptions(path: str) -> list[tuple[list[str], list[str]]]:
    text = _normalized((REPO / path).read_text(encoding="utf-8"))
    found = [(_kinds(m["written"]), _kinds(m["left"])) for m in _SENTENCE.finditer(text)]
    # A marker whose sentence doesn't parse (a kind list in another form) counts as a stale description.
    assert len(_MARKER.findall(text)) == len(found), f"{path}: an 'Outcome field kinds:' sentence doesn't parse"
    return found


def _searched_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for name in SEARCHED:
        path = REPO / name
        if path.is_dir():
            files.extend(p for p in path.rglob("*") if p.suffix in {".py", ".md"} and "__pycache__" not in p.parts)
        else:
            files.append(path)
    return files


def test_kind_words_cover_every_field_kind():
    assert set(KIND_WORDS) == set(get_args(FieldKind))


def test_the_expected_number_of_descriptions_is_found():
    """The test can't pass by matching nothing: every place has exactly its count, and the total is eight."""
    counts = {path: len(_descriptions(path)) for path in PLACES}
    assert counts == PLACES
    assert sum(counts.values()) == 8


@pytest.mark.parametrize("path", sorted(PLACES))
def test_each_description_names_the_kinds_the_code_uses(path: str):
    written = {KIND_WORDS[kind] for kind in _OUTCOME_FIELD_KINDS}
    left_out = {KIND_WORDS[kind] for kind in set(get_args(FieldKind)) - _OUTCOME_FIELD_KINDS} | {UNMAPPED}
    descriptions = _descriptions(path)
    assert descriptions
    for written_words, left_out_words in descriptions:
        # Each kind once, and none in both lists.
        assert len(set(written_words)) == len(written_words), (path, written_words)
        assert len(set(left_out_words)) == len(left_out_words), (path, left_out_words)
        assert set(written_words) == written, (path, written_words)
        assert set(left_out_words) == left_out, (path, left_out_words)


def test_no_description_outside_the_listed_places():
    test_file = pathlib.Path(__file__).resolve()
    with_marker = {
        str(path.relative_to(REPO))
        for path in _searched_files()
        if path != test_file and _MARKER.search(_normalized(path.read_text(encoding="utf-8")))
    }
    assert with_marker == set(PLACES)
