"""Checks the links in `README.md` and in every Markdown page under `docs/`.

Every relative link must point at a file that exists, and every `#anchor` must match a heading in the page it points
at, using GitHub's rules for turning a heading into an anchor. `README.md` is also the PyPI page, and PyPI shows only
the README, so a relative link there would be broken: every link in it must be absolute or point at the same page.
Absolute links to this repository's own files on GitHub (`.../blob/main/<path>`, or the repository home, which shows
the README) are checked against the local files too; any other link to a file of this repository (another branch, a
tag, `tree`, `raw`) is an error, because the pages must link to `blob/main`.

The checker reads inline links (`[text](target)`, with or without a double-quoted title, and an image inside a link
text). It reports anything else that looks like a link and that it can't read (reference-style links and
definitions, HTML `<a href>` and `<img src>`, titles in other quotes, targets in angle brackets, brackets inside link
text) as an error, so a link in a shape it doesn't know never passes unchecked.

The parser is tested on made-up text first, so a parser that finds nothing can't pass on the real pages.
"""

import posixpath
import re
import unicodedata
from collections.abc import Callable
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/seanthegeek/pySigma-backend-google-secops"
BLOB_URL = REPO_URL + "/blob/main/"

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,}).*?^ {0,3}\1[`~]*[ \t]*$", re.DOTALL | re.MULTILINE)
_UNCLOSED_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,}).*\Z", re.DOTALL | re.MULTILINE)
_CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)((?:(?!\n[ \t]*\n).)+?)(?<!`)\1(?!`)", re.DOTALL)
_LINK = re.compile(
    r"\[(?P<text>(?:[^\[\]]|!\[[^\[\]]*\]\([^()\s]*\))*)\]"
    r"\((?P<target>[^()\s]*(?:\([^()\s]*\)[^()\s]*)*)(?:\s+\"[^\"]*\")?\)"
)
_HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(?P<text>.*?)(?:[ \t]+#+)?[ \t]*$", re.MULTILINE)
_REFERENCE_LINK = re.compile(r"\]\[")
_REFERENCE_DEFINITION = re.compile(r"^ {0,3}\[[^\]]+\]:\s", re.MULTILINE)
_HTML_LINK = re.compile(r"<(?:a|img)\b[^>]*?\b(?:href|src)\s*=", re.IGNORECASE | re.DOTALL)
# First path segments of this repository's GitHub pages that aren't files, so there is nothing local to check.
_REPO_PAGES = ("issues", "pull", "pulls", "security", "actions", "releases", "discussions", "labels", "milestones")


def _blank(match: re.Match[str]) -> str:
    """Replace a matched block with blank lines, so the other text keeps its place."""
    return "\n" * match.group(0).count("\n")


def _without_code_blocks(text: str) -> str:
    return _UNCLOSED_FENCE.sub(_blank, _FENCE.sub(_blank, text))


def _prose(text: str) -> str:
    """Return the text without fenced code blocks and inline code spans (a span never crosses a blank line)."""
    return _CODE_SPAN.sub(lambda m: " " * len(m.group(0)), _without_code_blocks(text))


def find_links(text: str) -> list[tuple[str, str]]:
    """Return `(text, target)` for each Markdown link outside fenced code blocks and inline code spans.

    An image inside a link text is returned after its link.
    """
    links: list[tuple[str, str]] = []
    for m in _LINK.finditer(_prose(text)):
        links.append((m.group("text"), m.group("target")))
        links.extend((i.group("text"), i.group("target")) for i in _LINK.finditer(m.group("text")))
    return links


def find_unreadable(text: str) -> list[str]:
    """Return a description of each link-like piece of text that `find_links` doesn't read.

    This is everything that looks like a link but isn't an inline link in the shape `find_links` parses: a `](` it
    didn't consume, reference-style links and definitions, and HTML `<a href>` and `<img src>` tags.
    """
    prose = _prose(text)
    leftover = _LINK.sub(lambda m: " " * len(m.group(0)), prose)
    found = [
        f"inline link the checker can't read: {leftover[max(0, m.start() - 20) : m.end() + 30].strip()!r}"
        for m in re.finditer(r"\]\(", leftover)
    ]
    found += [f"reference-style link the checker can't read: {m.group(0)!r}" for m in _REFERENCE_LINK.finditer(prose)]
    found += [
        f"reference definition the checker can't read: {m.group(0).strip()!r}"
        for m in _REFERENCE_DEFINITION.finditer(prose)
    ]
    found += [f"HTML link the checker can't read: {m.group(0)!r}" for m in _HTML_LINK.finditer(prose)]
    return found


def heading_slugs(text: str) -> list[str]:
    """Return the anchor GitHub gives each heading outside fenced code blocks, in order.

    GitHub lower-cases the heading's text, removes punctuation and symbols (emoji included, which leaves the space
    after one) but keeps letters, digits, marks (such as an emoji's variation selector U+FE0F), format characters
    (such as the zero-width joiner U+200D), spaces, hyphens and underscores, turns each space into a hyphen, and adds
    `-1`, `-2` and so on to repeated anchors.
    """
    slugs: list[str] = []
    seen: dict[str, int] = {}
    for match in _HEADING.finditer(_without_code_blocks(text)):
        heading = _LINK.sub(lambda m: m.group("text"), match.group("text")).replace("`", "").lower()
        kept = "".join(
            c for c in heading if c in "-_ " or unicodedata.category(c)[0] in "LNM" or unicodedata.category(c) == "Cf"
        )
        slug = kept.replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        slugs.append(slug if count == 0 else f"{slug}-{count}")
    return slugs


def check_page(source: str, read: Callable[[str], str | None]) -> list[str]:
    """Return a message for each broken link in the page at repository path `source`.

    `read` returns the text of a repository file, an empty string for an existing file or directory that isn't
    Markdown, and None for a path that doesn't exist.
    """
    text = read(source)
    assert text is not None
    problems: list[str] = []
    for label, target in find_links(text):
        where = f"{source}: [{label}]({target})"
        anchor: str | None
        if target.startswith(BLOB_URL):
            path, _, anchor = target[len(BLOB_URL) :].partition("#")
        elif target == REPO_URL or target.startswith(REPO_URL + "#"):
            path, anchor = "README.md", target.partition("#")[2]
        elif target.startswith(REPO_URL) and target[len(REPO_URL) :].split("/")[1:2] not in [[p] for p in _REPO_PAGES]:
            problems.append(f"{where}: link to this repository that isn't the home or {BLOB_URL}<path>")
            continue
        elif target.startswith(("http://", "https://", "mailto:")):
            continue
        elif source == "README.md" and not target.startswith("#"):
            problems.append(f"{where}: relative link in README.md, which PyPI shows without the other files")
            continue
        else:
            path, _, anchor = target.partition("#")
            path = posixpath.normpath(posixpath.join(posixpath.dirname(source), path)) if path else source
        linked = read(path)
        if linked is None:
            problems.append(f"{where}: file not found: {path}")
        elif anchor and path.endswith(".md") and unquote(anchor).lower() not in heading_slugs(linked):
            problems.append(f"{where}: no heading with the anchor #{anchor} in {path}")
    problems.extend(f"{source}: {description}" for description in find_unreadable(text))
    return problems


def _reader(pages: dict[str, str]) -> Callable[[str], str | None]:
    return pages.get


def _disk_read(path: str) -> str | None:
    full = (ROOT / path).resolve()
    if not full.is_relative_to(ROOT) or not full.exists():
        return None
    return full.read_text(encoding="utf-8") if full.is_file() and full.suffix == ".md" else ""


# --- the parser, on made-up text ---


def test_find_links_skips_code_blocks_and_code_spans():
    text = (
        '[one](a.md) and `[two](b.md)` and [three](c.md#top "a title")\n'
        "\n"
        "```md\n"
        "[four](d.md)\n"
        "```\n"
        "\n"
        "~~~\n"
        "[five](e.md)\n"
        "~~~\n"
        "\n"
        "![six](f.png) [seven](https://example.com/a_(b))\n"
        "\n"
        "```\n"
        "[eight](g.md)\n"
    )
    assert find_links(text) == [
        ("one", "a.md"),
        ("three", "c.md#top"),
        ("six", "f.png"),
        ("seven", "https://example.com/a_(b)"),
    ]


def test_heading_slugs_follow_githubs_rules():
    text = (
        "# 🚀 Quick Start\n"
        "\n"
        "## Same\n"
        "\n"
        "```\n"
        "# Not a heading\n"
        "```\n"
        "\n"
        "## Same\n"
        "### same ###\n"
        "## The `|re` modifier: (see [docs](x.md))\n"
        "## Snake_case-and-hyphen\n"
        "### 🧑‍💻 Maintainer\n"
        "### 🖥️ sigma-cli\n"
        "## Sysmon `EventType` values\n"
    )
    assert heading_slugs(text) == [
        "-quick-start",
        "same",
        "same-1",
        "same-2",
        "the-re-modifier-see-docs",
        "snake_case-and-hyphen",
        "\u200d-maintainer",
        "\ufe0f-sigma-cli",
        "sysmon-eventtype-values",
    ]


def test_check_page_reports_a_missing_file_a_missing_anchor_and_nothing_else():
    pages = {
        "docs/a.md": (
            "# A\n"
            "\n"
            "## Same\n"
            "\n"
            "## Same\n"
            "\n"
            "[ok](b.md#bee) [duplicate](#same-1) [missing file](gone.md) [missing anchor](b.md#nope)\n"
            "[up](../README.md#-quick-start) [outside](../../x.md)\n"
            "\n"
            "```\n"
            "[ignored](gone.md)\n"
            "```\n"
        ),
        "docs/b.md": "# Bee\n",
        "README.md": "## 🚀 Quick Start\n",
    }
    assert check_page("docs/a.md", _reader(pages)) == [
        "docs/a.md: [missing file](gone.md): file not found: docs/gone.md",
        "docs/a.md: [missing anchor](b.md#nope): no heading with the anchor #nope in docs/b.md",
        "docs/a.md: [outside](../../x.md): file not found: ../x.md",
    ]


def test_check_page_allows_only_absolute_and_same_page_links_in_the_readme():
    pages = {
        "README.md": (
            "# Title\n"
            "\n"
            "[web](https://example.com) [mail](mailto:a@example.com) [here](#title) [bad here](#nowhere)\n"
            "[relative](docs/a.md) [dotted](./docs/a.md#a)\n"
            f"[page]({BLOB_URL}docs/a.md#a) [stale page]({BLOB_URL}docs/a.md#b) [gone]({BLOB_URL}docs/gone.md)\n"
            f"[home]({REPO_URL}#title) [stale home]({REPO_URL}#old) [bare home]({REPO_URL})\n"
        ),
        "docs/a.md": "# A\n",
    }
    assert check_page("README.md", _reader(pages)) == [
        "README.md: [bad here](#nowhere): no heading with the anchor #nowhere in README.md",
        "README.md: [relative](docs/a.md): relative link in README.md, which PyPI shows without the other files",
        "README.md: [dotted](./docs/a.md#a): relative link in README.md, which PyPI shows without the other files",
        f"README.md: [stale page]({BLOB_URL}docs/a.md#b): no heading with the anchor #b in docs/a.md",
        f"README.md: [gone]({BLOB_URL}docs/gone.md): file not found: docs/gone.md",
        f"README.md: [stale home]({REPO_URL}#old): no heading with the anchor #old in README.md",
    ]


def test_find_links_reads_an_image_inside_a_link_and_keeps_code_spans_to_one_paragraph():
    text = "[![badge](https://e.x/i.svg)](gone.md) [after](b.md)\n\nA stray ` here.\n\n[later](c.md)\n\nand ` again\n"
    assert find_links(text) == [
        ("![badge](https://e.x/i.svg)", "gone.md"),
        ("badge", "https://e.x/i.svg"),
        ("after", "b.md"),
        ("later", "c.md"),
    ]
    assert find_unreadable(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[x](<gone file.md>)", ["inline link the checker can't read: '[x](<gone file.md>)'"]),
        ("[x](gone.md 'title')", ["inline link the checker can't read: \"[x](gone.md 'title')\""]),
        ("[x](gone.md (title))", ["inline link the checker can't read: '[x](gone.md (title))'"]),
        ("[see [1] here](gone.md)", ["inline link the checker can't read: '[see [1] here](gone.md)'"]),
        ("[x](`c.md`)", ["inline link the checker can't read: '[x](      )'"]),
        ("[x][ref]", ["reference-style link the checker can't read: ']['"]),
        ("[x][]", ["reference-style link the checker can't read: ']['"]),
        ("[ref]: gone.md", ["reference definition the checker can't read: '[ref]:'"]),
        ('<a href="gone.md">x</a>', ["HTML link the checker can't read: '<a href='"]),
        ('<IMG ALT="x" SRC="gone.png">', ["HTML link the checker can't read: '<IMG ALT=\"x\" SRC='"]),
        ("`[x][ref]`\n```\n<a href=x>\n```\n", []),
    ],
)
def test_find_unreadable_reports_every_link_shape_it_cant_parse(text: str, expected: list[str]):
    assert find_unreadable(text) == expected


def test_check_page_reports_the_link_shapes_it_cant_read_and_links_to_other_versions_of_this_repository():
    pages = {
        "README.md": (
            "# T\n"
            "\n"
            "[badge](https://e.x/i.svg) [![linked](https://e.x/i.svg)](gone.md) [x][ref] [home](https://e.x)\n"
            '<a href="docs/a.md">a</a>\n'
            "\n"
            "[ref]: docs/a.md\n"
            "\n"
            f"[master]({REPO_URL}/blob/master/docs/a.md) [tree]({REPO_URL}/tree/main/docs) "
            f"[tag]({REPO_URL}/blob/v2.0.0/docs/a.md) [issue]({REPO_URL}/issues/8) [main]({BLOB_URL}docs/a.md)\n"
        ),
        "docs/a.md": "# A\n",
    }
    assert check_page("README.md", _reader(pages)) == [
        "README.md: [![linked](https://e.x/i.svg)](gone.md): relative link in README.md, "
        "which PyPI shows without the other files",
        f"README.md: [master]({REPO_URL}/blob/master/docs/a.md): "
        f"link to this repository that isn't the home or {BLOB_URL}<path>",
        f"README.md: [tree]({REPO_URL}/tree/main/docs): "
        f"link to this repository that isn't the home or {BLOB_URL}<path>",
        f"README.md: [tag]({REPO_URL}/blob/v2.0.0/docs/a.md): "
        f"link to this repository that isn't the home or {BLOB_URL}<path>",
        "README.md: reference-style link the checker can't read: ']['",
        "README.md: reference definition the checker can't read: '[ref]:'",
        "README.md: HTML link the checker can't read: '<a href='",
    ]


# --- the real pages ---

PAGES = ["README.md", *sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "docs").rglob("*.md"))]


def test_the_pages_to_check_are_found():
    assert PAGES[0] == "README.md"
    assert len(PAGES) > 1
    assert "docs/installation.md" in PAGES


@pytest.mark.parametrize("page", PAGES)
def test_every_link_in_the_page_resolves(page: str):
    text = _disk_read(page)
    assert text
    assert find_links(text), f"{page} has no links, so the link finder probably failed"
    assert check_page(page, _disk_read) == []


def test_every_docs_page_is_linked_from_the_readme_or_another_page():
    readme = _disk_read("README.md")
    assert readme
    in_readme = {target.partition("#")[0] for _, target in find_links(readme)}
    for page in PAGES[1:]:
        if posixpath.dirname(page) == "docs":
            assert BLOB_URL + page in in_readme, f"{page} isn't linked from the README"
            continue
        # A page in a subdirectory of docs/ is linked from another docs page instead.
        assert any(
            posixpath.normpath(posixpath.join(posixpath.dirname(other), target.partition("#")[0])) == page
            for other in PAGES[1:]
            if other != page
            for _, target in find_links(_disk_read(other) or "")
            if not target.startswith(("http://", "https://", "mailto:", "#"))
        ), f"{page} isn't linked from another docs page"
