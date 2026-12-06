"""Checks the links in `README.md` and in every Markdown page under `docs/`.

Every relative link must point at a file that exists, and every `#anchor` must match a heading in the page it points
at, using GitHub's rules for turning a heading into an anchor. `README.md` is also the PyPI page, and PyPI shows only
the README, so a relative link there would be broken: every link in it must be absolute or point at the same page.
Absolute links to this repository's own files on GitHub (`.../blob/main/<path>`, or the repository home, which shows
the README) are checked against the local files too.

The parser is tested on made-up text first, so a parser that finds nothing can't pass on the real pages.
"""

import posixpath
import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/seanthegeek/pySigma-backend-google-secops"
BLOB_URL = REPO_URL + "/blob/main/"

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,}).*?^ {0,3}\1[`~]*[ \t]*$", re.DOTALL | re.MULTILINE)
_UNCLOSED_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,}).*\Z", re.DOTALL | re.MULTILINE)
_CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.DOTALL)
_LINK = re.compile(r"\[(?P<text>[^\]]*)\]\((?P<target>[^()\s]*(?:\([^()\s]*\)[^()\s]*)*)(?:\s+\"[^\"]*\")?\)")
_HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(?P<text>.*?)(?:[ \t]+#+)?[ \t]*$", re.MULTILINE)


def _blank(match: re.Match[str]) -> str:
    """Replace a matched block with blank lines, so the other text keeps its place."""
    return "\n" * match.group(0).count("\n")


def _without_code_blocks(text: str) -> str:
    return _UNCLOSED_FENCE.sub(_blank, _FENCE.sub(_blank, text))


def find_links(text: str) -> list[tuple[str, str]]:
    """Return `(text, target)` for each Markdown link outside fenced code blocks and inline code spans."""
    prose = _CODE_SPAN.sub(lambda m: " " * len(m.group(0)), _without_code_blocks(text))
    return [(m.group("text"), m.group("target")) for m in _LINK.finditer(prose)]


def heading_slugs(text: str) -> list[str]:
    """Return the anchor GitHub gives each heading outside fenced code blocks, in order.

    GitHub lower-cases the heading's text, removes every character that isn't a letter, a digit, a space, a hyphen or
    an underscore (emoji included, which leaves the space after one), turns each space into a hyphen, and adds `-1`,
    `-2` and so on to repeated anchors.
    """
    slugs: list[str] = []
    seen: dict[str, int] = {}
    for match in _HEADING.finditer(_without_code_blocks(text)):
        heading = _LINK.sub(lambda m: m.group("text"), match.group("text"))
        slug = re.sub(r"[^\w\- ]", "", heading.replace("`", "").lower()).replace(" ", "-")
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
        elif target == REPO_URL or target.startswith((REPO_URL + "#", REPO_URL + "/#")):
            path, anchor = "README.md", target.partition("#")[2]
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
    )
    assert heading_slugs(text) == [
        "-quick-start",
        "same",
        "same-1",
        "same-2",
        "the-re-modifier-see-docs",
        "snake_case-and-hyphen",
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
            "[up](../README.md#-quick-start) [outside](../../x.md) [code](`c.md`)\n"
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


def test_the_readme_has_links_to_every_docs_page():
    text = _disk_read("README.md")
    assert text
    linked = {target.partition("#")[0] for _, target in find_links(text)}
    for page in PAGES[1:]:
        assert BLOB_URL + page in linked


def test_the_installation_page_relies_on_the_quick_start_anchor():
    text = _disk_read("README.md")
    assert text
    assert "-quick-start" in heading_slugs(text)
