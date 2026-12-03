"""The docs site hook that adds a "source" link to every API heading.

``site/hooks.py`` is loaded by MkDocs, not imported as a package, so the
tests load it from its path. The fixtures are a slice of the built
``api/models`` page: one copy as mkdocstrings renders it and one as the
site ships it, with the links the hook added before its regex was
hardened.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "site_hooks"

pytest.importorskip("mkdocs")

# The pattern the hook used before the hardening, kept as the reference the
# new one has to agree with on well-formed headings
_OLD_HEADING = re.compile(
    r'(<h(\d) id="(cloudg(?:\.[A-Za-z_]\w*)+)" class="doc doc-heading">)(.*?)(</h\2>)', re.S
)
_LINK = (
    '<a class="doc-source-link" href="{url}" title="View the source on GitHub"'
    ' rel="noopener">source</a>'
)


@pytest.fixture(scope="module")
def hooks():
    spec = importlib.util.spec_from_file_location("cloudg_site_hooks", REPO / "site" / "hooks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fake_urls(hooks, monkeypatch):
    """Point every dotted path at a predictable URL (or none, if listed)."""
    missing: set[str] = set()

    def source_url(path: str) -> str:
        return "" if path in missing else f"https://src.example/{path}"

    monkeypatch.setattr(hooks, "_source_url", source_url)
    return missing


def _heading(path: str, body: str = "<code>x</code>", level: int = 3) -> str:
    return f'<h{level} id="{path}" class="doc doc-heading">{body}</h{level}>'


def _linked(path: str, body: str = "<code>x</code>", level: int = 3) -> str:
    link = _LINK.format(url=f"https://src.example/{path}")
    return f'<h{level} id="{path}" class="doc doc-heading">{body}{link}</h{level}>'


def _old_output(html: str) -> str:
    """What the hook produced with the old regex, using the fake URLs."""

    def add(m: re.Match) -> str:
        link = _LINK.format(url=f"https://src.example/{m.group(3)}")
        return m.group(1) + m.group(4) + link + m.group(5)

    return _OLD_HEADING.sub(add, html)


# -- real headings ---------------------------------------------------------


def test_built_page_headings_get_the_same_links_as_before(hooks, monkeypatch):
    rendered = (FIXTURES / "models_headings.html").read_text(encoding="utf-8")
    shipped = (FIXTURES / "models_headings_linked.html").read_text(encoding="utf-8")
    # The URL each heading got in the real build, keyed by its id
    urls = {}
    for m in re.finditer(r'<h\d id="([^"]+)" class="doc doc-heading">', shipped):
        urls[m.group(1)] = re.search(r'doc-source-link" href="([^"]+)"', shipped[m.end() :])[1]
    assert len(urls) == 11
    monkeypatch.setattr(hooks, "_source_url", lambda path: urls[path])
    assert hooks.on_page_content(rendered, page=None, config=None, files=None) == shipped


def test_built_page_headings_match_old_regex(hooks):
    rendered = (FIXTURES / "models_headings.html").read_text(encoding="utf-8")
    old = [m.groups() for m in _OLD_HEADING.finditer(rendered)]
    new = [m.groups() for m in hooks._DOC_HEADING.finditer(rendered)]
    assert new == old
    assert len(new) == 11


# -- well-formed headings, old and new agree -------------------------------


@pytest.mark.parametrize(
    "html",
    [
        _heading("cloudg.Thing"),
        _heading("cloudg.a.b.c_d.E9", level=1),
        _heading("cloudg._private.x", level=6),
        _heading("cloudg.mod.naïve"),  # \w is unicode after an ASCII first letter
        _heading("cloudg.x", body=""),
        _heading("cloudg.x", body="\n  <code>multi\nline</code>\n<span>s</span>\n"),
        _heading("cloudg.x", body='<a href="#cloudg.x" class="headerlink">&para;</a>'),
        _heading("cloudg.x", body="a <hr> rule and <header>tags</header>"),
        _heading("cloudg.a") + "<p>between</p>" + _heading("cloudg.b", level=4),
        "<p>no headings at all</p>",
    ],
)
def test_well_formed_headings_match_old_output(hooks, fake_urls, html):
    page = html + '<!-- class="doc doc-heading" -->'
    assert hooks.on_page_content(page, None, None, None) == _old_output(page)


def test_heading_gets_link_before_closing_tag(hooks, fake_urls):
    html = _heading("cloudg.api.CloudGEngine", level=2)
    out = hooks.on_page_content(html, None, None, None)
    assert out == _linked("cloudg.api.CloudGEngine", level=2)


def test_heading_without_source_is_left_alone(hooks, fake_urls):
    fake_urls.add("cloudg.gone")
    html = _heading("cloudg.gone") + _heading("cloudg.here")
    out = hooks.on_page_content(html, None, None, None)
    assert out == _heading("cloudg.gone") + _linked("cloudg.here")


def test_page_without_doc_headings_returned_as_is(hooks, fake_urls):
    html = "<h2 id='cloudg.x'>plain</h2>"
    assert hooks.on_page_content(html, None, None, None) is html


# -- things that are not API headings --------------------------------------


@pytest.mark.parametrize(
    "html",
    [
        _heading("cloudg"),  # needs at least one dotted part
        _heading("cloudgx.y"),
        _heading("cloudg..y"),
        _heading("cloudg.1abc"),
        _heading("cloudg.y."),
        _heading("other.module"),
        _heading("cloudg.x", level=7),
        _heading("cloudg.x", level=0),
        '<h3 id="cloudg.x" class="doc">body</h3>',
        '<h3 id="cloudg.x" class="doc doc-heading">no close',
        '<h3 id="cloudg.x" class="doc doc-heading">wrong close</h4>',
        "",
    ],
)
def test_non_matching_markup_is_unchanged(hooks, fake_urls, html):
    page = html + '<!-- class="doc doc-heading" -->'
    assert hooks.on_page_content(page, None, None, None) == page


def test_unclosed_heading_does_not_swallow_the_next_one(hooks, fake_urls):
    # The old lazy match ran on into the next heading's closing tag and put
    # the link there; the body now stops at the next heading tag instead
    broken = '<h3 id="cloudg.broken" class="doc doc-heading">no close '
    page = broken + _heading("cloudg.ok")
    assert hooks.on_page_content(page, None, None, None) == broken + _linked("cloudg.ok")


# -- inputs that used to be slow -------------------------------------------


def test_many_unclosed_headings(hooks, fake_urls):
    page = '<h3 id="cloudg.a.b" class="doc doc-heading"><code>x</code> ' * 20000
    assert hooks.on_page_content(page, None, None, None) == page


def test_many_unclosed_headings_then_a_real_one(hooks, fake_urls):
    junk = '<h2 id="cloudg.a" class="doc doc-heading">' * 20000
    page = junk + _heading("cloudg.last")
    assert hooks.on_page_content(page, None, None, None) == junk + _linked("cloudg.last")


def test_very_long_dotted_id_without_closing_quote(hooks, fake_urls):
    page = '<h3 id="cloudg' + ".a_b9" * 50000 + ' class="doc doc-heading">x</h3>'
    assert hooks.on_page_content(page, None, None, None) == page


def test_very_long_dotted_id_still_links(hooks, fake_urls):
    path = "cloudg" + ".part" * 5000
    out = hooks.on_page_content(_heading(path), None, None, None)
    assert out == _linked(path)


def test_body_full_of_angle_brackets_without_close(hooks, fake_urls):
    page = '<h3 id="cloudg.x" class="doc doc-heading">' + "<b" * 100000
    assert hooks.on_page_content(page, None, None, None) == page


def test_huge_body_still_links(hooks, fake_urls):
    body = "<span>" + "y" * 200000 + "</span>" + "<i>z</i>" * 20000
    out = hooks.on_page_content(_heading("cloudg.big", body=body), None, None, None)
    assert out == _linked("cloudg.big", body=body)
