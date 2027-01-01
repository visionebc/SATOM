"""The "i" beside the title of every screen: three sentences and its manual page.

``app/page_help/pages.json`` says which manual page explains which screen::

    {"appliances.index": "manual-appliances",        # an endpoint
     "wsm.module:files": "manual-web-files",         # ... with a URL argument
     "settings.index#tab-ai": "manual-settings-ai"}  # ... with a tab of the page

``app/page_help/<language>.json`` holds the sentences: ``{page: [purpose, what
is there, what you can do]}``. A language without a page falls back to English.
tests/test_page_help.py fails when a screen has no entry.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

DIR = Path(__file__).resolve().parents[1] / "page_help"
DOCS = Path(__file__).resolve().parents[2] / "docs-center"


@lru_cache(maxsize=None)
def _load(name: str) -> dict:
    try:
        return json.loads((DIR / (name + ".json")).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def pages() -> dict[str, str]:
    return _load("pages")


def _entry(slug: str, lang: str) -> dict | None:
    text = _load(lang).get(slug) or _load("en").get(slug)
    if not text:
        return None
    # A node whose documentation copy is older than its code has no page yet.
    return {"slug": slug, "text": text, "page": (DOCS / (slug + ".html")).is_file()}


def slug_for(endpoint: str, view_args: dict | None = None) -> str | None:
    for value in (view_args or {}).values():
        # The first part of a path: observability_lab.proxy serves many screens.
        hit = pages().get("%s:%s" % (endpoint, str(value).split("/")[0]))
        if hit:
            return hit
    return pages().get(endpoint)


def for_screen(endpoint: str | None, view_args: dict | None, lang: str) -> list[dict]:
    """The help of a screen, then the one of each of its tabs (``pane``)."""
    if not endpoint:
        return []
    out = []
    own = _entry(slug_for(endpoint, view_args) or "", lang)
    if own:
        out.append({**own, "pane": ""})
    mark = endpoint + "#"
    for key, slug in pages().items():
        if key.startswith(mark):
            entry = _entry(slug, lang)
            if entry:
                out.append({**entry, "pane": key[len(mark):]})
    return out
