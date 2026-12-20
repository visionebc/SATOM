"""Sort the Administrator group into alphabetical sections.

Operator, 2026-10-14: "group the Administrator section and sort the groups and
the entries of each group alphabetically". The order is alphabetical in the
language the console is drawn in, so it is computed from the RENDERED labels
here, not typed into the template: an order written by hand in English is a
random order in German, Spanish, French or Italian.

The template captures each section as one HTML chunk, built from the same
partials and the same permission and ADOM conditions as before. This module
splits a chunk into its entries (live links and the disabled entries drawn by
``partials/_nav_off.html``), sorts them by label and drops sections with no
entry left, so a profile never sees an empty toggle. Which section is open is
still derived from the markup by :mod:`app.nav_state`.
"""
from __future__ import annotations

import re
import unicodedata

from markupsafe import Markup

#: Start of one sidebar entry: a live link or a disabled ``<span>``. The
#: label inside a disabled entry is a bare ``<span>`` with no class, so it is
#: never taken for the start of another entry.
_ENTRY = re.compile(r'<(?:a|span)\s+class="fw-nav-item[\s"]')
_LABEL = re.compile(r"<span>([^<]+)</span>")


def sort_key(label: str) -> str:
    """Case- and accent-insensitive key: "Über" sorts with "U", not after "Z"."""
    text = Markup(label).unescape()
    text = unicodedata.normalize("NFKD", text)
    return "".join(c for c in text if not unicodedata.combining(c)).casefold()


def split_entries(html: str) -> list[str]:
    """The entries of *html*, one string each, in their original order."""
    html = str(html or "")
    starts = [m.start() for m in _ENTRY.finditer(html)]
    return [html[a:b].strip() for a, b in zip(starts, starts[1:] + [len(html)])]


def label_of(entry: str) -> str:
    m = _LABEL.search(entry)
    return m.group(1).strip() if m else ""


def sorted_entries(html, *blocks) -> Markup:
    """The entries of *html* plus each whole *block*, sorted by label.

    A block is a subgroup drawn as one item (Automation's API ▸): it is
    sorted by its toggle's label and never split into its own entries. Empty
    blocks are dropped. Used by Automation (operator, 2026-10-23: its entries
    alphabetical), with the same key as the Administrator sections.
    """
    items = split_entries(html) + [str(b).strip() for b in blocks if str(b or "").strip()]
    return Markup("\n".join(sorted(items, key=lambda e: sort_key(label_of(e)))))


def sections(specs) -> list[dict]:
    """``[(title, icon, key, html[, pinned...]), ...]`` → the non-empty
    sections, sorted.

    ``key`` is the stable ``data-nav-subgroup`` name (English): the sidebar
    script remembers open subgroups under it, so it must not change with the
    language the way ``title`` does. Each ``pinned`` chunk is kept whole and
    in the given order AFTER the sorted entries (SI-0037/0038, operator: the
    Access sub-menus Apps and Users, and Audit Log right below Database).
    """
    out = []
    for spec in specs:
        title, icon, key, html = spec[:4]
        pinned = [str(b).strip() for b in spec[4:] if str(b or "").strip()]
        entries = sorted(split_entries(html), key=lambda e: sort_key(label_of(e))) + pinned
        if not entries:
            continue
        if icon is None:
            # A single entry drawn at section level (Change Management Types,
            # operator 2026-10-25): sorted among the sections by its own label,
            # never wrapped in a toggle of one.
            out.append({"title": label_of(entries[0]) or title, "icon": None,
                        "key": key, "entry": Markup(entries[0]), "items": []})
            continue
        out.append({"title": title, "icon": icon, "key": key,
                    "items": [Markup(e) for e in entries]})
    return sorted(out, key=lambda s: sort_key(str(s["title"])))
