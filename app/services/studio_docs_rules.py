"""Plugin Studio › Docs: the rules that need no server (services.studio_docs).

What an article id, title and text may be, what an app package's ``"docs"``
may carry, and how the node's Documentation Center names an article's page
-- pure functions: no Flask, no database. The SATOM Builder runs them from
the rules pack (``package_check`` calls :func:`clean_package`) exactly as
this server does on import, so this module must stay importable without the
server (tests/test_rules_pack.py).
"""
from __future__ import annotations

import re

MAX_BODY = 200_000          # the Wiki's own limit
MAX_TITLE = 200
MAX_PER_APP = 30
#: An article id: no "--" (the page name joins app and article with it) and
#: never "api" (the app's API page, made from its form).
SLUG_RE = re.compile(r"^(?!.{49})[a-z0-9]+(?:-[a-z0-9]+)*$")
RESERVED = frozenset({"api"})
#: The node's Documentation Center (/manual/docs-center/, views.manual): the
#: section and its pages. build.py of the Docs Center refuses an article slug
#: starting with "local-", so a published page can never shadow these.
CENTER = "/manual/docs-center/"
INDEX_PAGE = "local-plugins.html"
PAGE_PREFIX = "local-plugin-"
_APP_SLUG_RE = re.compile(r"^[a-z0-9_-]{2,48}$")
#: A picture of an article is an image of its app (``assets/<sha256>.<ext>``,
#: the member an app package already carries for a design), named like the
#: member so the same text works here and in the package. PNG or WebP only.
IMAGE_RE = re.compile(r"\bassets/([0-9a-f]{64})\.(png|webp)\b")
_ASSET_REF = re.compile(r"!\[[^\]]*\]\(\s*<?(assets/[^)\s>]*)")


def page_name(app_slug: str, doc_slug: str = "") -> str:
    return "%s%s%s.html" % (PAGE_PREFIX, app_slug, ("--" + doc_slug) if doc_slug else "")


def page_url(app_slug: str, doc_slug: str = "") -> str:
    return CENTER + page_name(app_slug, doc_slug)


def parse_page(name: str) -> tuple[str, str] | None:
    """``(app_slug, doc_slug)`` of a page name (``doc_slug`` "" = the app's
    page, "api" = its API page); None when it is not one of ours."""
    if not name.startswith(PAGE_PREFIX) or not name.endswith(".html"):
        return None
    stem = name[len(PAGE_PREFIX):-5]
    app, doc = (stem.rsplit("--", 1) if "--" in stem else (stem, ""))
    if not _APP_SLUG_RE.match(app) or (doc and not SLUG_RE.match(doc)):
        return None
    return app, doc


def images(body) -> set[str]:
    """The SHA-256 of every picture the text shows."""
    return {m.group(1) for m in IMAGE_RE.finditer(str(body or ""))}


def image_name(app_slug: str, sha: str, ext: str) -> str:
    """A picture's file name in the Documentation Center (no article id has 64
    characters, so it never meets a page name)."""
    return "%s%s--%s.%s" % (PAGE_PREFIX, app_slug, sha, ext)


def parse_image(name: str) -> tuple[str, str] | None:
    """``(app_slug, sha256)`` of a picture's file name, or None."""
    m = re.match(r"^%s([a-z0-9_-]{2,48})--([0-9a-f]{64})\.(?:png|webp)$" % PAGE_PREFIX, name)
    return (m.group(1), m.group(2)) if m else None


class DocError(ValueError):
    pass


def clean_title(title) -> str:
    t = " ".join(str(title or "").split())
    if not t:
        raise DocError("A title is required.")
    if len(t) > MAX_TITLE:
        raise DocError("The title is at most %d characters." % MAX_TITLE)
    return t


def clean_body(body) -> str:
    b = str(body or "").replace("\r\n", "\n")
    if len(b) > MAX_BODY:
        raise DocError("The text is at most %d characters." % MAX_BODY)
    return b


def clean_package(raw, members=None) -> tuple[list[dict], list[tuple[str, str]]]:
    """``(entries, problems)`` of a package's ``docs``; a problem is
    ``(where, message)``. *members*: the names of the package's files, when a
    picture an article shows must be one of them."""
    if raw in (None, ""):
        return [], []
    if not isinstance(raw, list):
        return [], [("docs", "docs must be a list")]
    out, problems, seen = [], [], set()
    if len(raw) > MAX_PER_APP:
        problems.append(("docs", "an app carries at most %d articles" % MAX_PER_APP))
    for i, it in enumerate(raw[:MAX_PER_APP]):
        where = "docs[%d]" % i
        if not isinstance(it, dict):
            problems.append((where, "each article is an object"))
            continue
        slug = str(it.get("slug") or "")
        if not SLUG_RE.match(slug) or slug in RESERVED:
            problems.append((where, "slug: lowercase words joined by single -, up to 48 "
                                    "characters, not api"))
            continue
        where = "docs[%s]" % slug
        if slug in seen:
            problems.append((where, "article %s is listed twice" % slug))
            continue
        seen.add(slug)
        try:
            title, body = clean_title(it.get("title")), clean_body(it.get("body"))
        except DocError as exc:
            problems.append((where, str(exc)))
            continue
        if not body.strip():
            problems.append((where, "the article has no text"))
            continue
        for ref in _ASSET_REF.findall(body):
            if not IMAGE_RE.fullmatch(ref):
                problems.append((where, "picture %s: a picture is assets/<sha256>.webp or .png"
                                 % ref[:90]))
            elif members is not None and ref not in members:
                problems.append((where, "picture %s is not in the package" % ref))
        out.append({"slug": slug, "title": title, "body": body})
    return out, problems


def api_field(f: dict) -> dict:
    """What a caller needs to fill one input of an app's form: ``options`` of a
    ``select`` (the only values accepted), the console list a
    ``satom_select`` draws from (``source``), the help text and the default --
    never a password's. ``GET /api/v1/apps`` returns exactly this
    (api_v1.apps), and the app's API page in the Documentation Center is
    made from it (services.plugin_docs_center), so the two never disagree."""
    kind = f.get("type") or "text"
    out = {"name": f.get("name"), "label": f.get("label") or f.get("name"),
           "type": kind, "required": bool(f.get("required")), "help": f.get("help") or ""}
    if kind != "password":
        out["default"] = f.get("default") if f.get("default") is not None else ""
    if kind == "select":
        out["options"] = [o.strip() for o in str(f.get("options") or "").splitlines() if o.strip()]
    if kind == "satom_select":
        out["source"] = f.get("source") or ""
    return out
