"""Plugin Studio › Docs -- documentation articles of a plugin (2026-12-16).

The operator: "a section in Plugin Studio where documentation can be added
to the plugin, published with the Documentation Center's format, joined as a
dependency". So:

* An article belongs to ONE app (``StudioAppDoc.app_id``) and an app has any
  number of them, in ``position`` order. It is a dependency of the app: the
  app's Dependencies tab lists it, deleting the app deletes it, and a flow
  app's package carries its PUBLISHED articles (``export`` / ``install``).
* It is written in the Wiki's rich-text editor (Toast UI, ``static/js/
  wiki.js``) and stored as Markdown. The editor autosaves the DRAFT
  (``title``/``body``); Publish copies it to ``published_*``. Readers only
  ever see the published text, rendered by ``wiki_markdown.render`` -- the
  same XSS-closed converter as the Wiki.
* Readers: the node's Documentation Center, section "Plugins on this
  server" (``views.manual``, behind sign-in), shows the articles of the apps
  the reader may use (``studio_apps.can_use``) next to an API page made from
  the app's published form (:func:`api_spec`), so it never goes stale.

Nothing here is published to the public site: a customer's plugin documents
a customer's network.
"""
from __future__ import annotations

import re
from datetime import datetime

from ..extensions import db
from ..models_studio import StudioApp, StudioAppDoc

from .studio_docs_rules import (  # noqa: F401 -- the rules, re-exported
    CENTER, IMAGE_RE, INDEX_PAGE, MAX_BODY, MAX_PER_APP, MAX_TITLE, PAGE_PREFIX, RESERVED,
    SLUG_RE, DocError, clean_body as _clean_body, clean_package, clean_title as _clean_title,
    image_name, images, page_name, page_url, parse_image, parse_page)


class DocConflict(DocError):
    pass


# --------------------------------------------------------------------------- #
#  reading                                                                     #
# --------------------------------------------------------------------------- #
def of_app(app_id: int) -> list[StudioAppDoc]:
    return (StudioAppDoc.query.filter_by(app_id=app_id)
            .order_by(StudioAppDoc.position, StudioAppDoc.id).all())


def published_of(app_id: int) -> list[StudioAppDoc]:
    return [d for d in of_app(app_id) if d.version]


def used_images(app_id: int) -> set[str]:
    """SHA-256 of the pictures the app's articles show, draft or published."""
    return {sha for d in of_app(app_id) for sha in images(d.body) | images(d.published_body)}


def app_with_manual(endpoint, view_args) -> StudioApp | None:
    """The app on the screen (its page or one of its runs) when it has a
    published article: the "i" of that screen opens it."""
    from ..models_studio import StudioAppRun
    args, a = view_args or {}, None
    if endpoint == "apps.page":
        a = StudioApp.query.filter_by(slug=str(args.get("slug") or "")).first()
    elif endpoint == "apps.run_page":
        run = db.session.get(StudioAppRun, args.get("rid"))
        a = db.session.get(StudioApp, run.app_id) if run else None
    return a if a and published_of(a.id) else None


def get(app_id: int, slug: str) -> StudioAppDoc | None:
    return StudioAppDoc.query.filter_by(app_id=app_id, slug=slug).first()


def has_draft(d: StudioAppDoc) -> bool:
    """Unpublished changes (a never-published article is all draft)."""
    return not d.version or d.title != d.published_title or d.body != d.published_body


def rows() -> list[dict]:
    """Plugin Studio › Docs: every article with its app, newest change first."""
    apps = {a.id: a for a in StudioApp.query.all()}
    out = []
    for d in StudioAppDoc.query.order_by(StudioAppDoc.updated_at.desc()).all():
        a = apps.get(d.app_id)
        if a is None:
            continue
        out.append({"doc": d, "app": a, "title": d.title or d.published_title or d.slug,
                    "draft": has_draft(d), "published": d.version})
    return out


# --------------------------------------------------------------------------- #
#  writing                                                                     #
# --------------------------------------------------------------------------- #
def slugify(title: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(title or "").lower()).strip("-")[:40].strip("-")
    return s or "doc"


def _free_slug(app_id: int, base: str) -> str:
    base = slugify(base)
    if get(app_id, base) is None and base not in RESERVED:
        return base
    for i in range(2, 1000):
        s = "%s-%d" % (base[:44], i)
        if get(app_id, s) is None:
            return s
    raise DocError("No free id for this article.")


def create(a: StudioApp, title, body="", by: str = "", *, slug: str = "") -> StudioAppDoc:
    if StudioAppDoc.query.filter_by(app_id=a.id).count() >= MAX_PER_APP:
        raise DocError("An app has at most %d articles." % MAX_PER_APP)
    title = _clean_title(title)
    if slug:
        if not SLUG_RE.match(slug) or slug in RESERVED:
            raise DocError("Article id: lowercase words joined by single -, up to 48 "
                              "characters, not api.")
        if get(a.id, slug) is not None:
            raise DocError("App %s already has an article %s." % (a.slug, slug))
    last = (db.session.query(db.func.max(StudioAppDoc.position))
            .filter(StudioAppDoc.app_id == a.id).scalar())
    d = StudioAppDoc(app_id=a.id, slug=slug or _free_slug(a.id, title), title=title,
                     body=_clean_body(body), position=(last or 0) + 10, draft_rev=1,
                     created_by=by, updated_by=by)
    db.session.add(d)
    db.session.flush()
    return d


def _check_rev(d: StudioAppDoc, base_rev) -> None:
    """Two editors on one article: the later save is refused, not merged."""
    if base_rev in (None, ""):
        return
    try:
        rev = int(base_rev)
    except (TypeError, ValueError):
        raise DocError("Bad draft revision.") from None
    if rev and rev != d.draft_rev:
        raise DocConflict("Someone else saved this article since you opened it. "
                          "Copy your text, reload the page and apply it again.")


def save_draft(d: StudioAppDoc, *, title, body, by: str, base_rev=None,
               position=None) -> StudioAppDoc:
    _check_rev(d, base_rev)
    title, body = _clean_title(title), _clean_body(body)
    if position not in (None, ""):
        try:
            d.position = max(0, min(int(position), 100_000))
        except (TypeError, ValueError):
            raise DocError("Order is a number.") from None
    if (title, body) != (d.title, d.body):
        d.title, d.body = title, body
        d.draft_rev = (d.draft_rev or 0) + 1
        d.updated_by = by
        d.updated_at = datetime.utcnow()
    return d


def publish(d: StudioAppDoc, by: str) -> bool:
    """Release the draft. False when it is what readers already see."""
    if not d.body.strip():
        raise DocError("An empty article cannot be published.")
    if d.version and (d.title, d.body) == (d.published_title, d.published_body):
        return False
    d.published_title, d.published_body = d.title, d.body
    d.version = (d.version or 0) + 1
    d.published_by, d.published_at = by, datetime.utcnow()
    d.from_package = False           # written here now: a package keeps its hands off
    return True


def unpublish(d: StudioAppDoc) -> None:
    """Take it out of the Documentation Center; the text stays as a draft."""
    d.version = 0
    d.published_title, d.published_body, d.published_at = "", "", None


def delete(d: StudioAppDoc) -> None:
    db.session.delete(d)


def delete_for_app(app_id: int) -> int:
    """With the app (SQLite in the tests does not cascade)."""
    return StudioAppDoc.query.filter_by(app_id=app_id).delete(synchronize_session=False)


def copy_to(a: StudioApp, b: StudioApp, by: str) -> int:
    """A clone of ``a`` gets its articles as unpublished drafts."""
    n = 0
    for d in of_app(a.id):
        db.session.add(StudioAppDoc(app_id=b.id, slug=d.slug, position=d.position,
                                    title=d.title, body=d.body, draft_rev=1,
                                    created_by=by, updated_by=by))
        n += 1
    return n


# --------------------------------------------------------------------------- #
#  package (studio_app_package, package_check)                                 #
# --------------------------------------------------------------------------- #
def export(a: StudioApp) -> list[dict]:
    """``app.json`` ``docs``: the PUBLISHED articles (a draft is not done)."""
    return [{"slug": d.slug, "title": d.published_title, "body": d.published_body}
            for d in published_of(a.id)]


def install(a: StudioApp, entries: list[dict], by: str) -> dict:
    """Create the package's articles, published. One that exists is replaced
    only when it came from a package and nobody edited it here since (the
    rule of a package's scripts); otherwise it is kept, with a warning."""
    created, kept, warnings = [], [], []
    for pos, e in enumerate(entries, start=1):
        d = get(a.id, e["slug"])
        if d is None:
            d = create(a, e["title"], e["body"], by, slug=e["slug"])
            d.position = pos * 10
            publish(d, by)
            d.from_package = True
            created.append("article %s" % e["slug"])
        elif (d.published_title, d.published_body) == (e["title"], e["body"]):
            kept.append("article %s: unchanged" % e["slug"])
        elif d.from_package and not has_draft(d):
            d.title, d.body = e["title"], e["body"]
            d.draft_rev = (d.draft_rev or 0) + 1
            publish(d, by)
            d.from_package = True
            created.append("article %s: updated to the package's text" % e["slug"])
        else:
            warnings.append("article %s was edited on this server: kept, the package's text "
                            "is not applied" % e["slug"])
    return {"created": created, "kept": kept, "warnings": warnings}


# --------------------------------------------------------------------------- #
#  the API page of an app (Documentation Center)                               #
# --------------------------------------------------------------------------- #
def api_spec(a: StudioApp) -> dict | None:
    """What a caller needs to run ``a`` through /api/v1, from its PUBLISHED
    form -- the same field description ``GET /api/v1/apps`` returns. None for
    an app that the API cannot run (not a published flow app)."""
    if a.kind != "flow" or a.status != "published" or not a.published:
        return None
    from .studio_docs_rules import api_field
    fields = [api_field(f) for f in (a.published or {}).get("fields") or []]
    example = {}
    for f in fields:
        if f["type"] == "password":
            example[f["name"]] = "<secret>"
        elif f.get("options"):
            example[f["name"]] = f["options"][0]
        elif f.get("default") not in (None, ""):
            example[f["name"]] = f["default"]
        elif f["required"]:
            example[f["name"]] = "<%s>" % f["type"]
    return {"slug": a.slug, "version": int((a.published or {}).get("version") or 0),
            "fields": fields, "example": example,
            "about": "/api/v1/apps/%s" % a.slug, "run": "/api/v1/apps/%s/run" % a.slug,
            "result": "/api/v1/apps/%s/runs/<id>" % a.slug, "list": "/api/v1/apps"}


def reader_apps(user) -> list[StudioApp]:
    """The apps whose documentation ``user`` reads: those they may use that
    have a published article or a published version (the API page).
    ``user`` None = the public reader (plugin docs open to everyone): every
    enabled app."""
    from . import studio_apps as SA
    with_docs = {r[0] for r in db.session.query(StudioAppDoc.app_id)
                 .filter(StudioAppDoc.version > 0).distinct()}
    out = []
    for a in StudioApp.query.order_by(StudioApp.name).all():
        if a.id not in with_docs and api_spec(a) is None:
            continue
        if not a.enabled and (user is None or not SA.is_author(user)):
            continue                    # a disabled plugin is out of every menu
        if user is None or SA.can_use(user, a):
            out.append(a)
    return out
