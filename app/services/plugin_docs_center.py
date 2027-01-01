"""The node's Documentation Center, section "Plugins on this server"
(2026-12-16, Plugin Studio › Docs).

The Documentation Center is a static build (docs-center/, views.manual) made
when a release is cut; a plugin written on THIS server cannot be in it. So
its pages are made here, at request time, from the published articles of
:mod:`studio_docs`, inside the Center's own shell: the vendored
``docs-center/index.html`` with its title, sidebar and main replaced. Same
stylesheet, same search box, same relative links -- the pages live in the
same directory (``/manual/docs-center/local-plugin*.html``).

Unlike the rest of /manual/ these pages are NOT public by default: a plugin
documents a customer's network. views.manual sends a visitor without a
session to sign in, and a reader sees only the apps they may use
(``studio_apps.can_use``). An administrator may open them to everyone
(Settings > Access Control, :func:`is_public`, off by default): then every
reader, signed in or not, sees every enabled plugin with documentation.
The article text goes through ``wiki_markdown.render`` (raw HTML is text,
unsafe link targets dropped); every other string is escaped here.

Pages: ``local-plugins.html`` (every plugin the reader may use),
``local-plugin-<app>.html`` (its articles and API page),
``local-plugin-<app>--<article>.html`` and ``local-plugin-<app>--api.html``
(made from the app's PUBLISHED form, :func:`studio_docs.api_spec`, so it
never goes stale).
"""
from __future__ import annotations

import json
import re

from markupsafe import Markup, escape

from . import api_gateway as GW
from . import doc_publication as pubdoc
from . import studio_docs as SD

_SIDE_HOME = re.compile(r'(<a class="dc-side-home)( active)?(" href="index.html">[^<]*</a>)')
_TITLE = re.compile(r"<title>.*?</title>", re.S)
_DESC = re.compile(r'<meta name="description" content="[^"]*">')
_MAIN = re.compile(r'(<main class="dc-main" id="dc-main">).*?(</main>)', re.S)
_LAYOUT = '<div class="dc-layout">'
_HEADING = re.compile(r'<h([23]) id="([^"]+)">(.*?)</h\1>', re.S)
_TABLE = re.compile(r"(<table>.*?</table>)", re.S)
_IMG = re.compile(r'<img ([^>]*?)src="(assets/([0-9a-f]{64})\.(png|webp))"[^>]*>')

GROUP_TITLE = "Plugins on this server"
GROUP_ICON = "🧩"
#: app_settings key: "1" = these pages need no sign-in (replicated to a2).
PUBLIC_KEY = "docs.plugins_public"


class NotFound(LookupError):
    pass


def is_public() -> bool:
    """Whether the pages are open without a session. Off unless set to "1";
    an unreadable setting is off (closed is the safe side)."""
    try:
        from ..models import AppSetting
        return AppSetting.get(PUBLIC_KEY) == "1"
    except Exception:  # noqa: BLE001
        return False


def set_public(on: bool) -> None:
    from ..models import AppSetting
    AppSetting.set(PUBLIC_KEY, "1" if on else "0")


# --------------------------------------------------------------------------- #
#  the static pages: one link to the section                                   #
# --------------------------------------------------------------------------- #
def link_into(html: str) -> str:
    """Add "Plugins on this server" under Overview in a Center page's sidebar
    (the static build does not know this server's plugins)."""
    link = ('<a class="dc-side-home" href="%s" data-local-plugins>%s %s</a>'
            % (SD.INDEX_PAGE, GROUP_ICON, GROUP_TITLE))
    return _SIDE_HOME.sub(lambda m: m.group(0) + link, html, count=1)


# --------------------------------------------------------------------------- #
#  shell                                                                       #
# --------------------------------------------------------------------------- #
def _shell() -> str:
    return (pubdoc.DOCS_CENTER_DIR / "index.html").read_text(encoding="utf-8")


def _sidebar_group(apps: list, docs_by_app: dict, active: str) -> str:
    items = ['<li><a class="dc-lnk%s" href="%s">All plugins</a></li>'
             % (" active" if active == SD.INDEX_PAGE else "", SD.INDEX_PAGE)]
    for a in apps:
        page = SD.page_name(a.slug)
        sub = []
        # Only the open app unfolds its pages: 40 apps x (articles + API)
        # made the sidebar a wall of "API" links (seen on a1, 2026-12-16).
        if SD.parse_page(active) and SD.parse_page(active)[0] == a.slug:
            sub = [(SD.page_name(a.slug, d.slug), d.published_title)
                   for d in docs_by_app[a.id]]
            if SD.api_spec(a) is not None:
                sub.append((SD.page_name(a.slug, "api"), "API"))
        items.append('<li><a class="dc-lnk%s" href="%s">%s</a>'
                     % (" active" if active == page else "", page, escape(a.name)))
        if sub:
            items.append('<ul class="dc-sub">' + "".join(
                '<li><a class="dc-lnk%s" href="%s">%s</a></li>'
                % (" active" if active == p else "", p, escape(t)) for p, t in sub) + "</ul>")
        items.append("</li>")
    return ('<div class="dc-grp open" data-grp="local-plugins"><button type="button" '
            'class="dc-grp-h" aria-expanded="true"><span class="dc-grp-i">%s</span><span>%s'
            '</span><span class="dc-chev">▸</span></button><ul>%s</ul></div>'
            % (GROUP_ICON, GROUP_TITLE, "".join(items)))


def _page(*, title: str, desc: str, main: str, side: str, toc: list) -> str:
    html = _shell()
    html = _TITLE.sub(lambda m: "<title>%s — SATOM Documentation</title>" % escape(title),
                      html, count=1)
    html = _DESC.sub(lambda m: '<meta name="description" content="%s">' % escape(desc),
                     html, count=1)
    # Overview is not the active page here; the plugin group goes right under it.
    html = _SIDE_HOME.sub(lambda m: m.group(1) + m.group(3) + side, html, count=1)
    html = _MAIN.sub(lambda m: m.group(1) + main + m.group(2), html, count=1)
    if toc:
        items = "".join('<li class="lv%s"><a href="#%s">%s</a></li>' % (lv, hid, text)
                        for lv, hid, text in toc)
        html = html.replace(_LAYOUT, '<div class="dc-layout has-toc">', 1).replace(
            "</main>", '</main>\n  <aside class="dc-toc" aria-label="On this page"><p '
            'class="dc-toc-h">On this page</p><ul>%s</ul></aside>' % items, 1)
    return html


def _crumbs(*parts) -> str:
    out = ['<a href="index.html">Documentation</a>']
    for href, label in parts[:-1]:
        out.append('<a href="%s">%s</a>' % (href, escape(label)))
    out.append('<span aria-current="page">%s</span>' % escape(parts[-1][1]))
    return ('<nav class="dc-crumbs" aria-label="Breadcrumb">%s</nav>'
            % ' <span class="sep">→</span> '.join(out))


def _head(title, lead, meta=()) -> str:
    rows = "".join('<div class="dc-meta-row"><span class="dc-meta-k">%s</span>%s</div>'
                   % (k, v) for k, v in meta)
    return ('<header class="dc-head"><h1>%s</h1><p class="dc-lead">%s</p>%s</header>'
            % (escape(title), escape(lead), ('<div class="dc-meta">%s</div>' % rows) if rows else ""))


def _cards(heading: str, cards: list) -> str:
    if not cards:
        return ""
    return ('<section class="dc-related"><h2 class="dc-rel-h">%s</h2><div class="dc-rel-grid">%s'
            '</div></section>' % (escape(heading), "".join(
                '<a class="dc-rel" href="%s"><b>%s</b><span>%s</span></a>'
                % (href, escape(t), escape(d)) for href, t, d in cards)))


def _callout(kind: str, icon: str, title: str, body: str) -> str:
    return ('<div class="dc-co dc-co-%s"><p class="dc-co-title"><span class="dc-co-ico">%s'
            '</span>%s</p>%s</div>' % (kind, icon, escape(title), body))


def _excerpt(md: str, n: int = 160) -> str:
    from . import wiki_markdown as wmd
    return wmd.plain_excerpt(md, n)


# --------------------------------------------------------------------------- #
#  pages                                                                       #
# --------------------------------------------------------------------------- #
def render(user, name: str) -> str:
    """The page ``name`` for ``user``; NotFound for a page that does not exist
    or an app the user may not use (the same answer: its name is not theirs
    to learn)."""
    apps = SD.reader_apps(user)
    docs_by_app = {a.id: SD.published_of(a.id) for a in apps}
    if name == SD.INDEX_PAGE:
        return _index(apps, docs_by_app)
    parsed = SD.parse_page(name)
    if parsed is None:
        raise NotFound(name)
    app_slug, doc_slug = parsed
    a = next((x for x in apps if x.slug == app_slug), None)
    if a is None:
        raise NotFound(name)
    side = _sidebar_group(apps, docs_by_app, name)
    if not doc_slug:
        return _app_page(a, docs_by_app[a.id], side)
    if doc_slug == "api":
        spec = SD.api_spec(a)
        if spec is None:
            raise NotFound(name)
        return _api_page(a, spec, docs_by_app[a.id], side)
    d = next((x for x in docs_by_app[a.id] if x.slug == doc_slug), None)
    if d is None:
        raise NotFound(name)
    return _article_page(a, d, docs_by_app[a.id], side)


def image(user, name: str):
    """The picture ``name`` (``StudioAppAsset``) of a PUBLISHED article, under
    the rule of the article's page; an image of the app's design that no
    article shows is not here."""
    from . import studio_design as D
    app_slug, sha = SD.parse_image(name)
    a = next((x for x in SD.reader_apps(user) if x.slug == app_slug), None)
    if a is None or not any(sha in SD.images(d.published_body) for d in SD.published_of(a.id)):
        raise NotFound(name)
    row = D.get_asset(a.id, sha)
    if row is None or row.mime not in ("image/png", "image/webp"):
        raise NotFound(name)
    return row


def _index(apps, docs_by_app) -> str:
    side = _sidebar_group(apps, docs_by_app, SD.INDEX_PAGE)
    cards = []
    for a in apps:
        n = len(docs_by_app[a.id])
        what = "%d article%s" % (n, "" if n == 1 else "s")
        if SD.api_spec(a) is not None:
            what += " · API"
        cards.append((SD.page_name(a.slug), a.name,
                      "%s — %s" % (what, a.description) if a.description else what))
    main = (_crumbs((SD.INDEX_PAGE, GROUP_TITLE))
            + _head(GROUP_TITLE, "The documentation of the Plugin Studio apps you may use on "
                    "this server: the articles their authors published and an API page SATOM "
                    "makes from each app's published form.")
            + '<article class="dc-doc">'
            + ("" if cards else "<p>No plugin you may use has documentation yet. Authors write "
               "it in Plugin Studio › Docs.</p>")
            + _callout("note", "🔒", "Only on this server",
                       "<p>These pages are made by this SATOM from its own plugins. They are "
                       "not on the public site and need a sign-in; you see the plugins you may "
                       "use.</p>")
            + "</article>" + _cards("Plugins", cards))
    return _page(title=GROUP_TITLE, desc="Documentation of the plugins on this server.",
                 main=main, side=side, toc=[])


def _app_meta(a) -> list:
    pub = a.published or {}
    meta = [("🧩 Plugin", "<code>%s</code>" % escape(a.slug)
             + (" · version %d" % int(pub.get("version") or 0) if pub.get("version") else "")
             + (" · package %s" % escape(a.pkg_version) if a.pkg_version else ""))]
    meta.append(("📍 Where", "Operations → Plugins → %s%s" % (
        (escape(a.menu_group) + " → ") if a.menu_group else "", escape(a.name))))
    return meta


def _app_page(a, docs, side) -> str:
    cards = [(SD.page_name(a.slug, d.slug), d.published_title, _excerpt(d.published_body))
             for d in docs]
    if SD.api_spec(a) is not None:
        cards.append((SD.page_name(a.slug, "api"), "API",
                      "Run %s from another system: token, call, fields and an example." % a.name))
    main = (_crumbs((SD.INDEX_PAGE, GROUP_TITLE), (SD.page_name(a.slug), a.name))
            + _head(a.name, a.description or "Plugin Studio app.", _app_meta(a))
            + ('<article class="dc-doc"><p>This plugin has no article yet.</p></article>'
               if not cards else "")
            + _cards("Documentation", cards))
    return _page(title=a.name, desc=a.description or a.name, main=main, side=side, toc=[])


def _prev_next(a, docs, current: str) -> str:
    pages = [(SD.page_name(a.slug, d.slug), d.published_title) for d in docs]
    if SD.api_spec(a) is not None:
        pages.append((SD.page_name(a.slug, "api"), "API"))
    idx = next((i for i, (p, _t) in enumerate(pages) if p == current), None)
    if idx is None:
        return ""
    out = []
    if idx > 0:
        out.append('<a class="dc-pn-prev" href="%s"><span>← Previous</span><b>%s</b></a>'
                   % (pages[idx - 1][0], escape(pages[idx - 1][1])))
    if idx + 1 < len(pages):
        out.append('<a class="dc-pn-next" href="%s"><span>Next →</span><b>%s</b></a>'
                   % (pages[idx + 1][0], escape(pages[idx + 1][1])))
    return '<nav class="dc-pn">%s</nav>' % "".join(out) if out else ""


def _article_html(d, image_url) -> str:
    """The published text, its pictures (``image_url(sha, ext)``) opening in
    full size on a click."""
    from . import wiki_markdown as wmd

    def shot(m):
        url = escape(image_url(m.group(3), m.group(4)))
        return ('<a class="dc-shot" href="%s" target="_blank" rel="noopener">%s</a>'
                % (url, m.group(0).replace(m.group(2), url)))
    body = _TABLE.sub(r'<div class="dc-table">\1</div>', str(wmd.render(d.published_body)))
    return _IMG.sub(shot, body)


def portal_article(a, d) -> str:
    """The article for somebody who has only their apps (no Documentation
    Center): the pictures come with the app, a link to another plugin's page
    opens that plugin's own article, any other link of the Center is text."""
    from flask import url_for
    html = _article_html(d, lambda sha, _ext: url_for("apps.asset", slug=a.slug, sha=sha))
    html = re.sub(r'href="plugin-([a-z0-9-]+)\.html(?:#[^"]*)?"',
                  lambda m: 'href="%s"' % url_for("apps.manual", slug=m.group(1)), html)
    return re.sub(r'<a href="[a-z0-9-]+\.html(?:#[^"]*)?"[^>]*>(.*?)</a>', r"\1", html)


def _article_page(a, d, docs, side) -> str:
    body = _article_html(d, lambda sha, ext: SD.image_name(a.slug, sha, ext))
    toc = [(lv, escape(hid), escape(Markup(text).striptags()))
           for lv, hid, text in _HEADING.findall(body)]
    when = d.published_at.strftime("%Y-%m-%d") if d.published_at else ""
    meta = _app_meta(a)[:1] + [("📄 Version", "%d · published %s%s" % (
        d.version, escape(when), (" by %s" % escape(d.published_by)) if d.published_by else ""))]
    name = SD.page_name(a.slug, d.slug)
    main = (_crumbs((SD.INDEX_PAGE, GROUP_TITLE), (SD.page_name(a.slug), a.name),
                    (name, d.published_title))
            + _head(d.published_title, _excerpt(d.published_body, 200), meta)
            + '<article class="dc-doc">%s</article>' % body
            + _prev_next(a, docs, name))
    return _page(title="%s — %s" % (d.published_title, a.name),
                 desc=_excerpt(d.published_body, 200), main=main, side=side, toc=toc)


def _gateway_note(a) -> str:
    """Whether another network reaches it, from Settings > API Gateway."""
    cfg = GW.current()
    if not cfg.get("enabled"):
        return ("<p>Now it answers only inside your network: the API Gateway is off. See "
                '<a href="manual-api-gateway.html">API Gateway</a>.</p>')
    if not cfg.get("own_rules"):
        return ("<p>From another network it is reachable with the rest of the API, under one rule "
                "for all.</p>" if cfg.get("publish_api") else "<p>It is closed from other networks.</p>")
    if a.slug not in cfg["plugins"]:
        return ("<p>It is <b>closed</b> from other networks. An administrator opens it in "
                "Settings › System › API Gateway › Plugins.</p>")
    return ("<p>It is <b>open</b> from other networks through the FortiWeb: %d calls a second of one "
            "address (the FortiWeb stops the rest) and %d runs a minute of one token (SATOM answers 429 to the rest).</p>"
            % (GW.plugin_limit(a.slug, "rps", cfg), GW.plugin_limit(a.slug, "runs", cfg)))


def _api_page(a, spec, docs, side) -> str:
    rows = []
    for f in spec["fields"]:
        accepts = Markup("")                    # built from escaped parts only
        if f.get("options"):
            accepts = Markup("one of ") + Markup(", ").join(
                Markup("<code>%s</code>") % o for o in f["options"])
        elif f.get("source"):
            accepts = Markup("a value from the console list <code>%s</code>") % f["source"]
        default = f.get("default")
        rows.append("<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                    "<td>%s</td></tr>" % (
                        escape(f["name"]), escape(f["label"]), escape(f["type"]),
                        "yes" if f["required"] else "no",
                        ("<code>%s</code>" % escape(default)) if default not in (None, "") else "—",
                        escape(f.get("help") or "") + ((Markup(" ") + accepts) if accepts else "")))
    table = ('<div class="dc-table"><table><thead><tr><th>Field</th><th>Label</th><th>Type</th>'
             '<th>Required</th><th>Default</th><th>Help</th></tr></thead><tbody>%s</tbody>'
             '</table></div>' % "".join(rows)) if rows else "<p>The form has no field.</p>"
    body_json = json.dumps({"inputs": spec["example"], "armed": False}, indent=2,
                           ensure_ascii=False)
    base = escape(GW.public_base())     # the name of THIS installation
    curl_run = ("curl -sS -X POST %s%s \\\n  -H 'Authorization: Bearer &lt;token&gt;' \\\n"
                "  -H 'Content-Type: application/json' \\\n  -d '%s'"
                % (base, escape(spec["run"]), escape(json.dumps(
                    {"inputs": spec["example"], "armed": False}, ensure_ascii=False))))
    curl_get = ("curl -sS %s%s \\\n  -H 'Authorization: Bearer &lt;token&gt;'"
                % (base, escape(spec["result"])))
    sections = [
        ('address', 'Its address', '<p>Everything of this plugin, and nothing else, is below '
         '<code>%s%s/</code>. A FortiWeb in front of SATOM can give it its own rule.</p>%s'
         % (base, escape(spec["about"]), _gateway_note(a))),
        ('what', 'What you need', '<ul><li>An <a href="api-tokens.html">API token</a> of a user '
         'who may use <b>%s</b>, bound to an ADOM the app is drawn in, with the <code>write</code> '
         'scope to run it.</li><li>The app <b>granted</b> to the token (API Tokens › Grant apps). '
         'The grant is bound to the published version: after a new version it pauses until an '
         'administrator approves it again. A <b>personal token</b> needs no grant.</li><li>To let a run write to devices, '
         '<code>"armed": true</code> and the <code>app_arm</code> capability on the token. '
         'Without it the run records its write steps instead of executing them.</li></ul>'
         % escape(a.name)),
        ('fields', 'Fields (inputs)', '<p>The published form, version %d. A <code>select</code> '
         'accepts only its options; a password is never echoed back.</p>%s'
         % (spec["version"], table)),
        ('run', 'Run it', '<p><code>POST %s</code> with this body:</p><pre><code>%s</code></pre>'
         '<pre><code>%s</code></pre><p>The answer is <code>202</code> with the run '
         '<code>id</code> and its <code>status_url</code>.</p>'
         % (escape(spec["run"]), escape(body_json), curl_run)),
        ('poll', 'Read the result', '<p><code>GET %s</code> until '
         '<code>status</code> is <code>done</code> or <code>failed</code>: it returns the inputs '
         '(passwords masked), the outputs and every step. Ask every few seconds, not faster.</p>'
         '<pre><code>%s</code></pre>' % (escape(spec["result"]), curl_get)),
        ('list', 'Discover it', '<p><code>GET %s</code> gives these fields and whether the token '
         'may run it (<code>granted</code>). <code>GET %s</code> gives the same for every app the '
         'token may see.</p>' % (escape(spec["about"]), escape(spec["list"]))),
        ('errors', 'Errors', '<div class="dc-table"><table><thead><tr><th>Status</th><th>Code'
         '</th><th>Meaning</th></tr></thead><tbody>'
         '<tr><td>400</td><td><code>app_error</code></td><td>An input is missing or not '
         'accepted.</td></tr><tr><td>403</td><td><code>not_granted</code> / <code>grant_paused'
         '</code></td><td>The app is not granted to the token, or a new version waits for '
         'approval.</td></tr><tr><td>403</td><td><code>capability_denied</code></td><td>'
         '<code>armed: true</code> without <code>app_arm</code>.</td></tr><tr><td>404</td><td>'
         '<code>not_found</code></td><td>The token\'s user may not use the app in the token\'s '
         'ADOM (or it does not exist).</td></tr><tr><td>409</td><td><code>disabled</code> / '
         '<code>unpublished</code></td><td>The app is disabled or has no published version.'
         '</td></tr><tr><td>429</td><td></td><td>More than %d runs in a minute with one token.'
         '</td></tr></tbody></table></div>' % GW.plugin_limit(a.slug, "runs")),
    ]
    html = "".join('<h2 id="%s">%s</h2>%s' % (hid, escape(t), b) for hid, t, b in sections)
    html += _callout("tip", "💡", "Made from the app",
                     "<p>This page is written by SATOM from the published form of %s: it changes "
                     "when a new version is published. The general rules are in "
                     '<a href="api.html">SATOM API</a>.</p>' % escape(a.name))
    name = SD.page_name(a.slug, "api")
    main = (_crumbs((SD.INDEX_PAGE, GROUP_TITLE), (SD.page_name(a.slug), a.name), (name, "API"))
            + _head("%s — API" % a.name, "Run %s from another system through /api/v1." % a.name,
                    _app_meta(a)[:1])
            + '<article class="dc-doc">%s</article>' % html + _prev_next(a, docs, name))
    return _page(title="%s — API" % a.name, desc="Run %s through the SATOM API." % a.name,
                 main=main, side=side, toc=[("2", hid, escape(t)) for hid, t, _b in sections])
