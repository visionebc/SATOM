"""CSRF errors, the CSP nonce, the security headers and the values every page receives."""
from __future__ import annotations

import os

from flask import g, request

from ..services import langs as _langs
from ..services import ui_locale as _ui_locale


def register(app) -> None:
    from .. import _SAME_ORIGIN_FRAMES

    # -- self-healing CSRF errors ----------------------------------------
    # A stale/expired login (or any) form submitted with an old token used to
    # dead-end on a raw 400 "CSRF tokens do not match". Instead, flash a hint
    # and bounce back to the same form page, which re-renders a fresh token so
    # the resubmit succeeds. (2026-06-27)
    from flask_wtf.csrf import CSRFError

    @app.errorhandler(CSRFError)
    def _handle_csrf_error(exc):  # noqa: ANN001
        from flask import flash, redirect, request, url_for, jsonify, current_app
        from ..extensions import INSECURE_TRANSPORT_HINT, insecure_session_transport
        # JSON/XHR callers (the editor save/inject fetch calls) must get a JSON
        # error, not a 302 redirect they can't parse (which silently aborts the
        # save). Browsers carry the token via the global fetch wrapper; this is
        # the defense-in-depth so a miss surfaces loudly. (2026-06-28)
        wants_json = (request.is_json
                      or "application/json" in (request.headers.get("Accept") or "")
                      or request.headers.get("X-Requested-With") == "XMLHttpRequest")
        # A CSRF failure has two entirely different causes, and only one of
        # them is the user's. When the app is served over plain HTTP with
        # SESSION_COOKIE_SECURE on, the browser withholds the cookie from
        # EVERY request: there is never a token to match and no password can
        # be accepted. Telling that operator "your session expired" sends
        # them off to retype a CORRECT password forever, which is exactly
        # what satom-node-1-dock did on 2026-08-31.
        insecure = insecure_session_transport()
        if insecure:
            current_app.logger.error(
                "CSRF rejection on a plain-HTTP request while "
                "SESSION_COOKIE_SECURE is enabled: %s", INSECURE_TRANSPORT_HINT
            )
        if wants_json:
            return jsonify(ok=False, error=(
                INSECURE_TRANSPORT_HINT if insecure
                else "CSRF token missing or expired \u2014 reload the page and retry")), 400
        flash(INSECURE_TRANSPORT_HINT if insecure
              else "Your session expired or the form was stale \u2014 please try again.", "warning")
        ref = request.referrer or ""
        if ref.startswith(request.host_url):
            return redirect(ref)
        return redirect(url_for("auth.login"))

    # -- security headers -------------------------------------------------
    # CSP hardening (2026-07-03, round 2): every inline <script> AND <style>
    # block in the templates carries nonce="{{ csp_nonce }}".
    #  * script-src-attr is 'none' — the ~163 inline on*= handlers were
    #    refactored into addEventListener bindings inside nonced script blocks
    #    (data-js/data-* hooks, delegation for Jinja loops); JS-generated
    #    markup no longer emits handler attributes either (lock.js, audit,
    #    api_explorer, settings, segments, exceptions detect).
    #  * script-src drops 'unsafe-inline' and carries the nonce as the
    #    legacy fallback for browsers without -elem/-attr support.
    #  * style-src-elem is nonce-gated, so an INJECTED <style> is refused;
    #    dynamic injectors stamp the meta[name=csp-nonce] (turbo.min.js does
    #    natively, jobs.js patched, and the two fragment re-executors —
    #    base.html device picker + section_config editor — re-nonce style
    #    elements alongside scripts).
    #  * style-src-attr stays 'unsafe-inline': ~827 style="..." attributes
    #    remain in the templates; converting them to classes is a separate
    #    incremental round. The plain style-src line is the legacy fallback.
    import secrets as _secrets

    @app.before_request
    def _csp_nonce():
        # STABLE per session, NOT per request. CSP is enforced from the ORIGINAL
        # document response HEADER and is immutable for that document's lifetime.
        # Turbo Drive navigations are fetch+swap: the active document (and the
        # nonce its header enforces) never changes, yet Turbo re-inserts each
        # fetched page's inline <script>/<style> carrying THAT response nonce. A
        # per-request nonce therefore never matches the enforced one after any
        # Turbo visit -> every inline script/style is CSP-blocked until a full
        # refresh. Pinning the nonce to the session makes every response (full
        # load + Turbo fetch) share the one nonce enforced on first load.
        from flask import session
        nonce = session.get("_csp_nonce")
        if not nonce:
            nonce = _secrets.token_urlsafe(16)
            session["_csp_nonce"] = nonce
        g.csp_nonce = nonce

    # observability.access in front of everything under /observability/
    # (2026-11-17). Registered HERE, after the nonce: a gate that aborts
    # before the nonce exists serves its 403 page with an inline style the
    # CSP then blocks (seen: an unstyled "Access denied").
    from ..views.observability_lab import area_gate as _obs_area_gate
    app.before_request(_obs_area_gate)

    # API Gateway (2026-12-15): a request whose last proxy hop is the gateway
    # FortiWeb only reaches the published paths. After the nonce for the same
    # reason as the gate above: its 404/403 page carries an inline style.
    from ..services.api_gateway import gate as _api_gateway_gate
    app.before_request(_api_gateway_gate)

    @app.context_processor
    def _inject_version():
        """The running version, from the repo-root VERSION file.

        Templates must never carry a version literal -- see app/version.py
        for why (the footer said v1.0 through four releases).
        """
        from ..version import app_version
        return {"app_version": app_version()}

    @app.context_processor
    def _inject_knowledge_freshness():
        """``knowledge_freshness()`` for the pages that read pack knowledge
        (release notes, Scout, migration report). A callable, so a page that
        never shows the line never reads the import log."""
        from app.services.knowledge_fetch import freshness
        return {"knowledge_freshness": freshness}

    @app.context_processor
    def _inject_docs_url():
        """The node's own copy of the published manual first, the public site
        when this tree lacks the page. One resolver, one definition."""
        from app.services.doc_publication import local_url
        return {"docs_url": local_url}

    @app.context_processor
    def _inject_user_lang():
        """The signed-in user's language preference, or "" when they have none.

        Read here so the top bar can show the current choice next to the entry
        that changes it. An anonymous request, a missing table (fresh install
        mid-migration) or a broken row must never take down every page that
        extends base.html, so this degrades to "" rather than raising.
        """
        from flask_login import current_user
        from ..services import user_settings_store as _ustore
        try:
            if getattr(current_user, "is_authenticated", False):
                return {"user_lang": _ustore.language(current_user.id)}
        except Exception:  # noqa: BLE001 - chrome must not break on a preference
            pass
        return {"user_lang": ""}

    @app.context_processor
    def _inject_calendar_on():
        """Whether THIS user wants the Calendar shown. Default: yes.

        Resolved once per request rather than inside the nav partial: the Fleet
        menu is included in three branches of base.html, so reading the
        preference there would be three identical queries on every page in the
        product.

        Degrades to True. An anonymous request, a missing table or a broken row
        must not hide a page nobody switched off -- and must never take down
        every template that extends base.html.
        """
        from flask_login import current_user
        from ..services import user_settings_store as _ustore
        try:
            if getattr(current_user, "is_authenticated", False):
                return {"calendar_on": _ustore.calendar_enabled(current_user.id)}
        except Exception:  # noqa: BLE001 - chrome must not break on a preference
            pass
        return {"calendar_on": True}

    @app.context_processor
    def _inject_scout_on():
        """Whether Scout is switched on, for the chrome.

        Resolved once per request for the same reason as calendar_on: the
        Troubleshooting menu is included in more than one branch of base.html.
        Degrades to True — a settings read that fails must not withdraw a
        troubleshooting tool.
        """
        from ..services import scout_config as _sc
        try:
            return {"scout_on": _sc.enabled()}
        except Exception:  # noqa: BLE001 - chrome must not break on a setting
            return {"scout_on": True}

    @app.context_processor
    def _inject_advisor_on():
        """Whether Scout (the AI assistant, blueprint ``advisor``) is
        configured, for the chrome: unconfigured, it is not drawn at all
        (operator, 2026-10-23), whatever Settings › Appearance says.

        Only for a user who may use it, so anonymous pages and users without
        ``advisor.use`` never read the provider list. Degrades to True like
        scout_on: a settings read that fails must not withdraw a page.
        """
        from flask_login import current_user
        if not getattr(current_user, "is_authenticated", False):
            return {"advisor_on": False}
        from ..services import advisor as _adv
        try:
            return {"advisor_on": current_user.can("advisor.use") and _adv.configured()}
        except Exception:  # noqa: BLE001 - chrome must not break on a setting
            return {"advisor_on": True}

    @app.context_processor
    def _inject_ui_lang():
        """The language the page is ACTUALLY rendered in.

        Distinct from ``user_lang``, which is what the user asked for: the two
        differ for an anonymous visitor, for a user with no preference, and for
        one whose language an administrator has withdrawn. ``<html lang>`` has
        to carry the rendered one -- a screen reader pronounces the page in the
        language the attribute claims, so declaring the stored preference (or a
        hardcoded "en") mispronounces every translated page rather than failing
        visibly.
        """
        try:
            return {"ui_lang": _ui_locale.resolve()}
        except Exception:  # noqa: BLE001 - chrome must not break on a locale
            return {"ui_lang": _langs.DEFAULT}

    def _page_help():
        """The "i" of this screen (services.page_help)."""
        from flask import url_for
        from flask_login import current_user
        from ..services import page_help
        try:
            found = page_help.for_screen(request.endpoint, request.view_args, _ui_locale.resolve())
            if current_user.is_authenticated and current_user.is_apps_only:
                found = [{**h, "page": False} for h in found]   # the manual is a console page
            if found and (request.endpoint or "").startswith("apps."):
                from ..services import studio_docs      # a plugin that brings its own manual
                own = studio_docs.app_with_manual(request.endpoint, request.view_args)
                if own:
                    found = [{**h, "url": url_for("apps.manual", slug=own.slug)} for h in found]
            return found
        except Exception:  # noqa: BLE001 - chrome must not break on its help
            return []
    app.jinja_env.globals["page_help"] = _page_help

    # FortiWeb's menu in the sidebar (services.gui_pages): globals, so every
    # view renders it without passing anything.
    from ..services import gui_pages as _gui_pages
    app.jinja_env.globals["fwgui_nav_for"] = _gui_pages.nav_for
    app.jinja_env.globals["fwgui_contains"] = _gui_pages.contains

    # The Regex Lab ".*" button: the SAME field rule as the classic forms
    # (waf_specs.REGEX_KEYS), and the same context (the collection's kind).
    def _fw_regex_ctx(key, coll=""):
        from ..services import objform as _objform, waf_specs as _waf_specs
        bare = str(key or "").rsplit("#", 1)[-1]
        if bare not in _waf_specs.REGEX_KEYS:
            return None
        return _objform.object_kind(coll) if coll else ""
    app.jinja_env.globals["fw_regex_ctx"] = _fw_regex_ctx

    @app.context_processor
    def _inject_csp_nonce():
        return {"csp_nonce": getattr(g, "csp_nonce", "")}

    @app.context_processor
    def _inject_sentinel_hint():
        """The "?" prose, reachable from any template without a view passing it.

        A GLOBAL rather than a key each view adds to its own context, and that
        is the whole point. Every Sentinel section renders on two surfaces --
        the standalone page and the Settings pane -- through the same partial,
        driven by two different view functions. A context key threaded by one
        and forgotten by the other is precisely how ``/settings/`` began
        answering 500 when the edge group landed, and how the pane and the page
        drifted before that. A global cannot be forgotten by half the callers.

        Import is local so a broken sentinel module cannot take down every
        template in the product at start-up.
        """
        from app.services.sentinel import config as _sn_config
        return {"sn_hint": _sn_config.hint_for}

    @app.context_processor
    def _inject_theme():
        """Active UI theme (Settings -> Appearance): the ``:root`` override
        block plus optional brand overrides.

        Emitted as a nonced <style> in base.html rather than a stylesheet file
        because it is per-install DB state, not an asset: a file would have to
        be regenerated on every node after every edit and would drift on the
        standby, whose Postgres is a read-only replica.

        Failure here degrades to the shipped stylesheet; theming must never be
        able to take a page down.
        """
        try:
            from ..services import theme_service as _theme
            t = _theme.active_theme()
        except Exception:
            return {"theme_css": "", "theme_logo_url": "",
                    "theme_favicon_url": "", "theme_name": ""}
        from flask import url_for as _url_for
        logo = favicon = ""
        try:
            if t.get("logo"):
                logo = _url_for("settings.theme_asset", theme_id=t["id"],
                                kind="logo")
            if t.get("favicon"):
                favicon = _url_for("settings.theme_asset", theme_id=t["id"],
                                   kind="favicon")
        except Exception:
            logo = favicon = ""
        return {"theme_css": t.get("css", ""), "theme_logo_url": logo,
                "theme_favicon_url": favicon, "theme_name": t.get("name", "")}

    @app.route('/favicon.ico')
    def favicon_ico():
        """Serve the bare-root favicon the browser requests implicitly.

        Browsers ask for /favicon.ico regardless of any <link rel="icon"> tag
        and cache the ANSWER — a 404 included — so a missing route is exactly
        why a stale icon survives a rebrand. The active theme's favicon wins;
        the shipped product mark is the fallback, so a fresh install with no
        theme asset still gets the product icon and never a vendor logo.
        """
        from flask import redirect as _redirect, url_for as _url_for
        from flask import send_from_directory as _send
        try:
            from ..services import theme_service as _theme
            t = _theme.active_theme()
            if t.get("favicon"):
                return _redirect(_url_for("settings.theme_asset",
                                          theme_id=t["id"], kind="favicon"))
        except Exception:
            pass
        return _send(os.path.join(app.root_path, "static", "img"),
                     "favicon.ico", max_age=300)

    @app.after_request
    def set_security_headers(response):
        # Plugin frame route (views/plugins.py) sets SAMEORIGIN so it can be
        # embedded in its own sandboxed iframe; don't clobber it with DENY.
        # The device-layout dialogs open inside SATOM's own stacked panel
        # (the "Edit entry" pencil, objedit_drawer.js FWDrawer.openFrame):
        # same origin only, never a third-party frame.
        if "X-Frame-Options" not in response.headers and \
                (request.endpoint or "").startswith(_SAME_ORIGIN_FRAMES):
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
        if "X-Frame-Options" not in response.headers:
            response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        # HSTS: the app is only ever served over TLS in production (the session
        # cookie is already Secure). Browsers ignore this header when it arrives
        # over plain HTTP, so sending it unconditionally is safe for local runs.
        # Scoped to THIS host only: no includeSubDomains / preload, because that
        # would force HTTPS on every other *.visionebc.{com,mx} fleet service,
        # some of which are reached over plain HTTP.
        if "Strict-Transport-Security" not in response.headers:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        nonce = getattr(g, "csp_nonce", "")
        # Plugin sandbox routes (views/plugins.py: frame()/preview()) set their
        # own relaxed CSP for author-supplied HTML/CSS/JS inside a sandboxed
        # iframe. Don't clobber it with the app-wide strict/nonce-based policy.
        if "Content-Security-Policy" not in response.headers:
            # No third-party origin anywhere: every script, stylesheet and font
            # is vendored under static/vendor/ (offline installs, see
            # docs/engineering.md §9.1). tests/test_offline_assets.py pins it.
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                f"script-src 'self' 'nonce-{nonce}'; "
                f"script-src-elem 'self' 'nonce-{nonce}'; "
                "script-src-attr 'none'; "
                "style-src 'self' 'unsafe-inline'; "
                f"style-src-elem 'self' 'nonce-{nonce}'; "
                "style-src-attr 'unsafe-inline'; "
                "img-src 'self' data: https:; "
                "font-src 'self' data:; "
                # Injected markup can neither post a form off-site nor re-base
                # relative URLs. Every form and post-submit redirect is same-origin.
                "form-action 'self'; "
                "base-uri 'none';"
            )
        # Never serve authenticated HTML (e.g. the nav menu) from a stale
        # browser cache after a deploy. Static assets stay cacheable.
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response

    # -- centralised logging + global error handlers ---------------------
    from ..errors import (configure_logging, register_error_handlers,
                         register_selftest_routes)
    configure_logging(app)
    register_error_handlers(app)
    register_selftest_routes(app)
    # Settings › System › Session analysis: the recorded user's requests.
    from ..services import session_rec
    session_rec.install_hooks(app)
