"""What every template can call: globals, context processors and filters."""
from __future__ import annotations

from datetime import datetime
import functools
import hashlib
import os

from flask import request
from jinja2 import pass_context
from markupsafe import Markup

from ..extensions import db


def register(app) -> None:
    # -- template globals -------------------------------------------------
    # Cache-busting for static files: ?v=<content>, because browsers keep them
    # for a day. Not the mtime: a signed package installs every file dated 1970,
    # so each version was ?v=0 and an update stayed invisible (SI-0044).
    @functools.lru_cache(maxsize=None)
    def _content_key(path, _mtime_ns, _size):
        with open(path, 'rb') as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:12]

    def _static_key(filename):
        path = os.path.join(app.static_folder, filename)
        try:
            st = os.stat(path)
            return _content_key(path, st.st_mtime_ns, st.st_size)
        except OSError:
            return '0'

    @app.url_defaults
    def _version_static(endpoint, values):
        name = str(values.get('filename') or '')
        if endpoint == 'static' and 'v' not in values and name.endswith(('.js', '.css')):
            values['v'] = _static_key(name)

    @app.template_global()
    def asset(filename):
        from flask import url_for
        return url_for('static', filename=filename, v=_static_key(filename))

    # Device menu label: (device, adom). One definition, because two authors
    # of the same split is how a name and its ADOM drift apart.
    @app.template_global()
    def appliance_name_parts(appl):
        from ..models import appliance_name_parts as _p
        return _p(appl) if appl is not None else ("", "")

    # Device-wide verbs (firmware, backup vault, console) belong to the
    # chassis, not to one ADOM of it. The template asks these two, never
    # re-derives them: a page that decides on its own which row is "the
    # device" is a page that can disagree with the route that enforces it.
    @app.template_global()
    def owns_device_scope(appl):
        from ..models import owns_device_scope as _o
        return bool(appl is not None and _o(appl))

    # The edit-lease key of an object, spelled as every writer checks it
    # (lock_service.keys_for): an editor that names its lease differently
    # holds a lease no write ever meets.
    @app.template_global()
    def lease_key(collection, name):
        from ..services.objform import collection_of
        return "%s:%s" % (collection_of(collection or ""), name or "")

    @app.template_global()
    def monitor_only_of(appl, service):
        """What partials/monitor_only.html draws for one policy / virtual
        server, from SATOM's database; None = this product has no such thing."""
        from ..services import monitor_window as mw
        if not mw.supported(appl):
            return None
        win = mw.of_service(appl.id, service)
        return {"window": win, "left": mw.minutes_left(win) if win else 0,
                "minutes": mw.MINUTES, "none": "" if win else mw.why_not(appl, service)}

    @app.template_global()
    def adom_menu(key, product):
        """Device-ADOM sidebar entry state: ``.on`` / ``.reason`` /
        ``.endpoint`` (services/adom_menu.py)."""
        from ..services.adom_menu import state
        return state(key, product)

    @app.template_global()
    def studio_apps_menu(product_key):
        """Enabled, published Plugin Studio apps -- flow and script apps alike
        since 2026-10-23 -- the current user may open in this ADOM
        (services.studio_apps.menu), once per request."""
        from flask import g as _g
        from flask_login import current_user
        cache = getattr(_g, "_studio_apps_menu", None)
        if cache is None:
            cache = _g._studio_apps_menu = {}
        if product_key not in cache:
            try:
                from ..services.studio_apps import menu
                cache[product_key] = menu(current_user, product_key)
            except Exception:  # noqa: BLE001 -- a menu must never 500 the page
                cache[product_key] = []
        return cache[product_key]

    @app.template_global()
    def diagrams_menu(product_key):
        """The Diagrams group's tree for this ADOM: published diagrams of the
        current scope under their folders (services.diagram_studio.menu),
        once per request and ADOM. ``[]`` on any error: a menu must never
        500 the page."""
        from flask import g as _g, request as _rq
        from flask_login import current_user
        cache = getattr(_g, "_diagrams_menu", None)
        if cache is None:
            cache = _g._diagrams_menu = {}
        if product_key not in cache:
            try:
                from ..services.diagram_studio import menu
                active = None
                if _rq.endpoint == "diagrams.view" and _rq.view_args:
                    active = _rq.view_args.get("diagram_id")
                cache[product_key] = menu(current_user, active)
            except Exception:  # noqa: BLE001 -- a menu must never 500 the page
                try:
                    from ..extensions import db as _db
                    _db.session.rollback()
                except Exception:  # noqa: BLE001
                    pass
                cache[product_key] = []
        return cache[product_key]

    @app.template_global()
    def studio_apps_grouped(items):
        """The menu entries of studio_apps_menu() by menu group: a submenu of
        Plugins per group, then the entries without one (services.studio_apps.grouped)."""
        from ..services.studio_apps import grouped
        return grouped(items or [])

    @app.template_global()
    def studio_folder_adoms(a):
        """The ADOMs an app's folder hands it (Plugin Studio > Apps)."""
        from ..services.studio_apps import folder_adoms
        return folder_adoms(a)

    @app.template_global()
    def studio_folder_groups(a):
        """The user group ids an app's folder hands it (Plugin Studio > Apps)."""
        from ..services.studio_apps import folder_groups
        return folder_groups(a)

    @app.template_global()
    def global_all_plugins_entry(product_key):
        """Whether Global > Plugins (partials/nav_global_apps.html) draws the
        "All plugins" entry for this user: the gate it had inside Automation
        until 2026-10-23 (config_write, which Automation needs, and the
        Plugins page's key). Plugins now follows Automation instead of
        living in it (operator), with the same audience."""
        from flask_login import current_user
        return bool(product_key == "global" and current_user and current_user.is_authenticated
                    and current_user.can("config_write") and may_open("scripts.index"))

    @app.template_global()
    def wsm_modules(slug=None):
        """The Web Server Manager's modules for its ADOM's menu: on a server the
        user reaches only some sites of, only the site pages (device scope)."""
        from flask_login import current_user
        from ..services import wsm as _W
        if slug and _W.site_scope(current_user, slug) is not None:
            return {k: v for k, v in _W.MODULES.items() if k in _W.SITE_PAGES}
        return _W.MODULES

    @app.template_global()
    def may_open(endpoint):
        """Whether the current user passes *endpoint*'s require_permission.

        Sidebar entries ask this instead of repeating the key by hand: the
        stamp the route enforces is the only source, so a link can no longer
        be offered to a profile the page then answers 403 to. Endpoints with
        no stamp (login-only, or gated in the body) stay visible."""
        from flask_login import current_user
        from ..services.concept_map import may_open as _may_open
        return _may_open(current_user, endpoint, app)

    @app.template_global()
    @pass_context
    def own_tab(ctx):
        """The target/rel of a link to a page with a browser tab of its own
        (Plugin Studio, Diagrams, Observability), as this user chose it
        (user_settings_store.own_tab). ``rel="opener"`` IS the "close it on
        Back to SATOM" mode: only a tab that knows its opener can be closed
        (static/js/own_tab.js). Nothing on a page already in such a tab."""
        from flask import g as _g
        from flask_login import current_user
        from ..services import user_settings_store as _ustore
        if ctx.get("studio_shell") or ctx.get("obs_shell"):
            return ""
        mode = getattr(_g, "_own_tab", None)
        if mode is None:
            try:
                mode = _ustore.own_tab(current_user.id)
            except Exception:  # noqa: BLE001 -- a menu must never 500 the page
                mode = _ustore.OWN_TAB_MODES[0]
            _g._own_tab = mode
        return Markup({"close": 'target="_blank" rel="opener"',
                       "keep": 'target="_blank" rel="noopener"'}.get(mode, ""))

    @app.template_global()
    def sentinel_active():
        """Whether Monitoring > Sentinel is offered: Sentinel is CONFIGURED.

        That is the master switch ``sentinel.enabled`` (Settings > Sentinel)
        AND at least one appliance of a product the sweep reads
        (``pipeline.SWEPT_KINDS``: FortiWeb, and FortiADC since 2026-11-26)
        this session can see that is not retired (host ``*.invalid``): the WAF
        attack log is the only thing the sweep ingests, so without one the
        console can only ever be empty. Reading the kinds from the pipeline is
        the point — with a literal ``"fortiweb"`` here, the FortiADC ADOM never
        drew the entry after the sweep began reading FortiADC.
        Unconfigured, the entry goes (operator, 2026-10-23, "if it is not
        configured it should disappear from the menu"); Settings > Sentinel
        stays, and the routes still answer by URL. A FortiWeb in maintenance
        still counts: maintenance is temporary, and the entry must not blink.
        Read once per request; an unreadable setting keeps the entry."""
        from flask import g as _g
        cached = getattr(_g, "_sentinel_active", None)
        if cached is None:
            try:
                from ..services.sentinel import config as _sn_config
                cached = bool(_sn_config.get("enabled"))
                if cached:
                    from ..models import Appliance, visible_appliances
                    from ..services.sentinel.pipeline import SWEPT_KINDS
                    cached = visible_appliances().filter(
                        Appliance.kind.in_(SWEPT_KINDS),
                        ~Appliance.host.like("%.invalid")).first() is not None
            except Exception:  # noqa: BLE001 -- a menu must never 500 the page
                cached = True
            _g._sentinel_active = cached
        return cached

    @app.template_global()
    def hypervisor_on():
        """Whether Device Provisioning is offered: a hypervisor is REGISTERED.

        At least one enabled row in Settings > Hypervisors
        (hypervisors.any_configured). Without one the page could only offer
        its config_only mode, and the operator registers existing machines in
        Appliances and configures them in System Provisioning instead
        (operator, 2026-10-24), so the entry goes. Configuration, not
        reachability: no render probes a hypervisor. The route still answers
        by URL. Read once per request."""
        from flask import g as _g
        cached = getattr(_g, "_hypervisor_on", None)
        if cached is None:
            from ..services.hypervisors import any_configured
            cached = _g._hypervisor_on = any_configured()
        return cached

    @app.template_global()
    def device_scope_owner(appl):
        """The sibling that DOES carry those verbs, for a pointer link.

        ``None`` when *appl* already owns them, and also when the owning row
        is in maintenance and this user may not see it — linking to a row the
        next click 404s on is worse than showing no link at all."""
        if appl is None:
            return None
        from flask_login import current_user
        from ..models import chassis_device_row, can_view_maintenance
        owner = chassis_device_row(appl)
        if owner is None or owner.id == appl.id:
            return None
        if getattr(owner, "maintenance", False) and not can_view_maintenance(current_user):
            return None
        return owner

    @app.context_processor
    def _inject_branding():
        from flask import session
        from flask_login import current_user
        from ..branding import get_product, PRODUCTS
        from ..services import settings_store as _store
        from ..services import user_settings_store as _ustore
        from flask import g as _g
        from ..services.product_scope import adom_allowed as _pscope_allowed
        prod = get_product(getattr(_g, 'product', None) or session.get('product'))
        try:
            # Per-user banner (DB-backed) for a logged-in user; global/default
            # otherwise. No cookie is involved.
            if getattr(current_user, 'is_authenticated', False):
                _bg = _ustore.banner_bg(current_user.id, prod['key'])
            else:
                _bg = _store.banner_bg(prod['key'])
        except Exception:
            _bg = '#162940'
        # The selected appliance drives BOTH the device-scoped nav leaves and the
        # feature-visibility gate below, so it is resolved before the menus are
        # built (it used to be resolved after them, when nothing upstream needed
        # it). One resolution, one query — not one per consumer.
        try:
            from ..services import device_context as _dc
            _cur_appl = _dc.current_appliance()
            if _cur_appl is None:
                # Display-only fallback: a single-device product (FortiADC,
                # FortiAnalyzer, FortiAuthenticator) shows its sole device in
                # the topbar/menu without a manual pick. Views still resolve
                # their own device context via device_context.
                # The ADOM key IS the appliance kind, so this is derived from
                # the registry — the old literal map left every ADOM added
                # later without the fallback. FortiWeb is excluded on purpose:
                # it is the multi-device product and owns an explicit picker.
                from ..services.product_scope import (session_product,
                                                     concrete_products,
                                                     FORTIWEB)
                from ..models import Appliance as _ApplFB
                _p = session_product()
                _kfb = _p if (_p != FORTIWEB and _p in concrete_products()) else None
                if _kfb:
                    _cands = _ApplFB.query.filter_by(kind=_kfb).all()
                    if len(_cands) == 1:
                        _cur_appl = _cands[0]
        except Exception:
            _cur_appl = None
        # FortiWeb hides a whole menu branch for every `system feature-visibility`
        # toggle left `disable` (all 19 are disable on a stock 7.6.8 unit). Mirror
        # that here so the sidebar cannot offer pages the appliance's own GUI does
        # not have. Unknown device / unsynced cache → EMPTY set → the menu is
        # exactly what it was before gating existed.
        try:
            from ..services import feature_visibility as _fv
            _fv_hidden = _fv.hidden_logicals(getattr(_cur_appl, 'id', None))
        except Exception:
            _fv_hidden = frozenset()
        try:
            from flask_login import current_user as _cu
            from ..models import Template as _Tpl
            if getattr(_cu, 'is_authenticated', False) and _cu.can('user_manage'):
                _pending = _Tpl.query.filter_by(status=_Tpl.STATUS_PENDING).count()
            else:
                _pending = 0
        except Exception:
            _pending = 0
        # --- bug-report counts for the top-bar bell ---
        _open_reports = 0
        _my_resolved = 0
        _bug_notify = False
        try:
            from flask_login import current_user as _cu2
            if getattr(_cu2, "is_authenticated", False):
                from ..services import bug_reports as _br
                if _cu2.can("user_manage"):
                    _bug_notify = _br.is_opted_in(_cu2.id)
                    # In-app badge/inbox is available to every admin;
                    # the opt-in flag governs EMAIL delivery only.
                    _open_reports = _br.open_count()
                _my_resolved = _br.unseen_resolved_count(_cu2.id)
        except Exception:
            _open_reports = 0
            _my_resolved = 0
            _bug_notify = False
        # --- unread notifications for the top-bar bell (the bell's ONLY count) ---
        _unread_notif = 0
        _notif_preview = []
        try:
            from flask_login import current_user as _cu3
            if getattr(_cu3, "is_authenticated", False):
                from ..services import notifications as _notify
                _unread_notif = _notify.unread_count(_cu3.id)
                _notif_preview = _notify.recent(_cu3.id, limit=8)
        except Exception:
            _unread_notif = 0
            _notif_preview = []
        # FortiAnalyzer curated menu (services.faz_menu): drawn only while the
        # unit has no measured GUI layout (partials/nav_fortianalyzer.html).
        try:
            if prod.get("key") == "fortianalyzer":
                from ..services import faz_menu as _fazm
                _faz_nav = _fazm.menu()
            else:
                _faz_nav = ()
        except Exception:
            _faz_nav = ()
        # FortiGate / FortiAuthenticator / FortiADC / FortiAnalyzer: the
        # device's own menu tree from its measured GUI layouts
        # (services.gui_pages, like the FortiWeb group) -- the only device
        # menu of the first three ADOMs (the hand-made adc_menu groups left the
        # FortiADC sidebar 2026-10-11); FortiAnalyzer keeps faz_menu as the
        # fallback while no layout exists.
        # The device is the page's own on a GUI
        # page, else the ADOM's current one.
        _gx_appl, _gx_nav = None, []
        try:
            if prod.get("key") in ("fortigate", "fortiauthenticator", "fortiadc",
                                   "fortianalyzer"):
                _gx_appl = _cur_appl
                _vaid = (request.view_args or {}).get('appliance_id')
                if (request.endpoint or '').startswith('workspace.fwgui') and _vaid:
                    from ..models import Appliance as _ApplNav
                    _a = db.session.get(_ApplNav, int(_vaid))
                    if _a is not None and _a.kind == prod.get("key"):
                        _gx_appl = _a
                if _gx_appl is not None and _gx_appl.kind == prod.get("key"):
                    from ..services import gui_pages as _gp2
                    _gx_nav = _gp2.nav_for(_gx_appl)
                else:
                    _gx_appl = None
        except Exception:
            _gx_appl, _gx_nav = None, []
        try:
            _env_mode = _store.env_mode()
        except Exception:
            _env_mode = 'development'
        try:
            from ..services import self_update as _su
            _ha_mode = _su.ha_mode()
            _node_role = _su.node_role()
            _node_name = _su.this_node_name()
        except Exception:
            _ha_mode, _node_role, _node_name = 'standalone', 'unknown', ''
        return {
            'product': prod,
            'products': PRODUCTS,
            # base.html reads the ADOM registry under its OWN name: a view that
            # passes `products=` (a list of its own) used to shadow it and the
            # Global ADOM sidebar raised UndefinedError (Naming 2.11, Build
            # compatibility 2.13). tests/test_adom_registry_name.py.
            # Confined profiles see only their own ADOMs in the switcher; the
            # gate refuses the others anyway (services.product_scope).
            'adom_registry': {k: v for k, v in PRODUCTS.items()
                              if _pscope_allowed(k)},
            'env_mode': _env_mode,
            'ha_mode': _ha_mode,
            'node_role': _node_role,
            'node_name': _node_name,
            'faz_nav': _faz_nav,
            'gx_appliance': _gx_appl,
            'gx_nav': _gx_nav,
            'current_appliance': _cur_appl,
            'banner_bg': _bg,
            'now': datetime.utcnow(),
            'hidden_features': sorted(_fv_hidden),
            'pending_template_count': _pending,
            'open_report_count': _open_reports,
            'bug_reports_notify': _bug_notify,
            'my_resolved_unseen_count': _my_resolved,
            'unread_notification_count': _unread_notif,
            'notification_preview': _notif_preview,
        }

    # -- sidebar accordion: derive the open section from the markup ------
    # See app/nav_state.py. The blueprint lists in base.html could not state
    # which section holds a page without being kept in sync by hand, and had
    # already drifted for five blueprints.
    @app.template_filter('nav_autoopen')
    def _nav_autoopen(html):  # noqa: ANN001
        from ..nav_hide import apply as _hide
        from ..nav_state import autoopen
        return autoopen(_hide(str(html)))

    # -- sidebar: Administrator sections, sorted by their RENDERED labels so
    # the order is alphabetical in every console language (app/nav_sections.py).
    @app.template_global('nav_sections')
    def _nav_sections(specs):  # noqa: ANN001
        from ..nav_sections import sections
        return sections(specs)

    # -- sidebar: Automation's entries, alphabetical the same way (2026-10-23).
    @app.template_global('nav_sorted')
    def _nav_sorted(html, *blocks):  # noqa: ANN001
        from ..nav_sections import sorted_entries
        return sorted_entries(html, *blocks)

    # -- sidebar: the device's own menu (FortiWeb, FortiGate, ...) is open
    # unless the operator closed it. main.js keeps the closed names in the
    # fw_nav_dev_closed cookie (not localStorage) so the server paints the
    # right state with no fold-then-unfold on every page load (2026-10-14).
    def _nav_device_open(name):  # noqa: ANN001
        from urllib.parse import unquote
        raw = unquote(request.cookies.get('fw_nav_dev_closed', '') or '')
        return str(name) not in raw.split('|')
    app.jinja_env.globals['nav_device_open'] = _nav_device_open

    # -- days without changes, and the backup box of a new device --------
    from ..services import change_freeze as _freeze
    app.jinja_env.globals['freeze_banner'] = _freeze.banner

    def _backup_default_on():
        from ..services import backup_coverage, settings_store as _store
        return backup_coverage.default_on() and bool(_store.backup_server().get('configured'))
    app.jinja_env.globals['backup_default_on'] = _backup_default_on
    # view / widget / app, explained where a kind is chosen (_plugin_kinds.html)
    from ..services import plugin_package as _pkg
    app.jinja_env.globals['plugin_kind_order'] = _pkg.KIND_ORDER
    app.jinja_env.globals['plugin_kind_guide'] = _pkg.KIND_GUIDE
    app.jinja_env.globals['plugin_kind_rule'] = _pkg.KIND_RULE

    # -- timezone-aware timestamp filter ---------------------------------
    @app.template_filter('localtime')
    def _localtime(dt, fmt='%Y-%m-%d %H:%M:%S'):
        # Single conversion path: delegate to settings_store.to_local so the
        # filter and every server-side formatter (git_service/monitoring) share
        # one timezone source (general.timezone in app_settings).
        from ..services import settings_store as _store
        return _store.to_local(dt, fmt)
