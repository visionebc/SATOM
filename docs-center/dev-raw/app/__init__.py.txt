"""Flask application factory."""
from __future__ import annotations

import ipaddress
import logging
import os
from datetime import datetime

from flask import Flask, request

from .config import get_config
from .services import langs as _langs
from .services import ui_locale as _ui_locale
from .extensions import babel, csrf, db, limiter, login_manager, migrate


from .extensions import real_client_ip as _client_ip  # single source of truth


def _ip_allowed(ip: str, whitelist: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return True  # never lock out local/curl access
    for row in whitelist:
        try:
            if addr in ipaddress.ip_network((row or {}).get("ip", ""), strict=False):
                return True
        except ValueError:
            continue
    return False


def widen_plan(tables, live_widths):
    """Return [(table, column, want)] for VARCHAR columns narrower than the model.

    Pure so the decision can be tested with data instead of a live database.
    ``tables`` is SQLAlchemy metadata's sorted_tables; ``live_widths`` maps
    ``table -> {column: length_or_None}`` as reported by the database.

    Only ever widens.  Narrowing can truncate committed rows, so a model that
    shrinks is deliberately ignored — a schema that is wider than declared is
    harmless, a schema that is narrower than the data is not recoverable.
    A column absent from ``live_widths`` is left to :func:`_ensure_columns`;
    guessing here would emit DDL for a column that does not exist yet.
    """
    from sqlalchemy.types import String

    plan = []
    for table in tables:
        live = live_widths.get(table.name)
        if live is None:
            continue
        for col in table.columns:
            if not isinstance(col.type, String):
                continue
            want = getattr(col.type, 'length', None)
            if not want:
                continue
            have = live.get(col.name)
            if have is None or have >= want:
                continue
            plan.append((table.name, col.name, want))
    return plan


#: Blueprints that are page CHROME: ``base.html`` renders them into EVERY
#: page of EVERY ADOM, so the product gate must never refuse them. They are
#: listed HERE, once, and not inside the three per-ADOM allowlists, because
#: those three hand-kept copies are how this defect recurs — between them they
#: have now forgotten ``docs``, ``change_requests``, ``scheduled_actions``,
#: ``advisor``, ``adom_assets`` and finally the bookmarks rail, whose own
#: ``GET /bookmarks/panel`` was answered with a redirect to the ADOM home in
#: the ADC/FAZ/FAC consoles. The rail could only report that as a dead
#: session (2026-08-30).
#:
#: Reachable is NOT visible: every row these blueprints serve still goes
#: through ``product_scope``/``visible_appliances``, so a console reaches its
#: own rail and sees only its own devices. Nothing whose ROWS are not scoped
#: that way belongs in this set.
#:
#: ``wiki`` (2026-10-16) is drawn at the top of Operations in every device
#: ADOM and of the Global block, and its rows are scoped by
#: services/wiki_access.py (ADOM confinement included) on every route.
#:
#: ``diagram_studio`` and ``diagrams`` (2026-11-17): the first-level Diagrams
#: group is drawn in every ADOM, right after Plugin Studio, and every row they
#: serve (folders, diagrams, versions, imports) carries ``adom`` =
#: ``product_scope.stamp()`` and is read through ``product_scope.scope_query``
#: on every route (services/diagram_studio.py), ADOM confinement included.
CHROME_BPS = frozenset({'bookmarks', 'wiki', 'diagram_studio', 'diagrams', 'device_accounts'})


#: Endpoints that may be framed by SATOM itself (X-Frame-Options SAMEORIGIN):
#: the device-layout dialogs the "Edit entry" pencil stacks over a dialog, and
#: Signature Details, which slides in over Edit Signature Policy.
_SAME_ORIGIN_FRAMES = ("workspace.fwgui_", "workspace.gui_", "web_protection.signature_policy")


def create_app(config_override: object | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=False)

    # -- configuration ----------------------------------------------------
    app.config.from_object(get_config())
    if config_override is not None:
        app.config.from_object(config_override)
    # Production refuses an ephemeral (per-process) FERNET_KEY or SECRET_KEY;
    # development warns once. Before any extension, job or session uses them.
    from .config import enforce_startup_keys
    enforce_startup_keys()

    # propagate FERNET_KEY into environment so models.py can pick it up
    if app.config.get("FERNET_KEY"):
        os.environ.setdefault("FERNET_KEY", app.config["FERNET_KEY"])

    # -- extensions -------------------------------------------------------
    db.init_app(app)
    # Background threads (sweeps, jobs, the scheduler) dial devices with no app
    # context; the trust store needs this to read its CAs there.
    from .services import trust_store as _trust_store
    _trust_store.init_app(app)
    from .services import outbound_proxy as _outbound_proxy
    _outbound_proxy.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Chrome language. The selector lives in a service so it can be
    # tested without a live Babel, and it degrades to the default
    # rather than raising — it runs on every request, error pages
    # included.
    app.config.setdefault("BABEL_DEFAULT_LOCALE", _langs.DEFAULT)
    app.config.setdefault("BABEL_DEFAULT_TIMEZONE", "UTC")
    babel.init_app(app, locale_selector=_ui_locale.resolve)

    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access this page."
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id: str):
        from .auth import session_epoch as _epoch
        from .models import User
        # The id alone does not identify an account across a clone import:
        # the users table is replaced underneath the sessions.
        if not _epoch.session_is_current():
            return None
        return db.session.get(User, int(user_id))

    from .auth import session_epoch as _session_epoch
    _session_epoch.init_app(app)

    # Idle session lock (Settings -> General -> Session Lock). Registered
    # before every other before_request gate so a locked session reaches none.
    from .auth import session_lock as _session_lock
    _session_lock.init_app(app)

    # Apps-only accounts (Profiles > Type: Apps only, and the accounts an
    # app's sign-in makes) reach their apps and nothing else. Deny by default,
    # right after the idle lock and before every ADOM / device gate.
    from .services import apps_only as _apps_only
    _apps_only.init_app(app)

    # -- blueprints -------------------------------------------------------
    _register_blueprints(app)

    # Signed code plugins (data/plugins/code/, see services.plugin_code):
    # verified and mounted at /x/<slug>/ now; a broken one is skipped.
    from .services import plugin_code as _plugin_code
    _plugin_code.load_all(app)

    @app.route('/')
    def index():
        """The GLOBAL ADOM — fleet-wide dashboard spanning FortiWeb + FortiADC.
        Visiting '/' always enters Global (like FortiManager's Global ADOM)."""
        from flask import redirect, url_for, session
        from flask_login import current_user
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login'))
        session['product'] = 'global'
        session.permanent = True
        from .views.global_home import dashboard
        return dashboard()

    @app.route('/web/')
    def fortiweb_home():
        """FortiWeb ADOM entry — the old '/' fortiweb landing, now at /web/."""
        from flask import redirect, url_for, session
        from flask_login import current_user
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login'))
        session['product'] = 'fortiweb'
        session.permanent = True
        from .services import device_context
        if device_context.current_appliance() is not None:
            return redirect(url_for('workspace.index'))
        return redirect(url_for('architecture.index'))

    # -- service worker (root scope) — powers resilient background uploads
    #    (Background Fetch API): the transfer is owned by the browser, so it
    #    survives navigation / refresh / tab close. Served at '/' so its scope
    #    is the whole app; no auth (the script is not sensitive) and exempt from
    #    the product/access gates below so registration never gets a redirect.
    @app.route('/sw.js')
    def service_worker():
        from flask import Response
        sw_path = os.path.join(app.static_folder, 'js', 'sw.js')
        try:
            with open(sw_path, 'r', encoding='utf-8') as fh:
                body = fh.read()
        except OSError:
            return ('', 404)
        resp = Response(body, mimetype='application/javascript')
        resp.headers['Service-Worker-Allowed'] = '/'
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    # -- shared worker — owns firmware upload TRANSFERS so they survive a
    #    full-page navigation. A SharedWorker persists across same-origin page
    #    loads, so an XHR upload started inside it keeps going when the user
    #    changes page (unlike an in-page XHR, which the navigation aborts). It
    #    broadcasts progress to whatever page is open and answers a "query" so a
    #    freshly-loaded page reconnects to the in-flight transfer. Same-origin
    #    JS, gate-exempt like the service worker so it always loads.
    @app.route('/upload-worker.js')
    def upload_worker():
        from flask import Response
        w_path = os.path.join(app.static_folder, 'js', 'upload-worker.js')
        try:
            with open(w_path, 'r', encoding='utf-8') as fh:
                body = fh.read()
        except OSError:
            return ('', 404)
        resp = Response(body, mimetype='application/javascript')
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    # -- diagnostic breadcrumb sink (temporary). GET so it never trips CSRF;
    #    the page + upload worker ping it at each decision point so the server
    #    log shows EXACTLY which transfer path ran and whether it survived a
    #    navigation. Logs only (no storage), capped, gate-exempt.
    @app.route('/_updiag')
    def updiag():
        from flask import Response
        from flask_login import current_user
        try:
            if not current_user.is_authenticated:
                return Response('', status=204)  # never log unauthenticated input
            who = getattr(current_user, 'username', '') or '-'
            args = dict(request.args)
            app.logger.warning('UPDIAG user=%s ip=%s %s', who, _client_ip(),
                               str(args)[:400])
        except Exception:
            pass
        return Response('', status=204)

    # -- the rest of the factory, in order (app/factory/) --------------------
    from .factory import (gates, template_env, security, health, cli, database)
    for part in (gates, template_env, security, health, cli, database):
        part.register(app)

    # -- legacy URL compatibility: the FortiWeb area moved under /web/ ------
    # (2026-07-07 ADOM split). Old deep-links, hardcoded JS fetches and the
    # test suite keep working: the WSGI layer transparently rewrites the old
    # top-level paths onto the /web prefix (no redirect, same endpoints).
    _legacy_web = (
        '/workspace', '/objedit', '/regex-lab', '/server-objects',
        '/web-protection', '/exceptions', '/backups', '/logs',
        '/import-backup', '/configuration', '/section-catalog', '/templates',
        '/signatures', '/structure', '/classification', '/segments',
        '/naming', '/scheduled-actions', '/change-requests', '/provisioning',
        '/firmware', '/release-notes', '/capacity', '/registry',
        '/api-explorer',
    )
    _inner_wsgi = app.wsgi_app

    def _legacy_web_rewrite(environ, start_response):
        path = environ.get('PATH_INFO', '') or ''
        for pref in _legacy_web:
            if path == pref or path.startswith(pref + '/'):
                environ['PATH_INFO'] = '/web' + path
                break
        return _inner_wsgi(environ, start_response)

    app.wsgi_app = _legacy_web_rewrite

    # Every POST that acts on a device runs as a background job with visible
    # progress (services/device_jobs). Last, so every route is registered.
    from .services import device_jobs
    device_jobs.install(app)

    # hostguard: a managed server is refused even when it comes through a
    # reverse proxy (services/hostguard.py). Installed LAST so that it runs
    # FIRST: every other hook that inserts itself at the front is in by now.
    from .services import hostguard as _hg_gate
    _hg_gate.install_http_gate(app)

    return app


def _register_blueprints(app: Flask) -> None:
    """Import and register all blueprints. Missing blueprint modules are
    skipped with a warning so the core app still starts during scaffolding."""
    import importlib
    import logging

    logger = logging.getLogger(__name__)

    blueprints = [
        ("app.auth", "bp"),
        ("app.views.product", "bp"),
        ("app.views.adc", "bp"),
        ("app.views.adc_api", "bp"),
        ("app.views.faz", "bp"),
        ("app.views.faz_api", "bp"),
        ("app.views.fac", "bp"),
        ("app.views.fac_api", "bp"),
        ("app.views.fgt", "bp"),
        ("app.views.fgt_api", "bp"),
        ("app.views.appliances", "bp"),
        ("app.views.firmware", "bp"),
        ("app.views.jobs", "bp"),
        ("app.views.notifications", "bp"),
        ("app.views.release_notes", "bp"),
        ("app.views.workspace", "bp"),
        ("app.views.objedit", "bp"),
        ("app.views.regex_lab", "bp"),
        ("app.views.cert_inspect", "bp"),
        ("app.views.fp_triage", "bp"),
        ("app.views.txn_trace", "bp"),
        ("app.views.observatory", "bp"),
        ("app.views.wiki", "bp"),
        ("app.views.manual", "bp"),
        ("app.views.server_objects", "bp"),
        ("app.views.web_protection", "bp"),
        ("app.views.exceptions", "bp"),
        ("app.views.attack_search", "bp"),
        ("app.views.architecture", "bp"),
        ("app.views.netarch", "bp"),
        ("app.views.line_profiles", "bp"),
        ("app.views.spo_wizard", "bp"),
        ("app.views.analysis", "bp"),
        # Monitoring › Packet capture (2026-12-06): FortiWeb ADOM + Global only —
        # the other ADOMs' blueprint allowlists do not name it.
        ("app.views.packet_capture", "bp"),
        ("app.views.response_times", "bp"),     # FortiWeb, FortiADC and Global
        ("app.views.backups", "bp"),
        ("app.views.logs", "bp"),
        ("app.views.search", "bp"),
        ("app.views.concept_map", "bp"),
        ("app.views.diagram_export", "bp"),
        ("app.views.dns_tool", "bp"),
        ("app.views.reach_batch", "bp"),
        ("app.views.scout", "bp"),
        ("app.views.config_compare", "bp"),
        ("app.views.calendar", "bp"),
        ("app.views.console", "bp"),
        ("app.views.users", "bp"),
        ("app.views.profiles", "bp"),
        ("app.views.metrics", "bp"),
        ("app.views.monitoring", "bp"),
        ("app.views.deep_monitor", "bp"),
        ("app.views.service_monitor", "bp"),
        ("app.views.monitor_analytics", "bp"),
        ("app.views.monitor_reports", "bp"),
        ("app.views.metrics_admin", "bp"),
        # Monitoring lives under /observability/monitoring/ since 2026-11-17;
        # the old /monitoring, /metrics and /analysis paths answer 308 there.
        ("app.views.monitoring_legacy", "bp"),
        # Monitoring › Service checks (2026-11-17): /observability/monitoring/checks/
        ("app.views.service_checks", "bp"),
        ("app.views.cr_types", "bp"),
        # Administrator > Change Management > Triggers (the condition) and
        # Automation > Automations > On a trigger (its implementation).
        ("app.views.triggers", "bp"),
        ("app.views.event_automations", "bp"),
        ("app.views.capacity", "bp"),
        # Administrator → Diagnostic Battery. NOT /web-prefixed: it works on
        # the active ADOM (every device ADOM, plus a summary in Global).
        ("app.views.diag_battery", "bp"),
        ("app.views.audit", "bp"),
        ("app.views.registry", "bp"),
        ("app.views.apilib_fieldmap", "bp"),
        ("app.views.build_compat", "bp"),


        ("app.views.schema_builds", "bp"),
        ("app.views.api_explorer", "bp"),
        ("app.views.templates", "bp"),
        ("app.views.factory_catalog", "bp"),
        ("app.views.signatures", "bp"),
        ("app.views.fleet_objects", "bp"),
        ("app.views.waf", "bp"),
        ("app.views.import_backup", "bp"),
        ("app.views.structure", "bp"),
        ("app.views.classification", "bp"),
        ("app.views.segments", "bp"),
        ("app.views.naming", "bp"),
        ("app.views.scheduled_actions", "bp"),
        # Second surface out of the SAME module (see its docstring):
        # user-scope Automations. ``web_prefixed`` is keyed by module
        # path, so this one picks up the /web ADOM prefix too.
        ("app.views.scheduled_actions", "user_bp"),
        ("app.views.cert_manager", "bp"),
        ("app.views.mass_deploy", "bp"),
        ("app.views.change_requests", "bp"),
        ("app.views.upgrade_flow", "bp"),
        ("app.views.migration_report", "bp"),
        ("app.views.provisioning", "bp"),
        ("app.views.device_provision", "bp"),
        ("app.views.section_config", "bp"),
        ("app.views.section_catalog", "bp"),
        ("app.views.settings", "bp"),
        ("app.views.integrations", "bp"),
        ("app.views.reports", "bp"),
        ("app.views.locks", "bp"),
        ("app.views.database", "bp"),
        ("app.views.script_library", "bp"),
        ("app.views.studio", "bp"),
        ("app.views.apps", "bp"),
        ("app.views.user_groups", "bp"),
        # App-scoped access (2026-10-30): Directory connections, App sign-in
        # (Administrator > Access) and the /a/ portal of Apps-only accounts.
        ("app.views.directory_connections", "bp"),
        ("app.views.apps_portal", "bp"),
        ("app.views.service_owners", "bp"),
        ("app.views.service_owners", "requests_bp"),
        ("app.views.scripts", "bp"),
        ("app.views.system_backup", "bp"),
        ("app.views.self_update", "bp"),
        ("app.views.container_ops", "bp"),
        ("app.views.ha", "bp"),
        ("app.views.plugins", "bp"),
        ("app.views.lua_studio", "bp"),
        ("app.api", "bp"),
        ("app.api_v1", "bp"),
        ("app.views.api_tokens", "bp"),
        ("app.views.appids", "bp"),
        ("app.views.advisor", "bp"),
        ("app.views.bookmarks", "bp"),
        ("app.views.artifacts", "bp"),
        ("app.views.sentinel", "bp"),
        # Per-ADOM "what this ADOM holds" — backups on the server, SoT
        # history, firmware, identity. NOT /web-prefixed: it is scoped by the
        # current ADOM, and every ADOM including global renders it.
        ("app.views.adom_assets", "bp"),
        # Administrator > Security > Device accounts (2026-12-29): every ADOM.
        ("app.views.device_accounts", "bp"),
        # Observability (lab, 2026-11-05): the satom-observability views over
        # SATOM's own data at /observability/. Read-only, no menu entry, no
        # schema -- removing the trial is this line plus its own files.
        ("app.views.observability_lab", "bp"),
        # Web Server Manager (Linux ADOM): /webserver/
        ("app.views.wsm", "bp"),
        # Operations > Incidents (SAT-INC-, 2026-11-08): /incidents/. Not
        # /web-prefixed: every ADOM draws it, scoped by the appliances the
        # ADOM sees.
        ("app.views.incidents", "bp"),
        # Operations > What changed? (timeline, undo, monitor only): every ADOM.
        ("app.views.what_changed", "bp"),
        ("app.views.prevention", "bp"),
        # Operations > Shift handover (2026-12-29): every ADOM.
        ("app.views.shift_handover", "bp"),
        # Appliances > Retired devices (2026-12-29): every ADOM.
        ("app.views.device_retire", "bp"),
        # Diagram Studio (2026-11-17): /diagram-studio/ (library, import,
        # editor, symbol libraries) and /diagrams/<id> (published viewer).
        # Not /web-prefixed: the Diagrams group is drawn in every ADOM and
        # its rows are ADOM-scoped (CHROME_BPS).
        ("app.views.diagram_studio", "bp"),
        ("app.views.diagrams", "bp"),
    ]

    # FortiWeb-scoped areas live under the /web ADOM prefix (2026-07-07).
    # url_for() picks the prefix up automatically; legacy top-level paths are
    # rewritten by the WSGI shim in create_app so old links/tests keep working.
    web_prefixed = {
        "app.views.workspace", "app.views.objedit", "app.views.regex_lab",
        "app.views.server_objects", "app.views.web_protection",
        "app.views.exceptions", "app.views.backups", "app.views.logs",
        "app.views.import_backup", "app.views.section_config",
        "app.views.section_catalog", "app.views.templates",
        "app.views.factory_catalog",
        "app.views.signatures", "app.views.structure",
        "app.views.classification", "app.views.segments", "app.views.naming",
        "app.views.line_profiles", "app.views.spo_wizard",
        "app.views.scheduled_actions", "app.views.event_automations",
        "app.views.change_requests",
        "app.views.upgrade_flow",
        "app.views.migration_report",
        "app.views.provisioning", "app.views.firmware",
        "app.views.release_notes", "app.views.capacity",
        "app.views.registry", "app.views.api_explorer",
        "app.views.apilib_fieldmap", "app.views.build_compat",
        "app.views.appids", "app.views.mass_deploy",
    }
    for module_path, attr in blueprints:
        try:
            module = importlib.import_module(module_path)
            bp = getattr(module, attr)
            if module_path in web_prefixed:
                app.register_blueprint(bp, url_prefix='/web' + (bp.url_prefix or ''))
            else:
                app.register_blueprint(bp)
        except ModuleNotFoundError:
            logger.debug("Blueprint module %r not found — skipping.", module_path)
        except AttributeError:
            logger.warning(
                "Blueprint attribute %r not found in %r — skipping.",
                attr,
                module_path,
            )


def _seed_profiles() -> None:
    """Upsert the three system profiles. Their permission sets are re-synced
    from code on every boot so adding a new granular key automatically extends
    the admin (and, where applicable, operator/readonly) system profiles."""
    from . import permissions as perm
    from .models import Profile

    try:
        for name, keys in perm.SYSTEM_PROFILES.items():
            p = Profile.query.filter_by(name=name).first()
            if p is None:
                p = Profile(name=name, is_system=True)
                db.session.add(p)
            p.is_system = True
            p.description = perm.SYSTEM_PROFILE_META.get(name, "")
            p.permission_set = set(keys)
        db.session.commit()
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()



def _seed_reports() -> None:
    """Insert-only seed of the curated builtin reports (never overwrites an
    existing builtin; operator clones survive). Never blocks boot."""
    import logging
    try:
        from .services import report_builder
        created = report_builder.seed_builtin_reports()
        if created:
            logging.getLogger(__name__).info(
                "Report seed: %d builtin reports imported", created)
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()


def _seed_cr_types() -> None:
    """Seed the documentary change types the product ships, once each (an
    administrator who deletes one keeps it deleted). Never blocks boot."""
    import logging
    try:
        from .services import cr_types
        created = cr_types.seed_defaults()
        if created:
            logging.getLogger(__name__).info(
                "Change types seed: %d documentary type(s) created", created)
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()


def _seed_capacity() -> None:
    """Insert-only seed of published capacity limits from capacity_seed.json
    (admin edits are never touched; see services.capacity.seed_from_json)."""
    import logging
    try:
        from .services import capacity
        added = capacity.seed_from_json()
        if added:
            logging.getLogger(__name__).info(
                "Capacity seed: %d limit rows imported", added)
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()


def _assign_missing_profiles() -> None:
    """Give every user that still has no profile the system profile matching
    their legacy ``role`` (one-time migration; new users get a profile at
    creation time)."""
    from . import permissions as perm
    from .models import Profile, User

    try:
        by_name = {p.name: p for p in Profile.query.filter_by(is_system=True).all()}
        changed = False
        for u in User.query.filter(User.profile_id.is_(None)).all():
            target = by_name.get(perm.role_to_profile_name(u.role))
            if target is not None:
                u.profile_id = target.id
                changed = True
        if changed:
            db.session.commit()
    except Exception:  # noqa: BLE001
        db.session.rollback()


#: ``flask`` options that take a value, so the word after them is not the command.
_FLASK_VALUE_OPTIONS = ("--app", "-A", "--env-file", "-e")


def is_schema_command(argv: list[str] | None = None) -> bool:
    """True when this process is ``flask db ...`` (``python -m flask db ...``).

    Alembic owns the schema there, so the boot bootstrap must not run: its
    seeds read the models (``User.query.first()`` joins ``profiles``), and the
    models already declare the columns the pending migrations are about to
    add. On a node one release behind, that query died with "column
    profiles.device_scope does not exist" before Alembic ever ran, and the
    update rolled back (SA-0021, 4.11.4 -> 4.11.6).

    ``satom execute restart-all`` and ``install.sh`` already set
    ``FORTINET_SKIP_DB_BOOTSTRAP``; the update runner of every release up to
    4.11.6 and the container entrypoint do not, and the runner that applies an
    update is the one already installed -- so the decision lives here, in the
    code the package brings, not in ``deploy/``.
    """
    import sys

    argv = sys.argv if argv is None else argv
    if not argv or os.path.basename(argv[0]) not in ("flask", "__main__.py"):
        return False
    args, i = list(argv[1:]), 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in _FLASK_VALUE_OPTIONS else 1
    return i < len(args) and args[i] == "db"


#: Operator-supplied password for the FIRST admin (installers pass it through).
ADMIN_PASSWORD_ENV = "SATOM_ADMIN_PASSWORD"
#: Where a GENERATED first-admin password is written (mode 0600).
ADMIN_PASSWORD_FILE_ENV = "SATOM_ADMIN_PASSWORD_FILE"
ADMIN_PASSWORD_FILENAME = "initial-admin-password"


def admin_password_file() -> str:
    """Path of the generated first-admin password: $SATOM_ADMIN_PASSWORD_FILE,
    else ``initial-admin-password`` in the install dir (the app root)."""
    return (os.environ.get(ADMIN_PASSWORD_FILE_ENV)
            or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            ADMIN_PASSWORD_FILENAME))


def _drop_stale_admin_password_file() -> None:
    """Delete the generated first-admin password once it no longer opens the
    admin account: after the change it is a plaintext credential for nobody,
    and nothing else ever removed it."""
    from .models import User

    path = admin_password_file()
    try:
        with open(path, encoding="utf-8") as fh:
            password = fh.read().strip()
    except OSError:
        # shortcut: install.sh leaves it root-only, so the app cannot read it
        # and it stays; that installer tells the operator to delete it.
        return
    admin = User.query.filter_by(username="admin").first()
    if admin is not None and admin.password_hash and admin.check_password(password):
        return  # still the live password: the operator has not changed it yet
    try:
        os.unlink(path)
    except OSError:
        return  # another worker removed it first
    logging.getLogger(__name__).warning(
        "Removed %s: the admin password it held is no longer in use.", path)


def _seed_admin() -> str | None:
    """Create the first admin user if the users table is empty.

    There is no default password. The product used to ship one literal, which
    made every fresh install's admin a published credential. Now the password
    is the operator's ($SATOM_ADMIN_PASSWORD) or, when none is given, a random
    one written ONLY to a 0600 file (see :func:`admin_password_file`) --
    never to a log. An existing admin is never touched.

    Returns the file's path when a password was generated, else None. If the
    file cannot be written no admin is created at all: an admin whose password
    nobody can read is a locked door, and the next start retries.
    """
    import secrets

    from .models import Role, User
    from sqlalchemy.exc import IntegrityError

    if User.query.first() is not None:
        _drop_stale_admin_password_file()
        return None

    log = logging.getLogger(__name__)
    password = os.environ.get(ADMIN_PASSWORD_ENV) or ""
    path = tmp = None
    if not password:
        password = secrets.token_urlsafe(18)
        path = admin_password_file()
        # Written to a private temp name first and moved into place only by
        # the worker whose INSERT won: gunicorn workers seed concurrently, and
        # a loser overwriting the file would leave it holding a password that
        # was never set.
        tmp = "%s.%d.tmp" % (path, os.getpid())
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(password + "\n")
        except OSError as exc:
            log.error("No admin user was created: the generated password could "
                      "not be stored in %s (%s). Set %s, or make that location "
                      "writable, and restart.", path, exc, ADMIN_PASSWORD_ENV)
            return None

    admin = User(
        username="admin",
        role=Role.admin.value,
        created_at=datetime.utcnow(),
        is_active=True,
    )
    admin.set_password(password)
    db.session.add(admin)
    won = False
    try:
        db.session.commit()
        won = True
    except IntegrityError:
        db.session.rollback()  # Another worker seeded first — that's fine
    finally:
        if tmp and not won:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    if not won or path is None:
        return None
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    log.warning("Admin user 'admin' created with a generated password, stored in "
                "%s (mode 0600). Change it after first login, then delete the file.",
                path)
    return path


def _seed_acme_providers() -> None:
    """Insert-only seed of the ACME DNS-01 provider catalog from the
    git-tracked ``acme_providers.yaml``. Operator edits (renamed env vars,
    custom providers, disabled rows) are never overwritten — same contract as
    the endpoint registry."""
    import logging

    try:
        from .services import acme_providers
        added = acme_providers.seed_from_yaml()
        if added:
            logging.getLogger(__name__).info(
                "ACME seed: %d DNS providers imported from acme_providers.yaml",
                added)
        # The catalog is only useful if every `flag` is a code the installed
        # client implements; repair the rows we shipped with a stale one.
        repaired = acme_providers.repair_stale_flags()
        if repaired:
            logging.getLogger(__name__).warning(
                "ACME seed: repaired %d provider flag(s) the client rejects",
                repaired)
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()


def _seed_adoms() -> None:
    """Insert-only seed of the ADOM registry (``adoms`` table) from the
    canonical defaults in ``branding._FALLBACK``. Operator edits are never
    touched (seed is keyed by ADOM ``key``); see ``branding.seed_defaults``."""
    import logging
    try:
        from .branding import seed_defaults
        added = seed_defaults()
        if added:
            logging.getLogger(__name__).info(
                "ADOM seed: %d ADOMs imported into the registry", added)
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()


def _seed_analytics_boards() -> None:
    """Reconcile the built-in analytics boards from code.

    RECONCILED, not insert-only — the opposite of the theme seed, and for a
    reason worth stating. A built-in board carries no operator intent to
    preserve: the UI refuses to edit or delete one, so any difference between
    the row and the code is drift, not a decision. Reconciling means a board
    improved in a release reaches installations that already have it, instead
    of freezing at whatever shipped first. Operator-authored boards (``builtin``
    false) are never touched.

    The panels use RULE selection rather than probe ids so a fresh install with
    no probes yet still gets working boards: the rules resolve to nothing today
    and to every matching probe the moment Discover creates them.
    """
    from .models import db
    from .models_analytics import MonitorDashboard, MonitorPanel

    boards = [
        {
            # The ONLY board that works at fleet scale. Rule panels enumerate
            # probe rows; at 100 devices x 750 policies there are no probe rows
            # to enumerate — the metrics store holds those series and answers
            # by SELECTOR. topk() bounds every panel to what a chart can show.
            "slug": "fleet-metrics", "title": "Fleet metrics (store)",
            "position": 5, "product": "",
            "description": "Selector-driven view of the local metrics store — "
                           "scales to the whole fleet because nothing here "
                           "enumerates series by hand.",
            "default_range": "24h",
            "mode": "metricsql",
            # Only metrics EVERY product with a box collector reports. The
            # throughput and per-policy panels moved to the FortiWeb board on
            # 2026-08-06: a built-in seeded with product "" is visible in every
            # ADOM, so an identity ADOM was rendering four panels whose series
            # its devices can never emit — empty charts that read as "quiet",
            # not as "not applicable".
            "panels": [
                {"title": "CPU used — all devices", "viz": "line", "width": 6,
                 "vm_expr": "satom_box_cpu_pct", "vm_unit": "%",
                 "vm_legend": "device", "show_band": False},
                {"title": "Memory used — all devices", "viz": "line", "width": 6,
                 "vm_expr": "satom_box_mem_pct", "vm_unit": "%",
                 "vm_legend": "device", "show_band": False},
                {"title": "Collectors failing", "viz": "line", "width": 12,
                 "vm_expr": "sum by (collector) (last_over_time(satom_scrape_up[65m]) == bool 0)",
                 "vm_unit": "targets", "vm_legend": "collector",
                 "show_band": False},
            ],
        },
        {
            # The panels that left fleet-metrics. Product-scoped, so they show
            # up in the FortiWeb ADOM and nowhere else.
            "slug": "fortiweb-traffic-store",
            "title": "Traffic & policies (store)", "position": 6,
            "product": "fortiweb",
            "description": "Throughput and per-policy load read by SELECTOR "
                           "from the metrics store — the only shape that "
                           "survives a fleet with hundreds of policies.",
            "default_range": "24h",
            "mode": "metricsql",
            "panels": [
                {"title": "Device throughput", "viz": "area", "width": 12,
                 "vm_expr": 'satom_total_throughput_bps{kind="fortiweb"}',
                 "vm_unit": "bit/s", "vm_legend": "device", "show_band": False},
                {"title": "Busiest policies (top 10 by conn/s)", "viz": "line",
                 "width": 12,
                 "vm_expr": 'topk_avg(10, satom_policy_conn_per_sec{kind="fortiweb"})',
                 "vm_unit": "conn/s", "show_band": False},
                {"title": "Policies not enabled", "viz": "line",
                 "width": 12,
                 "vm_expr": 'sum by (device) (satom_policy_up{kind="fortiweb"} == bool 0)',
                 "vm_unit": "policies", "vm_legend": "device",
                 "show_band": False},
            ],
        },
        {
            # FortiAuthenticator's equivalent of a traffic board. An identity
            # unit has no throughput to plot; what it runs out of is
            # ENTITLEMENT, and that cliff is invisible on a CPU chart.
            "slug": "fac-entitlement", "title": "Entitlement & tokens",
            "position": 7, "product": "fortiauthenticator",
            "description": "Licence headroom and FortiToken pools — the "
                           "ceilings this product actually hits.",
            "default_range": "7d",
            "mode": "metricsql",
            "panels": [
                {"title": "Licence consumed", "viz": "line", "width": 6,
                 "vm_expr": "satom_fac_licence_pct", "vm_unit": "%",
                 "vm_legend": "resource", "show_band": False},
                {"title": "Licence seats free", "viz": "line", "width": 6,
                 "vm_expr": "satom_fac_licence_total - satom_fac_licence_used",
                 "vm_unit": "seats", "vm_legend": "resource",
                 "show_band": False},
                {"title": "FortiToken pool consumed", "viz": "line", "width": 6,
                 "vm_expr": "satom_fac_token_pct", "vm_unit": "%",
                 "vm_legend": "pool", "show_band": False},
                {"title": "HA peer present", "viz": "line", "width": 6,
                 "vm_expr": "satom_fac_ha_peer", "vm_unit": "peer",
                 "vm_legend": "device", "show_band": False},
                {"title": "Collectors failing", "viz": "line", "width": 12,
                 "vm_expr": 'sum by (collector) (last_over_time(satom_scrape_up{kind="fortiauthenticator"}[65m]) == bool 0)',
                 "vm_unit": "targets", "vm_legend": "collector",
                 "show_band": False},
            ],
        },
        {
            # Rule-driven and cross-product: CPU/memory probes exist
            # on every product that has a box, and probe visibility is
            # already ADOM-scoped, so this board is correct anywhere.
            "slug": "fleet-overview", "title": "Fleet overview", "position": 10, "product": "",
            "description": "Processor, memory and availability across every "
                           "monitored appliance.",
            "default_range": "24h",
            "panels": [
                {"title": "CPU used", "viz": "line", "rule_kind": "cpu",
                 "width": 6, "show_band": True},
                {"title": "Memory used", "viz": "line", "rule_kind": "memory",
                 "width": 6, "show_band": True},
                {"title": "Availability by probe", "viz": "heatmap",
                 "rule_kind": "cpu", "width": 12, "height": 240},
                {"title": "Peak CPU", "viz": "stat", "rule_kind": "cpu",
                 "stat_func": "max", "width": 4, "height": 190,
                 "compare_prev": True},
                {"title": "Peak memory", "viz": "stat", "rule_kind": "memory",
                 "stat_func": "max", "width": 4, "height": 190,
                 "compare_prev": True},
                {"title": "Healthy %", "viz": "stat", "rule_kind": "cpu",
                 "stat_func": "healthy_pct", "width": 4, "height": 190,
                 "compare_prev": True},
            ],
        },
        {
            # FortiWeb-only: throughput, per-policy sessions and HTTP
            # transactions all come from the FortiWeb monitor API.
            "slug": "traffic", "title": "Traffic & sessions", "position": 20, "product": "fortiweb",
            "description": "Throughput, concurrent sessions and HTTP "
                           "transactions read from the appliance monitor API.",
            "default_range": "24h",
            "panels": [
                {"title": "Throughput", "viz": "area", "rule_kind": "throughput",
                 "width": 12, "show_band": True, "show_v2": True},
                {"title": "Sessions per policy", "viz": "line",
                 "rule_kind": "policy_sessions", "width": 6},
                {"title": "Box sessions", "viz": "line", "rule_kind": "sessions",
                 "width": 6},
                {"title": "HTTP transactions", "viz": "bar",
                 "rule_kind": "transactions", "width": 12, "height": 240},
            ],
        },
        {
            # FortiWeb-only: proxyd has no counterpart on any other
            # product (no REST endpoint anywhere exposes process
            # state) and interface drift reads the FortiWeb harvest.
            "slug": "service-health", "title": "Service health", "position": 30, "product": "fortiweb",
            "description": "Synthetic response time, the proxyd daemon and "
                           "interface drift.",
            "default_range": "7d",
            "panels": [
                {"title": "Response time", "viz": "line", "rule_kind": "https",
                 "width": 8, "show_band": True},
                {"title": "Slowest response", "viz": "stat", "rule_kind": "https",
                 "stat_func": "max", "width": 4, "height": 190},
                {"title": "proxyd memory", "viz": "line", "rule_kind": "proxyd",
                 "width": 6, "show_v2": True},
                {"title": "Interface drift", "viz": "status",
                 "rule_kind": "interface", "width": 6, "height": 220},
                {"title": "Probe summary", "viz": "table", "rule_kind": "https",
                 "width": 12, "height": 260},
            ],
        },
        {
            # Rule-driven counterpart of fac-entitlement: reads the licence and
            # token PROBES, so it carries their thresholds and their graded
            # verdict rather than a raw series.
            "slug": "fac-identity", "title": "Identity health", "position": 40,
            "product": "fortiauthenticator",
            "description": "Licence and FortiToken probes, with the thresholds "
                           "the operator set on them.",
            "default_range": "7d",
            "panels": [
                {"title": "Licence consumed", "viz": "line",
                 "rule_kind": "licence", "width": 6, "show_band": True},
                {"title": "FortiToken pools", "viz": "line",
                 "rule_kind": "tokens", "width": 6, "show_band": True},
                {"title": "Peak licence use", "viz": "stat",
                 "rule_kind": "licence", "stat_func": "max", "width": 4,
                 "height": 190, "compare_prev": True},
                {"title": "Processor", "viz": "line", "rule_kind": "cpu",
                 "width": 4, "height": 190},
                {"title": "Memory", "viz": "line", "rule_kind": "memory",
                 "width": 4, "height": 190},
                {"title": "Probe summary", "viz": "table",
                 "rule_kind": "licence", "width": 12, "height": 260},
            ],
        },
        {
            # ONE board for every device in the fleet. The device moves out of
            # the panels and into a picker, so fifty appliances are fifty
            # SELECTIONS rather than fifty boards to build and keep in step.
            # Every panel is store-backed and filtered by $device.
            "slug": "device-drilldown", "title": "Device drill-down",
            "position": 7, "product": "",
            "description": "Everything the store knows about ONE appliance. "
                           "Pick the device above — the board is the same for "
                           "all of them, so a newly onboarded appliance needs "
                           "no new board.",
            "default_range": "24h",
            "mode": "metricsql",
            "variables": [
                {"name": "device", "label": "Device", "label_key": "device"},
            ],
            "panels": [
                {"title": "CPU used", "viz": "line", "width": 6,
                 "vm_expr": 'satom_box_cpu_pct{device=~"$device"}',
                 "vm_unit": "%", "vm_legend": "device", "show_band": False},
                {"title": "Memory used", "viz": "line", "width": 6,
                 "vm_expr": 'satom_box_mem_pct{device=~"$device"}',
                 "vm_unit": "%", "vm_legend": "device", "show_band": False},
                {"title": "Concurrent sessions", "viz": "line", "width": 6,
                 "vm_expr": 'satom_box_sessions{device=~"$device"}',
                 "vm_unit": "sessions", "vm_legend": "device",
                 "show_band": False},
                {"title": "New connections / s", "viz": "line", "width": 6,
                 "vm_expr": 'satom_box_conn_per_sec{device=~"$device"}',
                 "vm_unit": "conn/s", "vm_legend": "device",
                 "show_band": False},
                {"title": "Interfaces down", "viz": "line", "width": 6,
                 "vm_expr": 'sum by (device) (satom_iface_up{device=~"$device"} == bool 0)',
                 "vm_unit": "ports", "vm_legend": "device", "show_band": False},
                {"title": "Published services", "viz": "line", "width": 6,
                 "vm_expr": 'satom_policy_count{device=~"$device"}',
                 "vm_unit": "services", "vm_legend": "device",
                 "show_band": False},
                # Absence is not health: a collector that stops answering has
                # to be visible on the device's own board, not only on Fleet.
                {"title": "Collectors failing", "viz": "line", "width": 12,
                 "vm_expr": 'sum by (collector) (last_over_time(satom_scrape_up{device=~"$device"}[65m]) == bool 0)',
                 "vm_unit": "collectors", "vm_legend": "collector",
                 "show_band": False, "height": 220},
            ],
        },
        {
            # The per-service view, and the reason variables CHAIN: $policy is
            # enumerated with a match that already references $device, so the
            # policy picker offers only services that exist on the selected
            # appliance instead of every policy in the fleet.
            "slug": "service-drilldown", "title": "Service drill-down",
            "position": 8, "product": "",
            "description": "One published service — FortiWeb server policy or "
                           "FortiADC virtual server. The policy picker is "
                           "scoped to the device picked above.",
            "default_range": "24h",
            "mode": "metricsql",
            "variables": [
                {"name": "device", "label": "Device", "label_key": "device",
                 "match": 'satom_policy_up'},
                {"name": "policy", "label": "Service", "label_key": "policy",
                 "match": 'satom_policy_up{device=~"$device"}'},
            ],
            "panels": [
                {"title": "Service up", "viz": "status", "width": 12,
                 "height": 200,
                 "vm_expr": 'satom_policy_up{device=~"$device",policy=~"$policy"}',
                 "vm_unit": "up", "vm_legend": "policy", "show_band": False},
                {"title": "Sessions", "viz": "line", "width": 6,
                 "vm_expr": 'satom_policy_sessions{device=~"$device",policy=~"$policy"}',
                 "vm_unit": "sessions", "vm_legend": "policy",
                 "show_band": False},
                {"title": "Connections / s", "viz": "line", "width": 6,
                 "vm_expr": 'satom_policy_conn_per_sec{device=~"$device",policy=~"$policy"}',
                 "vm_unit": "conn/s", "vm_legend": "policy",
                 "show_band": False},
                {"title": "Client RTT", "viz": "line", "width": 4,
                 "vm_expr": 'satom_policy_client_rtt_ms{device=~"$device",policy=~"$policy"}',
                 "vm_unit": "ms", "vm_legend": "policy", "show_band": False},
                {"title": "Server RTT", "viz": "line", "width": 4,
                 "vm_expr": 'satom_policy_server_rtt_ms{device=~"$device",policy=~"$policy"}',
                 "vm_unit": "ms", "vm_legend": "policy", "show_band": False},
                {"title": "App response", "viz": "line", "width": 4,
                 "vm_expr": 'satom_policy_app_response_ms{device=~"$device",policy=~"$policy"}',
                 "vm_unit": "ms", "vm_legend": "policy", "show_band": False},
                {"title": "Throughput", "viz": "area", "width": 12,
                 "vm_expr": 'satom_policy_throughput_bps{device=~"$device",policy=~"$policy"}',
                 "vm_unit": "bps", "vm_legend": "policy", "show_band": False},
            ],
        },
    ]

    changed = False
    for spec in boards:
        panels = spec.pop("panels")
        mode = spec.pop("mode", "rule")
        # Variables are stored as JSON text. Dumping through the parser (rather
        # than json.dumps on the literal) means a malformed built-in definition
        # is caught here, at boot, instead of rendering a picker that changes
        # nothing.
        from .services.dashboard_vars import dump as _dump_vars
        spec["variables"] = _dump_vars(spec.pop("variables", []))
        board = MonitorDashboard.query.filter_by(slug=spec["slug"]).first()
        if board is None:
            board = MonitorDashboard(slug=spec["slug"], builtin=True, product="")
            db.session.add(board)
            changed = True
        elif not board.builtin:
            # An operator board took this slug. Theirs wins; the built-in is
            # simply not reconciled rather than silently overwritten.
            continue
        for key, val in spec.items():
            if getattr(board, key, None) != val:
                setattr(board, key, val)
                changed = True
        board.builtin = True
        db.session.flush()

        # Panels are replaced wholesale. Diffing them would need a stable
        # identity a built-in panel does not have (its title is the only
        # candidate and titles change between releases), and the board is
        # read-only anyway, so there is nothing an operator could lose.
        existing = list(board.panels)
        want = [dict(pos=i * 10, **p) for i, p in enumerate(panels)]
        if len(existing) != len(want) or _panels_differ(existing, want):
            for old in existing:
                db.session.delete(old)
            db.session.flush()
            for item in want:
                item = dict(item)
                pos = item.pop("pos")
                db.session.add(MonitorPanel(
                    dashboard_id=board.id, position=pos,
                    select_mode=mode, **item))
            changed = True
    if changed:
        db.session.commit()


def _panels_differ(existing, want) -> bool:
    """True when a built-in board's panels no longer match the code."""
    for old, new in zip(existing, want):
        for key, val in new.items():
            if key == "pos":
                continue
            if getattr(old, key, None) != val:
                return True
    return False


def _seed_themes() -> None:
    """Insert-only seed of the built-in UI themes (``ui_themes`` table).

    Operator-created themes are never touched (seed is keyed by ``slug``), and
    the built-ins cannot be edited or deleted — they are the recovery path when
    a custom palette makes the console unreadable.
    """
    import logging
    try:
        from .services.theme_service import seed_defaults
        added = seed_defaults()
        if added:
            logging.getLogger(__name__).info(
                "Theme seed: %d built-in themes imported", added)
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()


def _seed_registry() -> None:
    """Seed the endpoint registry from each product's endpoint baseline.

    The shipped baselines (``app/registry/baselines/<product>.json``, sealed,
    pinned to a firmware build) are inserted if the database lacks them, and
    the registry is reconciled to the active baseline once per promotion. Rows
    an operator edited or disabled are never touched; see
    ``services.api_baseline``. This replaced the insert-only sync from the four
    hand-written ``endpoints*.yaml`` files.
    """
    import logging

    try:
        from .services import api_baseline
        applied = api_baseline.boot()
        for product, res in applied.items():
            logging.getLogger(__name__).info(
                "Endpoint baseline applied to the %s registry: %s", product, res)
    except Exception:  # noqa: BLE001 — never block boot on seeding
        db.session.rollback()
