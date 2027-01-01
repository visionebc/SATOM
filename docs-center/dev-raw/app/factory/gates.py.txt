"""The gates every request passes before its view: ADOM, access control, selected device."""
from __future__ import annotations

from flask import g, request

from ..extensions import real_client_ip as _client_ip


def register(app) -> None:
    from .. import CHROME_BPS, _ip_allowed

    # -- product selection gate ------------------------------------------
    # PER-TAB ADOM (2026-07-07): the ADOM a request runs in is resolved PER
    # REQUEST into ``g.product`` — URL scope > X-ADOM header (each browser
    # tab's sessionStorage, sent by turbo-boot.js/main.js) > ``_adom`` form
    # field (native form posts can't carry headers) > session cookie. The
    # session is only the DEFAULT for header-less full loads / brand-new
    # tabs; NAVIGATION NEVER MUTATES IT anymore (the old ADOM-jump wrote
    # session['product'], so switching ADOM in one tab flipped every other
    # tab). Only the explicit switches (product.enter / product.set_product
    # and the '/' + '/web/' homes) still write the session.
    #: The measured-GUI routes shared by FortiWeb, FortiGate and
    #: FortiAuthenticator (views.workspace, services.gui_products).
    _GUI_ENGINE_EPS = frozenset({
        'workspace.fwgui_index', 'workspace.fwgui_list', 'workspace.fwgui_refresh',
        'workspace.fwgui_object', 'workspace.fwgui_new', 'workspace.fwgui_save',
        # a device's FORGE page (2026-12-28): FORGE has controls for three products
        'exceptions.forge_packages', 'exceptions.forge_import',
        'exceptions.forge_deploy', 'exceptions.forge_remove'})

    def _gui_engine_kind(ep):
        """'fortigate' / 'fortiauthenticator' / 'fortiadc' / 'fortianalyzer'
        when ``ep`` is a measured-GUI page of such a device (its
        ``appliance_id``), else None. FortiWeb pages keep the FortiWeb gating
        exactly as before."""
        if ep not in _GUI_ENGINE_EPS:
            return None
        args = request.view_args or {}
        aid = args.get('appliance_id') or args.get('id')
        if not aid:
            return None
        try:
            from ..models import Appliance as _ApplGx
            from ..extensions import db as _dbgx
            kind = _dbgx.session.query(_ApplGx.kind).filter_by(id=int(aid)).scalar()
        except Exception:  # noqa: BLE001 -- unknown device: the usual gate
            return None
        return kind if kind in ('fortigate', 'fortiauthenticator', 'fortiadc',
                                'fortianalyzer') else None

    @app.before_request
    def _product_gate():
        from flask import g, session, redirect, url_for, flash, jsonify
        from flask_login import current_user
        if not current_user.is_authenticated:
            return None
        ep = request.endpoint or ''
        bp_name = ep.split('.', 1)[0]
        from ..branding import PRODUCTS as _BRAND_PRODUCTS
        from ..services import product_scope as _pscope
        valid = tuple(_BRAND_PRODUCTS.keys())
        sess_prod = session.get('product')
        _allowed = _pscope.restricted_adoms()
        if sess_prod in valid and not _pscope.adom_allowed(sess_prod, _allowed):
            # The profile was narrowed while this session sat in an ADOM it no
            # longer grants. Without the reset every header-less request would
            # resolve to that ADOM and bounce below, forever.
            sess_prod = None
        if sess_prod not in valid:
            # No product chosen yet (fresh login / deep link) — default to the
            # Global ADOM instead of bouncing to the selector: every page is
            # reachable from Global and the ADOM switcher is one click away.
            session['product'] = sess_prod = 'global'
            session.permanent = True
        # NOTE: 'classification' is a Global-ADOM admin page (2026-07-07) and
        # 'templates'/'naming'/'capacity' are product-aware shared pages
        # linked from BOTH product ADOMs — none of them are URL-scoped.
        fortiweb_scoped = {
            'workspace', 'objedit', 'regex_lab', 'server_objects',
            'web_protection', 'exceptions', 'attack_search', 'logs',
            'import_backup', 'section_config', 'section_catalog',
            'signatures', 'structure',
            'segments',
            # Line profiles feed the FortiWeb line wizard, which reads them
            # under the device's product. Opened from the Global menu they
            # were filed under 'global' and the wizard never saw them.
            'line_profiles',
            # 'scheduled_actions' left this set on 2026-08-10, for the
            # reason 'change_requests' left it the day before: pinning
            # it to the FortiWeb ADOM meant the FortiADC/FAZ/FAC
            # consoles bounced off the page entirely, and the Global
            # console was re-pinned to 'fortiweb' by this very branch —
            # so Global's automation calendar was FortiWeb's, wearing
            # Global's chrome. Rows are scoped instead
            # (ScheduledAction.product, list AND by-id), and the action
            # catalog is filtered by spec.products per ADOM.
            # 'change_requests' left this set on 2026-08-09. Pinning it to the
            # FortiWeb ADOM meant a change window could only ever name a
            # FortiWeb: the FortiADC/FAZ/FAC consoles bounced off the page, and
            # even the Global console was re-pinned to 'fortiweb' by this very
            # branch, so its device picker showed FortiWebs only. A maintenance
            # window is a property of the DEVICE. Rows are scoped instead — a
            # CR is visible in an ADOM when it names a device that ADOM can see
            # (views.change_requests._cr_in_scope), by-id routes included.
            'provisioning', 'registry', 'api_explorer',
            # 'backups' left this set on 2026-10-03: the vault is per DEVICE
            # (FortiADC rows have one too), and pinning it to FortiWeb made
            # "View Backups" on a FortiADC from Global a 404. Rows are scoped
            # by visible_appliance_or_404 + require_device_scope instead.
        }
        hdr = (request.headers.get('X-ADOM') or '').strip().lower()
        # Explicit per-navigation ADOM pin via query string. Hard links /
        # non-Turbo navigations cannot send the X-ADOM header, so a shared
        # non-URL-scoped page (e.g. Firmware reached from the FAZ menu) would
        # fall back to the session cookie (often 'global') and lose its ADOM.
        # A '?_adom=<product>' on the link makes the scope deterministic.
        _qadom = (request.args.get('_adom') or '').strip().lower()
        if _qadom in valid:
            hdr = _qadom
        if hdr not in valid and request.method == 'POST' \
                and request.mimetype == 'application/x-www-form-urlencoded':
            # Native (non-Turbo) form posts carry the tab's ADOM as a hidden
            # field. urlencoded only — parsing multipart here would consume
            # the stream of large uploads before the view sees it.
            hdr = (request.form.get('_adom') or '').strip().lower()
        eff = hdr if hdr in valid else sess_prod
        if ep == 'index':
            eff = 'global'
        elif ep == 'fortiweb_home':
            eff = 'fortiweb'
        elif eff == 'global':
            # The Global ADOM sees EVERYTHING (both products). Opening a
            # product-scoped page is an ADOM jump for THIS TAB ONLY
            # (FortiManager-style); a concrete ADOM still bounces off the
            # other product's pages (the fortiadc branch below).
            if bp_name in fortiweb_scoped:
                eff = 'fortiweb'
            elif bp_name in ('adc', 'adc_api'):
                eff = 'fortiadc'
        elif eff == 'fortiweb' and bp_name in ('adc', 'adc_api'):
            # Entering the ADC area is always an explicit ADOM jump.
            eff = 'fortiadc'
        if bp_name in ('faz', 'faz_api'):
            # Entering the FortiAnalyzer area is always an explicit ADOM jump.
            eff = 'fortianalyzer'
        if bp_name in ('fac', 'fac_api'):
            # Same for FortiAuthenticator.
            eff = 'fortiauthenticator'
        if bp_name in ('fgt', 'fgt_api'):
            # And for FortiGate.
            eff = 'fortigate'
        if bp_name == 'wsm':
            # The Web Server Manager lives in the ADOM(s) it is switched on in
            # (capability ``webserver``, 2026-11-07; Linux by default): opening
            # it is an ADOM jump, like the FAZ / FAC / FGT areas, so its menu
            # is that ADOM's. Switched off everywhere, the view 404s.
            from ..services.wsm import module_adoms as _wsm_adoms
            _wa = _wsm_adoms()
            if _wa and eff not in _wa:
                eff = _wa[0]
        _gx_kind = _gui_engine_kind(ep)
        if _gx_kind:
            # The measured-GUI pages (workspace.fwgui_*) of a FortiGate, a
            # FortiAuthenticator, a FortiADC or a FortiAnalyzer are that
            # product's pages: opening one is an ADOM jump to the device's own
            # product, like its fgt / fac / adc / faz area.
            eff = _gx_kind
        if not _pscope.adom_allowed(eff, _allowed) and not (
                ep.startswith('auth.') or ep in ('static', 'healthz')):
            # ADOM confinement (profile → ADOMs). The filters in
            # services.product_scope already return zero rows for an ADOM
            # outside the set; this turns the empty page into a clear refusal.
            g.product = 'global'
            msg = ('Your profile does not include the %s ADOM.'
                   % _BRAND_PRODUCTS.get(eff, {}).get('name', eff))
            if request.is_json or request.accept_mimetypes.best == 'application/json' \
                    or request.path.startswith('/api/'):
                return jsonify({'ok': False, 'error': msg}), 403
            flash(msg, 'warning')
            return redirect(url_for('index'))
        g.product = eff
        always = {
            'static', 'index', 'fortiweb_home', 'service_worker',
            'upload_worker', 'updiag', 'healthz', 'healthz_primary',
            'healthz_backups', 'healthz_cert_renewals', 'healthz_reconciler',
            'product.select', 'product.set_product', 'product.switch',
            'product.enter', 'product.fortiadc_home',
            'product.placeholder_home',
            # The published manual: the same static pages for every ADOM and
            # for anonymous visitors, so there is nothing to scope.
            'manual.home', 'manual.page',
            # draw.io export: converts the drawing the page POSTs and reads
            # nothing from the database, so there is nothing to scope; the
            # diagrams that call it live in every ADOM.
            'diagram_export.drawio',
        }
        if ep in always or bp_name in CHROME_BPS or ep.startswith('auth.') or _gx_kind:
            return None
        if request.path.startswith('/observability/static/'):
            # The area's CSS/JS: the same files in every ADOM, and a <link>
            # carries no X-ADOM. Judged by the session's ADOM they were
            # redirected and Observability was drawn without its styles.
            return None
        if ep.startswith('sentinel.blocklist'):
            # Administrator > Security > IP blocking is in every ADOM's menu;
            # its rows are scoped by visible device (views.sentinel).
            return None
        if ep.startswith('waf.forge_') and eff in ('fortigate', 'fortiadc'):
            # WAF > FORGE > Signatures: the one WAF page that is not about
            # FortiWeb objects only; it lists this ADOM's own devices.
            return None
        # A page the device-ADOM menu draws LIVE for this product (the
        # FortiWeb-reference table, services/adom_menu.py) is reachable here
        # whatever the hand-kept sets below say: menu and gate share one rule.
        from ..services import adom_menu as _adom_menu
        if _adom_menu.gate_allows(bp_name, eff):
            return None
        if eff == 'fortiadc':
            # FortiADC sessions get the ADC area + the product-neutral shared
            # pages (fleet admin, audit, jobs, notifications, own profile) +
            # the fleet-wide sections that are product-neutral or ADC-aware:
            # the ADC API console (adc_api), Certificate Manager, and
            # the DB browser. 'cert_manager'/'database' are product-scoped;
            # 'adc_api' is the ADC-scoped API hub. RBAC still gates each write.
            adc_bps = {'concept_map', 'adc', 'adc_api', 'appliances', 'settings', 'audit',
                       'jobs', 'notifications', 'profiles', 'users',
                       'database', 'script_library', 'studio', 'apps', 'user_groups', 'directory_connections', 'apps_portal', 'locks',
                       # 'advisor' and 'adom_assets' are rendered into EVERY
                       # ADOM's sidebar by partials/nav_advisor.html and
                       # partials/nav_adom_assets.html. Both were missing from
                       # the three per-ADOM allowlists, so in the ADC/FAZ/FAC
                       # consoles those two live-looking entries REDIRECTED to
                       # the ADOM home — the exact defect 'scheduled_actions'
                       # had on 2026-08-10 and 'change_requests' the day
                       # before. tests/test_adom_menu_reachability.py now
                       # walks every rendered sidebar link in every ADOM, so
                       # the next entry added to a shared partial cannot
                       # repeat it. ('docs' left this set: that blueprint was
                       # deleted on 2026-08-02 and the string had been
                       # allowing nothing ever since.)
                       'advisor', 'adom_assets', 'console',
                       # Scout walks a FortiADC virtual server as well
                       # as a FortiWeb server policy, and the ADC Fleet
                       # group draws the entry. Allowing it here is what
                       # stops that click landing on /adc/ — the defect
                       # 'calendar_plan' shipped with on 2026-09-08.
                       'scout',
                       # Calendar, same story, and it shipped broken here:
                       # partials/nav_calendar.html is included in the Global,
                       # FortiWeb and FortiADC menus, but 'calendar_plan' was
                       # only ever reachable in the first two. An ADC operator
                       # saw the entry and the click landed on /adc/ — a live
                       # link that goes nowhere, which reads as broken rather
                       # than absent. Since 2026-10-11 every ADOM draws ONE
                       # Fleet group (partials/nav_fleet.html), so Scout and
                       # Calendar are in faz_bps / fac_bps / fgt_bps too.
                       'calendar_plan',
                       # Change Types is an Administration page, mirrored
                       # into every ADOM for the same reason Change Requests
                       # was: the form it configures is offered in every
                       # console, so pinning its editor to one ADOM would let
                       # four consoles use wording they cannot see or correct.
                       'cr_types',
                       # Triggers (Administrator) and their implementation
                       # (Automations > On a trigger): drawn in every ADOM's
                       # Automation menu.
                       'triggers', 'event_automations',
                       # Firmware (the image vault) is reachable through
                       # services/adom_menu.py since 2026-10-11: the FortiADC
                       # upgrade on the appliance page flashes vault images
                       # (897aa0ea), so the vault is needed here.
                       'device_provision',
                       # Scheduled Actions is mirrored into every ADOM
                       # (2026-08-10). Rows carry ScheduledAction.product
                       # and the catalog is cut to the actions whose
                       # spec.products includes this ADOM, so a console
                       # can only schedule work it can also see.
                       'scheduled_actions',
                       # Custom Views: Plugin Studio + Lua Studio are
                       # product-scoped (records stamped per ADOM), so the
                       # ADC ADOM reaches them and sees only its own.
                       'plugins', 'lua_studio',
                       # Product-scoped Fleet pages mirrored into the ADC ADOM
                       # (visible_appliances / product_scope keep them ADC-only).
                       # Monitoring, Metrics and Deep monitors are mirrored into
                       # every ADOM as of 2026-07-28 (reversing the 2026-07-07
                       # Global-only restructure): all three already scope their
                       # rows through visible_appliances(), so an ADOM sees only
                       # its own devices and probes, and anything added from the
                       # Global ADOM for a device of this product shows up here
                       # automatically. Certificate Manager stays Global-only.
                       'architecture', 'netarch', 'metrics', 'search', 'analysis',
                       'fleet_objects', 'dns_tool',
                       'monitoring', 'deep_monitor', 'service_monitor',
                       'response_times',
                       'monitor_analytics', 'monitor_reports',
                       # 2026-11-17: Service checks + the 308s of the old paths.
                       'service_checks', 'monitoring_legacy',
                       'metrics_admin',
                       # Backup vault (per-appliance; the ADC transport is the
                       # SSH config dump — services/backup.py kind branch).
                       'backups',
                       # Product-aware admin pages shared with FortiWeb.
                       # Release Notes: product-scoped harvester/browser
                       # (corpus filtered by g.product); reached from the
                       # ADC ADOM top-banner modal (2026-07-12).
                       'release_notes',
                       'templates', 'naming', 'capacity', 'api_tokens', 'api_v1',
                       # API library pages (2.13): Build compatibility is
                       # drawn at the foot of EVERY sidebar and Schema builds
                       # in each device ADOM's API group, but 2.13.0 shipped
                       # them in no allowlist — the click bounced to the ADOM
                       # home (tests/test_adom_menu_reachability.py).
                       'schema_builds', 'build_compat',
                       'change_requests', 'upgrade_flow', 'migration_report',
                       # Operations > Incidents (SAT-INC-, 2026-11-08) is drawn
                       # by partials/nav_fleet.html in EVERY ADOM, but shipped
                       # in no per-ADOM set: the click bounced to the ADOM home
                       # (tests/test_adom_menu_reachability.py). Rows are
                       # scoped by services/incidents.visible_query
                       # (visible_appliances), so a console sees only the
                       # incidents of its own devices and the unattached ones.
                       'incidents', 'what_changed', 'prevention', 'service_requests',
                       'shift_handover', 'device_retire'}
            adc_eps = {'product.fortiadc_home'}
            if bp_name not in adc_bps and ep not in adc_eps:
                return redirect(url_for('adc.index'))
        if eff == 'fortianalyzer':
            # FortiAnalyzer sessions get the FAZ area + the product-neutral
            # shared pages + the product-scoped Fleet/Administration pages
            # (Firmware, Network segment, Appliances, Audit). The Device
            # Manager / Log View / Reports ... sections are faz-blueprint
            # pages over the live JSON-RPC API. RBAC still gates each write.
            faz_bps = {'concept_map', 'faz', 'faz_api', 'appliances', 'settings', 'audit', 'jobs',
                       'notifications', 'profiles', 'users',
                       'advisor', 'adom_assets', 'console',   # see the adc_bps note
                       'database', 'script_library', 'studio', 'apps', 'user_groups', 'directory_connections', 'apps_portal', 'locks', 'firmware', 'segments',
                       'device_provision',
                       # Change Types is an Administration page, mirrored
                       # into every ADOM for the same reason Change Requests
                       # was: the form it configures is offered in every
                       # console, so pinning its editor to one ADOM would let
                       # four consoles use wording they cannot see or correct.
                       'cr_types',
                       # Triggers (Administrator) and their implementation
                       # (Automations > On a trigger): drawn in every ADOM's
                       # Automation menu.
                       'triggers', 'event_automations',
                       # Scheduled Actions is mirrored into every ADOM
                       # (2026-08-10). Rows carry ScheduledAction.product
                       # and the catalog is cut to the actions whose
                       # spec.products includes this ADOM, so a console
                       # can only schedule work it can also see.
                       'scheduled_actions',
                       # Scout + Calendar: drawn by the shared Fleet group
                       # (partials/nav_fleet.html) in every ADOM.
                       'scout', 'calendar_plan',
                       'architecture', 'netarch', 'metrics', 'search', 'analysis',
                       'fleet_objects', 'dns_tool', 'backups',
                       # Mirrored per-ADOM monitoring (2026-07-28) — see the
                       # ADC note above; scoping is by device kind.
                       'monitoring', 'deep_monitor', 'service_monitor',
                       'monitor_analytics', 'monitor_reports',
                       # 2026-11-17: Service checks + the 308s of the old paths.
                       'service_checks', 'monitoring_legacy',
                       'metrics_admin',
                       'release_notes', 'templates', 'naming', 'capacity',
                       'api_tokens', 'api_explorer', 'api_v1',
                       # API library pages (2.13): Build compatibility is
                       # drawn at the foot of EVERY sidebar and Schema builds
                       # in each device ADOM's API group, but 2.13.0 shipped
                       # them in no allowlist — the click bounced to the ADOM
                       # home (tests/test_adom_menu_reachability.py).
                       'schema_builds', 'build_compat',
                       'change_requests',
                       'incidents', 'what_changed', 'prevention', 'service_requests',
                       'shift_handover', 'device_retire',   # see the adc_bps note
                       'plugins', 'lua_studio'}
            if bp_name not in faz_bps:
                return redirect(url_for('faz.index'))
        elif eff == 'fortiauthenticator':
            # Shared pages + the product-scoped Fleet/Administration pages.
            # The Authentication/Certificate/Logging sections are fac-blueprint
            # pages. RBAC still gates each write.
            fac_bps = {'concept_map', 'fac', 'fac_api', 'appliances', 'settings', 'audit', 'jobs',
                       'notifications', 'profiles', 'users',
                       'advisor', 'adom_assets', 'console',   # see the adc_bps note
                       # NOT firmware: cap_firmware is False (its images are
                       # installed from its own web page). Backups come through
                       # services/adom_menu (backup.CONFIG_BACKUP_KINDS).
                       'database', 'script_library', 'studio', 'apps', 'user_groups', 'directory_connections', 'apps_portal', 'locks', 'segments',
                       'device_provision',
                       # Change Types is an Administration page, mirrored
                       # into every ADOM for the same reason Change Requests
                       # was: the form it configures is offered in every
                       # console, so pinning its editor to one ADOM would let
                       # four consoles use wording they cannot see or correct.
                       'cr_types',
                       # Triggers (Administrator) and their implementation
                       # (Automations > On a trigger): drawn in every ADOM's
                       # Automation menu.
                       'triggers', 'event_automations',
                       # Scheduled Actions is mirrored into every ADOM
                       # (2026-08-10). Rows carry ScheduledAction.product
                       # and the catalog is cut to the actions whose
                       # spec.products includes this ADOM, so a console
                       # can only schedule work it can also see.
                       'scheduled_actions',
                       'scout', 'calendar_plan',   # see the faz_bps note
                       'architecture', 'netarch', 'metrics', 'search', 'analysis',
                       'fleet_objects', 'dns_tool',
                       # Mirrored per-ADOM monitoring (2026-07-28) — scoping is
                       # by device kind, so a FAC session sees only FAC boxes.
                       'monitoring', 'deep_monitor', 'service_monitor',
                       'monitor_analytics', 'monitor_reports',
                       # 2026-11-17: Service checks + the 308s of the old paths.
                       'service_checks', 'monitoring_legacy',
                       'metrics_admin',
                       'templates', 'capacity',
                       'api_tokens', 'api_v1',
                       # Release Notes: product-scoped (corpus filtered by
                       # g.product); FortiAuthenticator release notes are
                       # harvested since 2026-10-07.
                       'release_notes',
                       # NOT lua_studio: FortiAuthenticator has no scripting
                       # object (its endpoint baseline declares
                       # none) and LuaScript.TARGETS therefore cannot list it.
                       # Letting the ADOM reach the studio only produced an
                       # editor with zero valid targets.
                       # API library pages (2.13): Build compatibility is
                       # drawn at the foot of EVERY sidebar and Schema builds
                       # in each device ADOM's API group, but 2.13.0 shipped
                       # them in no allowlist — the click bounced to the ADOM
                       # home (tests/test_adom_menu_reachability.py).
                       'schema_builds', 'build_compat',
                       'change_requests',
                       'incidents', 'what_changed', 'prevention', 'service_requests',
                       'shift_handover', 'device_retire',   # see the adc_bps note
                       'plugins'}
            if bp_name not in fac_bps:
                return redirect(url_for('fac.index'))
        elif eff == 'fortigate':
            # BASE ADOM (2026-10-07): the read-only fgt area + the shared,
            # product-scoped Fleet/Administration pages its sidebar draws.
            # Firmware and backups come through services/adom_menu. NOT
            # templates / lua_studio: SATOM has none for a FortiGate, and a
            # page the sidebar does not offer is a gate widened for nobody.
            fgt_bps = {'concept_map', 'fgt', 'fgt_api', 'appliances', 'settings', 'audit',
                       'jobs', 'notifications', 'profiles', 'users',
                       'advisor', 'adom_assets', 'console',   # see the adc_bps note
                       'database', 'script_library', 'studio', 'apps', 'user_groups', 'directory_connections', 'apps_portal', 'locks', 'segments', 'device_provision',
                       'cr_types', 'process', 'scheduled_actions', 'triggers', 'event_automations',
                       'scout', 'calendar_plan',   # see the faz_bps note
                       'architecture', 'netarch', 'metrics', 'search', 'analysis',
                       'fleet_objects', 'dns_tool',
                       'monitoring', 'deep_monitor', 'service_monitor',
                       'monitor_analytics', 'monitor_reports',
                       # 2026-11-17: Service checks + the 308s of the old paths.
                       'service_checks', 'monitoring_legacy',
                       'metrics_admin',
                       'api_tokens', 'api_v1',
                       # FortiGate release notes are harvested since 2.13.
                       'release_notes',
                       # API library pages (2.13): Build compatibility is
                       # drawn at the foot of EVERY sidebar and Schema builds
                       # in each device ADOM's API group, but 2.13.0 shipped
                       # them in no allowlist — the click bounced to the ADOM
                       # home (tests/test_adom_menu_reachability.py).
                       'schema_builds', 'build_compat',
                       'change_requests',
                       'incidents', 'what_changed', 'prevention', 'service_requests',
                       'shift_handover', 'device_retire'}   # see the adc_bps note
            if bp_name not in fgt_bps:
                return redirect(url_for('fgt.index'))
        return None

    # -- access control gate (IP whitelist + allowed users) --------------
    # Lockout-safe by design: empty lists = no restriction, loopback always
    # allowed, admins are NEVER restricted (so a typo can't lock out the people
    # who manage this), and auth/static endpoints stay reachable.
    @app.before_request
    def _access_gate():
        from flask import abort
        from flask_login import current_user
        if not current_user.is_authenticated:
            return None
        ep = request.endpoint or ''
        if ep in ('static', 'service_worker', 'upload_worker', 'updiag') \
                or ep.startswith('auth.'):
            return None
        from ..models import Permission
        if current_user.can(Permission.USER_MANAGE):
            return None  # admins are exempt
        from ..services import settings_store as _store
        # An UNREADABLE allowlist is not an empty one. Both lists decode to []
        # on a parse failure, and [] is the most permissive value here — a
        # restored backup, a replica mid-write or a hand-edited psql row would
        # otherwise admit every non-admin from every source IP, silently,
        # because the ACCESS_DENY lines below are the only telemetry there is.
        # Refuse to serve instead: 503, not 403 — this is the service being
        # unable to evaluate the policy, not the user failing it. Admins
        # returned above, so whoever must fix the row can still reach the UI.
        _cfg_err = _store.access_config_error()
        if _cfg_err:
            app.logger.error('ACCESS_DENY reason=access_config_unreadable '
                             'user=%s ip=%s endpoint=%s detail=%s',
                             current_user.username, _client_ip(), ep, _cfg_err)
            abort(503)
        # The per-username allowlist that used to sit here is GONE. It was a
        # fourth gate behind the directory group filter, the approval gate and
        # the profile, and it decided nothing they did not - while going stale
        # on every import: a user could be imported, approved and enabled and
        # still take a blanket 403 whose only trace was the log line below.
        # What remains is the IP whitelist, which answers a question no other
        # gate does: WHERE a session may come from.
        wl = _store.ip_whitelist()
        if wl and not _ip_allowed(_client_ip(), wl):
            app.logger.warning('ACCESS_DENY reason=ip_not_whitelisted user=%s '
                               'ip=%s endpoint=%s', current_user.username,
                               _client_ip(), ep)
            abort(403)
        return None

    # -- High performance: the server that does not lead only shows pages --
    # Its database can be written, but files, jobs and device writes belong to the leader.
    @app.before_request
    def _leader_gate():
        from flask import flash, jsonify, redirect
        from flask_babel import gettext as _
        ep = request.endpoint or ''
        if request.method in ('GET', 'HEAD', 'OPTIONS') or '.peer_' in ep \
                or ep.split('.', 1)[0] in ('auth', 'ha', 'self_update'):
            return None
        from ..services import ha_perf, self_update
        if not ha_perf.on() or self_update.node_role() != 'standby':
            return None
        from ..models import AppSetting
        text = _('This server is in reserve. Make changes on the active one: %(name)s.',
                 name=AppSetting.get(ha_perf.K_LEADER) or '?')
        if request.is_json or request.path.startswith('/api/') or 'text/html' not in request.headers.get('Accept', ''):
            return jsonify({'error': text}), 503
        flash(text, 'warning')
        return redirect(request.path if request.url_rule and 'GET' in request.url_rule.methods else '/')

    # -- device-first gate: per-device pages need a selected device ------
    @app.before_request
    def _device_gate():
        from flask import g, session, redirect, url_for
        from flask_login import current_user
        if not current_user.is_authenticated:
            return None
        if getattr(g, 'product', session.get('product')) != 'fortiweb':
            return None
        ep = request.endpoint or ''
        # Pure-metadata JSON endpoints need no device context — gating them
        # only breaks the forms (and tests) that fetch field specs. The clone
        # report reads a finished job, not a device.
        if ep in ('exceptions.type_fields', 'exceptions.signature_lookup',
                  'workspace.clone_report'):
            return None
        bp_name = ep.split('.', 1)[0]
        device_bps = {'workspace', 'spo_wizard', 'server_objects', 'web_protection',
                      'exceptions', 'backups'}
        if bp_name not in device_bps:
            return None
        from ..services import device_context
        va = request.view_args or {}
        did = va.get('appliance_id', va.get('id'))
        if did is not None:
            try:
                device_context.set_current(did)
            except Exception:
                pass
            return None
        if device_context.current_appliance() is None:
            return redirect(url_for('architecture.index'))
        return None
