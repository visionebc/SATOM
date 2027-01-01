"""FortiGate manager area — the FGT ADOM shell (BASE, 2026-10-07).

Plus four live pages per device (2026-12-29): traffic per policy, interfaces,
high availability and certificates.

A dashboard with the device picker and the live unit status, plus one
read-only section page per sidebar leaf (:mod:`app.services.fgt_menu`). Each
tab is ONE cmdb read through :class:`app.clients.fortigate.FortiGateClient`,
at the path the endpoint registry resolves for the box's build
(:func:`resolve_tab`).

Read-only on purpose: these section pages edit nothing. Writes go through the
measured GUI pages (``services.gui_products``) and the API console
(``views/fgt_api.py``, registry + dry-run-by-default writes, 2026-10-11).

A device refusal is never rendered as an empty table (same contract as the
FortiAuthenticator ADOM): "no policies configured" and "the token was
refused" must not look alike.

The Fleet and Administration areas reuse the shared, product-scoped
blueprints every ADOM uses.
"""
from __future__ import annotations

from datetime import datetime, timezone

from flask import (Blueprint, abort, jsonify, redirect, render_template,
                   request, url_for)
from flask_login import login_required

from ..auth.decorators import require_permission
from ..clients.fortigate import FortiGateClient, cmdb_url
from ..models import Appliance, visible_appliances, visible_appliance_or_404
from ..services import device_context, fgt_menu, fgt_traffic
from ..services import gui_classic

bp = Blueprint('fgt', __name__, url_prefix='/fgt')

# Browse views — bounded, and the truncation is reported, never silent.
_MAX_ROWS = 500

# Identity columns to lead with, in FortiOS field naming.
_LEAD_COLUMNS = ('name', 'policyid', 'seq-num', 'id', 'q_origin_key')

# FortiOS returns secrets as "ENC <base64>" — or, on some tables, in clear to a
# super_admin. Both are dropped before a row reaches a template: a credential
# in a page is a credential in every browser cache and screenshot.
_SECRET_KEYS = frozenset({
    'password', 'passwd', 'secret', 'psksecret', 'psksecret-remote',
    'private-key', 'passphrase', 'api-key', 'key', 'ppk-secret',
    'auth-password', 'priv-pwd', 'auth-pwd', 'radius-secret',
    'secondary-secret', 'tertiary-secret', 'server-key',
})


def _is_secret(key: str, value) -> bool:
    return key in _SECRET_KEYS or (isinstance(value, str)
                                   and value.startswith('ENC '))


def scrub(obj):
    """Recursively drop secret fields (by name, or by an ``ENC`` value)."""
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items() if not _is_secret(k, v)}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    return obj


def _current_fgt() -> Appliance | None:
    appl = device_context.current_appliance()
    if appl is not None and appl.kind == 'fortigate':
        return appl
    return None


def _fgt_fleet():
    return (visible_appliances().filter_by(kind='fortigate')
            .order_by(Appliance.name).all())


@bp.route('/')
@login_required
@require_permission('view')
def index():
    """FortiGate dashboard + device picker."""
    groups = fgt_menu.visible_menu()
    current = _current_fgt()
    status, status_err = {}, None
    if current is not None:
        try:
            status = FortiGateClient(current, timeout=15.0).sys_status()
        except Exception as exc:  # noqa: BLE001 — dashboard must still render
            status_err = str(exc)
    return render_template('fgt/index.html', fleet=_fgt_fleet(), groups=groups,
                           n_items=sum(len(g.items) for g in groups),
                           n_paths=len(fgt_menu.all_paths()),
                           current=current, header_dev=current,
                           links=gui_classic.item_links(current, groups, 'fgt.menu_page'),
                           status=status, status_err=status_err)


@bp.route('/use/<int:id>')
@login_required
@require_permission('view')
def use_device(id):
    appl = visible_appliance_or_404(id)
    if appl.kind != 'fortigate':
        abort(404)
    device_context.set_current(appl.id)
    nxt = request.args.get('next')
    return redirect(nxt if nxt and nxt.startswith('/fgt') else url_for('fgt.index'))


def _columns_for(rows: list) -> list:
    """Display columns: identity fields first, then the scalar fields of the
    first rows in served order, capped (the full row is in the expander)."""
    cols: list = []
    for r in rows[:25]:
        for k, v in r.items():
            if k in cols or isinstance(v, (list, dict)):
                continue
            cols.append(k)
    for lead in reversed(_LEAD_COLUMNS):
        if lead in cols:
            cols.remove(lead)
            cols.insert(0, lead)
    if 'q_origin_key' in cols and len(cols) > 1:
        cols.remove('q_origin_key')     # duplicate of the mkey column
    return cols[:8]


def _not_in_gui(appliance, path, results):
    """"Not in GUI, but in CLI" for this table on the device's build (the
    fields FortiOS serves only by CLI). Secrets never reach the section."""
    from ..services import not_in_gui
    return not_in_gui.for_view(appliance, path, results,
                               noise=lambda k: k.startswith('q_') or _is_secret(k, None))


def resolve_tab(appliance, path: str) -> tuple[str, str | None]:
    """(cmdb path to read, error) for one menu tab on THIS box's build.

    The tab names a table; the endpoint registry says where that table lives
    on the build the box runs (``loader.resolve_for``: an operator's re-point
    wins, then what the library measured on that build). A table the build
    does not serve, or that an operator disabled, is an error with the reason
    — never a silent read of the literal path.
    """
    from ..registry import loader
    try:
        urn = loader.resolve_for('fortigate', loader.fgt_logical(path),
                                 loader.version_of(appliance))
    except KeyError as exc:
        return path, str(exc)
    prefix = '/api/v2/cmdb/'
    if not urn.startswith(prefix):
        return path, f'registry entry for {path} is not a cmdb table: {urn}'
    return urn[len(prefix):], None


def _load_tab(appliance, path: str, label: str) -> dict:
    read_path, err = resolve_tab(appliance, path)
    tab = {'path': path, 'label': label, 'url': cmdb_url(read_path),
           'rows': [], 'kv': None, 'columns': [], 'error': err,
           'truncated': False, 'total': 0,
           # the registry said no: the device was never asked
           'not_served': bool(err)}
    if err:
        return tab
    path = read_path
    results, err = FortiGateClient(appliance, timeout=20.0).cmdb(path)
    if err:
        tab['error'] = err
        return tab
    tab['not_in_gui'] = _not_in_gui(appliance, path, results)
    if isinstance(results, dict):            # single-instance setting
        tab['kv'] = scrub(results)
        return tab
    rows = [scrub(r) for r in (results or []) if isinstance(r, dict)]
    tab['total'] = len(rows)
    tab['truncated'] = len(rows) > _MAX_ROWS
    tab['rows'] = rows[:_MAX_ROWS]
    tab['columns'] = _columns_for(tab['rows'])
    return tab


@bp.route('/m/<item_key>')
@login_required
@require_permission('view')
def menu_page(item_key):
    """One menu leaf: live cmdb tabs off the selected FortiGate."""
    group, item = fgt_menu.find_item(item_key)
    if item is None:
        abort(404)
    appliance = _current_fgt()
    # a leaf whose every tab has a measured FortiGate GUI page moves there
    # (services.gui_classic); ?classic=1 keeps this page
    try:
        from ..services import gui_classic
        moved = gui_classic.redirect_item(appliance, item, request.args.get('tab'), request.args)
    except Exception:  # noqa: BLE001 -- the old page always renders
        moved = None
    if moved:
        return redirect(moved)
    tab = None
    if appliance is not None and item.tabs:
        wanted = (request.args.get('tab') or '').strip()
        path, label = item.tabs[0]
        for p, lb in item.tabs:
            if p == wanted:
                path, label = p, lb
                break
        tab = _load_tab(appliance, path, label)
    return render_template('fgt/section.html', group=group, item=item,
                           fleet=_fgt_fleet(), appliance=appliance, tab=tab)


# -- live pages of one device ----------------------------------------------

def _live(id):
    appl = visible_appliance_or_404(id)
    if appl.kind != 'fortigate':
        abort(404)
    device_context.set_current(appl.id)
    return appl


def _page(appl, view, **ctx):
    return render_template('fgt/live.html', appliance=appl, view=view, **ctx)


@bp.route('/device/<int:id>/policy-traffic')
@login_required
@require_permission('view')
def policy_traffic(id):
    """How much each firewall policy carries: in total and in a range."""
    appl = _live(id)
    a = request.args
    rng = a.get('range') if a.get('range') in fgt_traffic.RANGES else '24h'
    sort = a.get('sort') if a.get('sort') in fgt_traffic.SORTS else 'bytes'
    unused = a.get('unused') == '1'
    q = (a.get('q') or '').strip()[:100]
    data = fgt_traffic.table(appl, rng=rng, q=q, unused=unused, sort=sort)
    return _page(appl, 'policies', data=data, rng=rng, sort=sort, unused=unused, q=q,
                 ranges=list(fgt_traffic.RANGES), max_rows=fgt_traffic.MAX_ROWS)


@bp.route('/device/<int:id>/policy-traffic/series')
@login_required
@require_permission('view')
def policy_series(id):
    appl = _live(id)
    return jsonify(fgt_traffic.series(appl, request.args.get('range') or '',
                                      request.args.get('metric') or ''))


@bp.route('/device/<int:id>/interfaces')
@login_required
@require_permission('view')
def interfaces(id):
    appl = _live(id)
    rows, err = FortiGateClient(appl, timeout=15.0).interface_counters()
    return _page(appl, 'interfaces', error=err,
                 rows=[{**r, 'name': n} for n, r in sorted(rows.items()) if isinstance(r, dict)])


@bp.route('/device/<int:id>/ha')
@login_required
@require_permission('view')
def ha(id):
    appl = _live(id)
    return _page(appl, 'ha', ha=scrub(FortiGateClient(appl, timeout=15.0).ha_status()))


@bp.route('/device/<int:id>/certificates')
@login_required
@require_permission('view')
def certificates(id):
    appl = _live(id)
    rows, err = FortiGateClient(appl, timeout=20.0).certificates()
    now = datetime.now(timezone.utc)
    out = []
    for r in rows:
        try:
            end = datetime.fromtimestamp(int(r.get('valid_to')), timezone.utc)
        except (TypeError, ValueError, OverflowError, OSError):
            end = None
        out.append({'name': r.get('name'), 'type': r.get('type'), 'source': r.get('source'),
                    'subject': (r.get('subject') or {}).get('CN') or r.get('subject_raw') or '',
                    'issuer': (r.get('issuer') or {}).get('CN') or r.get('issuer_raw') or '',
                    'key': ('%s %s' % (r.get('key_type') or '', r.get('key_size') or '')).strip(),
                    'end': end, 'days': (end - now).days if end else None})
    # what expires first is what the operator came for
    out.sort(key=lambda r: (r['days'] is None, r['days'] or 0, str(r['name'])))
    return _page(appl, 'certificates', error=err, rows=out)


# -- IDS / IPS ---------------------------------------------------------------
# The stored reading (services.ips_catalog, every hour); no page here waits for a device.

def _ips_rows():
    from ..models_ips import IpsDevice
    fleet = _fgt_fleet()
    rows = {r.appliance_id: r for r in IpsDevice.query.filter(IpsDevice.appliance_id.in_([a.id for a in fleet] or [-1]))}
    return fleet, rows


def _ips_device(fleet):
    """The unit the page is about: ``?device=``, else the one in the console, else the first."""
    wanted = request.args.get('device', type=int)
    current = _current_fgt()
    picked = next((a for a in fleet if a.id == wanted), None)
    if wanted and picked is None:
        abort(404)
    return picked or next((a for a in fleet if current is not None and a.id == current.id), fleet[0] if fleet else None)


@bp.route('/ips')
@login_required
@require_permission('view')
def ips_overview():
    """Every FortiGate, what it blocks or only detects, and one CVE looked up in all of them."""
    import re
    from ..services import ips_catalog as ips
    fleet, rows = _ips_rows()
    cve = (request.args.get('cve') or '').strip().upper()
    valid = bool(re.fullmatch(r'CVE-\d{4}-\d{4,7}', cve))
    found = []
    if valid:
        for a in fleet:
            row = rows.get(a.id)
            if row is not None and row.read_at:
                item = ips.coverage(row, cve)[cve]
                found.append((a, item, ips.next_step(row, item)))
    return render_template('fgt/ips.html', view='overview', fleet=fleet, rows=rows, ips=ips, cve=cve, valid=valid, found=found)


@bp.route('/ips/read', methods=['POST'])
@login_required
@require_permission('config_write')
def ips_read():
    """Read one FortiGate, or all of them, now (background job; read-only on the device)."""
    from .signature_table import read_now
    wanted = request.form.get('device', type=int)
    ids = [a.id for a in _fgt_fleet() if wanted in (None, a.id)]
    if not ids:
        abort(404)
    read_now(ids, 'Reading the IDS / IPS', wanted)
    back = request.form.get('back') or ''
    return redirect(back if back.startswith(url_for('fgt.ips_overview')) else url_for('fgt.ips_overview'))


@bp.route('/ips/signatures')
@login_required
@require_permission('view')
def ips_signatures():
    """The signatures of one FortiGate; filters, order, columns and the CSV are worked out here."""
    from ..services import ips_catalog as ips
    from .signature_table import listing
    fleet, rows = _ips_rows()
    appl = _ips_device(fleet)
    row = rows.get(appl.id) if appl else None
    got = listing(appl, row, 'fgt.ips_signatures', 'fgt', 'ips.columns', sort='date')
    if not isinstance(got, dict):
        return got
    return render_template('fgt/ips.html', view='signatures', fleet=fleet, appliance=appl, row=row, ips=ips, **got)


@bp.route('/ips/policies')
@login_required
@require_permission('view')
def ips_policies():
    """Which policies are IPS, which are IDS and which have neither, and the sensors behind them."""
    from ..services import ips_catalog as ips
    fleet, rows = _ips_rows()
    appl = _ips_device(fleet)
    row = rows.get(appl.id) if appl else None
    doc = row.doc if row is not None else {}
    return render_template('fgt/ips.html', view='policies', fleet=fleet, appliance=appl, row=row, ips=ips, doc=doc,
                           sensors=ips.sensor_counts(row) if row is not None else {})
