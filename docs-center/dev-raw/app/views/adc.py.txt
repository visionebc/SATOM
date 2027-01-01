"""FortiADC manager area — the ADC mirror of the FortiWeb sections.

Structure = the FortiADC GUI's own left menu (:mod:`app.services.adc_menu`):
Server Load Balance / Link Load Balance / Global Load Balance / WAF / Network
Security / Network / Shared Resources / User Authentication / System /
Log & Report. Each menu entry is one page whose TABS are that entry's object
types; every tab lists the type LIVE off the selected FortiADC (there is no
DB-first cache for ADC yet — no lab device exists, so reads are live-only and
device refusals surface as a banner instead of a blank page).

Objects are edited with the SAME logic as the FortiWeb generic editor
(:mod:`app.views.objedit`): a FortiWeb-style FIELD FORM (widgets inferred from
device truth via :mod:`app.services.adc_objform`) plus each registry-derived
CHILD TABLE's rows (``<parent>_child_<seg>``, read scoped with ``?pkey=``).
Every write is ``config_write``-gated and audited. The FORM writes (field
form, child rows, create) are **dry-run first** — the endpoint returns the
exact request it would send and a real device write needs an explicit
``apply=true`` (FortiADC has no server-side dry-run, so the preview is built
here). The raw JSON save, the raw delete and the list-page Delete write
IMMEDIATELY (their confirm dialogs say so); the raw JSON editor stays as the
escape hatch for inline arrays/objects.
"""
from __future__ import annotations

import json

from flask import Blueprint, abort, jsonify, redirect, render_template, request, url_for
from flask_login import login_required

from ..auth.decorators import require_permission
from ..clients.fortiadc import FortiADCClient, FortiADCError
from ..models import Appliance, Permission, visible_appliances, visible_appliance_or_404
from ..services import adc_menu, adc_objform, device_context, device_verify
from ..services.audit import log_action

bp = Blueprint('adc', __name__, url_prefix='/adc')

# Keys FortiADC objects commonly carry as identity/summary — used to derive
# list columns from live payloads (no curated wire-field catalog yet).
_PRIORITY_COLS = ('status', 'type', 'interface', 'ip', 'address', 'port',
                  'pool', 'profile', 'method', 'mode', 'comments', 'comment')


def _safe_back() -> str:
    """?back= goes into an href: a same-site path only (auth's open-redirect rule)."""
    from ..auth.routes import _is_safe_next
    back = request.args.get('back')
    return back if _is_safe_next(back) else url_for('adc.index')


def _current_adc() -> Appliance | None:
    appl = device_context.current_appliance()
    if appl is not None and appl.kind == 'fortiadc':
        return appl
    return None


def _adc_fleet():
    return (visible_appliances().filter_by(kind='fortiadc')
            .order_by(Appliance.name).all())


def _mkey_of(obj: dict):
    if not isinstance(obj, dict):
        return str(obj)
    return obj.get('mkey') or obj.get('name') or obj.get('id') or '—'


def _verify(appliance, client, op, logical, mkey=None, sent=None, pkey=None) -> dict:
    """Re-read what one accepted write touched (``services.device_verify``):
    the device answering "OK" is not the device holding the change. Every
    write below goes through here, so "Applied" on this editor means the box
    serves it — or the page says it could not be verified, and why."""
    return device_verify.adc_after_write(appliance, client, op, logical=logical,
                                         mkey=mkey, sent=sent, pkey=pkey)


def _not_applied(v: dict):
    """A write the device accepted and does not hold: a failed save, with the
    fields that differ (``describe_mismatch``), never "Applied"."""
    return jsonify(ok=False, error=device_verify.label(v), verify=v), 502


def _derive_columns(rows: list) -> list[str]:
    """Pick up to 6 display columns from the live payload (identity first)."""
    if not rows or not isinstance(rows[0], dict):
        return []
    keys = [k for k in rows[0] if not k.startswith('_')]
    cols = [k for k in _PRIORITY_COLS if k in keys]
    for k in keys:
        if len(cols) >= 6:
            break
        if k not in cols and k not in ('mkey', 'name', 'id'):
            v = rows[0].get(k)
            if isinstance(v, (str, int, float, bool)):
                cols.append(k)
    return cols[:6]


# --------------------------------------------------------------------------- #
#  Dashboard / device picker                                                   #
# --------------------------------------------------------------------------- #
@bp.route('/')
@login_required
@require_permission('view')
def index():
    fleet = _adc_fleet()
    groups = adc_menu.menu()
    n_types = sum(len(i.tabs) for g in groups for i in g.items)
    return render_template('adc/index.html', fleet=fleet, groups=groups,
                           n_types=n_types, current=_current_adc())


@bp.route('/use/<int:id>')
@login_required
@require_permission('view')
def use_device(id):
    appl = visible_appliance_or_404(id)
    if appl.kind != 'fortiadc':
        abort(404)
    device_context.set_current(appl.id)
    nxt = request.args.get('next')
    return redirect(nxt if nxt and nxt.startswith('/adc') else url_for('adc.index'))


# --------------------------------------------------------------------------- #
#  Menu-item page (tabs = object types, live list)                              #
# --------------------------------------------------------------------------- #
@bp.route('/m/<item_key>')
@login_required
@require_permission('view')
def menu_page(item_key):
    found = adc_menu.find_item(item_key)
    if not found:
        abort(404)
    group, item = found
    tab_key = request.args.get('tab') or item.tabs[0].logical
    tab = next((t for t in item.tabs if t.logical == tab_key), item.tabs[0])

    appliance = _current_adc()
    # a leaf whose every tab has a measured FortiADC GUI page moves there
    # (services.gui_classic); the sidebar no longer links this page at all
    try:
        from ..services import gui_classic
        moved = gui_classic.redirect_item(appliance, item, request.args.get('tab'), request.args)
    except Exception:  # noqa: BLE001 -- the old page always renders
        moved = None
    if moved:
        return redirect(moved)
    rows, error, columns = [], None, []
    if appliance is not None:
        raw, error = FortiADCClient(appliance).list_with_error(tab.logical)
        columns = _derive_columns(raw)
        rows = [{'mkey': _mkey_of(o),
                 'cells': [o.get(c) if isinstance(o, dict) else None
                           for c in columns]}
                for o in raw]
    nig = None
    if appliance is not None:
        from ..services import not_in_gui
        nig = not_in_gui.for_view(appliance, tab.logical, raw if not error else [])
    return render_template('adc/section.html', group=group, item=item, tab=tab,
                           appliance=appliance, fleet=_adc_fleet(),
                           rows=rows, columns=columns, error=error, not_in_gui=nig)


# --------------------------------------------------------------------------- #
#  Signatures — what Fortinet detects (stored) and the signature policies (live) #
# --------------------------------------------------------------------------- #
@bp.route('/signatures')
@login_required
@require_permission('protection.view')
def signatures():
    """``?view=web`` and ``?view=ips``: the signatures the unit has, from SATOM's hourly reading
    (services.adc_signatures). Without it, its Web Attack Signature policies, one row per set with its
    category counts, disabled signatures and per-severity actions, read LIVE off the selected device."""
    view = request.args.get('view')
    if view in ('web', 'ips'):
        return _signature_list(view)
    appliance = _current_adc()
    rows, error = [], None
    if appliance is not None:
        raw, error = FortiADCClient(appliance).list_with_error(
            'security_waf_web_attack_signature')
        for o in raw or []:
            if not isinstance(o, dict):
                continue
            rows.append({
                'mkey': _mkey_of(o),
                'status': o.get('status', ''),
                'categories': o.get('enabled_category_count',
                                    o.get('category_id_list_size', '')),
                'sub_categories': o.get('enabled_sub_category_count',
                                        o.get('sub_category_id_list_size', '')),
                'disabled': o.get('disabled_signature_count', 0),
                'high': o.get('high_severity_action', ''),
                'medium': o.get('medium_severity_action', ''),
                'low': o.get('low_severity_action', ''),
                'exception': o.get('exception_name', ''),
                'builtin': bool(o.get('_nondeletable')),
            })
    return render_template('adc/signatures.html', appliance=appliance,
                           fleet=_adc_fleet(), rows=rows, error=error, view='policies')


def _signature_list(view):
    from ..models_ips import IpsDevice
    from ..services import ips_catalog as ips
    from .signature_table import listing
    fleet = _adc_fleet()
    wanted, current = request.args.get('device', type=int), _current_adc()
    appliance = next((a for a in fleet if a.id == wanted), None)
    if wanted and appliance is None:
        abort(404)
    appliance = appliance or current or (fleet[0] if fleet else None)
    row = IpsDevice.query.filter_by(appliance_id=appliance.id).first() if appliance else None
    got = listing(appliance, row, 'adc.signatures', view, 'adc.%s.columns' % view, sort='id', fixed={'view': view})
    if not isinstance(got, dict):
        return got
    return render_template('adc/signatures.html', appliance=appliance, fleet=fleet, row=row, ips=ips, view=view, **got)


@bp.route('/signatures/read', methods=['POST'])
@login_required
@require_permission('config_write')
def signatures_read():
    """Read the signatures of one FortiADC now (background job; read-only on the device)."""
    from .signature_table import read_now
    wanted = request.form.get('device', type=int)
    ids = [a.id for a in _adc_fleet() if a.id == wanted]
    if not ids:
        abort(404)
    read_now(ids, 'Reading the signatures', wanted)
    return redirect(url_for('adc.signatures', device=wanted, view='ips' if request.form.get('view') == 'ips' else 'web'))


# --------------------------------------------------------------------------- #
#  Object detail — FortiWeb-style field form + child tables (raw JSON escape)   #
# --------------------------------------------------------------------------- #
@bp.route('/obj/<logical>')
@login_required
@require_permission('view')
def object_detail(logical):
    appliance = _current_adc()
    if appliance is None:
        return redirect(url_for('adc.index'))
    if not adc_objform.is_known(logical):
        abort(404)
    mkey = request.args.get('mkey')
    create = bool(request.args.get('create'))
    back = _safe_back()

    data, error = {}, None
    client = None
    if not create:
        try:
            client = FortiADCClient(appliance)
            if mkey:
                data = FortiADCClient(appliance).get_object(logical, mkey)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)

    if create:
        # Blank create form: field template from any existing sibling object
        # (union of scalar keys) — the mkey (name) box is rendered separately.
        rows, _err = ([], None)
        try:
            rows, _err = FortiADCClient(appliance).list_with_error(logical)
        except Exception:  # noqa: BLE001
            rows = []
        sample = adc_objform.blank_row_sample(rows[:3])
        obj_groups = adc_objform.create_field_groups(logical, sample)
        subtables = []
    else:
        obj_groups = adc_objform.field_groups(data)
        subtables = []
        for st in adc_objform.subtables_for(logical):
            rows = []
            if client is not None and mkey:
                rows, _e = client.list_with_error(st['logical'], pkey=mkey)
            rows = [r for r in rows if isinstance(r, dict)]
            blank = adc_objform.blank_row_sample(rows)
            blank.setdefault('mkey', '')
            subtables.append({
                'label': st['label'], 'logical': st['logical'], 'seg': st['seg'],
                'rows': [{
                    'sub_mkey': str(r.get('mkey', '')),
                    'label': adc_objform.row_label(r),
                    'groups': adc_objform.field_groups(r),
                } for r in rows],
                # The curated create seed FIRST (required child fields such as
                # a pool member's real_server_id), then the sibling keys + mkey:
                # on an empty table the siblings alone offered only mkey.
                'blank_groups': adc_objform.create_field_groups(st['logical'], blank),
            })

    from ..services import not_in_gui
    nig = None if create else not_in_gui.for_view(appliance, logical, data or {})
    return render_template('adc/object.html', appliance=appliance, not_in_gui=nig,
                           logical=logical, mkey=mkey, create=create,
                           data=data, error=error, back=back,
                           obj_groups=obj_groups, subtables=subtables,
                           create_hint=(adc_objform.create_hint(logical) if create else ''),
                           data_json=json.dumps(data, indent=2, ensure_ascii=False))


# --------------------------------------------------------------------------- #
#  Form writes — DRY-RUN DEFAULT (same contract as the FortiWeb objedit):       #
#  the endpoint returns the exact request it would send; a real device write    #
#  needs apply=true. FortiADC applies immediately, so the preview is built      #
#  here from a fresh device read (changed fields merged onto the GET payload   #
#  — un-shown fields are never dropped by a save).                              #
# --------------------------------------------------------------------------- #
def _clean_for_write(obj: dict) -> dict:
    """Strip device-internal flags and inline structures the form can't edit
    (they stay untouched on the box — FortiADC keeps absent keys as-is)."""
    return {k: v for k, v in (obj or {}).items()
            if not adc_objform.is_noise(k) and not isinstance(v, (list, dict))}


def _form_ctx(body):
    logical = (body.get('logical') or '').strip()
    fields = body.get('fields') or {}
    if not isinstance(fields, dict):
        fields = {}
    return logical, fields, bool(body.get('apply'))


def _stale(body, fields, current):
    """``(response, 409)`` when somebody changed one of *fields* on the device
    since the form was opened (``expected``: the values it showed), else None."""
    from ..services import object_refresh
    stale = object_refresh.stale_fields(body.get('expected'), fields, current)
    return (jsonify(ok=False, conflict=stale, error=object_refresh.describe_stale(stale, False)),
            409) if stale else None


def _dry(method, logical, body_payload, client, **params):
    path = client._resolve(logical)
    if params:
        from urllib.parse import urlencode
        path += '?' + urlencode(params)
    return jsonify(ok=True, dry_run=True,
                   request={'method': method, 'path': path, 'body': body_payload})


@bp.route('/obj/<logical>/save-object', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def form_save_object(logical):
    appliance = _current_adc()
    if appliance is None:
        return jsonify(ok=False, error='no FortiADC selected'), 400
    if not adc_objform.is_known(logical):
        return jsonify(ok=False, error='endpoint not allowed'), 400
    body = request.get_json(silent=True) or {}
    _l, fields, do_apply = _form_ctx(body)
    mkey = (body.get('mkey') or '').strip()
    if not mkey:
        return jsonify(ok=False, error='mkey required'), 400
    if not fields:
        return jsonify(ok=False, error='no changes to save'), 400
    client = FortiADCClient(appliance)
    try:
        current = client.get_object(logical, mkey)
    except (FortiADCError, Exception) as exc:  # noqa: BLE001
        return jsonify(ok=False, error=f'device read failed: {exc}'), 502
    stale = _stale(body, fields, current)
    if stale:
        return stale
    payload = _clean_for_write(current)
    payload.update(fields)
    payload['mkey'] = mkey
    if not do_apply:
        return _dry('PUT', logical, payload, client, mkey=mkey)
    try:
        client.update(logical, mkey, payload)
    except (FortiADCError, Exception) as exc:  # noqa: BLE001
        return jsonify(ok=False, error=str(exc)), 502
    # Compared on what the operator CHANGED: the rest of the body is the
    # device's own copy echoed back.
    v = _verify(appliance, client, 'update', logical, mkey, {**fields, 'mkey': mkey})
    log_action('adc.update', target=f'{logical}/{mkey}',
               detail={'fields': sorted(fields), 'verify': v['verdict']},
               appliance_id=appliance.id)
    if device_verify.failed(v):
        return _not_applied(v)
    return jsonify(ok=True, dry_run=False, verify=v)


@bp.route('/obj/<logical>/create-object', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def form_create_object(logical):
    appliance = _current_adc()
    if appliance is None:
        return jsonify(ok=False, error='no FortiADC selected'), 400
    if not adc_objform.is_known(logical):
        return jsonify(ok=False, error='endpoint not allowed'), 400
    body = request.get_json(silent=True) or {}
    _l, fields, do_apply = _form_ctx(body)
    mkey = (body.get('mkey') or '').strip()
    if not mkey:
        return jsonify(ok=False, error='name (mkey) required'), 400
    missing = [k for k in adc_objform.required_fields(logical)
               if not str(fields.get(k, '')).strip()]
    if missing:
        return jsonify(ok=False,
                       error='Missing required field(s): ' + ', '.join(missing)), 400
    payload = {k: v for k, v in fields.items() if v not in (None, '', [])}
    payload['mkey'] = mkey
    client = FortiADCClient(appliance)
    if not do_apply:
        return _dry('POST', logical, payload, client)
    try:
        client.create(logical, payload)
    except (FortiADCError, Exception) as exc:  # noqa: BLE001
        return jsonify(ok=False, error=str(exc)), 502
    v = _verify(appliance, client, 'create', logical, mkey, payload)
    log_action('adc.create', target=f'{logical}/{mkey}', appliance_id=appliance.id,
               detail={'verify': v['verdict']})
    if device_verify.failed(v):
        return _not_applied(v)
    return jsonify(ok=True, dry_run=False, mkey=mkey, verify=v)


@bp.route('/obj/<logical>/save-row', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def form_save_row(logical):
    """Create or update a child-table row (POST/PUT ``?pkey=<parent>``)."""
    appliance = _current_adc()
    if appliance is None:
        return jsonify(ok=False, error='no FortiADC selected'), 400
    if not adc_objform.is_known(logical) or '_child_' not in logical:
        return jsonify(ok=False, error='endpoint not allowed'), 400
    body = request.get_json(silent=True) or {}
    _l, fields, do_apply = _form_ctx(body)
    pkey = (body.get('pkey') or '').strip()
    sub_mkey = (body.get('sub_mkey') or '').strip()
    if not pkey:
        return jsonify(ok=False, error='parent object (pkey) required'), 400
    if not fields:
        return jsonify(ok=False, error='no changes to save'), 400
    client = FortiADCClient(appliance)

    if not sub_mkey:  # create — POST ?pkey= with the row fields in the body
        missing = [k for k in adc_objform.required_fields(logical)
                   if not str(fields.get(k, '')).strip()]
        if missing:
            return jsonify(ok=False,
                           error='Missing required field(s): ' + ', '.join(missing)), 400
        payload = {k: v for k, v in fields.items() if v not in (None, '', [])}
        if not do_apply:
            return _dry('POST', logical, payload, client, pkey=pkey)
        try:
            client.create(logical, payload, pkey=pkey)
        except (FortiADCError, Exception) as exc:  # noqa: BLE001
            return jsonify(ok=False, error=str(exc)), 502
        v = _verify(appliance, client, 'create', logical, None, payload, pkey=pkey)
        log_action('adc.row_create', target=f'{logical}?pkey={pkey}',
                   appliance_id=appliance.id, detail={'verify': v['verdict']})
        if device_verify.failed(v):
            return _not_applied(v)
        return jsonify(ok=True, dry_run=False, verify=v)

    # update — merge onto the current row so un-shown keys survive the PUT
    rows, err = client.list_with_error(logical, pkey=pkey)
    if err:
        return jsonify(ok=False, error=f'device read failed: {err}'), 502
    current = next((r for r in rows if isinstance(r, dict)
                    and str(r.get('mkey', '')) == sub_mkey), None)
    if current is None:
        return jsonify(ok=False, error=f'row "{sub_mkey}" not found'), 404
    stale = _stale(body, fields, current)
    if stale:
        return stale
    payload = _clean_for_write(current)
    payload.update(fields)
    payload['mkey'] = sub_mkey
    if not do_apply:
        return _dry('PUT', logical, payload, client, pkey=pkey, mkey=sub_mkey)
    try:
        client.update(logical, sub_mkey, payload, pkey=pkey)
    except (FortiADCError, Exception) as exc:  # noqa: BLE001
        return jsonify(ok=False, error=str(exc)), 502
    v = _verify(appliance, client, 'update', logical, sub_mkey,
                {**fields, 'mkey': sub_mkey}, pkey=pkey)
    log_action('adc.row_update', target=f'{logical}?pkey={pkey}&mkey={sub_mkey}',
               detail={'fields': sorted(fields), 'verify': v['verdict']},
               appliance_id=appliance.id)
    if device_verify.failed(v):
        return _not_applied(v)
    return jsonify(ok=True, dry_run=False, verify=v)


@bp.route('/obj/<logical>/delete-row', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def form_delete_row(logical):
    appliance = _current_adc()
    if appliance is None:
        return jsonify(ok=False, error='no FortiADC selected'), 400
    if not adc_objform.is_known(logical) or '_child_' not in logical:
        return jsonify(ok=False, error='endpoint not allowed'), 400
    body = request.get_json(silent=True) or {}
    pkey = (body.get('pkey') or '').strip()
    sub_mkey = (body.get('sub_mkey') or '').strip()
    do_apply = bool(body.get('apply'))
    if not pkey or not sub_mkey:
        return jsonify(ok=False, error='pkey and row mkey required'), 400
    client = FortiADCClient(appliance)
    if not do_apply:
        return _dry('DELETE', logical, None, client, pkey=pkey, mkey=sub_mkey)
    try:
        client.delete(logical, sub_mkey, pkey=pkey)
    except (FortiADCError, Exception) as exc:  # noqa: BLE001
        return jsonify(ok=False, error=str(exc)), 502
    v = _verify(appliance, client, 'delete', logical, sub_mkey, pkey=pkey)
    log_action('adc.row_delete', target=f'{logical}?pkey={pkey}&mkey={sub_mkey}',
               appliance_id=appliance.id, detail={'verify': v['verdict']})
    if device_verify.failed(v):
        return _not_applied(v)
    return jsonify(ok=True, dry_run=False, verify=v)


@bp.route('/obj/<logical>/save', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def object_save(logical):
    appliance = _current_adc()
    if appliance is None:
        return jsonify(ok=False, error='no FortiADC selected'), 400
    body = request.get_json(silent=True) or {}
    mkey = body.get('mkey')
    try:
        payload = json.loads(body.get('data') or '{}')
    except ValueError as exc:
        return jsonify(ok=False, error=f'invalid JSON: {exc}'), 400
    if not isinstance(payload, dict) or not payload:
        return jsonify(ok=False, error='payload must be a non-empty JSON object'), 400
    client = FortiADCClient(appliance)
    try:
        if mkey:
            client.update(logical, mkey, payload)
            action, op = 'adc.update', 'update'
        else:
            client.create(logical, payload)
            action, op = 'adc.create', 'create'
            mkey = _mkey_of(payload)
    except (FortiADCError, Exception) as exc:  # noqa: BLE001
        return jsonify(ok=False, error=str(exc)), 502
    v = _verify(appliance, client, op, logical, mkey if mkey != '—' else None, payload)
    log_action(action, target=f'{logical}/{mkey}', appliance_id=appliance.id,
               detail={'verify': v['verdict']})
    if device_verify.failed(v):
        return _not_applied(v)
    return jsonify(ok=True, mkey=mkey, verify=v)


@bp.route('/obj/<logical>/delete', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def object_delete(logical):
    appliance = _current_adc()
    if appliance is None:
        return jsonify(ok=False, error='no FortiADC selected'), 400
    body = request.get_json(silent=True) or {}
    mkey = body.get('mkey')
    if not mkey:
        return jsonify(ok=False, error='mkey required'), 400
    client = FortiADCClient(appliance)
    try:
        client.delete(logical, mkey)
    except (FortiADCError, Exception) as exc:  # noqa: BLE001
        return jsonify(ok=False, error=str(exc)), 502
    v = _verify(appliance, client, 'delete', logical, mkey)
    log_action('adc.delete', target=f'{logical}/{mkey}', appliance_id=appliance.id,
               detail={'verify': v['verdict']})
    if device_verify.failed(v):
        return _not_applied(v)
    return jsonify(ok=True, verify=v)


# --------------------------------------------------------------------------- #
#  Guided "New virtual server" wizard — build the whole LB chain in one form.   #
#  A FortiADC VS needs a pool, and the pool needs a real-server member; this    #
#  creates real servers -> pool -> members -> VS bottom-up (dry-run default),   #
#  with a pre-existence guard and best-effort ROLLBACK on a mid-chain failure   #
#  so a partial run never leaves orphans on the box.                            #
# --------------------------------------------------------------------------- #
def _adc_options(appliance):
    out = {'interfaces': [], 'profiles': [], 'methods': []}
    if appliance is None:
        return out
    try:
        c = FortiADCClient(appliance)
    except Exception:  # noqa: BLE001
        return out
    for key, logical in (('interfaces', 'system_interface'),
                         ('profiles', 'load_balance_profile'),
                         ('methods', 'load_balance_method')):
        try:
            rows, _err = c.list_with_error(logical)
            out[key] = sorted({str(_mkey_of(r)) for r in rows
                               if isinstance(r, dict) and _mkey_of(r)})
        except Exception:  # noqa: BLE001
            pass
    return out


def _wizard_conflicts(client, steps):
    """Names among the plan's top-level objects that ALREADY exist on the box."""
    conflicts, seen = [], {}
    for st in steps:
        if st['kind'] != 'object':
            continue
        logical = st['logical']
        if logical not in seen:
            rows, _e = client.list_with_error(logical)
            seen[logical] = {str(_mkey_of(r)) for r in rows if isinstance(r, dict)}
        if st['mkey'] in seen[logical]:
            conflicts.append(st['mkey'])
    return conflicts


def _wizard_rollback(client, created, appliance=None):
    """Best-effort reverse delete of what THIS run created (avoid orphans).
    An object is reported rolled back only when the device no longer has it
    (or nothing could re-read it): an accepted delete the box kept is an
    orphan, and saying "rolled back" would hide it."""
    done = []
    for logical, mkey, pkey in reversed(created):
        try:
            client.delete(logical, mkey, pkey=pkey) if pkey else client.delete(logical, mkey)
        except Exception:  # noqa: BLE001
            continue
        if appliance is not None and mkey and device_verify.failed(
                _verify(appliance, client, 'delete', logical, mkey, pkey=pkey)):
            continue
        done.append(mkey)
    return done


@bp.route('/wizard/virtual-server')
@login_required
@require_permission('view')
def wizard_virtual_server():
    appliance = _current_adc()
    if appliance is None:
        return redirect(url_for('adc.index'))
    back = _safe_back()
    return render_template('adc/wizard_vs.html', appliance=appliance,
                           options=_adc_options(appliance), back=back)


@bp.route('/wizard/virtual-server', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def wizard_virtual_server_apply():
    appliance = _current_adc()
    if appliance is None:
        return jsonify(ok=False, error='no FortiADC selected'), 400
    body = request.get_json(silent=True) or {}
    do_apply = bool(body.get('apply'))
    steps, errors = adc_objform.build_virtual_server_plan(body)
    if errors:
        return jsonify(ok=False, errors=errors), 400
    client = FortiADCClient(appliance)
    conflicts = _wizard_conflicts(client, steps)
    if conflicts:
        return jsonify(ok=False, errors=['Already on the device: ' + ', '.join(conflicts)
                       + ' — pick different names.']), 409
    if not do_apply:
        preview = []
        for st in steps:
            path = client._resolve(st['logical'])
            if st.get('pkey'):
                path += '?pkey=' + st['pkey']
            preview.append({'label': st['label'], 'method': 'POST',
                            'path': path, 'body': st['payload']})
        return jsonify(ok=True, dry_run=True, steps=preview)
    created, verdicts = [], []
    for st in steps:
        try:
            if st['kind'] == 'child':
                client.create(st['logical'], st['payload'], pkey=st['pkey'])
                created.append((st['logical'], st['mkey'], st['pkey']))
            else:
                client.create(st['logical'], st['payload'])
                created.append((st['logical'], st['mkey'], None))
        except (FortiADCError, Exception) as exc:  # noqa: BLE001
            rolled = _wizard_rollback(client, created, appliance)
            return jsonify(ok=False, failed_step=st['label'], error=str(exc),
                           created=[c[1] for c in created],
                           rolled_back=rolled), 502
        # Each step is re-read before the next one names it: a pool the box
        # accepted and does not hold would make every later step fail on a
        # reference, or worse, bind the virtual server to nothing.
        v = _verify(appliance, client, 'create', st['logical'], st['mkey'], st['payload'],
                    pkey=st['pkey'] if st['kind'] == 'child' else None)
        verdicts.append({'step': st['label'], 'verdict': v['verdict'], 'label': v['label']})
        if device_verify.failed(v):
            rolled = _wizard_rollback(client, created, appliance)
            return jsonify(ok=False, failed_step=st['label'], error=device_verify.label(v),
                           created=[c[1] for c in created], verify=verdicts,
                           rolled_back=rolled), 502
    vs_name = str(body.get('vs_name', '')).strip()
    log_action('adc.wizard_create', target='virtual_server/%s' % vs_name,
               detail={'objects': len(created)}, appliance_id=appliance.id)
    return jsonify(ok=True, dry_run=False, vs_name=vs_name,
                   created=[c[1] for c in created], verify=verdicts)


# --------------------------------------------------------------------------- #
#  Clone / migrate a virtual server with everything it is made of              #
# --------------------------------------------------------------------------- #
def _clone_pair(body: dict):
    """``(source, destination, virtual servers)`` of a clone request; the two
    boxes must be FortiADC the user may reach."""
    pair = []
    for key in ('source', 'dest'):
        try:
            appl = visible_appliance_or_404(int(body.get(key) or 0))
        except (TypeError, ValueError):
            abort(404)
        if appl.kind != 'fortiadc':
            abort(404)
        pair.append(appl)
    names = [str(n) for n in body.get('vs') or [] if str(n).strip()]
    return pair[0], pair[1], names


def _texts(value) -> dict[str, str]:
    """A ``{text: text}`` map out of the request body, blanks left out."""
    return {str(k): str(v).strip() for k, v in (value if isinstance(value, dict) else {}).items()
            if str(v or '').strip()}


@bp.route('/clone')
@login_required
@require_permission(Permission.CONFIG_WRITE)
def clone():
    """Pick the source, its virtual servers and the destination; the answers
    and the run go through the JSON routes below."""
    fleet = _adc_fleet()
    current = _current_adc()
    source = request.args.get('source', type=int) or (current.id if current else None)
    return render_template('adc/clone.html', fleet=fleet, source=source,
                           picked=request.args.getlist('vs'))


@bp.route('/clone/servers/<int:id>')
@login_required
@require_permission(Permission.CONFIG_WRITE)
def clone_servers(id):
    appl = visible_appliance_or_404(id)
    if appl.kind != 'fortiadc':
        abort(404)
    try:
        rows, err = FortiADCClient(appl).list_with_error('load_balance_virtual_server')
    except Exception as exc:  # noqa: BLE001 — an unreachable box is an answer here
        rows, err = [], str(exc) or type(exc).__name__
    if err:
        return jsonify(ok=False, error=f'{appl.name}: {err}'), 502
    return jsonify(ok=True, servers=[
        {'name': r.get('mkey'), 'status': r.get('status'), 'type': r.get('type'),
         'address': r.get('address') or r.get('address6') or '', 'port': r.get('port') or ''}
        for r in rows])


@bp.route('/clone/plan', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def clone_plan():
    """Everything the virtual servers are made of, compared with the
    destination. Reads both boxes, writes nothing."""
    from ..services import adc_clone, adc_config
    source, dest, names = _clone_pair(request.get_json(silent=True) or {})
    try:
        src, dst = adc_clone.read_pair(source, dest)
        items = adc_clone.plan(src, dst, names,
                               key_known=lambda pem: bool(pem and adc_clone.stored_key(pem)))
    except (adc_clone.CloneError, adc_config.AdcConfigError, FortiADCError) as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception as exc:  # noqa: BLE001 — an unreachable box
        return jsonify(ok=False, error=f'{type(exc).__name__}: {exc}'[:300]), 502
    return jsonify(ok=True, items=adc_clone.as_rows(items), source_version=src.version,
                   dest_version=dst.version)


@bp.route('/clone/run', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def clone_run():
    """Start the copy. The plan is made again on the boxes as they are now: an
    object that needs an answer and has none stops it before the first write."""
    from flask import current_app
    from flask_login import current_user
    from ..services import adc_clone, adc_config
    body = request.get_json(silent=True) or {}
    source, dest, names = _clone_pair(body)
    given = {str(k): _texts(v) for k, v in (body.get('keys') or {}).items()}
    args = {'choices': _texts(body.get('choices')), 'new_names': _texts(body.get('names')),
            'address': _texts(body.get('address'))}
    migrate = body.get('mode') == 'migrate'
    if migrate and source.id == dest.id:
        return jsonify(ok=False, error='A migration needs another FortiADC.'), 400
    try:
        src, dst = adc_clone.read_pair(source, dest)
        todo = adc_clone.resolve(adc_clone.plan(src, dst, names), args['choices'], dst,
                                 args['new_names'])
        adc_clone.collect_keys(src, todo.create, given)
    except adc_clone.Unanswered as exc:
        return jsonify(ok=False, error=str(exc), missing=exc.keys), 409
    except (adc_clone.CloneError, adc_config.AdcConfigError, FortiADCError) as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception as exc:  # noqa: BLE001 — an unreachable box
        return jsonify(ok=False, error=f'{type(exc).__name__}: {exc}'[:300]), 502
    job = adc_clone.start_job(
        current_app._get_current_object(), source=source, dest=dest, names=names, given=given,
        migrate=migrate, enable=bool(body.get('enable')),
        by=getattr(current_user, 'username', '') or 'system',
        user_id=getattr(current_user, 'id', None), **args)
    return jsonify(ok=True, job_id=job['id'],
                   report=url_for('adc.clone_report', job_id=job['id']))


@bp.route('/clone/report/<job_id>')
@login_required
@require_permission(Permission.CONFIG_WRITE)
def clone_report(job_id):
    """What the copy left on the destination, object by object (the job's own
    record, no device call). Its owner or an administrator only."""
    from flask_login import current_user
    from ..services import jobs
    job = jobs.get_job(job_id)
    if (not job or job.get('type') != 'adc_clone'
            or ((job.get('by') or '') != (getattr(current_user, 'username', '') or '')
                and not current_user.can(Permission.USER_MANAGE))):
        abort(404)
    return render_template('adc/clone_report.html', job=job, res=job.get('result') or {})
