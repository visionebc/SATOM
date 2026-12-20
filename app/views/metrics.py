"""Metrics — daily activity statistics with date comparison."""
from __future__ import annotations

from datetime import datetime, timedelta, date
from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required
from ..models import Permission
from ..auth.decorators import require_permission


def _classify_endpoint(endpoint: str) -> str:
    """Map a change_history endpoint to a high-level object category."""
    e = endpoint.lower()
    if 'certificate' in e:
        return 'certificate'
    if 'web-protection-profile' in e:
        return 'wpp'
    # server-pool / pserver-list before server-policy/policy so pool rows don't match policy
    if 'server-pool' in e or 'pserver-list' in e:
        return 'backend'
    if 'server-policy/policy' in e or e.endswith('server-policy/policy'):
        return 'server_policy'
    return 'other'

bp = Blueprint('metrics', __name__, url_prefix='/observability/monitoring/metrics')


# --- product-aware inventory (2026-07-07) -----------------------------------
# The 4 inventory slots keep their wire KEYS (server_policy/backend/wpp/
# certificate — the chart/table JS is keyed on them) but each ADOM labels them
# with its own object types. FortiWeb/Global read the daily typed-projection
# snapshots; FortiADC has no snapshot pipeline yet, so its totals are counted
# LIVE off the (single-device) ADC fleet and cached in-process for 10 minutes.
INV_LABELS = {
    'fortiweb': {'server_policy': 'Server Policies', 'backend': 'Backends',
                 'wpp': 'WPPs', 'certificate': 'Certificates'},
    'fortiadc': {'server_policy': 'Virtual Servers', 'backend': 'Real Servers',
                 'wpp': 'Server Pools', 'certificate': 'Certificates'},
    'fortianalyzer': {'server_policy': 'Devices', 'backend': 'Log Sources',
                      'wpp': 'Reports', 'certificate': 'Certificates'},
    'fortiauthenticator': {'server_policy': 'Users', 'backend': 'User Groups',
                           'wpp': 'RADIUS Clients',
                           'certificate': 'Certificates'},
}

# Products whose config-object inventory is projected into snapshots. Anything
# else reports NO totals rather than borrowing FortiWeb's: an ADOM printing
# another product's object counts is worse than printing none, because the
# numbers look like its own.
_INVENTORY_SNAPSHOT_PRODUCTS = ('fortiweb', 'global', '')

# ADC logical collection per inventory slot (registry-resolved by the client).
_ADC_INV_LOGICALS = {
    'server_policy': 'load_balance_virtual_server',
    'backend': 'load_balance_real_server',
    'wpp': 'load_balance_pool',
    'certificate': 'system_certificate_local',
}

_ADC_INV_CACHE: dict = {'at': 0.0, 'totals': None}
_ADC_INV_TTL = 600  # seconds


def _inv_labels():
    from ..services.product_scope import session_product
    return INV_LABELS.get(session_product(), INV_LABELS['fortiweb'])


def _adc_inventory_totals() -> dict:
    """Live object counts across the visible FortiADC fleet (cached 10 min).
    Any per-device transport error just contributes 0 — the metrics page must
    never 500 because an appliance is down."""
    import time
    from ..clients import client_for
    from ..models import visible_appliances

    now = time.time()
    if _ADC_INV_CACHE['totals'] is not None and now - _ADC_INV_CACHE['at'] < _ADC_INV_TTL:
        return _ADC_INV_CACHE['totals']
    totals = {k: 0 for k in _ADC_INV_LOGICALS}
    for a in visible_appliances().filter_by(kind='fortiadc').all():
        try:
            client = client_for(a)
            for slot, logical in _ADC_INV_LOGICALS.items():
                rows, err = client.list_with_error(logical)
                if not err and isinstance(rows, list):
                    totals[slot] += len(rows)
        except Exception:  # noqa: BLE001 — unreachable device counts as 0
            continue
    _ADC_INV_CACHE.update(at=now, totals=totals)
    return totals


def _date_range(period, date_from_str, date_to_str):
    today = date.today()
    if period == '7d':
        d_from = today - timedelta(days=6)
        d_to = today
    elif period == '30d':
        d_from = today - timedelta(days=29)
        d_to = today
    elif period == '90d':
        d_from = today - timedelta(days=89)
        d_to = today
    elif period == 'custom' and date_from_str and date_to_str:
        try:
            d_from = datetime.strptime(date_from_str, '%Y-%m-%d').date()
            d_to = datetime.strptime(date_to_str, '%Y-%m-%d').date()
        except ValueError:
            d_from = today - timedelta(days=6)
            d_to = today
    else:
        d_from = today - timedelta(days=6)
        d_to = today
    return (
        datetime(d_from.year, d_from.month, d_from.day, 0, 0, 0),
        datetime(d_to.year, d_to.month, d_to.day, 23, 59, 59),
    )


def _prev_range(dt_from, dt_to):
    span = dt_to - dt_from
    prev_to = dt_from - timedelta(seconds=1)
    prev_from = prev_to - span
    return prev_from, prev_to


@bp.route('/')
@login_required
@require_permission(Permission.VIEW)
def index():
    period = request.args.get('period', '7d')
    date_from_str = request.args.get('date_from', '')
    date_to_str = request.args.get('date_to', '')
    compare = request.args.get('compare', '0') == '1'
    dt_from, dt_to = _date_range(period, date_from_str, date_to_str)
    # Server-side inventory totals so the cards show even if JS fails to run.
    try:
        from ..services.product_scope import session_product
        _p = session_product()
        if _p == 'fortiadc':
            inv_totals = _adc_inventory_totals()
        elif _p in _INVENTORY_SNAPSHOT_PRODUCTS:
            from ..services import inventory_metrics
            inv_totals = inventory_metrics.current_totals()
        else:
            # FortiAnalyzer / FortiAuthenticator: no config-object inventory
            # pipeline. Falling through to inventory_metrics here served the
            # FORTIWEB totals under this ADOM's own labels.
            inv_totals = None
    except Exception:
        inv_totals = None
    return render_template(
        'metrics/index.html',
        period=period,
        date_from=dt_from.strftime('%Y-%m-%d'),
        date_to=dt_to.strftime('%Y-%m-%d'),
        compare=compare,
        inv_totals=inv_totals,
        inv_labels=_inv_labels(),
    )


@bp.route('/api/data')
@login_required
@require_permission(Permission.VIEW)
def api_data():
    """Return JSON metrics for the selected date range."""
    from ..models import AuditLog, ChangeHistory, Appliance, db
    from sqlalchemy import func, cast, or_

    def _day(col):
        # date(), not CAST(... AS DATE): SQLite casts a timestamp to a NUMBER
        # and the Date result processor raised (500); both engines answer
        # date() as YYYY-MM-DD, read below through str().
        return func.date(col)
    from ..services.product_scope import scope_query, session_product

    # --- ADOM scoping (2026-07-07): AuditLog rows carry a product stamp;
    # ChangeHistory rows are scoped through their appliance's kind. ---
    from ..services.product_scope import concrete_products, FORTIWEB
    _prod = session_product()
    _concrete = concrete_products()

    def _al(q):
        return scope_query(q, AuditLog.product)

    def _ch(q):
        """ChangeHistory carries no product column — scope it through the KIND
        of the appliance the change was made on.

        Inclusion, not exclusion. The old FortiWeb branch said "any device that
        is not a FortiADC", so FortiAnalyzer and FortiAuthenticator history was
        counted as FortiWeb's; and an ADOM none of the branches named fell to
        ``return q`` and got the WHOLE table."""
        if _prod not in _concrete:
            from ..services.product_scope import confined_appliance_ids, restricted_adoms
            mine = confined_appliance_ids()
            if mine is None:
                return q  # global ADOM / worker thread — everything
            # A confined profile's Global: changes on its ADOMs' devices only.
            conds = [ChangeHistory.appliance_id.in_(sorted(mine) or [-1])]
            if FORTIWEB in (restricted_adoms() or ()):
                conds.append(ChangeHistory.appliance_id.is_(None))
            return q.filter(or_(*conds))
        _ids = db.session.query(Appliance.id).filter(Appliance.kind == _prod)
        if _prod == FORTIWEB:
            # A NULL appliance_id is a manager-level change: unscoped, and
            # FortiWeb-era by construction (it predates the ADOM split).
            return q.filter(or_(ChangeHistory.appliance_id.is_(None),
                                ChangeHistory.appliance_id.in_(_ids)))
        return q.filter(ChangeHistory.appliance_id.in_(_ids))

    period = request.args.get('period', '7d')
    date_from_str = request.args.get('date_from', '')
    date_to_str = request.args.get('date_to', '')
    compare = request.args.get('compare', '0') == '1'

    dt_from, dt_to = _date_range(period, date_from_str, date_to_str)

    def _seen_on_device(df, dt):
        """``{device: n}`` configuration changes the harvest found on each box
        in [df, dt]: its SoT versions there, minus the device's FIRST version
        ever (a baseline, not a change). An unchanged harvest mints no version."""
        from ..models_sot import SotVersion
        rows = scope_query(db.session.query(SotVersion.device, SotVersion.taken_at),
                           SotVersion.product).filter(
            SotVersion.taken_at >= df, SotVersion.taken_at <= dt,
            SotVersion.source == 'harvest').all()
        if not rows:
            return {}
        first = dict(db.session.query(SotVersion.device, func.min(SotVersion.taken_at))
                     .filter(SotVersion.device.in_({r.device for r in rows}))
                     .group_by(SotVersion.device).all())
        out: dict = {}
        for r in rows:
            if r.taken_at != first.get(r.device):
                out[r.device] = out.get(r.device, 0) + 1
        return out

    def compute_metrics(df, dt):
        total_actions = _al(AuditLog.query).filter(
            AuditLog.timestamp >= df,
            AuditLog.timestamp <= dt,
        ).count()

        config_changes = _ch(ChangeHistory.query).filter(
            ChangeHistory.ts >= df,
            ChangeHistory.ts <= dt,
            ChangeHistory.dry_run == False,
        ).count()

        active_users = _al(db.session.query(
            func.count(func.distinct(AuditLog.username))
        )).filter(
            AuditLog.timestamp >= df,
            AuditLog.timestamp <= dt,
        ).scalar() or 0

        appliances_touched = _ch(db.session.query(
            func.count(func.distinct(ChangeHistory.appliance_id))
        )).filter(
            ChangeHistory.ts >= df,
            ChangeHistory.ts <= dt,
            ChangeHistory.dry_run == False,
            ChangeHistory.appliance_id != None,
        ).scalar() or 0

        timeline_rows = _al(db.session.query(
            _day(AuditLog.timestamp).label('day'),
            func.count().label('total'),
        )).filter(
            AuditLog.timestamp >= df,
            AuditLog.timestamp <= dt,
        ).group_by(
            _day(AuditLog.timestamp)
        ).order_by('day').all()

        timeline_changes_rows = _ch(db.session.query(
            _day(ChangeHistory.ts).label('day'),
            func.count().label('changes'),
        )).filter(
            ChangeHistory.ts >= df,
            ChangeHistory.ts <= dt,
            ChangeHistory.dry_run == False,
        ).group_by(
            _day(ChangeHistory.ts)
        ).order_by('day').all()

        all_days = []
        cur = df.date()
        while cur <= dt.date():
            all_days.append(str(cur))
            from datetime import timedelta as td
            cur += td(days=1)

        audit_by_day = {str(r.day): r.total for r in timeline_rows}
        changes_by_day = {str(r.day): r.changes for r in timeline_changes_rows}

        timeline = {
            'labels': all_days,
            'audit': [audit_by_day.get(d, 0) for d in all_days],
            'changes': [changes_by_day.get(d, 0) for d in all_days],
        }

        action_rows = _al(db.session.query(
            AuditLog.action,
            func.count().label('cnt'),
        )).filter(
            AuditLog.timestamp >= df,
            AuditLog.timestamp <= dt,
        ).group_by(AuditLog.action).order_by(func.count().desc()).limit(10).all()

        by_action = {
            'labels': [r.action for r in action_rows],
            'values': [r.cnt for r in action_rows],
        }

        change_type_rows = _ch(db.session.query(
            ChangeHistory.action,
            func.count().label('cnt'),
        )).filter(
            ChangeHistory.ts >= df,
            ChangeHistory.ts <= dt,
            ChangeHistory.dry_run == False,
        ).group_by(ChangeHistory.action).order_by(func.count().desc()).all()

        by_change_type = {
            'labels': [r.action for r in change_type_rows],
            'values': [r.cnt for r in change_type_rows],
        }
        # SI-0040: ChangeHistory only knows writes made THROUGH SATOM; a box
        # configured on its own GUI/CLI left both charts empty. Each SoT version
        # the harvest minted is a configuration change seen on the device.
        seen = _seen_on_device(df, dt)
        if seen:
            by_change_type['labels'].append('changed on the device')
            by_change_type['values'].append(sum(seen.values()))

        user_rows = _al(db.session.query(
            AuditLog.username,
            func.count().label('cnt'),
        )).filter(
            AuditLog.timestamp >= df,
            AuditLog.timestamp <= dt,
        ).group_by(AuditLog.username).order_by(func.count().desc()).limit(10).all()

        by_user = {
            'labels': [r.username for r in user_rows],
            'values': [r.cnt for r in user_rows],
        }

        # Outer join: a change made on an appliance deleted since keeps its row
        # with appliance_id NULL (FK SET NULL) and still counts, as such.
        app_rows = _ch(db.session.query(
            Appliance.name,
            func.count().label('cnt'),
        ).select_from(ChangeHistory).outerjoin(
            Appliance, ChangeHistory.appliance_id == Appliance.id)).filter(
            ChangeHistory.ts >= df,
            ChangeHistory.ts <= dt,
            ChangeHistory.dry_run == False,
        ).group_by(Appliance.name).all()

        # The SoT files a device under slugify(appliance.name) (device_sync):
        # both counts meet on that key and print the appliance's own name.
        from ..services.device_sync import slugify
        names, via = {}, {}
        for r in app_rows:
            key = slugify(r.name) if r.name else '(deleted appliance)'
            names[key] = r.name or key
            via[key] = via.get(key, 0) + r.cnt
        top = sorted(set(via) | set(seen),
                     key=lambda k: (-(via.get(k, 0) + seen.get(k, 0)), k))[:10]
        by_appliance = {
            'labels': [names.get(k, k) for k in top],
            'values': [via.get(k, 0) for k in top],
            'device_values': [seen.get(k, 0) for k in top],
        }

        # ---- object-type breakdown per day ----
        obj_rows = _ch(db.session.query(
            _day(ChangeHistory.ts).label('day'),
            ChangeHistory.endpoint,
            func.count().label('cnt'),
        )).filter(
            ChangeHistory.ts >= df,
            ChangeHistory.ts <= dt,
            ChangeHistory.dry_run == False,
        ).group_by(
            _day(ChangeHistory.ts),
            ChangeHistory.endpoint,
        ).all()

        TYPES = ('server_policy', 'backend', 'wpp', 'certificate', 'other')
        obj_by_day: dict[str, dict[str, int]] = {d: {t: 0 for t in TYPES} for d in all_days}
        obj_totals: dict[str, int] = {t: 0 for t in TYPES}
        for r in obj_rows:
            day_str = str(r.day)
            cat = _classify_endpoint(r.endpoint)
            if day_str in obj_by_day:
                obj_by_day[day_str][cat] = obj_by_day[day_str].get(cat, 0) + r.cnt
            obj_totals[cat] = obj_totals.get(cat, 0) + r.cnt

        by_object_type = {
            'labels': all_days,
            'server_policy': [obj_by_day[d]['server_policy'] for d in all_days],
            'backend':        [obj_by_day[d]['backend']        for d in all_days],
            'wpp':            [obj_by_day[d]['wpp']            for d in all_days],
            'certificate':    [obj_by_day[d]['certificate']    for d in all_days],
            'totals': obj_totals,
        }

        table_rows = []
        for d in all_days:
            table_rows.append({
                'date': d,
                'actions': audit_by_day.get(d, 0),
                'changes': changes_by_day.get(d, 0),
                'server_policy': obj_by_day[d]['server_policy'],
                'backend':       obj_by_day[d]['backend'],
                'wpp':           obj_by_day[d]['wpp'],
                'certificate':   obj_by_day[d]['certificate'],
            })

        return {
            'summary': {
                'total_actions': total_actions,
                'config_changes': config_changes,
                'active_users': active_users,
                'appliances_touched': appliances_touched,
            },
            'timeline': timeline,
            'by_object_type': by_object_type,
            'by_action': by_action,
            'by_change_type': by_change_type,
            'by_user': by_user,
            'by_appliance': by_appliance,
            'table': table_rows,
        }

    current = compute_metrics(dt_from, dt_to)

    # --- fleet INVENTORY (how many exist), current totals + per-date trend ---
    # FortiWeb/Global: daily typed-projection snapshots. FortiADC: live counts
    # (no snapshot pipeline yet), so the trend series is empty by design.
    if _prod == 'fortiadc':
        inventory = {
            'totals': _adc_inventory_totals(),
            'series': {'labels': []},
        }
    elif _prod in _INVENTORY_SNAPSHOT_PRODUCTS:
        from ..services import inventory_metrics
        inventory = {
            'totals': inventory_metrics.current_totals(),
            'series': inventory_metrics.series(dt_from.date(), dt_to.date()),
        }
    else:
        # FAZ (logs/reports) and FAC (identities) have no config-object
        # inventory. Empty, never another product's numbers.
        inventory = {'totals': {}, 'series': {'labels': []}}

    # Overlay INVENTORY (how many exist per day) onto the daily table's
    # per-type columns so they match the cards + trend chart, instead of
    # counting change-events (which left Certificate blank whenever no
    # certificate was edited). Days with no snapshot yet stay 0 ("—").
    _inv_s = inventory['series']
    _inv_by_date = {}
    for _i, _lbl in enumerate(_inv_s.get('labels', [])):
        _inv_by_date[_lbl] = {
            _t: _inv_s.get(_t, [])[_i]
            for _t in ('server_policy', 'backend', 'wpp', 'certificate')
        }
    for _row in current['table']:
        _d = _inv_by_date.get(_row['date'], {})
        _row['server_policy'] = _d.get('server_policy', 0)
        _row['backend'] = _d.get('backend', 0)
        _row['wpp'] = _d.get('wpp', 0)
        _row['certificate'] = _d.get('certificate', 0)

    inventory['labels'] = _inv_labels()

    result = {
        'current': current,
        'inventory': inventory,
        'date_from': dt_from.strftime('%Y-%m-%d'),
        'date_to': dt_to.strftime('%Y-%m-%d'),
    }

    if compare:
        prev_from, prev_to = _prev_range(dt_from, dt_to)
        previous = compute_metrics(prev_from, prev_to)
        result['previous'] = previous
        result['prev_date_from'] = prev_from.strftime('%Y-%m-%d')
        result['prev_date_to'] = prev_to.strftime('%Y-%m-%d')

    return jsonify(result)
