"""Monitoring dashboard — fleet health, capacity alerts, manager self-health.

Read view for every role; the hardware SSH scan is a background job gated to
CONFIG_WRITE. All data is served DB-first (device cache + capacity limits +
local /proc probes) — a page load never touches an appliance.
"""
from __future__ import annotations

from flask import (Blueprint, render_template, request, jsonify, current_app,
                   redirect, url_for)
from flask_login import login_required, current_user

from ..auth.decorators import require_permission
from ..models import (Appliance, AppSetting, Permission, db,
                      visible_appliances)
from ..services import jobs as jobsvc
from ..services import notifications as notify

bp = Blueprint('monitoring', __name__, url_prefix='/observability/monitoring')


from ..models import _parse_tags  # noqa: E402


def _global_adom() -> bool:
    """True when the active session is the Global ADOM.

    Manager self-health -- HA peers, the Git SoT, the external backup server,
    the local database, the systemd units and the encryption posture --
    describes the SATOM installation, not any one product. It belongs to Global
    only: a product ADOM shows the appliances of its own kind and nothing else.
    Before 2026-07-28 the ADOM views inherited these sections wholesale, which
    leaked node names and infrastructure IPs into every product view.
    """
    from ..services.product_scope import session_product, GLOBAL
    return (session_product() or GLOBAL) == GLOBAL


def _thresholds() -> tuple[float, float]:
    try:
        warn = float(AppSetting.get('capacity.warn_pct', '80') or 80)
    except (TypeError, ValueError):
        warn = 80.0
    try:
        crit = float(AppSetting.get('capacity.crit_pct', '95') or 95)
    except (TypeError, ValueError):
        crit = 95.0
    return warn, crit


def _device_payload(warn: float, crit: float) -> tuple[list[dict], list[dict], list[dict], dict]:
    """Device cards, capacity alerts, health alerts and the HA posture roll-up.

    The card badge is the roll-up from :mod:`services.device_health` -- harvest
    status, cache age, deep monitors AND capacity -- not capacity alone. Before
    2026-07-28 it was capacity-only, and since no appliance in this fleet has an
    admin cap it could never leave 'healthy' even for a box that was powered off.

    HA posture arrived here on 2026-08-05. It was rendered on the SATOM health
    page, where a device counter reads as a statement about the installation --
    ``0 clustered · 1 standalone`` on a two-node manager pair. It belongs with
    the appliances, and it must be built from ``visible_appliances()``: the old
    call site used an unscoped ``Appliance.query``, which on a per-ADOM page
    would show every product's boxes to every product.
    """
    from ..services import device_health as devhealth
    from ..services import ha_inventory
    from ..services import read_layer
    from ..services.hardware import hardware_map

    hw = hardware_map()
    visible = visible_appliances().order_by(Appliance.name).all()
    # One pass, reused twice: fleet() also applies the retired-placeholder rule
    # and the ordering, so the section and the cards cannot disagree.
    try:
        roll = ha_inventory.fleet(visible)
    except Exception:
        roll = {"devices": [], "clusters": [], "counts": {}}
    ha_by_id = {r.get("id"): r for r in roll.get("devices", [])}
    devices, alerts, health_alerts = [], [], []
    for a in visible:
        # Gathering lives in device_health so the alert engine grades identically:
        # per-product capacity warn/crit and roll-up limits, as collect_for does.
        scope = devhealth.scope_of(a)
        lim = devhealth.limits(scope)
        dev_warn, dev_crit = devhealth.thresholds(scope)
        caps = devhealth.capacity_rows(a, dev_warn, dev_crit)
        for row in caps:
            if row['status'] in ('warn', 'crit'):
                alerts.append({'appliance_id': a.id, 'appliance': a.name,
                               'object': row.get('label'), 'used': row.get('used'),
                               'cap': row.get('effective_cap'), 'pct': row.get('pct'),
                               'status': row['status']})
        meta = devhealth.cache_meta(a)
        try:
            fresh = read_layer.freshness_label(meta) if meta else 'no local data'
        except Exception:
            fresh = 'unknown'
        health = devhealth.collect(a, caps, meta, lim=lim)
        worst = health['status']
        for r in health['reasons']:
            if r['status'] in ('warn', 'crit'):
                health_alerts.append({'appliance_id': a.id, 'appliance': a.name,
                                      'signal': r['signal'], 'label': r['label'],
                                      'status': r['status'], 'text': r['text']})
        devices.append({
            'id': a.id, 'name': a.name, 'host': a.host,
            # The ADOM the card is grouped under (operator, 2026-10-23: "divide
            # the devices by ADOM"). An ADOM is a product, so it is the kind.
            'adom': adom_key(a.kind),
            'url': url_for('appliances.detail', id=a.id),
            'model': a.model or '', 'firmware': a.firmware or '',
            'kind': (a.kind or 'fortiweb'),
            'ha_mode': a.ha_mode or '', 'ha_role': a.ha_role_hint or '',
            # Appliance.maintenance is the column; 'maintenance_mode' never existed,
            # so this flag was permanently False before 2026-07-28.
            'maintenance': bool(getattr(a, 'maintenance', False)),
            # The appliance classification (Settings > Classification) and
            # tags: what the page's filter bar narrows by (SI-0040).
            'zone': a.zone or '', 'line': a.line or '',
            'department': a.department or '', 'tags': _parse_tags(a.tags),
            'freshness': fresh,
            'hw': hw.get(a.id),
            'capacity': caps,
            'worst': worst,
            'health': health,
            # Derived from the harvest cache. ha_mode/ha_role above come from the
            # appliance FORM, which nothing else writes and almost nobody fills.
            'ha': ha_by_id.get(a.id),
        })
    ha = {'posture': roll.get('devices', []),
          'counts': roll.get('counts', {}),
          'clusters': roll.get('clusters', [])}
    return devices, alerts, health_alerts, ha


def adom_key(kind: str | None) -> str:
    """The ADOM a device is listed under; legacy rows with no kind are
    FortiWeb, exactly as ``visible_appliances`` scopes them."""
    from ..services.product_scope import LEGACY_PRODUCT
    return (kind or LEGACY_PRODUCT).strip().lower()


def _adoms(devices: list[dict]) -> list[dict]:
    """ADOM groups in registry order, only those holding a visible device;
    a kind the registry does not list still gets its own group (never
    dropped: a device missing from the page reads as a device that does not
    exist)."""
    from ..services.product_scope import device_products
    names = dict(device_products())
    present = []
    for d in devices:
        if d['adom'] not in present:
            present.append(d['adom'])
    order = [k for k in names if k in present] + [k for k in present if k not in names]
    return [{'key': k, 'name': names.get(k, k)} for k in order]


def _payload() -> dict:
    from ..services.product_scope import session_product

    warn, crit = _thresholds()
    devices, alerts, health_alerts, ha = _device_payload(warn, crit)
    is_global = _global_adom()
    out = {
        'scope': 'global' if is_global else (session_product() or 'global'),
        'thresholds': {'warn': warn, 'crit': crit},
        'devices': devices,
        'adoms': _adoms(devices),
        # Appliance HA — served to EVERY ADOM (it is device data, scoped by
        # visible_appliances), unlike the manager blocks below.
        'ha': ha,
        'alerts': sorted(alerts, key=lambda x: (x['status'] != 'crit', -(x['pct'] or 0))),
        'health_alerts': sorted(health_alerts, key=lambda x: x['status'] != 'crit'),
    }
    if is_global:
        # Manager self-health is Global-only (see _global_adom). Not merely
        # hidden in the template: the collection itself is skipped so an ADOM
        # request never even reads the host/systemd/DB state.
        from ..services import system_health as shealth
        out.update({
            'system': shealth.host_stats(),
            'services': shealth.service_status(),
            'db': shealth.db_stats(),
            'redundancy': shealth.redundancy(),
        })
    return out


@bp.route('/')
@login_required
@require_permission(Permission.VIEW)
def index():
    """Device health — appliance cards, capacity guardrails, health alerts.

    Split from manager self-health on 2026-08-05. The two answer different
    questions ("are the appliances healthy?" vs "is this SATOM installation
    healthy?") for different readers, and only the second is Global-only. One
    page had to hide half of itself in every product ADOM.
    """
    from ..services.product_scope import session_product, GLOBAL
    try:
        # The SSH battery is FortiWeb-only (see hw_scan): no button where it
        # has nothing to scan.
        can_scan = (current_user.can(Permission.CONFIG_WRITE)
                    and (session_product() or GLOBAL) in (GLOBAL, 'fortiweb'))
    except Exception:
        can_scan = False
    return render_template('monitoring/index.html', can_scan=can_scan,
                           is_global=_global_adom())


@bp.route('/satom')
@login_required
@require_permission(Permission.VIEW)
def satom():
    """SATOM health — this installation: nodes, DB, units, redundancy, crypto.

    Global ADOM only, enforced here and not merely hidden in the template: the
    sections name node hostnames and infrastructure addresses, which is exactly
    what a product ADOM must not leak (same contract as /infra and /encryption).
    """
    if not _global_adom():
        from ..services.product_scope import session_product
        return redirect(url_for('monitoring.index',
                                _adom=session_product() or 'global'))
    return render_template('monitoring/satom.html')


# Read by services.concept_map: the map links this page into the Global ADOM
# instead of advertising a link that bounces from a product ADOM.
satom.__global_only__ = True


@bp.route('/data')
@login_required
@require_permission(Permission.VIEW)
def data():
    return jsonify(_payload())


@bp.route('/satom-data')
@login_required
@require_permission(Permission.VIEW)
def satom_data():
    """Manager self-health only — no device cards.

    A separate feed rather than a flag on /data: the SATOM health page has no
    use for the per-device capacity roll-up, and computing it would make a
    manager page pay for work it never renders.
    """
    if not _global_adom():
        return jsonify({"error": "global ADOM only"}), 403
    from ..services import system_health as shealth
    return jsonify({
        'scope': 'global',
        'system': shealth.host_stats(),
        'services': shealth.service_status(),
        'db': shealth.db_stats(),
        'redundancy': shealth.redundancy(),
    })


@bp.route('/satom-history')
@login_required
@require_permission(Permission.VIEW)
def satom_history():
    """CPU / memory / disk of both SATOM nodes over time (Resource history).

    Global ADOM only, like ``/satom-data``: the series are labelled with node
    hostnames. ``?range=1h|6h|24h|7d|30d|90d`` (default 24h). A store that did
    not answer comes back as ``ok: false`` with its message, never as empty
    series -- the page paints it as an error.
    """
    if not _global_adom():
        return jsonify({"error": "global ADOM only"}), 403
    from ..services import host_health, node_metrics
    try:
        out = node_metrics.history(request.args.get('range'),
                                   metrics=("cpu", "mem", "disk"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    # The budgets the grader uses, so the chart draws the same lines the
    # alert fires on.
    out['limits'] = host_health.limits()
    return jsonify(out)


def _run_hw_scan(app, job_id, ids, user_id, uname, link, product=""):
    """Fleet SSH inventory sweep — a BACKGROUND job: silent unless it breaks.

    The page reloads its own cards, so a clean scan has nothing to announce. A
    device that refused SSH is invisible there (the card simply keeps its old
    numbers), so a partial or total failure — and only that — reaches the bell.
    ``product`` is the ADOM stamped on the job; this worker thread has none.
    """
    with app.app_context():
        # ids are resolved in the REQUEST (visible_appliances needs the session
        # product); this worker thread has no ADOM of its own, so an unscoped
        # Appliance.query here would SSH into every box in the fleet from a
        # single-product ADOM.
        q = Appliance.query.filter(Appliance.id.in_(ids or [-1]))
        targets = q.order_by(Appliance.name).all()
        total = len(targets) or 1
        done, errors = [], {}
        from ..services import hardware as hwsvc
        for i, a in enumerate(targets):
            try:
                jobsvc.checkpoint(job_id)
            except jobsvc.JobCancelled:
                jobsvc.finish_cancelled(job_id)
                return
            jobsvc.update_job(job_id, percent=int(100 * i / total),
                              message=f"Scanning {a.name} over SSH…")
            try:
                hwsvc.scan_appliance(a)
                done.append(a.name)
            except Exception as exc:  # box down / no SSH — keep going
                db.session.rollback()
                errors[a.name] = str(exc)[:180]
        msg = f"{len(done)} scanned" + (f", {len(errors)} failed" if errors else "")
        if done:
            jobsvc.finish_success(job_id, message=msg,
                                  result={"ok": done, "errors": errors,
                                          "reload": True,
                                          "reload_path": link})
            if not errors:
                return                       # every device scanned → say nothing
            kind = notify.Notification.KIND_WARNING
        else:
            jobsvc.finish_error(job_id, f"hardware scan failed on every device: "
                                        f"{'; '.join(f'{k}: {v}' for k, v in errors.items())[:300]}")
            kind = notify.Notification.KIND_ERROR
        if user_id:
            try:
                notify.push(user_id, f"Hardware scan: {msg}", kind=kind,
                            body=("; ".join(f"{k}: {v}" for k, v in errors.items())[:400]
                                  or "All devices scanned."),
                            link=link, product=product)
            except Exception:
                pass


@bp.route('/hw-scan', methods=['POST'])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def hw_scan():
    """Fleet hardware inventory scan (read-only SSH battery) as a background job.

    FortiWeb only: the battery is FortiWeb ``diagnose hardware`` commands, and
    sending it to a FortiADC/FortiAnalyzer/FortiAuthenticator is one SSH login
    per box for output nothing can parse."""
    visible = [a.id for a in visible_appliances().all()
               if (a.kind or 'fortiweb') == 'fortiweb']
    ids = [i for i in request.form.getlist('id', type=int) if i in visible] or visible
    if not ids:
        return jsonify({"error": "no visible FortiWeb appliance to scan "
                                 "(the hardware scan is FortiWeb-only)"}), 400
    uname = getattr(current_user, 'username', '') or ''
    uid = getattr(current_user, 'id', None)
    job = jobsvc.create_job("hardware_scan", "Hardware scan — fleet",
                            by=uname, meta={"ids": ids}, background=True)
    link = url_for('monitoring.index')
    product = (job.get("meta") or {}).get("product") or ""
    app_obj = current_app._get_current_object()
    jobsvc.run_async(app_obj, job["id"],
                     lambda app, jid: _run_hw_scan(app, jid, ids, uid, uname,
                                                   link, product))
    return jsonify({"job_id": job["id"]})


@bp.route('/infra')
@login_required
@require_permission(Permission.VIEW)
def infra():
    """Cross-node + off-box infrastructure health (HA peers, the Git repository,
    the external backup server).
    Network probes with short timeouts — fetched by the card AFTER page render,
    never during a page load.

    Global ADOM only: this describes the manager, not a product."""
    if not _global_adom():
        return jsonify({"error": "global ADOM only"}), 403
    from ..services import infra_health
    return jsonify(infra_health.snapshot())


infra.__global_only__ = True


@bp.route('/encryption')
@login_required
@require_permission(Permission.VIEW)
def encryption():
    """Per-channel encryption posture (DB replication TLS, inter-node HTTPS,
    datasync SSH, Git SoT, node cert). Live probes with short timeouts — fetched
    by the card AFTER page render, never during a page load (same contract as
    /monitoring/infra).

    Global ADOM only: this describes the manager, not a product."""
    if not _global_adom():
        return jsonify({"error": "global ADOM only"}), 403
    from ..services import encryption_health
    return jsonify(encryption_health.snapshot())


encryption.__global_only__ = True
