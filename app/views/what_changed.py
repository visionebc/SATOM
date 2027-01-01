"""Operations › What changed?: the timeline, the changes of one device with
"Undo", and the services that only log attacks for a while.

The timeline and the lists read SATOM's database only. The plan of an undo and
every button here go to the device, one short call each.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext as _
from flask_login import current_user, login_required

from ..auth.decorators import require_any_permission, require_permission
from ..models import Appliance, Permission, visible_appliance_or_404, visible_appliances
from ..models_emergency import MonitorWindow
from ..services import change_undo, monitor_window, what_changed
from ..services.device_jobs import _safe_back

bp = Blueprint("what_changed", __name__, url_prefix="/what-changed")

HOURS = (1, 6, 24, 168)


def _type_labels() -> dict:
    return {"config": _("Change through SATOM"), "outside": _("Change on the device"),
            "monitor": _("Monitor only"), "change_request": _("Change request"),
            "job": _("Job"), "plugin": _("Plugin"), "deploy": _("SATOM version"),
            "alert": _("Alert"), "incident": _("Incident"), "device": _("Device state"),
            "certificate": _("Certificate or signatures"), "blocked": _("Blocked address"),
            "attacks": _("Attack volume")}


def _devices():
    return (visible_appliances().with_entities(Appliance.id, Appliance.name)
            .order_by(Appliance.name).all())


@bp.route("/")
@login_required
@require_permission("operations.view")
def index():
    a = request.args
    hours = int(a["hours"]) if (a.get("hours") or "").isdigit() and int(a["hours"]) in HOURS else 24
    q, kind = (a.get("q") or "").strip()[:200], a.get("type") or ""
    device = int(a["device"]) if (a.get("device") or "").isdigit() else None
    if device is not None:
        visible_appliance_or_404(device)
    until = datetime.utcnow()
    entries = what_changed.timeline(current_user, until - timedelta(hours=hours), until,
                                    device_ids=None if device is None else [device], text=q)
    counts: dict = {}
    for e in entries:
        counts[e["type"]] = counts.get(e["type"], 0) + 1
    shown = [e for e in entries if e["type"] == kind] if kind in what_changed.TYPES else entries
    devices = _devices()
    title = _("What changed? Last %(hours)s hours", hours=hours)
    title += ", " + (dict(devices).get(device, "") if device else _("all devices")) + (
        ", " + q if q else "")
    return render_template("what_changed/index.html", entries=shown, counts=counts, hours=hours,
                           hours_choices=HOURS, q=q, device=device, kind=kind, devices=devices,
                           labels=_type_labels(), total=len(entries),
                           causes=[e for e in entries if e["reason"]],
                           problems=any(e["bad"] for e in entries),
                           truncated=len(entries) >= what_changed.MAX,
                           as_text=what_changed.as_text(shown, title))


# -- one device --------------------------------------------------------------- #
@bp.route("/device/<int:id>")
@login_required
@require_permission("operations.view")
def device(id):
    appl = visible_appliance_or_404(id)
    return render_template("what_changed/device.html", appliance=appl,
                           changes=change_undo.changes(appl), devices=_devices(),
                           can_undo=current_user.can(Permission.CONFIG_WRITE))


def _change_or_404(id, ref):
    appl = visible_appliance_or_404(id)
    change = change_undo.get(appl, ref)
    if change is None:
        abort(404)
    return appl, change


@bp.route("/device/<int:id>/undo/<ref>")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def undo_plan(id, ref):
    appl, change = _change_or_404(id, ref)
    return render_template("what_changed/undo.html", appliance=appl, change=change,
                           plan=change_undo.plan(appl, change))


@bp.route("/device/<int:id>/undo/<ref>", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def undo_apply(id, ref):
    appl, change = _change_or_404(id, ref)
    ok, text = change_undo.apply(appl, change, request.form.get("token") or "")
    flash(text, "success" if ok else "danger")
    if ok:
        return redirect(url_for(".device", id=id))
    return redirect(url_for(".undo_plan", id=id, ref=ref))


# -- monitor only --------------------------------------------------------------- #
def _services() -> list[dict]:
    """Every service that can be put in monitor only, from SATOM's copy."""
    from ..models_cache import DeviceServerPolicy
    from ..services import read_layer
    out = []
    for a in visible_appliances().filter(Appliance.kind.in_(monitor_window.SWITCH)) \
            .order_by(Appliance.name):
        if a.kind == "fortiadc":
            names = [v.get("mkey") for v in read_layer.read_objects(a.id, monitor_window.ADC_VS)[0]
                     if v.get("waf-profile")]
        else:
            names = [n for (n,) in DeviceServerPolicy.query.filter_by(appliance_id=a.id)
                     .with_entities(DeviceServerPolicy.name)]
        out += [{"value": "%d:%s" % (a.id, n), "label": "%s — %s" % (a.name, n)}
                for n in sorted({n for n in names if n})]
    return out


def _window_or_404(wid):
    win = MonitorWindow.query.filter_by(id=wid, kind="monitor").first_or_404()
    if win.appliance_id is None:
        abort(404)
    visible_appliance_or_404(win.appliance_id)
    return win


def _back():
    return redirect(_safe_back(request.form.get("back")) or url_for(".monitor_only"))


@bp.route("/monitor-only")
@login_required
@require_any_permission("operations.view", "protection.view")
def monitor_only():
    ids = [i for i, _n in _devices()]
    W = MonitorWindow
    past = (W.query.filter(W.kind == "monitor", W.appliance_id.in_(ids or [-1]), W.state.notin_(W.ACTIVE))
            .order_by(W.id.desc()).limit(50).all())
    can = current_user.can("protection.apply")
    return render_template("what_changed/monitor_only.html", open=monitor_window.active(ids, "monitor").all(),
                           past=past, services=_services() if can else [], can=can,
                           minutes=monitor_window.MINUTES, left=monitor_window.minutes_left,
                           silent=monitor_window.scheduler_silent())


@bp.route("/monitor-only", methods=["POST"])
@login_required
@require_permission("protection.apply")
def monitor_start():
    aid, _sep, service = (request.form.get("service") or "").partition(":")
    appl = visible_appliance_or_404(int(aid) if aid.isdigit() else 0)
    try:
        win = monitor_window.start(appl, service, request.form.get("minutes"),
                                   request.form.get("reason"), user=current_user)
    except monitor_window.MonitorError as exc:
        flash(str(exc), "danger")
        return _back()
    flash(_("%(service)s only logs attacks for %(minutes)s minutes. SATOM puts it back by itself.",
            service=win.service, minutes=monitor_window.minutes_left(win)), "success")
    return _back()


@bp.route("/monitor-only/<int:wid>/extend", methods=["POST"])
@login_required
@require_permission("protection.apply")
def monitor_extend(wid):
    win = _window_or_404(wid)
    try:
        if win.state not in win.ACTIVE:
            raise monitor_window.MonitorError(_("It has already ended."))
        monitor_window.extend(win, by=current_user.username)
        flash(_("30 minutes more."), "success")
    except monitor_window.MonitorError as exc:
        flash(str(exc), "danger")
    return _back()


@bp.route("/monitor-only/<int:wid>/end", methods=["POST"])
@login_required
@require_permission("protection.apply")
def monitor_end(wid):
    ok, text = monitor_window.end(_window_or_404(wid), by=current_user.username)
    flash(text, "success" if ok else "danger")
    return _back()
