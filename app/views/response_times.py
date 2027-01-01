"""Monitoring › Response times: how long the requests of real users take.

Opening the page never reaches a device: it reads finished jobs and the metrics
store. Reading a device's traffic log and measuring on its ports are jobs
(services/latency, services/latency_wire); the first needs config_write, the
second runs a capture on the device and needs the key Packet capture asks for.
"""
from datetime import datetime

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect, render_template,
                   request, url_for)
from flask_babel import gettext as _
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..models import Appliance, Permission, db, visible_appliance_or_404, visible_appliances
from ..models_metrics import ScrapeTarget
from ..services import jobs as jobsvc
from ..services import latency, latency_wire
from ..services import packet_capture as pc
from ..services import settings_store
from ..services.audit import log_action

bp = Blueprint("response_times", __name__, url_prefix="/observability/monitoring/response-times")
JOB = "response_times"


def _devices():
    return visible_appliances().filter(Appliance.kind.in_(latency.KINDS)).order_by(Appliance.name).all()


def _device(raw):
    a = visible_appliance_or_404(raw)
    if a.kind not in latency.KINDS:
        abort(404)
    return a


def _period(raw):
    return raw if raw in latency.PERIODS else "24h"


@bp.route("/")
@login_required
@require_permission("view")
def index():
    args = request.args
    device = _device(args.get("device", type=int)) if args.get("device") else None
    policy, period = args.get("service", "").strip()[:200], _period(args.get("period"))
    runs, run, before, stored, stored_error, target = [], None, None, None, "", None
    if device:
        runs = [j for j in jobsvc.list_jobs(limit=200, type_=JOB, appliance_id=device.id)
                if (j.get("meta") or {}).get("service") == policy and j.get("result")]
        run = next((j for j in runs if j["id"] == args.get("run")), runs[0] if runs else None)
        if run:
            r = run["result"]
            before = r.get("before")
            if r["source"] == "wire":       # nothing kept to compare with but the measurement before
                older = [j for j in runs[runs.index(run) + 1:] if j["result"]["source"] == "wire"]
                before = older[0]["result"]["now"] if older else None
        target = ScrapeTarget.query.filter_by(appliance_id=device.id, collector="response_times").first()
        if policy and target:
            try:
                stored = latency.history(device, policy, period)
            except RuntimeError as exc:
                stored_error = str(exc)
    return render_template(
        "response_times/index.html", devices=_devices(), device=device, service=policy, period=period,
        periods=list(latency.PERIODS), services=latency.services(device) if device else [],
        runs=runs[:15], run=run, before=before, stored=stored, stored_error=stored_error, target=target,
        need=latency.QUANTILES, max_rows=latency.MAX_ROWS, max_seconds=latency_wire.MAX_SECONDS,
        max_packets=latency_wire.MAX_PACKETS,
        at=lambda epoch: settings_store.to_local(datetime.utcfromtimestamp(epoch), "%Y-%m-%d %H:%M:%S"), tshark=pc.tshark_path())


def _start(device, policy, title, params, work):
    """One job, audited; ``work(appliance, job id)`` returns the result."""
    job = jobsvc.create_job(JOB, "%s — %s / %s" % (title, device.name, policy),
                            by=getattr(current_user, "username", "") or "",
                            meta=dict(params, appliance_id=device.id, appliance=device.name, service=policy))
    log_action("response_times.start", device.name, dict(params, service=policy, job_id=job["id"]))
    aid = device.id

    def worker(app, jid):
        with app.app_context():
            result = work(db.session.get(Appliance, aid), jid)
            jobsvc.finish_success(jid, message="%d requests" % result["now"]["requests"], result=result)
    jobsvc.run_async(current_app._get_current_object(), job["id"], worker)
    return jsonify({"job_id": job["id"]})


@bp.route("/read", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def read():
    """Read the device's own traffic log for one service."""
    device = _device(request.form.get("device", type=int))
    policy, period = request.form.get("service", "").strip()[:200], _period(request.form.get("period"))
    if not policy:
        return jsonify({"error": _("Choose a service.")}), 400

    def work(a, jid):
        jobsvc.set_progress(jid, 10, "Reading the traffic log of %s" % a.name)
        return latency.from_log(a, policy, period)
    return _start(device, policy, "Traffic log", {"source": "log", "period": period}, work)


@bp.route("/measure", methods=["POST"])
@login_required
@require_permission("appliances.apply")
def measure():
    """Measure every leg on the device's ports, with a short capture."""
    f = request.form
    device = _device(f.get("device", type=int))
    policy = f.get("service", "").strip()[:200]
    iface = f.get("iface", "").strip() or "port1"
    iface2 = f.get("iface2", "").strip() or iface
    seconds = max(5, min(f.get("seconds", type=int) or 30, latency_wire.MAX_SECONDS))
    if not policy:
        return jsonify({"error": _("Choose a service.")}), 400
    if not pc.tshark_path():
        return jsonify({"error": _("tshark is not installed on this node, so SATOM cannot measure.")}), 400
    try:
        for i in (iface, iface2):
            pc.validate("device", i, "tcp", 1)
    except pc.CaptureError as exc:
        return jsonify({"error": str(exc)}), 400

    def work(a, jid):
        jobsvc.set_progress(jid, 10, "Preparing the capture on %s" % a.name)
        return latency_wire.measure(
            a, policy, iface=iface, iface2=iface2, seconds=seconds,
            on_started=lambda: jobsvc.set_progress(jid, 30, "Measuring for up to %d seconds" % seconds),
            checkpoint=lambda: jobsvc.checkpoint(jid))
    return _start(device, policy, "Measurement on the device",
                  {"source": "wire", "iface": iface, "iface2": iface2, "seconds": seconds}, work)


@bp.route("/keep", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def keep():
    """Start or stop the collector that keeps the traffic log's times."""
    from ..services.metrics_collect import COLLECTORS
    device = _device(request.form.get("device", type=int))
    on = request.form.get("on") == "1"
    target = ScrapeTarget.query.filter_by(appliance_id=device.id, collector="response_times").first()
    if on and target is None:
        spec = COLLECTORS["response_times"]
        target = ScrapeTarget(appliance_id=device.id, collector="response_times", interval_min=spec["interval"])
        target.params = dict(spec["params"])
        db.session.add(target)
    elif not on and target is not None:
        db.session.delete(target)
    db.session.commit()
    log_action("response_times.keep", device.name, {"on": on})
    flash(_("SATOM reads the traffic log of %(device)s every few minutes from now on.", device=device.name) if on
          else _("SATOM no longer reads the traffic log of %(device)s. What it kept stays until its retention ends.",
                 device=device.name), "success")
    return redirect(url_for(".index", device=device.id, service=request.form.get("service", "")[:200],
                            period=_period(request.form.get("period"))))
