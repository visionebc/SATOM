"""Monitoring › Packet capture — run the FortiWeb sniffer, read the result here.

Running a capture goes to the device (a job, audited). Everything after that
reads the stored .pcap with tshark inside the sandbox (services.packet_capture).
Captures hold live traffic — cookies, passwords — so even reading one needs
config_write, and decrypting with a server private key needs the same
user_manage that Certificate Manager asks for to hold that key.
"""
import re

from flask import (Blueprint, Response, abort, current_app, jsonify, redirect,
                   render_template, request, url_for)
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..models import (Appliance, ManagedCertificate, Permission, db,
                      visible_appliance_or_404, visible_appliances)
from ..services import jobs as jobsvc
from ..services import packet_capture as pc
from ..services.audit import log_action

bp = Blueprint("packet_capture", __name__,
               url_prefix="/observability/monitoring/capture")


def _fortiwebs():
    return (visible_appliances().filter(Appliance.kind == "fortiweb")
            .order_by(Appliance.name).all())


def _meta_or_404(cap_id):
    try:
        m = pc.meta(cap_id)
    except pc.CaptureError:
        abort(404)
    visible_appliance_or_404(m.get("appliance_id"))  # the device scope of the reader
    return m


def _key_certs():
    """Certificates whose private key SATOM holds — offered to user_manage only."""
    if not current_user.can(Permission.USER_MANAGE):
        return []
    return (ManagedCertificate.query
            .filter(ManagedCertificate.archived_at.is_(None),
                    ManagedCertificate.private_key_enc != "",
                    ManagedCertificate.private_key_enc.isnot(None))
            .order_by(ManagedCertificate.name).all())


def _rsa_pem(cap_id):
    """The key the reader picked (``key=<id>``), or ''. Audited per use."""
    raw = (request.args.get("key") or "").strip()
    if not raw:
        return ""
    if not raw.isdigit() or not current_user.can(Permission.USER_MANAGE):
        abort(403)
    cert = db.session.get(ManagedCertificate, int(raw))
    if cert is None or cert.archived_at is not None or not cert.has_private_key:
        abort(404)
    log_action("packet_capture.decrypt_with_key", cap_id,
               {"certificate": cert.name, "certificate_id": cert.id})
    return cert.private_key


def _err(exc):
    return jsonify({"error": str(exc)}), 400


@bp.route("/")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def index():
    devices = _fortiwebs()
    caps = pc.list_captures({a.id for a in devices})
    return render_template("packet_capture/index.html", devices=devices, captures=caps,
                           tshark=pc.tshark_path(), max_packets=pc.MAX_PACKETS,
                           max_device_packets=pc.MAX_DEVICE_PACKETS,
                           max_seconds=pc.MAX_SECONDS, retention=pc.RETENTION_DAYS)


@bp.route("/start", methods=["POST"])
@login_required
@require_permission("appliances.apply")
def start():
    f = request.form
    appliance = visible_appliance_or_404(f.get("appliance_id", type=int))
    if appliance.kind != "fortiweb":
        return _err("packet capture is available for FortiWeb")
    params = {
        "method": f.get("method") or "device",
        "iface": (f.get("iface") or "").strip(),
        "bpf": (f.get("filter") or "").strip(),
        "count": f.get("count", type=int) or 1000,
        "seconds": f.get("seconds", type=int) or 30,
        "probe_url": (f.get("probe_url") or "").strip(),
        "connect_to": (f.get("connect_to") or "").strip(),
        "verify": f.get("verify") == "1",
    }
    try:  # validate before a job exists
        pc.validate(params["method"], params["iface"], params["bpf"], params["count"])
    except pc.CaptureError as exc:
        return _err(exc)
    uname = getattr(current_user, "username", "") or ""
    job = jobsvc.create_job("packet_capture", "Packet capture — %s" % appliance.name,
                            by=uname, meta={"appliance_id": appliance.id,
                                            "appliance": appliance.name})
    log_action("packet_capture.start", appliance.name,
               {k: v for k, v in params.items() if k != "verify"} | {"job_id": job["id"]})
    aid = appliance.id

    def work(app, jid):
        with app.app_context():
            a = db.session.get(Appliance, aid)
            how = ("Packet Capture running on the device" if params["method"] == "device"
                   else "CLI sniffer running over SSH")
            jobsvc.set_progress(jid, 10, "%s: %s (%s, up to %d s)…"
                                % (how, a.name, params["iface"], params["seconds"]))
            m = pc.run_capture(a, by=uname, job_id=jid, **params)
            log_action("packet_capture.done", a.name,
                       {"capture": m["id"], "packets": m["packets"], "by": uname})
            msg = "%d packets captured" % m["packets"]
            entry = m.get("device_entry") or {}
            if entry and not entry.get("removed"):
                msg += " — WARNING: capture entry %s was NOT removed from the device: %s" % (
                    entry.get("id"), entry.get("error", ""))
            if m.get("probe") and m["probe"].get("error"):
                msg += " — probe failed: %s" % m["probe"]["error"]
            jobsvc.finish_success(jid, message=msg, result={"capture_id": m["id"]})

    jobsvc.run_async(current_app._get_current_object(), job["id"], work)
    return jsonify({"job_id": job["id"]})


@bp.route("/<cap_id>")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def view(cap_id):
    m = _meta_or_404(cap_id)
    return render_template("packet_capture/view.html", cap=m, certs=_key_certs(),
                           tshark=pc.tshark_path())


@bp.route("/<cap_id>/packets")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def packets(cap_id):
    _meta_or_404(cap_id)
    try:
        rows = pc.packets(cap_id, request.args.get("f", ""), rsa_pem=_rsa_pem(cap_id))
        tls = pc.tls_sessions(cap_id)
    except pc.CaptureError as exc:
        return _err(exc)
    return jsonify({"rows": rows, "tls": tls})


@bp.route("/<cap_id>/frame/<int:no>")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def frame(cap_id, no):
    _meta_or_404(cap_id)
    try:
        return jsonify({"text": pc.detail(cap_id, no, rsa_pem=_rsa_pem(cap_id))})
    except pc.CaptureError as exc:
        return _err(exc)


@bp.route("/<cap_id>/follow")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def follow(cap_id):
    _meta_or_404(cap_id)
    try:
        return jsonify(pc.follow(cap_id, request.args.get("stream", type=int) or 0,
                                 request.args.get("proto", "tcp"),
                                 rsa_pem=_rsa_pem(cap_id)))
    except pc.CaptureError as exc:
        return _err(exc)


@bp.route("/<cap_id>/download")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def download(cap_id):
    m = _meta_or_404(cap_id)
    keys = request.args.get("keys") == "1"
    try:
        data = pc.pcapng_with_keys(cap_id) if keys else (pc.cap_dir(cap_id) / pc.PCAP).read_bytes()
    except pc.CaptureError as exc:
        return _err(exc)
    log_action("packet_capture.download", m["appliance"],
               {"capture": cap_id, "with_session_keys": keys})
    name = "%s-%s.%s" % (re.sub(r"[^A-Za-z0-9._-]", "_", m["appliance"]), cap_id,
                         "pcapng" if keys else "pcap")
    return Response(data, mimetype="application/vnd.tcpdump.pcap",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % name})


@bp.route("/<cap_id>/delete", methods=["POST"])
@login_required
@require_permission("appliances.apply")
def remove(cap_id):
    m = _meta_or_404(cap_id)
    pc.delete(cap_id)
    log_action("packet_capture.delete", m["appliance"], {"capture": cap_id})
    return redirect(url_for("packet_capture.index"))
