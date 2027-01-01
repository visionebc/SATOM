"""Retire a device: the list of open and ended retirements, the guided list of
one device, and its report. Rules and steps: services/device_retire.py.

Opening a page reads SATOM's database only. ``take_backup``, ``read_again``,
``ask_dns``, ``remove_accounts`` and ``end`` run as jobs (services/device_jobs).
"""
from __future__ import annotations

from datetime import datetime
from functools import wraps

from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext as _
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..extensions import db
from ..models import Permission, visible_appliance_or_404
from ..models_backup import ConfigBackup
from ..models_daily import DeviceRetirement
from ..services import backup, device_retire, product_scope
from ..services.audit import log_action
from ..services.device_retire import RetireError
from .device_accounts import MANAGE as MANAGE_ACCOUNTS

bp = Blueprint("device_retire", __name__, url_prefix="/retire-device")


def _whole_device(appliance) -> None:
    """The last backup holds every ADOM of the box."""
    if product_scope.partial_chassis(appliance):
        abort(403, _("Your profile reaches only a part of this device."))


def retirement(f):
    """``rid`` in the address -> the retirement, when this person may see it."""
    @wraps(f)
    def inner(rid):
        rec = DeviceRetirement.query.get_or_404(rid)
        if not device_retire.visible(rec, current_user):
            abort(404)
        appliance = device_retire.appliance_of(rec)
        if appliance is not None:
            _whole_device(appliance)
        return f(rec)
    return inner


def _do(rec, action, done: str = ""):
    try:
        action()
        if done:
            flash(done, "success")
    except RetireError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".detail", rid=rec.id))


# The start hides the device from everybody without "appliances.view_maintenance":
# who does not have it would lose sight of the device, so every page asks for both.
@bp.route("/")
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
def index():
    # shortcut: the last 300 retirements, add paging when a fleet retires more
    rows = [r for r in DeviceRetirement.query.order_by(DeviceRetirement.id.desc()).limit(300)
            if device_retire.visible(r, current_user)]
    live = (DeviceRetirement.OPEN, DeviceRetirement.ENDING)
    return render_template("device_retire/index.html", R=DeviceRetirement,
                           open=[(r, device_retire.missing(device_retire.steps(r)) if device_retire.appliance_of(r) else [])
                                 for r in rows if r.state in live],
                           over=[r for r in rows if r.state not in live])


@bp.route("/device/<int:id>")
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
def begin(id):
    appliance = visible_appliance_or_404(id)
    _whole_device(appliance)
    rec = device_retire.open_for(id)
    if rec is not None:
        return redirect(url_for(".detail", rid=rec.id))
    return render_template("device_retire/begin.html", appliance=appliance, facts=device_retire.facts_of(appliance),
                           titles=device_retire.titles())


@bp.route("/device/<int:id>", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
def start(id):
    appliance = visible_appliance_or_404(id)
    _whole_device(appliance)
    try:
        rec = device_retire.start(appliance, request.form.get("reason"), current_user)
    except RetireError as exc:
        flash(str(exc), "danger")
        return redirect(url_for(".begin", id=id))
    flash(_("%(name)s is in maintenance now. Work through the list; you can stop and go on another day.",
            name=rec.device_name), "success")
    return redirect(url_for(".detail", rid=rec.id))


@bp.route("/<int:rid>")
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@retirement
def detail(rec):
    appliance = device_retire.appliance_of(rec)
    if rec.state in (DeviceRetirement.OPEN, DeviceRetirement.ENDING) and appliance is not None:
        found = device_retire.steps(rec)
        return render_template("device_retire/detail.html", rec=rec, appliance=appliance, steps=found,
                               missing=device_retire.missing(found), files=device_retire.existing_backups(appliance),
                               keep_days=device_retire.KEEP_DAYS, ending=rec.state == DeviceRetirement.ENDING)
    cb = db.session.get(ConfigBackup, rec.backup.get("id") or 0)
    return render_template("device_retire/report.html", rec=rec, R=DeviceRetirement, keep_days=device_retire.KEEP_DAYS,
                           summary=device_retire.summary(rec), report=rec.report, file=cb,
                           held=bool(cb is not None and backup.kept_until(cb.id)))


@bp.route("/<int:rid>/tick", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@retirement
def tick(rec):
    f = request.form
    if f.get("undo"):
        return _do(rec, lambda: device_retire.untick(rec, f.get("step") or ""))
    return _do(rec, lambda: device_retire.tick(rec, f.get("step") or "", f.get("note"), f.get("seen") or "", current_user))


@bp.route("/<int:rid>/backup", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@require_permission(Permission.BACKUP)
@retirement
def take_backup(rec):
    return _do(rec, lambda: device_retire.take_backup(rec, current_user), _("The last backup is stored and proven."))


@bp.route("/<int:rid>/backup/accept", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@require_permission(Permission.BACKUP)
@retirement
def accept_backup(rec):
    return _do(rec, lambda: device_retire.accept_backup(rec, request.form.get("backup", type=int),
                                                        request.form.get("note"), current_user),
               _("The file was checked and is now the last backup."))


@bp.route("/<int:rid>/read", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@retirement
def read_again(rec):
    return _do(rec, lambda: device_retire.read_again(rec, current_user), _("The device was read again."))


@bp.route("/<int:rid>/dns", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@retirement
def ask_dns(rec):
    return _do(rec, lambda: device_retire.ask_dns(rec, current_user), _("The DNS systems were asked."))


@bp.route("/<int:rid>/accounts", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@require_permission(MANAGE_ACCOUNTS)
@retirement
def remove_accounts(rec):
    def work():
        n, failed = device_retire.remove_accounts(rec, current_user)
        for text in failed:
            flash(text, "danger")
        flash(_("%(n)s accounts were deleted on the device.", n=n), "success" if n else "info")
    return _do(rec, work)


@bp.route("/<int:rid>/cancel", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@retirement
def cancel(rec):
    return _do(rec, lambda: device_retire.cancel(rec, current_user),
               _("%(name)s stays in SATOM. Its maintenance is as it was before.", name=rec.device_name))


@bp.route("/<int:rid>/end", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@retirement
def end(rec):
    return _do(rec, lambda: device_retire.end(rec, request.form.get("name"), request.form.get("keep", type=int),
                                              current_user),
               _("%(name)s has left SATOM. This is the report.", name=rec.device_name))


@bp.route("/<int:rid>/report.pdf")
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@retirement
def report_pdf(rec):
    if rec.state != DeviceRetirement.DONE:
        abort(404)
    return Response(device_retire.report_pdf(rec), mimetype="application/pdf", headers={
        "Content-Disposition": 'attachment; filename="satom-retired-%s-%s.pdf"' % (
            rec.id, datetime.utcnow().strftime("%Y%m%d"))})


@bp.route("/<int:rid>/last-backup")
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@require_permission("backups.create")            # as on the Backups page
@retirement
def download_backup(rec):
    cb = ConfigBackup.query.get_or_404(rec.backup.get("id") or 0)
    try:
        data = backup.read_vault_bytes(cb)
    except Exception as exc:  # noqa: BLE001
        flash(_("The stored file cannot be read: %(why)s", why=exc), "danger")
        return redirect(url_for(".detail", rid=rec.id))
    log_action("backup.download", target=rec.device_name, extra={"file": cb.filename})
    return Response(data, mimetype="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % cb.filename})


@bp.route("/<int:rid>/last-backup/delete", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
@require_permission("appliances.view_maintenance")
@require_permission(Permission.BACKUP)
@retirement
def delete_backup(rec):
    return _do(rec, lambda: device_retire.delete_backup(rec), _("The last backup was deleted."))
