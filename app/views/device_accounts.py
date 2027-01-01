"""Administrator > Security > Device accounts: /device-accounts/

The page reads what SATOM stored; every step that reaches a device is a job.
The one exception to "a POST redirects" is a password: it is the answer of that
POST, is never stored in it (``no-store``) and has no address to go back to.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta

from flask import (Blueprint, Response, abort, current_app, flash, redirect, render_template,
                   request, send_file, url_for)
from flask_babel import gettext as _
from flask_login import current_user, login_required

from ..auth.decorators import require_any_permission, require_permission
from ..models import User, db, visible_appliance_or_404, visible_appliances
from ..models_device_accounts import (DeviceAccount as Account, DeviceAccountEvent as Event,
                                      DeviceAccountUnit as Unit, DeviceAdmin as Admin)
from ..services import device_accounts as accounts, device_admins
from ..services.csv_safe import spreadsheet_safe
from ..services.product_scope import allowed_appliance_ids, partial_chassis

bp = Blueprint("device_accounts", __name__, url_prefix="/device-accounts")

MANAGE, TAKE = "appliances.device_accounts", "appliances.emergency"
TABS = ("satom", "emergency", "temporary", "leaver", "unknown", "review")


def _units() -> list:
    """The devices of this ADOM the user reaches as a whole."""
    rows = [r for r in visible_appliances(user=current_user).all() if not partial_chassis(r)]
    return accounts.units(rows)


def _unit_or_404(appliance_id):
    row = visible_appliance_or_404(appliance_id, current_user)
    if partial_chassis(row):          # an administrator of the box reaches every ADOM of it
        abort(404)
    return accounts.unit_of(row)


def _account_or_404(account_id):
    account = db.session.get(Account, account_id)
    if account is None:
        abort(404)
    _unit_or_404(account.appliance_id)
    return account


def _whole_fleet() -> bool:
    return allowed_appliance_ids() is None


def _back(tab, **kw):
    return redirect(url_for("device_accounts.index", tab=tab, **kw))


def _start(title, work, tab, unit=None):
    accounts.start(current_app._get_current_object(), title, work, by=current_user.username,
                   meta={"appliance_id": unit.id} if unit is not None else None)
    flash(_("%(what)s started. Follow it in the Jobs dock; this page shows the result.", what=title), "info")
    return _back(tab)


@bp.route("/")
@login_required
@require_any_permission(MANAGE, TAKE)
def index():
    manage = current_user.can(MANAGE)
    tab = request.args.get("tab")
    if tab not in TABS:
        tab = "satom" if manage else "emergency"
    if not manage and tab != "emergency":
        abort(403)
    units = _units()
    ids = [u.id for u in units]
    rows = Account.query.filter(Account.appliance_id.in_(ids)).order_by(Account.id).all()
    live = {(a.appliance_id, a.kind): a for a in rows if a.state != Account.REMOVED}
    ctx = {
        "tab": tab, "manage": manage, "units": units, "live": live, "now": datetime.utcnow(),
        "days": accounts.rotation_days(), "hosts": accounts.hosts(),
        "can_create": device_admins.can_create, "signs_in_with": accounts._signs_in_with,
        "maintenance": accounts._in_maintenance, "whole_fleet": _whole_fleet(),
        "minutes": accounts.EMERGENCY_MINUTES, "hours": accounts.TEMPORARY_HOURS,
        "findings": Admin.query.filter(Admin.appliance_id.in_(ids), Admin.state != Admin.ACCEPTED).count(),
        "notes": {n.appliance_id: n for n in Unit.query.filter(Unit.appliance_id.in_(ids))},
    }
    if tab == "emergency":
        ctx["events"] = (Event.query.filter(Event.what == "emergency", Event.appliance_id.in_(ids))
                         .order_by(Event.at.desc()).limit(50).all())
        ctx["names"] = {u.id: u.name for u in units}
        ctx["sealed"] = accounts.sealed_state()
        ctx["take_id"] = request.args.get("device", type=int)
    elif tab == "temporary":
        recent = datetime.utcnow() - timedelta(days=7)
        ctx["temporary"] = [a for a in reversed(rows) if a.kind == Account.KIND_TEMPORARY
                            and (a.state != Account.REMOVED or (a.removed_at or recent) > recent)]
        ctx["people"] = [u.username for u in User.query.order_by(User.username)]
    elif tab == "leaver":
        ctx["people"] = User.query.order_by(User.username).all()
        person = db.session.get(User, request.args.get("user", type=int) or 0)
        ctx["person"], ctx["left"] = person, (
            accounts.leaver(person) if person is not None and ctx["whole_fleet"] else None)
    elif tab == "unknown":
        ctx["admins"] = Admin.query.filter(Admin.appliance_id.in_(ids), Admin.state != Admin.ACCEPTED
                                           ).order_by(Admin.state_at.desc()).all()
        ctx["describe"] = accounts.describe
    elif tab == "review":
        ctx.update(_review(ids))
    return render_template("device_accounts/index.html", **ctx)


# -- SATOM's own account ----------------------------------------------------
@bp.route("/satom/<int:appliance_id>/switch", methods=["POST"])
@login_required
@require_permission(MANAGE)
def switch(appliance_id):
    unit, user = _unit_or_404(appliance_id), current_user._get_current_object()
    user_id = user.id
    return _start(_("Moving SATOM to its own account on %(device)s", device=unit.name),
                  [(_("Creating and testing the account on %(device)s", device=unit.name),
                    lambda i=unit.id: accounts.adopt(db.session.get(type(unit), i),
                                                     db.session.get(User, user_id)))], "satom", unit)


@bp.route("/satom/<int:account_id>/undo", methods=["POST"])
@login_required
@require_permission(MANAGE)
def undo(account_id):
    account = _account_or_404(account_id)
    return _start(_("Going back to the former login on %(device)s", device=account.appliance.name),
                  [(_("Testing the former login"), lambda: accounts.undo_adopt(account_id))],
                  "satom", account.appliance)


@bp.route("/<int:account_id>/change", methods=["POST"])
@login_required
@require_permission(MANAGE)
def change(account_id):
    account = _account_or_404(account_id)
    if account.kind == Account.KIND_TEMPORARY:
        abort(404)
    return _start(_("New password for %(account)s on %(device)s", account=account.username,
                    device=account.appliance.name),
                  [(_("Changing the password"), lambda: accounts.change_password(account_id))],
                  account.kind, account.appliance)


@bp.route("/<int:account_id>/find", methods=["POST"])
@login_required
@require_permission(MANAGE)
def find(account_id):
    from ..services import jobs
    account = _account_or_404(account_id)
    if account.kind == Account.KIND_TEMPORARY:
        abort(404)

    def work():
        accounts.find_password(account_id, lambda text: jobs.set_progress(jobs.current_job_id(), 50, text))
    return _start(_("Finding the working password of %(account)s on %(device)s", account=account.username,
                    device=account.appliance.name),
                  [(_("Trying the passwords SATOM remembers"), work)], account.kind, account.appliance)


# -- the emergency account ---------------------------------------------------
@bp.route("/emergency/create", methods=["POST"])
@login_required
@require_permission(MANAGE)
def emergency_create():
    units = [_unit_or_404(i) for i in request.form.getlist("device", type=int)]
    if not units:
        flash(_("Choose at least one device."), "warning")
        return _back("emergency")
    user_id, model = current_user.id, type(units[0])
    return _start(_("Creating the emergency account on %(n)s device(s)", n=len(units)),
                  [(_("Creating it on %(device)s", device=u.name),
                    lambda i=u.id: accounts.make_emergency(db.session.get(model, i), db.session.get(User, user_id)))
                   for u in units], "emergency")


def _password_page(**ctx):
    response = current_app.make_response(render_template(
        "device_accounts/password.html", address=accounts.address(ctx["account"].appliance), **ctx))
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/emergency/take", methods=["GET", "POST"])
@login_required
@require_permission(TAKE)
def emergency_take():
    if request.method == "GET":        # the browser's Back button after the password
        return _back("emergency")
    account = _account_or_404(request.form.get("account", type=int) or 0)
    try:
        values = accounts.take_emergency(account.id, current_user, request.form.get("reason"),
                                         request.form.get("minutes"))
    except accounts.Problem as exc:
        flash(str(exc), "danger")
        return _back("emergency")
    return _password_page(account=account, values=values, tab="emergency")


@bp.route("/emergency/<int:account_id>/return", methods=["POST"])
@login_required
@require_permission(TAKE)
def emergency_return(account_id):
    account = _account_or_404(account_id)
    if account.kind != Account.KIND_EMERGENCY:
        abort(404)
    return _start(_("Emergency password of %(device)s given back", device=account.appliance.name),
                  [(_("Changing the password"), lambda: accounts.change_password(account_id))],
                  "emergency", account.appliance)


@bp.route("/sealed", methods=["POST"])
@login_required
@require_permission(MANAGE)
def sealed():
    if not _whole_fleet():
        abort(403)
    passphrase = request.form.get("passphrase") or ""
    try:
        if passphrase != request.form.get("again"):
            raise accounts.Problem(_("The two passphrases are not the same."))
        data = accounts.sealed_copy(passphrase, current_user)
    except accounts.Problem as exc:
        flash(str(exc), "danger")
        return _back("emergency")
    name = "satom-emergency-%s.sealed.json" % datetime.utcnow().strftime("%Y%m%d-%H%M")
    return Response(data, mimetype="application/octet-stream", headers={
        "Content-Disposition": "attachment; filename=" + name, "Cache-Control": "no-store"})


@bp.route("/opener")
@login_required
@require_permission(MANAGE)
def opener():
    from pathlib import Path
    path = Path(current_app.root_path).parent / "scripts" / "open_sealed_accounts.py"
    return send_file(path, as_attachment=True, mimetype="text/x-python")


# -- temporary users ----------------------------------------------------------
@bp.route("/temporary/create", methods=["POST"])
@login_required
@require_permission(MANAGE)
def temporary_create():
    units = [_unit_or_404(i) for i in request.form.getlist("device", type=int)]
    form = request.form
    try:
        made = accounts.ask_temporary(units, form.get("person"), form.get("rights"), form.get("hours"),
                                      form.get("reason"), current_user._get_current_object())
    except accounts.Problem as exc:
        flash(str(exc), "danger")
        return _back("temporary")
    return _start(_("Creating %(account)s on %(n)s device(s)", account=made[0].username, n=len(made)),
                  [(_("Creating it on %(device)s", device=a.appliance.name),
                    lambda i=a.id: accounts.make_temporary(i)) for a in made], "temporary")


@bp.route("/temporary/<int:account_id>/show", methods=["GET", "POST"])
@login_required
@require_permission(MANAGE)
def temporary_show(account_id):
    if request.method == "GET":        # the browser's Back button after the password
        return _back("temporary")
    account = _account_or_404(account_id)
    try:
        value = accounts.show_temporary(account_id, current_user)
    except accounts.Problem as exc:
        flash(str(exc), "danger")
        return _back("temporary")
    return _password_page(account=account, values=[value], tab="temporary")


@bp.route("/<int:account_id>/remove", methods=["POST"])
@login_required
@require_permission(MANAGE)
def remove(account_id):
    account = _account_or_404(account_id)
    if account.kind == Account.KIND_SATOM:
        abort(404)
    return _start(_("Removing %(account)s from %(device)s", account=account.username,
                    device=account.appliance.name),
                  [(_("Deleting the account"), lambda: accounts.remove(account_id))],
                  account.kind, account.appliance)


# -- somebody left --------------------------------------------------------------
@bp.route("/leaver", methods=["POST"])
@login_required
@require_permission(MANAGE)
def leaver_run():
    if not _whole_fleet():
        abort(403)
    person = db.session.get(User, request.form.get("user", type=int) or 0)
    if person is None:
        abort(404)
    work = accounts.leaver_work(person)
    if not work:
        flash(_("There is nothing SATOM can change for this person. See the list of tasks."), "info")
        return _back("leaver", user=person.id)
    accounts._audit("leaver", None, person=person.username, steps=len(work))
    accounts.start(current_app._get_current_object(),
                   _("%(person)s left: changing the device passwords", person=person.username), work,
                   by=current_user.username, stop_after=2)
    flash(_("Started: %(n)s step(s). Follow it in the Jobs dock.", n=len(work)), "info")
    return _back("leaver", user=person.id)


# -- the administrators ------------------------------------------------------------
@bp.route("/admins/read", methods=["POST"])
@login_required
@require_permission(MANAGE)
def admins_read():
    units = _units()
    if request.form.get("device"):
        units = [_unit_or_404(request.form.get("device", type=int) or 0)]
    units = [u for u in units if not accounts._in_maintenance(u)]
    if not units:
        flash(_("There is no device to read."), "warning")
        return _back("unknown")
    model = type(units[0])
    return _start(_("Reading the administrators of %(n)s device(s)", n=len(units)),
                  [(_("Reading %(device)s", device=u.name),
                    lambda i=u.id: accounts.read_admins(db.session.get(model, i))) for u in units], "unknown")


@bp.route("/admins/<int:admin_id>/decide", methods=["POST"])
@login_required
@require_permission(MANAGE)
def admins_decide(admin_id):
    row = db.session.get(Admin, admin_id)
    if row is None:
        abort(404)
    _unit_or_404(row.appliance_id)
    name, accept = row.name, request.form.get("answer") == "accept"
    try:
        accounts.decide(admin_id, accept, current_user.username)
    except accounts.Problem as exc:
        flash(str(exc), "danger")
    else:
        flash(_("%(name)s accepted.", name=name) if accept else
              _("%(name)s is marked as not ours. Remove it on the device.", name=name), "info")
    return _back("unknown")


def _review(ids) -> dict:
    flag = request.args.get("flag", "")
    text = (request.args.get("q") or "").strip()[:80]
    rows = accounts.review(ids)
    counts = {f: sum(f in r["flags"] for r in rows) for f in accounts.FLAGS}
    if flag in accounts.FLAGS:
        rows = [r for r in rows if flag in r["flags"]]
    if text:
        rows = [r for r in rows if text.lower() in " ".join(
            (r["device"], r["row"].name, r["data"].get("profile") or "")).lower()]
    return {"rows": rows, "flag": flag, "q": text, "flags": accounts.FLAGS, "counts": counts}


@bp.route("/review.csv")
@login_required
@require_permission(MANAGE)
def review_csv():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["device", "product", "administrator", "type", "profile", "signs in from",
                     "second factor", "used by SATOM", "findings"])
    factor = {True: "yes", False: "no", None: "not shown"}
    for r in _review([u.id for u in _units()])["rows"]:
        d = r["data"]
        writer.writerow([spreadsheet_safe(v) for v in (
            r["device"], r["product"], r["row"].name, d.get("type"), d.get("profile"),
            " ".join(d.get("hosts") or []) or "not shown", factor[d.get("second_factor")],
            "yes" if r["used_by_satom"] else "no", " ".join(r["flags"]))])
    return Response(out.getvalue(), mimetype="text/csv", headers={
        "Content-Disposition": "attachment; filename=device-administrators.csv"})


@bp.route("/settings", methods=["POST"])
@login_required
@require_permission(MANAGE)
def settings_save():
    try:
        accounts.save_settings(request.form.get("days"), request.form.get("hosts"))
    except accounts.Problem as exc:
        flash(str(exc), "danger")
    else:
        accounts._audit("settings", None, days=accounts.rotation_days(), hosts=" ".join(accounts.hosts()))
        flash(_("Device account settings saved."), "success")
    return redirect(url_for("settings.index") + "#tab-access")
