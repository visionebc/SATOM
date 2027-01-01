"""Who runs the application behind each service, and what they ask for.

* ``/service-owners/``    Administrator > Objects > Service owners (Global):
  assign, import a CSV, see which services nobody owns
  (``services.service_owners``).
* ``/service-requests/``  Operations > Requests from owners: exceptions, new
  services and certificate renewals, and the servers owners took out for a
  while (``services.service_requests``, ``services.backend_window``).
"""
from __future__ import annotations

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext as _
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..extensions import db
from ..models import AppId, AppIdPolicy, Appliance, Permission, User, visible_appliances
from ..models_emergency import MonitorWindow
from ..models_service_owners import ServiceOwner, ServiceRequest
from ..models_studio import DirectoryConnection, UserGroup
from ..services import backend_window as bw
from ..services import monitor_window as mw
from ..services import service_owners as so
from ..services import service_requests as sr
from ..services import studio_apps as SA
from ..services.audit import log_action

bp = Blueprint("service_owners", __name__, url_prefix="/service-owners")
requests_bp = Blueprint("service_requests", __name__, url_prefix="/service-requests")

SHOWN = 500
MAX_UPLOAD = 2 * 1024 * 1024


# -- owners ----------------------------------------------------------------- #
def _rows(devices) -> list:
    """The assignments of the devices shown here, and those of AppIDs."""
    by_id, here, out = {a.id: a for a in devices}, {}, []
    bound: dict = {}
    for b in AppIdPolicy.query:
        bound[b.app_id_id] = bound.get(b.app_id_id, 0) + 1
    for r in ServiceOwner.query.order_by(ServiceOwner.id.desc()):
        if r.appliance_id is not None:
            ap = by_id.get(r.appliance_id)
            if ap is None:
                continue
            if ap.id not in here:
                here[ap.id] = so.names_on(ap)
            out.append({"row": r, "what": r.service, "where": ap.name, "who": so.label(r),
                        "gone": r.service not in here[ap.id]})
        else:
            a = db.session.get(AppId, r.app_id_id)
            out.append({"row": r, "what": "AppID %s" % (a.app_id if a else "?"),
                        "where": _("%(n)s services", n=bound.get(r.app_id_id, 0)),
                        "who": so.label(r), "gone": a is None or not a.active})
    return out


@bp.route("/")
@login_required
@require_permission(Permission.USER_MANAGE)
def index():
    devices = so.devices()
    word = (request.args.get("q") or "").strip().lower()
    free = [(a, n) for a, n in so.without_owner(devices)
            if not word or word in n.lower() or word in a.name.lower()]
    return render_template(
        "service_owners/index.html", rows=_rows(devices), free=free[:SHOWN], free_total=len(free),
        q=word, services=[(a, sorted(so.names_on(a), key=str.lower)) for a in devices],
        app_ids=AppId.query.filter_by(active=True).order_by(AppId.app_id).all(),
        users=User.query.filter_by(is_active=True).order_by(User.username).all(),
        groups=UserGroup.query.order_by(UserGroup.name).all(),
        connections=DirectoryConnection.query.order_by(DirectoryConnection.name).all(),
        csv_columns=", ".join(so.CSV_COLUMNS))


def _picked(model, field):
    value = request.form.get(field) or ""
    return db.session.get(model, int(value)) if value.isdigit() else None


@bp.route("/assign", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def assign():
    aid, _sep, name = (request.form.get("service") or "").partition("|")
    appl = next((a for a in so.devices() if str(a.id) == aid), None)
    kind = request.form.get("owner_kind") or "user"
    try:
        row, created = so.assign(
            appliance=appl, service=name, app_id=_picked(AppId, "app_id"),
            user=_picked(User, "user") if kind == "user" else None,
            group=_picked(UserGroup, "group") if kind == "group" else None,
            connection=_picked(DirectoryConnection, "connection") if kind == "directory" else None,
            directory_group=request.form.get("directory_group") or "",
            email=request.form.get("email") or "", by=current_user.username)
    except so.OwnerError as exc:
        flash(str(exc), "danger")
        return redirect(url_for(".index"))
    _audit("assign", row)
    flash(_("%(who)s now owns it.", who=so.label(row)) if created else
          _("%(who)s already owned it. The e-mail address was updated.", who=so.label(row)), "success")
    return redirect(url_for(".index"))


def _audit(what, row) -> None:
    log_action("service_owner.%s" % what, target=row.service or "AppID #%s" % row.app_id_id,
               extra={"appliance_id": row.appliance_id, "service": row.service,
                      "app_id_id": row.app_id_id, "owner": so.label(row), "email": row.email})


@bp.route("/<int:rid>/end", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def end(rid):
    row = db.session.get(ServiceOwner, rid)
    if row is None or (row.appliance_id is not None
                       and row.appliance_id not in {a.id for a in so.devices()}):
        abort(404)
    who = so.label(row)
    _audit("end", row)
    so.remove(row)
    flash(_("%(who)s no longer sees it.", who=who), "success")
    return redirect(url_for(".index"))


@bp.route("/import", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def import_csv():
    file = request.files.get("file")
    raw = file.read(MAX_UPLOAD + 1) if file is not None else b""
    if not raw or len(raw) > MAX_UPLOAD:
        flash(_("Choose a CSV file of at most 2 MB."), "warning")
        return redirect(url_for(".index"))
    try:
        res = so.import_csv(raw.decode("utf-8-sig", "replace"), appliances=so.devices(),
                            by=current_user.username)
    except so.OwnerError as exc:
        flash(str(exc), "danger")
        return redirect(url_for(".index"))
    log_action("service_owner.import", target=file.filename or "",
               extra={"created": res["created"], "same": res["same"], "errors": len(res["errors"])})
    flash(_("%(new)s assigned, %(same)s were there already, %(bad)s lines were not read.",
            new=res["created"], same=res["same"], bad=len(res["errors"])),
          "warning" if res["errors"] else "success")
    for text in res["errors"][:20]:
        flash(text, "danger")
    return redirect(url_for(".index"))


# -- requests ---------------------------------------------------------------- #
def _device_ids() -> list:
    return [a.id for a in visible_appliances().with_entities(Appliance.id)]


def _request_or_404(rid) -> ServiceRequest:
    return sr.visible(_device_ids()).filter(ServiceRequest.id == rid).first_or_404()


@requests_bp.route("/")
@login_required
@require_permission(Permission.CONFIG_WRITE)
def index():
    ids = _device_ids()
    q = sr.visible(ids).order_by(ServiceRequest.id.desc())
    names = dict(db.session.query(Appliance.id, Appliance.name).filter(Appliance.id.in_(ids or [-1])))
    return render_template(
        "service_owners/requests.html", names=names, kinds=sr.KIND_WORDS, states=sr.STATE_WORDS,
        open=[(r, sr.proposal(r) if r.kind == "exception" else {})
              for r in q.filter(ServiceRequest.state == "open")],
        done=q.filter(ServiceRequest.state != "open").limit(50).all(),
        out=[(w, bw.label(w), mw.minutes_left(w)) for w in bw.open_ones(ids)],
        spo_app=SA.get(sr.SPO_APP), spo_inputs=sr.spo_inputs)


@requests_bp.route("/<int:rid>/answer", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def answer(rid):
    row = _request_or_404(rid)
    text = request.form.get("answer") or ""
    try:
        if request.form.get("decision") == "approve":
            sr.approve(row, by=current_user.username, answer=text,
                       exc_type=request.form.get("exc_type") or "")
        else:
            sr.reject(row, by=current_user.username, answer=text)
    except sr.RequestError as exc:
        flash(str(exc), "danger")
        return redirect(url_for(".index"))
    if row.state == "rejected":
        flash(_("Rejected. The person sees your reason."), "success")
    elif row.exception_id:
        flash(_("Approved. The draft of the exception is saved: put it on the device from the "
                "exceptions of the profile."), "success")
    elif row.kind == "new_service":
        flash(_("Approved. Nothing was created yet: open the app that creates it from the list below."),
              "success")
    else:
        flash(_("Approved. The person sees it."), "success")
    return redirect(url_for(".index"))


@requests_bp.route("/servers/<int:wid>/end", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def server_end(wid):
    win = MonitorWindow.query.filter(MonitorWindow.id == wid, MonitorWindow.kind == "backend",
                                     MonitorWindow.appliance_id.in_(_device_ids() or [-1])
                                     ).first_or_404()
    ok, text = mw.end(win, by=current_user.username)
    flash(text, "success" if ok else "danger")
    return redirect(url_for(".index"))

