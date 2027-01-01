"""Operations › Shift handover (services/shift_handover.py): the summary SATOM
writes, the notes of the person who leaves, and who confirmed having read it.

``operations.view`` opens it. Handing over and confirming need
``operations.apply``: both are for people who work on the devices, and a
handover moves the starting point of everybody else's next summary.
"""
from __future__ import annotations

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext as _
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..models import Permission
from ..models_daily import ShiftHandover
from ..services import shift_handover as svc

bp = Blueprint("shift_handover", __name__, url_prefix="/handover")

DO = "operations.apply"


def _hours(raw) -> int:
    return int(raw) if (raw or "").isdigit() and int(raw) in svc.HOURS else 0


@bp.route("/")
@login_required
@require_permission("operations.view")
def index(notes="", status=200):
    user = current_user._get_current_object()
    hours = _hours(request.values.get("hours"))
    last = svc.latest(user)
    since, until = svc.period(user, hours)
    lines = svc.build(user, since, until)
    title = svc.title_of(since, until)
    return render_template("shift_handover/index.html", hours=hours, hours_choices=svc.HOURS, last=last,
                           history=svc.visible(user), lines=lines, titles=svc.titles(), title=title,
                           since=since, until=until, as_text=svc.as_text(lines, title), notes=notes,
                           notes_max=svc.NOTES_MAX, can=user.can(DO)), status


@bp.route("/", methods=["POST"])
@login_required
@require_permission(DO)
def give():
    notes, seen = request.form.get("notes") or "", request.form.get("seen") or ""
    try:
        h = svc.give(current_user._get_current_object(), _hours(request.form.get("hours")), notes,
                     int(seen) if seen.isdigit() else 0)
    except svc.HandoverError as exc:
        flash(str(exc), "danger")
        return index(notes=notes, status=409)
    flash(_("Handed over. The next person opens this page and confirms having read it."), "success")
    return redirect(url_for(".detail", hid=h.id))


def _or_404(hid) -> ShiftHandover:
    user = current_user._get_current_object()
    h = ShiftHandover.query.get_or_404(hid)
    if not svc.shares(h, user):
        abort(404)
    return h


@bp.route("/<int:hid>")
@login_required
@require_permission("operations.view")
def detail(hid):
    user = current_user._get_current_object()
    h = _or_404(hid)
    seen = svc.read(h, user)
    title = svc.title_of(h.since, h.until)
    return render_template("shift_handover/detail.html", h=h, titles=svc.titles(), title=title,
                           as_text=svc.as_text(seen["lines"], title, notes=h.notes, hidden=seen["hidden"],
                                               notes_ok=seen["notes_ok"]),
                           hidden_text=svc.hidden_text(seen["hidden"]) if seen["hidden"] else "",
                           notes_hidden=svc.notes_hidden_text(),
                           can=user.can(DO) and h.taken_at is None and h.given_by_id != user.id, **seen)


@bp.route("/<int:hid>/take", methods=["POST"])
@login_required
@require_permission(DO)
def take(hid):
    h = _or_404(hid)
    try:
        svc.take(h, current_user._get_current_object())
        flash(_("Confirmed: you have read it and the shift is yours."), "success")
    except svc.HandoverError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".detail", hid=hid))


@bp.route("/settings", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def settings_save():
    from ..services.audit import log_action
    try:
        svc.save_mail(request.form.get("times"), request.form.getlist("users"))
        log_action("shift_handover.settings", target="e-mail",
                   extra={"times": svc.mail_times(), "users": svc.mail_users()})
        flash(_("Shift handover settings saved."), "success")
    except svc.HandoverError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("settings.index") + "#tab-email")
