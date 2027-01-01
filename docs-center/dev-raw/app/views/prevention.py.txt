"""Operations › Expiring soon and the pages next to it: coming expiries, days
without changes, usable backups and restore drills, exceptions to review, clock
and logs of each device, and the checks before and after a change.

Every page reads SATOM's database only. The buttons that go to a device or to
the backup server are named after it, and the long ones are jobs.
"""
from __future__ import annotations

from datetime import date, datetime

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_babel import gettext as _
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..branding import PRODUCTS
from ..extensions import db
from ..models import Appliance, Permission, WppException, visible_appliance_or_404, visible_appliances
from ..models_prevent import ChangeCheck, ChangeFreeze, DeviceWatch, FreezeOverride, RestoreDrill
from ..services import (backup_coverage, change_check, change_freeze, device_watch, exception_lifecycle,
                        exception_review, expiries, restore_drill, settings_store as store)
from ..services.audit import log_action
from ..services.device_jobs import _safe_back

bp = Blueprint("prevention", __name__)


def _devices() -> list:
    return visible_appliances().order_by(Appliance.name).all()


def _number(name: str, low: int, high: int) -> int:
    raw = (request.form.get(name) or "").strip()
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise ValueError(_("Give a number from %(low)s to %(high)s.", low=low, high=high))
    return int(raw)


def _save(values: dict, target: str) -> None:
    """Settings of these pages, with the old value in the audit log."""
    changed = {k: (store.get_str(k), str(v)) for k, v in values.items() if store.get_str(k) != str(v)}
    for k, v in values.items():
        store.set_str(k, v)
    if changed:
        log_action("settings.update", target=target,
                   extra={k: {"before": a, "after": b} for k, (a, b) in changed.items()})
    flash(_("Saved."), "success")


def _job_started() -> None:
    flash(_("Started. It runs in the background: follow it in Jobs, and reload this page when it has finished."),
          "success")


def _is_admin() -> bool:
    return current_user.can(Permission.USER_MANAGE)


# -- expiring soon ----------------------------------------------------------- #
DAYS = (30, 60, 90, 365)


@bp.route("/expiries/", endpoint="expiries")
@login_required
@require_permission("operations.view")
def expiries_page():
    a = request.args
    days = int(a["days"]) if (a.get("days") or "").isdigit() and int(a["days"]) in DAYS else 60
    kind = a.get("kind") if a.get("kind") in expiries.KINDS else ""
    rows = _devices()
    items = (expiries.items([r.id for r in rows], days)
             + [i for i in expiries.freezes() + (expiries.satom() if _is_admin() else []) if i["days"] <= days])
    if kind:
        items = [i for i in items if i["kind"] == kind]
    return render_template("prevention/expiries.html", items=sorted(items, key=lambda i: (i["due"], i["label"])),
                           unknown=expiries.unknown(rows), days=days, all_days=DAYS, kind=kind,
                           kinds={"licence": _("Licence or support contract"), "certificate": _("Certificate"),
                                  "satom": _("SATOM itself"), "firmware": _("Firmware"),
                                  "exception": _("WAF exception"), "freeze": _("Days without changes")},
                           source=expiries.FORTIOS_SOURCE, can_read=current_user.can("operations.apply"))


@bp.route("/expiries/read", methods=["POST"])
@login_required
@require_permission("operations.apply")
def expiries_read():
    rows = _devices()
    n = expiries.refresh_licences(rows, force=True)
    log_action("expiries.read", target="%d devices" % n)
    flash(_("%(n)s devices were asked for their licences. A device that did not answer is in the list below.", n=n),
          "success")
    return redirect(url_for(".expiries"))


# -- days without changes ---------------------------------------------------- #
def _freeze_or_404(fid):
    return db.session.get(ChangeFreeze, fid) or abort(404)


@bp.route("/change-freeze/")
@login_required
@require_permission("operations.view")
def freeze():
    now = datetime.utcnow()
    rows = _devices()
    F = ChangeFreeze
    past = (F.query.filter(db.or_(F.cancelled_at.isnot(None), F.ends_at <= now))
            .order_by(F.starts_at.desc()).limit(30).all())
    open_ = change_freeze.active(now)
    exempt = {f.id: change_freeze.override_of(f, current_user.id, now) for f in open_}
    used = (FreezeOverride.query.order_by(FreezeOverride.id.desc()).limit(30).all()
            if current_user.can("operations.freeze") else [])
    mine = {r.id for r in rows}
    return render_template(
        "prevention/freeze.html", active=open_, exempt=exempt, used=used, past=past,
        upcoming=F.query.filter(F.cancelled_at.is_(None), F.starts_at > now).order_by(F.starts_at).all(),
        scope=lambda f: change_freeze.scope_text(f.scope, mine), minutes=change_freeze.OVERRIDE_MINUTES,
        devices=rows, zones=sorted({(r.zone or "").strip() for r in rows} - {""}),
        kinds=[(k, PRODUCTS[k]["name"]) for k in sorted({r.kind or "fortiweb" for r in rows}) if PRODUCTS.get(k)],
        can_set=current_user.can("operations.freeze"), can_override=current_user.can("operations.freeze_override"))


@bp.route("/change-freeze/", methods=["POST"])
@login_required
@require_permission("operations.freeze")
def freeze_create():
    f = request.form
    seen = _devices()
    ids = {str(r.id) for r in seen}
    scope = ({"all": True} if f.get("scope") == "all" else
             {"kinds": [k for k in f.getlist("kinds") if PRODUCTS.get(k)],
              "zones": [z for z in f.getlist("zones") if z in {(r.zone or "").strip() for r in seen}],
              "devices": [int(i) for i in f.getlist("devices") if i in ids]})
    try:
        change_freeze.create(starts_at=store.parse_local(f.get("starts_at")),
                             ends_at=store.parse_local(f.get("ends_at")),
                             reason=f.get("reason") or "", scope=scope, by=current_user.username)
        flash(_("Saved. In this period SATOM writes nothing to these devices."), "success")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".freeze"))


@bp.route("/change-freeze/<int:fid>/cancel", methods=["POST"])
@login_required
@require_permission("operations.freeze")
def freeze_cancel(fid):
    change_freeze.cancel(_freeze_or_404(fid), current_user.username)
    flash(_("Ended. Changes are allowed again."), "success")
    return redirect(url_for(".freeze"))


@bp.route("/change-freeze/<int:fid>/override", methods=["POST"])
@login_required
@require_permission("operations.freeze_override")
def freeze_override(fid):
    minutes = request.form.get("minutes") or ""
    try:
        row = change_freeze.override(_freeze_or_404(fid), current_user, request.form.get("reason") or "",
                                     int(minutes) if minutes.isdigit() else 0)
        flash(_("You may change devices until %(time)s. The administrators were told.",
                time=change_freeze.until(row)), "warning")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".freeze"))


# -- backups and restore drills ---------------------------------------------- #
@bp.route("/backup-safety/")
@login_required
@require_permission("backups.view")
def backup_safety():
    rows = backup_coverage.rows(_devices())
    ids = [d["row"].id for d in rows]
    shown = {r.id for r in _devices()} | set(ids)
    history = [h for h in RestoreDrill.query.order_by(RestoreDrill.id.desc()).limit(300)
               if h.appliance_id in shown and (h.target_id is None or h.target_id in shown)][:60]
    timer = restore_drill.schedule()
    return render_template(
        "prevention/backup_safety.html", rows=rows, drills=restore_drill.last_by_device([d["row"] for d in rows]),
        history=history, server=store.backup_server(), limit=backup_coverage.max_age_days(),
        drill_limit=restore_drill.max_age_days(), default_on=backup_coverage.default_on(),
        off=sum(1 for d in rows if not d["row"].server_backup_enabled), timer=timer,
        timer_spec=timer.schedule_dict if timer else {}, admin=_is_admin(),
        can_run=current_user.can("backups.create"),
        can_restore=_is_admin() and current_user.can("backups.restore"),
        targets=[d["row"] for d in rows if d["row"].drill_target],
        markable=[d["row"] for d in rows if d["row"].kind in restore_drill.LEVEL2_KINDS
                  and not d["row"].drill_target and not d["row"].is_cluster and not d["row"].is_cluster_member])


@bp.route("/backup-safety/enable-all", methods=["POST"])
@login_required
@require_permission("appliances.edit")
def backup_enable_all():
    try:
        names = backup_coverage.enable_all(_devices())
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for(".backup_safety"))
    if names:
        log_action("device_backup.enable_all", target="%d devices" % len(names), extra={"devices": names[:200]})
    flash(_("Switched on for %(n)s devices. The first copies are taken one after the other in the next hours.",
            n=len(names)) if names else _("It is already on for every device."), "success")
    return redirect(url_for(".backup_safety"))


@bp.route("/backup-safety/drill", methods=["POST"])
@login_required
@require_permission("backups.create")
def drill_start():
    raw = request.form.get("device") or ""
    rows = [visible_appliance_or_404(int(raw))] if raw.isdigit() else _devices()
    if not store.backup_server().get("configured"):
        flash(_("Set the backup server first (Settings › Backup Server)."), "danger")
    else:
        restore_drill.start(current_app._get_current_object(), backup_coverage.owners(rows), current_user.username)
        _job_started()
    return redirect(url_for(".backup_safety"))


@bp.route("/backup-safety/settings", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def backup_settings():
    f = request.form
    try:
        values = {backup_coverage.K_DEFAULT: "1" if f.get("default_on") else "0",
                  backup_coverage.K_MAX_AGE: _number("max_age", 1, 365),
                  restore_drill.K_MAX_AGE: _number("drill_max_age", 1, 730)}
        day = _number("drill_day", 1, 28)
        timer = restore_drill.save_schedule(bool(f.get("drill_on")), day, f.get("drill_time") or "")
        log_action("restore_drill.schedule", target="monthly", extra={
            "enabled": timer.enabled, "day": day, "time": f.get("drill_time")})
        _save(values, "backup safety")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".backup_safety"))


@bp.route("/backup-safety/target", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def drill_target():
    """Mark a lab device as "may be overwritten by the drill", or take it back."""
    raw = request.form.get("device") or ""
    row = visible_appliance_or_404(int(raw) if raw.isdigit() else 0)
    on = request.form.get("on") == "1"
    if on:
        count = restore_drill.published(row)
        if row.kind not in restore_drill.LEVEL2_KINDS or row.is_cluster or row.is_cluster_member:
            flash(_("%(name)s cannot be used: choose a single device of a product that takes a copy back.",
                    name=row.name), "danger")
            return redirect(url_for(".backup_safety"))
        if count != 0 and not request.form.get("confirmed"):
            flash(_("%(name)s publishes services, or SATOM has never read it. Tick the box that says that they "
                    "may be lost.", name=row.name), "danger")
            return redirect(url_for(".backup_safety"))
    if row.drill_target != on:
        row.drill_target = on
        db.session.commit()
        log_action("restore_drill.target", target=row.name, extra={"may_be_overwritten": on})
    flash(_("%(name)s may now be overwritten by a drill.", name=row.name) if on else
          _("%(name)s is protected again: no drill can write to it.", name=row.name), "warning" if on else "success")
    return redirect(url_for(".backup_safety"))


@bp.route("/backup-safety/restore", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
@require_permission("backups.restore")
def drill_restore():
    f = request.form
    pair = [visible_appliance_or_404(int(f[k]) if (f.get(k) or "").isdigit() else 0) for k in ("source", "target")]
    source, target = pair
    confirmed = bool(f.get("confirmed"))
    why = restore_drill.target_refusal(source, target, confirmed=confirmed)
    if not why and (f.get("name") or "").strip() != target.name:
        why = _("Type the name of the device that will be overwritten, exactly: %(name)s", name=target.name)
    if why:
        flash(why, "danger")
    else:
        restore_drill.start_restore(current_app._get_current_object(), source, target, current_user.username,
                                    confirmed=confirmed)
        _job_started()
    return redirect(url_for(".backup_safety"))


# -- exceptions to review ---------------------------------------------------- #
#: Exceptions whose attack log is read when the page opens (the ones due soon).
HITS_SHOWN = 30


def _exceptions():
    ids = [r.id for r in _devices()]
    return [e for e in WppException.query.filter(WppException.appliance_id.in_(ids or [-1]))
            .order_by(WppException.review_on, WppException.id) if exception_review.lets_through(e.exc_type)]


def _exception_or_404(xid):
    exc = db.session.get(WppException, xid) or abort(404)
    visible_appliance_or_404(exc.appliance_id or 0)
    return exc


@bp.route("/exception-review/")
@login_required
@require_permission("protection.view")
def exceptions():
    rows, today = _exceptions(), date.today()
    dated = [e for e in rows if e.review_on]
    due = [e for e in dated if (e.review_on - today).days <= 14]
    ack = request.args.get("ack") or ""
    ack = next((e for e in rows if str(e.id) == ack), None)
    return render_template(
        "prevention/exceptions.html", due=due, later=[e for e in dated if e not in due],
        undated=[e for e in rows if not e.review_on], today=today, names={r.id: r.name for r in _devices()},
        hits={e.id: exception_review.hits_text(exception_review.hits(e)) for e in due[:HITS_SHOWN]},
        days=exception_review.default_days(), next_date=exception_review.default_date() or today,
        ack=ack, reasons=exception_lifecycle.impact(ack)["reasons"] if ack else [],
        can=current_user.can(Permission.CONFIG_WRITE), admin=_is_admin())


@bp.route("/exception-review/<int:xid>/keep", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def exception_keep(xid):
    exc = _exception_or_404(xid)
    try:
        exception_review.set_date(exc, _date_field("on"), request.form.get("reason") or "", current_user.username)
        flash(_("Kept. The next review is on %(day)s.", day=exc.review_on), "success")
    except ValueError as exc_:
        flash(str(exc_), "danger")
    return redirect(url_for(".exceptions"))


def _date_field(name: str) -> date:
    try:
        return date.fromisoformat(request.form.get(name) or "")
    except ValueError:
        raise ValueError(_("Choose a date.")) from None


@bp.route("/exception-review/<int:xid>/remove", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def exception_remove(xid):
    exc = _exception_or_404(xid)
    name = exc.name or exc.exc_type
    res = exception_lifecycle.guarded_delete(exc, author=current_user.username,
                                             acknowledge=bool(request.form.get("acknowledge")))
    if res.get("ok"):
        log_action("wpp_exception.delete", target="wpp_exception:%s" % xid, extra={"from": "review", "name": name})
        flash(_("%(name)s was removed from SATOM's list. If it had already been sent to a device, remove it there "
                "too: open Exceptions.", name=name), "success")
        return redirect(url_for(".exceptions"))
    flash(_("Not removed: %(why)s", why=res.get("error")), "danger")
    return redirect(url_for(".exceptions", ack=xid if res.get("needs_acknowledge") else None))


@bp.route("/exception-review/dates", methods=["POST"])
@login_required
@require_permission(Permission.CONFIG_WRITE)
def exception_dates():
    chosen = set(request.form.getlist("ids"))
    try:
        n = exception_review.give_dates([e for e in _exceptions() if str(e.id) in chosen], _date_field("on"),
                                        current_user.username)
        flash(_("%(n)s exceptions have a review date now.", n=n), "success" if n else "warning")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".exceptions"))


@bp.route("/exception-review/settings", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def exception_settings():
    try:
        _save({exception_review.K_DAYS: _number("days", 0, exception_review.MAX_DAYS)}, "exception review")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".exceptions"))


# -- clock and logs ---------------------------------------------------------- #
@bp.route("/device-watch/")
@login_required
@require_permission("monitoring.view")
def watch():
    rows = _devices()
    seen = {w.appliance_id: w for w in DeviceWatch.query.filter(DeviceWatch.appliance_id.in_([r.id for r in rows]
                                                                                             or [-1]))}
    return render_template("prevention/watch.html", rows=rows, seen=seen, limit=device_watch.max_seconds(),
                           off=device_watch.clock_off, span=device_watch.span,
                           own=device_watch.own_clock_suspect(seen.values()),
                           admin=_is_admin(), can_run=current_user.can("operations.apply"))


@bp.route("/device-watch/check", methods=["POST"])
@login_required
@require_permission("operations.apply")
def watch_check():
    rows = [r for r in _devices() if not r.maintenance]
    device_watch.run(rows)
    log_action("device_watch.check", target="%d devices" % len(rows))
    flash(_("The clocks of %(n)s devices were read.", n=len(rows)), "success")
    return redirect(url_for(".watch"))


@bp.route("/device-watch/settings", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def watch_settings():
    try:
        _save({device_watch.K_CLOCK: _number("seconds", 5, 86400)}, "clock watch")
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for(".watch"))


# -- before and after a change ------------------------------------------------ #
@bp.route("/change-checks/")
@login_required
@require_permission("operations.view")
def checks():
    mine = {r.id for r in _devices()}
    only = request.args.get("state") == "worse"
    q = ChangeCheck.query.filter_by(state="worse") if only else ChangeCheck.query
    rows = [c for c in q.order_by(ChangeCheck.id.desc()).limit(300) if mine & set(c.appliance_ids or [])][:100]
    names = {r.id: r.name for r in _devices()}
    return render_template("prevention/checks.html", rows=rows, names=names, only=only,
                           on=change_check.enabled(), admin=_is_admin())


@bp.route("/change-checks/<int:cid>")
@login_required
@require_permission("operations.view")
def check(cid):
    rec = db.session.get(ChangeCheck, cid) or abort(404)
    names = {r.id: r.name for r in _devices() if r.id in (rec.appliance_ids or [])}
    if not names:
        abort(404)

    def mine(key):
        return int(key.partition(":")[0]) in names
    services = [{"name": k.partition(":")[2], "device": names[int(k.partition(":")[0])],
                 "before": (rec.before or {}).get(k), "after": (rec.after or {}).get(k)}
                for k in sorted({*(rec.before or {}), *(rec.after or {})}) if mine(k)]
    # A note names a device; the reader may not be allowed to see all of them.
    whole = set(names) == set(rec.appliance_ids or [])
    return render_template("prevention/check.html", rec=rec, names=names, services=services,
                           worse=[w for w in rec.worse or [] if w["appliance_id"] in names],
                           note=rec.note if whole else "")


@bp.route("/change-checks/settings", methods=["POST"])
@login_required
@require_permission(Permission.USER_MANAGE)
def check_settings():
    _save({change_check.K_ON: "1" if request.form.get("on") else "0"}, "change check")
    return redirect(_safe_back(request.form.get("back")) or url_for(".checks"))
