"""Scheduled configuration backup of a device, kept on the backup server.

A checkbox on every device, whatever its product or ADOM: once a day, every N
days or every N hours SATOM takes the device's configuration and leaves it on
the backup server (Settings > Backup Server), in the device's own folder.

* The settings and the last result live on the appliance row that owns the
  device (:func:`owner`): a device registered once per ADOM has ONE backup,
  and every one of its rows shows and edits the same checkbox.
* One automation (:data:`ACTION`) looks every few minutes at what is due and
  starts one job per device, so a slow unit never holds the scheduler.
* The file is the one the device can restore. When the product will not hand
  it over, SATOM stores the readable text instead and the note says so.
"""
from __future__ import annotations

import json
import logging
import posixpath
import re
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from . import backup, backup_server, device_maint
from . import settings_store as store

_log = logging.getLogger(__name__)

ACTION = "device_server_backup"
ACTION_NAME = "Device backups to the backup server"
JOB_TYPE = "device_server_backup"
#: First copies started per run (every 10 minutes).
FIRST_AT_ONCE = 3
RETRY = timedelta(hours=1)
MAX_HOURS = 24 * 90
MAX_KEEP = 365
_EXT = re.compile(r"\.[A-Za-z0-9]{1,5}$")


def owner(appliance):
    """The row that keeps this device's backup settings."""
    from ..models import chassis_device_row
    return chassis_device_row(appliance) or appliance


def folder(row) -> str:
    """The device's folder on the backup server."""
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", row.name or "").strip("._") or "device-%s" % row.id
    root = store.backup_server().get("config_path") or "/configs"
    return posixpath.join(root, name)


# --------------------------------------------------------------------------- #
#  when                                                                        #
# --------------------------------------------------------------------------- #
def next_due(row, now: datetime, tz: str = "UTC") -> datetime | None:
    """When the next backup is due (naive UTC); None = the checkbox is off."""
    if not row.server_backup_enabled:
        return None
    ok_at, tried_at = row.server_backup_ok_at, row.server_backup_tried_at
    if tried_at and (ok_at is None or tried_at > ok_at):
        return tried_at + RETRY                 # it failed, or its job died
    if ok_at is None:
        return now
    hours = max(1, row.server_backup_hours or 24)
    if hours % 24:
        return ok_at + timedelta(hours=hours)
    zone, utc = ZoneInfo(tz or "UTC"), ZoneInfo("UTC")
    day = ok_at.replace(tzinfo=utc).astimezone(zone).date() + timedelta(days=hours // 24)
    at = datetime.combine(day, _clock(row.server_backup_time), tzinfo=zone)
    return at.astimezone(utc).replace(tzinfo=None)


def spread_time(row) -> str:
    """Between 01:00 and 04:55, a different time for each device: they must not
    all start together."""
    return "%02d:%02d" % divmod(60 + ((row.id or 0) * 85) % 240, 60)


def _clock(value: str | None) -> time:
    try:
        return time.fromisoformat(value or "02:00")
    except ValueError:
        return time(2, 0)


def describe(row) -> str:
    if not row.server_backup_enabled:
        return "Off"
    hours = row.server_backup_hours or 24
    if hours % 24:
        return "Every %d hour%s" % (hours, "" if hours == 1 else "s")
    days = hours // 24
    return "%s at %s" % ("Daily" if days == 1 else "Every %d days" % days,
                         row.server_backup_time or "02:00")


# --------------------------------------------------------------------------- #
#  the form                                                                    #
# --------------------------------------------------------------------------- #
def apply_form(appliance, form) -> str:
    """Put the posted checkbox on the owning row. Returns an error for the
    operator, "" = applied (the caller commits). A form without the block
    (``server_backup_present``) changes nothing."""
    from .product_scope import partial_chassis
    if form.get("server_backup_present") != "1" or partial_chassis(appliance):
        return ""                 # a profile that reaches one ADOM never sets the whole box
    row = owner(appliance)
    enabled = form.get("server_backup_enabled") == "on"
    try:
        every = int(form.get("server_backup_every") or 1)
        keep = int(form.get("server_backup_keep") or 14)
        hours = every * (1 if form.get("server_backup_unit") == "hours" else 24)
        at = time.fromisoformat((form.get("server_backup_time") or "").strip() or spread_time(row)).strftime("%H:%M")
    except ValueError:
        return "Scheduled backup: the interval, the time and the copies to keep must be valid numbers."
    if not 1 <= hours <= MAX_HOURS:
        return "Scheduled backup: choose an interval between 1 hour and 90 days."
    if not 1 <= keep <= MAX_KEEP:
        return "Scheduled backup: keep between 1 and %d copies." % MAX_KEEP
    if enabled and not store.backup_server().get("configured"):
        return "Scheduled backup: configure the backup server first (Settings > Backup Server)."
    row.server_backup_enabled = enabled
    row.server_backup_hours, row.server_backup_time, row.server_backup_keep = hours, at, keep
    return ""


# --------------------------------------------------------------------------- #
#  one backup                                                                  #
# --------------------------------------------------------------------------- #
def _file(target) -> tuple[bytes, str, str]:
    """``(bytes, extension, note)``: the device's own file, else its text."""
    methods = [m for m, _label in backup.methods_for(target.kind)]
    why = ""
    if target.kind != "fortianalyzer":
        try:
            data, name, note = device_maint.native_backup(target)
            ext = _EXT.search(name)
            return data, ext.group(0) if ext else ".conf", note
        except Exception as exc:  # noqa: BLE001 -- the text is still worth keeping
            why = str(exc) or type(exc).__name__
            if "ssh" not in methods:
                raise
    else:
        why = "its full backup needs the device backup password (Settings > Backup Server)"
    try:
        data = backup.ssh_config_backup(target)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("no device file (%s) and no text over SSH (%s)" % (why, exc)) from exc
    return data, ".txt", "Readable text only, not a file the device can restore: %s." % why.rstrip(".")


def backup_now(appliance) -> dict:
    """Take one backup and leave it on the server. ``{file, size, note,
    pruned}``; raises when nothing was stored."""
    from . import ha
    row = owner(appliance)
    target = ha.connection_row(row)
    where = folder(row)
    base = "satom_%s_%s" % (posixpath.basename(where), device_maint.stamp())
    if target.kind == "fortianalyzer" and device_maint.device_password():
        remote = posixpath.join(where, base + ".dat")
        backup_server.make_dir(where)
        try:
            device_maint.faz_backup_to_server(target, remote)
            size = backup_server.size_of(remote)
            if not size:
                raise RuntimeError("the unit answered Ok but the file is not on the backup server")
        except Exception:
            backup_server.remove_file(remote)   # half a file must not look like a backup
            raise
        note = "The unit's full backup (all settings), encrypted with the device backup password."
    else:
        data, ext, note = _file(target)
        remote = posixpath.join(where, base + ext)
        size = backup_server.put_bytes(remote, data)
    pruned = prune(where, row.server_backup_keep or 14)
    return {"file": remote, "size": size, "note": note, "pruned": pruned}


def prune(where: str, keep: int) -> list[str]:
    """Delete SATOM's own oldest copies in ``where``, keeping ``keep``. Files
    the device pushed there by itself are never touched."""
    mine = re.compile(r"satom_.+_\d{8}T\d{6}Z\.[A-Za-z0-9]{1,5}\Z")
    names = sorted((n for n in backup_server.names_in(where) if mine.match(n)),
                   key=lambda n: re.findall(r"\d{8}T\d{6}Z", n)[-1])
    drop = names[:-keep] if len(names) > keep else []
    for name in drop:
        backup_server.remove_file(posixpath.join(where, name))
    return drop


def run(appliance_id: int) -> dict:
    """One backup with its result written on the row; a failure is recorded,
    told to the administrators once, and raised."""
    from ..models import Appliance, db
    row = owner(db.session.get(Appliance, appliance_id))
    had_failed = bool(row.server_backup_error)
    row.server_backup_tried_at = datetime.utcnow()
    db.session.commit()
    try:
        out = backup_now(row)
    except Exception as exc:
        db.session.rollback()
        row = db.session.get(Appliance, row.id)
        row.server_backup_error = (str(exc) or type(exc).__name__)[:500]
        name, detail = row.name, row.server_backup_error
        db.session.commit()
        if not had_failed:
            _tell_admins(name, detail)
        raise
    row.server_backup_ok_at = datetime.utcnow()
    row.server_backup_error = None
    row.server_backup_file = out["file"][:500]
    row.server_backup_size = out["size"]
    row.server_backup_note = out["note"][:500]
    db.session.commit()
    return out


def _tell_admins(name: str, detail: str) -> None:
    from . import alerts, notifications
    try:
        notifications.push_many(alerts._admin_ids(), "Scheduled backup of %s failed" % name,
                                kind="warning", body="%s. SATOM tries again in an hour." % detail,
                                link="/appliances/", refresh=True)
    except Exception:  # noqa: BLE001 -- the failure is already on the row
        _log.warning("could not notify a failed device backup", exc_info=True)


def start(app, appliance, by: str = "") -> str:
    """Run one backup as a job. Returns the job id."""
    from ..models import db
    from . import jobs
    row = owner(appliance)
    row.server_backup_tried_at = datetime.utcnow()     # claimed: not due again meanwhile
    db.session.commit()
    row_id, name = row.id, row.name
    job = jobs.create_job(JOB_TYPE, "Backup of %s to the backup server" % name, by=by,
                          meta={"appliance_id": row_id, "product": row.kind},
                          cancelable=False, background=not by)

    def work(flask_app, job_id):
        with flask_app.app_context():
            jobs.set_progress(job_id, 10, "Reading the configuration of %s" % name)
            out = run(row_id)
            jobs.finish_success(job_id, message="%s (%s bytes)" % (
                posixpath.basename(out["file"]), "{:,}".format(out["size"])), result=out)

    jobs.run_async(app, job["id"], work)
    return job["id"]


# --------------------------------------------------------------------------- #
#  the automation                                                              #
# --------------------------------------------------------------------------- #
def enabled_rows() -> list:
    from ..models import Appliance
    return Appliance.query.filter_by(server_backup_enabled=True).order_by(Appliance.name).all()


def run_due(*, dry_run: bool = False) -> dict:
    """Start a job for every device whose backup is due. Primary only."""
    from flask import current_app
    from . import knowledge_fetch
    if knowledge_fetch.node_role() == "standby":
        return {"skipped": "standby node: the primary takes the backups", "devices": 0,
                "started": [], "failing": []}
    now, tz = datetime.utcnow(), store.tz_name()
    rows = enabled_rows()
    due = [r for r in rows if next_due(r, now, tz) <= now]
    # First copies are due at once: many devices switched on together take turns.
    first = [r for r in due if r.server_backup_ok_at is None and r.server_backup_tried_at is None]
    due = [r for r in due if r not in first[FIRST_AT_ONCE:]]
    if not dry_run:
        for row in due:
            start(current_app._get_current_object(), row)
    return {"skipped": "", "devices": len(rows), "started": [r.name for r in due],
            "failing": ["%s: %s" % (r.name, r.server_backup_error) for r in rows
                        if r.server_backup_error]}


def ensure_scheduled(by: str = "system:device-backup") -> bool:
    """Create the automation when it does not exist yet. Rows are data: an
    administrator's edits stay."""
    from ..models import ScheduledAction, db
    from . import scheduled_actions as sa
    from .scheduler import compute_next_run
    try:
        if ScheduledAction.query.filter_by(action=ACTION).first() is not None:
            return False
        sched = {"every": 10, "unit": "minutes"}
        row = ScheduledAction(
            name=ACTION_NAME, scope="admin", product="global", action=ACTION,
            targets="[]", params="{}", schedule_kind="interval", schedule=json.dumps(sched),
            enabled=True, catch_up=False, created_by=by)
        row.next_run = compute_next_run("interval", sched, tz=sa._configured_tz())
        db.session.add(row)
        db.session.commit()
        return True
    except Exception:  # noqa: BLE001
        _log.warning("device_backup_sched.ensure_scheduled failed", exc_info=True)
        db.session.rollback()
        return False


def alert_findings() -> list[dict]:
    """Devices whose scheduled backup is failing (services.alerts)."""
    return [{"key": "backup.device.%s" % r.id, "severity": "warning", "product": r.kind,
             "title": "Scheduled backup of %s failed" % r.name,
             "detail": "%s: %s. Last good copy: %s." % (
                 r.name, (r.server_backup_error or "").rstrip("."),
                 r.server_backup_ok_at.strftime("%Y-%m-%d %H:%M UTC")
                 if r.server_backup_ok_at else "none")}
            for r in enabled_rows() if r.server_backup_error]
