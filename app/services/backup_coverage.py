"""Which devices have a copy they could be restored from, and which do not.

``device_backup_sched`` takes the copies; this module answers for all devices at
once: on by default for a new device, one button for the ones that have it off,
and the list of devices without a restorable copy or with one that is too old,
with the reason in words."""
from __future__ import annotations

from datetime import datetime, timedelta

from flask_babel import gettext as _

from ..extensions import db
from . import device_backup_sched as sched, settings_store as store

K_DEFAULT = "backup.device_default_on"
K_MAX_AGE = "backup.device_max_age_days"


def default_on() -> bool:
    return store.get_str(K_DEFAULT) != "0"


def max_age_days() -> int:
    try:
        return max(1, min(365, int(store.get_str(K_MAX_AGE) or 7)))
    except ValueError:
        return 7


def _switch_on(row) -> None:
    row.server_backup_enabled = True
    row.server_backup_hours = row.server_backup_hours or 24
    row.server_backup_time = row.server_backup_time or sched.spread_time(row)
    row.server_backup_keep = row.server_backup_keep or 14


def for_new_device(appliance) -> bool:
    """Called where every new device passes (``monitoring_provision``). A person
    who left the box empty in the form keeps it empty."""
    row = sched.owner(appliance)
    created = getattr(row, "created_at", None)
    if (row.server_backup_enabled or row.server_backup_hours is not None or not default_on()
            or getattr(row, "is_cluster_member", False)
            or created is None or datetime.utcnow() - created > timedelta(hours=1)
            or not store.backup_server().get("configured")):
        return False
    _switch_on(row)
    db.session.commit()
    return True


def declined(appliance) -> None:
    """The person added the device with the box empty."""
    if sched.owner(appliance).id == appliance.id and appliance.server_backup_hours is None:
        appliance.server_backup_hours = 24
        db.session.commit()


def owners(appliances) -> list:
    """One row per device: ADOM rows of one box count once, and the members of
    a cluster are covered by the copy of the cluster."""
    out = {}
    for a in appliances:
        row = sched.owner(a)
        if getattr(row, "is_cluster_member", False) and row.parent_id:
            continue
        if not (row.host or "").endswith(".invalid"):
            out[row.id] = row
    return sorted(out.values(), key=lambda r: (r.name or "").lower())


def enable_all(appliances) -> list:
    """Switch the scheduled copy on for every device that has it off. Returns
    their names; the caller audits."""
    if not store.backup_server().get("configured"):
        raise ValueError(_("Set the backup server first (Settings › Backup Server)."))
    done = []
    for row in owners(appliances):
        if not row.server_backup_enabled:
            _switch_on(row)
            done.append(row.name)
    db.session.commit()
    return done


def why_not_restorable(row) -> str:
    """The last copy exists but the device could not be restored from it. ""
    when it could."""
    note, name = row.server_backup_note or "", row.server_backup_file or ""
    password = store.backup_server().get("has_device_password")
    if "secrets are masked" in note:
        return _("The secrets in the copy are hidden, so FortiOS would lose them. Give the API administrator "
                 "that SATOM uses on this FortiGate the profile super_admin, then take a new copy.")
    if name.endswith(".txt"):
        if row.kind in ("fortigate", "fortianalyzer"):
            return (_("Only readable text was stored: the \"Device backup password\" was missing. It is set now: "
                      "take a new copy.") if password else
                    _("Only readable text was stored. This product needs the \"Device backup password\" in "
                      "Settings › Backup Server."))
        return _("Only readable text was stored: the device did not hand over its own backup file. %(why)s",
                 why=note.partition(": ")[2][:200])
    return ""


def status(row, now=None) -> dict:
    """``{state, reason, at}``; state = ok | old | none | unusable | failed."""
    now, at, limit = now or datetime.utcnow(), row.server_backup_ok_at, max_age_days()
    error = (row.server_backup_error or "").strip()

    def out(state, reason=""):
        return {"state": state, "reason": reason, "at": at}
    if not store.backup_server().get("configured") and at is None:
        return out("none", _("No backup server is set (Settings › Backup Server)."))
    if at is None:
        if error:
            return out("failed", _("The last try failed: %(why)s", why=error[:300]))
        return out("none", _("The scheduled backup is off.") if not row.server_backup_enabled
                   else _("The first copy has not been taken yet."))
    unusable = why_not_restorable(row)
    if unusable:
        return out("unusable", unusable)
    if now - at > timedelta(days=limit):
        return out("old", _("The last copy is %(days)s days old. %(why)s", days=(now - at).days,
                            why=(_("The last try failed: %(why)s", why=error[:300]) if error else
                                 _("The scheduled backup is off.") if not row.server_backup_enabled
                                 else "")).strip())
    return out("ok", _("The last try failed: %(why)s", why=error[:300]) if error else "")


def rows(appliances) -> list[dict]:
    """The page's list, the devices with a problem first."""
    out = [dict(status(r), row=r) for r in owners(appliances)]
    return sorted(out, key=lambda d: d["state"] == "ok")


def conditions() -> dict:
    """For ``told_once``: one per device without a usable copy. A device whose
    first copy is only hours away is not a problem yet."""
    from ..models import Appliance
    fresh = datetime.utcnow() - timedelta(days=1)
    out = {}
    for d in rows(Appliance.query.filter_by(maintenance=False).all()):
        row = d["row"]
        if d["state"] == "ok" or (d["at"] is None and row.created_at and row.created_at > fresh):
            continue
        out[str(row.id)] = (
            "No usable backup of %s" % row.name,
            "%s %s" % (d["reason"], "Until this is solved, a broken %s has to be set up again by hand." % row.name),
            "/backup-safety/", row.kind)
    return out
