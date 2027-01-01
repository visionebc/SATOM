"""Restore drill: prove that the last stored copy of a device could bring it back.

Level 1 only reads: the copy comes from the backup server, is opened with the
password SATOM has now, and is compared with the device (name, firmware) and with
the last snapshot (is every service of the device in the copy?). Level 2 also
restores it, by hand only, to a lab device an administrator marked for that
(``Appliance.drill_target``).

What each product lets SATOM open was measured on the lab units (2026-12-29):
FortiWeb, FortiADC and FortiGate files can be read completely; a FortiAuthenticator
file opens but does not name its unit; the full backup of a FortiAnalyzer can only be
opened by a FortiAnalyzer. Those two end as "partial", never as "proven"."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import posixpath
import re
import tarfile
import zipfile
import zlib
from collections import defaultdict
from datetime import datetime, timedelta

from flask_babel import gettext as _

from ..extensions import db
from ..models_prevent import RestoreDrill
from . import backup_coverage, backup_server, device_backup_sched as sched, device_maint
from . import settings_store as store
from .audit import log_action

_log = logging.getLogger(__name__)

ACTION = "restore_drill"
JOB_TYPE = "restore_drill"
ACTION_NAME = "Restore drill (read and check the last backup of every device)"
K_MAX_AGE = "backup.drill_max_age_days"

#: The tables that carry services: ``{product: {snapshot table: config table}}``.
SERVICE_TABLES = {
    "fortiweb": {"server_policy": "server_policy_policy", "vserver": "server_policy_vserver",
                 "server_pool": "server_policy_server_pool", "vip": "system_vip"},
    "fortiadc": {t: t for t in ("load_balance_virtual_server", "load_balance_pool",
                                "load_balance_real_server")},
    "fortigate": {t: t for t in ("firewall_policy", "firewall_address", "firewall_vip")},
}
#: What makes a device "publish services" (level 2 asks twice then).
PUBLISHED = ("server_policy", "load_balance_virtual_server", "firewall_vip")
LEVEL2_KINDS = ("fortiweb", "fortiadc", "fortigate", "fortiauthenticator")


def max_age_days() -> int:
    try:
        return max(1, min(730, int(store.get_str(K_MAX_AGE) or 45)))
    except ValueError:
        return 45


# --------------------------------------------------------------------------- #
#  reading a file                                                              #
# --------------------------------------------------------------------------- #
def _open_fortigate(data: bytes, password: str) -> str:
    """The text of a FortiOS backup, encrypted (``#FGBK``) or not. Layout
    measured on FortiOS 8.0.3: salt, nonce, tag, AES-256-GCM of a gzip."""
    if not data.startswith(b"#FGBK"):
        return data.decode("utf-8", "replace")
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    body = data.partition(b"\n")[2]
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), body[:16], 4096, 32)
    try:
        return gzip.decompress(AESGCM(key).decrypt(body[16:28], body[44:] + body[28:44], None)
                               ).decode("utf-8", "replace")
    except InvalidTag as exc:
        raise ValueError(_("The copy does not open with the \"Device backup password\" that is set now. "
                           "It was probably changed after this copy was taken: take a new copy.")) from exc


def open_copy(kind: str, name: str, data: bytes, password: str = "") -> tuple[str, str]:
    """``(configuration text, version line)``. Raises ``ValueError`` in words when
    the file is damaged or cannot be opened. The text is "" for a product whose
    file opens but holds no readable configuration."""
    if kind == "fortigate":
        text = _open_fortigate(data, password)
        return text, text[:400].partition("\n")[0]
    if kind == "fortiauthenticator":
        try:
            # "FAC-CB", a gzip archive, then a line with a checksum gzip itself would choke on.
            unzip = zlib.decompressobj(31)
            archive = unzip.decompress(data.partition(b"\n")[2])
            if not unzip.eof:
                raise EOFError("the end is missing")
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                files = {posixpath.basename(m.name): tar.extractfile(m).read()
                         for m in tar.getmembers() if m.isfile()}
        except (OSError, EOFError, zlib.error, tarfile.TarError) as exc:
            raise ValueError(_("The file is damaged: %(why)s", why=exc)) from exc
        if not files.get("config_backup", b"").startswith(b"PGDMP"):
            raise ValueError(_("The file opens, but the database of the unit is not in it."))
        return "", files.get("VERSION", b"").decode("utf-8", "replace").strip()
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                bad = z.testzip()
        except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
            raise ValueError(_("The file is damaged: %(why)s", why=exc)) from exc
        if bad:
            raise ValueError(_("The file is damaged: %(why)s", why=bad))
    sections = backup_server._extract_texts(name, data)["sections"]
    text = "\n".join(s["text"] for s in sections if "config " in s["text"])
    if not text:
        raise ValueError(_("The file opens, but there is no configuration in it."))
    found = re.search(r"^#config-version=.*", text, re.M)
    return text, found.group(0) if found else ""


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (name or "").lower()).strip("_")


def names_in(text: str) -> dict:
    """``{config table: names}`` of a CLI configuration, at any depth."""
    out, stack = defaultdict(set), []
    for line in text.splitlines():
        word = line.strip()
        if word.startswith("config "):
            stack.append(_norm(word[7:]))
        elif word == "end" and stack:
            stack.pop()
        elif word.startswith("edit ") and stack:
            out[stack[-1]].add(word[5:].strip().strip('"'))
    return out


def hostname_in(text: str) -> str:
    found = re.search(r"^config system global$(.*?)^end$", text, re.M | re.S)
    name = re.search(r"^\s*set hostname (.+)$", found.group(1), re.M) if found else None
    return name.group(1).strip().strip('"') if name else ""


def _build(value: str) -> str:
    found = re.search(r"build\s*0*(\d+)", value or "", re.I)
    return found.group(1) if found else ""


def _keys(obj: dict) -> set:
    return {str(obj[k]) for k in ("name", "id", "mkey", "policyid", "_id") if obj.get(k) not in (None, "")}


def missing_services(kind: str, text: str, snapshots: list[dict]) -> tuple[int, list[str]]:
    """``(compared, missing)``: every service object that is in ALL the given
    snapshots has to be in the copy. Two snapshots around the copy: an object made
    after the copy, or deleted before it, is not a hole in the copy."""
    have, seen, missing = names_in(text), 0, []
    tables = SERVICE_TABLES.get(kind, {})
    per_snapshot = []
    for snap in snapshots:
        found = {}
        for endpoints in ((snap or {}).get("sections") or {}).values():
            for table, rows in (endpoints.items() if isinstance(endpoints, dict) else ()):
                if _norm(table) in tables:
                    for obj in rows if isinstance(rows, list) else ():
                        if isinstance(obj, dict) and _keys(obj):
                            found[(_norm(table), str(obj.get("name") or min(_keys(obj))))] = _keys(obj)
        per_snapshot.append(found)
    for key in sorted(set.intersection(*(set(f) for f in per_snapshot)) if per_snapshot else ()):
        seen += 1
        if not per_snapshot[0][key] & have.get(tables[key[0]], set()):
            missing.append("%s %s" % (key[0].replace("_", " "), key[1]))
    return seen, missing


# --------------------------------------------------------------------------- #
#  what SATOM knows about the device                                           #
# --------------------------------------------------------------------------- #
def _known_hostname(row, snapshots) -> str:
    """What the device calls itself, from SATOM's copy or its last snapshot."""
    from ..models_cache import DeviceObject
    from .device_identity import chassis_from_snapshot
    obj = DeviceObject.query.filter_by(appliance_id=row.id, logical_name="system_global").first()
    payload = obj.payload if obj is not None and isinstance(obj.payload, dict) else {}
    return str(payload.get("hostname") or "") or next(filter(None, map(chassis_from_snapshot, snapshots)), "")


def _snapshots(row, copy_at) -> list[dict]:
    """The last snapshot from before the copy, and the newest one."""
    from . import sot_store
    from .device_sync import slugify
    versions = sot_store.history(slugify(row.name), 60)
    before = next((v for v in versions if copy_at and str(v["taken_at"])[:19] <= copy_at.isoformat()[:19]),
                  None)
    if before is None:
        return []
    out = [sot_store.load(vid) for vid in {before["id"], versions[0]["id"]}]
    return [s for s in out if s]


# --------------------------------------------------------------------------- #
#  level 1                                                                     #
# --------------------------------------------------------------------------- #
def examine(row, data: bytes | None = None) -> tuple[list[dict], str]:
    """``(checks, version line)`` for the last copy of ``row``. ``ok`` is None for
    what this product does not let SATOM check. Stops at the first check that makes
    the next ones meaningless."""
    checks: list[dict] = []

    def add(name, ok, detail=""):
        checks.append({"name": name, "ok": ok, "detail": str(detail)[:500]})
        return ok
    path = row.server_backup_file or ""
    if not path or row.server_backup_ok_at is None:
        add(_("There is a copy"), False, _("SATOM has never stored a copy of this device."))
        return checks, ""
    name = posixpath.basename(path)
    faz = row.kind == "fortianalyzer"
    try:
        if data is None and not faz:
            data = backup_server.fetch_file(posixpath.dirname(path), name)
        size = backup_server.size_of(path) if data is None else len(data)
    except Exception as exc:  # noqa: BLE001
        add(_("It can be read from the backup server"), False, exc)
        return checks, ""
    same = size > 0 and size == (row.server_backup_size or size)
    add(_("It can be read from the backup server"), same,
        _("%(n)s bytes, as when it was stored", n="{:,}".format(size)) if same else
        _("The file has %(n)s bytes; %(m)s were stored", n="{:,}".format(size),
          m="{:,}".format(row.server_backup_size or 0)))
    if not same:
        return checks, ""
    password = device_maint.device_password()
    refused = backup_coverage.why_not_restorable(row) or \
        ("" if faz else device_maint.restore_refusal(row, data, password))
    add(_("The device can restore this kind of file"), not refused, refused)
    if refused:
        return checks, ""
    opens = _("It can be opened")
    if faz:
        add(opens, None, _("Only a FortiAnalyzer can open its full backup. SATOM checked that the file is there "
                           "and complete, nothing more."))
        return checks, ""
    try:
        text, version = open_copy(row.kind, name, data, password)
    except ValueError as exc:
        add(opens, False, exc)
        return checks, ""
    if "#password_mask=1" in text[:2000]:
        add(opens, False, _("The secrets in the copy are hidden, so the device would lose them."))
        return checks, version
    add(opens, True)

    try:
        snapshots = _snapshots(row, row.server_backup_ok_at)
    except Exception as exc:  # noqa: BLE001 -- an old snapshot may live on a server that is down
        snapshots = []
        _log.warning("drill of %s: no snapshot (%s)", row.name, exc)
    host, known = hostname_in(text), _known_hostname(row, snapshots)
    add(_("It belongs to this device"), None if not host or not known else host == known,
        _("The file does not name its unit.") if not host else
        _("The copy says %(a)s; SATOM has not read the host name of the device yet.", a=host) if not known else
        host if host == known else
        _("The copy is of a device called %(a)s, this one is called %(b)s.", a=host, b=known))
    theirs, ours = _build(version), _build(row.firmware)
    add(_("It is from the firmware the device runs"), None if not theirs or not ours else theirs == ours,
        _("Firmware unknown.") if not theirs or not ours else
        _("build %(n)s", n=ours) if theirs == ours else
        _("The copy is from build %(a)s, the device runs build %(b)s: take a new copy.", a=theirs, b=ours))

    complete = _("All services of the device are in it")
    if row.kind not in SERVICE_TABLES:
        add(complete, None, _("SATOM cannot read the configuration inside this product's file."))
        return checks, version
    seen, missing = missing_services(row.kind, text, snapshots)
    add(complete, None if not snapshots else not missing,
        _("There is no snapshot of the device from before the copy to compare with.") if not snapshots else
        _("Missing: %(names)s", names=", ".join(missing[:10])) if missing else
        _("%(n)s services and server pools compared with the last snapshot", n=seen))
    return checks, version


def verdict(checks: list[dict]) -> str:
    if any(c["ok"] is False for c in checks):
        return "failed"
    return "proven" if checks and all(c["ok"] for c in checks) else "partial"


def drill(row, by: str = "", data: bytes | None = None) -> RestoreDrill:
    """Level 1 for one device, with its result stored."""
    row = sched.owner(row)
    rec = RestoreDrill(appliance_id=row.id, device_name=row.name, product=row.kind, by=by, level=1,
                       file=row.server_backup_file or "", size=row.server_backup_size or 0,
                       copy_at=row.server_backup_ok_at)
    db.session.add(rec)
    db.session.commit()
    try:
        rec.checks, _version = examine(row, data)
    except Exception as exc:  # noqa: BLE001 -- one odd file must not stop the round
        _log.exception("restore drill of %s", row.name)
        db.session.rollback()
        rec.checks = [{"name": _("The drill itself"), "ok": False,
                       "detail": ("%s: %s" % (type(exc).__name__, exc))[:300]}]
    _finish(rec)
    return rec


def _finish(rec) -> None:
    rec.state = verdict(rec.checks)
    rec.reason = next((c["detail"] for c in rec.checks if c["ok"] is False), "")
    rec.finished_at = datetime.utcnow()
    db.session.commit()
    log_action("restore.drill", target=rec.device_name, extra={
        "result": rec.state, "level": rec.level, "file": rec.file, "target": rec.target_name,
        "reason": rec.reason[:300], "by": rec.by})


def run_all(rows, by: str = "", progress=None) -> dict:
    """Drill every given device, one after the other."""
    out: dict = {"proven": [], "partial": [], "failed": []}
    rows = list(rows)
    for n, row in enumerate(rows):
        if progress:
            progress(int(100 * n / len(rows)), row.name)
        out[drill(row, by).state].append(row.name)
    from . import told_once
    told_once.tell("restore_drill", conditions())
    return out


def start(app, rows, by: str) -> str:
    """:func:`run_all` as a job; returns its id."""
    from . import jobs
    from ..models import Appliance
    ids = [r.id for r in rows]
    job = jobs.create_job(JOB_TYPE, "Restore drill of %d devices" % len(ids), by=by, cancelable=False,
                          meta={"appliance_ids": ids})

    def work(flask_app, job_id):
        with flask_app.app_context():
            out = run_all([a for a in (db.session.get(Appliance, i) for i in ids) if a], by,
                          lambda pct, name: jobs.set_progress(job_id, pct, "Reading the copy of %s" % name))
            text = "%d proven, %d partly checked, %d failed" % tuple(
                len(out[k]) for k in ("proven", "partial", "failed"))
            if out["failed"]:
                jobs.finish_error(job_id, "%s: %s" % (text, ", ".join(out["failed"])[:300]))
            else:
                jobs.finish_success(job_id, message=text, result=out)

    jobs.run_async(app, job["id"], work)
    return job["id"]


# --------------------------------------------------------------------------- #
#  level 2                                                                     #
# --------------------------------------------------------------------------- #
def published(target) -> int | None:
    """Services the target publishes according to its last sync; None = never read."""
    from ..models_cache import DeviceObject
    q = DeviceObject.query.filter_by(appliance_id=target.id)
    if q.first() is None:
        return None
    return q.filter(DeviceObject.logical_name.in_(PUBLISHED), DeviceObject.parent_id.is_(None)).count()


def target_refusal(source, target, *, version: str = "", confirmed: bool = False) -> str:
    """Why the copy of ``source`` may not be restored to ``target`` ("" = it may)."""
    from . import change_freeze
    if not getattr(target, "drill_target", False):
        return _("%(name)s is not marked as a device the drill may overwrite.", name=target.name)
    if sched.owner(source).id == sched.owner(target).id or source.host == target.host:
        return _("A drill never restores a device to itself. Use Restore on the page of the device.")
    if source.kind != target.kind or source.kind not in LEVEL2_KINDS:
        return _("The copy of a %(kind)s cannot be tried on %(name)s.", kind=source.kind, name=target.name)
    if target.is_cluster or target.is_cluster_member:
        return _("%(name)s is part of a cluster. Choose a single lab device.", name=target.name)
    if version and _build(version) != _build(target.firmware):
        return _("The copy is from build %(a)s and %(name)s runs build %(b)s. Install the same firmware first.",
                 a=_build(version) or "?", b=_build(target.firmware) or "?", name=target.name)
    count = published(target)
    if count != 0 and not confirmed:
        return (_("SATOM has never read %(name)s, so it may publish services. Confirm that they may be lost.",
                  name=target.name) if count is None else
                _("%(name)s publishes %(n)s services. Confirm that they may be lost.", name=target.name, n=count))
    return change_freeze.write_refusal(target)


def _send(target, data: bytes, filename: str, by: str) -> tuple[dict, dict]:
    """Backup of the target, restore, wait. ``(answer, check)``."""
    from . import backup
    if target.kind == "fortiweb":
        client = target.build_client(timeout=600)
        _pre, template = backup.fetch_restore_point(client, appliance_id=target.id,
                                                    appliance_name=target.name, created_by=by)
        answer = backup.restore(client, data, filename, dry_run=False, template=template)
        return answer, backup.verify_restore(target, data) if answer.get("ok") else {}
    device_maint.restore(target, data, filename, dry_run=True)       # a refusal costs nothing here
    backup.fetch_device_backup_auto(target, method="rest", created_by=by)
    answer = device_maint.restore(target, data, filename, dry_run=False)
    return answer, device_maint.after_restore(target, data) if answer.get("ok") else {}


def restore_to(source, target, by: str, *, confirmed: bool = False) -> RestoreDrill:
    """Level 2: level 1 first, then the copy goes to the lab device. Raises
    ``ValueError`` when the target may not be overwritten."""
    source = sched.owner(source)
    why = target_refusal(source, target, confirmed=confirmed)
    if why:
        raise ValueError(why)
    path = source.server_backup_file or ""
    data = backup_server.fetch_file(posixpath.dirname(path), posixpath.basename(path)) if path else None
    checks, version = examine(source, data)
    if verdict(checks) == "failed":
        raise ValueError(_("The copy did not pass the first level, so nothing was sent: %(why)s",
                           why=next(c["detail"] for c in checks if c["ok"] is False)))
    why = target_refusal(source, target, version=version, confirmed=confirmed)
    if why:
        raise ValueError(why)
    rec = RestoreDrill(appliance_id=source.id, device_name=source.name, product=source.kind, by=by, level=2,
                       file=path, size=len(data), copy_at=source.server_backup_ok_at,
                       target_id=target.id, target_name=target.name, checks=checks)
    db.session.add(rec)
    db.session.commit()
    log_action("restore.drill", target=target.name, extra={"result": "sending", "source": source.name,
                                                            "file": path, "by": by})
    accepted, back = _("%(name)s accepted the copy", name=target.name), _("It came back with this configuration")
    more = []
    try:
        answer, check = _send(target, data, posixpath.basename(path), by)
        more.append({"name": accepted, "ok": bool(answer.get("ok")), "detail": str(answer.get("message", ""))[:400]})
        if answer.get("ok"):
            # Not answering is expected when the copy brings another address with it.
            ok = True if check.get("verified") else (False if check.get("mismatches") else None)
            more.append({"name": back, "ok": ok, "detail": str(check.get("message", ""))[:400] if
                         check.get("recovered") else
                         _("It does not answer at its old address any more. It now has the addresses of the "
                           "copy: look at its console.")})
    except Exception as exc:  # noqa: BLE001 -- the reason belongs in the result
        _log.exception("restore drill to %s", target.name)
        db.session.rollback()
        more.append({"name": accepted, "ok": False, "detail": ("%s: %s" % (type(exc).__name__, exc))[:400]})
    rec.checks = checks + more
    _finish(rec)
    return rec


def start_restore(app, source, target, by: str, *, confirmed: bool) -> str:
    from . import jobs
    from ..models import Appliance
    a, b = source.id, target.id
    job = jobs.create_job(JOB_TYPE, "Restore drill: %s on %s" % (source.name, target.name), by=by,
                          cancelable=False, meta={"appliance_id": b, "product": target.kind})

    def work(flask_app, job_id):
        with flask_app.app_context():
            jobs.set_progress(job_id, 10, "Checking the copy, then restoring it")
            rec = restore_to(db.session.get(Appliance, a), db.session.get(Appliance, b), by, confirmed=confirmed)
            (jobs.finish_error if rec.state == "failed" else jobs.finish_success)(
                job_id, rec.reason or "Result: %s" % rec.state)

    jobs.run_async(app, job["id"], work)
    return job["id"]


# --------------------------------------------------------------------------- #
#  history, schedule, notices                                                  #
# --------------------------------------------------------------------------- #
def last_by_device(rows) -> dict:
    """``{appliance id: {"last": drill, "good": last one that did not fail}}``."""
    ids = [r.id for r in rows]
    out: dict = {i: {"last": None, "good": None} for i in ids}
    for rec in (RestoreDrill.query.filter(RestoreDrill.appliance_id.in_(ids), RestoreDrill.state != "running")
                .order_by(RestoreDrill.id)):
        out[rec.appliance_id]["last"] = rec
        if rec.state != "failed":
            out[rec.appliance_id]["good"] = rec
    return out


def schedule():
    from ..models import ScheduledAction
    return ScheduledAction.query.filter_by(action=ACTION).order_by(ScheduledAction.id).first()


def save_schedule(enabled: bool, day: int = 1, hhmm: str = "05:30"):
    """Create or change THE monthly drill. Off until somebody chooses it."""
    from ..models import ScheduledAction
    from .scheduler import compute_next_run
    if not re.match(r"([01]\d|2[0-3]):[0-5]\d\Z", hhmm or "") or not 1 <= day <= 28:
        raise ValueError(_("Choose a day from 1 to 28 and a time."))
    row = schedule()
    if row is None:
        row = ScheduledAction(name=ACTION_NAME, scope="admin", product="global", action=ACTION,
                              targets="[]", params="{}", catch_up=True, created_by="backup-safety")
        db.session.add(row)
    spec = {"day": day, "time": hhmm}
    row.enabled, row.schedule_kind, row.schedule = enabled, "monthly", json.dumps(spec)
    row.next_run = compute_next_run("monthly", spec, tz=store.tz_name()) if enabled else None
    db.session.commit()
    return row


def conditions() -> dict:
    """For ``told_once``: devices whose last drill failed, and those whose last good
    one is too old. Nobody is told that a drill is missing where none was chosen."""
    from ..models import Appliance
    rows = backup_coverage.owners(Appliance.query.filter_by(maintenance=False).all())
    timer = schedule()
    on, out = bool(timer and timer.enabled), {}
    limit = datetime.utcnow() - timedelta(days=max_age_days())
    results = last_by_device(rows)
    for row in rows:
        d = results[row.id]
        last, good = d["last"], d["good"]
        if last is not None and last.state == "failed":
            out["%s:failed" % row.id] = ("Restore drill of %s failed" % row.name, last.reason,
                                         "/backup-safety/", row.kind)
        elif good is not None and good.started_at < limit or (
                good is None and on and row.created_at and row.created_at < limit):
            out["%s:old" % row.id] = (
                "The backup of %s has not been tried out for a long time" % row.name,
                "Last successful drill: %s. Limit: %d days." % (
                    good.started_at.strftime("%Y-%m-%d") if good else "never", max_age_days()),
                "/backup-safety/", row.kind)
    return out
