"""Connected products → SATOM's backup server (first product: FORGE).

FORGE (Vision EBC's WAF signature platform) has no off-box storage of its own.
SATOM collects its backup the same way it ships its own system bundles: pull
``GET <forge>/api/v1/system/backup`` with the key of the FORGE connection SATOM
already has (Connected products — FORGE packages; FORGE accepts it once its
operator ticks "Allow SATOM to back up this server" for that service account),
check that what arrived is a FORGE
encrypted backup (``FORGEBK1``), and upload it with ``backup_server.push_bundle``
to ``<system_path>/forge/`` on the SFTP backup server, keeping the newest N.

FORGE encrypts the archive with its operator's passphrase BEFORE it leaves, so
SATOM and the backup server only ever hold ciphertext; SATOM never needs the
passphrase. There is ONE FORGE connection (one URL, one key); this module only
adds retention and the schedule. Primary only: a standby skips (its database is read-only and the
primary already collects). Nothing is scheduled by default — the operator
creates the daily row from Settings (fleet backups are off by owner decision
until they say otherwise).
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import socket
import tempfile
from datetime import datetime, timezone

from . import settings_store as store

K_FORGE = "connected_products.forge"          # {retention}; URL + key come from the FORGE packages connection
K_FORGE_LAST = "connected_products.forge.last"  # last collection result
MAGIC = b"FORGEBK1"
DEFAULT_RETENTION = 14
FORGE_ACTION = "forge_backup"
_NAME_RE = re.compile(r"^forge-backup-[0-9A-Za-z._-]{1,120}\.tar\.gz\.enc$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def config(reveal_secret: bool = False) -> dict:
    from . import forge_packages
    raw = store.get_json(K_FORGE, {}) or {}
    raw = raw if isinstance(raw, dict) else {}
    try:
        keep = max(1, min(365, int(raw.get("retention") or DEFAULT_RETENTION)))
    except (TypeError, ValueError):
        keep = DEFAULT_RETENTION
    conn = forge_packages.config(reveal_secret=reveal_secret)
    out = {"url": conn["url"], "retention": keep, "has_key": conn["has_key"]}
    out["configured"] = bool(out["url"] and out["has_key"])
    if reveal_secret:
        out["key"] = conn.get("key", "")
    return out


def normalise_url(url: str) -> str:
    """``https://host[:port]`` only: FORGE is reached over TLS, no path, no credentials."""
    u = (url or "").strip().rstrip("/")
    m = re.match(r"^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:\d{1,5})?$", u)
    if not m:
        raise ValueError("FORGE URL must be https://host[:port] (no path)")
    return u


def save_config(form) -> dict:
    """Retention only: the URL and key are the FORGE packages connection's."""
    try:
        keep = max(1, min(365, int(form.get("retention") or DEFAULT_RETENTION)))
    except (TypeError, ValueError):
        keep = DEFAULT_RETENTION
    store.set_json(K_FORGE, {"retention": keep})
    return config()


def last() -> dict:
    v = store.get_json(K_FORGE_LAST, {}) or {}
    return v if isinstance(v, dict) else {}


def _record(res: dict) -> dict:
    try:
        store.set_json(K_FORGE_LAST, {k: res.get(k) for k in ("ok", "detail", "name", "size", "remote", "pruned", "at", "by")})
    except Exception:  # noqa: BLE001 — a standby cannot write; the result is still returned
        pass
    return res


def fetch(cfg: dict, dest: str) -> dict:
    """Stream FORGE's backup into ``dest``. ``{ok, detail, name?, size?}``, never raises."""
    import httpx
    from . import outbound_proxy, trust_store
    headers = {"Authorization": f"Bearer {cfg['key']}",
               "X-Forge-Backup-Client": f"satom-{socket.gethostname()}"[:40]}
    url = cfg["url"] + "/api/v1/system/backup"
    try:
        with httpx.Client(timeout=httpx.Timeout(300.0, connect=15.0),
                          **outbound_proxy.client_kwargs(trust_store.verify_param())) as c:
            with c.stream("GET", url, headers=headers) as r:
                if r.status_code != 200:
                    body = r.read()[:400].decode("utf-8", "replace")
                    try:
                        body = json.loads(body).get("error", body)
                    except Exception:  # noqa: BLE001
                        pass
                    if r.status_code == 403:
                        body = ("FORGE refused: in FORGE › Settings › Backup, tick \"Allow SATOM to back up "
                                "this server\" for the service account of SATOM's key")
                    return {"ok": False, "detail": f"FORGE answered HTTP {r.status_code}: {body}"}
                cd = r.headers.get("content-disposition", "")
                m = re.search(r'filename="([^"]+)"', cd)
                name = m.group(1) if m and _NAME_RE.match(m.group(1)) else \
                    f"forge-backup-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.tar.gz.enc"
                size = 0
                with open(dest, "wb") as fh:
                    for chunk in r.iter_bytes():
                        fh.write(chunk)
                        size += len(chunk)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"cannot reach FORGE at {cfg['url']}: {exc}"}
    with open(dest, "rb") as fh:
        head = fh.read(len(MAGIC))
    if head != MAGIC:
        # Anything else (an HTML error page, a plaintext archive) is not stored off-box.
        return {"ok": False, "detail": "FORGE returned something that is not an encrypted FORGE backup (FORGEBK1); nothing uploaded"}
    return {"ok": True, "name": name, "size": size, "detail": f"{name} ({size // 1024} KB)"}


def prune_remote(remote_dir: str, keep: int) -> list:
    """Delete all but the newest ``keep`` FORGE backups in ``remote_dir``. Returns the deleted names."""
    from . import backup_server
    t, sftp = backup_server._connect()
    try:
        names = sorted(n for n in sftp.listdir(remote_dir) if _NAME_RE.match(n))
        # Names carry a UTC timestamp, so lexical order is age order within one FORGE version;
        # sort on the timestamp part to stay correct across versions.
        names.sort(key=lambda n: re.findall(r"\d{8}T\d{6}Z", n)[-1:] or [n])
        drop = names[:-keep] if keep and len(names) > keep else []
        for n in drop:
            sftp.remove(posixpath.join(remote_dir, n))
        return drop
    finally:
        t.close()


def collect(by: str = "") -> dict:
    """One collection: fetch → verify → upload → prune. Never raises."""
    from . import backup_server, knowledge_fetch
    res = {"at": _now(), "by": by}
    if knowledge_fetch.node_role() == "standby":
        res.update(ok=True, detail="standby node: FORGE is collected by the primary")
        return res   # not recorded: the standby cannot write
    cfg = config(reveal_secret=True)
    if not cfg["configured"]:
        res.update(ok=False, detail="FORGE is not connected (Settings → Source of Truth & Backup → Connected products — FORGE packages)")
        return _record(res)
    srv = store.backup_server()
    if not srv.get("configured"):
        res.update(ok=False, detail="backup server not configured (Settings → Source of Truth & Backup → Backup Server)")
        return _record(res)
    fd, tmp = tempfile.mkstemp(prefix=".forge-backup-", suffix=".enc")
    os.close(fd)
    os.chmod(tmp, 0o600)
    try:
        got = fetch(cfg, tmp)
        if not got["ok"]:
            res.update(got)
            return _record(res)
        remote_dir = posixpath.join(srv.get("system_path") or "/system", "forge")
        up = backup_server.push_bundle(tmp, got["name"], remote_dir=remote_dir)
        if not up.get("ok"):
            res.update(ok=False, name=got["name"], size=got["size"], detail=f"collected from FORGE but the upload failed: {up.get('detail')}")
            return _record(res)
        pruned = []
        try:
            pruned = prune_remote(remote_dir, cfg["retention"])
        except Exception as exc:  # noqa: BLE001 — the new copy is safe; pruning is housekeeping
            res["prune_error"] = str(exc)
        res.update(ok=True, name=got["name"], size=got["size"], remote=up.get("remote"), pruned=pruned,
                   detail=f"{got['name']} ({got['size'] // 1024} KB) → {srv.get('host')}:{up.get('remote')}"
                          + (f"; pruned {len(pruned)} older" if pruned else ""))
        return _record(res)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def schedule_state() -> dict:
    from ..models import ScheduledAction
    row = ScheduledAction.query.filter_by(action=FORGE_ACTION).order_by(ScheduledAction.id).first()
    if row is None:
        return {"configured": False, "time": "02:30"}
    return {"configured": True, "action_id": row.id, "enabled": bool(row.enabled),
            "time": (row.schedule_dict or {}).get("time", "02:30"),
            "kind": row.schedule_kind, "next_run": row.next_run, "last_run": row.last_run}


def save_schedule(hhmm: str, enabled: bool) -> dict:
    """Create or update THE daily FORGE collection row (one per node)."""
    from ..extensions import db
    from ..models import ScheduledAction
    from .scheduler import compute_next_run
    if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", hhmm or ""):
        raise ValueError("time must be HH:MM")
    row = ScheduledAction.query.filter_by(action=FORGE_ACTION).order_by(ScheduledAction.id).first()
    created = row is None
    if created:
        row = ScheduledAction(name="Daily FORGE backup (collect + upload)", scope="admin", product="fortiweb",
                              action=FORGE_ACTION, targets="[]", params="{}", catch_up=True,
                              created_by="settings.forge_backup")
        db.session.add(row)
    row.enabled = bool(enabled)
    row.schedule_kind = "daily"
    row.schedule = json.dumps({"time": hhmm})
    row.next_run = compute_next_run("daily", {"time": hhmm}, tz=store.tz_name()) if enabled else None
    db.session.commit()
    return {"created": created, "action_id": row.id, "time": hhmm, "enabled": bool(enabled)}
