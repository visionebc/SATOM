"""Settings › System › Diagnostics — the operator CLI's checks, in the console.

Every ``satom diagnose`` check (the whole ``diagnose all`` set: install, units,
code, network, nginx, database, certificate, peer, updates, scheduler, backups,
alerting, disk, time…) and a support bundle with this node's own logs, for an
operator who has the console but no shell — the closed-network case this was
asked for.

Why it is queued and not run here: the checks have to run as ROOT to be true.
As the service account ``nginx -t`` cannot read the TLS keys and the journal of
the root units is closed, so the same command reports a healthy node as broken
(measured on a1, 2026-11-29). The web worker therefore only ENQUEUES a request
in the privileged runner's queue (``data/update-requests``, drained by
``satom-updater.service`` — the only root unit) and polls the status file the
runner writes. The runner executes the root-owned CLI, never this tree.

What the request carries is an action from ``ACTIONS`` and nothing else.
The bundle IS the CLI's ``satom execute support bundle`` (one bundle, two
front doors): collection and secret redaction live in deploy/satom_cli, and
the runner only moves the file where this process can serve it.

Layout, all owned by the service account (created here before enqueueing):

* ``data/diagnostics/status/<id>.json``  — written by the runner, polled;
* ``data/diagnostics/results/<id>.json`` — the full ``diagnose all --json``;
* ``data/diagnostics/bundles/satom-support-<node>-<ts>.tar.gz`` — the newest
  five, pruned by the runner.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import self_update as su

ACTIONS = ("run", "bundle")
#: Same root the runner writes under (FM_APP_DIR, like self_update's queue).
ROOT: Path = su.APP_DIR / "data" / "diagnostics"
SUBDIRS = ("status", "results", "bundles")
UID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
BUNDLE_RE = re.compile(r"^satom-support-[A-Za-z0-9_.-]{1,120}\.tar\.gz$")
#: A status still "queued" after this long means nothing drained the queue:
#: satom-updater.path is disabled or the runner is wedged. Said, not hidden.
STALE_QUEUED_S = 120
_MAX_JSON = 8 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dirs() -> None:
    for sub in SUBDIRS:
        (ROOT / sub).mkdir(parents=True, exist_ok=True)


def available() -> str:
    """'' when the feature works here, else the sentence to show."""
    from .. import runtime
    if runtime.capability("node_diagnostics"):
        return ""
    return runtime.unavailable_reason("node_diagnostics")


def enqueue(action: str, *, by: str) -> str:
    """Queue a diagnostics run (``run``) or a support bundle (``bundle``) for
    the root runner. Returns the request id. Raises ValueError on a bad
    action or where the runtime has no runner."""
    if action not in ACTIONS:
        raise ValueError("unknown diagnostics action %r" % (action,))
    reason = available()
    if reason:
        raise ValueError(reason)
    _dirs()
    su.REQ_DIR.mkdir(parents=True, exist_ok=True)
    uid = datetime.utcnow().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    node, role = su.this_node_name(), su.node_role()
    (ROOT / "status" / (uid + ".json")).write_text(json.dumps({
        "id": uid, "kind": "diagnostics", "action": action, "state": "queued",
        "steps": [], "requested_by": by, "node": node, "role": role,
        "started_at": _now(), "updated_at": _now()}), encoding="utf-8")
    req = {"id": uid, "kind": "diagnostics", "action": action, "requested_by": by,
           "requested_at": _now(), "node": node, "role": role,
           "origin": "settings-diagnostics"}
    tmp = su.REQ_DIR / ("." + uid + ".tmp")
    tmp.write_text(json.dumps(req), encoding="utf-8")
    tmp.rename(su.REQ_DIR / (uid + ".json"))
    return uid


def _read_json(path: Path):
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > _MAX_JSON:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def status(uid: str) -> dict | None:
    """The runner's status for one request, or None. ``uid`` comes from a URL:
    validated before it becomes a path."""
    if not isinstance(uid, str) or not UID_RE.fullmatch(uid):
        return None
    st = _read_json(ROOT / "status" / (uid + ".json"))
    if not isinstance(st, dict):
        return None
    if st.get("state") == "queued":
        try:
            started = datetime.strptime(st.get("started_at", ""), "%Y-%m-%dT%H:%M:%SZ")
            age = (datetime.utcnow() - started).total_seconds()
        except ValueError:
            age = 0
        if age > STALE_QUEUED_S:
            st["stale"] = ("Still queued after %d s: the privileged runner did not "
                           "pick it up. Check 'systemctl status satom-updater.path' "
                           "on this node (it must be enabled)." % age)
    return st


def result(uid: str) -> dict | None:
    if not isinstance(uid, str) or not UID_RE.fullmatch(uid):
        return None
    data = _read_json(ROOT / "results" / (uid + ".json"))
    return data if isinstance(data, dict) else None


def history(limit: int = 10) -> list[dict]:
    """Newest requests first (status files), for the page's Recent runs."""
    d = ROOT / "status"
    if not d.is_dir():
        return []
    files = sorted((p for p in d.glob("*.json") if UID_RE.fullmatch(p.stem)),
                   key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    out = []
    for p in files:
        st = status(p.stem)
        if st:
            out.append(st)
    return out


def latest_result() -> tuple[dict | None, dict | None]:
    """(status, result) of the newest run that produced a result."""
    for st in history(limit=30):
        if st.get("state") == "done" and st.get("result"):
            res = result(st["id"])
            if res:
                return st, res
    return None, None


def bundles() -> list[dict]:
    d = ROOT / "bundles"
    if not d.is_dir():
        return []
    out = []
    for p in d.iterdir():
        if BUNDLE_RE.fullmatch(p.name) and p.is_file() and not p.is_symlink():
            st = p.stat()
            out.append({"name": p.name, "size": st.st_size,
                        "at": datetime.fromtimestamp(st.st_mtime, timezone.utc)
                        .strftime("%Y-%m-%d %H:%M UTC")})
    return sorted(out, key=lambda b: b["name"], reverse=True)


def bundle_path(name: str) -> Path | None:
    """The file to send for a download, or None. ``name`` comes from a URL."""
    if not isinstance(name, str) or not BUNDLE_RE.fullmatch(name):
        return None
    p = ROOT / "bundles" / name
    if p.is_symlink() or not p.is_file():
        return None
    return p


def checks_of(res: dict | None) -> list[dict]:
    """The per-check detail ``diagnose all --json`` carries, worst first.

    A CLI older than this page prints only the summary rows; those still
    render (status per check, no detail) instead of an empty page."""
    if not res:
        return []
    checks = (res.get("data") or {}).get("checks")
    if not checks:
        rows = []
        for sec in res.get("sections") or []:
            if sec.get("heading") == "checks" and sec.get("kind") == "rows":
                for name, verdict in sec.get("body") or []:
                    v = str(verdict)
                    rows.append({"name": name, "title": name, "notes": [], "sections": [],
                                 "status": {"pass": "ok", "WARN": "warn"}.get(
                                     v, "bad" if v.startswith(("FAIL", "ERROR")) else "info")})
        checks = rows
    order = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
    return sorted(checks, key=lambda c: (order.get(c.get("status"), 2), c.get("name", "")))


def summary(checks: list[dict]) -> dict:
    out = {"ok": 0, "warn": 0, "bad": 0, "info": 0}
    for c in checks:
        key = c.get("status") if c.get("status") in out else "info"
        out[key] += 1
    return out
