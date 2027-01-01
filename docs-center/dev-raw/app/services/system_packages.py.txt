"""OS packages SATOM itself depends on, and the Install button for them.

Settings > General > System packages. Same split as the Libraries card: the
web worker only ENQUEUES ``{"kind": "syspkg"}`` into ``data/update-requests/``;
the privileged runner (``deploy/self_update_runner.py``, as root) installs.

The list is CURATED and short on purpose. An "install any package" button on
a root runner fed by the web account is a root shell with extra steps; a
package reaches this table only when the product needs it. The runner keeps
its own copy of the table ([SATOM-RUNNER-NO-APP-IMPORT]) and
``tests/test_system_packages.py`` asserts the two are equal.

Install only, never remove: everything here is a dependency the product fails
closed without (no bubblewrap = no hook, no console, no script runs).

Per node, because OS packages are node-local: the card shows every registered
node, and "Install" can fan out to the peer over the node-to-node channel the
Libraries card already uses. A peer only ever receives a package KEY, which it
re-checks against its own table.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime

from . import self_update as su

# key -> what the card shows and how presence is measured. The distro package
# names live in the runner (it is the one that installs).
PACKAGES: dict[str, dict] = {
    "bubblewrap": {
        "binary": "bwrap",
        "version_args": ["--version"],
        "purpose": ("Sandbox for operator Python: integration hooks, the "
                    "Python console and Script Library. Without it that code "
                    "is refused, never run unconfined."),
        "required": True,
    },
    # Monitoring > Packet capture reads captures with it (in the sandbox).
    # Optional: without it a capture is taken but cannot be read.
    "tshark": {
        "binary": "tshark",
        "version_args": ["-v"],
        "purpose": ("Reads packet captures inside SATOM (Monitoring > Packet "
                    "capture): packet list, display filters, follow stream, "
                    "TLS decryption. Without it captures are taken but cannot "
                    "be read."),
        "required": False,
    },
    # Monitoring > Service checks (web_screenshot.py). EPEL calls the command
    # chromium-browser: several names, the first one found counts.
    "chromium": {
        "binary": "chromium chromium-browser",
        "version_args": ["--version"],
        "purpose": ("Screenshots of the watched web pages (Monitoring > Service "
                    "checks), headless in the sandbox. Without it the checks "
                    "run and take no picture. RHEL needs the EPEL repository, "
                    "SLES the Package Hub module."),
        "required": False,
    },
}

_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}$")
ACTIONS = ("install", "upgrade", "check")
ROLLBACK_INDEX = "_rollback-points.idx"
_POINT_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")

# Settings > General > Installed software: every component but the kernel
# (which belongs to the host) can be UPGRADED -- only what is already
# installed, with the node's own package manager. The runner keeps the
# package-name globs per manager ([SATOM-RUNNER-NO-APP-IMPORT]); this side
# only knows the keys and what an upgrade costs, for the confirmation.
# tests/test_system_package_upgrade.py asserts the three key sets agree.
UPGRADABLE: dict[str, str] = {
    "python": "Restarts SATOM on each node (web, scheduler, reconciler).",
    "postgresql": "The database restarts: SATOM is unavailable for a few seconds on each node.",
    "postgresql-client": "No restart.",
    "nginx": "nginx restarts: open browser sessions reconnect.",
    "victoria-metrics": "Installs the version this SATOM release pins (sha256 verified); the metrics store restarts.",
    "redis": "Redis restarts: rate-limit counters start again.",
    "openssl": "No restart. Services that load the library are listed if they still run the old copy.",
    "openssl-python": "Restarts SATOM on each node so the app loads the new library.",
    "ca-certificates": "No restart.",
    "openssh": "The SSH server restarts; open SSH sessions stay up.",
    "git": "No restart.",
    "rsync": "No restart.",
    "curl": "No restart.",
    "sudo": "No restart.",
    "bubblewrap": "No restart; the sandbox is tested again.",
    "lua": "No restart.",
    "tshark": "No restart.",
    "chromium": "No restart; the next screenshot uses the new version.",
    "systemd": "systemd re-executes itself; services keep running.",
}
PEER_STATE_PATH = "/settings/peer/system-packages"
PEER_INSTALL_PATH = "/settings/peer/system-package-install"


def _version(binary_path: str, args: list[str]) -> str:
    try:
        p = subprocess.run([binary_path] + list(args), capture_output=True,
                           text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return ""
    out = (p.stdout or p.stderr or "").strip().splitlines()
    return out[0][:80] if out else ""


def _functional(key: str) -> tuple[bool, str]:
    """Installed is not enough: bubblewrap also needs the kernel to let this
    user create namespaces (an LXC or a sysctl can forbid it). Measured by
    running ``true`` in the very jail the product uses."""
    if key != "bubblewrap":
        return True, ""
    from . import sandbox
    with tempfile.TemporaryDirectory(prefix="satom-bwrap-probe-") as work:
        argv = sandbox.jail_argv(["/usr/bin/true"], work)
        if argv is None:
            return False, "bwrap not found"
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)[:200]
    if p.returncode != 0:
        return False, (p.stderr or "exit %s" % p.returncode).strip()[:200]
    return True, ""


#: The runners that execute operator code, each under its OWN systemd unit
#: (not the web worker's): their last jail start is what decides "works".
RUNNER_HEALTH = (("Script Library runner", ("data", "scripts")),
                 ("integration hooks runner", ("data", "integrations")))


def _runners_refuse() -> str:
    """Why a runner's last jail did not start on this node, or ''."""
    import os
    from pathlib import Path
    from . import sandbox
    app_dir = Path(os.environ.get("FM_APP_DIR", "/opt/satom"))
    for name, parts in RUNNER_HEALTH:
        rec = sandbox.read_health(app_dir.joinpath(*parts, sandbox.HEALTH_NAME))
        if rec and rec.get("ok") is False:
            return "%s (%s): %s" % (name, rec.get("at", "?"), rec.get("detail") or "refused")
    return ""


def local_state() -> dict[str, dict]:
    """THIS node: per package, installed / version / works."""
    out: dict[str, dict] = {}
    for key, meta in PACKAGES.items():
        path = next(filter(None, map(shutil.which, meta["binary"].split())), None)
        row = {"installed": bool(path), "version": "", "works": False,
               "detail": ""}
        if path:
            row["version"] = _version(path, meta.get("version_args") or [])
            row["works"], row["detail"] = _functional(key)
            if key == "bubblewrap" and row["works"]:
                why = _runners_refuse()
                if why:
                    row["works"], row["detail"] = False, why
        out[key] = row
    return out


def request_install(key: str, by: str, *, origin: str = "system-packages-card") -> str:
    """Enqueue an install of a CURATED package on this node. Returns the id."""
    key = (key or "").strip()
    if not _KEY_RE.match(key) or key not in PACKAGES:
        raise ValueError("%r is not a curated system package" % key)
    return _enqueue("install", key, by, origin)


def request_upgrade(key: str, by: str, *, origin: str = "installed-software-card") -> str:
    """Enqueue the upgrade of ONE component's installed packages on this node."""
    key = (key or "").strip()
    if not _KEY_RE.match(key) or key not in UPGRADABLE:
        raise ValueError("%r is not an upgradable component" % key)
    return _enqueue("upgrade", key, by, origin)


def request_check(by: str, *, origin: str = "installed-software-card") -> str:
    """Enqueue an update check (index refresh + compare) on this node."""
    return _enqueue("check", "", by, origin)


def _enqueue(action: str, key: str, by: str, origin: str) -> str:
    from .. import runtime
    runtime.require("self_update")
    if runtime.is_container_runtime():
        raise runtime.CapabilityUnavailable("self_update",
                                            runtime.CONTAINER_UPDATE_REDIRECT)
    if action not in ACTIONS:
        raise ValueError("%r is not a system package action" % action)
    su.REQ_DIR.mkdir(parents=True, exist_ok=True)
    su.STATUS_DIR.mkdir(parents=True, exist_ok=True)
    uid = datetime.utcnow().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    now = datetime.utcnow().isoformat() + "Z"
    req = {"id": uid, "kind": "syspkg", "package": key, "action": action,
           "requested_by": by, "requested_at": now,
           "node": su.this_node_name(), "role": su.node_role(), "origin": origin}
    if action == "check":
        # The Python half asks the index of Update sources, like a pip change.
        try:
            problem = su.attach_pip_index(req)
        except Exception as exc:  # noqa: BLE001 -- settings unreadable here
            problem = "the Update sources settings could not be read: %s" % exc
        if problem:
            # The runner then says so for Python instead of asking pypi.org
            # behind the operator's back.
            req["pip_index_problem"] = str(problem)[:300]
    (su.STATUS_DIR / (uid + ".json")).write_text(json.dumps({
        "id": uid, "state": "queued", "steps": [], "kind": "syspkg",
        "package": key, "action": action, "requested_by": by,
        "node": req["node"], "role": req["role"], "origin": origin,
        "updated_at": now}))
    # 0600 from the first byte: a check may carry the index token, and the
    # queue directory is world-listable (same rule as a pip change).
    tmp = su.REQ_DIR / ("." + uid + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(req))
    tmp.rename(su.REQ_DIR / (uid + ".json"))
    return uid


def rollback_points() -> list[dict]:
    """THIS node's rollback points, newest first, as the runner published
    them (``update-status/`` is node-local, never synced to the peer)."""
    try:
        d = json.loads((su.STATUS_DIR / ROLLBACK_INDEX).read_text())
    except (OSError, ValueError):
        return []
    pts = d.get("points") if isinstance(d, dict) else None
    return [p for p in (pts or []) if isinstance(p, dict) and p.get("id")]


def request_rollback(point: str, by: str, *, origin: str = "installed-software-card") -> str:
    """Enqueue putting ONE rollback point of this node back."""
    from .. import runtime
    runtime.require("self_update")
    point = (point or "").strip()
    if not _POINT_RE.match(point):
        raise ValueError("%r is not a rollback point" % point)
    known = {p["id"]: p for p in rollback_points()}
    if point not in known:
        raise ValueError("no rollback point %s on this node" % point)
    if known[point].get("state") not in ("ready", "applied", "restored", "restore-failed"):
        raise ValueError("rollback point %s is %s" % (point, known[point].get("state")))
    su.REQ_DIR.mkdir(parents=True, exist_ok=True)
    su.STATUS_DIR.mkdir(parents=True, exist_ok=True)
    uid = datetime.utcnow().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    now = datetime.utcnow().isoformat() + "Z"
    req = {"id": uid, "kind": "rollback", "point": point, "requested_by": by,
           "requested_at": now, "node": su.this_node_name(),
           "role": su.node_role(), "origin": origin}
    tmp = su.REQ_DIR / ("." + uid + ".tmp")
    tmp.write_text(json.dumps(req))
    tmp.rename(su.REQ_DIR / (uid + ".json"))
    return uid


def request_on_peer_node(action: str, key: str, by: str, *, origin: str = "peer-push") -> str:
    """What the peer endpoint calls: the same validation as a local click."""
    if action == "install":
        return request_install(key, by=by, origin=origin)
    if action == "upgrade":
        return request_upgrade(key, by=by, origin=origin)
    if action == "check":
        return request_check(by=by, origin=origin)
    raise ValueError("%r is not a system package action" % action)


def latest_check() -> dict | None:
    """The newest SUCCESSFUL update check on this node, or None.

    Read from the runner's status files (newest first by id, which starts
    with the UTC timestamp); a check that failed says nothing about what is
    available, so it is skipped rather than shown as "up to date"."""
    try:
        files = sorted(su.STATUS_DIR.glob("*.json"), reverse=True)
    except OSError:
        return None
    for f in files[:400]:
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if d.get("kind") != "syspkg" or d.get("action") != "check" \
                or d.get("state") != "success" or not isinstance(d.get("available"), dict):
            continue
        py = d.get("python_available")
        return {"checked_at": d.get("checked_at") or d.get("updated_at"),
                "index_refreshed": bool(d.get("index_refreshed")),
                "package_manager": d.get("package_manager"),
                "available": d["available"],
                "python_available": py if isinstance(py, dict) else None,
                "python_error": d.get("python_error") or ""}
    return None


def request_on_peers(key: str, by: str, *, action: str = "install") -> list[dict]:
    """Ask every peer to enqueue the same install / upgrade / check on itself.

    ``queued`` / ``rejected`` / ``unreachable`` per peer, exactly as the
    Libraries fan-out: not knowing is never shown as done."""
    from . import node_security as nsec
    body = json.dumps({"package": key, "action": action, "requested_by": by,
                       "origin_node": su.this_node_name()}).encode()
    out: list[dict] = []
    for n in su.peer_nodes():
        row = {"node": n.get("name"), "host": n.get("host"), "uid": None,
               "error": None}
        try:
            st, raw, _secure = nsec.peer_post(n["host"], PEER_INSTALL_PATH, body,
                                              timeout=su._PEER_TIMEOUT)
        except Exception as exc:  # noqa: BLE001
            out.append({**row, "state": "unreachable", "error": str(exc)})
            continue
        if st is None:
            out.append({**row, "state": "unreachable",
                        "error": nsec.unreachable_detail(n["host"])})
            continue
        ans = su._peer_answer(raw)
        if ans is None:
            out.append({**row, "state": "unreachable",
                        "error": "HTTP %s with an unreadable body" % st})
        elif 200 <= int(st) < 300 and ans.get("uid"):
            out.append({**row, "state": "queued", "uid": ans["uid"]})
        else:
            out.append({**row, "state": "rejected",
                        "error": ans.get("error") or "HTTP %s" % st})
    return out


def _peer_state(host: str) -> dict:
    from . import node_security as nsec
    try:
        st, raw, _secure = nsec.peer_get(host, PEER_STATE_PATH,
                                         timeout=su._PEER_TIMEOUT)
    except Exception as exc:  # noqa: BLE001
        return {"reachable": False, "error": str(exc), "packages": {}}
    if st is None:
        return {"reachable": False, "packages": {},
                "error": nsec.unreachable_detail(host)}
    ans = su._peer_answer(raw)
    if not (200 <= int(st) < 300) or ans is None \
            or not isinstance(ans.get("packages"), dict):
        return {"reachable": False, "packages": {}, "error": "HTTP %s" % st}
    return {"reachable": True, "packages": ans["packages"],
            "role": ans.get("role"), "error": None}


def overview() -> dict:
    """Every node x every curated package, for the card.

    A peer that did not answer contributes no state and is shown as
    unreachable -- never as "installed"."""
    nodes = [{"name": su.this_node_name(), "self": True, "role": su.node_role(),
              "reachable": True, "error": None, "packages": local_state()}]
    for n in su.peer_nodes():
        rep = _peer_state(n["host"])
        nodes.append({"name": n.get("name"), "self": False,
                      "role": rep.get("role"), "reachable": rep["reachable"],
                      "error": rep.get("error"), "packages": rep["packages"]})
    rows = []
    for key, meta in PACKAGES.items():
        per = {nd["name"]: (nd["packages"].get(key) if nd["reachable"] else None)
               for nd in nodes}
        rows.append({"package": key, "purpose": meta["purpose"],
                     "required": meta["required"], "nodes": per,
                     "ok": all(v and v.get("works") for v in per.values())})
    return {"nodes": [{k: nd[k] for k in ("name", "self", "role", "reachable", "error")}
                      for nd in nodes],
            "packages": rows, "ok": all(r["ok"] for r in rows if r["required"])}
