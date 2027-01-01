"""Failover drill: could the standby take over right now?   [SATOM-HA-DRILL]

The primary asks, the standby answers, nothing is switched. Everything goes
through ONE peer endpoint (:data:`PEER_PATH`), signed like every other
node-to-node call (``node_security``: HMAC over method, path, body and time,
over verified TLS) plus what this one needs on top:

* a nonce in the body that the standby accepts once (:func:`claim_nonce`, a
  file, because a standby cannot write its database), so a captured request is
  useless even inside the signature's time window;
* a signature over the ANSWER, bound to that nonce: a drill that believes
  whoever answers on :8443 would prove nothing.

The answer carries no secret, no device name and no file name: a key is proven
with a hash bound to the nonce, a file is named and compared by such a hash.

A check says ``ok``, ``warn``, ``failed`` or ``unknown`` (shown as "not
checked"). What cannot be known is ``unknown``, never ``ok``; without the
:data:`CORE` checks the whole drill is ``unproven``.
"""
from __future__ import annotations

import hashlib
import heapq
import hmac
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

from flask_babel import gettext

from ..extensions import db
from ..models_daily import HaDrill
from . import ha_perf
from . import node_security as nsec
from . import self_update as su
from . import settings_store as ss

PEER_PATH = "/high-availability/peer/drill"
MAX_REQUEST = 4096
ACTION = "ha_drill"
KEY_FAILED, KEY_OLD = "backup.ha_drill_failed", "backup.ha_drill_old"

OK, WARN, FAILED, UNKNOWN = "ok", "warn", "failed", "unknown"
RUNNING, UNPROVEN = "running", "unproven"
#: Without these a drill proved nothing about a take-over.
CORE = ("answer", "replica", "value", "code", "secrets")

K_LIMIT = "ha.drill_limit_days"
DEFAULT_LIMIT = 35
#: A run older than this died with its process.
RUN_MAX = timedelta(minutes=10)

# the test value
VALUE_WAIT_S = 30.0
VALUE_SLOW_MS = 5000
LAG_WARN = 16 * 1024 * 1024
# the clock
CLOCK_WARN_S, CLOCK_FAIL_S = 5, 60
# the sample of files
SAMPLE = 20
SAMPLE_ANSWER = 60          # more than SAMPLE: a file only one node has moves the rest
FILE_MAX = 5 * 1024 * 1024
SETTLED_S = 15 * 60         # younger files may still be waiting for the next copy (5 min)
WALK_MAX, WALK_S = 100_000, 10.0
COPY_WARN_S, COPY_FAIL_S = 20 * 60, 24 * 3600
#: What deploy/satom-ha-datasync.sh leaves out (tests hold the two together).
NOT_COPIED = ("jobs/", "tmp/", "update-requests/", "update-status/", "logs/", "diagnostics/",
              "deep_jobs/", "integrations/queue/", "integrations/claimed/", "scripts/queue/",
              "scripts/claimed/", "diagrams/queue/", "diagrams/claimed/")
# the devices
MAX_DEVICES, DEVICE_TIMEOUT, DEVICE_THREADS = 60, 2.0, 16

UNITS = ("satom.service", "satom-scheduler.service", "satom-reconciler.service",
         "satom-metrics.service", "satom-updater.path", "nginx.service", "postgresql.service")
PROMOTE_SCRIPT = Path("/usr/local/sbin/satom-promote.sh")
COPY_UNIT = "satom-ha-datasync.service"


def N_(text: str) -> str:
    """Marks a sentence for translation; the checks are stored in English."""
    return text


#: Every check, in the order it is shown.
TITLES = {
    "answer": N_("The standby answers"),
    "replica": N_("Database copy"),
    "value": N_("Test value"),
    "code": N_("SATOM version"),
    "secrets": N_("Stored passwords"),
    "vault": N_("Password vault"),
    "copy": N_("Age of the data folder"),
    "files": N_("Content of the data folder"),
    "cert": N_("Certificate"),
    "clock": N_("Clock"),
    "services": N_("Services"),
    "disk": N_("Free disk space"),
    "devices": N_("Devices"),
    "licence": N_("Licence"),
}


# ---------------------------------------------------------------------------
# the standby's side
# ---------------------------------------------------------------------------
class BadRequest(ValueError):
    """The request is signed but not acceptable."""


def _proof(key, nonce: str) -> str:
    key = key if isinstance(key, bytes) else str(key or "").encode("utf-8")
    if not key:
        return ""
    return hmac.new(key, b"satom-drill/" + nonce.encode(), hashlib.sha256).hexdigest()[:16]


def _seal(nonce: str, body: str) -> str:
    key = nsec.get_identity_key() or ""
    return hmac.new(key.encode("utf-8"), ("satom-drill-answer\n%s\n%s" % (nonce, body)).encode("utf-8"),
                    hashlib.sha256).hexdigest() if key else ""


def claim_nonce(nonce: str) -> bool:
    """True the first time only. A file and not a table: the standby's database
    is read-only. data/tmp/ is not touched by the data copy. Fails closed."""
    folder = su.APP_DIR / "data" / "tmp" / "ha-nonces"
    keep = time.time() - 2 * nsec.MAX_SKEW_S - 60
    try:
        folder.mkdir(parents=True, exist_ok=True)
        for old in os.scandir(folder):
            try:
                if old.stat().st_mtime < keep:
                    os.unlink(old.path)
            except FileNotFoundError:       # another worker was faster
                pass
        os.close(os.open(folder / hashlib.sha256(nonce.encode()).hexdigest(),
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        return True
    except OSError:
        return False


def answer(raw: bytes) -> dict:
    """What the standby says to one signed request. Reads only."""
    try:
        q = json.loads(raw or b"")
        nonce, op = q["nonce"], q["op"]
    except (ValueError, KeyError, TypeError):
        raise BadRequest("not a drill request") from None
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise BadRequest("bad nonce")
    if not isinstance(op, str) or op not in _OPS:
        raise BadRequest("unknown question")
    if not claim_nonce(nonce):
        raise BadRequest("this request was already used, or data/tmp cannot be written")
    body = json.dumps(_OPS[op](nonce, q))
    return {"body": body, "mac": _seal(nonce, body)}


def _part(fn, *args):
    """One fact, or None when it cannot be read: one broken reading must not
    cost the others."""
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001
        db.session.rollback()
        return None


def _revision() -> dict:
    from ..version import app_version
    from .deploy_clone import _alembic_revision
    return {"sha": su.current_revision().get("sha") or "", "version": app_version(),
            "database": _alembic_revision() or ""}


def _keys(nonce: str) -> dict:
    from flask import current_app

    from .recovery import fernet_key
    return {"stored": _proof(fernet_key(), nonce),
            "session": _proof(current_app.config.get("SECRET_KEY"), nonce)}


def _vault() -> dict:
    from . import secret_backend
    if not secret_backend.active():
        return {"used": False}
    h = secret_backend.health()
    return {"used": True, "sealed": bool(h.get("sealed")), "ok": bool(h.get("ok"))}


def _certificate() -> dict:
    from .. import runtime
    from . import cert_service, encryption_health
    info = cert_service.current()
    if runtime.delegated("cert_activation"):
        from . import container_ops
        pem = container_ops.served_cert_pem()[0]
    else:
        pem = encryption_health.NODE_CERT.read_bytes()
    covers, missing, _presented = cert_service.cert_covers_served_names(pem)
    return {"days": info["days_left"], "covers": covers, "missing": missing[:3]}


def _services() -> dict | None:
    from .. import runtime
    if not runtime.capability("unit_health") or runtime.is_container_runtime():
        return None
    from .system_health import service_status
    return {"units": {r["unit"]: r["state"] for r in service_status(UNITS)},
            "promote": PROMOTE_SCRIPT.is_file()}


def _copy_age() -> dict | None:
    """The last end of the data copy, read from systemd. The monotonic clock is
    the kernel's own, so a wrong wall clock does not change the age."""
    p = subprocess.run(["systemctl", "show", COPY_UNIT, "-p", "LoadState", "-p", "Result",
                        "-p", "ExecMainExitTimestampMonotonic"],
                       capture_output=True, text=True, timeout=5)
    v = dict(ln.split("=", 1) for ln in p.stdout.splitlines() if "=" in ln)
    if v.get("LoadState") != "loaded":
        return None
    ended = int(v.get("ExecMainExitTimestampMonotonic") or 0)
    return {"ok": v.get("Result") == "success",
            "age": round(time.monotonic() - ended / 1e6) if ended else None}


def _disk() -> dict:
    from .host_health import grade_stats
    from .system_health import host_stats
    st = host_stats()
    full = max(st["disks"], key=lambda d: d.get("pct") or 0)
    return {"status": grade_stats(st)["signals"]["disk"]["status"], "mount": full["mount"],
            "pct": full["pct"], "free": full["avail_gb"]}


def _facts(nonce: str, _q: dict) -> dict:
    return {"role": su.node_role(), "now": time.time(), "revision": _part(_revision),
            "keys": _part(_keys, nonce), "vault": _part(_vault), "cert": _part(_certificate),
            "services": _part(_services), "copy": _part(_copy_age), "disk": _part(_disk)}


def _has_value(_nonce: str, q: dict) -> dict:
    token = q.get("token")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token):
        raise BadRequest("bad test value")
    return {"found": db.session.query(HaDrill.id).filter_by(token=token).first() is not None}


def file_sample(nonce: str, count: int, settled: float = SETTLED_S) -> dict:
    """``{"files": {name hash: content hash}, "whole": bool}`` of data/.

    Both nodes choose by the same rule (lowest hash of nonce and name), so no
    path travels in either direction and none can point outside the folder.
    Links are not followed."""
    root = (su.APP_DIR / "data").resolve()
    seed, now, end = nonce.encode(), time.time(), time.monotonic() + WALK_S
    found, seen, whole = [], 0, True
    for base, dirs, names in os.walk(root):
        rel = os.path.relpath(base, root)
        rel = "" if rel == "." else rel + "/"
        dirs[:] = [d for d in dirs
                   if not any("/" + left in "/%s%s/" % (rel, d) for left in NOT_COPIED)]
        for name in names:
            seen += 1
            try:
                st = os.lstat(os.path.join(base, name))
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_size <= FILE_MAX and now - st.st_mtime >= settled:
                key = hashlib.sha256(seed + os.fsencode(rel + name)).hexdigest()
                found.append((key, os.path.join(base, name)))
        if seen >= WALK_MAX or time.monotonic() > end:
            whole = False
            break
    out = {}
    for key, path in heapq.nsmallest(count, found):
        try:
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as fh:
                out[key] = hashlib.sha256(seed + fh.read(FILE_MAX + 1)).hexdigest()
        except OSError:
            out[key] = ""
    return {"files": out, "whole": whole}


def reach_devices() -> dict:
    """Which devices answer on their management port from THIS node. Only the
    connection is opened: no login, nothing is sent."""
    from ..models import Appliance
    q = Appliance.query.filter(Appliance.maintenance.is_(False)).order_by(Appliance.id)
    rows = [(a.id, a.host, a.port or 443) for a in q.limit(MAX_DEVICES)]

    def up(row):
        try:
            socket.create_connection(row[1:], timeout=DEVICE_TIMEOUT).close()
            return True
        except (OSError, UnicodeError, OverflowError):
            return False

    with ThreadPoolExecutor(DEVICE_THREADS) as pool:
        return {"up": [r[0] for r, good in zip(rows, pool.map(up, rows)) if good],
                "asked": [r[0] for r in rows], "total": q.count()}


_OPS = {
    "facts": _facts,
    "value": _has_value,
    "files": lambda nonce, _q: file_sample(nonce, SAMPLE_ANSWER),
    "devices": lambda _nonce, _q: reach_devices(),
}


# ---------------------------------------------------------------------------
# the primary's side
# ---------------------------------------------------------------------------
class NoAnswer(Exception):
    """The standby gave no usable answer. ``check`` is the one that carries it."""

    def __init__(self, state: str, text: str, todo: str = "", check: str = "answer", **args):
        super().__init__(text)
        self.state, self.text, self.todo, self.check, self.args_ = state, text, todo, check, args


def ask(host: str, op: str, timeout: float = 30, **more) -> dict:
    nonce = secrets.token_hex(16)
    data = json.dumps({"op": op, "nonce": nonce, **more}).encode("utf-8")
    sent = time.time()
    status, raw, _secure = nsec.peer_post(host, PEER_PATH, data, timeout=timeout)
    if status is None:
        raise NoAnswer(FAILED, N_("The standby does not answer: %(why)s."),
                       N_("Check that the standby is switched on and that port 8443 is open between "
                          "the two nodes."), why=nsec.unreachable_detail(host))
    if status == 503 and b"identity key" in raw:
        raise NoAnswer(FAILED, N_("The standby cannot read the stored passwords: its key is missing "
                                  "or different."),
                       N_("Copy FERNET_KEY from the .env file of the primary to the standby and "
                          "restart SATOM there. Without it the standby cannot log in to any device."),
                       check="secrets")
    if status == 403:
        raise NoAnswer(FAILED, N_("The standby refuses the signature of this node."),
                       N_("Compare the clocks of both nodes: more than 2 minutes apart is refused. "
                          "If they agree, the standby is not a copy of this database."))
    if status == 400:
        raise NoAnswer(FAILED, N_("The standby did not accept the question."),
                       N_("Check that the data folder of the standby can be written and run the "
                          "drill again."))
    if status >= 500:
        raise NoAnswer(FAILED, N_("SATOM on the standby answers with an error (%(status)s)."),
                       N_("Run \"satom get service status\" on the standby."), status=status)
    try:
        env = json.loads(raw)
        body = env["body"]
        good = hmac.compare_digest(str(env["mac"]).encode(), _seal(nonce, body).encode())
        out = json.loads(body)
    except (ValueError, KeyError, TypeError):
        raise NoAnswer(UNKNOWN, N_("The standby does not know the drill (answer %(status)s): it runs "
                                   "an older version of SATOM."),
                       N_("Update SATOM on the standby and run the drill again."),
                       status=status) from None
    if not good or not isinstance(out, dict):
        raise NoAnswer(FAILED, N_("The answer is not signed by the standby."),
                       N_("Check the address of the standby on the High Availability page: another "
                          "machine may be answering."))
    return out | {"_nonce": nonce, "_middle": (sent + time.time()) / 2}


class _Checks(list):
    def add(self, key: str, state: str, text: str, todo: str = "", extra: dict | None = None,
            **args) -> None:
        self.append({"key": key, "state": state, "text": text, "todo": todo, "args": args}
                    | (extra or {}))

    def judge(self, key: str, fn, *args) -> None:
        """A check that cannot be judged is shown as not checked."""
        try:
            fn(self, *args)
        except NoAnswer as exc:
            self.add(key, UNKNOWN if exc.state == UNKNOWN else WARN, exc.text, exc.todo, **exc.args_)
        except Exception:  # noqa: BLE001
            db.session.rollback()
            self.add(key, UNKNOWN, N_("The answer of the standby does not say it."))


def _judge_replica(c, f, host):
    from . import cluster
    if f["role"] == "primary":
        return c.add("replica", FAILED, N_("Both nodes are primary: each one writes its own database."),
                     N_("Stop SATOM on the node that must not be primary now, before the two "
                        "databases differ more. Then follow the way back on the switch page."))
    if f["role"] != "standby":
        return c.add("replica", UNKNOWN, N_("The standby cannot read its own database."))
    rows = cluster.replication()["senders"]
    # Behind address translation the database sees another address: a single copy is the standby.
    row = next((r for r in rows if r["client_addr"] == host), rows[0] if len(rows) == 1 else None)
    if row is None or row["state"] != "streaming":
        return c.add("replica", FAILED, N_("The standby is not receiving the database."),
                     N_("Run \"satom diagnose peer\" on both nodes: the copy of the database is "
                        "stopped."))
    lag = row["lag_bytes"]
    if lag is None:
        return c.add("replica", UNKNOWN, N_("The database copy runs, its delay is not known."))
    c.add("replica", WARN if lag > LAG_WARN else OK,
          N_("The database copy runs and is %(kb)s KB behind."),
          N_("Wait a few minutes and run the drill again. If it stays behind, check the network "
             "between the nodes.") if lag > LAG_WARN else "", kb=round(lag / 1024))


def _judge_value(c, host, row):
    row.token = secrets.token_hex(32)
    db.session.commit()
    start, pause = time.monotonic(), 0.2
    while not ask(host, "value", timeout=10, token=row.token)["found"]:
        if time.monotonic() - start > VALUE_WAIT_S:
            return c.add("value", FAILED,
                         N_("A value written here did not arrive at the standby in %(s)s seconds."),
                         N_("Data written now would be lost in a switch. Check the database copy."),
                         s=int(VALUE_WAIT_S))
        time.sleep(pause)
        pause = min(pause * 1.5, 1.0)
    ms = round((time.monotonic() - start) * 1000)
    c.add("value", WARN if ms > VALUE_SLOW_MS else OK,
          N_("A value written here arrived at the standby after %(ms)s ms."),
          N_("That is slow: the last seconds of work would be lost in a switch.")
          if ms > VALUE_SLOW_MS else "", ms=ms)


def _judge_code(c, f):
    mine, theirs = _revision(), f["revision"]
    if mine["database"] != theirs["database"]:
        return c.add("code", FAILED, N_("The database structure is not the same on both nodes."),
                     N_("The standby has an old copy of the database. Check the database copy."))
    known = mine["sha"] and theirs["sha"]
    if (mine["sha"] != theirs["sha"]) if known else (mine["version"] != theirs["version"]):
        return c.add("code", FAILED, N_("The standby runs SATOM %(theirs)s, this node %(mine)s."),
                     N_("Bring the standby to the same version under Software Update."),
                     theirs="%s %s" % (theirs["version"], theirs["sha"][:9]),
                     mine="%s %s" % (mine["version"], mine["sha"][:9]))
    c.add("code", OK, N_("Both nodes run SATOM %(v)s with the same database structure."),
          v=mine["version"])


def _judge_secrets(c, f):
    mine, theirs = _keys(f["_nonce"]), f["keys"]
    if not mine["stored"]:
        return c.add("secrets", UNKNOWN, N_("This node has no key for the stored passwords."))
    if not hmac.compare_digest(mine["stored"], theirs["stored"]):
        return c.add("secrets", FAILED, N_("The standby has another key for the stored passwords."),
                     N_("Copy FERNET_KEY from the .env file of the primary to the standby and "
                        "restart SATOM there. Without it the standby cannot log in to any device."))
    if not hmac.compare_digest(mine["session"], theirs["session"]):
        return c.add("secrets", WARN, N_("The standby can read the stored passwords, but its "
                                         "SECRET_KEY is different."),
                     N_("After a switch everybody must log in again. Use the same SECRET_KEY in the "
                        ".env file of both nodes."))
    c.add("secrets", OK, N_("The standby has the same key and can read the stored passwords."))


def _judge_vault(c, f):
    v = f["vault"]
    if not v["used"]:
        return c.add("vault", OK, N_("No external vault is used."))
    if v["ok"]:
        return c.add("vault", OK, N_("The standby reaches the vault and can log in to it."))
    c.add("vault", FAILED, N_("The vault is locked (sealed).") if v["sealed"]
          else N_("The standby cannot use the vault."),
          N_("Test the vault connection on the standby and allow its address there."))


def _judge_copy(c, f):
    v = f["copy"]
    if v is None:
        return c.add("copy", UNKNOWN, N_("The standby has no timed copy of the data folder. In a "
                                         "container installation the folder is not copied at all."),
                     N_("After a switch, backups and reports of the old primary stay on the old "
                        "primary."))
    if v["age"] is None:
        return c.add("copy", UNKNOWN, N_("The time of the last copy is not known: it is running now "
                                         "or did not run since the start of the standby."))
    minutes = round(v["age"] / 60)
    if not v["ok"] or v["age"] > COPY_FAIL_S:
        return c.add("copy", FAILED, N_("The last copy of the data folder failed or is too old "
                                        "(%(m)s minutes ago)."),
                     N_("Run \"satom diagnose peer\" on the standby."), m=minutes)
    c.add("copy", WARN if v["age"] > COPY_WARN_S else OK,
          N_("The data folder was copied %(m)s minutes ago."),
          N_("It should run every 5 minutes. Run \"satom diagnose peer\" on the standby.")
          if v["age"] > COPY_WARN_S else "", m=minutes)


def _judge_files(c, host):
    theirs = ask(host, "files", timeout=45)
    # Settled for longer here: a file on the edge must not look missing there.
    mine = file_sample(theirs["_nonce"], SAMPLE, SETTLED_S + 300)
    whole = mine["whole"] and theirs["whole"]
    mine = {k: v for k, v in mine["files"].items() if v and (whole or k in theirs["files"])}
    if not mine:
        return c.add("files", UNKNOWN, N_("There was no file to compare."))
    same = sum(1 for k, v in mine.items() if theirs["files"].get(k) == v)
    if same == len(mine):
        return c.add("files", OK, N_("%(n)s files chosen at random are the same on both nodes."), n=same)
    c.add("files", FAILED if same * 2 < len(mine) else WARN,
          N_("%(bad)s of %(n)s files chosen at random are missing or different on the standby."),
          N_("Check the copy of the data folder: \"satom diagnose peer\" on the standby."),
          bad=len(mine) - same, n=len(mine))


def _judge_cert(c, f):
    v = f["cert"]
    if v["days"] is None:
        return c.add("cert", UNKNOWN, N_("The standby cannot read its certificate."))
    todo = N_("Renew the certificate of the standby under Settings › Node TLS.")
    if v["days"] < 0:
        return c.add("cert", FAILED, N_("The certificate of the standby is expired."), todo)
    if not v["covers"]:
        return c.add("cert", WARN, N_("The certificate of the standby is not valid for %(names)s."),
                     N_("Browsers show a warning after a switch. Install a certificate with this "
                        "name on the standby."), names=", ".join(v["missing"]))
    c.add("cert", WARN if v["days"] < 14 else OK,
          N_("The certificate of the standby is valid for %(d)s more days."),
          todo if v["days"] < 14 else "", d=v["days"])


def _judge_clock(c, f):
    diff = abs(f["now"] - f["_middle"])
    c.add("clock", FAILED if diff > CLOCK_FAIL_S else WARN if diff > CLOCK_WARN_S else OK,
          N_("The clocks of the two nodes differ by %(s)s seconds."),
          N_("Correct the time service (NTP) of the node with the wrong time.")
          if diff > CLOCK_WARN_S else "", s=round(diff, 1))


def _judge_services(c, f):
    v = f["services"]
    if v is None:
        return c.add("services", UNKNOWN, N_("The services of a container installation cannot be read "
                                             "from here."),
                     N_("Look at them on the standby: satom-docker ps."))
    gone = sorted(u for u, s in v["units"].items() if s in ("not installed", "failed"))
    if not v["promote"]:
        gone.append(PROMOTE_SCRIPT.name)
    if gone:
        return c.add("services", FAILED, N_("Missing or failed on the standby: %(names)s."),
                     N_("Run \"satom get service status\" on the standby."), names=", ".join(gone))
    idle = sorted(u for u, s in v["units"].items() if s != "active")
    if idle:
        return c.add("services", UNKNOWN, N_("Installed but not running now: %(names)s. Only a real "
                                             "switch shows whether they start."), names=", ".join(idle))
    c.add("services", OK, N_("All services are installed and running on the standby."))


def _judge_disk(c, f):
    v = f["disk"]
    state = {"ok": OK, "warn": WARN, "crit": FAILED}.get(v["status"], UNKNOWN)
    c.add("disk", state, N_("The fullest disk of the standby (%(mount)s) is %(pct)s%% full, "
                            "%(free)s GB are free."),
          "" if state == OK else N_("Free some space on the standby."),
          mount=v["mount"], pct=v["pct"], free=v["free"])


def _judge_devices(c, host):
    theirs, mine = ask(host, "devices"), reach_devices()
    asked = set(mine["up"]) & set(theirs["asked"])
    lost = sorted(asked - set(theirs["up"]))
    if not asked:
        return c.add("devices", UNKNOWN, N_("No device answers this node, so there is nothing to "
                                            "compare."))
    if lost:
        return c.add("devices", FAILED if len(lost) == len(asked) else WARN,
                     N_("%(n)s of %(all)s devices answer here but not from the standby."),
                     N_("Allow the address of the standby on these devices (trusted hosts) and on the "
                        "firewall between them."), n=len(lost), all=len(asked), extra={"devices": lost})
    more = mine["total"] - len(asked)
    c.add("devices", OK, N_("%(n)s devices answer from the standby too. Not compared: %(more)s.")
          if more else N_("All %(n)s devices answer from the standby too."),
          n=len(asked), **({"more": more} if more else {}))


def verdict(checks: list) -> str:
    """ok | warn | failed | unproven. Unproven is not proven: nothing failed,
    and something a take-over needs could not be checked."""
    states = {c["key"]: c["state"] for c in checks}
    if FAILED in states.values():
        return FAILED
    if any(states.get(k, UNKNOWN) == UNKNOWN for k in CORE):
        return UNPROVEN
    return WARN if WARN in states.values() else OK


# ---------------------------------------------------------------------------
# running a drill
# ---------------------------------------------------------------------------
class Refused(ValueError):
    pass


def refusal() -> str:
    """Why no drill can start on this node now, or ""."""
    if ha_perf.on():
        return N_("In High performance there is nothing to test: the other server takes over by itself.")
    if su.ha_mode() != "ha" or not su.peer_nodes():
        return N_("This is a single node: there is no standby to test.")
    role = su.node_role()
    if role == "standby":
        return N_("This is the standby. Start the drill on the primary node.")
    if role != "primary":
        return N_("The database does not say whether this node is the primary.")
    if HaDrill.query.filter(HaDrill.kind == HaDrill.DRILL, HaDrill.state == RUNNING,
                            HaDrill.started_at > datetime.utcnow() - RUN_MAX).first():
        return N_("A drill is running now.")
    return ""


def start(by: str) -> HaDrill:
    why = refusal()
    if why:
        raise Refused(why)
    for row in HaDrill.query.filter_by(kind=HaDrill.DRILL, state=RUNNING).all():
        _close(row, [{"key": "answer", "state": FAILED, "todo": "", "args": {},
                      "text": N_("The drill stopped before its end.")}])
    # shortcut: one standby (the product's HA pair), one drill per standby when there are more
    row = HaDrill(kind=HaDrill.DRILL, state=RUNNING, node=su.this_node_name(),
                  peer=su.peer_nodes()[0]["name"], started_by=by)
    db.session.add(row)
    db.session.commit()
    return row


def plain(check: dict) -> str:
    """One check in English, for the job and the alert."""
    text = check["text"] % check["args"] if check["args"] else check["text"]
    return "%s: %s" % (TITLES[check["key"]], text)


def _close(row: HaDrill, checks: list) -> None:
    order = list(TITLES)
    row.checks_json = json.dumps(sorted(checks, key=lambda c: order.index(c["key"])))
    row.state = verdict(checks)
    row.ended_at = datetime.utcnow()
    db.session.commit()


def run(row_id: int) -> HaDrill:
    """Every check of one started drill. Never raises for what the standby does
    or does not say; the row always ends."""
    from . import job_progress
    row = db.session.get(HaDrill, row_id)
    host = next((n["host"] for n in su.peer_nodes() if n["name"] == row.peer), "")
    c = _Checks()
    try:
        job_progress.step("Asking the standby %s" % row.peer, 10)
        f = ask(host, "facts")
        c.add("answer", OK, N_("The standby answers and proves who it is."))
        c.judge("replica", _judge_replica, f, host)
        job_progress.step("Waiting for the test value on the standby", 25)
        c.judge("value", _judge_value, host, row)
        job_progress.step("Comparing version, keys, certificate and services", 50)
        for key, fn in (("code", _judge_code), ("secrets", _judge_secrets), ("vault", _judge_vault),
                        ("copy", _judge_copy), ("cert", _judge_cert), ("clock", _judge_clock),
                        ("services", _judge_services), ("disk", _judge_disk)):
            c.judge(key, fn, f)
        job_progress.step("Comparing files", 65)
        c.judge("files", _judge_files, host)
        job_progress.step("Opening a connection to every device from both nodes", 80)
        c.judge("devices", _judge_devices, host)
        c.add("licence", OK, N_("SATOM needs no licence of its own: nothing to move."))
    except NoAnswer as exc:
        c.add(exc.check, exc.state, exc.text, exc.todo, **exc.args_)
        for key in TITLES:
            if key != exc.check:
                c.add(key, UNKNOWN, exc.text, **exc.args_)
    except Exception as exc:  # noqa: BLE001
        from ..errors import log_exception
        db.session.rollback()
        log_exception(exc, context="ha_drill.run")
        c.append({"key": "answer", "state": FAILED, "todo": "", "args": {},
                  "text": N_("The drill stopped before its end.")})
    _close(row, c)
    for x in row.checks:
        job_progress.step(plain(x), 95, ok=x["state"] != FAILED)
    return row


def start_job(by: str, app) -> str:
    """The drill as a job of the Jobs page; returns the job id."""
    from . import jobs
    row = start(by)
    rid = row.id
    job = jobs.create_job("ha_drill", "Failover drill: %s to %s" % (row.node, row.peer), by=by,
                          meta={"drill_id": rid}, cancelable=False)

    def worker(app_, job_id):
        from . import job_progress
        job_progress.bind(job_progress.JobSink(job_id, exclusive=False))
        try:
            job_progress.keep()
            with app_.app_context():
                state = run(rid).state
                if state in (FAILED, UNPROVEN):
                    jobs.finish_error(job_id, "Drill %s: see High Availability › Failover drill" % state)
                return {"state": state}
        finally:
            job_progress.unbind()

    jobs.run_async(app, job["id"], worker)
    return job["id"]


# ---------------------------------------------------------------------------
# schedule, limit, alerts
# ---------------------------------------------------------------------------
def limit_days() -> int:
    try:
        return max(2, min(400, int(ss.get_str(K_LIMIT, "") or DEFAULT_LIMIT)))
    except ValueError:
        return DEFAULT_LIMIT


def schedule_row():
    from ..models import ScheduledAction
    return ScheduledAction.query.filter_by(action=ACTION).order_by(ScheduledAction.id).first()


def set_schedule(on: bool, days: int) -> None:
    """Switch the automation on or off (made again if somebody deleted it) and
    keep the limit. Its day and hour are edited under System Automations."""
    from ..models import ScheduledAction
    from . import system_automations as auto
    from .scheduler import compute_next_run
    if not 2 <= days <= 400:
        raise ValueError(N_("Write a number of days between 2 and 400."))
    ss.set_str(K_LIMIT, days)
    row = schedule_row()
    if row is None and on:
        key, name, kind, sched, params, product = next(p for p in auto.SEED_PLAN if p[0] == ACTION)
        row = ScheduledAction(name=name, scope="admin", product=product, action=key, targets="[]",
                              params=json.dumps(params), schedule_kind=kind, schedule=json.dumps(sched),
                              enabled=False, catch_up=True, created_by=auto.SEED_AUTHOR)
        db.session.add(row)
    if row is not None and row.enabled != on:
        row.enabled = on
        if on:
            row.next_run = compute_next_run(row.schedule_kind, row.schedule_dict, tz=ss.tz_name())
    db.session.commit()


def _drills():
    return HaDrill.query.filter_by(kind=HaDrill.DRILL).order_by(HaDrill.started_at.desc(),
                                                               HaDrill.id.desc())


def last_proven() -> HaDrill | None:
    return _drills().filter(HaDrill.state.in_((OK, WARN))).first()


def alert_findings(now: datetime | None = None) -> tuple[list[dict], list[str]]:
    """(findings, keys that are fine again) for the alert engine. Told again
    after a week, not every few hours: a drill is monthly work."""
    if su.ha_mode() != "ha" or su.node_role() != "primary":
        return [], []
    from . import alerts
    now = now or datetime.utcnow()
    out = []
    last = _drills().filter(HaDrill.state != RUNNING).first()
    if last is not None and last.state in (FAILED, UNPROVEN):
        why = FAILED if last.state == FAILED else UNKNOWN
        out.append({"key": KEY_FAILED, "severity": alerts.SEV_WARNING,
                    "title": "Failover drill failed: the standby may not take over",
                    "detail": "\n".join([plain(x) for x in last.checks if x["state"] == why][:5])})
    row, proven = schedule_row(), last_proven()
    first = proven or _drills().order_by(None).order_by(HaDrill.started_at).first()
    if row is not None and row.enabled and first is not None \
            and now - first.started_at > timedelta(days=limit_days()):
        out.append({"key": KEY_OLD, "severity": alerts.SEV_WARNING,
                    "title": "Failover drill too old: no proof that the standby can take over",
                    "detail": "Last proven drill: %s. The limit is %d days."
                              % (proven.started_at.strftime("%Y-%m-%d") if proven else "never",
                                 limit_days())})
    fine = sorted({KEY_FAILED, KEY_OLD} - {f["key"] for f in out})
    told = alerts._load_state()
    out = [f for f in out if not alerts._in_cooldown(told, f["key"], 7 * 24)]
    return out, fine


# ---------------------------------------------------------------------------
# what the pages show
# ---------------------------------------------------------------------------
def shown(row: HaDrill | None) -> list[dict]:
    """The checks of a drill in the reader's language, with the names of the
    devices the reader may see; the others are only counted."""
    if row is None:
        return []
    from ..models import Appliance, visible_appliances

    def say(text, args):
        return gettext(text, **args) if text else ""

    out = []
    for c in row.checks:
        ids = c.get("devices") or []
        names = [a.name for a in visible_appliances(Appliance.query.filter(Appliance.id.in_(ids)))] \
            if ids else []
        out.append({"title": gettext(TITLES[c["key"]]), "state": c["state"],
                    "text": say(c["text"], c["args"]), "todo": say(c["todo"], {}),
                    "devices": sorted(names), "hidden": len(ids) - len(names)})
    return out


def history(limit: int = 50) -> list[HaDrill]:
    return HaDrill.query.order_by(HaDrill.started_at.desc(), HaDrill.id.desc()).limit(limit).all()


def record_switch(old: str, new: str, when: datetime | None, minutes, good: bool, note: str,
                  by: str) -> HaDrill:
    """The result of a switch people did. SATOM itself starts nothing."""
    names = {su.this_node_name()} | {n["name"] for n in su.peer_nodes()}
    if old not in names or new not in names or old == new:
        raise ValueError(N_("Choose two different nodes."))
    if when is None or when > datetime.utcnow() + timedelta(minutes=5):
        raise ValueError(N_("Write when the switch started. It cannot be in the future."))
    if not str(minutes).isdigit() or not 1 <= int(minutes) <= 10080:
        raise ValueError(N_("Write how many minutes the switch took."))
    row = HaDrill(kind=HaDrill.SWITCH, state=OK if good else FAILED, node=old, peer=new, started_by=by,
                  started_at=when, ended_at=when + timedelta(minutes=int(minutes)), note=note.strip()[:2000])
    db.session.add(row)
    db.session.commit()
    return row
