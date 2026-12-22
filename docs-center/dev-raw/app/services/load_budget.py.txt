"""Capacity & load: the limits that keep SATOM and its appliances inside their resources.

The limits added on 2026-12-05 (jobs at once, job backlog, REST calls per
appliance, longest appliance answer) were .env numbers whose code defaults fit
ONE host: 4 vCPU, 4 GB, a handful of appliances. A smaller or bigger node, or
200 appliances instead of 6, needs other numbers, and nothing told the admin
which or why. This module is that answer, shown in Settings -> Capacity & load:

* every limit with its saved value, the value this process runs with, and the
  value this host's CPU, RAM, Postgres and appliance count recommend;
* checks that the combination fits (Postgres connections, pool, RAM, how many
  REST calls one appliance can receive from SATOM at once);
* live load (jobs, sessions, connections) and ``satom_load_*`` series written
  on every metrics pass, so the load has a history next to the limits.

Precedence per limit: app setting (this page) > .env > code default. Limits
marked ``restart`` are read once per process by :func:`apply` (create_app);
``live`` ones are read on use. Web workers, threads and the database pool are
read by gunicorn / SQLAlchemy before any setting exists: they stay in .env and
the page shows their recommended value and the command to change them.
"""
from __future__ import annotations

import os

#: Total REST calls one appliance should receive from SATOM at once (all
#: processes). Fortinet publishes no figure; a FortiWeb-VM's management plane
#: slows with more than a handful of parallel calls (clients/base.py).
DEFAULT_APPLIANCE_BUDGET = 10
#: Postgres connections kept free for the reconciler, replication, psql, vacuum.
PG_RESERVE = 15
#: Share of RAM SATOM's own processes may take; the rest is Postgres, Redis,
#: VictoriaMetrics, nginx and the page cache.
RAM_SHARE = 0.5
#: Fallback per-process RSS when it cannot be measured (measured 2026-12-06 on
#: a1: 185 MB per web worker and the scheduler).
RSS_FALLBACK_MB = 200
#: Concurrent connections nginx lets into /api/v1 (installer, all clients).
NGINX_API_CONN = 16

KNOBS = (
    {"key": "device.appliance_budget", "env": None, "default": DEFAULT_APPLIANCE_BUDGET,
     "lo": 1, "hi": 64, "unit": "calls", "applies": "live",
     "label": "REST calls one appliance may receive from SATOM at once",
     "why": "The target the per-process value below is sized from. Lower it for a "
            "small VM appliance whose GUI slows during syncs; raise it for a "
            "hardware appliance."},
    {"key": "device.host_concurrency", "env": "FORTINET_HOST_CONCURRENCY", "default": 4,
     "lo": 1, "hi": 16, "unit": "calls", "applies": "restart",
     "label": "REST calls in flight to one appliance, per process",
     "why": "Every SATOM process (each web worker and the scheduler) has its own; "
            "one appliance can receive processes x this value at once."},
    {"key": "api.device_concurrency", "env": "SATOM_API_DEVICE_CONCURRENCY", "default": 2,
     "lo": 1, "hi": 20, "unit": "sessions", "applies": "live",
     "label": "API sessions to one appliance (all processes)",
     "why": "Live reads and direct writes through /api/v1. Over it the API answers "
            "429 device_busy at once instead of making the caller wait."},
    {"key": "jobs.max_running", "env": "SATOM_MAX_JOBS", "default": 4,
     "lo": 1, "hi": 16, "unit": "jobs", "applies": "restart",
     "label": "Jobs running at once, per process",
     "why": "Each running job holds a database connection and appliance calls. "
            "Sized as database pool - request threads - 3 spare."},
    {"key": "jobs.backlog_max", "env": "SATOM_JOB_BACKLOG_MAX", "default": 32,
     "lo": 4, "hi": 512, "unit": "jobs", "applies": "restart",
     "label": "Jobs running + queued per process before the API answers 429",
     "why": "8 x jobs at once. Over it, job-starting API calls answer "
            "429 job_queue_full with Retry-After instead of queueing in silence."},
    {"key": "metrics.scrape_workers", "env": None, "default": 8,
     "lo": 1, "hi": 32, "unit": "threads", "applies": "live",
     "label": "Appliances scraped in parallel (metrics pass, every 3 min)",
     "why": "Never more than the appliances, at most 2 per vCPU."},
    {"key": "device.body_max_s", "env": "SATOM_DEVICE_BODY_MAX_S", "default": 300,
     "lo": 30, "hi": 3600, "unit": "s", "applies": "restart",
     "label": "Longest appliance answer",
     "why": "An answer still arriving after this is abandoned, so a stuck appliance "
            "releases its queue. Raise it only for very large backups over slow links."},
    {"key": "device.lock_max_wait_s", "env": "SATOM_DEVICE_LOCK_MAX_WAIT_S", "default": 1800,
     "lo": 60, "hi": 7200, "unit": "s", "applies": "restart",
     "label": "Longest a job waits for an appliance another job is writing to",
     "why": "After it the waiting job fails with a clear message instead of "
            "waiting forever behind a long write."},
)
_BY_KEY = {k["key"]: k for k in KNOBS}


# -- values ------------------------------------------------------------------

def _int(raw) -> int | None:
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return None


def _clamp(k: dict, v: int) -> int:
    return max(k["lo"], min(k["hi"], v))


def saved(key: str) -> int | None:
    """The value saved on this page, or None (unset or unreadable)."""
    try:
        from ..models import AppSetting
        v = _int(AppSetting.get(key))
    except Exception:  # noqa: BLE001 -- no DB (CLI, tests): .env and default rule
        return None
    return None if v is None else _clamp(_BY_KEY[key], v)


def configured(key: str) -> int:
    """Saved value > .env > code default, clamped to the knob's range."""
    k = _BY_KEY[key]
    v = saved(key)
    if v is None and k["env"]:
        v = _int(os.environ.get(k["env"]))
    return _clamp(k, v if v is not None else k["default"])


def _running() -> dict:
    """What this process runs with now (``restart`` knobs differ from the saved
    value until the services restart)."""
    from ..clients import base
    from . import job_progress, jobs
    return {
        "device.host_concurrency": base._HOST_CONCURRENCY,
        "jobs.max_running": jobs.MAX_RUNNING,
        "jobs.backlog_max": jobs.MAX_BACKLOG,
        "device.body_max_s": int(base._BODY_MAX_S),
        "device.lock_max_wait_s": int(job_progress.LOCK_MAX_WAIT_S),
    }


def apply() -> dict:
    """Load the saved ``restart`` knobs into this process. Called once from
    create_app(), before any job starts: resizing the job semaphore later would
    strand the threads holding slots of the old one. Unsaved knobs keep the
    value .env gave the module at import."""
    import threading
    from ..clients import base
    from . import job_progress, jobs
    done = {}
    for key in ("device.host_concurrency", "jobs.max_running", "jobs.backlog_max",
                "device.body_max_s", "device.lock_max_wait_s"):
        v = saved(key)
        if v is None:
            continue
        done[key] = v
        if key == "device.host_concurrency":
            base._HOST_CONCURRENCY = v
        elif key == "jobs.max_running":
            jobs.MAX_RUNNING = v
            jobs._SLOTS = threading.BoundedSemaphore(v)
        elif key == "jobs.backlog_max":
            jobs.MAX_BACKLOG = v
        elif key == "device.body_max_s":
            base._BODY_MAX_S = float(v)
        else:
            job_progress.LOCK_MAX_WAIT_S = float(v)
    return done


# -- the host ----------------------------------------------------------------

def _rss_mb() -> int:
    """Average RSS of this node's SATOM worker processes (gunicorn workers and
    the scheduler; the gunicorn master is too small to count)."""
    uid, sizes = os.getuid(), []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            if os.stat(f"/proc/{pid}").st_uid != uid:
                continue
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmd = fh.read()
            if b"gunicorn" not in cmd and b"scheduler_runtime" not in cmd:
                continue
            with open(f"/proc/{pid}/status") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        mb = int(line.split()[1]) // 1024
                        if mb >= 64:
                            sizes.append(mb)
                        break
        except (OSError, ValueError):
            continue
    return round(sum(sizes) / len(sizes)) if sizes else RSS_FALLBACK_MB


def _pg_max() -> int | None:
    try:
        from sqlalchemy import text
        from ..extensions import db
        if db.engine.dialect.name != "postgresql":
            return None
        return int(db.session.execute(text("SHOW max_connections")).scalar())
    except Exception:  # noqa: BLE001
        return None


def _env_or(name: str, default: int) -> int:
    v = _int(os.environ.get(name))
    return v if v and v > 0 else default


def host() -> dict:
    from . import system_health
    hs = system_health.host_stats()
    try:
        from ..models import Appliance
        devices = Appliance.query.count()
    except Exception:  # noqa: BLE001
        devices = 0
    return {
        "cpus": os.cpu_count() or 1,
        "mem_mb": hs.get("mem_total_mb") or 0,
        "mem_used_mb": hs.get("mem_used_mb"),
        # cpu_pct is the container's own; the load average is the hypervisor's.
        "cpu_pct": hs.get("cpu_pct"),
        "devices": devices,
        "rss_mb": _rss_mb(),
        "pg_max": _pg_max() or 100,
        "web_workers": _env_or("SATOM_WEB_WORKERS", 4),
        "web_threads": _env_or("SATOM_WEB_THREADS", 8),
        "pool": _env_or("SATOM_DB_POOL_SIZE", 10) + _env_or("SATOM_DB_MAX_OVERFLOW", 5),
    }


# -- the model ---------------------------------------------------------------

def recommend(h: dict, budget: int | None = None) -> dict:
    """Recommended values for host *h* and an appliance budget.

    Processes (web workers + the scheduler) are the smallest of three ceilings:
    vCPUs + 1 (gthread workers are I/O bound), what RAM_SHARE of RAM holds at
    the measured RSS, and what Postgres' max_connections holds at one pool per
    process plus PG_RESERVE. ``binding`` names the ceiling that decided, and
    ``pg_needed`` the max_connections the CPU ceiling would need."""
    budget = budget or DEFAULT_APPLIANCE_BUDGET
    cpu_p = h["cpus"] + 1
    ram_p = int(RAM_SHARE * h["mem_mb"] / max(1, h["rss_mb"])) if h["mem_mb"] else cpu_p
    pg_p = max(2, (h["pg_max"] - PG_RESERVE) // max(1, h["pool"]))
    procs = max(2, min(cpu_p, ram_p, pg_p))
    binding = ("cpu" if procs == cpu_p else "ram" if procs == ram_p else "postgres")
    workers = max(1, min(8, procs - 1))
    procs = workers + 1
    threads = 8
    jobs_at_once = max(1, min(16, h["pool"] - threads - 3))
    return {
        "web_workers": workers,
        "web_threads": threads,
        "binding": binding,
        "pg_needed": cpu_p * h["pool"] + PG_RESERVE,
        "device.appliance_budget": budget,
        "device.host_concurrency": max(1, min(16, budget // procs)),
        "api.device_concurrency": max(1, min(2, budget // 2)),
        "jobs.max_running": jobs_at_once,
        "jobs.backlog_max": jobs_at_once * 8,
        "metrics.scrape_workers": max(1, min(16, h["devices"] or 1, h["cpus"] * 2)),
        "device.body_max_s": 300,
        "device.lock_max_wait_s": 1800,
    }


def checks(v: dict, h: dict) -> list[dict]:
    """Does the combination fit the host? ``v`` = knob values + web_workers /
    web_threads. Each finding: level (error|warning|ok), text."""
    out = []
    procs = v["web_workers"] + 1
    pg_use = procs * h["pool"] + PG_RESERVE
    if pg_use > h["pg_max"]:
        out.append({"level": "error", "text":
                    f"Postgres can refuse connections: {procs} processes x {h['pool']} "
                    f"+ {PG_RESERVE} reserved = {pg_use} > max_connections {h['pg_max']}."})
    if v["web_threads"] + v["jobs.max_running"] > h["pool"]:
        out.append({"level": "warning", "text":
                    f"{v['web_threads']} request threads + {v['jobs.max_running']} jobs "
                    f"exceed the {h['pool']} database connections of a process: under "
                    "load, requests wait up to 10 s for a connection."})
    ram = procs * h["rss_mb"]
    if h["mem_mb"] and ram > 0.6 * h["mem_mb"]:
        out.append({"level": "warning", "text":
                    f"{procs} processes x {h['rss_mb']} MB = {ram} MB, over 60 % of "
                    f"{h['mem_mb']} MB RAM: Postgres and VictoriaMetrics lose their cache."})
    per_dev = procs * v["device.host_concurrency"]
    if per_dev > v["device.appliance_budget"]:
        out.append({"level": "warning", "text":
                    f"One appliance can receive {procs} processes x "
                    f"{v['device.host_concurrency']} = {per_dev} REST calls at once, over "
                    f"its budget of {v['device.appliance_budget']}."})
    if v["api.device_concurrency"] > v["device.appliance_budget"]:
        out.append({"level": "warning", "text":
                    "API sessions per appliance exceed the appliance budget."})
    if v["jobs.backlog_max"] < v["jobs.max_running"]:
        out.append({"level": "warning", "text":
                    "The job backlog is smaller than the jobs at once: the API refuses "
                    "work before the process is busy."})
    if v["web_workers"] * v["web_threads"] < NGINX_API_CONN:
        out.append({"level": "warning", "text":
                    f"nginx lets {NGINX_API_CONN} connections into /api/v1 but there are "
                    f"only {v['web_workers'] * v['web_threads']} request threads."})
    if (h.get("cpu_pct") or 0) >= 90:
        out.append({"level": "warning", "text":
                    f"CPU saturated now: {h['cpu_pct']:.0f} % of {h['cpus']} vCPU."})
    if not out:
        out.append({"level": "ok", "text": "The limits fit this host."})
    return out


#: Example nodes for the profile table: (name, vCPU, RAM MB, appliances).
PROFILES = (("Small", 2, 2048, 10), ("Standard", 4, 4096, 50),
            ("Large", 8, 8192, 200), ("X-Large", 16, 16384, 500))


def profiles(h: dict) -> list[dict]:
    out = []
    for name, cpus, mem, devices in PROFILES:
        hh = dict(h, cpus=cpus, mem_mb=mem, devices=devices, cpu_pct=None)
        out.append({"name": name, "cpus": cpus, "mem_mb": mem, "devices": devices,
                    **recommend(hh)})
    return out


# -- live load & history -----------------------------------------------------

def _gate_sessions() -> dict:
    """API sessions open per appliance id (device_gate's Redis sets)."""
    from . import cache, device_gate
    r = cache._redis_client()
    if r is None:
        return {}
    out = {}
    try:
        for key in r.scan_iter(match=device_gate._PREFIX + "*", count=200):
            key = key.decode() if isinstance(key, bytes) else key
            n = r.zcard(key)
            if n:
                out[key[len(device_gate._PREFIX):]] = int(n)
    except Exception:  # noqa: BLE001
        return {}
    return out


def _pg_connections() -> int | None:
    try:
        from sqlalchemy import text
        from ..extensions import db
        if db.engine.dialect.name != "postgresql":
            return None
        return int(db.session.execute(
            text("SELECT count(*) FROM pg_stat_activity")).scalar())
    except Exception:  # noqa: BLE001
        return None


def live() -> dict:
    from . import jobs
    act = jobs.list_jobs(limit=100000, active_only=True)
    running = sum(1 for j in act if j.get("status") == jobs.RUNNING)
    return {"jobs_running": running, "jobs_queued": len(act) - running,
            "pg_connections": _pg_connections(),
            "gate_sessions": _gate_sessions()}


def record() -> dict:
    """Write ``satom_load_*`` series (load and the limits it runs against).
    Never raises: the metrics pass names a failure instead of dying on it."""
    try:
        from . import vm_store
        node = os.uname().nodename
        lv = live()
        lines = [vm_store.line("satom_load_jobs", {"node": node, "state": "running"},
                               lv["jobs_running"]),
                 vm_store.line("satom_load_jobs", {"node": node, "state": "queued"},
                               lv["jobs_queued"])]
        if lv["pg_connections"] is not None:
            lines.append(vm_store.line("satom_load_pg_connections", {"node": node},
                                       lv["pg_connections"]))
        for app_id, n in lv["gate_sessions"].items():
            lines.append(vm_store.line("satom_load_api_sessions",
                                       {"node": node, "appliance_id": app_id}, n))
        for k in KNOBS:
            lines.append(vm_store.line("satom_load_limit", {"node": node, "knob": k["key"]},
                                       configured(k["key"])))
        res = vm_store.ingest(lines)
        return {"ok": bool(res.get("ok")), "series": len(lines),
                "detail": res.get("detail") or ""}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "series": 0, "detail": f"{type(exc).__name__}: {exc}"[:200]}


# -- the page ----------------------------------------------------------------

def state() -> dict:
    h = host()
    budget = configured("device.appliance_budget")
    rec = recommend(h, budget)
    run = _running()
    values = {k["key"]: configured(k["key"]) for k in KNOBS}
    knobs = []
    for k in KNOBS:
        key = k["key"]
        knobs.append({**k, "saved": saved(key), "value": values[key],
                      "running": run.get(key, values[key]),
                      "recommended": rec[key]})
    current = dict(values, web_workers=h["web_workers"], web_threads=h["web_threads"])
    return {"host": h, "knobs": knobs, "recommended": rec,
            "env_only": [
                {"name": "SATOM_WEB_WORKERS", "value": h["web_workers"],
                 "recommended": rec["web_workers"],
                 "label": "Web worker processes"},
                {"name": "SATOM_WEB_THREADS", "value": h["web_threads"],
                 "recommended": rec["web_threads"],
                 "label": "Request threads per web worker"}],
            "checks": checks(current, h),
            "checks_recommended": checks(dict(rec), h),
            "profiles": profiles(h),
            "live": live()}


def save(form) -> dict:
    """Save posted knobs. Empty clears the override (back to .env / default);
    a value outside the knob's range is an error and saves nothing for it."""
    from ..models import AppSetting, db
    saved_, cleared, errors = [], [], []
    for k in KNOBS:
        if k["key"] not in form:
            continue
        raw = (form.get(k["key"]) or "").strip()
        if raw == "":
            row = db.session.get(AppSetting, k["key"])
            if row is not None:
                db.session.delete(row)
                db.session.commit()
                cleared.append(k["key"])
            continue
        v = _int(raw)
        if v is None or not k["lo"] <= v <= k["hi"]:
            errors.append(f"{k['label']}: {raw!r} is not a whole number "
                          f"from {k['lo']} to {k['hi']}.")
            continue
        AppSetting.set(k["key"], str(v))
        saved_.append(k["key"])
    return {"saved": saved_, "cleared": cleared, "errors": errors,
            "restart": any(_BY_KEY[s]["applies"] == "restart" for s in saved_ + cleared)}


def reset() -> int:
    from ..models import AppSetting, db
    n = 0
    for k in KNOBS:
        row = db.session.get(AppSetting, k["key"])
        if row is not None:
            db.session.delete(row)
            n += 1
    db.session.commit()
    return n
