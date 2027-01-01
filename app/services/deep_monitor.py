"""Deep service + server monitors — the third Monitoring view.

Fleet health answers *is the box up and does it have headroom*. Metrics answers
*how many objects does it hold*. Neither answers the question an operator
actually asks at 03:00: **is the service still serving?**

Three probe families, each persisted as a time series, because the interesting
signal is almost never the current value — it is the value CHANGING:

``https``      Synthetic request against a server policy's published front-end.
               A 200 back from the VIP proves the whole chain at once: the
               interface is up, the policy is enabled, ``proxyd`` is listening
               and a backend answered. Records HTTP status, latency and the
               days left on the served TLS certificate.
``interface``  Fingerprint of every interface's ``name → ip/status``. You do not
               chart an IP address; you detect it moving. A sample whose
               fingerprint differs from its predecessor IS the event.
``proxyd``     FortiWeb's HTTP proxy daemon, read over the read-only CLI
               (``diagnose system top``). Grades the daemon ALONE — running or
               not, and whether its PID set changed, which is a silent restart
               no plain health check surfaces. The trended numbers are the
               megabytes of memory consumed and free, read from the ``Mem:``
               header of the same output; the daemon's own ``%VSZ`` is virtual
               size and is NOT reported as consumption (on fw6 the top eight
               processes sum to 240 % of RAM, because shared mappings are
               counted once per process).

**Parsing is deliberately separated from I/O.** ``parse_top``,
``iface_fingerprint``, ``classify_*`` and ``prune`` are network-free and unit
tested, because the appliances are frequently unreachable when this code is
edited (all four were down the day it was written) and a monitor that can only
be validated against a live box is a monitor that ships unvalidated.

Source-of-truth notes:

* ``interface`` reads the DEVICE CACHE (``device_objects``, refreshed by the
  hourly ``device_sync``), never the appliance. That keeps the page's contract —
  a page load never touches a device — and means drift is detected at harvest
  cadence. The sample carries the cache age so the operator can see the lag.
* ``proxyd`` is the only family that opens a socket to the appliance, and it
  does so through :mod:`app.services.ssh_ops`, whose ``assert_readonly`` refuses
  anything that is not ``get``/``show``/``diagnose``.
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta
from typing import Any

from . import thresholds as th

# Status vocabulary shared with the UI (worst-first ordering).
STATUS_ORDER = {"crit": 0, "error": 1, "warn": 2, "ok": 3, "unknown": 4}

KINDS = ("https", "interface", "cpu", "memory", "proxyd",
         "sessions", "policy_sessions", "throughput", "transactions",
         "licence", "tokens")

KIND_LABEL = {
    "https": "Service policy (HTTPS)",
    "interface": "Interface IP / link",
    "cpu": "Processor load",
    "memory": "Memory usage",
    "proxyd": "proxyd process",
    "sessions": "Concurrent sessions (box)",
    "policy_sessions": "Service sessions, latency & back-ends",
    "throughput": "HTTP throughput",
    "transactions": "HTTP transactions",
    "licence": "Licence headroom",
    "tokens": "FortiToken pool",
}

#: Which products each kind can actually measure. ONE map, consulted by the
#: runner, by discovery, by the baseline builder and by the form validator.
#:
#: This replaces four independent hardcodes (``API_PRODUCTS``, the "FortiWeb
#: only" branch in ``ensure_baseline``, the implicit fortiweb+fortiadc reach of
#: ``run_box``, and the absence of any check at all in ``apply_form``). Four
#: copies of a product rule is four chances to add a fifth product and cover it
#: in three places -- exactly how a probe ends up creatable from the form,
#: refused by the runner, and permanently red on the page.
#:
#: An EMPTY tuple means product-agnostic: ``https`` fires a synthetic request at
#: a URL and never speaks the appliance's API, so it works against anything that
#: serves HTTP -- including a device SATOM cannot otherwise read.
KIND_PRODUCTS = {
    # URL-based; touches no device API.
    "https":           (),
    # Reads the harvest cache. FortiAuthenticator is absent on purpose: its
    # REST surface (58 resources, censused 2026-08-05) exposes NO interface
    # resource, so there is nothing to cache and nothing to diff.
    "interface":       ("fortiweb", "fortiadc", "fortianalyzer", "fortigate"),
    # CPU/memory. FortiWeb and FortiADC answer `get system performance` over
    # the read-only CLI; FortiAuthenticator does NOT -- VERIFIED live on fac01
    # (v8.0.3 build0099, 2026-08-05): the CLI replies with the literal string
    # "No such command.", which parses to nothing and would have graded a
    # missing reading rather than erroring. FAC therefore reads REST instead
    # (see :func:`run_box`).
    # FortiAnalyzer answers `get system performance` too -- VERIFIED live on
    # faz02 (7.6.7, 2026-10-13) -- in an indented block layout of its own,
    # which :func:`parse_performance` reads (see ``_PERF_BLOCK``).
    # FortiGate reads REST too (``monitor/system/resource/usage``, see
    # :func:`_run_box_fgt`): its credential is an API token, not a CLI login.
    "cpu":             ("fortiweb", "fortiadc", "fortianalyzer",
                        "fortiauthenticator", "fortigate"),
    "memory":          ("fortiweb", "fortiadc", "fortianalyzer",
                        "fortiauthenticator", "fortigate"),
    # `diagnose system top` -- FortiWeb only (also "No such command." on fac01).
    "proxyd":          ("fortiweb",),
    # Runtime telemetry of what the box publishes: FortiWeb server policies and
    # FortiADC virtual servers (:func:`_adc_rows`).
    "sessions":        ("fortiweb", "fortiadc"),
    "policy_sessions": ("fortiweb", "fortiadc"),
    "throughput":      ("fortiweb", "fortiadc"),
    "transactions":    ("fortiweb",),
    # FortiAuthenticator runtime telemetry. An identity appliance has no
    # throughput to measure; what bounds it is how much of its LICENCE and its
    # token pool are consumed. Both come from one `systeminfo` call.
    "licence":         ("fortiauthenticator",),
    "tokens":          ("fortiauthenticator",),
}


def supports(kind: str, product: str | None) -> bool:
    """Can ``kind`` be measured on ``product``? Unknown kind -> False.

    An empty product tuple means "any device"; an unknown *product* is refused
    rather than assumed compatible, because a silently-attempted probe against
    the wrong product reports zeroes and a refusal reports the truth.
    """
    prods = KIND_PRODUCTS.get(kind)
    if prods is None:
        return False
    return (not prods) or ((product or "") in prods)


def products_for(kind: str) -> tuple:
    """Products supporting ``kind`` (empty tuple == every product)."""
    return tuple(KIND_PRODUCTS.get(kind) or ())

# Kinds that read the appliance's REST monitor API and never open an SSH
# session. Two consequences worth knowing:
#
#  * They keep reporting on an appliance whose *cmdb* is licence-locked.
#    VERIFIED on fw7 (2026-07-28): every cmdb read returns HTTP 423
#    ``-20010 The license of peer VM FortiWeb is not valid``, yet
#    ``status.systemresource``, ``policystatus`` and ``policytraffic`` all
#    answer 200. So these probes cover exactly the devices whose hourly
#    ``device_sync`` has been failing for days.
#  * Each product answers under paths of its own (KIND_PRODUCTS says which
#    kinds it has); a kind a product lacks is refused by discovery and by the
#    runner, never read as zero.
API_KINDS = ("sessions", "policy_sessions", "throughput", "transactions",
             "licence", "tokens")

#: Default cadence for a newly discovered probe, in minutes.
#:
#: MUST stay a multiple of the sweep action's interval. ``due_probes`` only
#: fires a probe when the whole interval has elapsed *and* a sweep tick
#: happens, so a probe whose interval is not a multiple of the tick runs
#: slower than its own configuration claims -- a 5-minute probe under a
#: 3-minute sweep is really a 6-minute probe, and nothing in the UI says so.
DEFAULT_PROBE_INTERVAL_MIN = 3

#: Endpoints that aggregate over hours are sampled coarsely on purpose.
SLOW_PROBE_INTERVAL_MIN = 15

#: Every product that owns at least one REST-telemetry kind. Derived, not
#: listed: adding a kind to :data:`KIND_PRODUCTS` enrols its product here in the
#: same edit, so the Service Monitor page cannot end up offering a product it
#: has no kinds for (or hiding one it does).
API_PRODUCTS = tuple(dict.fromkeys(
    prod for kind in API_KINDS for prod in KIND_PRODUCTS.get(kind, ())))

# The aggregate pseudo-policies ``policytraffic`` accepts in place of a real
# policy name (read out of the GUI's throughput widget). In VDOM mode the
# appliance renames them to "Administrative Domain <X> Traffic".
TOTAL_HTTP = "Total HTTP Throughput"
TRAFFIC_AGGREGATES = (
    TOTAL_HTTP, "Total ADFS Throughput", "Total FTP Throughput",
    "Administrative Domain HTTP Traffic", "Administrative Domain ADFS Traffic",
    "Administrative Domain FTP Traffic",
)

# ``policytraffic`` returns 60 one-second samples, so a 5-minute probe interval
# sees 60s of every 300s. That is a sampling window, not full coverage, and the
# payload records it so a flat chart is not mistaken for a flat link.
TRAFFIC_WINDOW_S = 60

# Units of the numeric thresholds, per kind. ``warn_num``/``crit_num`` are
# deliberately unit-less columns reused across kinds (same shape as
# ``warn_pct``/``crit_pct``); 0 disables that level.
NUM_UNIT = {
    "sessions": "sessions",
    "policy_sessions": "sessions",
    "throughput": "Mbps",
    "transactions": "transactions",
    # Both FortiAuthenticator kinds grade on PERCENT CONSUMED, not on units
    # remaining, so the threshold direction matches every other probe in the
    # product ("at or above is bad"). Grading tokens on "free remaining" would
    # have inverted the comparison for exactly one row on one page -- a trap for
    # whoever sets the next threshold. The absolute counts still appear in the
    # detail line and in the payload.
    "licence": "% consumed",
    "tokens": "% consumed",
}

# Box-level metrics, each its OWN probe kind. They used to ride along inside the
# proxyd check, which printed "MEM 59.7%" (the daemon's %VSZ) next to "box mem
# 52%" (the appliance's RAM) — two unrelated numbers with near-identical labels,
# and no way to give either its own threshold or interval. A pegged appliance
# and a restarted daemon are different incidents; they get different rows.
# The value indexes :func:`parse_performance` output.
BOX_METRICS = {
    "cpu": {"key": "cpu_busy", "label": "CPU"},
    "memory": {"key": "mem_used_pct", "label": "memory"},
}

# How many samples to keep per probe before the oldest are dropped.
DEFAULT_RETENTION = 500

# `diagnose system top` on FortiWeb 7.6 is BusyBox top — VERIFIED against fw6
# and fw7 (2026-07-27), not assumed:
#
#     Mem: 2274272K used, 1542012K free, 18004K shrd, 12380K buff, 263320K cached
#     CPU:  0.0% usr  0.0% sys  0.0% nic  100% idle  0.0% io  0.0% irq  0.0% sirq
#     Load average: 1.33 1.04 0.65 1/367 23435
#       PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND
#      3460     1 root     S    2232m 59.7   0  0.0 /bin/proxyd
#
# COMMAND is a full path with arguments, so the process name is the basename of
# its first token. Note "100% idle" has no decimal — the percent patterns must
# not require one.
#
# CPU and %CPU are fixed-width columns with no separator of their own. When a
# process reaches 100.0 % the two run together — measured on fortiweb17
# (7.6.8, 2026-10-13/14), four times on the same PID:
#
#      3458     1 root     S    3555m 95.1   0100.0 /bin/proxyd
#
# The row used to fail to match, proxyd vanished from the list and the probe
# paged "proxyd is NOT running" while the daemon was the busiest thing on the
# box. The second branch reads the glued form: %CPU is the trailing
# ``ddd.d`` (three integer digits — a run-together only happens at 100 % or
# more) and the CPU core is whatever precedes it.
_TOP_ROW = re.compile(
    r"^\s*(?P<pid>\d+)\s+(?P<ppid>\d+)\s+(?P<user>\S+)\s+(?P<state>\S+)\s+"
    r"(?P<vsz>[\d.]+[kmgKMG]?)\s+(?P<mem>[\d.]+)\s+"
    r"(?:(?P<core>\d+)\s+(?P<cpu>[\d.]+)|(?P<core_glued>\d+?)(?P<cpu_glued>\d{3}\.\d+))"
    r"\s+(?P<cmd>\S.*?)\s*$"
)
# A line shaped like a process row (PID, PPID, ...) that _TOP_ROW still does
# not read. Kept so a daemon whose row is unreadable is never graded as absent.
_TOP_ROWISH = re.compile(r"^\s*\d+\s+\d+\s+\S+\s+\S+\s+\S")
_TOP_MEM = re.compile(r"^\s*Mem:\s*(?P<used>\d+)K\s+used,\s*(?P<free>\d+)K\s+free", re.I)
_TOP_CPU = re.compile(r"^\s*CPU:.*?(?P<idle>[\d.]+)\s*%\s*idle", re.I)
_TOP_LOAD = re.compile(r"^\s*Load average:\s*(?P<load>[\d.]+\s+[\d.]+\s+[\d.]+)", re.I)

# Fallback for the FortiOS-style layout ("name pid state cpu mem"), kept so a
# different firmware build does not silently read as "daemon not running".
_TOP_PROC_LEGACY = re.compile(
    r"^\s*(?P<name>[A-Za-z][\w.\-]*)\s+(?P<pid>\d+)\s+(?P<state>[A-Za-z<>]+)\s+"
    r"(?P<cpu>\d+(?:\.\d+)?)\s+(?P<mem>\d+(?:\.\d+)?)\s*$"
)
_TOP_SUMMARY_LEGACY = re.compile(
    r"(?P<user>\d+)U,\s*(?P<nice>\d+)N,\s*(?P<sys>\d+)S,\s*(?P<idle>\d+)I"
    r".*?(?P<total>\d+)T,\s*(?P<free>\d+)F"
)

# The CLI battery for the process monitor. `diagnose system top` is the metric
# source; `get system performance` is context (box-wide CPU/mem/uptime) and is
# best-effort — a firmware that lacks it must not fail the check.
TOP_CMD = "diagnose system top"
PERF_CMD = "get system performance"

# `get system performance` on FortiWeb 7.6 — VERIFIED on fw6 (2026-07-27):
#     CPU states:    5% used, 95% idle
#     Memory states: 52% used
#     Up:            0 days,  0 hours,  18 minutes.
# This is the AUTHORITATIVE box CPU. The `CPU:` line inside `diagnose system
# top` is a first-iteration BusyBox artefact: four consecutive reads of an idle
# fw6 returned 100% idle, 100% idle, 90.9% idle and 0% idle. Thresholding on
# that would page the operator at random.
# FortiADC answers the SAME command with different wording — VERIFIED live on
# fadc (2026-07-28): "CPU usage:  2% used, 98% idle" / "Memory usage: 62% used".
# One pattern covers both products; a FortiWeb-only pattern would have meant the
# CPU and memory probes silently produced nothing on FortiADC.
_PERF_CPU = re.compile(r"CPU\s+(?:states|usage)\s*:\s*(?P<used>[\d.]+)\s*%\s*used", re.I)
_PERF_MEM = re.compile(r"Memory\s+(?:states|usage)\s*:\s*(?P<used>[\d.]+)\s*%\s*used", re.I)
_PERF_UP = re.compile(r"Up:\s*(?P<up>.+?)\.?\s*$", re.I | re.M)
# A build that words the CPU line FortiOS-style ("CPU states: 3% user 1% system
# 0% nice 96% idle ...") has no "% used": busy = 100 - idle. Only a fallback,
# and the FIRST such line (the total comes before any per-core "CPU0 states").
# Unmeasured on a FortiWeb: SI-0039 saw "no CPU reading" on a client box whose
# raw output we never saw -- the error detail now carries its first line.
_PERF_CPU_IDLE = re.compile(r"^\s*CPU[^\n:]*:[^\n]*?(?P<idle>[\d.]+)\s*%\s*idle", re.I | re.M)

# FortiAnalyzer answers the SAME command as indented blocks -- VERIFIED live on
# faz02 (7.6.7, 2026-10-13):
#     CPU:
#         Used:                   11.05%
#         Used(Excluded NICE):    11.05%
#         ...per-core table...
#     Memory:
#         Total:  10,258,796 KB
#         Used:   7,181,756 KB    70.0%
#         Total (Excluding Swap): 8,161,648 KB
#         Used (Excluding Swap):  6,522,452 KB    79.9%
#     Hard Disk:
#         Used:   5,262,104 KB    6.4%
# Neither wording above matches, so every faz02 CPU and memory sample since it
# was registered graded "error" and the device sat at "degraded" -- an alert
# every cooldown window for a parser gap. Each block is read on its own so the
# disk's ``Used:`` line can never be taken for memory. Memory is the PHYSICAL
# figure (excluding swap), the same quantity FortiWeb and FortiADC report as
# "Memory states/usage"; the swap-inclusive ``Used:`` line is the fallback for
# a build that prints only that one.
_PERF_BLOCK = re.compile(r"^(?P<head>CPU|Memory):[ \t]*\n(?P<body>(?:[ \t]+[^\n]*(?:\n|$))*)",
                         re.I | re.M)
_PERF_BLOCK_CPU = re.compile(r"^\s*Used:\s*(?P<used>[\d.]+)\s*%", re.I | re.M)
_PERF_BLOCK_MEM_PHYS = re.compile(
    r"^\s*Used\s*\(Excluding Swap\):\s*[\d,]+\s*KB\s+(?P<used>[\d.]+)\s*%", re.I | re.M)
_PERF_BLOCK_MEM = re.compile(r"^\s*Used:\s*[\d,]+\s*KB\s+(?P<used>[\d.]+)\s*%", re.I | re.M)

# Default name of the daemon we watch. Kept configurable per probe because a
# FortiWeb build may name it `proxyd`, and the same machinery is useful for
# `httpsd` / `updated` without touching code.
DEFAULT_PROCESS = "proxyd"


# ---------------------------------------------------------------------------
# Pure parsing / classification (network-free — this is the tested surface)
# ---------------------------------------------------------------------------

def _f(v: Any, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def sha8(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:8]


def _vsz_mb(raw: str) -> float | None:
    """``2232m`` / ``998m`` / ``4096`` (KiB, BusyBox default) → MB."""
    raw = (raw or "").strip()
    if not raw:
        return None
    unit = raw[-1].lower()
    if unit.isdigit():
        return round(_f(raw) / 1024.0, 1)          # bare number is KiB
    num = _f(raw[:-1])
    return {"k": num / 1024.0, "m": num, "g": num * 1024.0}.get(unit, num)


def _proc_name(cmd: str) -> str:
    """``/bin/filebeat -c /data/etc/…`` → ``filebeat``."""
    first = (cmd or "").strip().split()[0] if (cmd or "").strip() else ""
    return first.rsplit("/", 1)[-1]


def parse_top(raw: str) -> dict:
    """Parse ``diagnose system top`` into processes + box summary.

    Returns ``{"processes": [{name,pid,state,cpu,mem,vsz_mb,cmd}],
    "summary": {...}, "parsed": bool, "cpu_per_process_reliable": bool}``.

    ``parsed`` is False when not one process line matched. That distinction
    matters: reporting "0 workers" for output we simply could not read looks
    exactly like a dead daemon, and a monitor that cries wolf gets muted.

    ``cpu_per_process_reliable`` is False for BusyBox top — its FIRST iteration
    has no previous sample to diff against, so every process reports 0.0% CPU.
    Verified live on fw6/fw7: a box under load still printed 0.0% on every row.
    Per-process CPU from a single shot is therefore NOT a usable metric; the
    box-level ``CPU: … idle`` line is, and is what the grader thresholds on.
    """
    procs: list[dict] = []
    unread: list[str] = []
    summary: dict = {}
    load = ""
    legacy = False

    for line in (raw or "").splitlines():
        m = _TOP_ROW.match(line)
        if m:
            procs.append({
                "name": _proc_name(m.group("cmd")),
                "pid": int(m.group("pid")),
                "ppid": int(m.group("ppid")),
                "state": m.group("state"),
                "cpu": _f(m.group("cpu") or m.group("cpu_glued")),
                "mem": _f(m.group("mem")),
                "vsz_mb": _vsz_mb(m.group("vsz")),
                "cmd": m.group("cmd").strip()[:160],
            })
            continue
        mm = _TOP_MEM.match(line)
        if mm:
            used, free = _f(mm.group("used")) / 1024.0, _f(mm.group("free")) / 1024.0
            total = used + free
            summary.update(mem_total_mb=round(total, 1),
                           mem_used_mb=round(used, 1),
                           mem_free_mb=round(free, 1),
                           mem_used_pct=round(100.0 * used / total, 1) if total else None)
            continue
        mc = _TOP_CPU.match(line)
        if mc:
            idle = _f(mc.group("idle"))
            summary.update(cpu_idle=idle, cpu_busy=round(100.0 - idle, 1))
            continue
        ml = _TOP_LOAD.match(line)
        if ml:
            load = ml.group("load")
            continue
        if _TOP_ROWISH.match(line):
            unread.append(line.strip()[:160])

    if not procs:
        # Fall back to the FortiOS-style layout before declaring defeat.
        for line in (raw or "").splitlines():
            m = _TOP_PROC_LEGACY.match(line)
            if m:
                legacy = True
                procs.append({"name": m.group("name"), "pid": int(m.group("pid")),
                              "ppid": None, "state": m.group("state"),
                              "cpu": _f(m.group("cpu")), "mem": _f(m.group("mem")),
                              "vsz_mb": None, "cmd": m.group("name")})
                continue
            ms = _TOP_SUMMARY_LEGACY.search(line)
            if ms and not summary:
                total, free = _f(ms.group("total")), _f(ms.group("free"))
                idle = _f(ms.group("idle"))
                summary = {"cpu_idle": idle, "cpu_busy": round(100.0 - idle, 1),
                           "mem_total_mb": total, "mem_free_mb": free,
                           "mem_used_mb": round(total - free, 1),
                           "mem_used_pct": round(100.0 * (total - free) / total, 1)
                                           if total else None}

    return {"processes": procs, "summary": summary, "load": load,
            "unread_rows": [] if legacy else unread[:20],
            "parsed": bool(procs), "cpu_per_process_reliable": legacy}


def parse_performance(raw: str) -> dict:
    """Parse ``get system performance`` — the trustworthy box CPU/memory."""
    out: dict = {}
    m = _PERF_CPU.search(raw or "")
    if m:
        out["cpu_busy"] = _f(m.group("used"))
        out["cpu_idle"] = round(100.0 - out["cpu_busy"], 1)
    else:
        m = _PERF_CPU_IDLE.search(raw or "")
        if m:
            out["cpu_idle"] = _f(m.group("idle"))
            out["cpu_busy"] = round(100.0 - out["cpu_idle"], 1)
    m = _PERF_MEM.search(raw or "")
    if m:
        out["mem_used_pct"] = _f(m.group("used"))
    m = _PERF_UP.search(raw or "")
    if m:
        out["uptime"] = m.group("up").strip()
    # FortiAnalyzer's block layout (see _PERF_BLOCK). Only consulted for a
    # reading the one-line wordings did not produce.
    for blk in _PERF_BLOCK.finditer(raw or ""):
        head, body = blk.group("head").lower(), blk.group("body")
        if head == "cpu" and "cpu_busy" not in out:
            m = _PERF_BLOCK_CPU.search(body)
            if m:
                out["cpu_busy"] = _f(m.group("used"))
                out["cpu_idle"] = round(100.0 - out["cpu_busy"], 2)
        elif head == "memory" and "mem_used_pct" not in out:
            m = _PERF_BLOCK_MEM_PHYS.search(body) or _PERF_BLOCK_MEM.search(body)
            if m:
                out["mem_used_pct"] = _f(m.group("used"))
    return out


def select_process(parsed: dict, name: str) -> dict:
    """Aggregate every worker of ``name`` from a :func:`parse_top` result.

    Matches on the command BASENAME, so ``proxyd`` finds ``/bin/proxyd`` and an
    operator never has to know the on-disk path.
    """
    want = (name or DEFAULT_PROCESS).strip().lower().rsplit("/", 1)[-1]
    rows = [p for p in parsed.get("processes") or []
            if p["name"].lower() == want]
    pids = sorted(p["pid"] for p in rows)
    vsz = [p["vsz_mb"] for p in rows if p.get("vsz_mb") is not None]
    return {
        "process": want,
        "count": len(rows),
        "cpu": round(sum(p["cpu"] for p in rows), 1),
        "mem": round(sum(p["mem"] for p in rows), 1),
        "vsz_mb": round(sum(vsz), 1) if vsz else None,
        "pids": pids,
        "pid_fingerprint": sha8(",".join(str(p) for p in pids)) if pids else "",
        "workers": rows,
    }


def parse_ports(target: str | None) -> list[str]:
    """Ports an interface probe watches. Empty list = every port on the device."""
    raw = (target or "").replace(";", ",").replace("\n", ",")
    return [p.strip() for p in raw.split(",") if p.strip()]


def select_ports(rows: list[dict],
                 ports: list[str]) -> tuple[list[dict], list[str]]:
    """Filter harvested rows down to ``ports``. Returns ``(kept, missing)``.

    ``missing`` is returned rather than quietly ignored: a watched port that is
    no longer in the harvest is precisely the drift this probe exists to catch,
    and silently shortening the list would make the check read "all good".
    """
    if not ports:
        return list(rows or []), []
    want = {p.lower(): p for p in ports}
    kept = [r for r in (rows or [])
            if str(r.get("name") or "").strip().lower() in want]
    seen = {str(r.get("name") or "").strip().lower() for r in kept}
    return kept, sorted(orig for low, orig in want.items() if low not in seen)


def iface_rows_fingerprint(rows: list[dict]) -> tuple[str, list[dict]]:
    """Canonical ``name → ip/status`` fingerprint for a set of interfaces.

    Only the fields whose change is operationally meaningful go into the hash:
    the address and the admin/link status. MTU or a description edit must not
    read as "the network moved".
    """
    slim = []
    for r in sorted(rows or [], key=lambda x: str(x.get("name") or "")):
        name = str(r.get("name") or "").strip()
        if not name:
            continue
        slim.append({
            "name": name,
            "ip": str(r.get("ip_address") or "").strip(),
            "status": str(r.get("status") or "").strip().lower(),
        })
    canon = ";".join(f"{s['name']}={s['ip']}/{s['status']}" for s in slim)
    return sha8(canon), slim


#: An address MOVE as :func:`diff_ifaces` writes it (``port1: IP a → b``).
#: Matched structurally: the first version tested ``"IP" in line``, which also
#: matched ``port2: new (no IP)`` — so registering a device with an unaddressed
#: port graded as an address move, i.e. CRITICAL (fortiadc12, 2026-11-26).
_ADDRESS_MOVE_RE = re.compile(r": IP .* → ")


def address_moved(changes: list[str]) -> bool:
    """Whether any :func:`diff_ifaces` line is an address move."""
    return any(_ADDRESS_MOVE_RE.search(c or "") for c in changes or [])


def diff_ifaces(prev: list[dict], cur: list[dict]) -> list[str]:
    """Human-readable delta between two :func:`iface_rows_fingerprint` slims."""
    pmap = {r["name"]: r for r in prev or []}
    cmap = {r["name"]: r for r in cur or []}
    out: list[str] = []
    for name in sorted(set(pmap) | set(cmap)):
        a, b = pmap.get(name), cmap.get(name)
        if a and not b:
            out.append(f"{name}: disappeared from the harvest")
        elif b and not a:
            out.append(f"{name}: new ({b['ip'] or 'no IP'})")
        else:
            if a["ip"] != b["ip"]:
                out.append(f"{name}: IP {a['ip'] or '—'} → {b['ip'] or '—'}")
            if a["status"] != b["status"]:
                out.append(f"{name}: status {a['status'] or '—'} → {b['status'] or '—'}")
    return out


def classify_https(res: dict, *, expect_status: int, warn_ms: int,
                   tls_days: int | None, tls_warn_days: int) -> tuple[str, str]:
    """Grade an HTTPS probe result. Returns ``(status, detail)``."""
    if res.get("error"):
        return "crit", f"unreachable: {res['error']}"
    code = res.get("status")
    if code is None:
        return "crit", "no HTTP status returned"
    if expect_status:
        if int(code) != int(expect_status):
            return "crit", f"HTTP {code} (expected {expect_status})"
    elif int(code) >= 400:
        return "crit", f"HTTP {code}"
    elapsed = res.get("elapsed_ms")
    parts = [f"HTTP {code}"]
    if elapsed is not None:
        parts.append(f"{elapsed} ms")
    status = "ok"
    if tls_days is not None:
        parts.append(f"TLS {tls_days}d left")
        if tls_days <= 0:
            return "crit", ", ".join(parts) + " — certificate EXPIRED"
        if tls_days <= tls_warn_days:
            status = "warn"
    if warn_ms and elapsed is not None and elapsed > warn_ms:
        status = "warn"
        parts.append(f"slower than {warn_ms} ms")
    return status, ", ".join(parts)


def classify_interface(fingerprint: str, prev_fingerprint: str,
                       slim: list[dict], prev_slim: list[dict],
                       *, cache_age_h: float | None,
                       stale_after_h: float,
                       missing: list[str] | None = None,
                       sev: dict | None = None) -> tuple[str, str]:
    """Grade an interface snapshot: drift is a warn, a lost IP is critical.

    ``missing`` names watched ports the harvest no longer holds. That is graded
    critical: a port the operator explicitly selected disappearing is the
    loudest drift there is, and it must not degrade into "fewer interfaces".
    """
    if missing:
        st, sfx = apply_fact("ok", "iface_missing", sev)
        return st, ("watched port(s) absent from the device cache: "
                    + ", ".join(missing) + sfx)
    if not slim:
        return "error", "no interfaces in the device cache — run a device sync"
    no_ip = [s["name"] for s in slim
             if not s["ip"] and s["status"] in ("up", "1", "enable", "")]
    down = [s["name"] for s in slim if s["status"] == "down"]
    # A previous sample with NO interfaces is not a baseline. The first probe
    # run on a freshly added device lands before its first harvest, stores the
    # fingerprint of an empty table, and the next run then reported every port
    # as "new" — a CHANGED alarm for registering a device (fortiadc12/13,
    # 2026-11-26). An empty table only ever means "nothing harvested yet":
    # the empty-cache case itself is graded "error" below.
    changes = (diff_ifaces(prev_slim, slim)
               if prev_fingerprint and prev_slim else [])

    bits = [f"{len(slim)} interfaces"]
    if cache_age_h is not None:
        bits.append(f"cache {cache_age_h:.1f} h old")
    status = "ok"
    if cache_age_h is not None and stale_after_h and cache_age_h > stale_after_h:
        status = "warn"
        bits.append("harvest is stale — device_sync may be failing")
    if down:
        status = "warn"
        bits.append(f"down: {', '.join(down[:6])}")
    if changes:
        # Drift against the previous sample is the whole point of this probe.
        # An ADDRESS move is the governed fact; any other change is already the
        # lowest non-ok grade, so there is nothing for a severity knob to do
        # with it and none is offered.
        sfx = ""
        if address_moved(changes):
            status, sfx = apply_fact(status, "iface_changed", sev)
        else:
            status = worst([status, "warn"])
        bits.append("CHANGED — " + "; ".join(changes[:6]) + sfx)
    elif prev_fingerprint and prev_fingerprint == fingerprint:
        bits.append("unchanged")
    if no_ip and not changes:
        bits.append(f"no address: {', '.join(no_ip[:6])}")
    return status, "; ".join(bits)


def classify_box(kind: str, perf: dict, *, warn_pct: float,
                 crit_pct: float) -> tuple[str, str]:
    """Grade ONE box metric (CPU or memory) from ``get system performance``.

    Deliberately separate from :func:`classify_proxyd`. The source is the same
    command, but the question is not: "is the appliance under load" and "is the
    proxy daemon healthy" have different thresholds, different intervals and
    different owners. Two thresholds are exposed rather than one so a warning
    does not have to escalate to a page — ``crit_pct`` is the paging line.
    A threshold of 0 disables that level.
    """
    meta = BOX_METRICS.get(kind)
    if not meta:
        return "error", f"unknown box metric {kind!r}"
    val = perf.get(meta["key"])
    if val is None:
        return "error", (f"`{PERF_CMD}` returned no {meta['label']} reading — "
                         "raw output captured in the sample payload")
    bits = [f"{meta['label']} {val}%"]
    if kind == "cpu" and perf.get("cpu_idle") is not None:
        bits.append(f"{perf['cpu_idle']}% idle")
    if perf.get("uptime"):
        bits.append(f"up {perf['uptime']}")
    status = "ok"
    if crit_pct and val >= crit_pct:
        status = "crit"
        bits.append(f"at or over the critical threshold ({crit_pct}%)")
    elif warn_pct and val >= warn_pct:
        status = "warn"
        bits.append(f"over the warning threshold ({warn_pct}%)")
    return status, "; ".join(bits)


def fmt_memory(summary: dict) -> str:
    """``2328 MB used · 1398 MB free`` from a :func:`parse_top` summary."""
    used, free = summary.get("mem_used_mb"), summary.get("mem_free_mb")
    if used is None or free is None:
        return ""
    return f"{used:,.0f} MB used · {free:,.0f} MB free"


def classify_proxyd(agg: dict, parsed: dict, prev_fingerprint: str,
                    *, memory: dict | None = None,
                    sev: dict | None = None) -> tuple[str, str]:
    """Grade the DAEMON alone: absent = critical, a new PID set = silent restart.

    Memory is REPORTED here, never graded, and it is reported as megabytes
    consumed and megabytes free — not as the daemon's ``%VSZ``. %VSZ is
    *virtual* size: measured live on fw6, the top eight processes sum to 240 %
    of installed RAM because every shared mapping is counted once per process.
    A number that can exceed 100 % is not "memory consumed" and must not be
    displayed as though it were.

    ``used``/``free`` come from the ``Mem:`` header of the SAME ``diagnose
    system top`` output — real, box-wide, and free of an extra round trip.

    There is deliberately NO memory threshold on this probe. Box memory belongs
    to the ``memory`` probe, which has warn *and* crit levels and already covers
    every appliance; thresholding it here as well would re-merge precisely what
    was split apart on 2026-07-28. Nor is there a per-process CPU threshold:
    BusyBox top reports 0.0 % on its first iteration, so it could never fire,
    and a threshold that cannot fire reads as health that was never measured.
    """
    if not parsed.get("parsed"):
        return "error", (f"could not parse `{TOP_CMD}` output — raw response "
                         "captured in the sample payload")
    if agg["count"] == 0:
        # The daemon's row is there but its layout was not read: that is a
        # parser gap, and grading it "absent" pages an outage that is not one.
        name = re.compile(r"(?:^|[\s/])" + re.escape(agg["process"]) + r"(?:\s|$)",
                          re.I)
        if any(name.search(line) for line in parsed.get("unread_rows") or []):
            return "error", (f"a {agg['process']} row is present in `{TOP_CMD}` "
                             "but its layout could not be read — not graded as "
                             "absent; raw response captured in the sample payload")
        st, sfx = apply_fact("ok", "proxyd_absent", sev)
        return st, f"{agg['process']} is NOT running{sfx}"

    bits = [f"{agg['count']} worker" + ("s" if agg["count"] != 1 else "")]
    mem = fmt_memory(memory or {})
    bits.append(mem or "memory unreadable")
    status = "ok"
    if prev_fingerprint and prev_fingerprint != agg["pid_fingerprint"]:
        status, sfx = apply_fact(status, "proxyd_restarted", sev)
        bits.append(f"PIDs CHANGED — {agg['process']} restarted since last "
                    f"check{sfx}")
    return status, "; ".join(bits)


def worst(statuses: list[str]) -> str:
    """Worst status in a list, using :data:`STATUS_ORDER`."""
    if not statuses:
        return "unknown"
    return sorted(statuses, key=lambda s: STATUS_ORDER.get(s, 9))[0]


def fact_severities(probe) -> dict:
    """How loudly each BINARY fact lands on this probe's product.

    Read once per run and handed to the classifier, so the classifiers stay
    network-free and DB-free and can still be unit tested without an app
    context -- the property this module's docstring already insists on,
    because the appliances are usually unreachable when this code is edited.
    """
    scope = th.probe_scope(probe)
    return {f.key: th.fact_status(scope, f.key) for f in th.FACTS}


def apply_fact(status: str, key: str, sev: dict | None = None) -> tuple[str, str]:
    """Fold a binary fact into a running status at the operator's severity.

    Returns ``(status, suffix)``. The caller ALWAYS appends its own description
    of the fact; ``suffix`` only annotates that the grade was changed or
    silenced. **Silencing changes the grade, never the visibility** -- a fact
    that stops being printed is an outage nobody can see, and a page that hides
    one is worse than a page with no severity control at all.

    ``sev is None`` means "use the shipped defaults", which is what every
    existing caller and every unit test gets for free.
    """
    field = th.FACT_BY_KEY.get(key)
    default = field.default if field else "warn"
    s = default if sev is None else sev.get(key, default)
    if not s or s == "off":
        return status, " [severity: off]"
    if s != default:
        return worst([status, s]), " [severity: %s]" % s
    return worst([status, s]), ""


# ---------------------------------------------------------------------------
# Live probes (I/O)
# ---------------------------------------------------------------------------

def tls_days_left(host: str, port: int, *, timeout: float = 6.0) -> int | None:
    """Days until the certificate served on ``host:port`` expires.

    Deliberately does NOT verify the chain — a VIP commonly serves a cert for a
    public hostname while we connect by IP, and refusing to read the expiry of a
    cert we could not validate would blind the check for exactly the cert that
    matters most.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                # MUST be binary_form: with verify_mode=CERT_NONE the dict form
                # of getpeercert() comes back EMPTY (CPython only populates the
                # parsed fields when it validated the chain). Reading the dict
                # here silently reported "no TLS data" for every probe — caught
                # live on 2026-07-27 against a VIP that plainly served a cert.
                der = tls.getpeercert(binary_form=True)
    except Exception:  # noqa: BLE001 — no cert readable is not an error here
        return None
    if not der:
        return None
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        try:
            exp = cert.not_valid_after_utc            # cryptography >= 42
            now = datetime.now(exp.tzinfo)
        except AttributeError:                        # pragma: no cover
            exp = cert.not_valid_after                # naive UTC on older libs
            now = datetime.utcnow()
    except Exception:  # noqa: BLE001
        return None
    return (exp - now).days


def _split_url(url: str) -> tuple[str, str, int]:
    """``https://1.2.3.4:8443/x`` → ``(scheme, host, port)``."""
    scheme, _, rest = (url or "").partition("://")
    if not rest:
        scheme, rest = "https", scheme
    hostport = rest.split("/", 1)[0]
    if hostport.startswith("["):                    # IPv6 literal
        host, _, tail = hostport[1:].partition("]")
        port = int(tail.lstrip(":") or 0) or (443 if scheme == "https" else 80)
    elif ":" in hostport:
        host, _, p = hostport.rpartition(":")
        port = int(p) if p.isdigit() else (443 if scheme == "https" else 80)
    else:
        host = hostport
        port = 443 if scheme == "https" else 80
    return scheme or "https", host, port


#: Errors raised before a TCP connection existed. The certificate read opens a
#: second connection to the same host:port, so after one of these it can only
#: time out again — it used to add 6 s to every dead VIP (16 s per probe, 12 min
#: per sweep against a 3-minute schedule on 2026-10-13).
_NEVER_CONNECTED = ("ConnectTimeout", "ConnectError", "target refused:")

#: Concurrent HTTPS probes per sweep. Only the network half runs in the pool.
HTTPS_WORKERS = 16


def https_io(url: str, timeout: float) -> tuple[dict, int | None, int]:
    """The network half of an HTTPS probe: ``(response, tls_days, took_ms)``.

    Touches no database, no settings and no app context, which is what makes it
    safe inside a thread (a pool thread has no app context — see
    ``tests/test_probe_thread_context.py``). Grading stays in :func:`run_https`.
    """
    from . import service_probe

    started = time.time()
    res = service_probe.probe_url(url, timeout=timeout)
    data = res if isinstance(res, dict) else res.__dict__
    scheme, host, port = _split_url(url)
    tls = None
    if scheme == "https" and not str(data.get("error") or "").startswith(_NEVER_CONNECTED):
        tls = tls_days_left(host, port)
    return data, tls, int((time.time() - started) * 1000)


def prefetch_https(probes: list) -> dict:
    """Run the network half of every HTTPS probe in ``probes`` concurrently.

    Returns ``{probe_id: https_io(...)}``. Plain values are read from the rows
    here, on the calling thread; the workers only see strings and floats.
    """
    from concurrent.futures import ThreadPoolExecutor

    jobs = {}
    for p in probes:
        product = getattr(getattr(p, "appliance", None), "kind", "") or ""
        url = (p.url or "").strip()
        if p.kind == "https" and url and supports(p.kind, product):
            jobs[p.id] = (url, float(p.timeout_s or 10))
    if len(jobs) < 2:
        return {}
    with ThreadPoolExecutor(max_workers=min(HTTPS_WORKERS, len(jobs))) as pool:
        futs = {pid: pool.submit(https_io, url, t) for pid, (url, t) in jobs.items()}
        return {pid: f.result() for pid, f in futs.items()}


def run_https(probe, io: tuple | None = None) -> dict:
    """Execute one HTTPS/HTTP service probe. Never raises.

    ``io`` is a result of :func:`https_io` fetched ahead by :func:`sweep`.
    """
    url = (probe.url or "").strip()
    if not url:
        return {"status": "error", "detail": "probe has no URL", "payload": {}}
    data, tls, took_ms = io or https_io(url, float(probe.timeout_s or 10))
    status, detail = classify_https(
        data, expect_status=int(probe.expect_status or 0),
        warn_ms=int(th.num(probe, "warn_ms")), tls_days=tls,
        tls_warn_days=int(th.num(probe, "tls_warn_days")))
    return {
        "status": status,
        "detail": detail,
        "value_num": data.get("elapsed_ms"),
        "value2_num": tls,
        "fingerprint": str(data.get("body_sha8") or ""),
        "payload": {
            "url": url, "http_status": data.get("status"),
            "elapsed_ms": data.get("elapsed_ms"),
            "tls_days_left": tls, "headers": data.get("headers") or {},
            "body_len": data.get("body_len"), "error": data.get("error") or "",
            "took_ms": took_ms,
        },
    }


def run_interface(probe, prev) -> dict:
    """Snapshot the interface table from the device cache and diff it."""
    from . import interface_inventory

    if probe.appliance is None:
        return {"status": "error", "detail": "probe has no device", "payload": {}}
    try:
        data = interface_inventory.merged(probe.appliance)
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "detail": f"cache read failed: {exc}",
                "payload": {}}
    ports = parse_ports(probe.target)
    rows, missing = select_ports(data.get("interfaces") or [], ports)
    # "Monitor off" on the device's Interfaces card (iface_state.set_monitored)
    # counts here too: an unused port switched off is not a port down. Until
    # SI-0042 only the collector honoured it and this probe kept warning.
    try:
        from . import iface_state
        off = iface_state.unmonitored(probe.appliance)[0]
    except Exception:  # noqa: BLE001 -- no switch readable: every port counts
        off = set()
    skipped = sorted(str(r.get("name")) for r in rows if str(r.get("name") or "") in off)
    rows = [r for r in rows if str(r.get("name") or "") not in off]
    fingerprint, slim = iface_rows_fingerprint(rows)

    cache = data.get("cache") or {}
    age_h = None
    fetched = cache.get("fetched_at") or cache.get("captured_at") or ""
    if fetched:
        try:
            ts = datetime.fromisoformat(str(fetched).replace("Z", ""))
            age_h = max(0.0, (datetime.utcnow() - ts).total_seconds() / 3600.0)
        except (ValueError, TypeError):
            age_h = None

    prev_slim = []
    prev_fp = ""
    if prev is not None:
        prev_fp = prev.fingerprint or ""
        try:
            prev_slim = (json.loads(prev.payload or "{}") or {}).get("interfaces") or []
        except (ValueError, TypeError):
            prev_slim = []
        # a port switched off since the last sample is not a change
        prev_slim = [x for x in prev_slim if str(x.get("name") or "") not in off]

    status, detail = classify_interface(
        fingerprint, prev_fp, slim, prev_slim,
        cache_age_h=age_h, stale_after_h=th.num(probe, "stale_after_h"),
        sev=fact_severities(probe),
        missing=missing)
    if skipped:
        detail += f"; not monitored: {', '.join(skipped[:6])}"
    with_ip = sum(1 for s in slim if s["ip"])
    return {
        "status": status, "detail": detail,
        "value_num": with_ip, "value2_num": len(slim),
        "fingerprint": fingerprint,
        "payload": {"interfaces": slim, "cache_age_h": age_h,
                    "watching": ports or "all ports", "missing": missing,
                    "not_monitored": skipped,
                    "changes": (diff_ifaces(prev_slim, slim)
                                if prev_fp and prev_slim else [])},
    }


def run_proxyd(probe, prev) -> dict:
    """Read ``diagnose system top`` over the read-only CLI and grade it."""
    from . import ssh_ops

    if probe.appliance is None:
        return {"status": "error", "detail": "probe has no device", "payload": {}}
    if (probe.appliance.kind or "fortiweb") != "fortiweb":
        return {"status": "error",
                "detail": "process monitoring is FortiWeb-only "
                          "(FortiADC/FortiAnalyzer expose no equivalent read)",
                "payload": {}}
    try:
        raw = ssh_ops.run_command(probe.appliance, TOP_CMD,
                                  timeout=float(probe.timeout_s or 15))
    except Exception as exc:  # noqa: BLE001 — box down is a result, not a crash
        return {"status": "crit", "detail": f"CLI unreachable: {exc}",
                "payload": {"command": TOP_CMD, "error": str(exc)}}
    parsed = parse_top(raw)
    agg = select_process(parsed, probe.process_name or DEFAULT_PROCESS)
    mem = parsed.get("summary") or {}
    prev_fp = (prev.fingerprint or "") if prev is not None else ""
    status, detail = classify_proxyd(agg, parsed, prev_fp, memory=mem)
    # ONE SSH round trip: the `Mem:` header of `diagnose system top` already
    # carries real consumption, so no second command is needed for it.
    #
    # The trended pair is MEMORY CONSUMED and MEMORY FREE, both in MB. It used
    # to be the daemon's %VSZ and its worker count; %VSZ is virtual size and
    # overstates consumption by design, and the worker count survives in the
    # detail line, the payload and the PID fingerprint — which is what actually
    # detects a worker dying, since a restart changes the PID set whether or not
    # the count moves.
    return {
        "status": status, "detail": detail,
        "value_num": mem.get("mem_used_mb"),
        "value2_num": mem.get("mem_free_mb"),
        "fingerprint": agg["pid_fingerprint"],
        "payload": {"command": TOP_CMD, "process": agg["process"],
                    "count": agg["count"], "pids": agg["pids"],
                    "memory": mem,
                    "daemon_vsz_mb": agg.get("vsz_mb"),
                    "daemon_vsz_pct": agg.get("mem"),
                    "workers": agg["workers"][:12],
                    "load": parsed.get("load") or "",
                    "parsed": parsed.get("parsed"),
                    "cpu_per_process_reliable": parsed.get("cpu_per_process_reliable"),
                    "raw": (raw or "")[:4000]},
    }


def _record_no_reading(probe, kind: str, raw: str, first: str) -> str:
    """Write the device's whole answer to Settings > System > Errors and return
    the reference. One entry per device, metric, answer and UTC day: the id is
    derived from them, so the sweep every few minutes does not pile up rows
    (a second insert of the same id simply fails). The operator sees only the
    probe detail, and 120 characters of the first line was not enough to tell
    why a client's FortiWeb gave no CPU reading (SI-0039, SI-0042)."""
    import hashlib
    from . import error_events
    app = probe.appliance
    seed = f"{getattr(app, 'id', '')}|{kind}|{datetime.utcnow():%Y-%m-%d}|{first}"
    ref = "DM" + hashlib.sha1(seed.encode()).hexdigest()[:6].upper()
    try:
        if error_events.get(ref) is not None:
            return ref
    except Exception:  # noqa: BLE001 -- no database here: the detail still says it
        return ""
    text = (f"device: {getattr(app, 'name', '')} ({getattr(app, 'kind', '')}, "
            f"{getattr(app, 'host', '')})\ncommand: {PERF_CMD}\n"
            f"metric: {kind}\n\n{raw or '(empty answer)'}")
    ok = error_events.record(
        ref, None, f"deep monitor {getattr(probe, 'name', '') or kind}",
        source="probe", message=f"`{PERF_CMD}` returned no {kind} reading",
        tb_text=text[:16000])
    return ref if ok else ""


def run_box(probe, kind: str) -> dict:
    """Read ``get system performance`` and grade ONE box metric. Never raises.

    Works on FortiWeb *and* FortiADC (both verified live). No product gate: a
    firmware that answers in either wording is covered, and one that does not
    returns ``error`` with the raw text rather than a fabricated number.
    """
    from . import ssh_ops

    meta = BOX_METRICS.get(kind)
    if not meta:
        return {"status": "error", "detail": f"unknown box metric {kind!r}",
                "payload": {}}
    if probe.appliance is None:
        return {"status": "error", "detail": "probe has no device", "payload": {}}
    # FortiAuthenticator has no `get system performance` -- VERIFIED live on
    # fac01 (v8.0.3 build0099): the CLI answers with the literal string
    # "No such command.", which is a successful SSH round trip carrying no
    # reading. Parsing it yields None and would have graded a device we simply
    # asked in the wrong language. Its CPU and memory come over REST instead.
    if (probe.appliance.kind or "") == "fortiauthenticator":
        return _run_box_rest(probe, kind)
    # FortiGate: the appliance row carries a REST API token, not a CLI login,
    # and FortiOS words its CLI differently (`get system performance status`).
    if (probe.appliance.kind or "") == "fortigate":
        return _run_box_fgt(probe, kind)
    try:
        raw = _perf_raw(probe.appliance, float(probe.timeout_s or 15))
    except Exception as exc:  # noqa: BLE001 — an unreachable box is a result
        return {"status": "crit", "detail": f"CLI unreachable: {exc}",
                "payload": {"command": PERF_CMD, "error": str(exc)}}
    perf = parse_performance(raw)
    status, detail = classify_box(
        kind, perf, warn_pct=th.num(probe, "warn_pct", kind),
        crit_pct=th.num(probe, "crit_pct", kind))
    if perf.get(meta["key"]) is None:
        # The operator sees the detail, never the payload: say what the box answered.
        first = next((l.strip() for l in (raw or "").splitlines() if l.strip()), "")
        detail += f"; the box answered: {first[:120]!r}" if first else "; the box answered nothing"
        ref = _record_no_reading(probe, kind, raw, first)
        if ref:
            detail += f"; full answer: Settings > System > Errors, reference {ref}"
    return {
        "status": status, "detail": detail,
        "value_num": perf.get(meta["key"]),
        "value2_num": perf.get("cpu_idle") if kind == "cpu" else None,
        "fingerprint": "",
        "payload": {"command": PERF_CMD, "metric": kind, "performance": perf,
                    "raw": (raw or "")[:2000]},
    }



# ---------------------------------------------------------------------------
# REST monitor API — pure parsing / classification
# ---------------------------------------------------------------------------

def _i(v: Any, default: int = 0) -> int:
    """Coerce to int. The appliance mixes ints and numeric STRINGS in the same
    payload (``policytraffic`` returns ``["0","0",...]``), so every read of a
    monitor field goes through this."""
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def parse_system_resource(res: Any) -> dict:
    """Normalise ``system/status.systemresource``.

    Live shape on fortiweb08 7.6.8::

        {"cpu": 5, "mem": 51, "logDisk": "Available", "dbStatus": "Available",
         "diskUsage": 1, "sessionCount": 0, "connCntPerSec": 0}
    """
    if not isinstance(res, dict):
        return {}
    return {
        "cpu_pct": _i(res.get("cpu")),
        "mem_pct": _i(res.get("mem")),
        "disk_pct": _i(res.get("diskUsage")),
        "sessions": _i(res.get("sessionCount")),
        "conn_per_sec": _i(res.get("connCntPerSec")),
        "log_disk": str(res.get("logDisk") or "").strip(),
        "db_status": str(res.get("dbStatus") or "").strip(),
    }


def classify_sessions(box: dict, *, warn_num: float, crit_num: float) -> tuple[str, str]:
    """Grade the box-wide concurrent session count.

    The subsystem strings are graded too: ``logDisk``/``dbStatus`` turning
    anything other than *Available* means the appliance is still passing traffic
    while losing its own telemetry, which no session count would reveal.
    """
    if not box:
        return "error", "device returned no resource data"
    bits = ["%d sessions" % box["sessions"], "%d conn/s" % box["conn_per_sec"]]
    status = "ok"
    for label, value in (("log disk", box["log_disk"]), ("DB", box["db_status"])):
        if value and value.lower() != "available":
            bits.append("%s %s" % (label, value))
            status = "warn"
    n = box["sessions"]
    if crit_num and n >= crit_num:
        status = "crit"
        bits.append(">= crit %g" % crit_num)
    elif warn_num and n >= warn_num:
        status = worst([status, "warn"])
        bits.append(">= warn %g" % warn_num)
    return status, "; ".join(bits)


def parse_policy_rows(rows: Any) -> list[dict]:
    """Normalise ``policy/policystatus``.

    ``policy`` is the appliance's RUNTIME handle for the policy (1488, 1489 …),
    distinct from the display ``id``. It is carried into the fingerprint: see
    :func:`policy_fingerprint`.
    """
    out = []
    for r in (rows or []):
        if not isinstance(r, dict):
            continue
        out.append({
            "name": str(r.get("name") or r.get("_id") or "").strip(),
            "handle": _i(r.get("policy"), -1),
            "status": str(r.get("status") or "").strip(),
            "protocol": str(r.get("protocol") or "").strip(),
            "vserver": str(r.get("vserver") or "").strip(),
            "port": str(r.get("httpPort") or "").strip(),
            "sessions": _i(r.get("sessionCount")),
            "conn_per_sec": _i(r.get("connCntPerSec")),
            "client_rtt": _i(r.get("client_rtt")),
            "server_rtt": _i(r.get("server_rtt")),
            "app_response_time": _i(r.get("app_response_time")),
        })
    return out


def parse_pool_members(rows: Any) -> list[dict]:
    """Normalise ``policy/policystatus.detail`` (one row per pool member)."""
    out = []
    for r in (rows or []):
        if not isinstance(r, dict):
            continue
        out.append({
            "pool": str(r.get("pool") or "").strip(),
            "server": str(r.get("ipDomainName") or "").strip(),
            "port": _i(r.get("port")),
            "health": str(r.get("healthCheckStatus") or "").strip() or "N/A",
            "sessions": _i(r.get("sessionCount")),
            "up": _i(r.get("status")) == 1,
            "server_rtt": _i(r.get("server_rtt")),
            "app_response_time": _i(r.get("app_response_time")),
        })
    return out


def policy_fingerprint(row: dict, members: list[dict]) -> str:
    """Fingerprint the policy's *shape*, not its load.

    Covers the administrative status, the runtime ``policy`` handle and each
    pool member's up/health — so a policy being disabled, a backend flapping, or
    the appliance reassigning handles all register as an event even while the
    session count sits at zero.

    NOTE on the handle: a proxyd restart re-creating its policy table would
    change these numbers, which would make this an API-only restart signal.
    That is inference, NOT verified — confirming it requires restarting proxyd
    on a live appliance. The CLI ``proxyd`` probe watches the actual PID set and
    remains the authoritative restart check.
    """
    parts = ["%s=%s@%d" % (row.get("name"), row.get("status"), row.get("handle", -1))]
    for m in sorted(members, key=lambda x: (x["server"], x["port"])):
        parts.append("%s:%d=%s/%s" % (m["server"], m["port"],
                                      "up" if m["up"] else "down", m["health"]))
    return sha8("|".join(parts))


def classify_policy_sessions(row: dict, members: list[dict], *,
                             warn_num: float, crit_num: float,
                             warn_ms: int, fingerprint: str,
                             prev_fingerprint: str,
                             sev: dict | None = None) -> tuple[str, str]:
    """Grade one server policy.

    A *disabled* policy is reported ``warn``, never ``ok``: a policy that is not
    admitting traffic is the outage, and grading it green because it has no
    sessions would hide exactly the failure this page exists to show.
    """
    if not row:
        return "error", "policy not present in policystatus"
    bits = ["%d sessions" % row["sessions"], "%d conn/s" % row["conn_per_sec"]]
    status = "ok"
    if row["status"].lower() != "enable":
        status, sfx = apply_fact(status, "policy_disabled", sev)
        bits.append("policy %s%s" % (row["status"] or "unknown", sfx))
    art = row["app_response_time"]
    if art:
        bits.append("app %d ms" % art)
        if warn_ms and art >= warn_ms:
            status = worst([status, "warn"])
            bits.append(">= %d ms" % warn_ms)
    # "the appliance says this member is DOWN" and "the appliance is not
    # CHECKING this member" are different facts and must not share a grade.
    # ``healthCheckStatus: "disable"`` means no health check is configured for
    # the member; the member's own ``status`` still reads 1 (up). Folding the
    # two together made every pool without a health check render as
    # "crit — ALL backends down" over servers the device reports as up: 91 such
    # alerts on fortiweb08 alone, and 302 consecutive hourly buckets since
    # 2026-07-28 with not one ``ok`` sample. A probe that has never been green
    # teaches the operator to skip the page, which is how a real outage gets
    # missed. Fail-closed is kept -- an unchecked backend is still a gap and
    # still leaves ``ok`` -- but it is reported as UNVERIFIED, not as down.
    down = [m for m in members if not m["up"]]
    unverified = [m for m in members if m["up"] and m["health"].lower() == "disable"]
    if members:
        bits.append("%d/%d backends up" % (len(members) - len(down), len(members)))
    if down and len(down) == len(members):
        status, sfx = apply_fact(status, "backends_all_down", sev)
        bits.append("ALL backends down" + sfx)
    elif down:
        status, sfx = apply_fact(status, "backends_partial_down", sev)
        bits.append("down: " + ", ".join("%s:%d" % (m["server"], m["port"])
                                         for m in down[:4]) + sfx)
    if unverified:
        status, sfx = apply_fact(status, "backends_unverified", sev)
        bits.append("%d/%d backends have NO health check — state unverified (%s)%s"
                    % (len(unverified), len(members),
                       ", ".join("%s:%d" % (m["server"], m["port"])
                                 for m in unverified[:4]), sfx))
    n = row["sessions"]
    if crit_num and n >= crit_num:
        status = "crit"
        bits.append(">= crit %g" % crit_num)
    elif warn_num and n >= warn_num:
        status = worst([status, "warn"])
        bits.append(">= warn %g" % warn_num)
    if prev_fingerprint and fingerprint != prev_fingerprint:
        status, sfx = apply_fact(status, "policy_shape_changed", sev)
        bits.append("shape changed since last sample" + sfx)
    return status, "; ".join(bits)


def parse_traffic(res: Any) -> dict:
    """Normalise ``policy/policytraffic``.

    Two shapes, both live-verified: a bare list for the aggregate
    pseudo-policies, and ``{throughput, cache_enabled, cache_tp}`` for a named
    policy. Values are **bytes per second**, oldest sample first — the GUI
    renders ``value * 8 / 1024`` as Kb/s.
    """
    cache_enabled = False
    cache: list[int] | None = None
    if isinstance(res, dict):
        series = res.get("throughput") or []
        cache_enabled = bool(res.get("cache_enabled"))
        if cache_enabled:
            cache = [_i(v) for v in (res.get("cache_tp") or [])]
    elif isinstance(res, list):
        series = res
    else:
        return {}
    return {"bps": [_i(v) for v in series],
            "cache_enabled": cache_enabled, "cache_bps": cache}


def traffic_stats(bps: list[int]) -> dict:
    """Average / peak / latest throughput over the returned window.

    Peak is kept alongside the average because a four-second burst vanishes into
    a 60-point mean, and the burst is usually what the operator opened the chart
    to find.
    """
    if not bps:
        return {"samples": 0, "avg_bps": 0.0, "peak_bps": 0.0, "last_bps": 0.0,
                "avg_mbps": 0.0, "peak_mbps": 0.0, "last_mbps": 0.0}
    avg = sum(bps) / float(len(bps))
    peak = float(max(bps))
    last = float(bps[-1])
    mb = lambda v: round(v * 8.0 / 1_000_000.0, 4)  # noqa: E731
    return {"samples": len(bps), "avg_bps": avg, "peak_bps": peak,
            "last_bps": last, "avg_mbps": mb(avg), "peak_mbps": mb(peak),
            "last_mbps": mb(last)}


def fmt_mbps(v: float) -> str:
    if v >= 1.0:
        return "%.2f Mbps" % v
    return "%.0f Kbps" % (v * 1000.0)


def classify_throughput(stats: dict, *, warn_num: float,
                        crit_num: float) -> tuple[str, str]:
    """Grade throughput on the PEAK of the window, in Mbps.

    Peak rather than average: a link saturating for part of the window is the
    event, and averaging it away is how a saturation alert gets missed.
    """
    if not stats or not stats.get("samples"):
        return "error", "device returned no traffic samples"
    bits = ["avg %s" % fmt_mbps(stats["avg_mbps"]),
            "peak %s" % fmt_mbps(stats["peak_mbps"]),
            "%ds window" % stats["samples"]]
    status = "ok"
    peak = stats["peak_mbps"]
    if crit_num and peak >= crit_num:
        status = "crit"
        bits.append(">= crit %g Mbps" % crit_num)
    elif warn_num and peak >= warn_num:
        status = "warn"
        bits.append(">= warn %g Mbps" % warn_num)
    return status, "; ".join(bits)


def parse_transactions(rows: Any) -> dict:
    """Normalise ``system/status.httptransactions`` (``[{time, count}, ...]``)."""
    buckets = []
    for r in (rows or []):
        if not isinstance(r, dict):
            continue
        buckets.append({"time": str(r.get("time") or ""), "count": _i(r.get("count"))})
    total = sum(b["count"] for b in buckets)
    return {"buckets": buckets, "total": total,
            "last": buckets[-1]["count"] if buckets else 0,
            "peak": max((b["count"] for b in buckets), default=0)}


def classify_transactions(tx: dict, *, sev: dict | None = None,
                          warn_num: float, crit_num: float,
                          carrying: dict | None = None) -> tuple[str, str]:
    """Grade HTTP transaction volume over the window.

    An empty bucket list is ``error``, not ``ok``: the appliance answers
    ``errcode 0`` with no rows when the policy name is unknown, so "no buckets"
    means the probe is misconfigured rather than idle.

    An all-zero bucket list is ``warn`` when ``policystatus`` says the policy is
    carrying traffic. VERIFIED on fortiweb08, 2026-07-28: a policy handling
    ~2 700 req/s over a measured six-minute load test reported **0**
    transactions in every bucket, and the same policy reported **417 059** the
    moment a ``web-protection-profile`` was attached to it — nothing else
    changed, and enabling the global traffic log beforehand had made no
    difference. [Probable] the per-policy counter is keyed off the protection
    profile, so a policy without one is invisible to this endpoint.

    Whatever the mechanism, the failure mode is the one this codebase refuses to
    ship: a silent zero that grades ``ok`` on a saturated service. ``carrying``
    is the policy's row from ``policystatus`` (sessions / conn-per-sec); it is
    only ever fetched when the count is zero, so the normal path costs nothing.
    """
    if not tx or not tx["buckets"]:
        return "error", "no transaction buckets returned (unknown policy name?)"
    if not tx["total"] and carrying:
        live = max(_i(carrying.get("sessions")), _i(carrying.get("conn_per_sec")))
        if live > 0:
            _st, _sfx = apply_fact("ok", "transactions_zero_under_load", sev)
            return _st, ((
                "0 transactions reported, but the policy is carrying traffic "
                "right now (%d session(s), %d conn/s) — this endpoint reports "
                "nothing for a policy with no web-protection-profile attached"
                % (_i(carrying.get("sessions")),
                   _i(carrying.get("conn_per_sec")))) + _sfx)
    bits = ["%d transactions" % tx["total"],
            "peak %d/bucket" % tx["peak"],
            "%d buckets" % len(tx["buckets"])]
    status = "ok"
    if crit_num and tx["total"] >= crit_num:
        status = "crit"
        bits.append(">= crit %g" % crit_num)
    elif warn_num and tx["total"] >= warn_num:
        status = "warn"
        bits.append(">= warn %g" % warn_num)
    return status, "; ".join(bits)


# ---------------------------------------------------------------------------
# REST monitor API — runners (network I/O)
# ---------------------------------------------------------------------------

def _api_client(probe):
    """Build the monitor-API client this probe needs, or explain why we cannot.

    Returns ``(client, error_dict)``. The gate is per KIND, not per page: a
    FortiAuthenticator supports ``licence``/``tokens`` and nothing else, a
    FortiWeb the four traffic kinds and nothing else, and the refusal names both
    the kind and the product. Falling through to a shared client would have
    reported zeroes on a device that merely answers different paths -- and a
    zero on a monitoring page reads as "idle", not as "asked the wrong box".
    """
    ap = getattr(probe, "appliance", None)
    if ap is None:
        return None, {"status": "error", "detail": "probe has no device",
                      "payload": {}}
    kind = getattr(probe, "kind", "") or ""
    product = ap.kind or ""
    if not supports(kind, product):
        allowed = products_for(kind) or ("any product",)
        return None, {"status": "error",
                      "detail": "%s probes support %s only (device is %s)"
                                % (KIND_LABEL.get(kind, kind or "monitor API"),
                                   "/".join(allowed), product or "unknown"),
                      "payload": {"product": product, "kind": kind}}
    if product == "fortiauthenticator":
        from ..clients.fortiauthenticator import FortiAuthenticatorClient
        return (FortiAuthenticatorClient(ap, timeout=float(probe.timeout_s or 15)),
                None)
    if product == "fortigate":
        from ..clients.fortigate import FortiGateClient
        return FortiGateClient(ap, timeout=float(probe.timeout_s or 15)), None
    if product == "fortiadc":
        from ..clients.fortiadc import FortiADCClient
        return FortiADCClient(ap, timeout=float(probe.timeout_s or 15)), None
    from ..clients.fortiweb import FortiWebClient
    return FortiWebClient(ap, timeout=float(probe.timeout_s or 15)), None


#: ``endpoint`` a FortiADC sample names in its payload.
ADC_ENDPOINT = "status_history/vs_status + load_balance_pool"


def _adc_rows(client, only: str | None = None) -> tuple[list, str]:
    """``(rows, error)`` of ``adc_ops.vs_runtime`` in the client's own style."""
    from . import adc_ops
    try:
        return adc_ops.vs_runtime(client, only=only), ""
    except Exception as exc:  # noqa: BLE001 — a refused read is a result
        return [], str(exc)


def run_sessions(probe) -> dict:
    """Box-wide concurrent sessions + connection rate, over REST."""
    client, err = _api_client(probe)
    if err:
        return err
    if probe.appliance.kind == "fortiadc":
        rows, error = _adc_rows(client)
        res = {"sessionCount": sum(r["sessions"] for r in rows),
               "connCntPerSec": round(sum(r["conn_per_sec"] for r in rows)),
               "virtual_servers": len(rows)}
    else:
        res, error = client.system_resource()
    if error:
        return {"status": "crit", "detail": "API unreachable: %s" % error,
                "payload": {"endpoint": "system/status.systemresource",
                            "error": error}}
    box = parse_system_resource(res)
    status, detail = classify_sessions(
        box, warn_num=th.num(probe, "warn_num"),
        crit_num=th.num(probe, "crit_num"))
    return {
        "status": status, "detail": detail,
        "value_num": box.get("sessions"),
        "value2_num": box.get("conn_per_sec"),
        "fingerprint": sha8("%s|%s" % (box.get("log_disk"), box.get("db_status"))),
        "payload": {"endpoint": "system/status.systemresource", "box": box,
                    "raw": res},
    }


def run_policy_sessions(probe, prev) -> dict:
    """Sessions, connection rate and latency for ONE server policy.

    Two calls: ``policystatus`` for the policy row and ``policystatus.detail``
    for its pool members. The member call is best-effort — losing backend health
    must degrade the detail, not void the session count.
    """
    client, err = _api_client(probe)
    if err:
        return err
    name = (probe.target or "").strip()
    if not name:
        return {"status": "error", "detail": "probe has no policy name",
                "payload": {}}
    if probe.appliance.kind == "fortiadc":
        return _run_vs_sessions(probe, prev, client, name)
    rows, error = client.policy_status()
    if error:
        return {"status": "crit", "detail": "API unreachable: %s" % error,
                "payload": {"endpoint": "policy/policystatus", "error": error}}
    parsed = parse_policy_rows(rows)
    row = next((r for r in parsed if r["name"] == name), None)
    if row is None:
        return {"status": "crit",
                "detail": "policy %r not reported by the device (deleted?)" % name,
                "payload": {"endpoint": "policy/policystatus",
                            "known": [r["name"] for r in parsed]}}
    members, m_err = client.policy_health(name)
    parsed_members = parse_pool_members(members)
    fp = policy_fingerprint(row, parsed_members)
    status, detail = classify_policy_sessions(
        row, parsed_members,
        warn_num=th.num(probe, "warn_num"), crit_num=th.num(probe, "crit_num"),
        warn_ms=int(th.num(probe, "warn_ms")), fingerprint=fp,
        sev=fact_severities(probe),
        prev_fingerprint=(prev.fingerprint if prev else ""))
    if m_err:
        detail = "%s; backend health unavailable: %s" % (detail, m_err)
    return {
        "status": status, "detail": detail,
        "value_num": row["sessions"], "value2_num": row["app_response_time"],
        "fingerprint": fp,
        "payload": {"endpoint": "policy/policystatus(+.detail)", "policy": row,
                    "members": parsed_members, "members_error": m_err},
    }


def _run_vs_sessions(probe, prev, client, name: str) -> dict:
    """:func:`run_policy_sessions` for a FortiADC virtual server."""
    rows, error = _adc_rows(client, only=name)
    if error:
        return {"status": "crit", "detail": "API unreachable: %s" % error,
                "payload": {"endpoint": ADC_ENDPOINT, "error": error}}
    if not rows:
        return {"status": "crit",
                "detail": "virtual server %r not reported by the device (deleted?)" % name,
                "payload": {"endpoint": ADC_ENDPOINT}}
    row, members = rows[0], rows[0]["members"]
    fp, sev = policy_fingerprint(row, members), fact_severities(probe)
    status, detail = classify_policy_sessions(
        row, members, warn_num=th.num(probe, "warn_num"), crit_num=th.num(probe, "crit_num"),
        warn_ms=int(th.num(probe, "warn_ms")), fingerprint=fp, sev=sev,
        prev_fingerprint=(prev.fingerprint if prev else ""))
    # DEAD with no member failing its check: every member was taken out of
    # rotation, or the pool is empty. Nothing serves, and no member row says so.
    if row["availability"] == "DEAD" and all(m["up"] for m in members):
        status, sfx = apply_fact(status, "backends_all_down", sev)
        detail += "; no back-end in rotation" + sfx
    return {"status": status, "detail": detail.replace("policy ", "virtual server ", 1),
            "value_num": row["sessions"], "value2_num": row["app_response_time"],
            "fingerprint": fp,
            "payload": {"endpoint": ADC_ENDPOINT, "policy": row, "members": members,
                        "members_error": ""}}


def run_throughput(probe) -> dict:
    """HTTP throughput for one policy, or for the ``Total HTTP Throughput``
    aggregate when the probe targets it."""
    client, err = _api_client(probe)
    if err:
        return err
    name = (probe.target or "").strip() or TOTAL_HTTP
    if probe.appliance.kind == "fortiadc":
        from .adc_ops import VS_WINDOW_S
        rows, error = _adc_rows(client, only=None if name == TOTAL_HTTP else name)
        if not error and not rows and name != TOTAL_HTTP:
            error = "virtual server %r not reported by the device (deleted?)" % name
        # one mean over the device's window, as that many equal one-second samples
        res = [sum(r["in_bps"] + r["out_bps"] for r in rows) / 8] * VS_WINDOW_S
    else:
        res, error = client.policy_traffic(name)
    if error:
        return {"status": "crit", "detail": "API unreachable: %s" % error,
                "payload": {"endpoint": "policy/policytraffic", "target": name,
                            "error": error}}
    tr = parse_traffic(res)
    stats = traffic_stats(tr.get("bps") or [])
    status, detail = classify_throughput(
        stats, warn_num=th.num(probe, "warn_num"),
        crit_num=th.num(probe, "crit_num"))
    if tr.get("cache_enabled"):
        c = traffic_stats(tr.get("cache_bps") or [])
        detail = "%s; cached avg %s" % (detail, fmt_mbps(c["avg_mbps"]))
    return {
        "status": status, "detail": detail,
        "value_num": stats["avg_mbps"], "value2_num": stats["peak_mbps"],
        "fingerprint": "",
        "payload": {"endpoint": "policy/policytraffic", "target": name,
                    "stats": stats, "cache_enabled": tr.get("cache_enabled"),
                    "window_s": stats["samples"], "unit": "Mbps",
                    "note": "device returns %ds of 1s samples in bytes/s"
                            % TRAFFIC_WINDOW_S},
    }


def run_transactions(probe) -> dict:
    """HTTP transaction counts for one policy over ``stale_after_h`` hours."""
    client, err = _api_client(probe)
    if err:
        return err
    name = (probe.target or "").strip()
    if not name:
        return {"status": "error", "detail": "probe has no policy name",
                "payload": {}}
    if name in TRAFFIC_AGGREGATES:
        return {"status": "error",
                "detail": "httptransactions needs a real policy name, not %r" % name,
                "payload": {"target": name}}
    # ``stale_after_h`` doubles as this probe's LOOKBACK WINDOW, which is not
    # a threshold and is therefore not inherited. It is now nullable, and the
    # old ``or 1`` would have silently narrowed a 6-hour window to 1 hour on
    # every migrated probe -- fewer transactions counted, read as a quiet
    # service.
    hours = max(1, int(probe.stale_after_h
                       if probe.stale_after_h is not None else 6))
    rows, error = client.http_transactions(name, hours)
    if error:
        return {"status": "crit", "detail": "API unreachable: %s" % error,
                "payload": {"endpoint": "system/status.httptransactions",
                            "target": name, "error": error}}
    tx = parse_transactions(rows)
    # Only when the answer is zero do we pay for a second call, to tell "idle"
    # apart from "cannot report" (see classify_transactions). A failure here is
    # swallowed on purpose: the cross-check is a refinement of the grade, and
    # losing it must not turn a working probe into an error.
    carrying = None
    if not tx["total"]:
        try:
            rows2, err2 = client.policy_status()
            if not err2:
                carrying = next((p for p in parse_policy_rows(rows2)
                                 if p["name"] == name), None)
        except Exception:  # noqa: BLE001
            carrying = None
    status, detail = classify_transactions(
        tx, warn_num=th.num(probe, "warn_num"),
        crit_num=th.num(probe, "crit_num"), carrying=carrying,
        sev=fact_severities(probe))
    return {
        "status": status, "detail": "%s over %dh" % (detail, hours),
        "value_num": tx["total"], "value2_num": tx["last"],
        "fingerprint": "",
        "payload": {"endpoint": "system/status.httptransactions",
                    "target": name, "hours": hours, "total": tx["total"],
                    "peak": tx["peak"], "buckets": tx["buckets"][-24:],
                    "live_sessions": (carrying or {}).get("sessions"),
                    "live_conn_per_sec": (carrying or {}).get("conn_per_sec")},
    }

# ---------------------------------------------------------------------------
# FortiAuthenticator monitor API — pure parsing / classification
# ---------------------------------------------------------------------------
#
# Everything below reads ONE call: ``GET /api/v1/systeminfo/``. Measured on
# fac01 at 15-50 ms, and it carries the whole picture -- cpu, memory, disk, the
# per-feature licence counters, the FortiToken pools and the HA peer serial. A
# probe per counter would have multiplied round trips for data that is free in
# aggregate (the lesson already paid for in ``metrics_collect``).
#
# Live shape, VERIFIED 2026-08-05 (fac01, FACVMKVM v8.0.3 build0099):
#
#     {"cpu": "0%", "memory": "64%", "disk": "0%",
#      "memory_usage_detail": {"available": "1427344.0 KB",
#                              "total": "4032452.0 KB",
#                              "used": "2605108.0 KB"},
#      "disk_usage_detail":   {"total": "59768832.0 KB", "used": "0.0 KB"},
#      "users_usage_detail":  {"max": 5, "used": 2},
#      "groups_usage_detail": {"max": 3, "used": 0},
#      "fsso_usage_detail":   {"max": 5, "used": 0},
#      "ssoma_usage_detail":  {"max": 5, "used": 0},
#      "ftk_usage_detail":    {"populated": 0, "used": 0},
#      "ftm_usage_detail":    {"populated": 0, "used": 0},
#      "ha_sn": "", "sn": "FAC-VM0000000000",
#      "firmware": "FACVMKVM v8.0.3, build0099 (GA)"}
#
# Note the two spellings of "how much of it exists": the licence counters use
# ``max``, the token pools use ``populated``. They are NOT interchangeable --
# ``max`` is what the licence permits, ``populated`` is what has actually been
# imported -- so they are read by name, never by position.

#: Licence counters graded by the ``licence`` kind: target -> (field, label).
FAC_CAPACITY = {
    "users":  ("users_usage_detail",  "licensed users"),
    "groups": ("groups_usage_detail", "user groups"),
    "fsso":   ("fsso_usage_detail",   "FSSO users"),
    "ssoma":  ("ssoma_usage_detail",  "SSO mobility agents"),
}

#: Token pools graded by the ``tokens`` kind: target -> (field, label).
FAC_TOKENS = {
    "ftm": ("ftm_usage_detail", "FortiToken Mobile"),
    "ftk": ("ftk_usage_detail", "hardware FortiTokens"),
}

DEFAULT_FAC_RESOURCE = "users"
DEFAULT_FAC_TOKEN = "ftm"

_PCT_TEXT = re.compile(r"(?P<v>\d+(?:\.\d+)?)")
_KB_TEXT = re.compile(r"(?P<v>\d+(?:\.\d+)?)\s*(?P<unit>[KMGT]?B)?", re.I)
_KB_MULT = {"B": 1, "KB": 1024, "MB": 1024 ** 2,
            "GB": 1024 ** 3, "TB": 1024 ** 4}


def fac_pct(value: Any) -> float | None:
    """``"64%"`` / ``64`` / ``"64"`` -> ``64.0``; anything else -> ``None``.

    The device sends percentages as SUFFIXED STRINGS. ``float("64%")`` raises,
    so a naive coercion would have turned every reading into an exception and
    every exception into an ``error`` sample on a healthy box.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    m = _PCT_TEXT.search(str(value))
    return float(m.group("v")) if m else None


def fac_bytes(value: Any) -> int | None:
    """``"4032452.0 KB"`` -> bytes. Unit-less numbers are assumed KB, which is
    what every ``*_usage_detail`` field on this firmware uses."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(float(value) * 1024)
    m = _KB_TEXT.search(str(value))
    if not m:
        return None
    unit = (m.group("unit") or "KB").upper()
    return int(float(m.group("v")) * _KB_MULT.get(unit, 1024))


def _usage(block: Any, total_key: str) -> dict | None:
    """Normalise one ``*_usage_detail`` block to ``{used, total, pct}``.

    ``total`` may legitimately be 0 (an unlicensed feature, or a token pool
    with nothing imported). ``pct`` is then ``None`` -- NOT 0 -- because "none
    of an empty pool is consumed" and "this feature has no ceiling" are both
    true and neither is a health reading.
    """
    if not isinstance(block, dict):
        return None
    used = _i(block.get("used"))
    total = _i(block.get(total_key))
    pct = round(used / total * 100.0, 1) if total > 0 else None
    return {"used": used, "total": total, "pct": pct}


def parse_fac_systeminfo(info: Any) -> dict:
    """``GET /api/v1/systeminfo/`` -> one flat dict every FAC reader shares.

    Single parser on purpose: the ``cpu``/``memory`` probes, the ``licence``
    and ``tokens`` probes and the ``box``/``capacity`` scrape collectors all
    consume this. Two parsers would be two places for the vendor's next field
    rename to be half-fixed.

    The client already unwraps the singleton, but a *collection* shape is
    tolerated here (first row) so a firmware that starts wrapping this resource
    degrades to correct rather than to empty.
    """
    if isinstance(info, list):
        info = info[0] if info and isinstance(info[0], dict) else {}
    if not isinstance(info, dict):
        info = {}
    out: dict = {
        "cpu_busy": fac_pct(info.get("cpu")),
        "mem_used_pct": fac_pct(info.get("memory")),
        "disk_used_pct": fac_pct(info.get("disk")),
        "firmware": str(info.get("firmware") or ""),
        "sn": str(info.get("sn") or ""),
        "ha_peer_sn": str(info.get("ha_sn") or ""),
    }
    mem = info.get("memory_usage_detail") or {}
    disk = info.get("disk_usage_detail") or {}
    out["mem_used_bytes"] = fac_bytes(mem.get("used"))
    out["mem_total_bytes"] = fac_bytes(mem.get("total"))
    out["mem_available_bytes"] = fac_bytes(mem.get("available"))
    out["disk_used_bytes"] = fac_bytes(disk.get("used"))
    out["disk_total_bytes"] = fac_bytes(disk.get("total"))
    out["capacity"] = {key: _usage(info.get(field), "max")
                       for key, (field, _lbl) in FAC_CAPACITY.items()}
    out["tokens"] = {key: _usage(info.get(field), "populated")
                     for key, (field, _lbl) in FAC_TOKENS.items()}
    return out


def _grade_pct(pct: float, *, warn_num: float, crit_num: float) -> tuple[str, str]:
    """Shared threshold ladder for the two FAC kinds. Direction is the same as
    every other probe in the product: at or above the line is bad. 0 disables."""
    if crit_num and pct >= crit_num:
        return "crit", "at or over the critical threshold (%g%%)" % crit_num
    if warn_num and pct >= warn_num:
        return "warn", "over the warning threshold (%g%%)" % warn_num
    return "ok", ""


def classify_licence(resource: str, cap: dict | None, *,
                     warn_num: float, crit_num: float) -> tuple[str, str]:
    """Grade one licence counter on PERCENT CONSUMED.

    This is the FortiAuthenticator's throughput gauge. An identity appliance
    does not run out of bandwidth, it runs out of *entitlement*: fac01 ships
    ``users_usage_detail {max: 5}`` unlicensed, and the 6th user is simply
    refused authentication.

    A ceiling of 0 is ``unknown``, never ``ok``. It means the device declared
    no limit for this feature, and reporting an unmeasured feature as healthy
    is the exact failure the Fleet health badge was rebuilt to stop.
    """
    label = FAC_CAPACITY.get(resource, (None, resource))[1]
    if cap is None:
        return "error", "device did not report %s usage" % label
    if cap["total"] <= 0:
        return "unknown", ("%s: no ceiling reported (%d in use) -- feature "
                           "unlicensed, or unlimited on this model"
                           % (label, cap["used"]))
    pct = cap["pct"] or 0.0
    status, note = _grade_pct(pct, warn_num=warn_num, crit_num=crit_num)
    bits = ["%d of %d %s (%.1f%%)" % (cap["used"], cap["total"], label, pct),
            "%d free" % max(0, cap["total"] - cap["used"])]
    if note:
        bits.append(note)
    return status, "; ".join(bits)


def classify_tokens(ttype: str, tok: dict | None, *,
                    warn_num: float, crit_num: float) -> tuple[str, str]:
    """Grade one FortiToken pool on PERCENT ASSIGNED.

    Graded in the same direction as everything else even though the operator's
    worry is the opposite one ("am I running OUT of tokens"): a page where one
    row's threshold means "at or below" is a page where the next threshold gets
    set backwards. The free count is in the detail line and in ``value2_num``.

    An empty pool is ``unknown``. Zero imported tokens is a legitimate state on
    a device that does not use MFA, and 0 % of nothing is not health.
    """
    label = FAC_TOKENS.get(ttype, (None, ttype))[1]
    if tok is None:
        return "error", "device did not report %s inventory" % label
    if tok["total"] <= 0:
        return "unknown", ("no %s loaded on this device -- nothing to assign, "
                           "so nothing to grade" % label)
    pct = tok["pct"] or 0.0
    status, note = _grade_pct(pct, warn_num=warn_num, crit_num=crit_num)
    bits = ["%d of %d %s assigned (%.1f%%)"
            % (tok["used"], tok["total"], label, pct),
            "%d free" % max(0, tok["total"] - tok["used"])]
    if note:
        bits.append(note)
    return status, "; ".join(bits)


def _fac_systeminfo(probe):
    """``(parsed, error_dict)`` -- one systeminfo read, shared by three kinds."""
    client, err = _api_client(probe)
    if err:
        return None, err
    try:
        info = client.sys_status()
    except Exception as exc:  # noqa: BLE001 -- an unreachable box is a result
        return None, {"status": "crit",
                      "detail": "monitor API unreachable: %s" % exc,
                      "payload": {"endpoint": "/api/v1/systeminfo/",
                                  "error": str(exc)}}
    return parse_fac_systeminfo(info), None


def _run_box_rest(probe, kind: str) -> dict:
    """CPU / memory for a FortiAuthenticator, read over REST."""
    meta = BOX_METRICS.get(kind)
    if not meta:
        return {"status": "error", "detail": "unknown box metric %r" % kind,
                "payload": {}}
    parsed, err = _fac_systeminfo(probe)
    if err:
        return err
    val = parsed.get(meta["key"])
    if val is None:
        return {"status": "error",
                "detail": ("/api/v1/systeminfo/ returned no %s reading -- "
                           "parsed fields captured in the sample payload"
                           % meta["label"]),
                "payload": {"endpoint": "/api/v1/systeminfo/",
                            "metric": kind, "parsed": parsed}}
    status, note = _grade_pct(float(val),
                              warn_num=th.num(probe, "warn_pct", kind),
                              crit_num=th.num(probe, "crit_pct", kind))
    bits = ["%s %g%%" % (meta["label"], val)]
    if kind == "memory" and parsed.get("mem_used_bytes"):
        bits.append("%d MB used of %d MB"
                    % (parsed["mem_used_bytes"] // (1024 ** 2),
                       (parsed.get("mem_total_bytes") or 0) // (1024 ** 2)))
    if note:
        bits.append(note)
    return {
        "status": status, "detail": "; ".join(bits),
        "value_num": float(val),
        "value2_num": (parsed.get("disk_used_pct") if kind == "memory" else None),
        "fingerprint": "",
        "payload": {"endpoint": "/api/v1/systeminfo/", "metric": kind,
                    "transport": "rest", "parsed": parsed},
    }


# ---------------------------------------------------------------------------
# FortiGate box metrics — REST ``monitor/system/resource/usage``
# ---------------------------------------------------------------------------

FGT_RESOURCE_ENDPOINT = "/api/v2/monitor/system/resource/usage"

#: FortiOS resource member -> the key every box reader shares (the ``cpu`` /
#: ``memory`` keys are :data:`BOX_METRICS`'s, so the grading is the same).
FGT_RESOURCE_KEYS = (
    ("cpu", "cpu_busy"),
    ("mem", "mem_used_pct"),
    ("disk", "disk_used_pct"),
    ("session", "sessions"),
)


def _fgt_current(member: Any):
    """``[{"current": 7, "historical": {...}}]`` -> 7.0; anything else -> None.

    A bare number or a bare dict is tolerated so a firmware that unwraps the
    one-element list degrades to correct, not to empty. Absent stays None:
    a missing reading graded as 0 % would read as an idle box.
    """
    if isinstance(member, list):
        member = member[0] if member else None
    if isinstance(member, dict):
        member = member.get("current")
    if member is None or isinstance(member, bool):
        return None
    try:
        return float(member)
    except (TypeError, ValueError):
        return None


def parse_fgt_resource_usage(results: Any) -> dict:
    """``GET /api/v2/monitor/system/resource/usage`` ``results`` -> flat dict.

    One parser for the ``cpu`` / ``memory`` probes and the ``box`` scrape
    collector. UNVERIFIED against a live FortiGate: the endpoint and its shape
    are FortiOS's documented monitor API, not a measurement on fgt02, so every
    member is read defensively and a member that is not there is ``None``.
    """
    if not isinstance(results, dict):
        results = {}
    return {key: _fgt_current(results.get(src)) for src, key in FGT_RESOURCE_KEYS}


def _run_box_fgt(probe, kind: str) -> dict:
    """CPU / memory for a FortiGate, read over REST. Never raises."""
    meta = BOX_METRICS.get(kind)
    if not meta:
        return {"status": "error", "detail": "unknown box metric %r" % kind,
                "payload": {}}
    client, err = _api_client(probe)
    if err:
        return err
    try:
        results, fail = client.resource_usage()
    except Exception as exc:  # noqa: BLE001 -- an unreachable box is a result
        results, fail = None, "%s: %s" % (type(exc).__name__, exc)
    if fail:
        return {"status": "crit",
                "detail": "monitor API did not answer: %s" % fail,
                "payload": {"endpoint": FGT_RESOURCE_ENDPOINT,
                            "transport": "rest", "error": str(fail)}}
    parsed = parse_fgt_resource_usage(results)
    val = parsed.get(meta["key"])
    if val is None:
        return {"status": "error",
                "detail": ("%s returned no %s reading -- the members it did "
                           "return are captured in the sample payload"
                           % (FGT_RESOURCE_ENDPOINT, meta["label"])),
                "payload": {"endpoint": FGT_RESOURCE_ENDPOINT, "metric": kind,
                            "transport": "rest", "parsed": parsed,
                            "members": sorted(results)[:40]}}
    status, note = _grade_pct(val, warn_num=th.num(probe, "warn_pct", kind),
                              crit_num=th.num(probe, "crit_pct", kind))
    bits = ["%s %g%%" % (meta["label"], val)]
    if note:
        bits.append(note)
    return {
        "status": status, "detail": "; ".join(bits),
        "value_num": val,
        "value2_num": None,
        "fingerprint": "",
        "payload": {"endpoint": FGT_RESOURCE_ENDPOINT, "metric": kind,
                    "transport": "rest", "parsed": parsed},
    }


def run_licence(probe) -> dict:
    """Licence headroom for one counter (users / groups / fsso / ssoma)."""
    resource = ((probe.target or "").strip().lower() or DEFAULT_FAC_RESOURCE)
    if resource not in FAC_CAPACITY:
        return {"status": "error",
                "detail": "unknown licence counter %r -- pick one of %s"
                          % (resource, ", ".join(sorted(FAC_CAPACITY))),
                "payload": {"target": resource,
                            "choices": sorted(FAC_CAPACITY)}}
    parsed, err = _fac_systeminfo(probe)
    if err:
        return err
    cap = (parsed.get("capacity") or {}).get(resource)
    status, detail = classify_licence(
        resource, cap, warn_num=th.num(probe, "warn_num"),
        crit_num=th.num(probe, "crit_num"))
    return {
        "status": status, "detail": detail,
        "value_num": (cap or {}).get("pct"),
        "value2_num": (cap or {}).get("used"),
        # The CEILING is in the fingerprint, not just the usage: a relicensing
        # (5 -> 500 users) is an event worth surfacing in the change strip, and
        # a percentage alone would show it as a sudden drop in consumption.
        "fingerprint": sha8("%s:%s" % (resource, (cap or {}).get("total"))),
        "payload": {"endpoint": "/api/v1/systeminfo/", "target": resource,
                    "capacity": parsed.get("capacity"),
                    "sn": parsed.get("sn"), "firmware": parsed.get("firmware")},
    }


def run_tokens(probe) -> dict:
    """FortiToken pool consumption (ftm / ftk)."""
    ttype = ((probe.target or "").strip().lower() or DEFAULT_FAC_TOKEN)
    if ttype not in FAC_TOKENS:
        return {"status": "error",
                "detail": "unknown token pool %r -- pick one of %s"
                          % (ttype, ", ".join(sorted(FAC_TOKENS))),
                "payload": {"target": ttype, "choices": sorted(FAC_TOKENS)}}
    parsed, err = _fac_systeminfo(probe)
    if err:
        return err
    tok = (parsed.get("tokens") or {}).get(ttype)
    status, detail = classify_tokens(
        ttype, tok, warn_num=th.num(probe, "warn_num"),
        crit_num=th.num(probe, "crit_num"))
    free = (max(0, tok["total"] - tok["used"]) if tok else None)
    return {
        "status": status, "detail": detail,
        "value_num": (tok or {}).get("pct"), "value2_num": free,
        "fingerprint": sha8("%s:%s" % (ttype, (tok or {}).get("total"))),
        "payload": {"endpoint": "/api/v1/systeminfo/", "target": ttype,
                    "tokens": parsed.get("tokens"), "free": free},
    }


# ---------------------------------------------------------------------------
# Orchestration + persistence
# ---------------------------------------------------------------------------

def latest_sample(probe, *, session=None):
    from ..models import MonitorSample, db

    session = session or db.session
    return (session.query(MonitorSample)
            .filter(MonitorSample.probe_id == probe.id)
            .order_by(MonitorSample.ts.desc()).first())


def prune(probe_id: int, keep: int = DEFAULT_RETENTION, *, session=None,
          now: datetime | None = None) -> int:
    """Drop all but the newest ``keep`` samples of a probe -- never one of the
    current hour: :func:`rollup_probe` rebuilds that bucket from raw, and a crit
    pruned before it would vanish from the hour/day history. Returns rows removed."""
    from ..models import MonitorSample, db

    session = session or db.session
    floor = bucket_key(now or datetime.utcnow(), "hour")
    ids = [row.id for row in
           session.query(MonitorSample.id, MonitorSample.ts)
           .filter(MonitorSample.probe_id == probe_id)
           .order_by(MonitorSample.ts.desc()).offset(keep).all()
           if row.ts < floor]
    if not ids:
        return 0
    (session.query(MonitorSample)
     .filter(MonitorSample.id.in_(ids))
     .delete(synchronize_session=False))
    return len(ids)


def run_probe(probe, *, session=None, https: tuple | None = None,
              result: dict | None = None) -> dict:
    """Execute one probe, persist a sample, update the probe row.

    ``https`` is the probe's network result when :func:`sweep` fetched it ahead.
    ``result`` is a finished outcome to record as-is (the sweep reuses a
    connection failure for the other probes of the same device and channel).

    Never raises: an exception inside a probe becomes an ``error`` sample, so
    one broken target can never sink a scheduled sweep over the whole fleet.
    """
    from ..models import MonitorSample, db

    session = session or db.session
    prev = latest_sample(probe, session=session)
    product = getattr(getattr(probe, "appliance", None), "kind", "") or ""
    try:
        if result is not None:
            out = result
        elif probe.kind not in KINDS:
            out = {"status": "error",
                   "detail": f"unknown probe kind {probe.kind!r}", "payload": {}}
        # One gate for every kind, before any transport is opened. Without it a
        # probe the form let you create is a probe the runner answers with a
        # transport-level exception -- "CLI unreachable", "API unreachable" --
        # which reads as a broken device rather than an inapplicable check.
        elif not supports(probe.kind, product):
            out = {"status": "error",
                   "detail": "%s is not measurable on %s (supported: %s)"
                             % (KIND_LABEL.get(probe.kind, probe.kind),
                                product or "an unknown product",
                                "/".join(products_for(probe.kind) or ("any",))),
                   "payload": {"kind": probe.kind, "product": product}}
        elif probe.kind == "https":
            out = run_https(probe, https)
        elif probe.kind == "interface":
            out = run_interface(probe, prev)
        elif probe.kind in BOX_METRICS:
            out = run_box(probe, probe.kind)
        elif probe.kind == "proxyd":
            out = run_proxyd(probe, prev)
        elif probe.kind == "sessions":
            out = run_sessions(probe)
        elif probe.kind == "policy_sessions":
            out = run_policy_sessions(probe, prev)
        elif probe.kind == "throughput":
            out = run_throughput(probe)
        elif probe.kind == "transactions":
            out = run_transactions(probe)
        elif probe.kind == "licence":
            out = run_licence(probe)
        elif probe.kind == "tokens":
            out = run_tokens(probe)
        else:
            out = {"status": "error",
                   "detail": f"unknown probe kind {probe.kind!r}", "payload": {}}
    except Exception as exc:  # noqa: BLE001
        out = {"status": "error", "detail": f"probe crashed: {exc}", "payload": {}}

    sample = MonitorSample(
        probe_id=probe.id, ts=datetime.utcnow(),
        status=out["status"], ok=(out["status"] == "ok"),
        value_num=out.get("value_num"), value2_num=out.get("value2_num"),
        fingerprint=(out.get("fingerprint") or "")[:64],
        detail=(out.get("detail") or "")[:1000],
        payload=json.dumps(out.get("payload") or {})[:60000],
    )
    session.add(sample)
    probe.last_run_at = sample.ts
    probe.last_status = sample.status
    probe.last_detail = sample.detail
    session.commit()
    # Roll up BEFORE pruning. The buckets have to see the samples the retention
    # cap is about to delete, or a probe with a short retention would lose the
    # very history the 7/30-day charts exist to keep. History is never worth
    # failing a probe over, so a rollup error is swallowed after the sample is
    # already durable.
    try:
        rollup_probe(probe.id, session=session)
        session.commit()
    except Exception:  # noqa: BLE001
        session.rollback()
    prune(probe.id, int(probe.retention or DEFAULT_RETENTION), session=session)
    session.commit()
    from . import latency
    latency.keep_probe_value(probe, sample.value_num)
    return {"probe": probe.name, "status": sample.status, "detail": sample.detail}


#: Baseline probe kinds that measure the BOX, not an ADOM.
BOX_PROBE_KINDS = frozenset({"interface", "cpu", "memory", "proxyd"})


def box_probe_owner_elsewhere(appliance):
    """The row of this FortiWeb box that carries the box probes when it is not
    ``appliance`` (services/fwb_global.owner); None otherwise."""
    if appliance is None or (getattr(appliance, "kind", "") or "") != "fortiweb":
        return None
    from . import fwb_global
    o = fwb_global.owner(appliance)
    return o if o is not None and o.id != appliance.id else None


def due_probes(*, session=None, force: bool = False) -> list:
    """Enabled probes whose ``interval_min`` has elapsed (all of them if forced).

    A ``force`` run is somebody pressing *Probe now*, so it reaches every
    enabled probe — you park a device precisely in order to work on it.
    The scheduled path skips probes whose appliance is in **maintenance**,
    which is the same rule ``scheduled_actions._resolve_targets`` already
    applies to harvests: parking a device silences its alerts and its
    automatic runs, and until now it did not silence the one path that still
    opened SSH and REST connections to it every few minutes.

    A probe whose appliance row is missing is treated as NOT parked. Guessing
    the other way would stop collecting and call it healthy.
    """
    from ..models import Appliance, MonitorProbe, db

    session = session or db.session
    # Oldest first (never-run before everything). By NAME, the same first
    # probes won every sweep whose budget ran out and the rest were never
    # measured again (SI-0027: 19 of 420 measured, 401 "unknown" for good).
    rows = (session.query(MonitorProbe)
            .filter(MonitorProbe.enabled.is_(True))
            .order_by(MonitorProbe.last_run_at.asc().nullsfirst(),
                      MonitorProbe.name).all())
    if force:
        return rows
    parked = {
        a.id for a in session.query(Appliance)
        .filter(Appliance.maintenance.is_(True)).all()
    }
    from .scheduled_actions import being_read
    reading = being_read()      # SATOM's own reading is not the load of the device
    rows = [p for p in rows if p.appliance_id not in parked
            and not (p.kind == "cpu" and p.appliance_id in reading)]
    # box probes left on an ADOM row from before 2026-12-17: the box is
    # measured (and alarmed) once, on the row that speaks for it
    elsewhere: dict = {}
    keep = []
    for p in rows:
        if p.kind in BOX_PROBE_KINDS:
            if p.appliance_id not in elsewhere:
                elsewhere[p.appliance_id] = box_probe_owner_elsewhere(
                    session.get(Appliance, p.appliance_id)) is not None
            if elsewhere[p.appliance_id]:
                continue
        keep.append(p)
    rows = keep
    now = datetime.utcnow()
    out = []
    for p in rows:
        if p.last_run_at is None:
            out.append(p)
            continue
        if now - p.last_run_at >= timedelta(minutes=max(1, int(p.interval_min or DEFAULT_PROBE_INTERVAL_MIN))):
            out.append(p)
    return out


#: Wall-clock budget of one sweep, in seconds. The sweep is scheduled every 3
#: minutes and runs INSIDE the scheduler tick, where it is one of several
#: actions that execute one after another: a sweep that overruns its budget
#: does not only overlap its own next trigger, it holds back every other action
#: and every flush the tick performs after it (metrics, the syslog journal).
#: Setting ``monitor.sweep_budget_s`` overrides the default.
SWEEP_BUDGET_S = 120
K_SWEEP_BUDGET = "monitor.sweep_budget_s"


def sweep_budget_s() -> float:
    """The configured sweep budget, or the default when unset or unreadable."""
    try:
        from ..models import AppSetting
        raw = AppSetting.get(K_SWEEP_BUDGET)
    except Exception:  # noqa: BLE001 - no settings table, no app context
        raw = None
    try:
        v = float(str(raw).strip()) if raw not in (None, "") else float(SWEEP_BUDGET_S)
    except (TypeError, ValueError):
        return float(SWEEP_BUDGET_S)
    return v if v > 0 else float(SWEEP_BUDGET_S)


def record_unprobed(probe, detail: str, *, session=None) -> dict:
    """Persist an ``unknown`` sample for a probe the sweep did not reach.

    A probe the budget skipped must leave the same trace a probe that ran would:
    an ``ok`` from the previous sweep standing unchanged would read as "still
    healthy" on the Deep monitors page and in the alert engine, when the truth
    is that nobody looked. ``unknown`` is the status the page and the roll-up
    already reserve for exactly that.
    """
    from ..models import MonitorSample, db

    session = session or db.session
    sample = MonitorSample(
        probe_id=probe.id, ts=datetime.utcnow(), status="unknown", ok=False,
        fingerprint="", detail=(detail or "")[:1000], payload="{}")
    session.add(sample)
    # ``last_run_at`` is left alone on purpose: it is the last MEASUREMENT, and
    # it is what puts this probe at the head of the next sweep (due_probes).
    probe.last_status = sample.status
    probe.last_detail = sample.detail
    session.commit()
    return {"probe": probe.name, "status": sample.status, "detail": sample.detail}


#: Devices probed at once. Inside one device the probes stay serial (one login
#: at a time per box); across devices they overlap. Each worker holds one
#: database connection while it waits on its device.
SWEEP_WORKERS = 8
K_SWEEP_WORKERS = "monitor.sweep_workers"
#: shortcut: a fixed cap below the default pool (10 + 5 overflow per process);
#: read the engine's real pool size if an install raises SATOM_DB_POOL_SIZE.
SWEEP_WORKERS_MAX = 12

#: Kinds that read only the local device cache: no transport, never budget-skipped.
LOCAL_KINDS = ("interface",)

#: A connection that never opened: the box or its route is down. The device's
#: other probes on the SAME channel (SSH or REST) reuse that failure for this
#: sweep instead of each paying the same timeout again; the other channel
#: still runs (SSH blocked by a trusthost says nothing about REST). A failure
#: AFTER the connection opened (wrong password, SSH banner, slow REST answer)
#: does not match: the box is up, so the next probe still runs.
_DOWN_DETAIL = re.compile(r"^(CLI|API) unreachable: (.*)", re.S)
_DOWN_ERROR = re.compile(r"timed? ?out|timeout|refused|no route|unreachable|"
                         r"network is down|host is down", re.I)
_UP_ERROR = re.compile(r"banner|ReadTimeout|read timed? ?out|auth", re.I)

#: ``get system performance`` output per appliance id, shared by the cpu and
#: memory probes of one device inside one sweep (one SSH login, not two).
_SWEEP_MEMO = threading.local()


def sweep_workers() -> int:
    """The configured device concurrency, clamped to 1..SWEEP_WORKERS_MAX."""
    try:
        from ..models import AppSetting
        raw = AppSetting.get(K_SWEEP_WORKERS)
        v = int(str(raw).strip()) if raw not in (None, "") else SWEEP_WORKERS
    except Exception:  # noqa: BLE001 - no settings table, no app context, junk
        v = SWEEP_WORKERS
    return max(1, min(SWEEP_WORKERS_MAX, v)) if v > 0 else SWEEP_WORKERS


def _perf_raw(appliance, timeout: float) -> str:
    """``get system performance`` for ``appliance``, once per device per sweep."""
    from . import ssh_ops
    memo = getattr(_SWEEP_MEMO, "perf", None)
    key = getattr(appliance, "id", None)
    if memo is not None and key is not None and key in memo:
        return memo[key]
    with ssh_ops.FortiWebReadonlySSH(appliance, timeout=timeout) as ssh:
        raw = ssh.run_readonly(PERF_CMD)
        # A FortiWeb with ADOMs offers only `global` and `vdom` at the top
        # level and refuses this read there (SI-0031, SI-0042): ask again in
        # `config global`. Top level first, so a box without ADOMs (fortiweb23,
        # 7.6.8, where `config global` is itself a parsing error) is unchanged;
        # if global refuses too, the top-level answer is the one reported.
        if ssh_ops._NAV_REFUSED.search(raw or ""):
            scoped = ssh.run_readonly_in("global", PERF_CMD)
            if not ssh_ops._NAV_REFUSED.search(scoped or ""):
                raw = scoped
            else:  # both answers go to the payload and the Errors entry
                raw = f"{raw}\n--- inside config global ---\n{scoped}"
    if memo is not None and key is not None:
        memo[key] = raw
    return raw


def down_reason(result: dict) -> tuple[str, str]:
    """``(channel, detail)`` when a result says a channel never connected, else
    ``("", "")``. Channel is ``cli`` (SSH) or ``api`` (REST)."""
    m = _DOWN_DETAIL.match(str((result or {}).get("detail") or ""))
    if not m or not _DOWN_ERROR.search(m.group(2)) or _UP_ERROR.search(m.group(2)):
        return "", ""
    if m.group(1) == "CLI" and "connect failed" not in m.group(2):
        return "", ""                     # SSH opened; the command itself failed
    return m.group(1).lower(), m.group(0)[:200]


def probe_channel(probe) -> str:
    """``cli`` or ``api``: the transport this probe opens to its device."""
    product = getattr(getattr(probe, "appliance", None), "kind", "") or ""
    if probe.kind == "proxyd":
        return "cli"
    if probe.kind in BOX_METRICS:
        return "api" if product in ("fortiauthenticator", "fortigate") else "cli"
    if probe.kind == "https":
        return "https"                    # its own URL, never shared
    return "api"


class _Clock:
    """The sweep's shared wall-clock budget and probe counter (thread-safe)."""

    def __init__(self, budget: float, total: int):
        self.started, self.budget, self.total = time.time(), budget, total
        self.done = 0
        self._lock = threading.Lock()

    def spent(self) -> bool:
        return time.time() - self.started >= self.budget

    def count(self) -> int:
        with self._lock:
            self.done += 1
            return self.done


def _run_device(probes: list, session, clock: _Clock) -> tuple[list, int]:
    """One device's transport probes, serially. Returns ``(results, unprobed)``."""
    out, skipped, down = [], 0, {}
    _SWEEP_MEMO.perf = {}
    try:
        for p in probes:
            ch = probe_channel(p)
            if ch in down:
                # Same device, same channel, never connected moments ago: the
                # result is known without paying the timeout again.
                out.append(run_probe(p, session=session, result={
                    "status": "crit",
                    "detail": down[ch] + " (not retried: an earlier probe of this "
                                         "device failed to connect in this sweep)",
                    "payload": {"reused": True}}))
                clock.count()
                continue
            if clock.spent():
                out.append(record_unprobed(
                    p, "not probed: the sweep's %d s budget ran out after %d of %d "
                       "probes (setting %s)" % (clock.budget, clock.done,
                                                 clock.total, K_SWEEP_BUDGET),
                    session=session))
                skipped += 1
                continue
            res = run_probe(p, session=session, https=None)
            clock.count()
            out.append(res)
            fail_ch, why = down_reason(res)
            if fail_ch:
                down[fail_ch] = why
    finally:
        _SWEEP_MEMO.perf = None
    return out, skipped


def _run_device_in_context(app, ids: list[int], clock: _Clock) -> tuple[list, int]:
    """:func:`_run_device` on a pool thread: own app context, own session."""
    from ..models import MonitorProbe, db
    with app.app_context():
        try:
            probes = [p for p in (db.session.get(MonitorProbe, i) for i in ids) if p]
            return _run_device(probes, db.session, clock)
        except Exception as exc:  # noqa: BLE001 - one device must not sink the sweep
            db.session.rollback()
            from ..errors import log_exception
            eid = log_exception(exc, context="deep_monitor.sweep device")
            return ([{"probe": "probes %s" % ids[:5], "status": "error",
                      "detail": "device worker failed (%s): %s" % (eid, exc)}], 0)
        finally:
            db.session.remove()


def sweep(*, ids: list[int] | None = None, force: bool = False,
          session=None, budget_s: float | None = None) -> dict:
    """Run every due probe (or an explicit id list). The scheduled entry point.

    The sweep keeps a wall-clock budget (:func:`sweep_budget_s`). The network
    half of the HTTPS probes is fetched ahead in a bounded pool and graded
    whatever the clock says (the cost is already paid); every probe that still
    needs a transport once the budget is spent is recorded ``unknown`` with the
    reason, never silently left on its previous status. ``took_s`` and
    ``unprobed`` in the result say what happened, so the scheduled action's
    summary can print it.
    """
    from flask import current_app, has_app_context
    from ..models import MonitorProbe, db

    session = session or db.session
    budget = float(budget_s) if budget_s else sweep_budget_s()
    if ids:
        probes = (session.query(MonitorProbe)
                  .filter(MonitorProbe.id.in_(ids)).all())
    else:
        probes = due_probes(session=session, force=force)
    clock = _Clock(budget, len(probes))
    # HTTPS network halves run in their own pool; a prefetched probe and a
    # cache-only probe cost no transport, so the budget never skips them.
    ahead = prefetch_https(probes)
    results = []
    devices: dict = {}
    for p in probes:
        if p.id in ahead or p.kind in LOCAL_KINDS:
            results.append(run_probe(p, session=session, https=ahead.get(p.id)))
            clock.count()
        else:
            devices.setdefault(getattr(p, "appliance_id", None), []).append(p)
    # The management-plane probes: serial inside a device, devices in parallel
    # (each worker with its own app context and session). One device, or no
    # app context to hand to a thread, runs inline on the caller's session.
    workers = sweep_workers()
    unprobed = 0
    if len(devices) > 1 and workers > 1 and has_app_context():
        from concurrent.futures import ThreadPoolExecutor
        app = current_app._get_current_object()
        groups = [[p.id for p in g] for g in devices.values()]
        with ThreadPoolExecutor(max_workers=min(workers, len(groups))) as pool:
            for out, skipped in pool.map(
                    lambda g: _run_device_in_context(app, g, clock), groups):
                results.extend(out)
                unprobed += skipped
        session.expire_all()      # the workers wrote these rows, not this session
    else:
        for group in devices.values():
            out, skipped = _run_device(group, session, clock)
            results.extend(out)
            unprobed += skipped
    started = clock.started
    counts: dict[str, int] = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"ran": len(results) - unprobed, "unprobed": unprobed,
            "took_s": round(time.time() - started, 1), "budget_s": budget,
            "counts": counts, "results": results,
            "worst": worst([r["status"] for r in results])}


# ---------------------------------------------------------------------------
# Discovery — turn a device's server policies into ready-made HTTPS probes
# ---------------------------------------------------------------------------

_VSERVER_REF = re.compile(r"vserver\(([^)]+)\)")


def resolve_targets_from_cache(appliance, *, session=None) -> list[dict]:
    """Resolve each cached server policy to a probe URL, WITHOUT calling the box.

    Chain, all from the harvest: ``device_server_policies`` gives the policy's
    ``vserver`` and its HTTP/HTTPS service; the cached ``vip`` objects carry the
    address plus a ``q_ref_string`` of the form ``vserver(vs-shop) --> …`` that
    names the vserver they belong to.

    Cache-first is deliberate. The live REST call is not equivalent: on fw6
    (2026-07-27) ``list_server_policies()`` returned ZERO while the harvest held
    12 — a live-only resolver silently discovers nothing, which is
    indistinguishable from "this device has no policies". Reading the cache also
    means discovery works while the appliance is down.
    """
    from ..models_cache import DeviceObject, DeviceServerPolicy
    from ..models import db
    from . import service_probe

    session = session or db.session

    # vserver name -> VIP address
    vserver_ip: dict[str, str] = {}
    vips = (session.query(DeviceObject)
            .filter(DeviceObject.appliance_id == appliance.id,
                    DeviceObject.logical_name == "vip",
                    DeviceObject.layer == "config").all())
    for obj in vips:
        payload = obj.payload or {}
        ip = str(payload.get("vip") or "").split("/", 1)[0].strip()
        if not ip or ip in ("0.0.0.0", "::"):
            continue
        for vs in _VSERVER_REF.findall(str(payload.get("q_ref_string") or "")):
            vserver_ip.setdefault(vs.strip(), ip)

    # custom service objects (name -> port), if the harvest captured them
    custom_ports: dict[str, int] = {}
    for obj in (session.query(DeviceObject)
                .filter(DeviceObject.appliance_id == appliance.id,
                        DeviceObject.logical_name.like("%service-custom%")).all()):
        payload = obj.payload or {}
        port = str(payload.get("port") or "").split("-")[0].strip()
        if obj.mkey and port.isdigit():
            custom_ports[obj.mkey] = int(port)

    out: list[dict] = []
    seen: set[str] = set()
    for pol in (session.query(DeviceServerPolicy)
                .filter(DeviceServerPolicy.appliance_id == appliance.id)
                .order_by(DeviceServerPolicy.name).all()):
        # The projection carries one row per harvest LAYER (config + deep), so
        # every policy shows up twice. Verified on fw6: 12 rows / 6 policies.
        key = (pol.name or "").strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        https_svc = (pol.https_service or "").strip()
        http_svc = (pol.http_service or "").strip()
        service = https_svc or http_svc
        if not service:
            continue
        is_https = bool(https_svc)
        ip = vserver_ip.get((pol.vserver or "").strip(), "")
        if not ip:
            continue
        port = service_probe._port_for(service, custom_ports, is_https)
        scheme = "https" if is_https else "http"
        default = 443 if is_https else 80
        host = f"{ip}:{port}" if port != default else ip
        out.append({
            "policy": pol.name or "",
            "url": f"{scheme}://{host}/",
            "vserver": pol.vserver or "",
            "service": service,
            # A disabled policy is still worth a probe row (created disabled):
            # "the policy I turned off is now answering" is also a finding.
            "enabled": (pol.status or "").strip().lower() != "disable",
            "note": f"{scheme.upper()} · vserver {pol.vserver or '?'} · {service}",
        })
    return out


def discover_api_probes(appliance, *, session=None) -> dict:
    """Create the REST-monitor probes for ``appliance``: box sessions, the
    ``Total HTTP Throughput`` aggregate, and per-policy sessions + throughput.

    Policies come from the LIVE ``policystatus`` call, NOT from the harvest
    cache, for one concrete reason: on a licence-locked appliance every cmdb
    read fails with ``-20010`` while ``policystatus`` still answers 200
    (verified on fw7, 2026-07-28). Discovering from the cache would create zero
    probes on exactly the devices that most need them.

    ``transactions`` probes are NOT created here. That endpoint aggregates over
    hours, so a fast probe would resample the same window over and over; add
    those by hand at ``SLOW_PROBE_INTERVAL_MIN`` when a policy needs
    request-volume history. Idempotent by (device, kind, target).
    """
    from ..models import MonitorProbe, db

    session = session or db.session
    product = appliance.kind or "fortiweb"
    if product not in API_PRODUCTS:
        return {"created": 0, "skipped": 0, "total_targets": 0,
                "error": "monitor API discovery is %s-only (device is %s)"
                         % ("/".join(API_PRODUCTS), product)}
    if product == "fortiauthenticator":
        return _discover_fac_probes(appliance, session=session)
    if product == "fortiadc":
        from ..clients.fortiadc import FortiADCClient
        policies, error = _adc_rows(FortiADCClient(appliance))
        if error:
            return {"created": 0, "skipped": 0, "total_targets": 0,
                    "error": "virtual-server read failed: %s" % error}
    else:
        from ..clients.fortiweb import FortiWebClient
        try:
            rows, error = FortiWebClient(appliance).policy_status()
        except Exception as exc:  # noqa: BLE001
            return {"created": 0, "skipped": 0, "total_targets": 0,
                    "error": "policystatus failed: %s" % exc}
        if error:
            return {"created": 0, "skipped": 0, "total_targets": 0,
                    "error": "policystatus failed: %s" % error}
        policies = parse_policy_rows(rows)

    have = {(p.kind, (p.target or "").strip().lower()) for p in
            session.query(MonitorProbe)
            .filter(MonitorProbe.appliance_id == appliance.id).all()}
    created, skipped = 0, 0

    def add(kind: str, target: str, label: str, note: str,
            interval: int = DEFAULT_PROBE_INTERVAL_MIN,
            enabled: bool = True) -> None:
        nonlocal created, skipped
        key = (kind, target.strip().lower())
        if key in have:
            skipped += 1
            return
        session.add(MonitorProbe(
            appliance_id=appliance.id, kind=kind, target=target[:120],
            name=("%s · %s" % (appliance.name, label))[:120],
            enabled=enabled, interval_min=interval, note=note[:250]))
        have.add(key)
        created += 1

    add("sessions", "", "sessions",
        "Box-wide concurrent sessions + connection rate over REST")
    add("throughput", TOTAL_HTTP, "total throughput",
        "Aggregate HTTP throughput across every policy")
    for p in policies:
        if product == "fortiweb" and p["protocol"].upper() not in ("HTTP", "HTTPS"):
            continue
        add("policy_sessions", p["name"], "%s sessions" % p["name"],
            "Sessions, conn/s, app latency and backend health for %s" % p["name"])
        add("throughput", p["name"], "%s throughput" % p["name"],
            "HTTP throughput for policy %s" % p["name"])
    session.commit()
    return {"created": created, "skipped": skipped,
            "total_targets": len(policies)}


#: The FortiAuthenticator percent-consumed levels, in ONE place.
#:
#: Discovery no longer stamps these onto the row. It leaves the columns NULL so
#: the probe INHERITS them from the FortiAuthenticator scope, whose shipped
#: default is these same two numbers -- identical behaviour on day one, and one
#: form field to change on day two instead of one edit per probe. The constants
#: stay because ``services.thresholds`` ships the same pair and the migration
#: recognises them as the historical default.
FAC_WARN_PCT = 80.0
FAC_CRIT_PCT = 95.0


def _discover_fac_probes(appliance, *, session=None) -> dict:
    """Create the FortiAuthenticator monitor probes from ONE live read.

    What gets a probe is decided by what the device actually declares, not by
    the static list of counters:

    * a licence counter with **no ceiling** (``max == 0``) gets none. It would
      grade ``unknown`` on every single run, and a permanently non-ok row is
      how a page teaches its reader to stop looking at it.
    * a token pool with **nothing imported** gets none, for the same reason --
      a device that does not use MFA is not a device with a token problem.

    Both exclusions are counted and named in the result, because "we created no
    probe for FSSO" and "FSSO is fine" are different statements.
    """
    from ..models import MonitorProbe, db

    session = session or db.session

    class _P:  # minimal probe-shaped object for the shared client factory
        kind = "licence"
        appliance = None
        timeout_s = 15

    shim = _P()
    shim.appliance = appliance
    parsed, err = _fac_systeminfo(shim)
    if err:
        return {"created": 0, "skipped": 0, "total_targets": 0,
                "error": err.get("detail") or "systeminfo read failed"}

    have = {(pr.kind, (pr.target or "").strip().lower()) for pr in
            session.query(MonitorProbe)
            .filter(MonitorProbe.appliance_id == appliance.id).all()}
    created, skipped, absent = 0, 0, []

    def add(kind: str, target: str, label: str, note: str) -> None:
        nonlocal created, skipped
        key = (kind, target.strip().lower())
        if key in have:
            skipped += 1
            return
        session.add(MonitorProbe(
            appliance_id=appliance.id, kind=kind, target=target[:120],
            name=("%s · %s" % (appliance.name, label))[:120],
            enabled=True, interval_min=DEFAULT_PROBE_INTERVAL_MIN,
            note=note[:250]))
        have.add(key)
        created += 1

    capacity = parsed.get("capacity") or {}
    for key, (_field, label) in sorted(FAC_CAPACITY.items()):
        cap = capacity.get(key)
        if not cap or cap["total"] <= 0:
            absent.append("%s (no ceiling reported)" % label)
            continue
        add("licence", key, "%s licence" % label,
            "Percent of the %s entitlement consumed (%d licensed)"
            % (label, cap["total"]))

    tokens = parsed.get("tokens") or {}
    for key, (_field, label) in sorted(FAC_TOKENS.items()):
        tok = tokens.get(key)
        if not tok or tok["total"] <= 0:
            absent.append("%s (none imported)" % label)
            continue
        add("tokens", key, "%s pool" % label,
            "Percent of the %s pool assigned (%d imported)"
            % (label, tok["total"]))

    session.commit()
    return {"created": created, "skipped": skipped,
            "total_targets": created + skipped + len(absent),
            "not_applicable": absent,
            "detail": ("no probe created for: %s" % "; ".join(absent))
                      if absent else ""}


def never_connected(error: str) -> bool:
    """True when an HTTPS probe error means no TCP/TLS session ever existed.

    ``ReadTimeout``, a reset after connect or an HTTP 5xx are NOT this: the VIP
    answered, so a failure there is a finding about the service.
    """
    return str(error or "").startswith(_NEVER_CONNECTED)


def check_reachability(urls: list[str], *, timeout: float = 10.0) -> dict:
    """``{url: error}`` for every URL SATOM could not connect to; reachable
    URLs are absent. Runs in the same thread pool shape as :func:`prefetch_https`
    and, like :func:`https_io`, touches no app context.
    """
    from concurrent.futures import ThreadPoolExecutor

    from . import service_probe

    def _one(url):
        res = service_probe.probe_url(url, timeout=timeout)
        data = res if isinstance(res, dict) else res.__dict__
        return str(data.get("error") or "")

    urls = [u for u in dict.fromkeys(urls) if u]
    if not urls:
        return {}
    with ThreadPoolExecutor(max_workers=min(HTTPS_WORKERS, len(urls))) as pool:
        errors = dict(zip(urls, pool.map(_one, urls)))
    return {u: e for u, e in errors.items() if never_connected(e)}


def unreachable_detail(url: str, error: str) -> str:
    """The reason a discovered probe was created disabled, shown on its row."""
    _, host, port = _split_url(url)
    return ("Created disabled: SATOM could not connect to %s:%d when this probe "
            "was discovered (%s). The VIP is not routable from SATOM, so the "
            "probe could only ever report the route, not the service. Enable it "
            "once SATOM can reach the VIP." % (host, port, error))[:1000]


def discover_https_probes(appliance, *, session=None) -> dict:
    """Create one HTTP(S) probe per resolvable server policy on ``appliance``.

    Idempotent: an existing probe with the same URL is left alone, so re-running
    after adding a policy only adds the new one.

    Every NEW target of an enabled policy is dialled once before its row is
    written. A VIP SATOM cannot connect to (a lab address nothing routes, a
    front-end only reachable from the client side of the WAF) is created
    DISABLED with the reason in ``last_detail``. Created enabled it was a
    permanent crit that buried the device's real signal -- fortiweb17,
    2026-10-14: 49 of 55 probes red against ``172.0.0.x`` VIPs, while CPU,
    memory and proxyd were fine. Suppression is not the answer: it expires by
    design, so the noise would come back on its own.
    """
    from ..models import MonitorProbe, db

    session = session or db.session
    if (appliance.kind or "fortiweb") != "fortiweb":
        return {"created": 0, "skipped": 0, "total_targets": 0,
                "error": "policy discovery is FortiWeb-only"}
    targets = resolve_targets_from_cache(appliance, session=session)
    have = {(p.url or "").strip() for p in
            session.query(MonitorProbe)
            .filter(MonitorProbe.appliance_id == appliance.id).all()}
    new = [t for t in targets if t["url"] and t["url"] not in have]
    # A disabled policy is not dialled: its probe is created disabled anyway.
    dead = check_reachability([t["url"] for t in new if t["enabled"]])
    created, unreachable = 0, 0
    now = datetime.utcnow()
    for t in new:
        url = t["url"]
        if url in have:                    # two policies on one front-end
            continue
        probe = MonitorProbe(
            appliance_id=appliance.id, kind="https",
            name=f"{appliance.name} · {t['policy']}"[:120],
            target=t["policy"], url=url, enabled=t["enabled"],
            interval_min=DEFAULT_PROBE_INTERVAL_MIN,
            note=t["note"][:250])
        if url in dead:
            probe.enabled = False
            probe.last_run_at = now
            probe.last_detail = unreachable_detail(url, dead[url])
            unreachable += 1
        session.add(probe)
        have.add(url)
        created += 1
    session.commit()
    return {"created": created, "skipped": len(targets) - created,
            "total_targets": len(targets), "unreachable": unreachable}


def discover_interface_probes(appliance, *, session=None) -> dict:
    """One interface probe PER PORT, from the cache.

    The granular alternative to the single whole-device watch: each port gets
    its own series, its own interval and its own history. Both shapes exist
    because they answer different questions — "did anything on this box move?"
    versus "chart me port3". Idempotent by (device, port).
    """
    from . import interface_inventory
    from ..models import MonitorProbe, db

    session = session or db.session
    # Refuse before reading the cache. An empty cache and "this product has no
    # interface resource at all" both yield zero rows, and only one of them is
    # worth an operator's time.
    if not supports("interface", appliance.kind or "fortiweb"):
        return {"created": 0, "skipped": 0, "total_targets": 0,
                "error": ("interface probes support %s only (device is %s) -- "
                          "this product exposes no interface resource to watch"
                          % ("/".join(products_for("interface")),
                             appliance.kind or "unknown"))}
    try:
        rows = (interface_inventory.merged(appliance, session=session)
                .get("interfaces") or [])
    except Exception as exc:  # noqa: BLE001
        return {"created": 0, "skipped": 0, "total_targets": 0,
                "error": f"cache read failed: {exc}"}
    have = {(p.target or "").strip().lower() for p in
            session.query(MonitorProbe)
            .filter(MonitorProbe.appliance_id == appliance.id,
                    MonitorProbe.kind == "interface").all()}
    created, skipped = 0, 0
    for r in sorted(rows, key=lambda x: str(x.get("name") or "")):
        name = str(r.get("name") or "").strip()
        if not name:
            continue
        if name.lower() in have:
            skipped += 1
            continue
        session.add(MonitorProbe(
            appliance_id=appliance.id, kind="interface",
            name=f"{appliance.name} · {name}"[:120], target=name[:120],
            enabled=True, interval_min=15,
            note=f"IP / link watch for {name} only"[:250]))
        have.add(name.lower())
        created += 1
    session.commit()
    return {"created": created, "skipped": skipped, "total_targets": len(rows)}


def ensure_baseline(appliance, *, session=None) -> dict:
    """Create the device-level probes if absent: interfaces, CPU, memory, and —
    FortiWeb only — the proxyd daemon.

    CPU and memory are separate rows on purpose (see :func:`classify_box`), and
    both work on FortiADC as well as FortiWeb; only the process monitor is
    FortiWeb-specific, because FortiADC exposes no ``diagnose system top``.
    """
    from ..models import MonitorProbe, db

    session = session or db.session
    product = appliance.kind or "fortiweb"
    made = []
    if box_probe_owner_elsewhere(appliance) is not None:
        # an ADOM row (or the HA container of another ADOM): these probes
        # measure the BOX, which its owner row already measures (2026-12-17)
        return {"created": made}
    # Derived from KIND_PRODUCTS, not from a second product list. The old code
    # carried its own "fortiweb only" branch for proxyd and silently assumed
    # every other product could answer interfaces, CPU and memory -- which put
    # three permanently-erroring rows on a FortiAuthenticator the moment one
    # was onboarded.
    wanted = [(kind, f"{appliance.name} · {label}", interval)
              for kind, label, interval in (
                  ("interface", "interfaces", SLOW_PROBE_INTERVAL_MIN),
                  ("cpu", "CPU", DEFAULT_PROBE_INTERVAL_MIN),
                  ("memory", "memory", DEFAULT_PROBE_INTERVAL_MIN),
                  ("proxyd", "proxyd", DEFAULT_PROBE_INTERVAL_MIN))
              if supports(kind, product)]
    for kind, name, interval in wanted:
        exists = (session.query(MonitorProbe)
                  .filter(MonitorProbe.appliance_id == appliance.id,
                          MonitorProbe.kind == kind).first())
        if exists:
            continue
        session.add(MonitorProbe(appliance_id=appliance.id, kind=kind,
                                 name=name[:120], enabled=True,
                                 interval_min=interval))
        made.append(kind)
    session.commit()
    return {"created": made}


def split_legacy_proxyd(*, session=None) -> dict:
    """One-shot: give every pre-existing proxyd probe its cpu/memory siblings.

    Until 2026-07-28 a proxyd probe also thresholded box CPU and box memory.
    Removing that from it without creating the replacements would silently
    DELETE coverage from an appliance that had it, so the migration adds the two
    rows instead of leaving the operator to notice the gap. Idempotent; the
    inherited CPU warn level comes from the old ``warn_cpu`` so a tuned
    threshold survives the split.
    """
    from ..models import MonitorProbe, db

    session = session or db.session
    created = []
    for p in (session.query(MonitorProbe)
              .filter(MonitorProbe.kind == "proxyd").all()):
        if not p.appliance_id:
            continue
        dev = getattr(p.appliance, "name", "") or f"device {p.appliance_id}"
        for kind, label in (("cpu", "CPU"), ("memory", "memory")):
            if (session.query(MonitorProbe)
                    .filter(MonitorProbe.appliance_id == p.appliance_id,
                            MonitorProbe.kind == kind).first()):
                continue
            session.add(MonitorProbe(
                appliance_id=p.appliance_id, kind=kind,
                name=f"{dev} · {label}"[:120], enabled=bool(p.enabled),
                interval_min=int(p.interval_min or 5),
                # Left NULL on purpose: the baseline probe inherits its
                # product's levels instead of freezing today's literal. The
                # legacy per-probe ``warn_cpu`` is still honoured when it was
                # actually tuned away from the old default.
                warn_pct=(int(p.warn_cpu) if (kind == "cpu" and p.warn_cpu
                                              and int(p.warn_cpu) != 80)
                          else None),
                crit_pct=None,
                note="split out of the proxyd probe (2026-07-28)"[:250]))
            created.append(f"{dev}:{kind}")
    session.commit()
    return {"created": created}


# ---------------------------------------------------------------------------
# Rollups — depth without volume
# ---------------------------------------------------------------------------
# Raw samples answer "what happened in the last two days" and are capped per
# probe (``retention``, 500 by default = ~41 h at a 5 min interval). Keeping a
# month of raw would mean 8 640 rows AND 8 640 payload blobs per probe — the
# payload, not the row, is what would actually cost disk (each carries up to
# 4 KB of raw CLI output).
#
# So the depth is bought with pre-aggregated buckets instead:
#
#   raw     capped at ``probe.retention``      ~2 days   full fidelity + payload
#   hour    90 days                            2 160 rows/probe, ~100 B each
#   day     730 days                             730 rows/probe
#
# Under 400 KB per probe for two years of history. The rollup runs inside the
# sweep (see :func:`run_probe`) rather than as a separate scheduled action **on
# purpose**: nothing in this product seeds a ``ScheduledAction`` row, so a
# feature that depends on the operator remembering to create one is a feature
# that silently does not exist on a fresh install.

HOURLY_KEEP_DAYS = 90
DAILY_KEEP_DAYS = 730

# Chart source selection. A span wider than this reads the next coarser table.
RAW_MAX_SPAN_H = 48
HOURLY_MAX_SPAN_D = 45
MAX_RANGE_DAYS = 731

# What the trended numbers MEAN, per kind. The chart is unreadable without it:
# 2328 and 59.7 look alike until one is labelled MB and the other a percentage.
METRIC_META = {
    "https": {"label": "Response time", "unit": "ms",
              "v2_label": "TLS days left", "v2_unit": "d"},
    "interface": {"label": "Ports with an IP", "unit": "",
                  "v2_label": "Ports watched", "v2_unit": ""},
    "cpu": {"label": "CPU used", "unit": "%",
            "v2_label": "CPU idle", "v2_unit": "%"},
    "memory": {"label": "Memory used", "unit": "%",
               "v2_label": "", "v2_unit": ""},
    "proxyd": {"label": "Memory consumed", "unit": "MB",
               "v2_label": "Memory free", "v2_unit": "MB"},
    "sessions": {"label": "Concurrent sessions", "unit": "",
                 "v2_label": "New connections", "v2_unit": "/s"},
    "policy_sessions": {"label": "Concurrent sessions", "unit": "",
                        "v2_label": "App response time", "v2_unit": "ms"},
    # Average on the primary axis, peak on the secondary: they share a unit, so
    # they can share a chart — which is the whole point of keeping both.
    "throughput": {"label": "Throughput (avg)", "unit": "Mbps",
                   "v2_label": "Throughput (peak)", "v2_unit": "Mbps"},
    "transactions": {"label": "Transactions in window", "unit": "",
                     "v2_label": "Latest bucket", "v2_unit": ""},
    # Percent on the primary axis, the ABSOLUTE count on the secondary: "80 %
    # consumed" answers "should I worry", "4 of 5" answers "of what". They do
    # not share a unit, so they do not share an axis.
    "licence": {"label": "Licence consumed", "unit": "%",
                "v2_label": "In use", "v2_unit": ""},
    "tokens": {"label": "Pool assigned", "unit": "%",
               "v2_label": "Tokens free", "v2_unit": ""},
}


def bucket_key(ts: datetime, span: str) -> datetime:
    """Floor ``ts`` to the start of its ``hour`` / ``day`` bucket (UTC-naive)."""
    if span == "day":
        return ts.replace(hour=0, minute=0, second=0, microsecond=0)
    return ts.replace(minute=0, second=0, microsecond=0)


def _stats(values: list[float]) -> tuple[float | None, float | None, float | None]:
    if not values:
        return None, None, None
    return min(values), round(sum(values) / len(values), 3), max(values)


def aggregate_samples(rows: list[dict]) -> dict:
    """Fold raw samples into one bucket. Pure — this is the tested surface.

    ``changes`` counts fingerprint transitions INSIDE the bucket, so a chart can
    show "three restarts that hour" without keeping the raw rows. Transitions
    across a bucket boundary are not counted; the raw sample and its detail line
    still carry them for as long as raw retention holds.
    """
    out = {"samples": 0, "ok_n": 0, "warn_n": 0, "crit_n": 0, "error_n": 0,
           "v_min": None, "v_avg": None, "v_max": None,
           "v2_min": None, "v2_avg": None, "v2_max": None, "changes": 0}
    v: list[float] = []
    v2: list[float] = []
    prev_fp = None
    for r in rows:
        out["samples"] += 1
        key = f"{(r.get('status') or 'unknown')}_n"
        if key in out:
            out[key] += 1
        for src, dst in ((r.get("value_num"), v), (r.get("value2_num"), v2)):
            if isinstance(src, (int, float)) and not isinstance(src, bool):
                dst.append(float(src))
        fp = r.get("fingerprint") or ""
        if fp:
            if prev_fp is not None and fp != prev_fp:
                out["changes"] += 1
            prev_fp = fp
    out["v_min"], out["v_avg"], out["v_max"] = _stats(v)
    out["v2_min"], out["v2_avg"], out["v2_max"] = _stats(v2)
    return out


def aggregate_rollups(rows: list[dict]) -> dict:
    """Fold hourly buckets into a daily one.

    Averages are weighted by ``samples``: an hour with 12 readings must not
    count the same as an hour with 1, which is exactly what a naive mean of
    means would do after an outage.
    """
    out = {"samples": 0, "ok_n": 0, "warn_n": 0, "crit_n": 0, "error_n": 0,
           "v_min": None, "v_avg": None, "v_max": None,
           "v2_min": None, "v2_avg": None, "v2_max": None, "changes": 0}
    acc = {"v": [0.0, 0], "v2": [0.0, 0]}
    for r in rows:
        n = int(r.get("samples") or 0)
        out["samples"] += n
        out["changes"] += int(r.get("changes") or 0)
        for k in ("ok_n", "warn_n", "crit_n", "error_n"):
            out[k] += int(r.get(k) or 0)
        for pre, bag in (("v", "v"), ("v2", "v2")):
            lo, hi = r.get(f"{pre}_min"), r.get(f"{pre}_max")
            if lo is not None:
                out[f"{pre}_min"] = lo if out[f"{pre}_min"] is None else min(out[f"{pre}_min"], lo)
            if hi is not None:
                out[f"{pre}_max"] = hi if out[f"{pre}_max"] is None else max(out[f"{pre}_max"], hi)
            av = r.get(f"{pre}_avg")
            if av is not None and n:
                acc[bag][0] += float(av) * n
                acc[bag][1] += n
    for pre, bag in (("v", "v"), ("v2", "v2")):
        total, weight = acc[bag]
        if weight:
            out[f"{pre}_avg"] = round(total / weight, 3)
    return out


def _write_buckets(probe_id: int, span: str, buckets: dict, *, session) -> int:
    """Replace ``buckets`` for one probe/span. Delete-then-insert = idempotent."""
    from ..models import MonitorRollup

    if not buckets:
        return 0
    keys = list(buckets.keys())
    (session.query(MonitorRollup)
     .filter(MonitorRollup.probe_id == probe_id,
             MonitorRollup.span == span,
             MonitorRollup.bucket.in_(keys))
     .delete(synchronize_session=False))
    for key, agg in buckets.items():
        session.add(MonitorRollup(probe_id=probe_id, span=span, bucket=key, **agg))
    return len(buckets)


def rollup_probe(probe_id: int, *, now: datetime | None = None, session=None) -> dict:
    """Rebuild the recent hourly buckets from raw, then the daily ones from hourly.

    The rebuild window starts at the LAST stored bucket (which is normally still
    partial and must be recomputed), not at a fixed "last 3 hours". A scheduler
    that was dead for a day therefore still gets every bucket its raw samples
    can still prove — and the window is bounded anyway, because raw is capped by
    ``probe.retention``.
    """
    from ..models import MonitorRollup, MonitorSample, db
    from sqlalchemy import func

    session = session or db.session
    now = now or datetime.utcnow()
    written = {"hour": 0, "day": 0}

    last_hour = (session.query(func.max(MonitorRollup.bucket))
                 .filter(MonitorRollup.probe_id == probe_id,
                         MonitorRollup.span == "hour").scalar())
    q = (session.query(MonitorSample)
         .filter(MonitorSample.probe_id == probe_id))
    if last_hour is not None:
        q = q.filter(MonitorSample.ts >= last_hour)
    raw = q.order_by(MonitorSample.ts.asc()).all()
    hourly: dict[datetime, list[dict]] = {}
    for s in raw:
        hourly.setdefault(bucket_key(s.ts, "hour"), []).append(
            {"status": s.status, "value_num": s.value_num,
             "value2_num": s.value2_num, "fingerprint": s.fingerprint})
    written["hour"] = _write_buckets(
        probe_id, "hour", {k: aggregate_samples(v) for k, v in hourly.items()},
        session=session)

    last_day = (session.query(func.max(MonitorRollup.bucket))
                .filter(MonitorRollup.probe_id == probe_id,
                        MonitorRollup.span == "day").scalar())
    q = (session.query(MonitorRollup)
         .filter(MonitorRollup.probe_id == probe_id, MonitorRollup.span == "hour"))
    if last_day is not None:
        q = q.filter(MonitorRollup.bucket >= last_day)
    daily: dict[datetime, list[dict]] = {}
    for r in q.order_by(MonitorRollup.bucket.asc()).all():
        daily.setdefault(bucket_key(r.bucket, "day"), []).append(r.to_dict())
    written["day"] = _write_buckets(
        probe_id, "day", {k: aggregate_rollups(v) for k, v in daily.items()},
        session=session)

    written["pruned"] = prune_rollups(probe_id, session=session, now=now)
    return written


def prune_rollups(probe_id: int, *, session=None,
                  now: datetime | None = None) -> int:
    """Drop buckets past their horizon. Returns rows removed."""
    from ..models import MonitorRollup, db

    session = session or db.session
    now = now or datetime.utcnow()
    removed = 0
    for span, days in (("hour", HOURLY_KEEP_DAYS), ("day", DAILY_KEEP_DAYS)):
        removed += (session.query(MonitorRollup)
                    .filter(MonitorRollup.probe_id == probe_id,
                            MonitorRollup.span == span,
                            MonitorRollup.bucket < now - timedelta(days=days))
                    .delete(synchronize_session=False))
    return removed


def pick_source(start: datetime, end: datetime,
                earliest_raw: datetime | None,
                earliest_hour: datetime | None = None) -> str:
    """Which table answers this window: ``raw`` / ``hour`` / ``day``.

    Span alone is not enough. A probe running every minute holds only ~8 h of
    raw at the default retention, so a 24 h chart drawn from raw would show 8 h
    and look like the device went silent before that.

    But falling back is only worth it when the buckets genuinely reach FURTHER
    BACK than the raw rows. On a young probe they do not — every bucket was
    built from the very samples still on disk — and downgrading there would
    coarsen the chart and label it "hourly average" while showing exactly the
    same readings. Raw wins unless hourly can prove more history.
    """
    span = end - start
    if span > timedelta(days=HOURLY_MAX_SPAN_D):
        return "day"
    if span > timedelta(hours=RAW_MAX_SPAN_H):
        return "hour"
    if earliest_raw is None:
        return "hour" if earliest_hour is not None else "raw"
    if earliest_raw <= start:
        return "raw"
    # Compare BUCKETS, not instants: the hour bucket holding the oldest raw
    # sample always starts before that sample, so a naive < would send every
    # young probe to the coarse table.
    if earliest_hour is not None and earliest_hour < bucket_key(earliest_raw, "hour"):
        return "hour"
    return "raw"


def _worst_of_counts(row: dict) -> str:
    if row.get("crit_n"):
        return "crit"
    if row.get("error_n"):
        return "error"
    if row.get("warn_n"):
        return "warn"
    if row.get("ok_n"):
        return "ok"
    return "unknown"


def source_for(probe_id: int, start: datetime, end: datetime, *,
               session=None) -> str:
    """Which table WOULD answer this window for this probe.

    Split out of :func:`series` so a caller drawing several probes on ONE chart
    can ask each of them first and then pin the coarsest answer for all of them
    (``monitor_analytics.panel_source``). Two lines on one axis at two
    resolutions is a lie no label repairs: the raw line shows spikes the hourly
    line averaged away, and the operator reads that as a difference between the
    two devices rather than between the two queries.
    """
    from ..models import MonitorRollup, MonitorSample, db
    from sqlalchemy import func

    session = session or db.session
    earliest_raw = (session.query(func.min(MonitorSample.ts))
                    .filter(MonitorSample.probe_id == probe_id).scalar())
    earliest_hour = (session.query(func.min(MonitorRollup.bucket))
                     .filter(MonitorRollup.probe_id == probe_id,
                             MonitorRollup.span == "hour").scalar())
    return pick_source(start, end, earliest_raw, earliest_hour)


def series(probe_id: int, start: datetime, end: datetime, *, session=None,
           force_source: str | None = None) -> dict:
    """Points for the drill-down chart, at whatever resolution the window needs.

    ``force_source`` pins the table instead of choosing one. Only the multi-
    series panel builder passes it; the single-probe drill-down keeps choosing
    per probe, which is correct when there is nothing to compare against.
    """
    from ..models import MonitorRollup, MonitorSample, db
    from sqlalchemy import func

    session = session or db.session
    earliest_raw = (session.query(func.min(MonitorSample.ts))
                    .filter(MonitorSample.probe_id == probe_id).scalar())
    earliest_hour = (session.query(func.min(MonitorRollup.bucket))
                     .filter(MonitorRollup.probe_id == probe_id,
                             MonitorRollup.span == "hour").scalar())
    source = (force_source if force_source in ("raw", "hour", "day")
              else pick_source(start, end, earliest_raw, earliest_hour))

    points: list[dict] = []
    if source == "raw":
        rows = (session.query(MonitorSample)
                .filter(MonitorSample.probe_id == probe_id,
                        MonitorSample.ts >= start, MonitorSample.ts <= end)
                .order_by(MonitorSample.ts.asc()).all())
        for s in rows:
            points.append({"t": s.ts.isoformat(timespec="seconds"),
                           "min": s.value_num, "avg": s.value_num,
                           "max": s.value_num, "v2": s.value2_num,
                           "n": 1, "status": s.status, "changes": 0})
        totals = aggregate_samples([{"status": s.status, "value_num": s.value_num,
                                     "value2_num": s.value2_num,
                                     "fingerprint": s.fingerprint} for s in rows])
    else:
        rows = (session.query(MonitorRollup)
                .filter(MonitorRollup.probe_id == probe_id,
                        MonitorRollup.span == source,
                        MonitorRollup.bucket >= start,
                        MonitorRollup.bucket <= end)
                .order_by(MonitorRollup.bucket.asc()).all())
        dicts = [r.to_dict() for r in rows]
        for r in dicts:
            points.append({"t": r["bucket"], "min": r["v_min"], "avg": r["v_avg"],
                           "max": r["v_max"], "v2": r["v2_avg"], "n": r["samples"],
                           "status": _worst_of_counts(r), "changes": r["changes"]})
        totals = aggregate_rollups(dicts)

    graded = totals["ok_n"] + totals["warn_n"] + totals["crit_n"] + totals["error_n"]
    return {
        "source": source,
        "bucket_seconds": {"raw": 0, "hour": 3600, "day": 86400}[source],
        "from": start.isoformat(timespec="seconds"),
        "to": end.isoformat(timespec="seconds"),
        "points": points,
        "totals": totals,
        "healthy_pct": round(100.0 * totals["ok_n"] / graded, 1) if graded else None,
        "earliest": earliest_raw.isoformat(timespec="seconds") if earliest_raw else "",
        "retention": {"raw_samples": None, "hourly_days": HOURLY_KEEP_DAYS,
                      "daily_days": DAILY_KEEP_DAYS},
    }
