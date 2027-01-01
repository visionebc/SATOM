"""Device health roll-up for Monitoring -> Fleet health.

Until 2026-07-28 the badge on each appliance card was computed **only** from
capacity headroom (``services.capacity.fleet_headroom``). No appliance in this
fleet has an ``effective_cap``, so every headroom row scored ``nocap`` and the
badge was *structurally incapable* of leaving ``healthy``: a powered-off box, a
harvest that had been failing for days and an expired licence all rendered
green. A monitoring page that can only deliver good news teaches the operator
to ignore it.

This module adds the signals that answer *"is the device still there?"* and
rolls them up with capacity into ONE status plus the human reasons behind it.
Everything is DB-first -- a page load still never touches an appliance (the
same contract as the rest of Monitoring).

Signals
-------
``sync``      the last ``SyncRun`` rows for the device. One error is a warning,
              an unbroken streak is critical, and a device that never synced is
              ``unknown`` (NOT ok).
``cache``     age of the newest ``DeviceSnapshot``. Nothing cached is a
              warning; older than ``monitoring.stale_hours`` is a warning;
              older than ``CRIT_STALE_MULT`` x that is critical.
``probe``     worst ``last_status`` across the device's ENABLED deep monitors.
              A reading that turned bad once waits for the next one.
              Probes that are all disabled are reported as *lost coverage*, not
              as health -- a disabled probe is not a passing probe.
``capacity``  the pre-existing headroom check, unchanged.

The roll-up is the worst of the four. ``unknown`` ranks BELOW ``ok`` so a
device we can say nothing about renders as unknown rather than healthy, but a
single measured-good signal is enough to leave that state.
"""
from __future__ import annotations

import re
from datetime import datetime

# Severity ladder. ``unknown`` is deliberately the LOWEST rank: it must never
# win over a real measurement, but it must also never be printed as "healthy".
RANK = {"unknown": 0, "ok": 1, "warn": 2, "crit": 3}

DEFAULT_STALE_HOURS = 6.0     # device_sync runs hourly (scheduled action id 5)
CRIT_STALE_MULT = 4.0
ERROR_STREAK_CRIT = 3
SYNC_LOOKBACK = 5             # how many runs back a streak is measured over

# Deep-monitor statuses (services.deep_monitor.STATUS_ORDER) mapped onto the
# ladder above. ``error`` means the probe could not be EXECUTED (SSH refused,
# connect timeout): a warning on its own, and the sync streak escalates the
# genuinely dead devices to critical.
_PROBE_MAP = {"crit": "crit", "error": "warn", "warn": "warn",
              "ok": "ok", "unknown": "unknown"}

SIGNAL_LABEL = {"sync": "Harvest", "cache": "Cache",
                "probe": "Deep monitors", "capacity": "Capacity"}


def worst_of(statuses) -> str:
    """Highest-severity status in *statuses* (``unknown`` ranks lowest)."""
    out = "unknown"
    for s in statuses:
        if RANK.get(s, 0) > RANK.get(out, 0):
            out = s
    return out


#: Roll-up keys this module resolves from a product scope. The constants above
#: remain the SHIPPED defaults; ``services.thresholds`` decides whether a
#: product overrides them.
_ROLLUP_KEYS = ("stale_hours", "crit_stale_mult", "error_streak_crit",
                "capacity_warn_pct", "capacity_crit_pct")


def scope_of(appliance) -> str:
    """The threshold scope a device inherits — its product key."""
    return (getattr(appliance, "kind", "") or "").strip().lower()


def limits(scope: str = "") -> dict:
    """Every roll-up threshold for one product, resolved once per device.

    A FortiAnalyzer legitimately lives at a different cache cadence and a
    different disk-shaped normality than a FortiWeb; one global number for the
    whole fleet is how a correct product ends up permanently amber, and a check
    that always complains is a check the operator learns to skip.
    """
    out = {"stale_hours": DEFAULT_STALE_HOURS,
           "crit_stale_mult": CRIT_STALE_MULT,
           "error_streak_crit": ERROR_STREAK_CRIT,
           "capacity_warn_pct": 80.0, "capacity_crit_pct": 95.0}
    try:
        from . import thresholds as th
        for k in _ROLLUP_KEYS:
            v = th.rollup(scope, k).value
            if v is not None:
                out[k] = v
    except Exception:  # noqa: BLE001 — a threshold read must never sink the page
        pass
    if not out["stale_hours"] or float(out["stale_hours"]) <= 0:
        out["stale_hours"] = DEFAULT_STALE_HOURS
    return out


def stale_hours(scope: str = "") -> float:
    """Cache-age budget before a device is called stale.

    Resolution order (``services.thresholds``): the product's own
    ``stale_hours`` > the legacy global ``monitoring.stale_hours`` > the
    shipped default. The legacy key is honoured so an operator who set it years
    ago keeps what they set until they say otherwise on the Thresholds page."""
    return float(limits(scope)["stale_hours"])


def _ago(dt) -> str:
    if not isinstance(dt, datetime):
        return "at an unknown time"
    secs = int((datetime.utcnow() - dt).total_seconds())
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60} min ago"
    if secs < 86400:
        return f"{secs // 3600} h ago"
    return f"{secs // 86400} d ago"


def _hours(h: float) -> str:
    if h < 1:
        return f"{int(h * 60)} min"
    if h < 48:
        return f"{h:.0f} h"
    return f"{h / 24:.0f} d"


# --- individual signals ------------------------------------------------------

def sync_signal(appliance_id: int, streak_crit: int | None = None) -> dict:
    """Status of the hourly harvest for one device."""
    streak_crit = int(streak_crit or ERROR_STREAK_CRIT)
    from ..models_cache import SyncRun
    try:
        rows = (SyncRun.query
                .filter(SyncRun.appliance_id == appliance_id,
                        SyncRun.status.in_(("ok", "error")))
                .order_by(SyncRun.started_at.desc())
                .limit(SYNC_LOOKBACK).all())
    except Exception:  # noqa: BLE001 -- a broken signal must not break the page
        return {"status": "unknown", "text": "harvest history unavailable"}
    if not rows:
        return {"status": "unknown", "text": "never harvested"}
    last = rows[0]
    if last.status != "error":
        return {"status": "ok", "text": f"harvest ok {_ago(last.started_at)}"}
    streak = 0
    for r in rows:
        if r.status != "error":
            break
        streak += 1
    head = ((last.detail or "").strip().splitlines() or ["no detail"])[0][:160]
    status = "crit" if streak >= streak_crit else "warn"
    plural = "s" if streak != 1 else ""
    return {"status": status, "streak": streak,
            "text": f"harvest failing ({streak} run{plural} in a row) - {head}"}


def cache_signal(meta: dict | None, hours: float | None = None,
                 mult: float | None = None) -> dict:
    """Freshness of the cached configuration this ADOM renders from."""
    hours = stale_hours() if hours is None else hours
    mult = float(mult or CRIT_STALE_MULT)
    ga = (meta or {}).get("generated_at")
    if isinstance(ga, str):
        try:
            ga = datetime.fromisoformat(ga)
        except ValueError:
            ga = None
    if not isinstance(ga, datetime):
        return {"status": "warn", "text": "no cached configuration on this node"}
    age = (datetime.utcnow() - ga).total_seconds() / 3600.0
    if age >= hours * mult:
        return {"status": "crit",
                "text": f"cache {_hours(age)} old (budget {hours:g} h)"}
    if age >= hours:
        return {"status": "warn",
                "text": f"cache {_hours(age)} old (budget {hours:g} h)"}
    return {"status": "ok", "text": f"cache {_hours(age)} old"}


#: Kinds graded on ONE number against warn/crit, so the limit a warning or a
#: critical crossed is known. ``https`` and ``policy_sessions`` can go amber on
#: a second axis (certificate days, latency) and get the reading alone.
_ONE_METRIC = ("cpu", "memory", "sessions", "throughput", "transactions",
               "licence", "tokens")

#: Box-wide readings, said out loud: "CPU 97%" alone does not tell the reader
#: whether that is one core, one daemon or the appliance.
_WHOLE_BOX = ("cpu", "memory", "sessions")


def _limit_text(value, unit: str) -> str:
    """``95%``, ``2000 ms``, ``off`` -- one threshold as the mail prints it."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if not value:
            return "off"
        unit = unit or ""
        sep = "" if unit.startswith("%") or not unit else " "
        return f"{value:g}{sep}{unit}"
    return str(value)


def probe_item(probe, status: str) -> dict:
    """Everything a notification needs to explain ONE alerting probe.

    "1/6 probes alerting: fortiweb17 · CPU" (2026-10-16) named the probe and
    nothing else: not the reading, not the line it crossed, not where that line
    was set. The probe row already holds all three -- ``last_detail`` carries
    the reading (``classify_box`` writes "CPU 97%; ...; at or over the critical
    threshold (95%)") and :func:`thresholds.probe_origins` resolves each limit
    with its origin -- so the roll-up passes them on instead of dropping them.
    """
    from . import deep_monitor, thresholds as th

    kind = probe.kind or ""
    limits = []
    try:
        origins = th.probe_origins(probe)
    except Exception:  # noqa: BLE001 -- a missing limit must not hide the alert
        origins = []
    for o in origins:
        if o.get("value") is None:
            continue
        limits.append({"key": o["key"], "label": o["label"],
                       "value": o["value"], "unit": o.get("unit") or "",
                       "text": _limit_text(o["value"], o.get("unit") or ""),
                       "origin": o.get("explain") or ""})
    return {"id": getattr(probe, "id", None), "name": probe.name or kind,
            "kind": kind,
            "what": deep_monitor.KIND_LABEL.get(kind, kind)
                    + (", whole appliance" if kind in _WHOLE_BOX else ""),
            "status": status, "raw_status": probe.last_status or "unknown",
            "detail": (probe.last_detail or "").strip(),
            "at": probe.last_run_at, "limits": limits}


def probe_headline(item: dict) -> str:
    """One-line reading for a notification title: ``CPU 97% (critical 95%)``.

    The title is all a push/bell notification shows, so it has to carry the
    number. The first ``;`` segment of the detail is the reading; the limit
    that matches the grade is appended when the probe has one."""
    reading = (item.get("detail") or "").split(";")[0].strip()[:90]
    if not reading:
        return item.get("name") or ""
    if item.get("kind") not in _ONE_METRIC:
        return reading
    level = "crit" if item.get("status") == "crit" else "warn"
    if "unreachable" in reading.lower():
        return reading      # no number was read, so no limit was crossed
    for lim in item.get("limits") or []:
        if lim["key"] in (f"{level}_pct", f"{level}_num") and lim["text"] != "off":
            word = "critical" if level == "crit" else "warning"
            return f"{reading} ({word} {lim['text']})"
    return reading


#: A monitor read less often than this speaks at once: its next reading is too
#: far away to wait for.
CONFIRM_MAX_INTERVAL_MIN = 60


def _unconfirmed(probe) -> bool:
    """Is this the FIRST bad reading after a good one? One slow answer is not an
    outage: 30 days of the lab bell held dozens of them (2026-12-29). A change
    (an address moved, a daemon restarted) is an event, seen in one reading
    only, so it never waits."""
    from ..models import MonitorSample
    if (probe.interval_min or 0) > CONFIRM_MAX_INTERVAL_MIN \
            or re.search(r"\bchanged\b", probe.last_detail or "", re.I):
        return False
    last = (MonitorSample.query.filter_by(probe_id=probe.id)
            .order_by(MonitorSample.ts.desc(), MonitorSample.id.desc()).limit(2).all())
    return len(last) == 2 and _PROBE_MAP.get(last[1].status) == "ok"


def probe_signal(appliance_id: int) -> dict:
    """Worst enabled deep monitor bound to this device."""
    from ..models import MonitorProbe
    try:
        rows = MonitorProbe.query.filter(
            MonitorProbe.appliance_id == appliance_id).all()
    except Exception:  # noqa: BLE001
        return {"status": "unknown", "text": "deep monitors unavailable"}
    if not rows:
        return {"status": "unknown", "text": "no deep monitors configured"}
    on = [p for p in rows if p.enabled]
    if not on:
        n = len(rows)
        return {"status": "warn",
                "text": f"all {n} deep monitor{'s' if n != 1 else ''} disabled - no coverage"}
    # A SUPPRESSED probe is withheld from the roll-up -- from this ONE roll-up,
    # which is what both the badge and the mail read, so the page and the
    # mailbox cannot disagree (the divergence device_health exists to prevent).
    # The probe itself keeps running, keeps storing samples and keeps showing
    # its real status on its own row with a reason and an expiry; what it stops
    # doing is speaking for the whole device. It is reported here as lost
    # coverage for the same reason a disabled probe is: a silence somebody
    # chose is still a silence.
    sup = [p for p in on if getattr(p, "suppressed", False)]
    live = [p for p in on if not getattr(p, "suppressed", False)]
    tail = (f"; {len(sup)} suppressed" if sup else "")
    if not live:
        return {"status": "unknown", "suppressed": len(sup),
                "text": f"all {len(on)} enabled probes suppressed - no coverage"}
    mapped = [_PROBE_MAP.get(p.last_status or "unknown", "unknown") for p in live]
    waiting = 0
    for i, p in enumerate(live):
        if mapped[i] in ("warn", "crit") and _unconfirmed(p):
            mapped[i], waiting = "ok", waiting + 1
    if waiting:
        tail += f"; {waiting} waiting for a second reading"
    st = worst_of(mapped)
    if st in ("warn", "crit"):
        bad = [p.name or p.kind for p, m in zip(live, mapped) if m in ("warn", "crit")]
        # Say how many names were cut: "49/55 alerting: a, b, c, d" read as if
        # four probes were failing.
        more = f" (+{len(bad) - 4} more)" if len(bad) > 4 else ""
        alerting = [probe_item(p, m) for p, m in zip(live, mapped)
                    if m in ("warn", "crit")]
        alerting.sort(key=lambda i: -RANK.get(i["status"], 0))
        return {"status": st, "suppressed": len(sup), "alerting": alerting,
                "text": f"{len(bad)}/{len(live)} probes alerting: "
                        + ", ".join(bad[:4]) + more + tail}
    if st == "ok":
        return {"status": "ok", "suppressed": len(sup),
                "text": f"{len(live)} probes ok" + tail}
    return {"status": "unknown", "suppressed": len(sup),
            "text": f"{len(live)} probes have never run" + tail}


def capacity_signal(caps) -> dict:
    """Roll the pre-existing headroom rows into one signal. Rows with no
    admin cap stay ``unknown`` -- 'not measured' is not 'fine'."""
    caps = caps or []
    graded = [c for c in caps if c.get("status") in ("ok", "warn", "crit")]
    if not graded:
        return {"status": "unknown",
                "text": f"no admin caps set ({len(caps)} object types)"}
    st = worst_of([c["status"] for c in graded])
    if st in ("warn", "crit"):
        # used/limit next to the percent: "101.7%" alone read as over the
        # BOX's limit when it is of the admin's cap (SI-0039: 937 of 921 = 90% of 1024).
        bad = [f"{c.get('label')} {c.get('used')}/{c.get('effective_cap')} ({c.get('pct')}% of the limit)"
               for c in graded if c["status"] in ("warn", "crit")]
        return {"status": st, "text": "over threshold: " + ", ".join(bad[:4])}
    return {"status": "ok", "text": f"{len(graded)} capped object types within budget"}


# --- why a signal has nothing to say ------------------------------------------
#: The scheduled action that feeds each signal. A fresh install seeds NONE of
#: them on purpose (they are data; ``satom execute seed actions``), so on a new
#: node "never harvested" and "probes have never run" are not device faults --
#: nothing on this node is scheduled to do the work. Saying so, with the
#: command, is the difference between a diagnosis and a dead end (SI-0006).
_FEEDER = {"sync": "device_sync", "cache": "device_sync",
           "probe": "deep_monitor"}
SEED_HINT = "run: sudo satom execute seed actions --yes"


def has_schedule(action: str, appliance_id: int | None = None) -> bool | None:
    """Is an ENABLED scheduled action ``action`` covering this device?

    ``targets == []`` means the whole fleet. None when the table cannot be
    read: an unknown answer must not print a hint that may be false."""
    import json
    from ..models import ScheduledAction
    try:
        rows = ScheduledAction.query.filter(ScheduledAction.action == action,
                                            ScheduledAction.enabled.is_(True)).all()
    except Exception:  # noqa: BLE001
        return None
    for r in rows:
        try:
            targets = json.loads(r.targets or "[]")
        except ValueError:
            targets = []
        if not targets or appliance_id is None or appliance_id in targets:
            return True
    return False


def _schedule_hints(signals: dict, appliance_id) -> None:
    """Append the missing-schedule reason to every signal it explains."""
    seen: dict = {}
    for key, action in _FEEDER.items():
        sig = signals.get(key) or {}
        if sig.get("status") == "ok":
            continue
        if action not in seen:
            seen[action] = has_schedule(action, appliance_id)
        if seen[action] is False:
            sig["no_schedule"] = action
            sig["text"] = (f"{sig.get('text', '')} - no '{action}' schedule "
                           f"on this node ({SEED_HINT})")


# --- how to fix it -----------------------------------------------------------
#: Where each fix is done, as the operator finds it in the console.
WHERE_SYNC = ("the device page > Rediscovery, or wait for the next hourly "
              "'device_sync'")
WHERE_DEEP = "Monitoring > Deep monitors"
WHERE_CAPS = "Administrator > Capacity limits"


def remedy(key: str, sig: dict) -> list[str]:
    """Concrete next steps for one non-ok signal, most likely fix first.

    Built from the same fields the signal already carries (streak, alerting,
    no_schedule), so the advice can never contradict the reason it sits under.
    The Device health page shows it when a card is opened (operator,
    2026-10-23: "show the problem and how it could be solved").
    """
    st = sig.get("status")
    text = sig.get("text") or ""
    steps: list[str] = []
    if sig.get("no_schedule"):
        steps.append(f"Nothing on this node is scheduled to run '{sig['no_schedule']}': "
                     f"{SEED_HINT}, or add it under Automation > Scheduled.")
    if key == "sync":
        if "never harvested" in text:
            steps.append(f"Run the first harvest: {WHERE_SYNC}.")
        elif st in ("warn", "crit"):
            steps += [
                "Read the error after the dash: it names what failed (connect, TLS, 401/403, timeout).",
                "Connect/timeout: check the device is powered on and reachable from this node "
                "(routing, firewall, management port).",
                "401/403: the API token or admin password stored for the device expired or "
                "was changed - update it on the device form (Edit).",
                f"After the fix: {WHERE_SYNC}; the badge clears on the next good run.",
            ]
    elif key == "cache":
        steps += [
            "The cached configuration is fed by the harvest: fix the Harvest reason first.",
            f"Then refresh it: {WHERE_SYNC}.",
        ]
        if st == "crit":
            steps.append("Until then every page of this device shows configuration that may "
                         "no longer match the appliance.")
    elif key == "probe":
        if "no deep monitors configured" in text:
            steps.append(f"Add monitors: {WHERE_DEEP} > Discover from device "
                         "(this is coverage, not a fault).")
        elif "disabled" in text:
            steps.append(f"Re-enable the probes in {WHERE_DEEP} - a disabled probe is not a passing one.")
        elif "suppressed" in text and st == "unknown":
            steps.append(f"Every probe is suppressed: review the suppressions and their expiry in {WHERE_DEEP}.")
        elif "never run" in text:
            steps.append(f"Run them once: {WHERE_DEEP} > Probe now, and check the 'deep_monitor' schedule.")
        elif st in ("warn", "crit"):
            for it in (sig.get("alerting") or [])[:4]:
                steps.append(f"{it.get('name') or it.get('kind')}: {probe_headline(it)}.")
            steps += [
                f"Open {WHERE_DEEP}, filter by this device and open the chart of each "
                "alerting probe to see since when it crossed its threshold.",
                "Fix the cause on the appliance (load, a backend down, certificate), or, if "
                "the threshold is wrong for this box, edit the probe or suppress it with a reason.",
            ]
    elif key == "capacity":
        if st == "unknown":
            steps.append(f"Informational: no admin cap is set for this model, so capacity is not "
                         f"graded. Set caps in {WHERE_CAPS} to have it measured.")
        elif st in ("warn", "crit"):
            steps += [
                "Remove unused objects of the types listed (old policies, rules, profiles).",
                f"Or, if the box is sized for more, raise the cap in {WHERE_CAPS}.",
            ]
    return steps


# --- roll-up -----------------------------------------------------------------

def collect(appliance, caps=None, meta=None, hours: float | None = None,
            lim: dict | None = None) -> dict:
    """Full health verdict for one appliance.

    Returns ``{status, signals: {key: {status, text}}, reasons: [...]}`` where
    *reasons* holds only the signals that are not ok, worst first -- what the
    card prints under the badge so the state is never unexplained.
    """
    scope = scope_of(appliance)
    lim = lim or limits(scope)
    hours = float(lim["stale_hours"]) if hours is None else hours
    aid = getattr(appliance, "id", None)
    signals = {
        "sync": (sync_signal(aid, lim["error_streak_crit"]) if aid
                 else {"status": "unknown", "text": "no device"}),
        "cache": cache_signal(meta, hours, lim["crit_stale_mult"]),
        "probe": probe_signal(aid) if aid else {"status": "unknown", "text": "no device"},
        "capacity": capacity_signal(caps),
    }
    if aid:
        _schedule_hints(signals, aid)
    status = worst_of([s["status"] for s in signals.values()])
    reasons = [{"signal": k, "label": SIGNAL_LABEL[k], **v, "fix": remedy(k, v)}
               for k, v in signals.items() if v["status"] != "ok"]
    reasons.sort(key=lambda r: -RANK.get(r["status"], 0))
    return {"status": status, "signals": signals, "reasons": reasons,
            "scope": scope, "limits": lim,
            "maintenance": bool(getattr(appliance, "maintenance_mode", False)
                                or getattr(appliance, "maintenance", False))}


# --- shared gathering path ---------------------------------------------------
# The Monitoring view and the alert engine MUST grade a device the same way.
# Two ladders would let the page print "critical" while the mail stays silent --
# which is the failure this whole module exists to remove. These helpers are the
# single gathering path; the view still owns rendering, the engine owns dispatch.

def thresholds(scope: str = "") -> tuple[float, float]:
    """Capacity warn/crit percentages for one product.

    Resolution order: the product's ``capacity_warn_pct`` / ``capacity_crit_pct``
    on the Thresholds page > the legacy global ``capacity.warn_pct`` /
    ``capacity.crit_pct`` > 80 / 95."""
    from ..models import AppSetting

    def _f(key, default):
        try:
            return float(AppSetting.get(key, str(default)) or default)
        except (TypeError, ValueError):
            return float(default)

    lim = limits(scope)
    warn = lim.get("capacity_warn_pct")
    crit = lim.get("capacity_crit_pct")
    if warn is None:
        warn = _f("capacity.warn_pct", 80.0)
    if crit is None:
        crit = _f("capacity.crit_pct", 95.0)
    return float(warn), float(crit)


def capacity_rows(appliance, warn: float, crit: float) -> list:
    """Headroom rows for *appliance*, each graded ok/warn/crit/nocap.

    ``nocap`` means no admin cap is set for that object type -- deliberately NOT
    graded, so :func:`capacity_signal` can report it as unknown instead of
    passing it off as healthy."""
    from . import capacity as capsvc
    rows = []
    try:
        headroom = capsvc.fleet_headroom(appliance)
    except Exception:  # noqa: BLE001 -- a broken cap table must not sink the page
        return rows
    for h in headroom:
        pct, status = None, "nocap"
        if h.effective_cap:
            pct = round(100.0 * h.used / h.effective_cap, 1)
            status = "crit" if pct >= crit else ("warn" if pct >= warn else "ok")
        row = h.to_dict()
        row.update(pct=pct, status=status)
        rows.append(row)
    return rows


def cache_meta(appliance) -> dict:
    """Freshness meta for the NEWEST cached layer of *appliance*.

    Every layer is asked and the newest ``generated_at`` wins, because the
    layers refresh on different clocks: ``config`` hourly (``device_sync``),
    ``deep`` nightly (``deep_capture``, FortiWeb-only). Two things follow, and
    both were live bugs until 2026-08-05:

    * Grading the NIGHTLY layer against ``monitoring.stale_hours`` (6 h, the
      cadence of the HOURLY sync) is red 18 hours out of 24 on a healthy box.
    * FortiADC / FortiAnalyzer / FortiAuthenticator have no deep layer at all,
      so a deep-first reader calls them "never cached" while they hold a
      snapshot minutes old.

    The membership test is ``cached``, NOT the truthiness of the dict:
    :func:`read_layer._layer_meta` returns a populated four-key dict even when
    there is no snapshot, so ``if meta:`` is always true and the second layer
    was unreachable.
    """
    from . import read_layer
    best: dict = {}
    for layer in ("config", "deep"):
        try:
            meta = read_layer._layer_meta(appliance.id, layer=layer) or {}
        except Exception:  # noqa: BLE001
            continue
        if not meta.get("cached"):
            continue
        ga, best_ga = meta.get("generated_at"), best.get("generated_at")
        if best_ga is None or (ga is not None and ga > best_ga):
            best = meta
    return best


def collect_for(appliance, warn=None, crit=None, hours: float | None = None) -> dict:
    """:func:`collect` for a caller that has not gathered caps/meta itself --
    the entry point for everything outside the Monitoring view.

    ``warn``/``crit`` are resolved from the DEVICE's own product when the caller
    does not pass them. The alert engine used to resolve them once for the whole
    fleet and pass the same pair to every device, which silently defeated
    per-product capacity thresholds for exactly the caller that sends the mail."""
    scope = scope_of(appliance)
    lim = limits(scope)
    if warn is None or crit is None:
        w, c = thresholds(scope)
        warn = w if warn is None else warn
        crit = c if crit is None else crit
    return collect(appliance, capacity_rows(appliance, warn, crit),
                   cache_meta(appliance), hours=hours, lim=lim)
