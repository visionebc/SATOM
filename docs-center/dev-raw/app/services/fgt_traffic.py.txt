"""What each FortiGate firewall policy carries: bytes, packets, sessions.

Two sources, one table. The device keeps cumulative counters per policy
(``monitor/firewall/policy``, measured on FortiOS 8.0.3, 2026-12-29); the
``fgt_policies`` collector stores them every few minutes, so the page can also
say what passed in the last hour, day or week. Policy 0 is the implicit deny.
"""
from __future__ import annotations

import time
from datetime import datetime

from ..extensions import db

RANGES = {"1h": (3600, "60s"), "24h": (86400, "600s"), "7d": (7 * 86400, "3600s")}
SORTS = ("bytes", "packets", "range_bytes", "range_packets", "hits", "sessions", "last_used", "id")
IMPLICIT_DENY = "Implicit deny"
#: stored per device and per sweep; the busiest win, the page says when it cuts
MAX_STORED = 500
MAX_ROWS = 500
TOP = 6
_FIELDS = "policyid|name|srcintf|dstintf|action|status"


def _int(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def cached_policies(appliance) -> dict:
    """``{policy id: cached row}`` from the last device sync."""
    from ..models_cache import DeviceObject
    rows = db.session.query(DeviceObject).filter_by(
        appliance_id=appliance.id, logical_name="firewall_policy", layer="config", depth=0)
    return {str(p.get("policyid")): p for p in (r.payload or {} for r in rows)
            if p.get("policyid") is not None}


def _names(value) -> str:
    return ", ".join(str(v.get("name") or "") for v in value or [] if isinstance(v, dict))


def stored(appliance, rng: str) -> tuple[dict, str]:
    """``({policy id: {"bytes", "packets"}}, error)`` for one range. The function
    copes with a counter cleared on the device or by a reboot; plain increase()
    would count the whole total of a series whose first sample is in the range."""
    from . import vm_store
    out: dict = {}
    for key in ("bytes", "packets"):
        expr = 'sum by (policy) (increase_prometheus(satom_fgt_policy_%s_total{%s}[%ds]))' % (
            key, _sel(appliance), RANGES[rng][0])
        res = vm_store.query(expr)
        if res.get("status") != "success":
            return out, str(res.get("error") or "the metrics store refused the query")
        for r in (res.get("data") or {}).get("result") or []:
            pid = str((r.get("metric") or {}).get("policy") or "")
            out.setdefault(pid, {})[key] = float(r["value"][1])
    return out, ""


def _sel(appliance) -> str:
    from . import vm_store
    return 'device="%s"' % vm_store.escape_label(appliance.name)


def table(appliance, *, rng="24h", q="", unused=False, sort="bytes", client=None) -> dict:
    """The page's rows, filtered and sorted here (never in the browser)."""
    from ..clients.fortigate import FortiGateClient
    client = client or FortiGateClient(appliance, timeout=20.0)
    rng = rng if rng in RANGES else "24h"
    sort = sort if sort in SORTS else "bytes"
    counters, err = client.policy_counters()
    out = {"rows": [], "total": 0, "shown": 0, "error": err or "", "store_error": "",
           "names_error": "", "sum_bytes": 0, "sum_packets": 0}
    if err:
        return out
    policies, perr = client.cmdb("firewall/policy", format=_FIELDS)
    if perr:
        out["names_error"] = perr
        conf = cached_policies(appliance)
    else:
        conf = {str(p.get("policyid")): p for p in policies or [] if isinstance(p, dict)}
    past, out["store_error"] = stored(appliance, rng)
    rows, seen = [], set()
    for c in counters:
        pid = str(c.get("policyid"))
        seen.add(pid)
        rows.append(_row(pid, conf.get(pid) or {}, c, past.get(pid) or {}))
    # a policy the monitor table leaves out has carried nothing
    rows += [_row(pid, p, {}, past.get(pid) or {}) for pid, p in conf.items() if pid not in seen]
    out["total"] = len(rows)
    out["sum_bytes"] = sum(r["bytes"] for r in rows)
    out["sum_packets"] = sum(r["packets"] for r in rows)
    for r in rows:
        r["share"] = round(100.0 * r["bytes"] / out["sum_bytes"], 1) if out["sum_bytes"] else 0.0
    needle = (q or "").strip().lower()
    if needle:
        rows = [r for r in rows if needle == r["id"] or needle in r["name"].lower()
                or needle in r["path"].lower()]
    if unused:
        rows = [r for r in rows if not r["bytes"] and not r["hits"]]
    rows.sort(key=(lambda r: _int(r["id"])) if sort == "id" else (lambda r: -(r[sort] or 0)))
    out["shown"] = len(rows)
    out["rows"] = rows[:MAX_ROWS]
    return out


def _row(pid: str, conf: dict, c: dict, past: dict) -> dict:
    src, dst = _names(conf.get("srcintf")), _names(conf.get("dstintf"))
    return {
        "id": pid,
        "name": IMPLICIT_DENY if pid == "0" else str(conf.get("name") or ""),
        "path": "%s → %s" % (src, dst) if src or dst else "",
        "action": "deny" if pid == "0" else str(conf.get("action") or ""),
        "enabled": pid == "0" or conf.get("status") != "disable",
        "bytes": _int(c.get("bytes")), "packets": _int(c.get("packets")),
        "hits": _int(c.get("hit_count")), "sessions": _int(c.get("active_sessions")),
        "last_used": _int(c.get("last_used")),
        "used_at": datetime.utcfromtimestamp(_int(c["last_used"])) if c.get("last_used") else None,
        "range_bytes": past.get("bytes"), "range_packets": past.get("packets"),
    }


def series(appliance, rng: str, metric: str) -> dict:
    """Bits/s or packets/s of the busiest policies, for the chart."""
    from . import vm_store
    rng = rng if rng in RANGES else "24h"
    metric = metric if metric in ("bytes", "packets") else "bytes"
    span, step = RANGES[rng]
    window = max(900, 2 * int(step[:-1]))   # the collector stores a sample every 5 min
    expr = 'topk_avg(%d, sum by (policy) (rate(satom_fgt_policy_%s_total{%s}[%ds]))%s)' % (
        TOP, metric, _sel(appliance), window, " * 8" if metric == "bytes" else "")
    end = time.time()
    res = vm_store.query_range(expr, end - span, end, step, nocache=True)
    if res.get("status") != "success":
        return {"ok": False, "error": str(res.get("error") or "the metrics store refused the query")}
    names = {k: str(v.get("name") or "") for k, v in cached_policies(appliance).items()}
    names["0"] = IMPLICIT_DENY
    out = []
    for r in (res.get("data") or {}).get("result") or []:
        pid = str((r.get("metric") or {}).get("policy") or "")
        out.append({"label": ("%s %s" % (pid, names.get(pid, ""))).strip(),
                    "points": [[int(float(t)), float(v)] for t, v in r.get("values") or []]})
    return {"ok": True, "unit": "bit/s" if metric == "bytes" else "packets/s", "series": out}


def lines(appliance, params, ts) -> list:
    """The ``fgt_policies`` collector."""
    from ..clients.fortigate import FortiGateClient
    from . import vm_store
    rows, err = FortiGateClient(appliance, timeout=15.0).policy_counters()
    if err:
        raise RuntimeError(str(err)[:150])
    rows.sort(key=lambda r: -_int(r.get("bytes")))
    out = []
    for r in rows[:_int(params.get("max_policies")) or MAX_STORED]:
        if r.get("policyid") is None:
            continue
        labels = {"device": appliance.name, "kind": appliance.kind, "policy": str(r["policyid"])}
        for metric, key in (("satom_fgt_policy_bytes_total", "bytes"),
                            ("satom_fgt_policy_packets_total", "packets"),
                            ("satom_fgt_policy_hits_total", "hit_count"),
                            ("satom_fgt_policy_sessions", "active_sessions")):
            if r.get(key) is not None:
                out.append(vm_store.line(metric, labels, r[key], ts))
    return out
