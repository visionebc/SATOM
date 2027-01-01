"""Response times of a published service: requests, errors, P50/P90/P95/P99, legs.

Three sources, never mixed in one number (measured 2026-12-30 with a backend of
known delays, FortiWeb 8.0.8 and FortiADC 8.0.4; docs in the user guide):

traffic log   real users. FortiWeb writes, per request, how long the request took
              to ARRIVE (``http_request_time``, ms) and how long the answer took
              from its first to its last byte (``http_response_time``, ms). The
              wait for the backend is in NEITHER: a request the backend answers
              after 1,500 ms is logged as 1 and 0. FortiADC writes ``duration``
              (ms): the whole request, but on a kept-alive connection it also
              counts the pause since the previous request, so only the first
              request of each connection is used (:func:`first_on_connection`).
wire          real users. A short packet capture on the device sees both sides:
              every leg, request by request (:mod:`latency_wire`).
history       the traffic log kept as histograms in the metrics store
              (:func:`collect`), for periods the device's log no longer holds.

A percentile comes from single values or from histogram buckets added together,
never from averages, and P90 / P95 / P99 need 10 / 20 / 100 requests: with fewer
the figure would only repeat the slowest request.
"""
from __future__ import annotations

import math
import time
from collections import Counter, defaultdict

from . import vm_store

KINDS = ("fortiweb", "fortiadc")
#: quantile -> requests needed so that at least one is slower than the answer
QUANTILES = {50: 1, 90: 10, 95: 20, 99: 100}
#: period -> (seconds, chart step)
PERIODS = {"15m": (900, 0), "1h": (3600, 300), "6h": (21600, 900), "24h": (86400, 3600),
           "7d": (604800, 21600), "30d": (2592000, 86400)}
#: rows one reading of a device's log may cost
MAX_ROWS = 5000
TOP = 10

#: What the log of each product measures: leg -> field.
LOG_LEGS = {"fortiweb": {"receive": "http_request_time", "send": "http_response_time"},
            "fortiadc": {"total": "duration"}}

M_BUCKET, M_REQUESTS, M_MAX, M_CUT = (
    "satom_latency_bucket", "satom_latency_requests", "satom_latency_max_ms", "satom_latency_cut")
_DECADE = 18                    # buckets per factor of ten, the store's own "vmrange" grid
#: how far a histogram answer can be from the real value: half a bucket
RESOLUTION_PCT = round((10 ** (0.5 / _DECADE) - 1) * 100)


# --------------------------------------------------------------------------- #
#  Numbers                                                                     #
# --------------------------------------------------------------------------- #
def summarise(values) -> dict:
    """``{n, max, p50, p90, p95, p99}`` of single values (nearest rank); a
    percentile with too few requests is None."""
    v = sorted(round(x, 2) for x in values if x is not None)
    out = {"n": len(v), "max": v[-1] if v else None}
    for q, need in QUANTILES.items():
        out["p%d" % q] = v[math.ceil(q * len(v) / 100) - 1] if len(v) >= need else None
    return out


def bucket(ms: float) -> str:
    """The metrics store's histogram label for one value in ms."""
    if ms < 1:                 # the devices log whole milliseconds
        return "0...1.000e+00"
    k = math.floor(math.log10(ms) * _DECADE + 1e-9)
    return "%.3e...%.3e" % (10 ** (k / _DECADE), 10 ** ((k + 1) / _DECADE))


def summarise_buckets(counts: dict, top: float | None = None) -> dict:
    """The same from ``{bucket label: requests}``, added over any time or server."""
    rows = sorted((tuple(float(x) for x in label.split("...")), n)
                  for label, n in counts.items() if n > 0)
    total = round(sum(n for _r, n in rows))
    out = {"n": total, "max": top}
    for q, need in QUANTILES.items():
        value, seen = None, 0.0
        if total >= need:
            rank = math.ceil(q * total / 100)
            for (lo, hi), n in rows:
                seen += n
                if seen >= rank - 1e-6:
                    value = math.sqrt(lo * hi) if lo else 0.0
                    break
        out["p%d" % q] = value if value is None or top is None else min(value, top)
    return out


def change_pct(now, before):
    """Percent change; None when there is nothing to compare with."""
    return None if now is None or not before else round(100.0 * (now - before) / before)


# --------------------------------------------------------------------------- #
#  The traffic log                                                             #
# --------------------------------------------------------------------------- #
def first_on_connection(rows: list, start: float) -> set:
    """Indexes of the rows that are the first request of their connection.

    FortiADC counts ``duration`` from the end of the previous request of the same
    connection, so such a row begins where the one before it ended (the log's clock
    has whole seconds: within one second). A row that began before ``start`` may
    follow one that was not read, so it is left out."""
    ended, first = {}, set()
    for i in sorted(range(len(rows)), key=lambda i: int(rows[i].get("msg_id") or 0)):
        r = rows[i]
        key = (r.get("src"), r.get("src_port"), r.get("dst"), r.get("dst_port"))
        began = _num(r.get("rel_time")) - _num(r.get("duration")) / 1000
        if began >= start and (key not in ended or began > ended[key] + 1):
            first.add(i)
        ended[key] = _num(r.get("rel_time"))
    return first


def _num(v) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def events(kind: str, rows: list, since: float | None = None) -> list[dict]:
    """Log rows of either product -> ``{t, policy, server, url, code, <leg>: ms}``.
    ``since``: everything after it was read; None = only down to the oldest row."""
    if since is None:
        since = min((_num(r.get("rel_time")) for r in rows), default=0)
    # + 1: the log's clock has whole seconds
    usable = first_on_connection(rows, since + 1) if kind == "fortiadc" else None
    out = []
    for i, r in enumerate(rows):
        port = r.get("trans_dst_port") if kind == "fortiadc" else r.get("dst_port")
        host = r.get("trans_dst") if kind == "fortiadc" else r.get("dst")
        e = {"t": _num(r.get("rel_time")), "policy": str(r.get("policy") or ""),
             "server": "%s:%s" % (host, port) if host and host != "none" else "",
             # the query is left out: it holds personal data and never repeats
             "url": str(r.get("http_url") or "").split("?")[0][:200],
             "code": int(_num(r.get("http_retcode")))}
        for leg, field in LOG_LEGS[kind].items():
            if usable is None or i in usable:
                e[leg] = _num(r.get(field))
        out.append(e)
    return out


def aggregate(evs: list, legs) -> dict:
    """One period of single requests as the page shows it."""
    codes = Counter(e["code"] // 100 for e in evs)
    out = {"requests": len(evs), "e4": codes[4], "e5": codes[5],
           "legs": {leg: summarise(e.get(leg) for e in evs) for leg in legs}}

    def group(key):
        groups = defaultdict(list)
        for e in evs:
            groups[e[key]].append(e)
        rows = [{"name": name, "requests": len(g),
                 "e4": sum(e["code"] // 100 == 4 for e in g), "e5": sum(e["code"] // 100 == 5 for e in g),
                 "legs": {leg: summarise(e.get(leg) for e in g) for leg in legs}}
                for name, g in groups.items()]
        # slowest first, by the leg that weighs most in this source
        main = max(legs, key=lambda leg: sum(e.get(leg) or 0 for e in evs)) if evs else None
        rows.sort(key=lambda r: (-(r["legs"][main]["p95"] or r["legs"][main]["max"] or 0), -r["requests"]))
        return rows
    out["servers"], out["urls"] = group("server")[:50], group("url")[:TOP]
    return out


def services(appliance) -> list[str]:
    """Names of the services SATOM's collector saw in the last day."""
    sel = 'satom_policy_up{device="%s"}[1d]' % vm_store.escape_label(appliance.name)
    try:
        return sorted(m.get("policy", "") for m, _n in _rows("sum by (policy) (last_over_time(%s))" % sel, time.time()))
    except RuntimeError:
        return []


def log_gap(appliance, policy: str = "") -> str:
    """What must be switched on in the device so that it logs these requests, or
    ``""``. SATOM only says it: the log costs the device disk and CPU."""
    client = appliance.build_client()
    if appliance.kind == "fortiadc":
        from . import adc_attack_log
        client.login()
        gap = adc_attack_log.traffic_gap(client)
        if gap or not policy:
            return gap
        vs = client.get_object("load_balance_virtual_server", policy) or {}
        return "" if vs.get("traffic-log") == "enable" else "Virtual Server › %s: Traffic Log is off" % policy
    r = client.get("/api/v2.0/cmdb/log/traffic-log")
    if ((r.json() or {}).get("results") or {}).get("status") != "enable":
        return "Log&Report › Log Config › Other Log Settings: Traffic Log is off"
    if policy and (client.get_server_policy(policy) or {}).get("tlog") != "enable":
        return "Server Policy › %s: Traffic Log is off" % policy
    return ""


def read_log(appliance, **kw) -> tuple[list, bool]:
    if appliance.kind == "fortiadc":
        from . import adc_attack_log as reader
    else:
        from . import attack_log as reader
    return reader.traffic_rows(appliance, **kw)


def from_log(appliance, policy: str, period: str) -> dict:
    """Read the device's log for one service: this period and the one before."""
    span = PERIODS[period][0]
    now = time.time()
    rows, cut = read_log(appliance, policy=policy, since_epoch=int(now - 2 * span), limit=MAX_ROWS)
    gap = log_gap(appliance, policy)
    evs = events(appliance.kind, rows, None if cut else now - 2 * span)
    legs = LOG_LEGS[appliance.kind]
    oldest = min((e["t"] for e in evs), default=now)
    cur = [e for e in evs if e["t"] >= now - span]
    # A log that was cut covers less than it was asked for: half a period is
    # not a period to compare with.
    before = [e for e in evs if e["t"] < now - span] if not cut else []
    return {"source": "log", "gap": gap, "cut": cut, "limit": MAX_ROWS,
            "start": max(now - span, oldest) if cut else now - span, "end": now,
            "now": aggregate(cur, legs), "before": aggregate(before, legs) if before else None}


# --------------------------------------------------------------------------- #
#  History: the log as histograms in the metrics store                          #
# --------------------------------------------------------------------------- #
def collect(appliance, params, ts) -> list:
    """Collector ``response_times``: the log entries since the last run, as
    histogram buckets per service and backend server. Created for a device only
    when somebody asks for the history (``views/latency``)."""
    from ..models_metrics import ScrapeTarget
    limit = max(100, min(int(params.get("max_rows") or MAX_ROWS), 20000))
    last = params.get("last_id")
    rows, cut = read_log(appliance, after_id=int(last or 0), limit=limit if last is not None else 100)
    newest = max((int(r.get("msg_id") or 0) for r in rows), default=0)
    if not rows:
        # Nothing new, or the device started its numbers again (log cleared).
        tail, _cut = read_log(appliance, limit=100)
        newest = max((int(r.get("msg_id") or 0) for r in tail), default=0)
        if not tail:
            gap = log_gap(appliance)
            if gap:
                raise RuntimeError("the device writes no traffic log: " + gap)
    target = ScrapeTarget.query.filter_by(appliance_id=appliance.id, collector="response_times").first()
    # Everything after the newest line of the last run was read now.
    since = None if cut else params.get("last_t")
    if target is not None and newest != last:
        target.params = dict(params, last_id=newest,      # run_target commits it
                             last_t=max((_num(r.get("rel_time")) for r in rows), default=since))
    if last is None:
        return []              # the first run only marks where to start
    base = {"device": appliance.name, "kind": appliance.kind}
    counts, slowest, requests = Counter(), {}, Counter()
    for e in events(appliance.kind, rows, since):
        who = (e["policy"], e["server"])
        requests[who + ("%dxx" % (e["code"] // 100),)] += 1
        for leg in LOG_LEGS[appliance.kind]:
            if leg in e:
                counts[who + (leg, bucket(e[leg]))] += 1
                slowest[who + (leg,)] = max(slowest.get(who + (leg,), 0), e[leg])
    lines = [vm_store.line(M_CUT, base, 1 if cut else 0, ts)]
    for (policy, server, leg, rng), n in counts.items():
        lines.append(vm_store.line(M_BUCKET, dict(base, policy=policy, server=server, leg=leg, vmrange=rng), n, ts))
    for (policy, server, leg), ms in slowest.items():
        lines.append(vm_store.line(M_MAX, dict(base, policy=policy, server=server, leg=leg), ms, ts))
    for (policy, server, klass), n in requests.items():
        lines.append(vm_store.line(M_REQUESTS, dict(base, policy=policy, server=server, code_class=klass), n, ts))
    return lines


def _select(appliance, policy: str) -> str:
    return '{device="%s",policy="%s"}' % (vm_store.escape_label(appliance.name), vm_store.escape_label(policy))


def _rows(expr: str, at: float) -> list:
    res = vm_store.query(expr, ts=at)
    if res.get("status") != "success":
        raise RuntimeError(str(res.get("error") or "the metrics store refused the query"))
    return [(r.get("metric") or {}, float(r["value"][1])) for r in (res.get("data") or {}).get("result") or []]


def _stored(appliance, policy: str, span: int, at: float) -> dict:
    sel, legs = _select(appliance, policy), LOG_LEGS[appliance.kind]
    hist, top, codes = defaultdict(Counter), defaultdict(float), defaultdict(Counter)
    for m, n in _rows("sum by (server, leg, vmrange) (sum_over_time(%s%s[%ds]))" % (M_BUCKET, sel, span), at):
        for server in (None, m.get("server", "")):
            hist[server, m.get("leg")][m.get("vmrange")] += n
    for m, v in _rows("max by (server, leg) (max_over_time(%s%s[%ds]))" % (M_MAX, sel, span), at):
        for server in (None, m.get("server", "")):
            top[server, m.get("leg")] = max(top[server, m.get("leg")], v)
    for m, n in _rows("sum by (server, code_class) (sum_over_time(%s%s[%ds]))" % (M_REQUESTS, sel, span), at):
        for server in (None, m.get("server", "")):
            codes[server][m.get("code_class")] += round(n)

    def part(server):
        return {"requests": sum(codes[server].values()), "e4": codes[server]["4xx"], "e5": codes[server]["5xx"],
                "legs": {leg: summarise_buckets(hist[server, leg], top.get((server, leg))) for leg in legs}}
    out = part(None)
    out["servers"] = [dict(part(s), name=s) for s in sorted(k for k in codes if k is not None)]
    out["urls"] = []
    return out


def history(appliance, policy: str, period: str, now: float | None = None) -> dict:
    """One period of the stored histograms, and the one before. Reads SATOM's own
    store, never the device. Raises RuntimeError when the store does not answer."""
    now = now or time.time()
    span, step = PERIODS[period]
    cur, before = _stored(appliance, policy, span, now), _stored(appliance, policy, span, now - span)
    cuts = _rows('sum_over_time(%s{device="%s"}[%ds])' % (M_CUT, vm_store.escape_label(appliance.name), span), now)
    out = {"source": "history", "gap": "", "cut": bool(cuts and cuts[0][1]), "limit": MAX_ROWS, "start": now - span,
           "end": now, "now": cur, "before": before if before["requests"] else None, "chart": [],
           "resolution": RESOLUTION_PCT}
    if step and cur["requests"]:
        # one leg on the chart: what the user waits, or what the log has of it
        leg = "total" if "total" in cur["legs"] else "send"
        sel = _select(appliance, policy)[:-1] + ',leg="%s"}' % leg
        res = vm_store.query_range("sum by (vmrange) (sum_over_time(%s%s[%ds]))" % (M_BUCKET, sel, step),
                                   now - span + step, now, "%ds" % step)
        slots = defaultdict(dict)
        for r in (res.get("data") or {}).get("result") or []:
            for t, n in r.get("values") or []:
                slots[int(float(t))][(r.get("metric") or {}).get("vmrange")] = float(n)
        out["chart_leg"] = leg
        out["chart"] = [dict(summarise_buckets(slots[t]), t=t) for t in sorted(slots)]
    if appliance.kind == "fortiweb":
        # The device's own figure for the wait: a mean over its last requests, read
        # every few minutes. Shown as the range it moved in, never as a percentile.
        gauge = "satom_policy_app_response_ms" + _select(appliance, policy)
        lo = _rows("min_over_time(%s[%ds])" % (gauge, span), now)
        hi = _rows("max_over_time(%s[%ds])" % (gauge, span), now)
        out["device_mean"] = (lo[0][1], hi[0][1]) if lo and hi and hi[0][1] else None
    return out


# --------------------------------------------------------------------------- #
#  SATOM's own tests (service checks, deep monitors)                            #
# --------------------------------------------------------------------------- #
M_PROBE = "satom_probe_value"


def keep_probe_value(probe, value) -> None:
    """One probe answer as a raw point in the metrics store: percentiles of a week
    need every value, and the database keeps about two days. Never raises."""
    if value is None:
        return
    lines = [vm_store.line(M_PROBE, {"probe": probe.id, "probe_kind": probe.kind}, value)]
    if vm_store.ingest(lines)["ok"]:
        try:
            from . import metrics_collect
            metrics_collect.peer_write(lines)
        except Exception:  # noqa: BLE001 — the copy on the standby is optional
            pass


def probe_percentiles(probe_id: int, start: float, end: float, first: float | None) -> dict:
    """P50..P99 of a probe over a period, from the raw points. All None when the
    points begin more than two hours after ``first``, the first run of the period
    in the database: part of a period must not pass for all of it."""
    out = {"p%d" % q: None for q in QUANTILES}
    if first is None:
        return out
    sel = '%s{probe="%d"}[%ds]' % (M_PROBE, probe_id, max(1, int(end - start)))
    try:
        since = _rows("min(tfirst_over_time(%s))" % sel, end)
        if not since or since[0][1] > first + 7200:
            return out
        n = _rows("sum(count_over_time(%s))" % sel, end)[0][1]
        for q, need in QUANTILES.items():
            if n >= need:
                got = _rows("quantile_over_time(%s, %s)" % (q / 100, sel), end)
                out["p%d" % q] = round(got[0][1], 3) if got else None
    except RuntimeError:
        pass
    return out
