"""Derived views over the stored facts (cache first — nothing here talks to a
device). Shared by the overview, the top bar (health, notifications, search)
and, later, data flows and dependencies.

Every number here comes from a fact or an endpoint status; anything the
connectors do not collect is reported as not collected, never estimated."""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from . import satom_bridge
from .extensions import db
from .models import Diagram, EndpointStatus, Fact, Source, utcnow

#: Backend health as stored by the connectors -> one of up / down / unchecked.
_HEALTH = {"up": "up", "down": "down", "not read": "unread"}


def backend_health(value) -> str:
    """up / down / unread (nothing read it) / unchecked (no health check
    covers it)."""
    return _HEALTH.get(str(value or "").strip().lower(), "unchecked")


def source_state(src: Source) -> str:
    """ok / error / stale / none for one source (same rule as the overlay), or
    ``disabled``: nobody reads it on purpose, so its age says nothing."""
    if not src.enabled:
        return "disabled"
    if src.last_run_at is None:
        return "none"
    if src.last_status == "error":
        return "error"
    if src.last_run_at < utcnow() - timedelta(seconds=3 * max(60, src.interval_s)):
        return "stale"
    return "error" if src.last_status == "partial" else "ok"


def backends_state(states) -> str:
    """empty / no_data / all_down / degraded / unchecked / ok for the health
    words of the back-ends in rotation behind one policy or pool."""
    if not states:
        return "empty"  # nothing behind it: never "healthy"
    for word, name in (("unread", "no_data"), ("down", "all_down")):
        if states.count(word) == len(states):
            return name
    if "down" in states:
        return "degraded"
    return "unchecked" if states.count("unchecked") == len(states) else "ok"


def _facts(sources, layer=None, keys=None):
    q = Fact.query.filter(Fact.source_id.in_([s.id for s in sources]))
    if layer:
        q = q.filter(Fact.layer == layer)
    if keys:
        q = q.filter(Fact.key.in_(keys))
    return q.all()


def policies(sources) -> list[dict]:
    """One row per server policy: status, listen, sessions, latency fields and
    backend counts. ``health`` buckets: disabled, no_data (enabled, backends
    not read — e.g. over the detail cap), all_down, degraded, unchecked, ok."""
    names = {s.id: s.name for s in sources}
    rows: dict = {}
    for f in _facts(sources, keys=("status", "listen", "protocol", "sessions", "conn_per_s",
                                   "client_rtt", "server_rtt", "app_response_time",
                                   "server_pool", "vserver", "wpp", "backends", "object_kind")):
        if not f.object_ref.startswith("policy:"):
            continue
        r = rows.setdefault((f.source_id, f.object_ref), {
            "source_id": f.source_id, "source": names.get(f.source_id, ""),
            "ref": f.object_ref, "name": f.object_ref.split(":", 1)[1]})
        r[f.key] = f.value
    out = []
    for r in rows.values():
        bks = r.pop("backends", None)
        if isinstance(bks, list):
            # Out of rotation is the operator's choice, not a failure.
            states = [backend_health(b.get("health")) for b in bks
                      if isinstance(b, dict) and b.get("enabled", True)]
            r["backends_up"], r["backends_down"] = states.count("up"), states.count("down")
            r["backends_unchecked"], r["backends_total"] = states.count("unchecked"), len(states)
            r["backends_unread"] = states.count("unread")
        else:
            r["backends_total"] = None
        if r.get("status") != "enable":
            r["health"] = "disabled"
        else:
            r["health"] = "no_data" if r["backends_total"] is None else backends_state(states)
        out.append(r)
    order = {"all_down": 0, "degraded": 1, "empty": 2, "no_data": 3, "unchecked": 4, "ok": 5, "disabled": 6}
    out.sort(key=lambda r: (order[r["health"]], r["source"], r["name"]))
    return out


def interfaces(sources) -> list[dict]:
    """One row per interface. ``in_use``: it holds an address, carries a VLAN
    or belongs to a v-zone — a port nobody configured has no link by design."""
    names = {s.id: s.name for s in sources}
    rows: dict = {}
    carrying = set()
    for f in _facts(sources, keys=("link", "admin_status", "speed_duplex", "address", "type",
                                   "configured_address", "parent", "v_zone_members")):
        if f.key == "parent":
            carrying.add((f.source_id, str(f.value)))
        if f.key == "v_zone_members":
            carrying.update((f.source_id, n) for n in re.findall(r"[\w.-]+", str(f.value)))
        if not f.object_ref.startswith("if:"):
            continue
        r = rows.setdefault((f.source_id, f.object_ref), {
            "source_id": f.source_id, "source": names.get(f.source_id, ""),
            "name": f.object_ref.split(":", 1)[1]})
        r[f.key] = f.value
    for r in rows.values():
        link = str(r.get("link", "")).lower()
        admin = str(r.get("admin_status", "")).lower()
        r["state"] = ("ok" if link == "up" else
                      "admin_down" if admin == "down" else
                      "down" if link else "none")
        r["in_use"] = bool(r.get("address") or r.pop("configured_address", None)
                           or (r["source_id"], r["name"]) in carrying)
    return sorted(rows.values(), key=lambda r: (r["source"], r["name"]))


def devices(sources) -> list[dict]:
    """One row per source: identity, licence and resource facts (only what
    the connector of that kind collects; the rest stays absent)."""
    keys = ("hostname", "firmware", "model", "licence_valid", "licence_status", "vm_licence",
            "cpu_pct", "mem_pct", "disk_pct", "sessions")
    rows = {s.id: {"source_id": s.id, "source": s.name, "kind": s.kind, "state": source_state(s)} for s in sources}
    for f in _facts(sources, layer="device", keys=keys):
        if f.object_ref == "device":
            rows[f.source_id][f.key] = f.value
    return sorted(rows.values(), key=lambda r: r["source"])


#: A cache-only source whose SATOM snapshot is older than this is reported.
SNAPSHOT_STALE_H = 48
#: What is judged on a device that reports it, and the disk's own limits
#: (warning, critical): SATOM has no threshold for a device's disk.
RESOURCES = {"cpu_pct": "CPU", "mem_pct": "memory", "disk_pct": "disk"}
DISK_LIMITS = (85, 95)


def resource_limits(kind: str) -> dict:
    """``{key: (warning, critical)}`` for one product; 0 = that level is off."""
    return dict(satom_bridge.resource_limits(kind), disk_pct=DISK_LIMITS)


def is_licence_error(text) -> bool:
    """A read refused because of the device's licence (FortiADC "Invalid VM
    License", FortiWeb HTTP 423 "license of peer VM ... is not valid")."""
    t = str(text or "").lower()
    return "licen" in t and ("invalid" in t or "not valid" in t or "expired" in t)


def device_words(err: str) -> str:
    """The device's own sentence inside an error ("...: device refused:
    Invalid VM License (SATOM, last run ...)" -> "Invalid VM License")."""
    m = re.search(r"device refused: ([^()]+?)\s*(?:\(|—|$)", err or "")
    return m.group(1).strip() if m else (err or "").strip()


def problems(sources) -> list[dict]:
    """What needs attention, worst first. Feeds the bell, the health pill and
    the alerts (``key`` is stable while the condition holds, so a change of
    severity of the same condition is one alert, not two). A disabled source
    is not read on purpose: it has none, and its open alerts resolve."""
    sources = [s for s in sources if s.enabled]
    out = []
    names = {s.id: s.name for s in sources}
    keys = set()

    def add(key, sid, severity, kind, title, detail, url):
        if key in keys:  # one condition, one alert
            return
        keys.add(key)
        out.append({"key": key, "source_id": sid, "severity": severity, "kind": kind,
                    "title": title, "detail": detail, "url": url})

    failing = EndpointStatus.query.filter(EndpointStatus.source_id.in_(names.keys()),
                                          EndpointStatus.ok.is_(False)).all()
    with_failed_reads = {st.source_id for st in failing}
    failed_reads = {(st.source_id, st.endpoint) for st in failing}
    for s in sources:
        st = source_state(s)
        # A partial collection IS its failed reads: each one is its own alert
        # with its own cause, so the source does not repeat them as a second.
        if st == "error" and s.last_status == "partial" and s.id in with_failed_reads:
            continue
        if st in ("error", "stale"):
            add("source:%d" % s.id, s.id, "critical" if st == "error" else "warning", "source",
                "%s: %s" % (s.name, "collection failing" if st == "error" else "data is stale"),
                s.last_error or ("last read %s UTC" % s.last_run_at.strftime("%Y-%m-%d %H:%M")
                                 if s.last_run_at else ""),
                "/sources/%d" % s.id)
    # Licence: an invalid licence silently disables features (FortiWeb
    # signatures, FortiGate updates), so it is critical, not informational.
    # A read the device REFUSED for its licence is the same condition (the
    # FortiADC VMs answer every read {"payload": "Invalid VM License"}).
    locked = {}
    for st in failing:
        if is_licence_error(st.error):
            locked.setdefault(st.source_id, []).append(st)
    for sid, sts in locked.items():
        add("licence:%d" % sid, sid, "critical", "licence", "%s: licence not valid" % names[sid],
            "the device answers \"%s\" instead of data (%d %s refused: %s)" % (
                device_words(sts[0].error)[:120], len(sts), "read" if len(sts) == 1 else "reads",
                ", ".join(x.endpoint for x in sts)[:200]),
            "/sources/%d#device" % sid)
    for st in failing:
        if st.source_id in locked and is_licence_error(st.error):
            continue
        add("read:%d:%s" % (st.source_id, st.endpoint), st.source_id, "critical", "read",
            "%s: read failed — %s" % (names[st.source_id], st.endpoint), st.error[:200],
            "/sources/%d" % st.source_id)
    for f in Fact.query.filter(Fact.source_id.in_(names.keys()), Fact.object_ref == "device",
                               Fact.key.in_(("licence_valid", "vm_licence"))):
        if (f.source_id, f.endpoint) in failed_reads:  # last good read only: not today's licence
            continue
        bad = (f.key == "licence_valid" and f.value is False) or \
              (f.key == "vm_licence" and str(f.value).lower() == "invalid")
        if bad:
            add("licence:%d" % f.source_id, f.source_id, "critical", "licence",
                "%s: licence not valid" % names[f.source_id],
                "features that need a licence are inactive (%s = %s)" % (f.key, f.value),
                "/sources/%d#device" % f.source_id)
    # Cache-only products (FortiADC/FAC/FAZ): their snapshot IS the data.
    for f in Fact.query.filter(Fact.source_id.in_(names.keys()), Fact.object_ref == "device",
                               Fact.key == "config_snapshot_at"):
        try:
            at = datetime.strptime(str(f.value), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        age_h = (utcnow() - at).total_seconds() / 3600
        if age_h > SNAPSHOT_STALE_H:
            add("snapshot:%d" % f.source_id, f.source_id, "warning", "snapshot",
                "%s: configuration is %d days old" % (names[f.source_id], age_h // 24),
                "read from SATOM's cache only; SATOM's last snapshot is %s UTC — SATOM cannot read the "
                "device since (check its licence / reachability in SATOM)" % at.strftime("%Y-%m-%d %H:%M"),
                "/sources/%d#device" % f.source_id)
    limits = {kind: resource_limits(kind) for kind in {s.kind for s in sources}}
    for d in devices(sources):
        for key, label in RESOURCES.items():
            v = d.get(key)
            warn, crit = limits[d["kind"]][key]
            if isinstance(v, (int, float)) and not isinstance(v, bool) and (
                    (warn and v >= warn) or (crit and v >= crit)):
                add("resource:%d:%s" % (d["source_id"], key), d["source_id"],
                    "critical" if crit and v >= crit else "warning", "resource",
                    "%s: %s at %s %%" % (d["source"], label, v),
                    "threshold %d %% warning, %d %% critical" % (warn, crit),
                    "/infrastructure#src-%d" % d["source_id"])
    for p in policies(sources):
        if p["health"] in ("all_down", "degraded"):
            add("policy:%d:%s" % (p["source_id"], p["name"]), p["source_id"],
                "critical" if p["health"] == "all_down" else "warning", "policy",
                "%s: %s" % (p["name"], "every back-end down" if p["health"] == "all_down" else "back-ends down"),
                "%d of %d back-ends down" % (p["backends_down"], p["backends_total"]),
                "/sources/%d#L7" % p["source_id"])
    aids = {s.id: (s.config or {}).get("appliance_id") for s in sources}
    off: dict = {}
    for i in interfaces(sources):
        if i["state"] != "down" or not i["in_use"]:
            continue
        sid = i["source_id"]
        if sid not in off:
            off[sid] = satom_bridge.unmonitored(aids[sid])
        if i["name"] not in off[sid]:
            add("if:%d:%s" % (i["source_id"], i["name"]), i["source_id"], "critical", "interface",
                "%s: %s link down" % (i["source"], i["name"]), "administratively up, no link",
                "/sources/%d#L1" % i["source_id"])
    rank = {"critical": 0, "warning": 1}
    out.sort(key=lambda p: rank[p["severity"]])
    return out


def search(q: str, limit: int = 20) -> list[dict]:
    """Global search over what the platform knows: sources, diagrams and the
    objects in the facts (interfaces, policies, pools, VIPs, back-end
    addresses). Case-insensitive substring."""
    q = (q or "").strip().lower()
    if len(q) < 2:
        return []
    out = []
    for s in Source.query.order_by(Source.name):
        if q in s.name.lower() or q in (s.host or "").lower():
            out.append({"type": "source", "label": s.name, "sub": "%s · %s" % (s.kind, s.host),
                        "url": "/sources/%d" % s.id})
    for d in Diagram.query.order_by(Diagram.name):
        if q in d.name.lower():
            out.append({"type": "diagram", "label": d.name, "sub": "%d elements" % len(d.layout.get("nodes", [])),
                        "url": "/diagrams/%d" % d.id})
    names = {s.id: s.name for s in Source.query}
    like = "%%%s%%" % q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    refs = (db.session.query(Fact.source_id, Fact.object_ref, Fact.layer).filter(
        db.func.lower(Fact.object_ref).like(like, escape="\\")).distinct().limit(200).all())
    seen = set()
    for sid, ref, layer in refs:
        if (sid, ref) in seen or ref == "device":
            continue
        seen.add((sid, ref))
        kind, _, name = ref.partition(":")
        out.append({"type": kind, "label": name or ref, "sub": "%s · %s" % (names.get(sid, "?"), layer),
                    "url": "/sources/%d#%s" % (sid, layer)})
    # Objects whose ref is an id (FortiGate firewall policies) are found by name.
    for f in Fact.query.filter(Fact.key == "name", Fact.object_ref.like("fwpolicy:%")):
        if q in str(f.value or "").lower() and (f.source_id, f.object_ref) not in seen:
            seen.add((f.source_id, f.object_ref))
            out.append({"type": "fwpolicy", "label": "#%s %s" % (f.object_ref.split(":", 1)[1], f.value),
                        "sub": "%s · L4" % names.get(f.source_id, "?"), "url": "/sources/%d#L4" % f.source_id})
    # Detected devices (FortiGate) are keyed by MAC; their IP is a fact.
    for f in Fact.query.filter(Fact.key == "address", Fact.object_ref.like("endpoint:%")):
        if q in str(f.value or "").lower() and (f.source_id, f.object_ref) not in seen:
            seen.add((f.source_id, f.object_ref))
            out.append({"type": "endpoint", "label": "%s (%s)" % (f.value, f.object_ref.split(":", 1)[1]),
                        "sub": "%s · detected device" % names.get(f.source_id, "?"), "url": "/sources/%d#L3" % f.source_id})
    # Back-end addresses live inside the backends list of a policy.
    if any(c.isdigit() for c in q):
        for f in Fact.query.filter_by(key="backends"):
            for b in f.value or []:
                if isinstance(b, dict) and q in str(b.get("address", "")).lower():
                    out.append({"type": "backend", "label": "%s:%s" % (b.get("address"), b.get("port")),
                                "sub": "%s · %s · %s" % (names.get(f.source_id, "?"), f.object_ref.split(":", 1)[1],
                                                         backend_health(b.get("health"))),
                                "url": "/sources/%d#L7" % f.source_id})
    return out[:limit]
