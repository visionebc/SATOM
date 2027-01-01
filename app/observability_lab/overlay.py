"""What the diagram shows on top of the drawing: stored facts only (cache
first — nothing here talks to a device), grouped by layer, with per-layer
state: ``ok``, ``error`` (a read feeding that layer failed), ``stale`` (older
than 3 collection intervals) or ``none`` (no data). That is the state of the
READS; ``known`` is what they say about the drawn thing itself, and the map
shows the worse of the two."""
from __future__ import annotations

from datetime import timedelta

from . import insights
from .connectors import LAYERS
from .extensions import db
from .models import EndpointStatus, Fact, Source, utcnow


def _state(src: Source, statuses, layer: str, has_facts: bool) -> tuple[str, str]:
    feeding = [s for s in statuses if layer in (s.layers or "").split(",")]
    bad = [s for s in feeding if not s.ok]
    if bad:
        return "error", "; ".join("%s: %s" % (s.endpoint, s.error) for s in bad)[:600]
    if not has_facts:
        return "none", ("; ".join(sorted({s.error or "absent on this build" for s in feeding}))
                        if feeding and all(s.absent for s in feeding) else "")
    if src.last_run_at and src.last_run_at < utcnow() - timedelta(seconds=3 * max(60, src.interval_s)):
        return "stale", "last read %s UTC" % src.last_run_at.strftime("%Y-%m-%d %H:%M")
    return "ok", ""


def for_source(src: Source, object_ref: str | None = None) -> dict:
    q = Fact.query.filter_by(source_id=src.id)
    if object_ref:
        q = q.filter((Fact.object_ref == object_ref) | (Fact.object_ref.like(object_ref + ":%")))
    facts = q.order_by(Fact.layer, Fact.object_ref, Fact.key).all()
    statuses = EndpointStatus.query.filter_by(source_id=src.id).all()
    layers = {}
    for layer in LAYERS:
        rows = [f for f in facts if f.layer == layer]
        state, why = _state(src, statuses, layer, bool(rows))
        objs: dict = {}
        for f in rows:
            objs.setdefault(f.object_ref, {})[f.key] = f.value
        layers[layer] = {"state": state, "why": why, "objects": objs,
                         "read_at": max((f.read_at for f in rows), default=None)}
        if layers[layer]["read_at"]:
            layers[layer]["read_at"] = layers[layer]["read_at"].strftime("%Y-%m-%d %H:%M:%S")
    return {"source": {"id": src.id, "name": src.name, "kind": src.kind,
                       "status": src.last_status, "build": src.build,
                       "tls_verify": src.tls_verify},
            "layers": layers}


#: What is known of the drawn thing itself -> (state on the map, its words).
#: ``none`` = nobody can say it works, so it is never drawn green.
_KNOWN = {"all_down": ("error", "All back-ends down"), "degraded": ("stale", "Back-ends down"),
          "unchecked": ("none", "No health check"), "no_data": ("none", "Not read"),
          "empty": ("none", "No back-ends"), "disabled": ("none", "Disabled")}


class _Known:
    """The state of the drawn things, from the same facts as Dependencies and
    the alerts: a read that worked says nothing about what it read."""

    def __init__(self):
        sources = Source.query.all()
        self.policies = {(p["source_id"], p["name"]): p["health"] for p in insights.policies(sources)}
        self.links = {(i["source_id"], i["name"]): i["state"] for i in insights.interfaces(sources)}
        self.hosts, self.pools, self.problems = {}, {}, {}
        for f in Fact.query.filter(Fact.key == "backends", Fact.object_ref.like("policy:%")):
            for b in f.value or []:
                if isinstance(b, dict):
                    word = insights.backend_health(b.get("health"))
                    self.hosts.setdefault(str(b.get("address") or ""), set()).add(word)
                    if b.get("enabled", True):
                        self.pools.setdefault((f.source_id, b.get("pool")), []).append(word)
        for p in insights.problems(sources):
            if p["kind"] in ("policy", "interface", "licence", "resource"):
                self.problems.setdefault(p["source_id"], []).append(p["title"])

    def of(self, sid, ref, ip="") -> dict | None:
        """``{"layer", "state", "text", "why"}``, or None: nothing against it."""
        kind, _, name = (ref or "device").partition(":")
        words = self.hosts.get(ip) if ip else None
        if words:  # drawn with a back-end's address: it IS that back-end
            if "down" in words:
                return {"layer": "L7", "state": "error", "text": "Down", "why": "the health check of %s fails" % ip}
            if "up" not in words:
                state, text = _KNOWN["unchecked" if "unchecked" in words else "no_data"]
                return {"layer": "L7", "state": state, "text": text, "why": ""}
            if kind != "device":
                return None
        if kind == "if":
            st = self.links.get((sid, name))
            return {"down": {"layer": "L1", "state": "error", "text": "Down", "why": "no link"},
                    "admin_down": {"layer": "L1", "state": "none", "text": "Administratively down", "why": ""},
                    "none": {"layer": "L1", "state": "none", "text": "Link not read", "why": ""}}.get(st)
        if kind in ("policy", "pool"):
            health = (self.policies.get((sid, name)) if kind == "policy" else
                      insights.backends_state(self.pools[(sid, name)]) if (sid, name) in self.pools else None)
            if health in _KNOWN:
                return {"layer": "L7", "state": _KNOWN[health][0], "text": _KNOWN[health][1], "why": ""}
            return None
        titles = self.problems.get(sid) if kind == "device" else None
        return {"layer": "", "state": "stale", "text": "Needs attention",
                "why": "; ".join(titles)[:600]} if titles else None


def for_layout(layout: dict) -> dict:
    out = {"nodes": {}, "edges": {}}
    cache: dict = {}
    known = _Known()

    def get(sid, ref):
        key = (sid, ref or "")
        if key not in cache:
            src = db.session.get(Source, sid) if sid else None
            cache[key] = for_source(src, ref) if src else None
        return cache[key]

    for n in layout.get("nodes", []):
        if n.get("source_id"):
            ov = get(n["source_id"], n.get("object_ref"))
            out["nodes"][n["id"]] = ov and dict(ov, known=known.of(n["source_id"], n.get("object_ref"), n.get("ip") or ""))
    for e in layout.get("edges", []):
        if e.get("source_id"):
            ov = get(e["source_id"], e.get("object_ref"))
            out["edges"]["%s|%s" % (e["from"], e["to"])] = ov and dict(ov, known=known.of(e["source_id"], e.get("object_ref")))
    return out
