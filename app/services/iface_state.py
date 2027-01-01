"""Status and administrative access of each interface, for the appliance page.

The FortiWeb / FortiADC GUI shows, per interface, whether it is up and which
services answer on it (HTTPS, SSH, PING...). SATOM already holds both, so the
page reads them from this node and never calls the device on page load:

* **Configuration** -- administrative status (``status``) and access
  (``allowaccess`` / ``ip6-allowaccess``) -- from the last discovery snapshot
  (``data/rediscovery/<id>/_config.json``).
* **Link state** -- ``satom_iface_up`` written by the *Interfaces* collector
  (Monitoring > Collection) into the metrics store.

Absence is not health: without a recent sample, or with the collector failing
(``satom_scrape_up{collector="interfaces"} 0``), the link is UNKNOWN, never up.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from . import rediscovery, vm_store

#: How far back a link sample still counts. The collector runs every 3 min.
LINK_WINDOW = "10m"

#: Display names for the access tokens FortiWeb and FortiADC return. An
#: unknown token is shown upper-cased rather than dropped.
ACCESS_LABELS = {
    "https": "HTTPS", "http": "HTTP", "ssh": "SSH", "ping": "PING",
    "snmp": "SNMP", "telnet": "TELNET", "fwb-manager": "FortiWeb Manager",
    "fwbmanager": "FortiWeb Manager", "radius-acct": "RADIUS Accounting",
    "fabric": "Security Fabric",
}

_cache: dict[int, tuple[float, dict]] = {}


def access_list(raw) -> list[str]:
    """``"ping ssh http https "`` -> ``["PING", "SSH", "HTTP", "HTTPS"]``
    (device order kept, duplicates dropped)."""
    out: list[str] = []
    for tok in str(raw or "").replace(",", " ").split():
        label = ACCESS_LABELS.get(tok.lower(), tok.upper())
        if label not in out:
            out.append(label)
    return out


def _admin(raw) -> str | None:
    v = str(raw or "").strip().lower()
    return v if v in ("up", "down") else None


def _box_rows(appliance) -> list:
    """Every row that reads the same box as ``appliance`` (itself first): its
    ADOM rows, or the other ADOM containers of its HA pair and their members
    (services/fwb_global). Interfaces are the box's, never an ADOM's: what one
    row says about them, every row says (2026-12-17)."""
    rows = [appliance]
    try:
        from . import fwb_global
        for r in fwb_global.peers(appliance):
            rows.append(r)
        for r in list(rows):
            for m in (getattr(r, "members", None) or []):
                rows.append(m)
    except Exception:  # noqa: BLE001 -- a page never fails on this
        pass
    seen, out = set(), []
    for r in rows:
        if r is not None and r.id not in seen:
            seen.add(r.id)
            out.append(r)
    return out


def monitor_rows(appliance) -> list:
    """The rows whose *Interfaces* collector watches this row's interfaces: the
    row that speaks for the box (services/fwb_global.owner); for an HA
    container with no address of its own, the box owner of each member of the
    pair's owner container (each member is a box with its own links)."""
    try:
        from . import fwb_global
        if (getattr(appliance, "kind", "") or "") != "fortiweb":
            return [appliance]
        o = fwb_global.owner(appliance) or appliance
        if getattr(o, "is_cluster", False) and _target(o.id) is None and o.members:
            out, seen = [], set()
            for m in o.cluster_members():
                mo = fwb_global.owner(m) or m
                if mo.id not in seen:
                    seen.add(mo.id)
                    out.append(mo)
            return out or [o]
        return [o]
    except Exception:  # noqa: BLE001
        return [appliance]


def _newest_snapshot(appliance) -> int:
    """The row of the box whose discovery snapshot is the newest (the
    interfaces are the same on every row; the last read is the truth)."""
    best, best_m = appliance.id, None
    for r in _box_rows(appliance):
        try:
            m = (rediscovery._dev_dir(r.id) / "_config.json").stat().st_mtime
        except OSError:
            continue
        if best_m is None or m > best_m:
            best, best_m = r.id, m
    return best


def config_by_name(appliance_id: int) -> tuple[dict, str | None]:
    """``({name: {admin, access, access6}}, snapshot generated_at)`` from the
    discovery snapshot; ``({}, None)`` without one."""
    path = rediscovery._dev_dir(appliance_id) / "_config.json"
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {}, None
    hit = _cache.get(appliance_id)
    if hit and hit[0] == mtime:
        return hit[1]["rows"], hit[1]["at"]
    try:
        snapshot = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}, None
    rows: dict = {}
    for row in rediscovery._iface_rows(snapshot):
        name = str(row.get("name") or row.get("intf") or row.get("mkey") or "").strip()
        if not name or name in rows:
            continue
        rows[name] = {
            "admin": _admin(row.get("status")),
            "access": access_list(row.get("allowaccess")),
            "access6": access_list(row.get("ip6-allowaccess")),
        }
    at = snapshot.get("generated_at")
    _cache[appliance_id] = (mtime, {"rows": rows, "at": at})
    return rows, at


def _vector(expr: str) -> list | None:
    res = vm_store.query(expr, timeout=5.0)
    if res.get("status") != "success":
        return None
    return (res.get("data") or {}).get("result") or []


def link_by_name(appliance) -> tuple[dict, str, float | None]:
    """``({iface: 1|0}, state, newest sample epoch)`` of the box, read where
    its Interfaces collector writes (:func:`monitor_rows`). With several boxes
    (an HA pair) an interface is down when any box reports it down, up when
    every box that reports it says up."""
    rows = monitor_rows(appliance)
    if len(rows) == 1:
        return _link_of(rows[0])
    links: dict = {}
    states, newest = [], None
    for r in rows:
        got, st, at = _link_of(r)
        states.append(st)
        for k, v in got.items():
            links[k] = 0 if (v == 0 or links.get(k) == 0) else 1
        if at:
            newest = max(newest or 0.0, at)
    state = ("ok" if "ok" in states else "failing" if "failing" in states
             else "store_error" if "store_error" in states else "absent")
    return (links if state == "ok" else {}), state, newest


def _link_of(appliance) -> tuple[dict, str, float | None]:
    """``({iface: 1|0}, state, newest sample epoch)`` of ONE row.

    ``state``: ``ok`` | ``failing`` (the last collector run failed) |
    ``absent`` (no recent sample: no Interfaces collector for this device) |
    ``store_error``. A failing collector returns no links: its last values
    are stale.
    """
    dev = vm_store.escape_label(appliance.name)
    up = _vector("last_over_time(satom_scrape_up{device=\"%s\",collector=\"interfaces\"}[%s])"
                 % (dev, LINK_WINDOW))
    if up is None:
        return {}, "store_error", None
    if any(str((r.get("value") or [0, "1"])[-1]) == "0" for r in up):
        return {}, "failing", None
    rows = _vector("last_over_time(satom_iface_up{device=\"%s\"}[%s])" % (dev, LINK_WINDOW))
    if rows is None:
        return {}, "store_error", None
    links: dict = {}
    newest = None
    for r in rows:
        name = (r.get("metric") or {}).get("iface")
        val = r.get("value") or []
        if not name or len(val) < 2:
            continue
        try:
            links[name] = 1 if float(val[1]) == 1 else 0
            newest = max(newest or 0.0, float(val[0]))
        except (TypeError, ValueError):
            continue
    return links, ("ok" if links else "absent"), newest


def _stamp(value) -> str | None:
    """Snapshot ``generated_at`` (naive = UTC, as the sweep writes it) for
    display; the raw value when it does not parse, None without one."""
    if not value:
        return None
    dt = rediscovery._parse_iso(value)
    if dt is None:
        return str(value)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


#: Where "monitor off" for one interface lives: the ``unmonitored`` list in
#: the params of the device's *Interfaces* collector (Monitoring > Collection).
#: The collector writes nothing for those interfaces (no link sample, so no
#: "Interfaces down" on the boards), and the pages show them as Not monitored.
MONITOR_COLLECTOR = "interfaces"


def _target(appliance_id: int):
    from ..models_metrics import ScrapeTarget
    return ScrapeTarget.query.filter_by(appliance_id=appliance_id,
                                        collector=MONITOR_COLLECTOR).first()


def _box_targets(appliance) -> tuple[list, list]:
    """``(targets that watch this row's interfaces, every Interfaces target of
    the box)``: the second also holds the ones left on ADOM rows before
    2026-12-17, whose "monitor off" lists still count."""
    watch = [t for t in (_target(r.id) for r in monitor_rows(appliance)) if t is not None]
    ids = {t.id for t in watch}
    every = list(watch)
    for r in _box_rows(appliance):
        t = _target(r.id)
        if t is not None and t.id not in ids:
            ids.add(t.id)
            every.append(t)
    return watch, every


def unmonitored(appliance) -> tuple[set, bool]:
    """``(names with monitor off, the box has an Interfaces collector)``.
    Takes the appliance row (an id still works: that row alone)."""
    if isinstance(appliance, int):
        t = _target(appliance)
        watch, every = ([t], [t]) if t is not None else ([], [])
    else:
        watch, every = _box_targets(appliance)
    off: set = set()
    for t in every:
        off |= {str(x) for x in (t.params.get("unmonitored") or []) if str(x).strip()}
    return off, bool(watch)


def set_monitored(appliance, iface: str, on: bool) -> dict:
    """Turn the link monitor of ONE interface on or off, for the whole box:
    every Interfaces collector that watches it (an ADOM row, the other ADOMs,
    both members of an HA pair show the same switch). Returns ``{ok, changed,
    unmonitored}`` or ``{ok: False, error}``; never touches the device. Without
    an Interfaces collector there is nothing to switch."""
    from ..models import db
    name = str(iface or "").strip()
    if not name or len(name) > 64:
        return {"ok": False, "error": "bad interface name"}
    watch, every = _box_targets(appliance)
    if not watch:
        return {"ok": False, "error": "this device has no Interfaces collector "
                                      "(Monitoring > Collection): nothing monitors its interfaces"}
    changed = False
    # off: on the collectors that watch the box; on: off every list of the
    # box, the ones left on ADOM rows included (else it would stay off there)
    for t in (watch if not on else every):
        p = t.params
        cur = [str(x) for x in (p.get("unmonitored") or [])]
        if on and name in cur:
            cur.remove(name)
        elif not on and name not in cur:
            cur.append(name)
        else:
            continue
        p["unmonitored"] = sorted(cur)
        t.params = p
        changed = True
    if changed:
        db.session.commit()
    off, _has = unmonitored(appliance)
    return {"ok": True, "changed": changed, "unmonitored": sorted(off)}


def interface_state(appliance) -> dict:
    """Everything the Physical / Interfaces card needs, keyed by interface
    name, plus where each column came from. Interfaces belong to the box:
    every row of it (its ADOMs, an HA pair's containers) shows the same."""
    config, cfg_at = config_by_name(_newest_snapshot(appliance))
    links, link_state, link_at = link_by_name(appliance)
    try:
        off, has_target = unmonitored(appliance)
    except Exception:  # noqa: BLE001 -- the switch must not take the page down
        off, has_target = set(), False
    per: dict = {}
    for name in set(config) | set(links) | off:
        c = config.get(name) or {}
        admin, link = c.get("admin"), links.get(name)
        if name in off:
            link = None
        if admin == "down":
            status = "admin_down"
        elif name in off:
            status = "unmonitored"
        elif link == 1:
            status = "up"
        elif link == 0:
            status = "down"
        else:
            status = "unknown"
        per[name] = {"status": status, "admin": admin, "link": link,
                     "monitored": name not in off,
                     "access": c.get("access") or [], "access6": c.get("access6") or []}
    return {
        "by_name": per,
        "monitor_target": has_target,
        "unmonitored": sorted(off),
        "config_at": _stamp(cfg_at),
        "link_state": link_state,
        "link_at": (datetime.fromtimestamp(link_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                    if link_at else None),
        "link_age_s": max(0, int(time.time() - link_at)) if link_at else None,
    }


def for_page(appliance) -> dict:
    """:func:`interface_state` that never raises: a status column must not
    take the appliance page down with it."""
    try:
        return interface_state(appliance)
    except Exception:  # noqa: BLE001
        return {"by_name": {}, "config_at": None, "link_state": "store_error",
                "link_at": None, "link_age_s": None, "monitor_target": False,
                "unmonitored": []}
