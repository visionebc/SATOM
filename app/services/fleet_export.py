"""A text file with the columns a person chose, from every device they may see.

Read from SATOM's copy, never from a device, so forty devices cost no more than
one. The columns decide what a line is: only device columns give one line per
device, a service column one per service, a server column one per server, a
certificate column one per certificate. Used by the ``fleet_export`` step
(:mod:`studio_audit`); sending the file is the app's next step.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime

from ..models import Appliance
from ..models_cache import DeviceObject
from . import dns_tool
from . import service_owners as so
from . import service_status as SS
from .adom_search import is_secret_path

FORMATS = ("csv", "semicolon", "tab", "columns")
SETS = {"device": "Device", "service": "Service", "server": "Server", "certificate": "Certificate",
        "raw": "Service, as the device names it"}
MAX_ROWS = 50000
#: Keys of a device object that say nothing to a person.
_NOISE = ("_val", "_noneditable", "_nondeletable", "can_view", "can_clone", "q_ref", "q_type",
          "sub_table", "sz_", "implicit_")


def _day(v) -> str:
    return v.strftime("%Y-%m-%d %H:%M") if v else ""


_DEVICE = {
    "name": ("name", lambda a: a.name), "host": ("address", lambda a: a.host),
    "product": ("product", lambda a: a.kind or "fortiweb"),
    "hostname": ("host name", lambda a: a.device_hostname),
    "model": ("model", lambda a: a.model), "serial": ("serial number", lambda a: a.serial),
    "firmware": ("firmware", lambda a: a.firmware), "adom": ("ADOM or VDOM", lambda a: a.vdom),
    "ha": ("HA mode", lambda a: a.ha_mode), "zone": ("zone", lambda a: a.zone),
    "line": ("line", lambda a: a.line), "department": ("department", lambda a: a.department),
    "tags": ("tags", lambda a: a.tags), "state": ("last state", lambda a: a.last_status),
    "checked": ("last check (UTC)", lambda a: _day(a.last_checked_at)),
    "maintenance": ("in maintenance", lambda a: "yes" if a.maintenance else "no"),
}
#: The rest come from one row of DNS & LB Lookup.
_SERVICE = {
    "name": ("name", "policy"), "ip": ("virtual IP", "service_ip"), "http": ("HTTP service", "http"),
    "https": ("HTTPS service", "https"), "status": ("status", "status"), "pool": ("server pool", "pool"),
    "servers": ("servers", "members"), "waf": ("protection profile", "waf"),
    "certificate": ("certificate", "certificate"), "sni": ("SNI", "sni"), "type": ("type", "type"),
    "routing": ("content routing", "routing"), "appid": ("AppID", "app_id"),
    "comment": ("comment", "comment"), "owner": ("owners", None),
}
_SERVER = {"address": "address", "port": "port", "status": "status", "weight": "weight",
           "health": "health at the last question"}
_CERTIFICATE = {"name": "name", "cn": "common name", "names": "names", "until": "ends on",
                "days": "days left"}


class ExportError(ValueError):
    """Why there is no file, in words."""


def _raw_keys(devices) -> list:
    keys = set()
    for o in DeviceObject.query.filter(
            DeviceObject.appliance_id.in_([a.id for a in devices] or [-1]), DeviceObject.depth == 0,
            DeviceObject.layer == "config",
            DeviceObject.logical_name.in_(tuple(so.LOGICAL.values()))):
        keys |= {k for k, v in (o.payload or {}).items() if not isinstance(v, (dict, list))}
    return sorted(k for k in keys if not is_secret_path(k) and not any(n in k for n in _NOISE))


def columns(devices) -> dict:
    """``{column: label}`` in the order they are offered."""
    out = {"device." + k: v[0] for k, v in _DEVICE.items()}
    out.update({"service." + k: v[0] for k, v in _SERVICE.items()})
    out.update({"server." + k: v for k, v in _SERVER.items()})
    out.update({"certificate." + k: v for k, v in _CERTIFICATE.items()})
    out.update({"raw." + k: k for k in _raw_keys(devices)})
    return {k: "%s: %s" % (SETS[k.split(".")[0]], v) for k, v in out.items()}


def _services(ap, wanted) -> list:
    """``[(name, lookup row, device object)]`` of one device."""
    rows = {r["policy"]: r for r in ((dns_tool._fortiadc_cached_rows(ap) or [])
                                     if ap.kind == "fortiadc" else dns_tool._fortiweb_rows(ap))}
    objs = {}
    if "raw" in wanted:
        objs = {o.mkey: o.payload or {} for o in DeviceObject.query.filter_by(
            appliance_id=ap.id, logical_name=so.LOGICAL[ap.kind or "fortiweb"], depth=0,
            layer="config")}
    return [(n, rows.get(n, {}), objs.get(n, {})) for n in sorted(so.names_on(ap), key=str.lower)]


def _lines_of(ap, name, row, obj, wanted) -> list:
    """The part below the device: ``[{column: value}]``."""
    base = {"service." + k: row.get(col) or "" for k, (_l, col) in _SERVICE.items() if col}
    base["service.name"] = name
    if "service.owner" in wanted["columns"]:
        base["service.owner"] = ", ".join(so.label(o) for o in so.owners_of(ap.id, name))
    base.update({"raw." + k: v for k, v in obj.items() if not isinstance(v, (dict, list))})
    if "server" in wanted["sets"]:
        seen = {m["address"]: m["health"]
                for m in SS.answer(so.Service(ap, name)).get("members") or []}
        out = []
        for m in row.get("_backends") or []:
            host = m.get("ip") if m.get("ip") not in (None, "", "0.0.0.0") else m.get("domain") or ""
            out.append(dict(base, **{
                "server.address": host, "server.port": m.get("port") or "",
                "server.status": m.get("status") or "", "server.weight": m.get("weight") or "",
                "server.health": seen.get("%s:%s" % (host, m.get("port")), "not asked")}))
        return out or [base]
    if "certificate" in wanted["sets"]:
        return [dict(base, **{
            "certificate.name": c["name"], "certificate.cn": c["cn"],
            "certificate.names": ", ".join(c["names"]), "certificate.until": c["until"],
            "certificate.days": "" if c["days"] is None else c["days"]})
            for c in SS.certificates(so.Service(ap, name), row)] or [base]
    return [base]


def build(devices, chosen, words: str = "") -> dict:
    """``{columns: [label], rows: [[text]], devices}``."""
    known = columns(devices)
    chosen = [c for c in dict.fromkeys(chosen)]
    if not chosen:
        raise ExportError("Choose at least one column.")
    # A raw key of a device that is gone since the schedule was made stays an
    # empty column: the file must not change its shape by itself.
    odd = [c for c in chosen if c not in known and not c.startswith("raw.")]
    if odd or any(is_secret_path(c[4:]) for c in chosen if c.startswith("raw.")):
        raise ExportError("%s is not a column of this list." % (odd or ["That"])[0])
    sets = {c.split(".")[0] for c in chosen}
    if {"server", "certificate"} <= sets:
        raise ExportError("Choose columns of the servers or of the certificates, not both: one "
                          "line cannot be a server and a certificate.")
    wanted, words = {"sets": sets, "columns": set(chosen)}, words.lower().split()
    rows = []
    for ap in devices:
        dev = {"device." + k: get(ap) for k, (_l, get) in _DEVICE.items()}
        if sets == {"device"}:
            below = [{}]
        elif (ap.kind or "fortiweb") in so.LOGICAL:
            below = [line for name, row, obj in _services(ap, sets)
                     for line in _lines_of(ap, name, row, obj, wanted)]
        else:
            below = []
        for line in below:
            got = dict(dev, **line)
            cells = [" ".join(str("" if got.get(c) is None else got.get(c, "")).split())
                     for c in chosen]
            hay = " ".join(cells + [ap.name, str(got.get("service.name", ""))]).lower()
            if all(w in hay for w in words):
                rows.append(cells)
        if len(rows) > MAX_ROWS:
            raise ExportError("More than %d lines: choose fewer devices." % MAX_ROWS)
    # In the file a parameter has the name the device gives it, nothing before.
    return {"columns": [c[4:] if c.startswith("raw.") else known[c] for c in chosen], "rows": rows,
            "devices": len(devices)}


def as_text(made: dict, fmt: str, header: bool = True) -> str:
    if fmt not in FORMATS:
        raise ExportError("The format is one of %s." % ", ".join(FORMATS))
    lines = ([made["columns"]] if header else []) + made["rows"]
    if fmt == "columns":
        wide = [max((len(r[i]) for r in lines), default=0) for i in range(len(made["columns"]))]
        return "".join("  ".join(c.ljust(w) for c, w in zip(r, wide)).rstrip() + "\n" for r in lines)
    from .csv_safe import spreadsheet_safe
    buf = io.StringIO()
    csv.writer(buf, delimiter={"csv": ",", "semicolon": ";", "tab": "\t"}[fmt],
               lineterminator="\n").writerows(
                   [spreadsheet_safe(c) for c in r] for r in lines)
    return buf.getvalue()


def devices(ids=()) -> list:
    """The devices the request's user sees, a cluster once; *ids* narrows them (a
    member stands for its cluster)."""
    from ..models import visible_appliances
    want = {int(i) for i in ids if str(i).isdigit()}
    if want:
        want |= {a.parent_id for a in visible_appliances(Appliance.query.filter(
            Appliance.id.in_(want), Appliance.is_cluster_member.is_(True)))}
    q = visible_appliances(Appliance.query.filter(Appliance.is_cluster_member.is_(False)))
    rows = q.order_by(Appliance.name).all()
    if want:
        return [a for a in rows if a.id in want]
    return [a for a in rows if (a.kind or "fortiweb") in so.LOGICAL]


def stamp() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d")
