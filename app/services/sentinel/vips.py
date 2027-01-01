"""The VIPs SATOM knows, read from the cache: what a block may protect.

A block is only accepted for traffic to a VIP (operator, 2026-12-22): a virtual
server of a FortiWeb or FortiADC, or a FortiGate virtual IP. A FortiGate VIP that
maps to one of the others is the same service seen from outside, so its external
address becomes one more address of that VIP, and that FortiGate its holder.
"""
from __future__ import annotations

import ipaddress

from ...models import Appliance
from ...models_cache import DeviceObject
from .. import read_layer


def _addresses(value) -> list[str]:
    """``"192.0.2.5/24"`` / ``"a-b"`` / ``[{"range": "a-b"}]`` → addresses."""
    if isinstance(value, list):
        return [a for v in value for a in
                _addresses(v.get("range") if isinstance(v, dict) else v)]
    lo, _, hi = str(value or "").replace('"', "").strip().partition("-")
    try:
        first = ipaddress.ip_interface(lo.strip()).ip
        last = ipaddress.ip_interface(hi.strip()).ip if hi else first
    except ValueError:
        return []
    if first.is_unspecified or first.version != last.version:
        return []
    # shortcut: a VIP range is read up to 256 addresses, raise it if one is longer
    count = max(1, min(int(last) - int(first) + 1, 256))
    return [str(first + i) for i in range(count)]


def _fortiweb(ap) -> list[tuple]:
    out = []
    for vs in read_layer.read_objects(ap.id, "vserver")[0]:
        # The virtual server's own rows, under any policy that uses it.
        node = (DeviceObject.query
                .filter_by(appliance_id=ap.id, subtable="vserver", mkey=vs.get("name"))
                .order_by(DeviceObject.id.desc()).first())
        kids = read_layer._children(node, subtable="vip-list") if node else []
        named = [c for k in kids for c in read_layer._children(k, subtable="vip")]
        rows = read_layer._resolve_vips_cached(
            ap.id, [dict(k.payload or {}) for k in kids], named)
        found = [a for r in rows for a in _addresses(r.get("effective_ip"))]
        out.append((vs.get("name"), found, []))
    return out


def _fortiadc(ap) -> list[tuple]:
    return [(v.get("mkey"),
             [a for k in ("address", "address6", "public-ip", "public-ip6")
              for a in _addresses(v.get(k))], [])
            for v in read_layer.read_objects(ap.id, "load_balance_virtual_server")[0]]


def _fortigate(ap) -> list[tuple]:
    # The cache may hold one VIP twice, read over REST and over the CLI, and only
    # one of the copies carries the mapped address: join them by name.
    found: dict = {}
    for table in ("firewall_vip", "firewall_vip6", "cli:firewall vip"):
        for v in read_layer.read_objects(ap.id, table)[0]:
            outside, inside = found.setdefault(v.get("name") or v.get("_edit"), ([], []))
            outside += _addresses(v.get("extip"))
            inside += _addresses(v.get("mappedip"))
    return [(name, outside, inside) for name, (outside, inside) in found.items()]


_READERS = {"fortiweb": _fortiweb, "fortiadc": _fortiadc, "fortigate": _fortigate}


def inventory(visible: set | None = None) -> list[dict]:
    """``[{address, addresses, label, appliance_id, kind, services, fortigates}]``
    sorted by label. *visible* limits it to those appliance ids."""
    rows, forwards = [], []
    for ap in Appliance.query.order_by(Appliance.name).all():
        reader = _READERS.get(ap.kind)
        if reader is None:
            continue
        for name, addresses, mapped in reader(ap):
            if not addresses:
                continue
            if mapped:
                forwards.append((ap, addresses, set(mapped)))
            rows.append({"address": addresses[0], "addresses": list(dict.fromkeys(addresses)),
                         "label": f"{addresses[0]} — {name} ({ap.name})",
                         "appliance_id": ap.id, "kind": ap.kind, "name": name or "",
                         "fortigates": [ap.id] if ap.kind == "fortigate" else []})
    for ap, outside, inside in forwards:
        for row in rows:
            if row["kind"] != "fortigate" and inside & set(row["addresses"]):
                row["addresses"] = list(dict.fromkeys(row["addresses"] + outside))
                row["fortigates"].append(ap.id)
    if visible is not None:
        rows = [r for r in rows if r["appliance_id"] in visible]
    return sorted(rows, key=lambda r: r["label"])


def find(address: str, visible: set | None = None) -> dict | None:
    """The VIP holding *address*. The appliance that serves it wins over the
    FortiGate that only forwards to it."""
    try:
        want = str(ipaddress.ip_address(str(address or "").strip()))
    except ValueError:
        return None
    hits = [r for r in inventory(visible) if want in r["addresses"]]
    return min(hits, key=lambda r: r["kind"] == "fortigate", default=None)


def of_incident(incident) -> str:
    """The VIP the incident's policy listens on, or ``""``."""
    if not (incident.appliance_id and incident.policy):
        return ""
    ap = Appliance.query.get(incident.appliance_id)
    if ap is None:
        return ""
    if ap.kind == "fortiweb":
        data = read_layer.policy_full_cached(ap.id, incident.policy)[0] or {}
        return next((a for v in data.get("vips") or []
                     for a in _addresses(v.get("effective_ip"))), "")
    if ap.kind == "fortiadc":
        return next((a[0] for n, a, _m in _fortiadc(ap) if n == incident.policy and a), "")
    return ""
