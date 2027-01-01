"""One name, several sites: a FortiADC answers DNS with the address of a healthy one (GSLB).

The engine behind the Studio steps of :mod:`studio_gslb`. It owns nothing in
SATOM's database: what it needs to know again (order, weight, what is taken
out, where a target came from) is written in the description of the object on
the FortiADC, so another SATOM, or a restored one, reads the same.

THE OBJECTS, for the name ``www.example.com`` with the sites Bern and Zurich
---------------------------------------------------------------------------
* data center ``Bern`` -- where a site is (shared by every name);
* health check ``www.example.com.Bern`` -- asks the site for the real name;
* GLB server ``www.example.com.Bern`` with one row, ``vs``: the address DNS
  answers, its check, and SATOM's mark in the description;
* virtual server pool -- one per site for "one after the other" (the host takes
  the first healthy pool, in the order of its rows), one for all of them by
  weight or geography;
* host ``www.example.com``. Creating it makes the device create a DNS zone by
  itself, whose name server is ``defaultprimary`` at 127.0.0.1: SATOM sets it;
* that zone in a DNS policy, and the DNS server of the device switched on.

By default the zone is exactly the name (host ``@``): the company's DNS then
delegates one name, nothing beside it.

MEASURED on FortiADC 8.0.4 (2026-12-29/30)
------------------------------------------
* a DNS POLICY decides about recursion, not the general setting: a device whose
  DNS is switched on with the factory policy answers any name for anybody (open
  resolver). SATOM switches recursion off in both before it switches DNS on, and
  never switches it on;
* pool members and name server rows are numbered by the device, whatever name is
  sent; the rows of a host need a name (-56) and keep the order of their creation;
* a pool, a server or a zone in use is refused (-23); deleting a host leaves its
  zone; a new check counts as good until it failed ``down_retry`` times.

shortcut: IPv4 addresses, the VDOM the account of SATOM sees, one DNS interface per
device. Extend when a FortiADC with several VDOMs or an IPv6 site is asked for.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re

DC = "global_load_balance_data_center"
CHECK = "system_health_check"
SERVER = "global_load_balance_servers"
MEMBER = SERVER + "_child_virtual_server_list"
POOL = "global_load_balance_virtual_server_pool"
POOL_ROW = POOL + "_child_member"
HOST = "global_load_balance_host"
HOST_ROW = HOST + "_child_virtual_server_pool_list"
ZONE = "global_dns_server_zone"
NS_ROW = ZONE + "_child_ns_record"
POLICY = "global_dns_server_policy"
GENERAL = "global_dns_server_general"

#: row table -> (its parent, where the parent's read shows the rows, the field that names a row)
ROWS = {MEMBER: (SERVER, "server_member", "mkey"),
        POOL_ROW: (POOL, "vs_pool_member", "server"),
        HOST_ROW: (HOST, "vs_pool_list", "virtual-server-pool"),
        NS_ROW: (ZONE, "ns_record_list", "host_name")}
WORDS = {DC: "Data center", CHECK: "Health check", SERVER: "Global server",
         MEMBER: "Address of the site", POOL: "Pool", POOL_ROW: "Site in the pool",
         HOST: "DNS name", HOST_ROW: "Pool of the name", ZONE: "DNS zone",
         NS_ROW: "Second name server", POLICY: "DNS policy", GENERAL: "DNS server of the device"}

FAILOVER, WEIGHT, GEO = "failover", "weight", "geo"
METHODS = (FAILOVER, WEIGHT, GEO)
CHECKS = ("https", "http", "tcp")
MADE = "Made by SATOM"
MAX_SITES = 8
#: The wait before the answer is measured: the device counts a new address as good until
#: its check failed three times.
SETTLE_S = 20
UP, DOWN, OUT, UNKNOWN = "up", "down", "out", "unknown"

_MARK = re.compile(r"^SATOM: (\S+); order (\d+); weight (\d+); (in|out); ?(.*)$")
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
_NAME = re.compile(r"^%s(?:\.%s)+$" % (_LABEL, _LABEL))
_SITE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,30}[A-Za-z0-9])?$")


class GslbError(RuntimeError):
    """What the person reads; ``undo``: what was put back, when something had been written."""

    def __init__(self, message: str, undo: list | None = None):
        super().__init__(message)
        self.undo = undo or []


# --------------------------------------------------------------------------- #
#  what the person asks for                                                    #
# --------------------------------------------------------------------------- #
def _ip(value, what: str) -> str:
    try:
        ip = ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        raise GslbError("%s: %r is not an IPv4 address." % (what, str(value or ""))) from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip == ipaddress.IPv4Address(
            "255.255.255.255"):
        raise GslbError("%s: %s is not the address of a site." % (what, ip))
    return str(ip)


def _int(value, what: str, low: int, high: int, default: int) -> int:
    try:
        n = int(str(default if value in (None, "") else value).strip())
    except ValueError:
        n = low - 1
    if not low <= n <= high:
        raise GslbError("%s: a number from %d to %d." % (what, low, high))
    return n


def clean(raw: dict) -> dict:
    """The request with every value checked, or :class:`GslbError` in plain words."""
    if not isinstance(raw, dict):
        raise GslbError("The request is not complete.")
    name = str(raw.get("name") or "").strip().rstrip(".").lower()
    if not _NAME.match(name) or len(name) > 60:
        raise GslbError("Type the full name, for example www.example.com (at most 60 characters).")
    domain = str(raw.get("domain") or "").strip().rstrip(".").lower() or name
    if domain != name and not (_NAME.match(domain) and name.endswith("." + domain)):
        raise GslbError("%s is not inside the domain %s." % (name, domain))
    method = str(raw.get("method") or FAILOVER)
    if method not in METHODS:
        raise GslbError("Choose how the sites are used.")
    path = str(raw.get("path") or "/").strip()
    if not re.fullmatch(r"/[!-~]{0,120}", path) or any(c in path for c in "\"'\\<>"):
        raise GslbError("The page to check starts with / and has no spaces.")
    spec = {"name": name, "domain": domain, "method": method, "path": path,
            "ttl": _int(raw.get("ttl"), "Time in the memory of the visitors", 5, 86400, 30),
            "status": _int(raw.get("status"), "Answer that is good", 100, 599, 200),
            "targets": [], "adcs": []}
    sites = set()
    for i, t in enumerate(raw.get("targets") or [], 1):
        site = str(t.get("site") or "").strip()
        if not _SITE.match(site):
            raise GslbError("Site %d: give it a short name with letters and numbers, "
                            "for example Bern." % i)
        if site.lower() in sites:
            raise GslbError("Two sites are called %s." % site)
        sites.add(site.lower())
        check = str(t.get("check") or "https")
        if check not in CHECKS:
            raise GslbError("%s: the check is https, http or tcp." % site)
        address = _ip(t.get("address"), "%s, address of the service" % site)
        country = str(t.get("country") or "").strip().upper()
        if method == GEO and not re.fullmatch(r"[A-Z]{2}", country):
            raise GslbError("%s: type the country of the site with two letters, for example CH."
                            % site)
        spec["targets"].append({
            "site": site, "source": re.sub(r"[;\s]+", " ", str(t.get("source") or "")).strip()[:120],
            "address": address, "check": check,
            "public": _ip(t.get("public") or address, "%s, address for DNS" % site),
            "port": _int(t.get("port"), "%s, port" % site, 1, 65535,
                         80 if check == "http" else 443),
            "weight": _int(t.get("weight"), "%s, weight" % site, 1, 255, 1),
            "country": country if method == GEO else "", "out": bool(t.get("out"))})
    if len(spec["targets"]) < 2:
        raise GslbError("Give at least two sites. With one site there is nothing to choose.")
    if len(spec["targets"]) > MAX_SITES:
        raise GslbError("At most %d sites." % MAX_SITES)
    public = [t["public"] for t in spec["targets"]]
    if len(set(public)) != len(public):
        raise GslbError("Two sites have the same address for DNS. The answer would be the same.")
    if all(t["out"] for t in spec["targets"]):
        raise GslbError("At least one site must stay in.")
    spec["fallback"] = _ip(raw.get("fallback") or next(
        t["public"] for t in spec["targets"] if not t["out"]), "Address when no site is healthy")
    for i, a in enumerate(raw.get("adcs") or [], 1):
        spec["adcs"].append({
            "id": int(a.get("id") or 0), "interface": str(a.get("interface") or "").strip(),
            "public": _ip(a.get("public"), "FortiADC %d, address for DNS" % i)})
    if not 1 <= len(spec["adcs"]) <= 2:
        raise GslbError("Choose one or two FortiADCs that answer DNS.")
    if len({a["id"] for a in spec["adcs"]}) != len(spec["adcs"]):
        raise GslbError("The same FortiADC is chosen twice.")
    if len({a["public"] for a in spec["adcs"]}) != len(spec["adcs"]):
        raise GslbError("The two FortiADCs have the same address for DNS.")
    return spec


# --------------------------------------------------------------------------- #
#  names                                                                       #
# --------------------------------------------------------------------------- #
def object_name(name: str, site: str) -> str:
    full = "%s.%s" % (name, site)
    if len(full) <= 63:
        return full
    return "%s-%s" % (full[:54], hashlib.sha256(full.encode()).hexdigest()[:8])


def zone_name(domain: str) -> str:
    return "fqdn_generate_%s." % domain


def mark(name: str, order: int, t: dict) -> str:
    return ("SATOM: %s; order %d; weight %d; %s; %s" % (
        name, order, t["weight"], "out" if t["out"] else "in", t["source"])).rstrip()


def read_mark(text) -> dict | None:
    m = _MARK.match(str(text or ""))
    return m and {"name": m[1], "order": int(m[2]), "weight": int(m[3]), "out": m[4] == "out",
                  "source": m[5]}


# --------------------------------------------------------------------------- #
#  what the device has                                                         #
# --------------------------------------------------------------------------- #
def read(client) -> dict:
    """``{table: {name: object}}`` of what this feature uses, from the device."""
    st: dict = {}
    for table in (DC, CHECK, SERVER, POOL, HOST, ZONE, POLICY, GENERAL, "system_interface"):
        rows, err = client.list_with_error(table)
        if err:
            raise GslbError("%s could not be read: %s" % (WORDS.get(table, table), err))
        st[table] = {str(r.get("mkey") or ""): r for r in rows if isinstance(r, dict)}
    st[GENERAL] = next(iter(st[GENERAL].values()), {})
    if not st[GENERAL]:
        raise GslbError("The device did not say how its DNS server is set.")
    return st


def marks(st: dict) -> dict:
    """``{name: {GLB server: (mark, its address row)}}`` of what SATOM made."""
    out: dict = {}
    for name, server in st[SERVER].items():
        for row in server.get("server_member") or []:
            m = read_mark(row.get("description"))
            if m:
                out.setdefault(m["name"], {})[name] = (m, row)
    return out


def spec_of(st: dict, name: str) -> dict | None:
    """The request that makes what the device has for *name*, None when SATOM did not make it."""
    mine, host = marks(st).get(name), st[HOST].get(name)
    if not mine or host is None:
        return None
    zone = st[ZONE].get("fqdn_generate_" + str(host.get("domain-name") or "")) or {}
    pools = [st[POOL].get(r.get("virtual-server-pool")) or {}
             for r in host.get("vs_pool_list") or []]
    member = next((r for p in pools for r in p.get("vs_pool_member") or []), {})
    method = FAILOVER if host.get("load-balance-method") == "global-availability" else \
        GEO if any(p.get("preferred") == "GEO" for p in pools) else WEIGHT
    spec = {"name": name, "domain": str(host.get("domain-name") or "").rstrip("."),
            "method": method, "ttl": member.get("ttl") or "30", "path": "/", "status": "200",
            "fallback": host.get("default-feedback-ip") or "", "targets": []}
    for server, (m, row) in sorted(mine.items(), key=lambda x: x[1][0]["order"]):
        chk = st[CHECK].get(str(row.get("health_check_list") or "").strip()) or {}
        site = st[SERVER][server].get("data-center") or ""
        country = str((st[DC].get(site) or {}).get("location") or "")
        if chk.get("type") in ("http", "https"):
            spec["path"], spec["status"] = chk.get("send_string"), chk.get("status_code")
        spec["targets"].append({
            "site": site, "source": m["source"], "address": chk.get("dest_addr") or row.get("ip"),
            "public": row.get("ip"), "port": chk.get("port"), "check": chk.get("type"),
            "weight": m["weight"], "out": m["out"], "country": "" if country == "ZZ" else country})
    spec["dns"] = [{"name": n, "address": ip} for n, ip in name_servers(zone)]
    return spec


def name_servers(zone: dict) -> list[tuple[str, str]]:
    """``[(host name, address)]`` the zone names itself, in the order of their names."""
    found = {str(zone.get("primary_server_name") or ""): zone.get("primary_server_ip")}
    found.update({r.get("host_name"): r.get("ip") for r in zone.get("ns_record_list") or []})
    return sorted((n, ip) for n, ip in found.items() if n and n != "defaultprimary")


def interfaces(st: dict) -> dict:
    """``{interface: its IPv4 address}`` of those that have one."""
    out = {}
    for name, row in st["system_interface"].items():
        ip = str(row.get("ip") or "").split("/")[0]
        if ip and ip != "0.0.0.0":
            out[name] = ip
    return out


# --------------------------------------------------------------------------- #
#  what it must have                                                           #
# --------------------------------------------------------------------------- #
def desired(spec: dict, index: int) -> list[dict]:
    """The objects of *spec* on its FortiADC number *index*, in the order of their creation:
    ``{table, name, data, rows: (row table, [data])}``."""
    name, method, out = spec["name"], spec["method"], []
    for t in spec["targets"]:
        location = {"location": t["country"]} if method == GEO else {}
        out.append({"table": DC, "name": t["site"], "data": location, "rows": None})
    for t in spec["targets"]:
        check = {"type": t["check"], "port": str(t["port"]), "interval": "5", "timeout": "3",
                 "up_retry": "2", "down_retry": "3", "dest_addr_type": "ipv4",
                 "dest_addr": t["address"]}
        if t["check"] != "tcp":
            check.update({"hostname": name, "send_string": spec["path"], "method_type": "http_get",
                          "match_type": "match_status", "status_code": str(spec["status"])})
        out.append({"table": CHECK, "name": object_name(name, t["site"]), "data": check,
                    "rows": None})
    for i, t in enumerate(spec["targets"], 1):
        obj = object_name(name, t["site"])
        out.append({
            "table": SERVER, "name": obj,
            "data": {"server-type": "Generic-Host", "data-center": t["site"]},
            "rows": (MEMBER, [{
                "mkey": "vs", "address-type": "ipv4", "ip": t["public"],
                "description": mark(name, i, t), "health_check_inherit": "disable",
                "health_check_ctrl": "enable", "health_check_relationship": "AND",
                "health_check_list": obj}])})
    live = [t for t in spec["targets"] if not t["out"]]
    pools = [(object_name(name, t["site"]), [t]) for t in live] if method == FAILOVER \
        else [(name, live)]
    for pool, targets in pools:
        out.append({
            "table": POOL, "name": pool,
            "data": {"load-balance-method": "wrr",
                     "preferred": "GEO" if method == GEO else "NONE"},
            "rows": (POOL_ROW, [{
                "server": object_name(name, t["site"]), "server-member-name": "vs",
                # one after the other: the order decides, a weight would only be noise
                "weight": str(1 if method == FAILOVER else t["weight"]), "ttl": str(spec["ttl"]),
                "backup": "disable"} for t in targets])})
    label = "@" if spec["domain"] == name else name[:-len(spec["domain"]) - 1]
    out.append({
        "table": HOST, "name": name,
        "data": {"host-name": label, "domain-name": spec["domain"] + ".",
                 "load-balance-method": "global-availability" if method == FAILOVER else "weight",
                 "respond-single-record": "enable", "default-feedback-ip": spec["fallback"]},
        "rows": (HOST_ROW, [{"mkey": pool, "virtual-server-pool": pool, "weight": "1"}
                            for pool, _t in pools])})
    others = [(i, a) for i, a in enumerate(spec["adcs"], 1) if i != index + 1]
    out.append({
        "table": ZONE, "name": zone_name(spec["domain"]),
        "data": {"primary_server_name": "gslb%d" % (index + 1),
                 "primary_server_ip": spec["adcs"][index]["public"],
                 # also how long the address of "no site is healthy" and "no answer" live
                 "ttl": str(spec["ttl"]), "negative_ttl": str(spec["ttl"])},
        "rows": (NS_ROW, [{"domain_name": "@", "host_name": "gslb%d" % i, "addr_type": "ipv4",
                           "ip": a["public"]} for i, a in others])})
    return out


def _norm(value) -> str:
    s = str("" if value is None else value).strip()
    return "" if s in ("0.0.0.0", "::") else s


def _diff(have: dict, want: dict) -> dict:
    """The fields of *want* the device has otherwise (``addr_type`` is read back as ``type``)."""
    return {k: v for k, v in want.items()
            if _norm(have.get("type" if k == "addr_type" else k)) != _norm(v)}


# --------------------------------------------------------------------------- #
#  the plan                                                                    #
# --------------------------------------------------------------------------- #
class _Plan:
    def __init__(self):
        self.changes, self.same = [], []
        self.blockers, self.warnings, self.notes = [], [], []

    def add(self, op, table, name, data=None, before=None, text="", pkey=None, rows=None):
        self.changes.append({"op": op, "table": table, "name": name, "pkey": pkey,
                             "data": data or {}, "before": before or {}, "text": text,
                             "rows": rows or []})


def _words(before: dict, data: dict) -> str:
    old, new = read_mark(before.get("description")), read_mark(data.get("description"))
    marks_ = [(k, old[k], new[k]) for k in ("order", "weight", "source") if old and new
              and old[k] != new[k]]
    if old and new and old["out"] != new["out"]:
        marks_.append(("taken out", "no" if new["out"] else "yes", "yes" if new["out"] else "no"))
    return "; ".join("%s: %s -> %s" % (k, _norm(a) or "-", _norm(b) or "-") for k, a, b in
                     [(k, before.get(k), v) for k, v in data.items() if k != "description"] + marks_)


def _keep(row: dict, table: str) -> dict:
    """The fields of one row SATOM writes, as the device has them: what creates it again."""
    fields = {MEMBER: ("mkey", "address-type", "ip", "description", "health_check_inherit",
                       "health_check_ctrl", "health_check_relationship", "health_check_list"),
              POOL_ROW: ("server", "server-member-name", "weight", "ttl", "backup"),
              HOST_ROW: ("mkey", "virtual-server-pool", "weight"),
              NS_ROW: ("domain_name", "host_name", "ip")}[table]
    out = {k: str(row.get(k) or "").strip() for k in fields}
    if table == NS_ROW:
        out["addr_type"] = row.get("type") or "ipv4"
    return out


#: What creates one object again after its deletion was undone.
_FIELDS = {DC: ("location", "description"),
           CHECK: ("type", "port", "interval", "timeout", "up_retry", "down_retry",
                   "dest_addr_type", "dest_addr", "hostname", "send_string", "method_type",
                   "match_type", "status_code"),
           SERVER: ("server-type", "data-center"), POOL: ("load-balance-method", "preferred"),
           HOST: ("host-name", "domain-name", "load-balance-method", "respond-single-record",
                  "default-feedback-ip"),
           ZONE: ("primary_server_name", "primary_server_ip", "ttl", "negative_ttl")}


def _row_changes(p: _Plan, table: str, parent: str, have: list, want: list) -> None:
    """Rows in the wanted order with the fewest writes: what is wanted next stays, the rest is
    added at the end. A new row is added before an old one goes, so the name never stands
    without a site while it is changed."""
    _t, _field, key = ROWS[table]
    left, gone = list(want), []
    for row in have:
        nxt = next((w for w in left if w[key] == row.get(key)), None)
        in_order = table != HOST_ROW or (left and left[0][key] == row.get(key))
        if nxt is not None and in_order:
            left.remove(nxt)
            diff = _diff(row, nxt)
            if diff:
                p.add("update", table, str(row.get("mkey")), diff, row, _words(row, diff), parent)
        else:
            gone.append(row)
    wanted = {w[key] for w in left}

    def drop(row):
        p.add("delete", table, str(row.get("mkey")), None, _keep(row, table),
              str(row.get(key)), parent)
    for w in left:
        for row in [g for g in gone if g.get(key) == w[key]]:      # moves to the end
            drop(row)
        p.add("create", table, w[key], w, None, str(w[key]), parent)
    for row in gone:
        if row.get(key) not in wanted:
            drop(row)


def _delete(p: _Plan, st: dict, table: str, name: str, why: str = "") -> None:
    obj = st[table][name]
    child = next((t for t, (parent, _f, _k) in ROWS.items() if parent == table), None)
    rows = [(child, _keep(r, child)) for r in obj.get(ROWS[child][1]) or []] if child else []
    p.add("delete", table, name, None,
          {k: str(obj.get(k) or "").strip() for k in _FIELDS[table]}, why, rows=rows)


def _dns_general(p: _Plan, st: dict, interface: str) -> None:
    g = st[GENERAL]
    answering = [n for n, r in st[POLICY].items() if r.get("recurision_status") == "enable"]
    if g.get("gds_status") != "enable":
        # recursion first, the switch last: the device is never an open resolver
        for name in answering:
            p.add("update", POLICY, name, {"recurision_status": "disable"}, st[POLICY][name],
                  "answers only its own names, not every name of the Internet")
        data = _diff(g, {"recurision_status": "disable", "listen-on_all_interface": "disable",
                         "interface_list": interface, "gds_status": "enable"})
        p.add("update", GENERAL, "", data, g,
              "switched on, only on %s, without answers for other names" % interface)
        p.warnings.append(
            "The DNS server of this FortiADC is off. SATOM switches it on. This changes the whole "
            "device: it then listens on port 53 of %s." % interface)
        return
    if g.get("listen-on_all_interface") == "enable":
        p.notes.append("The DNS server is on and listens on every interface. SATOM leaves this "
                       "as it is.")
    elif interface not in str(g.get("interface_list") or "").split():
        p.add("update", GENERAL, "", {
            "interface_list": " ".join(str(g.get("interface_list") or "").split() + [interface])},
            g, "listens also on %s" % interface)
        p.warnings.append("The DNS server of this FortiADC starts to listen on %s too."
                          % interface)
    if answering:
        p.warnings.append(
            "This FortiADC answers DNS questions for every name of the Internet (recursion is on "
            "in %s). From the Internet anybody could misuse it. SATOM does not change this: "
            "switch it off if nobody needs it." % ", ".join(sorted(answering)))


def plan_save(st: dict, spec: dict, index: int) -> _Plan:
    """What makes *st* serve *spec*. An empty plan: it does already."""
    p, name = _Plan(), spec["name"]
    mine = marks(st).get(name, {})
    ours = bool(mine)
    host = st[HOST].get(name)
    if host is not None and not ours:
        p.blockers.append("This FortiADC already has the name %s, made by hand. SATOM does not "
                          "change it." % name)
    for other, h in st[HOST].items():
        label, dom = str(h.get("host-name") or ""), str(h.get("domain-name") or "").rstrip(".")
        if other != name and (dom if label == "@" else "%s.%s" % (label, dom)).lower() == name:
            p.blockers.append("The name %s is already served by the entry %s." % (name, other))
    if host is not None and ours and str(host.get("domain-name") or "").rstrip(".") != \
            spec["domain"]:
        p.blockers.append("The domain of a name cannot be changed. Delete the name and create it "
                          "again.")
    zone = zone_name(spec["domain"])
    for other, z in st[ZONE].items():
        if other != zone and str(z.get("domain_name") or "").rstrip(".").lower() == spec["domain"]:
            p.blockers.append("This FortiADC already has a DNS zone for %s: %s."
                              % (spec["domain"], other))
    adc, ifaces = spec["adcs"][index], interfaces(st)
    if adc["interface"] not in ifaces:
        p.blockers.append("Choose the interface that answers DNS (%s)."
                          % ", ".join(sorted(ifaces)) if ifaces else
                          "This FortiADC has no interface with an IPv4 address.")
    policy = next((n for n, r in st[POLICY].items() if r.get("source_address") == "any"
                   and r.get("destination_address") == "any"), None)
    if policy is None:
        p.blockers.append("This FortiADC has no DNS policy that answers everybody (source and "
                          "destination any). Create one first.")
    if p.blockers:
        return p

    want = desired(spec, index)
    others_in_zone = [n for n, h in st[HOST].items() if n != name and str(
        h.get("domain-name") or "").rstrip(".") == spec["domain"]]
    for w in want:
        table, obj, have = w["table"], w["name"], st[w["table"]].get(w["name"])
        data = w["data"]
        if table == DC:
            made = have is not None and have.get("description") == MADE
            if have is None:
                p.add("create", DC, obj, dict({"location": "ZZ", "description": MADE}, **data),
                      None, "where the site is")
            elif _diff(have, data):
                if made or have.get("location") == "ZZ":
                    diff = _diff(have, data)
                    p.add("update", DC, obj, diff, have, _words(have, diff))
                else:
                    p.blockers.append("The data center %s is already in the country %s. Use "
                                      "another site name." % (obj, have.get("location")))
            else:
                p.same.append((DC, obj))
            continue
        if table == ZONE:
            if have is not None and others_in_zone and have.get("primary_server_name") not in (
                    "defaultprimary", data["primary_server_name"]):
                p.notes.append("The zone %s also serves %s. SATOM leaves its name servers as they "
                               "are." % (spec["domain"], ", ".join(sorted(others_in_zone))))
                continue
            if have is None:       # the device makes it together with the name
                p.add("update", ZONE, obj, data, None, "this FortiADC is its name server")
            elif _diff(have, data):
                diff = _diff(have, data)
                p.add("update", ZONE, obj, diff, have, _words(have, diff))
            else:
                p.same.append((ZONE, obj))
        elif have is None:
            p.add("create", table, obj, data, None, _explain(table, spec, obj))
        elif not ours and (table == POOL or have.get("server_member") or _diff(have, data)):
            p.blockers.append("%s %s is already on this FortiADC and SATOM did not make it."
                              % (WORDS[table], obj))
            continue
        elif _diff(have, data):
            diff = _diff(have, data)
            p.add("update", table, obj, diff, have, _words(have, diff))
        else:
            p.same.append((table, obj))
        if w["rows"]:
            row_table, rows = w["rows"]
            _row_changes(p, row_table, obj, (have or {}).get(ROWS[row_table][1]) or [], rows)
    in_policy = str(st[POLICY][policy].get("zone_list") or "").split()
    if not any(zone in str(r.get("zone_list") or "").split() for r in st[POLICY].values()):
        p.add("update", POLICY, policy, {"zone_list": " ".join(in_policy + [zone])},
              st[POLICY][policy], "answers for %s" % spec["domain"])
    _dns_general(p, st, adc["interface"])
    _drop_stale(p, st, name, {(w["table"], w["name"]) for w in want})
    return p


def _explain(table: str, spec: dict, obj: str) -> str:
    t = next((t for t in spec["targets"] if object_name(spec["name"], t["site"]) == obj), None)
    if table == CHECK and t:
        return "%s://%s:%d%s must answer %d" % (
            t["check"], t["address"], t["port"], spec["path"], spec["status"]) \
            if t["check"] != "tcp" else "port %d of %s must be open" % (t["port"], t["address"])
    if table == SERVER and t:
        return "%s, DNS answers %s" % (t["source"] or "address", t["public"])
    if table == HOST:
        return "answers %s when no site is healthy" % spec["fallback"]
    return {FAILOVER: "one site", WEIGHT: "all sites, by weight",
            GEO: "all sites, by country"}[spec["method"]] if table == POOL else ""


def _drop_stale(p: _Plan, st: dict, name: str, keep: set) -> None:
    """Delete what SATOM made for *name* and *keep* does not name, users before the used."""
    servers = marks(st).get(name, {})
    if not servers:
        return
    used = {(st[SERVER][s].get("data-center"), str(row.get("health_check_list") or "").strip())
            for s, (_m, row) in servers.items()}
    mine = set(servers) | {name}
    for pool in [n for n, r in st[POOL].items() if n in mine and all(
            m.get("server") in servers for m in r.get("vs_pool_member") or [])]:
        if (POOL, pool) not in keep:
            _delete(p, st, POOL, pool)
    going = [s for s in servers if (SERVER, s) not in keep]
    for server in going:
        _delete(p, st, SERVER, server)
    for _dc, check in sorted(used):
        if check in servers and check in st[CHECK] and (CHECK, check) not in keep:
            _delete(p, st, CHECK, check)
    for dc in sorted({st[SERVER][s].get("data-center") for s in going}):
        users = [s for s, r in st[SERVER].items() if r.get("data-center") == dc
                 and s not in going]
        if (DC, dc) in keep or st[DC].get(dc, {}).get("description") != MADE:
            continue
        if users:
            p.notes.append("The data center %s stays. It is still used by %s." % (dc, ", ".join(users[:5])))
        else:
            _delete(p, st, DC, dc)


def plan_delete(st: dict, name: str, dns_off: bool = False) -> _Plan:
    """What takes *name* off the device, with only what it alone uses."""
    p = _Plan()
    mine, host = marks(st).get(name), st[HOST].get(name)
    if not mine:
        if host is not None:
            p.blockers.append("%s was made by hand on this FortiADC. SATOM does not delete it."
                              % name)
        else:
            p.notes.append("%s is not on this FortiADC." % name)
        return p
    zone = "fqdn_generate_" + str((host or {}).get("domain-name") or name + ".")
    others = [n for n, h in st[HOST].items() if n != name
              and "fqdn_generate_" + str(h.get("domain-name") or "") == zone]
    if not others:
        for pol, r in st[POLICY].items():
            zones = str(r.get("zone_list") or "").split()
            if zone in zones:
                p.add("update", POLICY, pol, {"zone_list": " ".join(z for z in zones if z != zone)},
                      r, "stops answering for this name")
    else:
        p.notes.append("The DNS zone stays. It is still used by %s." % ", ".join(sorted(others)[:5]))
    if host is not None:
        _delete(p, st, HOST, name)
    if not others and zone in st[ZONE]:
        _delete(p, st, ZONE, zone)
    _drop_stale(p, st, name, set())
    rest = [n for n in st[HOST] if n != name] + [z for z in st[ZONE] if z != zone]
    if st[GENERAL].get("gds_status") == "enable":
        if dns_off and rest:
            p.blockers.append("The DNS server cannot be switched off: this FortiADC still answers "
                              "for %s." % ", ".join(sorted(rest)[:5]))
        elif dns_off:
            p.add("update", GENERAL, "", {"gds_status": "disable"}, st[GENERAL], "switched off")
            p.warnings.append("The DNS server of the whole FortiADC is switched off.")
        elif not rest:
            p.notes.append("The DNS server of this FortiADC stays on. It has no other name.")
    p.warnings.insert(0, "Visitors of %s get no address any more from this FortiADC. Change the "
                         "company's DNS first." % name)
    return p


def rows_of(plan: _Plan, device: str) -> list[dict]:
    """The plan as the lines a person reads; the rows of an object that is new go without saying."""
    words = {"create": "create", "update": "change", "delete": "delete"}
    new = {c["name"] for c in plan.changes if c["op"] == "create" and not c["pkey"]}
    out = [{"Device": device, "Action": words[c["op"]], "Kind": WORDS[c["table"]],
            "Object": ("%s: %s" % (c["pkey"], c["text"]) if c["op"] != "update" else c["pkey"])
            if c["pkey"] else c["name"] or "-",
            "Detail": "" if c["pkey"] and c["op"] != "update" else c["text"]}
           for c in plan.changes if not (c["op"] == "create" and c["pkey"] in new)]
    return out + [{"Device": device, "Action": "is there", "Kind": WORDS[t], "Object": n,
                   "Detail": ""} for t, n in plan.same]


def fingerprint(plans: list) -> str:
    """Of what would be written and what the person was warned about."""
    said = [[aid, [[c["op"], c["table"], c["name"], c["pkey"], c["data"]] for c in p.changes],
             p.warnings, p.blockers] for aid, p in plans]
    return hashlib.sha256(json.dumps(said, sort_keys=True).encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- #
#  the write                                                                   #
# --------------------------------------------------------------------------- #
def _row_id(client, table: str, parent: str, value: str) -> str:
    """The number the device gave a row: the last one that names *value*."""
    top, field, key = ROWS[table]
    rows = [r for r in client.get_object(top, parent).get(field) or [] if r.get(key) == value]
    if not rows:
        raise GslbError("%s: the device accepted a row and does not have it." % parent)
    return str(rows[-1].get("mkey"))


def _do(client, c: dict) -> None:
    kw = {"pkey": c["pkey"]} if c["pkey"] else {}
    if c["op"] == "create":
        client.create(c["table"], c["data"] if kw else dict(c["data"], mkey=c["name"]), **kw)
    elif c["op"] == "update":
        client.update(c["table"], c["name"], c["data"], **kw)
    else:
        client.delete(c["table"], c["name"], **kw)


def _rows_back(client, name: str, before: list) -> None:
    """The pools of a name as they were, in their order: the order is the priority."""
    p = _Plan()
    _row_changes(p, HOST_ROW, name, client.get_object(HOST, name).get("vs_pool_list") or [],
                 [_keep(r, HOST_ROW) for r in before])
    for c in p.changes:
        _do(client, c)


def _undo_general(client, before: dict, data: dict) -> None:
    old = {k: _norm(before.get(k)) for k in data}
    if old.get("interface_list") == "":
        # the device refuses an empty list while it listens on chosen interfaces
        del old["interface_list"]
        client.update(GENERAL, "", {"listen-on_all_interface": "disable",
                                    "interface_list": "none"})
    client.update(GENERAL, "", old)


def _write(client, c: dict, undo, memo: dict) -> None:
    """One change, then its opposite on the undo list."""
    op, table, name, pkey, before = c["op"], c["table"], c["name"], c["pkey"], c["before"]
    label = "%s %s" % (WORDS[table], pkey or name)
    kw = {"pkey": pkey} if pkey else {}
    if table == HOST_ROW and pkey in memo["hosts"]:
        rows, memo["hosts"][pkey] = memo["hosts"][pkey], None
        if rows is not None:            # one undo for all its rows: their order counts
            undo.add(lambda: _rows_back(client, pkey, rows), label="Sites of %s: as before" % pkey)
        return _do(client, c)
    _do(client, c)
    if op == "create":
        if pkey:
            row = _row_id(client, table, pkey, name)
            undo.add(lambda: client.delete(table, row, pkey=pkey), label=label + ": removed")
        else:
            zone = "fqdn_generate_" + str(c["data"].get("domain-name"))
            if table == HOST and zone not in memo["zones"]:
                undo.add(lambda: client.delete(ZONE, zone), label="DNS zone %s: removed" % zone)
            undo.add(lambda: client.delete(table, name), label=label + ": removed")
    elif op == "update":
        if table == GENERAL:
            undo.add(lambda: _undo_general(client, before, c["data"]), label=label + ": as before")
        elif before:
            old = {k: "" if before.get(k) is None else str(before[k]).strip() for k in c["data"]}
            undo.add(lambda: client.update(table, name, old, **kw), label=label + ": as before")
    else:
        if table == ZONE:
            memo["deleted"][name] = c       # it returns with the name that makes it
            return

        def again():
            if pkey:
                client.create(table, before, pkey=pkey)
                return
            client.create(table, dict(before, mkey=name))
            for child, row in c["rows"]:
                client.create(child, row, pkey=name)
            zone = memo["deleted"].get("fqdn_generate_" + str(before.get("domain-name")))
            if table == HOST and zone:
                client.update(ZONE, zone["name"], zone["before"])
                for child, row in zone["rows"]:
                    client.create(child, row, pkey=zone["name"])
        undo.add(again, label=label + ": created again")


def write(client, plan: _Plan, undo, st: dict, tell=lambda text: None) -> None:
    """Every change of *plan*, which was made from *st*. Raises at the first refusal; the caller
    runs *undo*."""
    memo = {"zones": set(st[ZONE]), "deleted": {},
            "hosts": {n: h.get("vs_pool_list") or [] for n, h in st[HOST].items()}}
    for i, c in enumerate(plan.changes, 1):
        tell("%d of %d: %s %s" % (i, len(plan.changes), WORDS[c["table"]].lower(),
                                  c["pkey"] or c["name"]))
        try:
            _write(client, c, undo, memo)
        except GslbError:
            raise
        except Exception as exc:  # noqa: BLE001 -- the device's answer, for the person
            raise GslbError("%s %s: %s" % (WORDS[c["table"]], c["pkey"] or c["name"],
                                           str(exc)[:300])) from exc


def copied_rows(plan: _Plan) -> list[tuple[str, str]]:
    """What the kept copy holds: the objects that are there and will change or go, the used
    before their users."""
    order = (DC, CHECK, SERVER, POOL, HOST, ZONE, POLICY)
    found = {(ROWS[c["table"]][0], c["pkey"]) if c["pkey"] else (c["table"], c["name"])
             for c in plan.changes if c["op"] != "create"}
    made = {(c["table"], c["name"]) for c in plan.changes if c["op"] == "create"}
    made |= {(ZONE, c["name"]) for c in plan.changes if c["table"] == ZONE and not c["before"]}
    return sorted((x for x in found - made if x[0] in order), key=lambda x: (order.index(x[0]), x))


# --------------------------------------------------------------------------- #
#  the answer                                                                  #
# --------------------------------------------------------------------------- #
def tree(client, name: str) -> dict:
    """``{GLB server: up | down | unknown}`` as the device sees the sites of *name*."""
    got = client._runtime("/api/global_load_balance_host/status_glb_tree", vdom="root")
    out: dict = {}

    def walk(nodes, server=""):
        for n in nodes if isinstance(nodes, list) else []:
            if "memberstatus" in n:
                out[server] = {1: UP, 3: DOWN}.get(int(n.get("memberstatus") or 0), UNKNOWN)
            walk(n.get("children"), str(n.get("mkey") or n.get("name") or ""))
    walk([h for h in got or [] if h.get("mkey") == name])
    return out


def delegation(spec: dict, servers: list | None = None) -> list[dict]:
    """The records of the company's DNS that give the name to the FortiADCs. *servers*: the
    ``dns`` part of a spec read from a device."""
    if servers is None:
        servers = [{"name": "gslb%d" % i, "address": a["public"]}
                   for i, a in enumerate(spec["adcs"], 1)]
    d = spec["domain"]
    return [{"name": "%s.%s" % (s["name"], d), "type": "A", "value": s["address"]}
            for s in servers] + [{"name": d, "type": "NS", "value": "%s.%s" % (s["name"], d)}
                                 for s in servers]

