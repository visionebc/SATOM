"""FortiGate firewall policies read as a set of rules: which one lets a packet
through, and which ones could go.

Both answers come from the same normalised policy (:func:`load` + :class:`Book`):
addresses are number ranges, services are (protocol, port range), interfaces are
names with their zones opened. What cannot be turned into numbers -- an FQDN, a
country, a tag, an Internet Service, a user group -- stays an OPAQUE item, and
every question about it answers ``None`` ("cannot be decided"), never a guess.

``path``    -- "Is it open from A to B?": the FortiGate's own policy lookup when the
               token may use it, and beside it SATOM's reading policy by policy, so a
               person sees WHY. If the two differ, the page says so.
``cleanup`` -- policies nobody uses, repeated, covered by an earlier one, open to
               everything, without log or comment, with an ended schedule, or
               switched off. Nothing is changed.

IPv4 only. Not looked at: local-in policies (traffic to the FortiGate itself), DoS
policies, routing beyond the lookup of the outgoing interface, security profiles
(a policy that accepts may still block content).
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from . import studio_flow as F

FULL = (0, 2 ** 32 - 1)
PORTS = (0, 65535)
PROTO = {"tcp": 6, "udp": 17, "sctp": 132, "icmp": 1}
_DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")

#: What is read: (key, cmdb path).
TABLES = (("policy", "firewall/policy"), ("address", "firewall/address"),
          ("addrgrp", "firewall/addrgrp"), ("service", "firewall.service/custom"),
          ("svcgrp", "firewall.service/group"), ("recurring", "firewall.schedule/recurring"),
          ("onetime", "firewall.schedule/onetime"), ("schedgrp", "firewall.schedule/group"),
          ("vip", "firewall/vip"), ("vipgrp", "firewall/vipgrp"), ("zone", "system/zone"))


def load(client) -> dict:
    """The tables of :data:`TABLES`, read from the FortiGate now. A table that
    cannot be read stops everything: half a rule book gives wrong answers."""
    out = {}
    for key, path in TABLES:
        rows, err = client.cmdb(path)
        if err:
            raise F.FlowError("the FortiGate did not give %s: %s" % (path, str(err)[:200]))
        out[key] = [r for r in rows or [] if isinstance(r, dict)]
    return out


def names(value) -> list[str]:
    return [str(v.get("name") or "") for v in value or [] if isinstance(v, dict)]


def ip_int(text) -> int:
    return int(ipaddress.IPv4Address(str(text).strip()))


def merge(ranges) -> tuple:
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return tuple((a, b) for a, b in out)


def minus(ranges, cut) -> tuple:
    out = list(ranges)
    for clo, chi in cut:
        nxt = []
        for lo, hi in out:
            if chi < lo or clo > hi:
                nxt.append((lo, hi))
                continue
            if lo < clo:
                nxt.append((lo, clo - 1))
            if hi > chi:
                nxt.append((chi + 1, hi))
        out = nxt
    return merge(out)


class Match:
    """A set of ranges plus opaque items. ``has(x)``: True, False or None."""

    def __init__(self, ranges=(), opaque=()):
        self.ranges, self.opaque = merge(ranges), frozenset(opaque)

    def has(self, x) -> bool | None:
        if any(lo <= x <= hi for lo, hi in self.ranges):
            return True
        return None if self.opaque else False

    def covers(self, other: "Match", full) -> bool:
        """Surely contains all of *other* (an opaque item only equals itself)."""
        if self.ranges == (full,):
            return True
        return other.opaque <= self.opaque and not minus(other.ranges, self.ranges)

    def everything(self, full) -> bool:
        return self.ranges == (full,)


class Book:
    """The objects by name, and a policy turned into matches."""

    def __init__(self, tables: dict):
        self.t = {k: {str(r.get("name") or ""): r for r in v}
                  for k, v in tables.items() if k != "policy"}
        self.policies = tables["policy"]        # in the order the FortiGate tries them
        self.zone_of = {i: z for z, r in self.t["zone"].items()
                        for i in [str(m.get("interface-name") or "")
                                  for m in r.get("interface") or []]}

    # -- addresses --
    def address(self, name: str, deep: int = 0) -> Match:
        if name in ("all", "any"):
            return Match([FULL])
        if name in self.t["addrgrp"] and deep < 10:
            g = self.t["addrgrp"][name]
            m = self.union(names(g.get("member")), self.address, deep)
            if g.get("exclude") == "enable":
                x = self.union(names(g.get("exclude-member")), self.address, deep)
                if x.opaque:
                    return Match((), {"address group %s (it excludes %s)" % (
                        name, ", ".join(sorted(x.opaque)))})
                m = Match(minus(m.ranges, x.ranges), m.opaque)
            return m
        if name in self.t["vip"] or name in self.t["vipgrp"]:
            return Match((), {"virtual IP %s" % name})
        a = self.t["address"].get(name)
        if a is None:
            return Match((), {"address %s (not found)" % name})
        kind = str(a.get("type") or "ipmask")
        try:
            if kind in ("ipmask", "interface-subnet") and a.get("subnet"):
                ip, mask = str(a["subnet"]).replace("/", " ").split()
                net = ipaddress.IPv4Network("%s/%s" % (ip, mask), strict=False)
                return Match([(int(net.network_address), int(net.broadcast_address))])
            if kind == "iprange":
                return Match([(ip_int(a["start-ip"]), ip_int(a["end-ip"]))])
        except (ValueError, KeyError):
            pass
        return Match((), {"address %s (%s)" % (name, {
            "fqdn": "the DNS name %s" % (a.get("fqdn") or "?"), "geography": "a country",
            "dynamic": "a tag"}.get(kind, kind))})

    def union(self, items, one, deep=0) -> Match:
        ranges, opaque = [], set()
        for n in items:
            m = one(n, deep + 1)
            ranges += m.ranges
            opaque |= m.opaque
        return Match(ranges, opaque)

    # -- services: {protocol number: Match of ports}; key 0 = every protocol --
    def service(self, name: str, deep: int = 0) -> dict:
        if name in self.t["svcgrp"] and deep < 10:
            return self.services(names(self.t["svcgrp"][name].get("member")), deep + 1)
        s = self.t["service"].get(name)
        if s is None:
            return {0: Match((), {"service %s (not found)" % name})}
        proto = str(s.get("protocol") or "")
        if proto == "ALL":
            return {0: Match([PORTS])}
        if proto == "IP":
            n = int(s.get("protocol-number") or 0)
            return {n: Match([PORTS])}
        if proto.startswith("ICMP"):
            if proto == "ICMP6":
                return {58: Match([PORTS])}
            t = s.get("icmptype")
            return {1: Match([PORTS] if t in ("", None) else [(int(t), int(t))])}
        if not proto.startswith("TCP"):
            return {0: Match((), {"service %s (%s)" % (name, proto or "no protocol")})}
        opaque = set()
        if str(s.get("iprange") or "0.0.0.0") != "0.0.0.0" or s.get("fqdn"):
            opaque.add("service %s (only for some addresses)" % name)
        out = {}
        for key, num in (("tcp-portrange", 6), ("udp-portrange", 17), ("sctp-portrange", 132)):
            ranges, odd = [], set(opaque)
            for part in str(s.get(key) or "").split():
                dst, _, src = part.partition(":")
                lo, _, hi = dst.partition("-")
                r = (int(lo), int(hi or lo))
                if src and src not in ("0-65535", "1-65535"):
                    odd.add("service %s (only from source ports %s)" % (name, src))
                    continue
                ranges.append(r)
            if ranges or (odd and s.get(key)):
                out[num] = Match(() if opaque else ranges, odd)
        return out

    def services(self, items, deep: int = 0) -> dict:
        parts = [self.service(n, deep) for n in items]
        return {p: Match([r for d in parts if p in d for r in d[p].ranges],
                         {o for d in parts if p in d for o in d[p].opaque})
                for p in {p for d in parts for p in d}}

    # -- schedule --
    def schedule(self, name: str, when: datetime, deep: int = 0) -> bool | None:
        """Is it running at *when* (the FortiGate's local time)?"""
        if name in ("always", ""):
            return True
        if name in self.t["schedgrp"] and deep < 5:
            got = [self.schedule(m, when, deep + 1) for m in names(
                self.t["schedgrp"][name].get("member"))]
            return True if True in got else None if None in got else False
        if name in self.t["onetime"]:
            lo, hi = self.onetime(name)
            return None if hi is None else (lo or when) <= when <= hi
        s = self.t["recurring"].get(name)
        if s is None:
            return None
        days = str(s.get("day") or "").split()
        start, end = str(s.get("start") or "00:00"), str(s.get("end") or "00:00")
        now = when.strftime("%H:%M")
        today, yesterday = _DAYS[when.weekday()], _DAYS[when.weekday() - 1]
        if start == end:
            return today in days
        if start < end:
            return today in days and start <= now < end
        return (today in days and now >= start) or (yesterday in days and now < end)

    def onetime(self, name) -> tuple:
        def read(v):
            try:
                return datetime.strptime(" ".join(str(v).split()), "%H:%M %Y/%m/%d")
            except ValueError:
                return None
        s = self.t["onetime"][name]
        return read(s.get("start")), read(s.get("end"))

    def ended(self, name) -> str:
        """The end of a schedule that will never run again, or ''."""
        if name in self.t["onetime"]:
            _lo, hi = self.onetime(name)
            return hi.strftime("%Y-%m-%d %H:%M") if hi and hi < datetime.now() else ""
        if name in self.t["schedgrp"]:
            ends = [self.ended(m) for m in names(self.t["schedgrp"][name].get("member"))]
            return max(ends) if ends and all(ends) else ""
        if name in self.t["recurring"] and str(
                self.t["recurring"][name].get("day") or "none") == "none":
            return "it has no day"
        return ""

    # -- a policy --
    def interfaces(self, p: dict, key: str) -> set:
        """Interface names, zones opened; {'any'} = every interface."""
        out = set()
        for n in names(p.get(key)):
            z = self.t["zone"].get(n)
            out |= {str(m.get("interface-name") or "") for m in z.get("interface") or []} \
                if z else {n}
        return out

    def rule(self, p: dict) -> dict:
        extra = set()

        def side(key, service):
            if p.get(service) == "enable":
                return Match((), {"an Internet Service"})
            m = self.union(names(p.get(key)), self.address)
            if p.get(key + "-negate") != "enable":
                return m
            return Match((), {"everything except %s" % ", ".join(names(p.get(key)))}) \
                if m.opaque else Match(minus([FULL], m.ranges))
        src, dst = side("srcaddr", "internet-service-src"), side("dstaddr", "internet-service")
        svc = self.services(names(p.get("service")))
        if p.get("service-negate") == "enable":
            svc = {0: Match((), {"every service except %s" % ", ".join(names(p.get("service")))})}
        elif p.get("internet-service") == "enable":
            svc = {0: Match((), {"the ports of an Internet Service"})}
        if p.get("ztna-status") == "enable":
            extra.add("ZTNA tags")
        if names(p.get("ztna-ems-tag")) or names(p.get("ztna-geo-tag")):
            extra.add("tags")
        if names(p.get("src-vendor-mac")):
            extra.add("a device vendor")
        who = names(p.get("users")) + names(p.get("groups")) + names(p.get("fsso-groups"))
        if who:
            extra.add("only for signed-in users (%s)" % ", ".join(who))
        if str(p.get("tos-mask") or "0x00") not in ("0x00", "0"):
            extra.add("a TOS value")
        v6 = (names(p.get("srcaddr6")), names(p.get("dstaddr6")))
        return {"id": p.get("policyid"), "name": p.get("name") or "",
                "on": p.get("status") != "disable",
                "accept": p.get("action") in ("accept", "ipsec"), "src": src, "dst": dst,
                "svc": svc, "in": self.interfaces(p, "srcintf"),
                "out": self.interfaces(p, "dstintf"), "schedule": str(p.get("schedule") or ""),
                "extra": extra, "v6": v6, "vips": {n for n in names(p.get("dstaddr"))
                                         if n in self.t["vip"] or n in self.t["vipgrp"]},
                "raw": p}

    def vip_names(self, name) -> set:
        g = self.t["vipgrp"].get(name)
        return set(names(g.get("member"))) if g else {name}


# --------------------------------------------------------------------------- #
#  is it open from A to B?                                                     #
# --------------------------------------------------------------------------- #
def find_vip(book: Book, dst: int, proto: int, port: int) -> tuple:
    """``(name, mapped address, mapped port)`` of the virtual IP this
    destination hits, or ('', '', 0)."""
    for name, v in book.t["vip"].items():
        if v.get("status") == "disable":
            continue
        lo, _, hi = str(v.get("extip") or "").partition("-")
        try:
            lo_i, hi_i = ip_int(lo), ip_int(hi or lo)
        except ValueError:
            continue
        if not lo_i <= dst <= hi_i:
            continue
        mapped = v.get("mappedip")
        inner = mapped[0].get("range") if isinstance(mapped, list) and mapped else mapped
        inner = str(inner or "").split("-")[0]
        out_port = port
        if v.get("portforward") == "enable":
            if PROTO.get(str(v.get("protocol") or "tcp")) != proto:
                continue
            a, _, b = str(v.get("extport") or "0").partition("-")
            if not int(a) <= port <= int(b or a):
                continue
            out_port = int(str(v.get("mappedport") or port).split("-")[0]) + port - int(a)
        try:
            inner = str(ipaddress.IPv4Address(ip_int(inner) + dst - lo_i))
        except ValueError:
            inner = ""
        return name, inner, out_port
    return "", "", 0


def walk(book: Book, *, src: str, dst: str, proto: int, port: int, src_if: str, dst_if: str,
         when: datetime, vip: str = "") -> dict:
    """SATOM's own reading, in the FortiGate's order. ``{"verdict": open |
    blocked | unknown, "policy", "why", "steps"}``."""
    s, d = ip_int(src), ip_int(dst)
    steps, maybe = [], []
    for p in book.policies:
        r = book.rule(p)
        label = "%s%s" % (r["id"], " (%s)" % r["name"] if r["name"] else "")
        action = "allows" if r["accept"] else "blocks"

        def step(result, why):
            steps.append({"Policy": label, "Does": action, "Matches": result, "Why": why})
        if not r["on"]:
            step("no", "it is switched off")
            continue
        svc = [m for n, m in r["svc"].items() if n in (0, proto)]
        svc_has = [m.has(port) for m in svc]
        if vip:
            hit = any(vip in book.vip_names(n) for n in r["vips"])
            dst_has = True if hit else False if r["dst"].has(d) is False or (
                r["dst"].opaque and not r["dst"].ranges) else None
            dst_why = "" if hit else "it does not name the virtual IP %s" % vip
        else:
            dst_has = r["dst"].has(d)
            if dst_has is None and not r["dst"].opaque - {
                    "virtual IP %s" % n for n in r["vips"]}:
                dst_has = False         # only virtual IPs, and this address is none of them
            dst_why = ", ".join(sorted(r["dst"].opaque))
        checks = [
            ("the incoming interface", True if r["in"] & {src_if, "any"} else
             None if not src_if else False, "the incoming interface is not known"),
            ("the outgoing interface", True if r["out"] & {dst_if, "any"} else
             None if not dst_if else False, "the outgoing interface is not known"),
            ("the source", r["src"].has(s), ", ".join(sorted(r["src"].opaque))),
            ("the destination", dst_has, dst_why),
            ("the service", True if True in svc_has else None if None in svc_has else False,
             ", ".join(sorted(o for m in svc for o in m.opaque))),
            ("the schedule", book.schedule(r["schedule"], when), r["schedule"]),
        ]
        no = [what for what, has, _w in checks if has is False]
        if no:
            step("no", "%s %s" % (" and ".join(no[:3]),
                                  "does not match" if len(no) == 1 else "do not match"))
            continue
        doubts = ["%s: %s" % (what, why) for what, has, why in checks if has is None]
        doubts += sorted(r["extra"])
        if doubts:
            step("cannot be decided", "it depends on " + "; ".join(doubts))
            maybe.append((label, r["accept"]))
            continue
        step("yes", "every field matches")
        return _verdict(maybe, label, r["accept"], steps)
    return _verdict(maybe, "", False, steps)


def _verdict(maybe, label, accept, steps) -> dict:
    """The first sure match decides -- unless a policy before it might match and
    would do something else."""
    sure = ("policy %s %s it" % (label, "allows" if accept else "blocks")) if label else \
        "no policy matches, so the FortiGate blocks it (implicit deny)"
    other = [m for m, a in maybe if a != accept]
    if other:
        return {"verdict": "unknown", "policy": label, "steps": steps, "why":
                "it cannot be decided: policy %s may match first and SATOM cannot check what it "
                "depends on. Without it, %s." % (", ".join(other[:3]), sure)}
    return {"verdict": "open" if accept else "blocked", "policy": label, "why": sure,
            "steps": steps}


def route_interface(client, dest: str) -> str:
    rows, err = client.monitor("router/lookup", destination=dest)
    # answers one object ({"success", "interface"}) or {"entries": [...]} by version
    if err or not isinstance(rows, dict):
        return ""
    entry = (rows.get("entries") or [rows])[0]
    return str(entry.get("interface") or "")


def device_lookup(client, *, src, dst, proto: str, port: int, src_if: str) -> dict:
    """The FortiGate's own answer. ``{"asked", "verdict", "policy", "why"}``."""
    q = {"srcintf": src_if, "sourceip": src, "protocol": proto, "dest": dst}
    if proto == "icmp":
        q.update(icmptype=port, icmpcode=0)
    else:
        q.update(destport=port, sourceport=12345)
    res, err = client.monitor("firewall/policy-lookup", **q)
    if err or not isinstance(res, dict):
        return {"asked": False, "verdict": "", "policy": "",
                "why": "the FortiGate did not answer the lookup (%s)" % str(err or "no data")[:200]}
    if not res.get("success"):
        code = str(res.get("error_code") or "no reason given")
        return {"asked": False, "no_route": code == "error_unknown_source_route", "verdict": "", "policy": "", "why": {
            "error_unknown_source_route": "the FortiGate has no route back to the source over "
                                          "this interface, so it would drop the packet or see "
                                          "it on another one",
        }.get(code, "the FortiGate refused the lookup: %s" % code)}
    pid = int(res.get("policy_id") or 0)
    if not res.get("match") or not pid:
        return {"asked": True, "verdict": "blocked", "policy": "",
                "why": "no policy matches (implicit deny)"}
    return {"asked": True, "verdict": "", "policy": str(pid), "why": "policy %d matches" % pid}


def path(client, *, src: str, dst: str, proto: str, port: int, src_if: str = "",
         when: datetime | None = None) -> dict:
    for what, ip in (("source", src), ("destination", dst)):
        try:
            ip_int(ip)
        except ValueError:
            raise F.FlowError("the %s %r is not an IPv4 address" % (what, ip)) from None
    if proto not in PROTO:
        raise F.FlowError("protocol %r: one of %s" % (proto, ", ".join(PROTO)))
    if not 0 <= port <= 65535:
        raise F.FlowError("port %s: 0 to 65535" % port)
    book = Book(load(client))
    notes = []
    vip, inner, inner_port = find_vip(book, ip_int(dst), PROTO[proto], port)
    if vip:
        notes.append("%s:%d is the virtual IP %s; the FortiGate sends it to %s:%d." % (
            dst, port, vip, inner or "?", inner_port))
    if not src_if:
        src_if = route_interface(client, src)
        notes.append("Incoming interface: %s, from the route back to the source." % src_if
                     if src_if else "The FortiGate has no route to the source, so the incoming "
                                    "interface is not known: choose it in the form.")
    dst_if = route_interface(client, inner or dst)
    notes.append("Outgoing interface: %s, from the route to the destination." % dst_if
                 if dst_if else "The FortiGate has no route to the destination.")
    if dst_if and dst_if == src_if:
        glob, _err = client.cmdb("system/global")
        redirect = (glob or {}).get("allow-traffic-redirect") if isinstance(glob, dict) else ""
        notes.append("The packet would leave by the interface it came in%s." % (
            "; allow-traffic-redirect is on, so the FortiGate may pass it without any policy"
            if redirect == "enable" else ""))
    own = walk(book, src=src, dst=inner or dst, proto=PROTO[proto],
               port=inner_port if vip else port, src_if=src_if, dst_if=dst_if,
               when=when or datetime.now(), vip=vip)
    dev = device_lookup(client, src=src, dst=dst, proto=proto, port=port, src_if=src_if) \
        if src_if else {"asked": False, "verdict": "", "policy": "",
                        "why": "the lookup needs the incoming interface"}
    if dev["policy"]:
        hit = next((p for p in book.policies if str(p.get("policyid")) == dev["policy"]), {})
        dev["verdict"] = "open" if hit.get("action") in ("accept", "ipsec") else "blocked"
        if hit.get("name"):
            dev["why"] = "policy %s (%s) matches" % (dev["policy"], hit["name"])
    first = dev if dev["asked"] else own
    if dev.get("no_route") and own["verdict"] == "open":
        first = {"verdict": "unknown", "why": "%s, but %s" % (own["why"], dev["why"])}
    verdict = {"open": "OPEN", "blocked": "BLOCKED"}.get(first["verdict"], "CANNOT BE DECIDED")
    by = "the FortiGate says" if dev["asked"] else "SATOM's reading of the policies"
    text = "%s from %s to %s, %s %d: %s, %s." % (verdict, src, dst, proto.upper(), port, by,
                                                 first["why"].rstrip("."))
    own_id = own["policy"].split(" ")[0]
    differ = dev["asked"] and own["verdict"] != "unknown" and (
        own["verdict"], own_id) != (dev["verdict"], dev["policy"])
    if differ:
        notes.append("SATOM's own reading gives another result (%s). Trust the FortiGate and "
                     "check the policies marked below." % own["why"])
    if not dev["asked"]:
        notes.append("The FortiGate's own lookup was not used: %s." % dev["why"])
        if any(p.get("schedule") not in ("always", None, "") for p in book.policies):
            notes.append("Schedules were compared with the clock of the SATOM server (%s), which "
                         "may be in another time zone than the FortiGate."
                         % (when or datetime.now()).strftime("%H:%M"))
    return {"verdict": verdict, "text": text, "device": dev, "own": own, "steps": own["steps"],
            "notes": notes, "differ": bool(differ), "src_if": src_if, "dst_if": dst_if,
            "vip": vip}


# --------------------------------------------------------------------------- #
#  which policies could go                                                     #
# --------------------------------------------------------------------------- #
def svc_covers(a: dict, b: dict) -> bool:
    if a.get(0) and a[0].everything(PORTS):
        return True
    return all(n in a and a[n].covers(m, PORTS) for n, m in b.items())


def covers(a: dict, b: dict) -> bool:
    """Does rule *a* surely catch everything rule *b* would?"""
    if a["extra"] or not a["on"]:
        return False
    if b["v6"] != ([], []) and b["v6"] != a["v6"]:
        return False                    # IPv6 is not evaluated: only the same names count
    if a["vips"] != b["vips"] and b["vips"]:
        return False                    # traffic to a virtual IP needs a policy that names it
    return (("any" in a["in"] or b["in"] <= a["in"])
            and ("any" in a["out"] or b["out"] <= a["out"])
            and a["src"].covers(b["src"], FULL) and a["dst"].covers(b["dst"], FULL)
            and svc_covers(a["svc"], b["svc"])
            and a["schedule"] in ("always", b["schedule"]))


def _when(epoch) -> str:
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%d")


def findings(book: Book, counters: dict, *, days: int, watched: int | None,
             now: datetime | None = None) -> list[dict]:
    """``[{policy, name, finding, why, key, sure}]`` in the order of the policies.
    *counters* ``{id: monitor row}``; *watched* = days SATOM has samples of."""
    now = now or datetime.now(timezone.utc)
    rules = [book.rule(p) for p in book.policies]
    out = []

    def add(r, code, finding, why, sure=True):
        out.append({"policy": r["id"], "name": r["name"], "finding": finding, "why": why,
                    "key": "Policy %s, %s" % (r["id"], code), "sure": sure})
    seen_for = ("SATOM has watched it for %d days" % watched) if watched is not None else \
        "SATOM has no own samples of it yet"
    for i, r in enumerate(rules):
        p, c = r["raw"], counters.get(str(r["id"])) or {}
        if not r["on"]:
            add(r, "switched off", "Switched off", "it does nothing while it is off")
            continue
        hits, last = int(c.get("hit_count") or 0), int(c.get("last_used") or 0)
        if not hits and not int(c.get("bytes") or 0):
            long_enough = watched is not None and watched >= days
            add(r, "unused", "Never used" if long_enough else "Not used so far",
                "the FortiGate has counted nothing since its counters were last cleared (it does "
                "not say when); %s%s" % (seen_for, "" if long_enough else
                                         ", less than the %d days asked for" % days),
                sure=long_enough)
        elif last and now.timestamp() - last > days * 86400:
            add(r, "not used lately", "Not used lately", "last used on %s, more than %d days ago"
                % (_when(last), days))
        end = book.ended(r["schedule"])
        if end:
            add(r, "schedule", "Schedule has ended", "schedule %s: %s" % (r["schedule"], end))
        # shortcut: one earlier policy at a time; a policy covered only by several
        # together is not found (needs a union over interfaces, addresses and services)
        for a in rules[:i]:
            if covers(a, r):
                same = a["accept"] == r["accept"]
                twin = same and covers(r, a)
                add(r, "covered", "Repeated" if twin else "Never reached",
                    "policy %s%s, earlier in the list, %s" % (
                        a["id"], " (%s)" % a["name"] if a["name"] else "",
                        "is the same rule" if twin else "already %s all of this traffic" % (
                            "allows" if a["accept"] else "blocks")))
                break
        if r["accept"] and not r["extra"]:
            wide = [w for w, yes in (
                ("any source", r["src"].everything(FULL)),
                ("any destination", r["dst"].everything(FULL)),
                ("any service", bool(r["svc"].get(0) and r["svc"][0].everything(PORTS)))) if yes]
            if len(wide) == 3:
                add(r, "open to everything", "Open to everything", "it allows any source, any destination and "
                                                     "any service")
        if p.get("logtraffic") == "disable" and r["accept"]:
            add(r, "log", "Without a log", "traffic of this policy is not logged")
        if not str(p.get("comments") or "").strip():
            add(r, "comment", "Without a comment", "nobody wrote what it is for")
    return out


def watched_days(appliance) -> tuple[int | None, str]:
    """How long SATOM has stored counters of this FortiGate: ``(days, error)``."""
    from . import vm_store
    from .fgt_traffic import _sel
    res = vm_store.query("min(tfirst_over_time(satom_fgt_policy_hits_total{%s}[400d]))"
                         % _sel(appliance))
    if res.get("status") != "success":
        return None, str(res.get("error") or "the metrics store refused the query")
    rows = (res.get("data") or {}).get("result") or []
    if not rows:
        return None, ""
    age = datetime.now(timezone.utc).timestamp() - float(rows[0]["value"][1])
    return int(timedelta(seconds=age).days), ""


def cleanup(appliance, client, days: int) -> dict:
    book = Book(load(client))
    rows, err = client.policy_counters()
    if err:
        raise F.FlowError("the FortiGate did not give the counters of its policies: %s"
                          % str(err)[:200])
    watched, werr = watched_days(appliance)
    found = findings(book, {str(r.get("policyid")): r for r in rows}, days=days, watched=watched)
    notes = [("SATOM has stored the counters of this FortiGate for %d days." % watched)
             if watched is not None else
             "SATOM has no stored counters of this FortiGate, so only its own totals are used%s."
             % (" (%s)" % werr if werr else "")]
    if watched is not None and watched < days:
        notes.append("That is less than the %d days asked for: a policy without traffic may "
                     "simply not have had its day yet." % days)
    return {"policies": len(book.policies), "findings": found, "notes": notes,
            "watched": watched}
