"""Which route an appliance uses to reach one address -- read from the box.

A routing table says where traffic WOULD leave, not where it did. The other
witness is the border's own log (Path Diagnostics, rung "Path"); this module
answers only the first question, per product, from the device itself:

* FortiGate: REST ``monitor/router/lookup?destination=`` -- the device picks
  the route (measured on fgt02, FortiOS 8.0.2, 2026-12-04). Policy routes take
  precedence over that lookup, so they are read too and named, never
  evaluated here (a second evaluator could only disagree with the box).
* FortiADC: SSH ``get router info routing-table all`` and the longest prefix
  match over the selected (``>``) routes (measured on fortiadc12, 2026-12-04).
  FortiADC has no lookup-by-destination.
* FortiWeb: NOT measured -- the lab units have SSH closed, so there is no real
  output to parse. Reported as "could not look", never guessed.

A LIVE read, unlike Scout's cache tools: an effective route has no cache. A
refused or unreachable device comes back as ``error`` (data, not a crash).
"""
from __future__ import annotations

import ipaddress
import re

PASS, WARN, FAIL, UNKNOWN = "pass", "warn", "fail", "unknown"

ADC_ROUTE_CMD = "get router info routing-table all"
FGT_LOOKUP = "/api/v2/monitor/router/lookup"
FGT_POLICY = "/api/v2/monitor/router/policy"

_ADC_TYPES = {"K": "kernel", "C": "connected", "S": "static", "O": "ospf",
              "B": "bgp", "P": "pppoe", "i": "isp", "D": "dhcp"}
# "S>* 0.0.0.0/0 [10/0] via 192.0.2.2, port1" / "C>* 192.0.2.0/24 is directly connected, port1"
_ADC_LINE = re.compile(
    r"^(?P<code>[KCSOBPiD])(?P<sel>>?)\*?\s+(?P<prefix>[0-9a-fA-F:.]+/\d+)\s+"
    r"(?:\[\d+/\d+\]\s+)?(?:via\s+(?P<gw>[0-9a-fA-F:.]+),\s*(?P<gwif>\S+)"
    r"|is directly connected,\s*(?P<cif>\S+))")


def parse_adc_routes(text: str) -> list[dict]:
    """FortiADC routing table -> ``[{prefix, type, gateway, interface, selected}]``.
    Lines that are not a route (the legend, ECMP continuations) are skipped."""
    out = []
    for line in (text or "").splitlines():
        m = _ADC_LINE.match(line.strip())
        if not m:
            continue
        try:
            net = ipaddress.ip_network(m["prefix"], strict=False)
        except ValueError:
            continue
        out.append({"prefix": str(net), "type": _ADC_TYPES.get(m["code"], m["code"]),
                    "gateway": m["gw"] or "", "interface": m["gwif"] or m["cif"] or "",
                    "selected": bool(m["sel"])})
    return out


def best_route(routes: list[dict], dst: str) -> dict | None:
    """Longest prefix that holds *dst*, among the selected routes (all of them
    when the table marks none)."""
    ip = ipaddress.ip_address(dst)
    pool = [r for r in routes if r.get("selected")] or list(routes)
    hits = []
    for r in pool:
        net = ipaddress.ip_network(r["prefix"], strict=False)
        if net.version == ip.version and ip in net:
            hits.append((net.prefixlen, r))
    return max(hits, key=lambda h: h[0])[1] if hits else None


def judge(route: dict | None, dst: str) -> tuple[str, str]:
    """The expectation, with no configuration to maintain: an address the box
    has a connected or specific route for leaves there; a PRIVATE address that
    only the default route catches is the classic "it leaves by the wrong
    door" (a missing static route or a wrong mask)."""
    if not route:
        return FAIL, "no route to %s -- the appliance cannot send this traffic anywhere" % dst
    iface, gw = route.get("interface") or "?", route.get("gateway") or ""
    if route.get("type") in ("connected", "connect"):
        return PASS, "%s is directly connected on %s (%s)" % (dst, iface, route.get("prefix"))
    if (route.get("prefix", "").endswith("/0")
            and ipaddress.ip_address(dst).is_private):
        return WARN, ("%s is a private address but only the default route catches it: "
                      "it leaves by %s via %s. A backend on a local segment should "
                      "match a connected or static route -- check it is meant to go "
                      "that way" % (dst, iface, gw or "?"))
    return PASS, "%s leaves by %s via %s (%s, %s)" % (
        dst, iface, gw or "?", route.get("prefix"), route.get("type"))


def _fgt(appliance, dst):
    from ..clients.fortigate import FortiGateClient
    c = FortiGateClient(appliance, timeout=8.0)
    payload, err = c.api_call("GET", FGT_LOOKUP, destination=dst)
    if err:
        return None, err, ""
    res = (payload or {}).get("results") if isinstance(payload, dict) else None
    entries = (res or {}).get("entries") if isinstance(res, dict) else None
    e = (entries or [None])[0]
    route = None
    if e:
        route = {"prefix": e.get("ip_mask") or "", "type": e.get("type") or "",
                 "gateway": "" if e.get("gateway") in (None, "0.0.0.0") else e.get("gateway"),
                 "interface": e.get("interface") or "", "distance": e.get("distance")}
    note = ""
    pol, perr = c.api_call("GET", FGT_POLICY)
    rows = (pol or {}).get("results") if isinstance(pol, dict) else None
    if perr:
        note = "policy routes could not be read (%s): one could override this lookup" % perr
    elif rows:
        note = ("%d policy route(s) exist on this FortiGate. They take precedence over "
                "the routing table and are NOT evaluated here; SD-WAN rules neither."
                % len(rows))
    return route, "", note


def _adc(appliance, dst):
    from . import ssh_ops
    text = ssh_ops.run_command(appliance, ADC_ROUTE_CMD, timeout=20.0)
    routes = parse_adc_routes(text)
    if not routes:
        return None, "the routing table came back empty or unreadable", ""
    return best_route(routes, dst), "", ""


def lookup(appliance, dst: str, *, use_ssh: bool = True) -> dict:
    """``{verdict, headline, route, source, note, error}`` for one destination.
    Raises ``ValueError`` only for a destination that is not an IP address."""
    dst = str(ipaddress.ip_address(str(dst or "").strip()))
    kind = str(getattr(appliance, "kind", "") or "")
    out = {"appliance": getattr(appliance, "name", ""), "kind": kind,
           "destination": dst, "route": None, "source": "", "note": "", "error": ""}
    if kind == "fortigate":
        out["source"] = "REST " + FGT_LOOKUP
        reader = _fgt
    elif kind == "fortiadc":
        out["source"] = "SSH " + ADC_ROUTE_CMD
        if not use_ssh:
            out.update(verdict=UNKNOWN, headline="the FortiADC routing table is read "
                       "over SSH, and SSH was not supplied")
            return out
        reader = _adc
    else:
        out.update(verdict=UNKNOWN, headline="reading the effective route is not "
                   "measured on %s yet -- not looked at, not assumed" % (kind or "this product"))
        return out
    try:
        route, err, note = reader(appliance, dst)
    except Exception as exc:  # noqa: BLE001 -- a refused read is a finding, not a crash
        route, err, note = None, "%s: %s" % (type(exc).__name__, exc), ""
    if err:
        out.update(verdict=UNKNOWN, headline="the route could not be read", error=str(err))
        return out
    verdict, headline = judge(route, dst)
    out.update(route=route, note=note, verdict=verdict, headline=headline)
    return out
