"""Automatic takeover of a pair: the setting, and what the agent says about it.

The work is done by ``deploy/satom_ha_agent.py`` (root, on both servers). This side writes
two rows, ``ha.auto`` and ``ha.switch``, that reach the other server with the database, and
reads the file that the agent of this server writes every second.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import subprocess
import time
import uuid
from datetime import datetime
from pathlib import Path

from ..models import AppSetting
from . import self_update as su

KEY, SWITCH = "ha.auto", "ha.switch"
STATUS = Path("/run/satom-ha/status.json")
ALERT_FAULT, ALERT_MOVED = "ha.takeover_fault", "ha.takeover_done"


class Refused(ValueError):
    """Why it cannot be done, in words for the page: a text and the values for its ``%s``."""

    def __str__(self):
        return self.args[0] % self.args[1:]


def setting() -> dict:
    try:
        d = json.loads(AppSetting.get(KEY) or "{}")
    except ValueError:
        d = {}
    return d if isinstance(d, dict) else {}


def status() -> dict:
    """What the agent of this server wrote, or {} when it does not run."""
    try:
        d = json.loads(STATUS.read_text())
        return d if time.time() - d["at"] < 30 else {}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def _networks() -> list:
    out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
    return [ipaddress.ip_interface(line.split()[3]) for line in out.splitlines()]


def _pair() -> list[dict]:
    """This server first, then the other one."""
    me = su.this_node_name()
    peers, mine = su.peer_nodes(), [n for n in su.load_nodes() if n.get("name") == me]
    if len(peers) != 1 or len(mine) != 1:
        raise Refused("It needs exactly two servers in the list of HA nodes.")
    for n in (mine[0], peers[0]):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", n["name"]):       # the agent asks the same
            raise Refused("The name %s has a character that is not allowed.", n["name"])
    return [mine[0], peers[0]]


def _ready() -> None:
    if su.ha_mode() != "ha":
        raise Refused("Choose the mode with two servers, active and standby, first.")
    if su.node_role() != "primary":
        raise Refused("Start it on the active server.")
    if not status():
        raise Refused("The takeover service does not run on this server: satom execute reinstall runner")


def _address(text: str, what: str) -> str:
    try:
        return str(ipaddress.IPv4Address((text or "").strip()))
    except ValueError:
        raise Refused("%s is not an IPv4 address.", what) from None


def _not_from_it(came_by: str) -> None:
    """*came_by*: the address or the name in the browser."""
    vip = setting().get("vip")
    try:
        here = {came_by, *socket.gethostbyname_ex(came_by)[2]} if came_by else set()
    except (OSError, UnicodeError):
        here = {came_by}
    if setting().get("on") and vip in here:
        raise Refused("You are on the shared address. Open this page with the address of the server itself, "
                      "or you lose the connection.")


#: Form fields of each network, this server first. ``main`` comes from the list of HA nodes.
OPTIONAL = {"ha": "HA network", "users": "users network"}


def turn_on(form, came_by: str = "") -> dict:
    _ready()
    nodes = _pair()
    vip = _address(form.get("vip"), "The shared address")
    nets = {"main": [_address(n.get("host"), "The address of a server in the list of HA nodes") for n in nodes]}
    for net, label in OPTIONAL.items():
        both = [(form.get("%s_%s" % (net, side)) or "").strip() for side in ("mine", "other")]
        if bool(both[0]) != bool(both[1]):
            raise Refused("Write the address of both servers in the %s, or of none.", label)
        if both[0]:
            nets[net] = [_address(x, "An address of the %s" % label) for x in both]
    gateway = _address(form.get("gateway"), "The gateway of the users network") if "users" in nets else ""
    every = [x for pair in nets.values() for x in pair] + [vip] + ([gateway] if gateway else [])
    if len(set(every)) != len(every):
        raise Refused("Every address must be different, and the shared one belongs to no server.")
    here, lans = {str(i.ip): i.network for i in _networks()}, {}
    for net, (mine, other) in nets.items():
        if mine not in here:
            raise Refused("The address %s is not on this server.", mine)
        lans[net] = here[mine]
        if ipaddress.ip_address(other) not in lans[net]:
            raise Refused("%s and %s must be in the same network.", mine, other)
    if any(a.overlaps(b) for a in lans.values() for b in lans.values() if a is not b):
        raise Refused("Each network needs its own range of addresses.")
    lan = lans.get("users", lans["main"])
    if any(ipaddress.ip_address(x) not in lan for x in (vip, gateway) if x):
        raise Refused("The shared address and the gateway must be in the network of the users (%s).", lan)
    if vip != setting().get("vip") and vip not in here and _answers(vip):
        raise Refused("Another machine already uses the address %s.", vip)
    try:
        dead = int(form.get("dead") or 10)
    except ValueError:
        dead = 0
    if not 5 <= dead <= 60:
        raise Refused("The waiting time must be from 5 to 60 seconds.")
    if vip != setting().get("vip"):
        _not_from_it(came_by)
    links = {n["name"]: {net: pair[i] for net, pair in nets.items()} for i, n in enumerate(nodes)}
    cfg = {"on": True, "vip": vip, "links": links, "gateway": gateway, "dead": dead}
    AppSetting.set(KEY, json.dumps(cfg))
    return cfg


def _answers(ip: str) -> bool:
    try:
        return subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False            # the agent asks again with ARP before it takes the address


def turn_off(came_by: str = "") -> None:
    _ready()
    _not_from_it(came_by)
    AppSetting.set(KEY, json.dumps(dict(setting(), on=False)))


def switch() -> str:
    """Ask for a change of the active server; the name of the new one."""
    _ready()
    d = status()
    if not (d.get("on") and d.get("peer_role") == "standby" and d.get("synced")):
        raise Refused("The other server is not ready: it must be a standby with all the data.")
    if d.get("users") and not d.get("peer_users"):
        raise Refused("People cannot reach the other server: it does not see the gateway of the users network.")
    AppSetting.set(SWITCH, uuid.uuid4().hex)
    return d["other"]


def view() -> dict:
    """What the card shows."""
    cfg, live = setting(), status()
    me, other = su.this_node_name(), next((n["name"] for n in su.peer_nodes()), "")
    links = cfg.get("links") or {}
    address = {net + side: links[n].get(net, "") if isinstance(links.get(n), dict) else ""
               for net in OPTIONAL for side, n in (("_mine", me), ("_other", other))}
    events = [dict(e, at=datetime.utcfromtimestamp(e["at"])) for e in reversed(live.get("events", []))][:6]
    return {"on": bool(cfg.get("on")), "cfg": cfg, "live": live if live.get("on") else {}, "running": bool(live),
            "me": me, "other": other, "address": address, "names": _certificate_names(),
            "events": events}


def _certificate_names() -> list[str]:
    """Names of the web certificate: the one people open must be there, on both servers."""
    from . import cert_service
    try:
        return cert_service.cert_dns_names(cert_service.CRT.read_bytes())
    except (OSError, ValueError):
        return []


def alert_findings() -> tuple[list[dict], list[str]]:
    """(findings, keys that are fine again): the pair has no working spare, or it changed."""
    from . import alerts
    if su.ha_mode() != "ha" or su.node_role() != "primary" or not setting().get("on"):
        return [], [ALERT_FAULT, ALERT_MOVED]
    d, out = status(), []
    why = d.get("fault") or ""
    if not d:
        why = "The takeover service does not run on the active server."
    elif not why and not (d.get("peer_role") == "standby" and d.get("synced")):
        why = "%s is not a standby with all the data now: nobody can take over." % d.get("other", "The other server")
    elif not why and not all(x["ok"] for x in d.get("links", [])):
        why = "The two servers do not see each other on this network: %s." % ", ".join(
            x["net"] for x in d["links"] if not x["ok"])
    elif not why and not (d.get("users") and d.get("peer_users")):
        why = "%s does not see the gateway of the users network." % (
            "The active server" if not d.get("users") else d.get("other", "The other server"))
    if why:
        out.append({"key": ALERT_FAULT, "severity": alerts.SEV_WARNING,
                    "title": "Automatic takeover needs attention", "detail": why})
    moved = [e for e in d.get("events", []) if e["kind"] == "take" and time.time() - e["at"] < 3600]
    if moved:
        out.append({"key": ALERT_MOVED, "severity": alerts.SEV_WARNING,
                    "title": "SATOM changed its active server", "detail": moved[-1]["text"]})
    return out, sorted({ALERT_FAULT, ALERT_MOVED} - {f["key"] for f in out})
