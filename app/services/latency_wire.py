"""Where the time of real requests goes, measured on the device's own ports.

A short packet capture on the FortiWeb or FortiADC sees the user's side AND the
backend's side, so each leg is measured per request, with nothing to switch on
in the configuration::

    user -> device       receive   first to last byte of the request
    device               device    what is left of the wait once the backend's is taken out
    device -> backend    connect   opening the connection (new ones only)
                         wait      last byte of the request to first byte of the answer
                         body      first to last byte of the backend's answer
    device -> user       send      first to last byte of the answer

``total`` is first byte in to last byte out. ``rtt`` is the network between user
and device (SYN-ACK to ACK). Encrypted traffic is measured too, from the sizes
and times of the packets; the URLs are then unknown. HTTP/2 mixes several
requests in one connection: those that overlap are counted as one.

The capture holds live traffic: it is read by tshark inside the jail
(:mod:`packet_capture`) and deleted at once; only the numbers stay.
Measured: FortiWeb 8.0.8 and FortiADC 8.0.4 (``/api/system_tcpdump``), 2026-12-30.
"""
from __future__ import annotations

import ipaddress
import secrets
import shutil
import time
from collections import Counter, defaultdict
from datetime import datetime

from . import packet_capture as pc
from .latency import TOP, summarise

MAX_PACKETS = pc.MAX_DEVICE_PACKETS
MAX_SECONDS = pc.MAX_SECONDS
LEGS = ("total", "receive", "device", "connect", "wait", "body", "send")

_FIELDS = ("frame.time_epoch", "tcp.stream", "ip.src", "ipv6.src", "tcp.srcport", "ip.dst", "ipv6.dst",
           "tcp.dstport", "tcp.flags", "tcp.len", "tls.record.content_type", "tls.handshake.type",
           "tls.handshake.extensions.supported_version", "tcp.analysis.retransmission",
           "http.request.uri", "http.response.code",
           # TLS 1.3 records carry their type here, not in content_type
           "tls.record.opaque_type")


# --------------------------------------------------------------------------- #
#  Packets -> requests                                                         #
# --------------------------------------------------------------------------- #
def parse(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        c = line.split("\t")
        if len(c) < len(_FIELDS) or not c[1].isdigit():
            continue
        out.append({"t": float(c[0]) * 1000, "stream": int(c[1]), "src": "%s:%s" % (c[2] or c[3], c[4]),
                    "dst": "%s:%s" % (c[5] or c[6], c[7]), "flags": int(c[8] or "0", 16), "len": int(c[9] or 0),
                    "tls": set(filter(None, c[10].split(",") + c[16].split(","))),
                    # a ServerHello naming a version means TLS 1.3
                    "tls13": "2" in c[11].split(",") and "0x0304" in c[12],
                    "again": bool(c[13]), "uri": c[14].split("?")[0], "code": int(c[15]) if c[15].isdigit() else 0})
    return out


def exchanges(packets: list, servers: set) -> tuple[list[dict], dict]:
    """``(requests, left_out)`` of the connections whose server is in ``servers``
    (``ip:port``). ``left_out``: ``unfinished`` (no answer before the capture
    ended, so the slowest ones) and ``tls13`` (first request of a TLS 1.3
    connection: its start cannot be told from the handshake)."""
    streams = defaultdict(list)
    for p in packets:
        streams[p["stream"]].append(p)
    out, left = [], Counter()
    for rows in streams.values():
        server = next((p[k] for p in rows[:1] for k in ("dst", "src") if p[k] in servers), None)
        if server is None:
            continue
        syn = synack = ack = cur = None
        tls = any(p["tls"] for p in rows)
        ready = not tls                       # encrypted: only after the handshake
        skip = any(p["tls13"] for p in rows)
        fresh = True

        def close(e, skip_it):
            if e["t2"] is None:
                left["unfinished"] += 1
            elif skip_it:
                left["tls13"] += 1
            else:
                out.append(e)
        for p in rows:
            up = p["dst"] == server
            if p["flags"] & 0x02:
                if up and syn is None:
                    syn = p["t"]
                elif not up and synack is None:
                    synack = p["t"]
                continue
            if up and synack is not None and ack is None:
                ack = p["t"]
            if not p["len"] or p["again"]:
                continue
            if not ready:
                if not (up and "23" in p["tls"]):
                    continue
                ready = True
            if up:
                if cur is None or cur["t2"] is not None:
                    if cur is not None:
                        close(cur, skip and fresh)
                        fresh = False
                    cur = {"server": server, "t0": p["t"], "t2": None, "uri": "", "code": 0, "syn": None,
                           "connect": None, "rtt": None}
                    if fresh and synack is not None:
                        cur["rtt"] = ack - synack if ack is not None else None
                        if syn is not None:
                            cur.update(syn=syn, connect=synack - syn)
                cur["t1"] = p["t"]
                cur["uri"] = cur["uri"] or p["uri"]
            elif cur is not None and p["code"] != 100:      # "100 Continue" is not the answer
                if cur["t2"] is None:
                    cur["t2"] = p["t"]
                cur["t3"] = p["t"]
                cur["code"] = cur["code"] or p["code"]
        if cur is not None:
            close(cur, skip and fresh)
    return sorted(out, key=lambda e: e["t2"]), dict(left)


def join(users: list, backends: list) -> list[dict]:
    """Every user request with the backend request it caused.

    The backend's request must lie inside the user's wait. Of several (requests at
    the same time) the closest fit is taken, the same address first; its times are
    the ones that can explain the wait, so the split stays right even if two equal
    requests are swapped."""
    free, out = list(backends), []
    for u in users:
        best = None
        for b in free:
            start = b["syn"] if b["syn"] is not None else b["t0"]
            if b["t2"] > u["t2"] + 2:      # 2 ms: two captures stamp their packets apart
                break                             # sorted by first answer byte
            if b["t0"] < u["t0"] - 2:
                continue
            fit = (bool(u["uri"] and b["uri"] and u["uri"] != b["uri"]),
                   abs(start - u["t1"]) + abs(u["t2"] - b["t2"]))
            if best is None or fit < best[0]:
                best = (fit, b, start)
        r = {"url": u["uri"], "code": u["code"], "server": "", "rtt": u["rtt"],
             "total": u["t3"] - u["t0"], "receive": u["t1"] - u["t0"], "send": u["t3"] - u["t2"]}
        wait = u["t2"] - u["t1"]
        if best:
            _fit, b, start = best
            free.remove(b)
            r.update(server=b["server"], connect=b["connect"], wait=b["t2"] - b["t1"], body=b["t3"] - b["t2"],
                     device=max(0.0, wait - max(0.0, b["t2"] - max(start, u["t1"]))))
        else:
            r["device"] = None     # answered by the device itself, or not seen: no guess
        out.append(r)
    return out


def shares(rows: list) -> dict | None:
    """Mean ms per request that the backend, the device and the user's side take
    of the total, over the requests seen on both sides. The backend's slow body also delays the answer to the user, so
    that part of ``send`` is the backend's."""
    rows = [r for r in rows if r["server"]]
    if not rows:
        return None
    backend = device = total = 0.0
    for r in rows:
        total += r["total"]
        device += r["device"]
        backend += max(0.0, r["total"] - r["receive"] - r["device"] - r["send"]) + min(r["body"], r["send"])
    n = len(rows)
    return {"n": n, "total": round(total / n, 2), "backend": round(backend / n, 2),
            "device": round(device / n, 2), "user": round(max(0.0, total - backend - device) / n, 2)}


def summary(rows: list) -> dict:
    """What the page shows. ``slowest`` = the slowest 5 % (at least one request)."""
    codes = Counter(r["code"] // 100 for r in rows)

    def group(key, items):
        groups = defaultdict(list)
        for r in items:
            groups[r[key]].append(r)
        res = [{"name": name, "requests": len(g), "e4": sum(r["code"] // 100 == 4 for r in g),
                "e5": sum(r["code"] // 100 == 5 for r in g),
                "legs": {leg: summarise(r.get(leg) for r in g) for leg in ("total", "wait")}}
               for name, g in groups.items()]
        return sorted(res, key=lambda r: -(r["legs"]["total"]["p95"] or r["legs"]["total"]["max"] or 0))
    by_time = sorted(rows, key=lambda r: -r["total"])
    return {"requests": len(rows), "e4": codes[4], "e5": codes[5], "codes_known": bool(codes.keys() - {0}),
            "own": sum(not r["server"] for r in rows),
            "legs": {leg: summarise(r.get(leg) for r in rows) for leg in LEGS + ("rtt",)},
            "servers": group("server", [r for r in rows if r["server"]])[:50],
            "urls": group("url", [r for r in rows if r["url"]])[:TOP],
            "all": shares(rows), "slowest": shares(by_time[:max(1, round(len(rows) / 20))]) if rows else None}


# --------------------------------------------------------------------------- #
#  The capture on the device                                                   #
# --------------------------------------------------------------------------- #
def target(appliance, policy: str) -> dict:
    """``{vip: [ip:port], backends: [ip:port]}`` of one service, read from the box."""
    client = appliance.build_client()
    if appliance.kind == "fortiadc":
        from .adc_ops import resolve_targets
        client.login()
        found = resolve_targets(client, only=policy)
    else:
        from .service_probe import resolve_targets_from_client
        found = resolve_targets_from_client(client, only=policy)
    t = next((t for t in found if t.policy == policy), None)
    if t is None:
        raise pc.CaptureError("%s is not a service of %s (any more)" % (policy, appliance.name))
    vip = ["%s:%d" % (t.host.strip("[]"), p) for p in (t.http_port, t.https_port) if t.host and p]
    backends, names = [], []
    for b in dict.fromkeys(t.backends):
        host, _colon, port = b.rpartition(":")
        try:
            backends.append("%s:%d" % (ipaddress.ip_address(host.strip("[]")), int(port)))
        except ValueError:
            names.append(b)          # a server given by name: only the device knows its address
    if not vip or not backends:
        raise pc.CaptureError("no IP address for %s or for its servers%s%s" % (
            policy, ": " + ", ".join(names) if names else "", ": " + t.note if t.note else ""))
    return {"vip": vip, "backends": backends, "names": names}


def _bpf(ends: list) -> str:
    """FortiWeb takes 200 characters: addresses and ports, or only the ports."""
    pairs = ["host %s and port %s" % tuple(e.rsplit(":", 1)) for e in ends]
    text = "tcp and (%s)" % " or ".join("(%s)" % p for p in pairs)
    if len(text) > 200:
        ports = sorted({e.rpartition(":")[2] for e in ends})
        text = "tcp and (%s)" % " or ".join("port %s" % p for p in ports)
    return text


class _FortiWeb:
    """Network › Packet Capture; one entry per side, so each side gets its own limit of packets."""

    def __init__(self, appliance):
        self.c = appliance.build_client()

    def specs(self, vip, backends, iface, iface2):
        return [(iface, _bpf(vip)), (iface2, _bpf(backends))]

    def create(self, spec, count):
        pc.validate("device", spec[0], spec[1], count)
        made = pc._rest(self.c, "POST", pc.TCPDUMP, json={"data": {
            "interface": spec[0], "filter": spec[1], "max-packet-count": count}})
        return str((made or {}).get("id") or "")

    def _op(self, mkey, action):
        pc._rest(self.c, "PUT", pc.TCPDUMP_OP, params={"mkey": mkey}, json={"action": action})

    def start(self, mkey):
        self._op(mkey, 0)

    def stop(self, mkey):
        self._op(mkey, 1)

    def running(self) -> dict:
        return {str(x.get("id")): bool(x.get("running")) for x in pc._rest(self.c, "GET", pc.TCPDUMP_STATUS) or []}

    def download(self, mkey):
        return self.c._request("GET", pc.TCPDUMP_DOWNLOAD, headers=self.c._headers(), params={"mkey": mkey})

    def delete(self, mkey):
        pc._rest(self.c, "DELETE", pc.TCPDUMP, params={"mkey": mkey})

    def ids(self):
        return {str(x.get("id")) for x in pc._rest(self.c, "GET", pc.TCPDUMP) or []}


class _FortiADC:
    """System › Packet Capture: one address and one port per entry."""
    PATH = "/api/system_tcpdump"

    def __init__(self, appliance):
        self.c = appliance.build_client()
        self.c.login()

    def _call(self, method, path, **kw):
        r = self.c._api(method, path, **kw)
        err = self.c._device_error(r)
        if err or r.status_code != 200:
            raise pc.CaptureError("%s %s: %s" % (method, path, err or "HTTP %s" % r.status_code))
        return r

    def specs(self, vip, backends, iface, iface2):
        ends = [(iface, e) for e in vip] + [(iface2, e) for e in backends]
        if len(ends) > 8:
            raise pc.CaptureError("the service has %d servers; FortiADC needs one capture for each and SATOM "
                                  "starts at most 8 at a time" % len(backends))
        return ends

    def create(self, spec, count):
        iface, (host, port) = spec[0], spec[1].rsplit(":", 1)
        mkey = str(next(i for i in range(1, 1000) if str(i) not in self.ids()))
        self._call("POST", self.PATH, json={
            "mkey": mkey, "interface": iface, "host": "%s/%d" % (host, 128 if ":" in host else 32), "port": port,
            "protocol": "tcp", "ipv6": "enable" if ":" in host else "disable", "max-packet-count": str(count)})
        return mkey

    def start(self, mkey):
        self._call("GET", self.PATH + "/run", params={"mkey": mkey})

    def stop(self, mkey):
        self._call("GET", self.PATH + "/stop", params={"mkey": mkey})

    def running(self) -> dict:
        rows = self._call("GET", self.PATH + "/status").json().get("payload") or []
        return {str(x.get("mkey")): x.get("status") == 1 for x in rows}

    def download(self, mkey):
        return self.c._api("GET", self.PATH + "/download", params={"mkey": mkey})

    def delete(self, mkey):
        self._call("DELETE", self.PATH, params={"mkey": mkey})

    def ids(self):
        return {str(x.get("mkey")) for x in self._call("GET", self.PATH).json().get("payload") or []}


def capture(appliance, tgt: dict, *, iface: str, iface2: str, seconds: int, on_started=None,
            checkpoint=lambda: None) -> tuple[list[bytes], list[str]]:
    """``(pcaps, notes)``: capture both sides at once, download, and ALWAYS delete
    the entries on the device."""
    box = (_FortiADC if appliance.kind == "fortiadc" else _FortiWeb)(appliance)
    mine, files, notes = [], [], []
    try:
        for spec in box.specs(tgt["vip"], tgt["backends"], iface, iface2):
            mkey = box.create(spec, MAX_PACKETS)
            if not mkey:
                raise pc.CaptureError("the device created no capture entry (no id in its answer)")
            mine.append(mkey)
        for mkey in mine:
            box.start(mkey)
        time.sleep(1)                    # "started" is answered before the capture really runs
        if on_started:
            on_started()
        start = time.monotonic()
        while time.monotonic() < start + seconds:
            checkpoint()
            time.sleep(1)
            state = box.running()
            if time.monotonic() > start + 2 and not all(state.get(m) for m in mine):
                notes.append("full")     # one side reached its limit: what follows has no pair
                break
        for mkey in mine:
            if box.running().get(mkey):
                box.stop(mkey)
        time.sleep(1)                                    # the box closes the file
        for mkey in mine:
            r = box.download(mkey)
            if r.status_code == 200 and r.content[:4] in pc._PCAP_MAGICS:
                files.append(r.content)
    finally:
        left = set(mine)
        for mkey in mine:
            try:
                box.delete(mkey)
            except Exception:  # noqa: BLE001 — read back below says what stayed
                pass
        try:
            left &= box.ids()
        except Exception:  # noqa: BLE001
            pass
        if left:
            notes.append("left:" + ",".join(sorted(left)))
    return files, notes


def read(pcap: bytes) -> list[dict]:
    """The packets of one file, read by tshark in the jail; the file is deleted."""
    d = pc.root() / (datetime.utcnow().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3))
    d.mkdir(mode=0o700)
    try:
        (d / pc.META).write_text("{}")
        (d / pc.PCAP).write_bytes(pcap)
        args = ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-o", "http.desegment_body:FALSE"]
        for f in _FIELDS:
            args += ["-e", f]
        return parse(pc._run("tshark", d.name, args))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def measure(appliance, policy: str, *, iface: str, iface2: str = "", seconds: int = 30, on_started=None,
            checkpoint=lambda: None) -> dict:
    """Capture, split, and forget the packets."""
    seconds = max(5, min(int(seconds), MAX_SECONDS))
    tgt = target(appliance, policy)
    start = time.time()
    files, notes = capture(appliance, tgt, iface=iface, iface2=iface2 or iface, seconds=seconds,
                           on_started=on_started, checkpoint=checkpoint)
    users, backends, left = [], [], Counter()
    parsed = [read(f) for f in files]
    for packets in parsed:
        u, l1 = exchanges(packets, set(tgt["vip"]))
        users += u
        left.update(l1)
        backends += exchanges(packets, set(tgt["backends"]))[0]
    times = [p["t"] for packets in parsed for p in packets]
    rows = join(sorted(users, key=lambda e: e["t2"]), sorted(backends, key=lambda e: e["t2"]))
    return {"source": "wire", "seconds": round((max(times) - min(times)) / 1000, 1) if times else 0, "start": start, "end": time.time(), "target": tgt,
            "packets": sum(len(p) for p in parsed), "left_out": dict(left),
            "backend_requests": len(backends), "notes": notes, "now": summary(rows)}
