"""Published services that still accept old TLS: what the device is set to, and
what really answers.

* :func:`configured` reads SATOM's copy: the versions and ciphers of every
  FortiWeb server policy with HTTPS and every FortiADC virtual server with a
  client SSL profile.
* :func:`measure` asks the address itself. The TLS hello is built by hand: the
  OpenSSL of this node no longer offers TLS 1.0, RC4 or 3DES, so with it "refused"
  could mean "not offered". Only the first answer of the server is read; no
  session is made, no request is sent.

Weak = NULL, anonymous, export, RC4, DES / 3DES, MD5. Suites without forward
secrecy (plain RSA) and CBC suites are not reported: they are old, not broken.
"""
from __future__ import annotations

import os
import re
import socket
import struct
from concurrent.futures import ThreadPoolExecutor

from . import dns_tool, net_guard, url_check

WEAK_RE = re.compile(r"NULL|ANON|ADH|AECDH|EXP|RC4|3DES|DES-CBC|DES_CBC|MD5", re.I)
VERSIONS = (("SSL 3.0", 0x0300), ("TLS 1.0", 0x0301), ("TLS 1.1", 0x0302),
            ("TLS 1.2", 0x0303), ("TLS 1.3", 0x0304))
OLD = ("SSL 3.0", "TLS 1.0", "TLS 1.1")
#: IANA numbers. GOOD: what a server of the last fifteen years has, for asking
#: about versions. WEAK: only these, for asking about ciphers.
GOOD_SUITES = (0xC030, 0xC02F, 0xC02C, 0xC02B, 0xCCA8, 0xCCA9, 0xC028, 0xC027, 0xC024, 0xC023,
               0xC014, 0xC013, 0xC00A, 0xC009, 0x009F, 0x009E, 0x0039, 0x0033, 0x009D, 0x009C,
               0x003D, 0x003C, 0x0035, 0x002F, 0x000A)
WEAK_SUITES = {0x0001: "NULL-MD5", 0x0002: "NULL-SHA", 0x003B: "NULL-SHA256",
               0x0004: "RC4-MD5", 0x0005: "RC4-SHA", 0xC011: "ECDHE-RSA-RC4-SHA",
               0xC007: "ECDHE-ECDSA-RC4-SHA", 0x0009: "DES-CBC-SHA", 0x000A: "DES-CBC3-SHA",
               0x0016: "DHE-RSA-DES-CBC3-SHA", 0xC012: "ECDHE-RSA-DES-CBC3-SHA",
               0xC008: "ECDHE-ECDSA-DES-CBC3-SHA", 0x0018: "ADH-RC4-MD5",
               0x001B: "ADH-DES-CBC3-SHA", 0x0034: "ADH-AES128-SHA", 0x003A: "ADH-AES256-SHA",
               0xC017: "AECDH-DES-CBC3-SHA", 0xC018: "AECDH-AES128-SHA",
               0x0003: "EXP-RC4-MD5", 0x0008: "EXP-DES-CBC-SHA"}
TIMEOUT_S = 5.0


# --------------------------------------------------------------------------- #
#  the setting                                                                 #
# --------------------------------------------------------------------------- #
def _weak(text) -> list[str]:
    return [c for c in re.split(r"[\s:,]+", str(text or "")) if c and WEAK_RE.search(c)]


def fortiweb_setting(p: dict, groups: dict) -> dict:
    """``{"versions", "weak", "note"}`` of a server policy payload; ``weak`` None =
    its ciphers are not known."""
    src, note = p, ""
    if p.get("use-ciphers-group") == "enable":
        src = groups.get(p.get("ssl-ciphers-group") or "") or {}
        note = "cipher group %s" % (p.get("ssl-ciphers-group") or "?")
        if not src:
            return {"versions": None, "weak": [], "note": note + " is not in SATOM's copy"}
    versions = [name for name, key in (("TLS 1.0", "tls-v10"), ("TLS 1.1", "tls-v11"),
                                       ("TLS 1.2", "tls-v12"), ("TLS 1.3", "tls-v13"))
                if src.get(key) == "enable"]
    level = str(src.get("ssl-cipher") or "")
    if level == "custom":
        weak = _weak(src.get("ssl-custom-cipher"))
    else:       # medium / high: the device's own list, which it does not give by REST
        weak = None
        note = (note + "; " if note else "") + "cipher level %s: the device does not list " \
            "its ciphers, measure to know" % (level or "?")
    return {"versions": versions, "weak": weak, "note": note}


def fortiadc_setting(prof: dict) -> dict:
    names = {"sslv3": "SSL 3.0", "tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1",
             "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3"}
    versions = [names.get(v, v) for v in str(prof.get("ssl-allowed_versions") or "").split()]
    custom = str(prof.get("customized_ssl_ciphers_flag") or "").lower() in ("enable", "1", "true")
    return {"versions": versions or None, "note": "client SSL profile %s" % (
        prof.get("mkey") or "?"), "weak": _weak(
            prof.get("customized_ssl_ciphers") if custom else prof.get("ssl_ciphers"))}


def configured(svcs: list) -> list[dict]:
    """The TLS services among *svcs* (``url_check.services``) with their setting."""
    ids = {s["aid"] for s in svcs if s["https"]}
    pol, groups, vss, profs = {}, {}, {}, {}
    into = {"server_policy": pol, "ssl_cyphers": groups, "load_balance_virtual_server": vss,
            "load_balance_client_ssl_profile": profs}
    for o in url_check._cached(ids, tuple(into)):
        into[o.logical_name].setdefault((o.appliance_id, o.mkey), o.payload or {})
    out = []
    for s in svcs:
        key = (s["aid"], s["name"])
        if not s["https"]:
            continue
        if key in pol:
            got = fortiweb_setting(pol[key], {n: g for (a, n), g in groups.items()
                                              if a == s["aid"]})
        else:
            prof = str((vss.get(key) or {}).get("client_ssl_profile") or "").strip()
            if not prof:
                continue
            if (s["aid"], prof) in profs:
                got = fortiadc_setting(dict(profs[(s["aid"], prof)], mkey=prof))
            else:
                got = {"versions": None, "weak": [],
                       "note": "client SSL profile %s is not in SATOM's copy" % prof}
        out.append(dict(s, **got))
    return out


# --------------------------------------------------------------------------- #
#  the measurement                                                             #
# --------------------------------------------------------------------------- #
def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def client_hello(version: int, suites, name: str = "") -> bytes:
    """One TLS record with a ClientHello offering *version* at most (1.3: only)."""
    wire = min(version, 0x0303)
    if version == 0x0304:
        suites = (0x1301, 0x1302, 0x1303)
    body = struct.pack("!H", wire) + os.urandom(32) + b"\x20" + os.urandom(32)
    ciphers = b"".join(struct.pack("!H", c) for c in suites)
    body += struct.pack("!H", len(ciphers)) + ciphers + b"\x01\x00"
    ext = b""
    if name and not dns_tool._is_ip(name):
        host = name.encode("idna") if not name.isascii() else name.encode()
        entry = b"\x00" + struct.pack("!H", len(host)) + host
        ext += _ext(0, struct.pack("!H", len(entry)) + entry)
    ext += _ext(10, struct.pack("!H4H", 8, 0x001D, 0x0017, 0x0018, 0x0019)) + _ext(11, b"\x01\x00")
    if version >= 0x0303:
        algs = (0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0201, 0x0203)
        ext += _ext(13, struct.pack("!H", 2 * len(algs)) + struct.pack("!%dH" % len(algs), *algs))
    if version == 0x0304:
        # an empty key share: the server answers "send me one", which is a yes
        ext += _ext(43, b"\x02\x03\x04") + _ext(51, b"\x00\x00")
    if version > 0x0300:
        body += struct.pack("!H", len(ext)) + ext
    shake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return struct.pack("!BHH", 22, min(wire, 0x0301), len(shake)) + shake


def read_answer(data: bytes) -> tuple[int, int] | None:
    """``(version, suite)`` of a ServerHello; None = refused. ValueError = not TLS
    or cut short."""
    if len(data) < 7 or data[0] not in (21, 22):
        raise ValueError("not a TLS answer")
    if data[0] == 21:
        return None
    if data[5] != 2 or len(data) < 5 + 4 + 2 + 32 + 1:
        raise ValueError("not a ServerHello")
    p = 9
    version = struct.unpack("!H", data[p:p + 2])[0]
    p += 34
    p += 1 + data[p]
    if len(data) < p + 5:
        raise ValueError("cut short")
    suite = struct.unpack("!H", data[p:p + 2])[0]
    p += 3
    end = p + 2 + struct.unpack("!H", data[p:p + 2])[0]
    p += 2
    while p + 4 <= min(end, len(data)):
        kind, size = struct.unpack("!HH", data[p:p + 4])
        if kind == 43 and size == 2:
            version = struct.unpack("!H", data[p + 4:p + 6])[0]
        p += 4 + size
    return version, suite


def ask(ip: str, port: int, version: int, suites, name: str = "",
        timeout: float = TIMEOUT_S) -> tuple[int, int] | None:
    """The server's choice for this offer, None when it refuses. OSError /
    ValueError when there is no answer to judge."""
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        sock.sendall(client_hello(version, suites, name))
        data = b""
        while len(data) < 5 or len(data) < 5 + struct.unpack("!H", data[3:5])[0]:
            try:
                chunk = sock.recv(4096)
            except ConnectionResetError:
                return None             # a reset instead of an alert is a refusal too
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
    if not data:
        return None                     # closed without a word: refused
    return read_answer(data)


def measure(ip: str, port: int, name: str = "", *, asker=ask) -> dict:
    """``{"versions", "weak", "error"}`` of what the address accepts."""
    accepted, weak = [], []
    try:
        for label, number in VERSIONS:
            got = asker(ip, port, number, GOOD_SUITES, name)
            if got and got[0] == number:
                accepted.append(label)
        if not accepted:
            return {"versions": [], "weak": [], "error": "it refused every TLS version offered"}
        # Ask with the weak suites only, dropping the one it picks, until it refuses.
        top = max(n for lab, n in VERSIONS if lab in accepted and n <= 0x0303) \
            if set(accepted) - {"TLS 1.3"} else 0
        left = dict(WEAK_SUITES)
        while top and left:
            got = asker(ip, port, top, tuple(left), name)
            if not got or got[1] not in left:
                break
            weak.append(left.pop(got[1]))
    except (OSError, ValueError) as exc:
        return {"versions": accepted, "weak": weak, "error": str(exc) or type(exc).__name__}
    return {"versions": accepted, "weak": weak, "error": ""}


def check(svcs: list, *, live: bool, report=None) -> list[dict]:
    """Table rows (worst first), each with ``_state`` for the alarm."""
    found = configured(svcs)

    def one(s):
        if not live or not s["enabled"] or not s["vips"]:
            return None
        ip = s["vips"][0]
        why = net_guard.denial_reason(ip) or net_guard.port_denial_reason(s["https"])
        if why:
            return {"versions": [], "weak": [], "error": why}
        name = next((n for n in s["names"] if not n.startswith("*.")), "")
        return measure(ip, s["https"], name)
    rows = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        for n, (s, m) in enumerate(zip(found, pool.map(one, found)), start=1):
            rows.append(_row(s, m))
            if report:
                report("%d of %d services" % (n, len(found)))
    order = {"Old": 0, "Not known": 1, "Good": 2, "Switched off": 3}
    rows.sort(key=lambda r: (order[r["Verdict"]], r["Service"]))
    return rows


def _row(s: dict, m: dict | None) -> dict:
    cfg = s["versions"]
    seen = m if m and not (m["error"] and not m["versions"]) else None
    # What answers counts; without a measurement, the setting.
    versions = seen["versions"] if seen else cfg
    weak = seen["weak"] if seen else s["weak"]
    bad = [v for v in OLD if v in (versions or [])]
    if not s["enabled"]:
        verdict, why = "Switched off", "the service is off; its setting is shown"
    elif bad or weak:
        verdict = "Old"
        why = "; ".join(x for x in ("accepts " + ", ".join(bad) if bad else "",
                                    "weak ciphers: " + ", ".join(weak[:6]) if weak else "") if x)
    elif versions is None:
        verdict, why = "Not known", s["note"]
    else:
        verdict, why = "Good", "no old version and no weak cipher found" if weak is not None \
            else "no old version is set; its ciphers are not known"
    if seen and cfg is not None and set(seen["versions"]) != set(cfg) and s["enabled"]:
        why += "; the device is set to %s, but the address accepts %s" % (
            ", ".join(cfg) or "nothing", ", ".join(seen["versions"]) or "nothing")
    return {"Verdict": verdict, "Service": "%s: %s" % (s["device"], s["name"]), "Why": why,
            "Address": "%s:%s" % (", ".join(s["vips"]), s["https"]),
            "Set on the device": ", ".join(cfg) if cfg else "not known",
            "Accepted when asked": ", ".join(seen["versions"]) if seen else
            ("no answer: %s" % m["error"]) if m else "not asked", "Note": s["note"],
            "_state": {"Old": "wrong", "Good": "ok"}.get(verdict, "unknown")}
