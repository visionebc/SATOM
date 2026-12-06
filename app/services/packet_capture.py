"""Packet capture on a FortiWeb, kept as a .pcap, read in SATOM.

Two ways to take it, both run as a job and audited:

device   (default) the FortiWeb's own Network › Packet Capture, over REST —
         measured on 7.6.8 from the GUI's code (fwb-packet-capture.js) and a
         live run: create ``cmdb/system/tcpdump`` {interface, filter,
         max-packet-count}, re-read it, ``PUT system/tcpdump.operation?mkey=``
         {"action": 0} (1 = stop), watch ``system/tcpdump`` (packets,
         running), ``GET system/tcpdump.download?mkey=`` -> the device's own
         pcap, then ALWAYS delete the entry. A real interface only (``any`` is
         -651), no quotes in the filter, up to 100,000 packets on the box.
sniffer  ``diagnose network sniffer <iface> '<bpf>' 6 <n> a`` over the
         read-only SSH session (its own whole-command gate,
         :func:`ssh_ops.assert_sniffer_command`): for ``any`` and for a box
         whose REST API refuses (a licence 423). Verbose 6 prints every frame
         as a hex dump WITH its Ethernet header (measured on ``port1`` and
         ``any``) -> pcap, link type 1.
Decrypt  two ways, both inside SATOM:
         * probe — during the capture SATOM itself sends one HTTPS request to
           the virtual server and keeps that TLS session's keys (SSLKEYLOG).
           Any cipher, TLS 1.3 included.
         * key — a server private key held by Certificate Manager. Only
           sessions that used RSA key exchange can be decrypted this way (no
           ECDHE, no TLS 1.3); :func:`tls_sessions` says which ones did.
Read     tshark, inside the bubblewrap jail (no network, no database, the
         capture folder read-only): what a device captured is hostile input
         (product rules 4.7). A private key is written into the jail's
         throw-away work directory for one call; it never leaves SATOM and is
         never part of a download.
"""
from __future__ import annotations

import calendar
import json
import os
import re
import secrets
import shutil
import ssl
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path

METHODS = ("device", "sniffer")
MAX_PACKETS = 5000            # sniffer: every byte travels as hex text over SSH
MAX_DEVICE_PACKETS = 20000    # device: a binary file (the box itself allows 100,000)
MAX_SECONDS = 120

TCPDUMP = "/api/v2.0/cmdb/system/tcpdump"
TCPDUMP_STATUS = "/api/v2.0/system/tcpdump"
TCPDUMP_OP = "/api/v2.0/system/tcpdump.operation"
TCPDUMP_DOWNLOAD = "/api/v2.0/system/tcpdump.download"
_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1",
                b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
RETENTION_DAYS = 7
TSHARK_TIMEOUT = 60
MAX_FILTER = 500

PCAP = "capture.pcap"
KEYLOG = "keylog.txt"
META = "meta.json"

_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
_IFACE_RE = re.compile(r"^(?:any|[A-Za-z][A-Za-z0-9_.\-]{0,15})$")
_BPF_RE = re.compile(r"^[A-Za-z0-9 .:/()\[\]!=<>&|\\\-]{1,200}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:]{0,252}$")
_FRAME_HDR = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6}) ")
_FRAME_HEX = re.compile(r"^0x[0-9a-f]{4,}\t ?([0-9a-f ]+?)\s*\t")

FOLLOW_PROTOCOLS = ("tcp", "tls", "http")

#: Cipher suites with RSA key exchange (TLS_RSA_WITH_*): the only ones a
#: server private key can decrypt. Everything else is (EC)DHE or TLS 1.3.
RSA_KEX = frozenset({
    0x0001, 0x0002, 0x0004, 0x0005, 0x0007, 0x0009, 0x000A, 0x002F, 0x0035,
    0x003B, 0x003C, 0x003D, 0x0041, 0x0084, 0x0096, 0x009C, 0x009D, 0x00BA,
    0x00C0, 0xC07A, 0xC07B, 0xC09C, 0xC09D, 0xC0A0, 0xC0A1,
})

#: The packet list: one tshark field per column.
FIELDS = ("frame.number", "frame.time_relative", "_ws.col.Source",
          "_ws.col.Destination", "_ws.col.Protocol", "frame.len", "tcp.stream",
          "_ws.col.Info")


class CaptureError(Exception):
    """Shown to the operator as is."""


# --------------------------------------------------------------------------- #
#  Storage                                                                     #
# --------------------------------------------------------------------------- #
def root() -> Path:
    from .ssh_ops import _data_dir
    d = _data_dir() / "captures"
    d.mkdir(mode=0o700, exist_ok=True)
    return d


def cap_dir(cap_id: str) -> Path:
    if not _ID_RE.match(cap_id or ""):
        raise CaptureError("unknown capture")
    d = root() / cap_id
    if not (d / META).is_file():
        raise CaptureError("unknown capture")
    return d


def meta(cap_id: str) -> dict:
    return json.loads((cap_dir(cap_id) / META).read_text())


def _write_meta(d: Path, m: dict) -> None:
    tmp = d / (META + ".tmp")
    tmp.write_text(json.dumps(m, indent=1))
    os.replace(tmp, d / META)


def purge(now: datetime | None = None) -> int:
    """Delete captures older than :data:`RETENTION_DAYS` (they hold traffic:
    cookies, passwords). Returns how many went."""
    cutoff = (now or datetime.utcnow()) - timedelta(days=RETENTION_DAYS)
    gone = 0
    for d in root().iterdir():
        if not _ID_RE.match(d.name):
            continue
        try:
            created = datetime.strptime(d.name[:15], "%Y%m%d-%H%M%S")
        except ValueError:
            continue
        if created < cutoff:
            shutil.rmtree(d, ignore_errors=True)
            gone += 1
    return gone


def list_captures(appliance_ids=None) -> list[dict]:
    """Newest first; ``appliance_ids`` (a set) limits to what the user sees."""
    purge()
    out = []
    for d in sorted(root().iterdir(), reverse=True):
        if not _ID_RE.match(d.name) or not (d / META).is_file():
            continue
        try:
            m = json.loads((d / META).read_text())
        except (OSError, ValueError):
            continue
        if appliance_ids is not None and m.get("appliance_id") not in appliance_ids:
            continue
        out.append(m)
    return out


def delete(cap_id: str) -> None:
    shutil.rmtree(cap_dir(cap_id))


# --------------------------------------------------------------------------- #
#  Sniffer text -> pcap                                                        #
# --------------------------------------------------------------------------- #
def sniffer_command(iface: str, bpf: str, count: int) -> str:
    from .ssh_ops import assert_sniffer_command
    iface = (iface or "any").strip()
    bpf = " ".join((bpf or "").split())
    if not _IFACE_RE.match(iface):
        raise CaptureError("interface: a name such as port1, or any")
    if not _BPF_RE.match(bpf):
        raise CaptureError("filter: required, up to 200 characters, no quotes "
                           "(for example: host 192.0.2.114 and port 443)")
    if not 1 <= int(count) <= MAX_PACKETS:
        raise CaptureError("packets: 1 to %d" % MAX_PACKETS)
    return assert_sniffer_command("diagnose network sniffer %s '%s' 6 %d a"
                                  % (iface, bpf, int(count)))


def validate(method: str, iface: str, bpf: str, count: int) -> tuple[str, str, int, str]:
    """``(iface, bpf, count, what runs)`` for the form, or :class:`CaptureError`.
    Called before a job exists, and again by the job."""
    if method == "sniffer":
        cmd = sniffer_command(iface, bpf, count)
        return (iface or "any").strip(), " ".join((bpf or "").split()), int(count), cmd
    if method != "device":
        raise CaptureError("method: device or sniffer")
    iface = (iface or "").strip()
    bpf = " ".join((bpf or "").split())
    if iface == "any" or not _IFACE_RE.match(iface):
        raise CaptureError("interface: the device capture needs a real interface such as "
                           "port1 (any works only with the CLI sniffer)")
    if not _BPF_RE.match(bpf):
        raise CaptureError("filter: required, up to 200 characters, no quotes "
                           "(for example: host 192.0.2.114 and port 443)")
    if not 1 <= int(count) <= MAX_DEVICE_PACKETS:
        raise CaptureError("packets: 1 to %d" % MAX_DEVICE_PACKETS)
    return iface, bpf, int(count), ("Network › Packet Capture: %s '%s', %d packets"
                                    % (iface, bpf, int(count)))


def pcap_count(data: bytes) -> int | None:
    """Records in a classic pcap; None for pcapng or anything else."""
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif data[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        return None
    n, off = 0, 24
    while off + 16 <= len(data):
        incl = struct.unpack(end + "I", data[off + 8:off + 12])[0]
        if off + 16 + incl > len(data):
            break  # a truncated last record is not a packet
        off += 16 + incl
        n += 1
    return n


def pcap_from_sniffer(text: str) -> tuple[bytes, int]:
    """Verbose-6 sniffer output -> (pcap bytes, frame count).

    Timestamps are the device's wall clock as printed (no zone in the text),
    stored as if UTC: the packet list shows times relative to the first frame.
    """
    frames: list[list] = []
    for line in text.replace("\r", "").split("\n"):
        m = _FRAME_HDR.match(line)
        if m:
            frames.append([datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f"),
                           bytearray()])
            continue
        m = _FRAME_HEX.match(line)
        if m and frames:
            frames[-1][1] += bytes.fromhex(m.group(1))
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
    n = 0
    for ts, data in frames:
        if not data:
            continue
        out.append(struct.pack("<IIII", calendar.timegm(ts.timetuple()),
                               ts.microsecond, len(data), len(data)))
        out.append(bytes(data))
        n += 1
    return b"".join(out), n


# --------------------------------------------------------------------------- #
#  The probe (decryption mode "probe")                                         #
# --------------------------------------------------------------------------- #
def send_probe(url: str, keylog: Path, *, connect_to: str = "",
               verify: bool = True) -> dict:
    """One HTTPS GET from SATOM, keeping the TLS session keys in ``keylog``.
    Never raises: the capture is still worth keeping when the request fails."""
    import httpx
    from .trust_store import verify_param
    try:
        u = httpx.URL(url)
        if u.scheme != "https" or not u.host:
            return {"error": "the probe URL must be https://"}
        if verify:
            cafile = verify_param()
            ctx = ssl.create_default_context(cafile=cafile if isinstance(cafile, str) else None)
        else:  # the operator unticked "verify" for this probe
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.keylog_filename = str(keylog)
        target = u.copy_with(host=connect_to) if connect_to else u
        started = time.monotonic()
        with httpx.Client(verify=ctx, timeout=10, trust_env=False) as c:
            r = c.get(target, headers={"Host": u.netloc.decode()},
                      extensions={"sni_hostname": u.host})
        return {"status": r.status_code, "ms": int((time.monotonic() - started) * 1000)}
    except Exception as exc:  # noqa: BLE001 — reported in the capture, not raised
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}


# --------------------------------------------------------------------------- #
#  Run a capture (the job's body)                                              #
# --------------------------------------------------------------------------- #
def run_capture(appliance, *, iface: str, bpf: str, count: int, seconds: int,
                method: str = "device", probe_url: str = "", connect_to: str = "",
                verify: bool = True, by: str = "", job_id: str = "") -> dict:
    from .ssh_ops import FortiWebReadonlySSH
    if (appliance.kind or "fortiweb") != "fortiweb":
        raise CaptureError("packet capture is available for FortiWeb")
    connect_to = (connect_to or "").strip()
    if connect_to and not _HOST_RE.match(connect_to):
        raise CaptureError("connect to: an IP address or host name")
    seconds = max(5, min(int(seconds), MAX_SECONDS))
    iface, bpf, count, cmd = validate(method, iface, bpf, count)
    cap_id = datetime.utcnow().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    d = root() / cap_id
    d.mkdir(mode=0o700)
    m = {"id": cap_id, "created": datetime.utcnow().isoformat(timespec="seconds"),
         "by": by, "job_id": job_id, "appliance_id": appliance.id,
         "appliance": appliance.name, "method": method, "iface": iface,
         "filter": bpf, "count": count, "seconds": seconds,
         "command": cmd, "packets": 0, "bytes": 0, "stopped": False, "probe": None}
    _write_meta(d, m)  # visible (and deletable) even if the session fails

    probe = {}

    def on_started():
        if probe_url:
            time.sleep(0.5)  # the capture reports itself armed just before it is
            probe.update(send_probe(probe_url, d / KEYLOG,
                                    connect_to=connect_to, verify=verify))

    try:
        if method == "device":
            pcap, stopped, said = _device_capture(appliance, iface, bpf, count, seconds,
                                                  on_started, m)
            n = pcap_count(pcap) or 0
        else:
            with FortiWebReadonlySSH(appliance) as ssh:
                text, stopped = ssh.run_sniffer(cmd, maxt=seconds, on_started=on_started)
            pcap, n = pcap_from_sniffer(text)
            said = "\n".join(l for l in text.splitlines()[-4:] if l.strip()) if n == 0 else ""
    finally:
        _write_meta(d, m)  # the device-side cleanup result, even on failure
    (d / PCAP).write_bytes(pcap)
    if n == 0 and said:
        m["device_said"] = said[:400]
    m.update(packets=n, bytes=len(pcap), stopped=stopped,
             probe=dict(probe, url=probe_url, connect_to=connect_to) if probe_url else None)
    _write_meta(d, m)
    return m


def _rest(c, method: str, path: str, **kw):
    """One REST call; the ``results`` of a success, else :class:`CaptureError`.
    HTTP 200 is not success: FortiWeb answers errors in the body too."""
    r = c._request(method, path, headers=c._headers(), **kw)
    try:
        body = r.json()
    except ValueError:
        body = None
    res = body.get("results") if isinstance(body, dict) else None
    err = (res if isinstance(res, dict) else body if isinstance(body, dict) else {}).get("errcode")
    if r.status_code != 200 or err:
        hint = (" — the device's REST API refuses; the CLI sniffer method works over SSH"
                if r.status_code in (401, 403, 423) else "")
        raise CaptureError("%s %s: HTTP %s %s%s" % (method, path.rsplit("/", 1)[-1], r.status_code,
                                                    (r.text or "").strip()[:200], hint))
    return res


def _device_capture(appliance, iface, bpf, count, seconds, on_started, m):
    """Network › Packet Capture on the box: create, verify, start, watch, stop
    at the deadline, download, and ALWAYS delete the entry (recorded in
    ``m["device_entry"]``). Returns ``(pcap bytes, stopped, device_said)``."""
    c = appliance.build_client()
    created = _rest(c, "POST", TCPDUMP, json={"data": {
        "interface": iface, "filter": bpf, "max-packet-count": count}})
    mkey = str((created or {}).get("id") or "")
    if not mkey:
        raise CaptureError("the device created no capture entry (no id in its answer)")
    m["device_entry"] = {"id": mkey, "removed": False}
    try:
        row = next((x for x in _rest(c, "GET", TCPDUMP) or [] if str(x.get("id")) == mkey), None)
        if not row or row.get("interface") != iface or row.get("filter") != bpf:
            raise CaptureError("re-reading capture entry %s did not return what was written" % mkey)
        _rest(c, "PUT", TCPDUMP_OP, params={"mkey": mkey}, json={"action": 0})
        end = time.monotonic() + seconds
        armed = stopped = False
        packets = 0
        while True:
            st = next((x for x in _rest(c, "GET", TCPDUMP_STATUS) or []
                       if str(x.get("id")) == mkey), {})
            packets = int(st.get("packets") or 0)
            if not armed and (st.get("running") or packets):
                armed = True
                on_started()
            if armed and not st.get("running"):
                break                                   # the packet count was reached
            if time.monotonic() >= end:
                _rest(c, "PUT", TCPDUMP_OP, params={"mkey": mkey}, json={"action": 1})
                stopped = True
                time.sleep(1)                           # the box closes the file
                break
            time.sleep(1)
        if packets == 0:
            return pcap_from_sniffer("")[0], stopped, "no packet matched the filter on %s" % iface
        r = c._request("GET", TCPDUMP_DOWNLOAD, headers=c._headers(), params={"mkey": mkey})
        if r.status_code != 200 or r.content[:4] not in _PCAP_MAGICS:
            raise CaptureError("download of capture %s: HTTP %s, not a capture file: %s"
                               % (mkey, r.status_code, r.content[:160]))
        return r.content, stopped, ""
    finally:
        try:
            _rest(c, "DELETE", TCPDUMP, params={"mkey": mkey})
            left = any(str(x.get("id")) == mkey for x in _rest(c, "GET", TCPDUMP) or [])
            m["device_entry"]["removed"] = not left
            if left:
                m["device_entry"]["error"] = "still listed after the delete"
        except CaptureError as exc:
            m["device_entry"]["error"] = str(exc)[:300]


# --------------------------------------------------------------------------- #
#  Reading it: tshark in the jail                                              #
# --------------------------------------------------------------------------- #
def tshark_path() -> str | None:
    return shutil.which("tshark")


def _jailed(argv: list[str], d: Path, work: str) -> list[str]:
    from . import sandbox
    jailed = sandbox.jail_argv(argv, work, ro_binds=(str(d),))
    if jailed is None:
        raise CaptureError("bubblewrap is missing: captures are only read inside "
                           "the sandbox (Settings › General › System packages)")
    return jailed


def _run(tool: str, cap_id: str, args: list[str], *, rsa_pem: str = "",
         decrypt: bool = True) -> str:
    d = cap_dir(cap_id)
    exe = shutil.which(tool)
    if exe is None:
        raise CaptureError("tshark is not installed on this node: install it from "
                           "Settings › General › System packages")
    with tempfile.TemporaryDirectory(prefix="satom-cap-") as work:
        argv = [exe]
        if tool == "tshark":
            argv += ["-n", "-r", str(d / PCAP)]
            if decrypt and (d / KEYLOG).is_file():
                argv += ["-o", "tls.keylog_file:%s" % (d / KEYLOG)]
            if decrypt and rsa_pem:
                kp = Path(work) / "key.pem"
                kp.touch(mode=0o600)
                kp.write_text(rsa_pem)
                argv += ["-o", 'uat:rsa_keys:"%s",""' % kp]
        argv += args
        env = {"PATH": "/usr/bin:/bin", "HOME": work, "LANG": "C.UTF-8"}
        try:
            p = subprocess.run(_jailed(argv, d, work), capture_output=True, text=True,
                               errors="replace", timeout=TSHARK_TIMEOUT, env=env, cwd=work)
        except subprocess.TimeoutExpired:
            raise CaptureError("tshark took longer than %d s — narrow the filter"
                               % TSHARK_TIMEOUT) from None
    if p.returncode != 0:
        err = "\n".join(l for l in p.stderr.splitlines()
                        if l.strip() and "Running as user" not in l)
        raise CaptureError(err[:600] or "tshark failed (exit %d)" % p.returncode)
    return p.stdout


def check_filter(dfilter: str) -> str:
    dfilter = (dfilter or "").strip()
    if len(dfilter) > MAX_FILTER or re.search(r"[\x00-\x1f\x7f]", dfilter):
        raise CaptureError("display filter: one line, up to %d characters" % MAX_FILTER)
    return dfilter


def packets(cap_id: str, dfilter: str = "", *, rsa_pem: str = "") -> list[dict]:
    args = ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for f in FIELDS:
        args += ["-e", f]
    dfilter = check_filter(dfilter)
    if dfilter:
        args += ["-Y", dfilter]
    rows = []
    for line in _run("tshark", cap_id, args, rsa_pem=rsa_pem).splitlines():
        c = line.split("\t")
        if len(c) < len(FIELDS) or not c[0].isdigit():
            continue
        rows.append({"no": int(c[0]), "time": c[1][:10], "src": c[2], "dst": c[3],
                     "proto": c[4], "len": c[5], "stream": c[6], "info": c[7]})
    return rows


def detail(cap_id: str, frame: int, *, rsa_pem: str = "") -> str:
    return _run("tshark", cap_id, ["-Y", "frame.number == %d" % int(frame), "-V", "-x"],
                rsa_pem=rsa_pem)


def follow(cap_id: str, stream: int, proto: str = "tcp", *, rsa_pem: str = "") -> dict:
    """``{"nodes": [client, server], "chunks": [{"side": 0|1, "text": str}]}``."""
    if proto not in FOLLOW_PROTOCOLS:
        raise CaptureError("follow: tcp, tls or http")
    out = _run("tshark", cap_id, ["-q", "-z", "follow,%s,raw,%d" % (proto, int(stream))],
               rsa_pem=rsa_pem)
    return parse_follow(out)


_RAW_SEGMENT = re.compile(r"^(\t?)((?:[0-9a-fA-F]{2})+)$")
_NON_PRINTABLE = re.compile("[^\t\n\r\x20-\x7e -￼]")


def parse_follow(out: str) -> dict:
    """tshark ``-z follow,…,raw`` -> nodes + chunks.

    Raw mode prints each segment as ONE hex line, the server's (node 1)
    indented with a tab: no payload text can be mistaken for structure, which
    the ascii mode's byte-count headers allowed. Consecutive segments of the
    same side are joined into one chunk.
    """
    nodes, chunks = [], []
    for line in out.split("\n"):
        if line.startswith("Node "):
            nodes.append(line.split(": ", 1)[-1])
            continue
        m = _RAW_SEGMENT.match(line)
        if not (m and nodes):
            continue
        side = 1 if m.group(1) else 0
        # Non-printable bytes as '.', like Wireshark: encrypted payload stays readable as noise.
        text = _NON_PRINTABLE.sub(".", bytes.fromhex(m.group(2)).decode("utf-8", "replace"))
        if chunks and chunks[-1]["side"] == side:
            chunks[-1]["text"] += text
        else:
            chunks.append({"side": side, "text": text})
    return {"nodes": nodes, "chunks": chunks}


def tls_sessions(cap_id: str) -> list[dict]:
    """Per TCP stream with a ServerHello: the cipher suite and whether a
    server private key can decrypt it (RSA key exchange, TLS 1.2 or older)."""
    out = _run("tshark", cap_id, ["-Y", "tls.handshake.type == 2", "-T", "fields",
                                  "-E", "separator=/t", "-E", "occurrence=f",
                                  "-e", "tcp.stream", "-e", "tls.handshake.ciphersuite",
                                  "-e", "tls.handshake.extensions.supported_version"],
               decrypt=False)
    seen, rows = set(), []
    for line in out.splitlines():
        c = (line.split("\t") + ["", "", ""])[:3]
        if not c[0].isdigit() or c[0] in seen:
            continue
        seen.add(c[0])
        try:
            suite = int(c[1], 0)
        except ValueError:
            continue
        tls13 = c[2].strip().lower() in ("0x0304", "0x00000304", "772")
        rows.append({"stream": int(c[0]), "suite": "0x%04X" % suite,
                     "tls13": tls13, "rsa": suite in RSA_KEX and not tls13})
    return rows


def pcapng_with_keys(cap_id: str) -> bytes:
    """The capture with the probe's session keys embedded (pcapng DSB), so any
    Wireshark opens it decrypted. Only probe keys: a private key never leaves."""
    d = cap_dir(cap_id)
    if not (d / KEYLOG).is_file():
        raise CaptureError("this capture has no probe session keys")
    exe = shutil.which("editcap")
    if exe is None:
        raise CaptureError("editcap (installed with tshark) is missing on this node")
    with tempfile.TemporaryDirectory(prefix="satom-cap-") as work:
        out = Path(work) / "capture.pcapng"
        argv = [exe, "--inject-secrets", "tls,%s" % (d / KEYLOG), str(d / PCAP), str(out)]
        p = subprocess.run(_jailed(argv, d, work), capture_output=True, text=True,
                           timeout=TSHARK_TIMEOUT, env={"PATH": "/usr/bin:/bin", "HOME": work},
                           cwd=work)
        if p.returncode != 0 or not out.is_file():
            raise CaptureError((p.stderr or "editcap failed")[:400])
        return out.read_bytes()
