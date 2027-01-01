"""Screenshot of a web page for Monitoring › Service checks.

Operator request 2026-11-17: "monitoring of a web page with its screenshot" —
the base is the Power Panel's Web Monitor (Playwright + /usr/bin/chromium,
1366×768, full page). SATOM takes the same picture WITHOUT a new Python
dependency: the Chromium binary's own headless mode
(``--headless=new --screenshot``), wrapped in bubblewrap.

Why the sandbox: the page is whatever the operator typed, rendered from the
management network. bwrap gives the browser the system directories read-only (the same
list as :mod:`sandbox`: no /opt, /var, /home or /root, so no SATOM data or
secrets), private /tmp and /run, and its own process session that dies with
the caller; only the output directory is writable. Chromium's own
namespace sandbox cannot start inside an unprivileged LXC, so it runs with
``--no-sandbox`` INSIDE bwrap — the boundary is bwrap's.

The certificate is not judged here (SI-0044): the probe already did, against
SATOM's trust store, which Chromium does not read. A site signed by the
company's own CA was "up" in the check and refused by the browser.

What it does not do: authorise the URL. The caller does that (net_guard) before
calling :func:`capture`; sub-resources the page pulls are the page's business,
exactly as in an operator's own browser. The cloud metadata name is refused at
the resolver all the same (``--host-resolver-rules``).

No browser on the node → :func:`capture` says so and the check still runs; the
page shows how to add one.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from .sandbox import _ETC_RO, ROOT_DIRS, root_dirs_argv

#: Same viewport as the Power Panel's Web Monitor.
WIDTH, HEIGHT = 1366, 768
#: Candidates, most specific first.
BROWSERS = ("chromium", "chromium-browser", "google-chrome-stable", "google-chrome",
            "chrome-headless-shell", "headless_shell")
#: Never resolvable from the screenshot browser: cloud instance metadata, and the
#: time and update servers Chromium calls by itself from the management network.
RESOLVER_RULES = ("MAP metadata.google.internal ~NOTFOUND, "
                  "MAP metadata ~NOTFOUND, MAP instance-data ~NOTFOUND, "
                  "MAP clients2.google.com ~NOTFOUND, MAP update.googleapis.com ~NOTFOUND")
#: Hard ceiling on the first attempt, whatever the check's timeout says.
MAX_SECONDS = 45
#: Start-up and picture, on top of the time the page gets to load.
_OVERHEAD_S = 10
#: What the page gets in each further attempt, see :func:`capture`.
_RETRY_S = 5
#: A PNG larger than this is not kept (a runaway page).
MAX_BYTES = 8 * 1024 * 1024
INSTALL_HINT = ("no Chromium on this node: screenshots are off. Install it from "
                "Settings › General › System packages (RHEL needs the EPEL repository, "
                "SLES the Package Hub module)")
FONTS_HINT = ("no text font on this node: pages are photographed without their text, or not at all. "
              "Debian/Ubuntu: apt install fonts-liberation · RHEL: dnf install liberation-fonts · "
              "SLES/openSUSE: zypper install liberation-fonts")
LIBCXX_HINT = ("the browser cannot start: the C++ library (libc++) of this node is older than the one "
               "Chromium was built with. SLES/openSUSE: zypper install --allow-vendor-change libc++1 libc++abi1")
#: SUSE's chromium package does not declare the libc++ version it needs.
_OLD_LIBCXX = re.compile(r"undefined symbol: _ZNK?St3__1")
OUTSIDE_HINT = ("the sandbox cannot show the browser at %s: screenshots are off. Install the "
                "chromium package, or keep the browser in a directory of its own under /opt")
#: What the browser reads from /etc besides name resolution and CA files.
_ETC_BROWSER = ("/etc/fonts", "/etc/alternatives", "/etc/ld.so.cache",
                "/etc/chromium", "/etc/chromium.d")
#: Chromium's own "this page could not be opened" page. Some versions (147 on
#: Leap 15.6) save its picture and exit 0; others (156) take none.
_ERROR_PAGE = b'id="main-frame-error"'
_ERROR_CODE = re.compile(r'"errorCode":"(\w+)"|net::(ERR_\w+)')
#: The document before anything arrived: loading was stopped, the picture is blank.
_BLANK_PAGE = b"<html><head></head><body></body></html>"
#: The network log of the second attempt: read when it fails, never kept.
_NETLOG = "net.json"
_NETLOG_BYTES = 32 * 1024 * 1024
#: Its steps in the order that explains a wait: the certificate check runs inside
#: the TLS handshake and opens connections of its own.
_WAITS = (("CERT_VERIFIER_JOB", "the certificate check"), ("HOST_RESOLVER_MANAGER_JOB", "the DNS name"),
          ("TCP_CONNECT", "the connection"), ("SSL_CONNECT", "the TLS handshake"))
#: How much of the page's DOM is searched for it (the error page is ~250 KB).
_DOM_BYTES = 1024 * 1024


def find_browser() -> str | None:
    for name in BROWSERS:
        path = shutil.which(name)
        if path:
            return path
    return None


def _own_dir(browser: str) -> str | None:
    """The directory to add to the jail for a browser outside the system ones (a
    download unpacked in /opt, usually linked from /usr/bin): '' when none is
    needed, None when it may not be added: not the browser's own directory
    (Chromium keeps icudtl.dat beside itself), or one that holds SATOM."""
    home = os.path.dirname(os.path.realpath(browser))
    if any((home + "/").startswith("/%s/" % d) for d in ("usr", "opt/google", *ROOT_DIRS)):
        return ""
    satom = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if (satom + "/").startswith(home.rstrip("/") + "/") \
            or not os.path.isfile(os.path.join(home, "icudtl.dat")):
        return None
    return home


def _has_fonts() -> bool:
    """False only when fontconfig says there is no font for Latin text. SUSE's
    chromium package brings none, and with no font at all it aborts (147)."""
    fc = shutil.which("fc-list")
    if not fc:
        return True
    try:
        p = subprocess.run([fc, ":lang=en", "family"], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return True
    return p.returncode != 0 or bool(p.stdout.strip())


def available() -> dict:
    """``{"ok": bool, "browser": path|None, "sandbox": bool, "hint": str}``.

    ``hint`` can be set with ``ok`` True: no text font, see FONTS_HINT."""
    b = find_browser()
    sb = shutil.which("bwrap") is not None
    hint = "" if (b and sb) else (INSTALL_HINT if not b else
                                  "bubblewrap (bwrap) is missing: screenshots are off")
    ok = not hint
    if ok and _own_dir(b) is None:
        ok, hint = False, OUTSIDE_HINT % os.path.realpath(b)
    if not hint and not _has_fonts():
        hint = FONTS_HINT
    return {"ok": ok, "browser": b, "sandbox": sb, "hint": hint}


def _spki(host: str, port: int) -> str:
    """The fingerprint Chromium knows a server's certificate by. A listed one is
    accepted without building its chain (TLS 1.2, as the browser will ask)."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from .service_probes import _lenient_context
    with socket.create_connection((host, port), timeout=5) as raw, \
            _lenient_context(max_tls12=True).wrap_socket(raw, server_hostname=host) as tls:
        key = x509.load_der_x509_certificate(tls.getpeercert(True) or b"").public_key()
    return base64.b64encode(hashlib.sha256(key.public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).digest()).decode()


def _as_the_probe(url: str) -> list[str]:
    """Flags that make Chromium connect the way the probe does (SI-0044).

    The check is up and the browser gets nothing when something on the way silently
    drops what only a browser does. Each of these was reproduced: a TLS 1.3 hello
    too big for one packet (post-quantum key), HTTP/2, http:// tried as https://
    first, the HeadlessChrome name, DNS servers that only the node's own cache can
    do without (also for a redirect's host), and the download of an internal CA's
    certificate from the address the site's certificate names."""
    from . import service_probes as sp
    from .service_checks import guard
    hops = [url]
    try:
        hops += [r["location"] for r in sp._http_fetch(
            url, "GET", sp._Deadline(_RETRY_S), guard, read_body=False)["redirects"]]
    except sp._Down as exc:
        hops += [r["location"] for r in exc.detail.get("redirects") or []]
    except (sp._Refused, OSError, ValueError):
        pass
    rules, pins = [RESOLVER_RULES], []
    for hop in dict.fromkeys(hops):
        try:
            u = urlsplit(hop)
            port = u.port or (443 if u.scheme == "https" else 80)
            ip = socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)[0][4][0]
            rules.append("MAP %s %s" % (u.hostname, "[%s]" % ip if ":" in ip else ip))
            if u.scheme == "https":
                pins.append(_spki(u.hostname or "", port))
        except (OSError, ValueError):
            continue
    # The last --host-resolver-rules wins over command()'s.
    return ["--ssl-version-max=tls1.2", "--disable-http2", "--user-agent=" + sp._USER_AGENT,
            "--disable-features=HttpsUpgrades,HttpsFirstModeIncognito,HttpsFirstBalancedMode",
            "--host-resolver-rules=" + ", ".join(rules),
            *(["--ignore-certificate-errors-spki-list=" + ",".join(pins)] if pins else []),
            "--log-net-log=/tmp/out/" + _NETLOG]


def _waiting_for(netlog: str) -> str:
    """What the browser was waiting for when loading was stopped, from its own
    network log: the difference between a guess and a diagnosis."""
    try:
        with open(netlog, encoding="utf-8", errors="replace") as fh:
            log = json.loads(fh.read(_NETLOG_BYTES))
        names = {v: k for k, v in log["constants"]["logEventTypes"].items()}
        begun, slow = {}, []
        for e in log["events"]:
            key = (e["source"]["id"], e["type"])
            if e["phase"] == 1:
                begun[key] = e
            elif e["phase"] == 2 and key in begun:
                slow.append((begun.pop(key), int(e["time"])))
        end = int(log["events"][-1]["time"])
        slow += [(e, end) for e in begun.values()]
        steps = [(names.get(e["type"], ""), e.get("params") or {})
                 for e, t in slow if t - int(e["time"]) >= 1000]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return "no answer"
    urls = [(p.get("request_type") == "main frame", urlsplit(str(p.get("url") or "")))
            for n, p in steps if n == "URL_REQUEST_START_JOB"]
    page = next((u for main, u in urls if main), None)
    if page is None:
        return "it has no content"
    step = next((text for name, text in _WAITS if any(n == name for n, _ in steps)), "the answer")
    # Never the query: it can carry a token.
    also = ["%s://%s%s" % (u.scheme, u.netloc, u.path) for main, u in urls if not main][:2]
    return "no answer, the browser was waiting for %s of %s://%s%s" % (
        step, page.scheme, page.netloc, " (and for %s)" % ", ".join(also) if also else "")


def command(browser: str, url: str, out_dir: str, out_name: str, *,
            budget_ms: int, stop_ms: int, extra: list[str] | None = None) -> list[str]:
    """The bwrap + Chromium argv (separate so the tests can pin it).

    ``stop_ms``: stop loading then and photograph what is there. Without it one
    blocked CDN file means no picture. ``budget_ms`` (0 = off) fast-forwards the
    page's timers, so a page drawn by script is not photographed empty."""
    etc: list[str] = []
    for path in _ETC_RO + _ETC_BROWSER:
        # Per file, not /etc whole: bwrap follows /etc/resolv.conf when it is a
        # link into /run (SUSE netconfig, systemd-resolved), which is hidden below.
        etc += ["--ro-bind-try", path, path]
    own = _own_dir(browser)
    if own:
        browser = os.path.realpath(browser)
    argv = [
        "bwrap",
        "--unshare-all", "--share-net",          # its own namespaces, but the network
        "--die-with-parent", "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp/home",
        "--setenv", "LANG", "C.UTF-8",
        "--ro-bind", "/usr", "/usr", *root_dirs_argv(), *etc,
        "--ro-bind-try", "/opt/google", "/opt/google",   # google-chrome lives there
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--tmpfs", "/run",
        "--tmpfs", "/var/tmp",
        *(["--ro-bind", own, own] if own else []),
        "--dir", "/tmp/home",
        # The ONLY writable path that persists.
        "--bind", out_dir, "/tmp/out",
        "--chdir", "/tmp",
        browser,
        "--headless=new", "--no-sandbox", "--disable-gpu",
        "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
        "--disable-extensions", "--disable-sync", "--disable-background-networking",
        "--mute-audio", "--hide-scrollbars", "--incognito",
        "--user-data-dir=/tmp/profile",
        "--window-size=%d,%d" % (WIDTH, HEIGHT),
        "--timeout=%d" % stop_ms,
        *(["--virtual-time-budget=%d" % budget_ms] if budget_ms else []),
        "--host-resolver-rules=%s" % RESOLVER_RULES,
        "--screenshot=/tmp/out/%s" % out_name,
        "--dump-dom",                             # to recognise the browser's error page
        "--ignore-certificate-errors",            # the probe judges it, see above
        *(extra or []),
        url,
    ]
    return argv


def _browse(argv: list[str], limit: float) -> tuple[int | None, str, str, bytes]:
    """``(exit code, error, end of the log, DOM)``; the code is None when the
    browser was still busy after ``limit`` seconds and was killed."""
    rc: int | None
    err = ""
    with tempfile.TemporaryFile() as log, tempfile.TemporaryFile() as page:
        try:
            proc = subprocess.Popen(argv, stdout=page, stderr=log, stdin=subprocess.DEVNULL,
                                    start_new_session=True)
            try:
                rc = proc.wait(timeout=limit)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
                rc, err = None, "the page did not finish rendering within %d s" % int(limit)
        except OSError as exc:
            rc, err = -1, "could not start the browser: %s" % exc
        log.seek(0)
        tail = log.read()[-600:].decode("utf-8", "replace")
        page.seek(0)
        return rc, err, tail, page.read(_DOM_BYTES)


def _drop(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def capture(url: str, out_dir: str, *, timeout: float = 20.0) -> dict:
    """Take the screenshot into ``out_dir``.

    A page that keeps a request open (long poll, event stream) never lets the
    fast-forwarded clock end, so a killed first attempt is followed by a short
    one on the real clock. A page that sent nothing is asked for once more the way
    the probe does, see :func:`_as_the_probe`.

    Returns ``{"ok", "file", "bytes", "took_ms", "error"}`` — ``file`` is the
    name inside ``out_dir``. Never raises for a page that misbehaves.
    """
    av = available()
    if not av["ok"]:
        return {"ok": False, "file": "", "bytes": 0, "took_ms": 0, "error": av["hint"]}
    if not (url.startswith("http://") or url.startswith("https://")):
        return {"ok": False, "file": "", "bytes": 0, "took_ms": 0,
                "error": "only http:// and https:// pages can be photographed"}
    os.makedirs(out_dir, exist_ok=True)
    name = "shot-%d.png" % int(time.time() * 1000)
    load_s = max(2.0, min(float(timeout), MAX_SECONDS - _OVERHEAD_S))
    started = time.monotonic()
    stop_s, budget_s = load_s, min(load_s, 15.0)
    extra: list[str] = []
    empty = ""
    while True:
        rc, err, tail, dom = _browse(
            command(av["browser"], url, out_dir, name, budget_ms=int(budget_s * 1000),
                    stop_ms=int(stop_s * 1000), extra=extra), stop_s + _OVERHEAD_S)
        blank = dom.strip() == _BLANK_PAGE
        if rc is None and budget_s:
            budget_s = 0
        elif rc is not None and blank and not extra:
            empty = "the page was still empty after %d s" % int(stop_s)
            extra = _as_the_probe(url)
        else:
            break
        stop_s = min(load_s, _RETRY_S)
    took = int((time.monotonic() - started) * 1000)
    path = os.path.join(out_dir, name)
    error_page = _ERROR_PAGE in dom
    if (error_page or blank) and os.path.exists(path):
        os.remove(path)
    size = os.path.getsize(path) if os.path.exists(path) else 0
    if size and size <= MAX_BYTES:
        _drop(os.path.join(out_dir, _NETLOG))
        return {"ok": True, "file": name, "bytes": size, "took_ms": took, "error": ""}
    if size > MAX_BYTES:
        os.remove(path)
        err = "the screenshot was larger than %d MiB and was dropped" % (MAX_BYTES // 1048576)
    code = _ERROR_CODE.search((dom.decode("utf-8", "replace") if error_page else "") + tail)
    if not err and (error_page or code):
        err = "the browser could not open the page (%s)" % (
            (code.group(1) or code.group(2)) if code else "no reason given")
    if not err and blank:
        err = _waiting_for(os.path.join(out_dir, _NETLOG))
    if not err and _OLD_LIBCXX.search(tail):
        err = LIBCXX_HINT
    if not err:
        err = av["hint"]
    if not err:
        last = [ln for ln in tail.splitlines() if ln.strip()][-1:] or ["no output"]
        err = "the browser exited %s without a picture (%s)" % (rc, last[0][:200])
    if empty:
        err = "%s; asking again the way the check does: %s" % (empty, err)
    _drop(os.path.join(out_dir, _NETLOG))
    return {"ok": False, "file": "", "bytes": 0, "took_ms": took, "error": err}
