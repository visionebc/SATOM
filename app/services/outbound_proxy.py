"""Outbound HTTP(S) proxy: how SATOM reaches the Internet from a network that
only lets traffic out through a proxy.

Set in Settings > System > General > Outbound proxy, stored in ``app_settings``
(replicated to the standby) and read by every process with a RESOLVE_TTL_S
cache. The same feature, rules and wording as VEYRS (owner request 2026-12-22).

Why not HTTPS_PROXY in the environment: it needs a file edit and a restart on
every node, and NO_PROXY knows names and single addresses but not CIDR ranges,
so "keep 10.0.0.0/8 direct" was impossible. The decision is made here, per
request.

Rules, in order (``bypasses``):
  1. not enabled             -> nothing from here: the process environment, if
                                it defines a proxy, applies exactly as before;
  2. a fixed exception       -> direct, and no setting changes it (owner
                                request 2026-12-22): loopback, link-local and
                                the hosts of ``fixed_hosts``;
  3. host in the bypass list -> direct. Entries: a host name, a domain (it
                                covers its subdomains), an IP or a CIDR range;
  4. ``bypass_private`` and the host is private, unique-local or a
     single-label name       -> direct;
  5. everything else         -> through the proxy.
No DNS lookup is made (but for the vault, see ``fixed_hosts``): a public-looking
name that resolves to an internal address goes through the proxy unless its
domain is listed.

NEVER here, always direct: managed appliances and hypervisors (one added by
name must not stop syncing because a proxy was set), the HA peer, this node's
own services and the service checks, which measure the path from this node.
``tests/test_outbound_proxy.py`` holds that list and fails on a new HTTP client
that is in neither group.

Processes without a database (the Script Library and Diagram runners) get the
setting with each request: ``wire()`` on the web side, ``install()`` there.
"""
from __future__ import annotations

import io
import ipaddress
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

log = logging.getLogger(__name__)

SETTINGS_KEY = "outbound_proxy"
RESOLVE_TTL_S = 30.0
MAX_BYPASS = 200
#: Offered by the Test when no address is typed: the update feed's host, the
#: first thing that fails behind a closed firewall.
DEFAULT_TEST_URL = "https://raw.githubusercontent.com/"

_HOST_RE = re.compile(r"^\.?(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)"
                      r"(\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)*\.?$")

#: What "private" means for routing. Explicit on purpose: ``is_private`` of the
#: ipaddress module also covers the documentation and benchmarking ranges.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918
    "100.64.0.0/10",                                    # carrier-grade NAT
    "fc00::/7",                                         # unique-local
))
#: Only ever this node or its link: a proxy would reach something else.
_LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10"))

#: Request extension: "this address was already judged, connect to it". Set by
#: a caller that resolved and pinned the name itself (studio_http).
DIRECT = "satom_direct"

_lock = threading.Lock()
_resolved: "tuple[float, ProxyConfig | None] | None" = None
_UNSET = object()
_installed: Any = _UNSET
#: The app this process serves, for callers without an app context (a job, a
#: stream thread). An active context always wins; see trust_store._APP.
_APP = None


def init_app(app) -> None:
    global _APP
    _APP = app


class ProxyConfigError(ValueError):
    """The submitted setting cannot be used; the message says why."""


@dataclass(frozen=True)
class ProxyConfig:
    url: str
    username: str = ""
    password: str = ""
    bypass: tuple = ()
    bypass_private: bool = True
    #: Exact hosts that are direct whatever the operator sets (``fixed_hosts``).
    fixed: tuple = ()

    def __post_init__(self):
        nets, names = [], []
        for item in self.bypass:
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                names.append(item.strip(".").lower())
        object.__setattr__(self, "_nets", tuple(nets))
        object.__setattr__(self, "_names", tuple(names))

    def proxy(self):
        import httpx
        # An https:// proxy is itself verified against the trust store.
        ctx = None
        if self.url.startswith("https://"):
            from . import trust_store
            ctx = trust_store.ssl_context()
        return httpx.Proxy(self.url, ssl_context=ctx,
                           auth=(self.username, self.password) if self.username else None)

    def full_url(self) -> str:
        """With the credentials: for a child process's environment only."""
        if not self.username:
            return self.url
        scheme, rest = self.url.split("://", 1)
        return "%s://%s:%s@%s" % (scheme, quote(self.username, safe=""),
                                  quote(self.password, safe=""), rest)


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

def normalise_url(raw: "str | None") -> str:
    value = (raw or "").strip()
    if not value:
        raise ProxyConfigError("the proxy address is required, e.g. http://proxy.example.com:8080")
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ProxyConfigError(f"not a valid proxy address: {exc}") from None
    if parts.scheme not in ("http", "https"):
        raise ProxyConfigError("the proxy address must start with http:// or https:// "
                               "(SOCKS proxies are not supported)")
    if parts.username or parts.password:
        raise ProxyConfigError("put the user name and password in their own fields, not in the address")
    host = parts.hostname or ""
    if not host:
        raise ProxyConfigError("the proxy address has no host name")
    if not is_address(host) and not _HOST_RE.match(host):
        raise ProxyConfigError(f"not a valid proxy host name: {host!r}")
    if not port:
        raise ProxyConfigError("the proxy address needs a port, e.g. :8080 or :3128")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ProxyConfigError("the proxy address takes no path: scheme, host and port only")
    return f"{parts.scheme}://{f'[{host}]' if ':' in host else host}:{port}"


def normalise_bypass(entries) -> list[str]:
    out: list[str] = []
    for raw in entries or []:
        for item in re.split(r"[\s,;]+", str(raw or "")):
            item = item.strip().lower()
            if not item:
                continue
            if item == "*":
                raise ProxyConfigError('"*" would send nothing through the proxy: switch the proxy off instead')
            if "://" in item:
                item = urlsplit(item).hostname or ""
            if item.startswith("*."):
                item = item[1:]
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                if not _HOST_RE.match(item):
                    raise ProxyConfigError(
                        f"not a host name, domain, IP address or CIDR range: {item!r}") from None
            if item not in out:
                out.append(item)
    if len(out) > MAX_BYPASS:
        raise ProxyConfigError(f"at most {MAX_BYPASS} bypass entries")
    return out


# ---------------------------------------------------------------------------
# the decision
# ---------------------------------------------------------------------------

def is_address(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def bypasses(cfg: ProxyConfig, host: str) -> bool:
    """True when ``host`` must be reached directly, not through the proxy."""
    h = (host or "").strip("[]").rstrip(".").lower()
    if not h or h == "localhost" or h.endswith(".localhost"):
        return True
    if is_address(h):
        addr = ipaddress.ip_address(h)
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if str(addr) in cfg.fixed or any(addr in net for net in (*_LOCAL_NETS, *cfg._nets)):
            return True
        return cfg.bypass_private and any(addr in net for net in _PRIVATE_NETS)
    if h in cfg.fixed or any(h == n or h.endswith("." + n) for n in cfg._names):
        return True
    return cfg.bypass_private and "." not in h


def _resolves_private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    ips = [ipaddress.ip_address(str(i[4][0]).split("%", 1)[0]) for i in infos]
    return bool(ips) and all(any(ip in net for net in (*_PRIVATE_NETS, *_LOCAL_NETS)) for ip in ips)


def fixed_hosts() -> "dict[str, list[str]]":
    """What SATOM itself knows must be direct, by kind. Needs an app context.

    Also reached by name through a Studio or script connection, which cannot
    tell that the host is an appliance. The vault is here only when its address
    is internal: losing it locks every stored credential, but a hosted vault
    may be reachable only through the proxy. That one is resolved."""
    from ..extensions import db
    from ..models import Appliance
    from ..models_provision import HypervisorTarget
    from . import secret_backend, self_update

    vault = ""
    try:
        vault = urlsplit(secret_backend.config().get("addr") or "").hostname or ""
    except ValueError:
        pass
    found = {
        "appliances": [h for h, in db.session.query(Appliance.host)],
        "hypervisors": [h for h, in db.session.query(HypervisorTarget.host)],
        "nodes": [n.get("host") for n in self_update._nodes_raw() if isinstance(n, dict)],
        "vault": [vault] if vault and _resolves_private(vault) else [],
    }
    return {k: sorted({_plain(h) for h in v if h} - {""}) for k, v in found.items()}


def _plain(host: str) -> str:
    """A stored host as ``bypasses`` compares it: lower case, no scheme, port,
    brackets or final dot."""
    h = str(host).strip().lower()
    if is_address(h):
        return str(ipaddress.ip_address(h.strip("[]")))
    try:
        return (urlsplit(h if "://" in h else "//" + h).hostname or "").rstrip(".")
    except ValueError:
        return ""


def build(value: "dict | None") -> "ProxyConfig | None":
    """The stored JSON as a usable config, or None when the proxy is off."""
    value = value or {}
    if not value.get("enabled") or not value.get("url"):
        return None
    password = ""
    if value.get("password"):
        from .encryption import decrypt
        try:
            password = decrypt(value["password"])
        except Exception:  # noqa: BLE001 -- another FERNET_KEY
            raise ProxyConfigError("the stored proxy password cannot be read on this node: "
                                   "type it again") from None
    return ProxyConfig(url=value["url"], username=value.get("username") or "", password=password,
                       bypass=tuple(value.get("bypass") or ()),
                       bypass_private=bool(value.get("bypass_private", True)),
                       fixed=tuple(h for hosts in fixed_hosts().values() for h in hosts))


def _stored() -> dict:
    from .settings_store import get_json
    value = get_json(SETTINGS_KEY, {})
    return value if isinstance(value, dict) else {}


def _read() -> "ProxyConfig | None":
    from flask import has_app_context
    if has_app_context():
        return build(_stored())
    with _APP.app_context():
        return build(_stored())


def current() -> "ProxyConfig | None":
    """The proxy in force on this node, or None. Never raises: a setting that
    cannot be read means "no proxy from here" (and is not cached)."""
    global _resolved
    if _installed is not _UNSET:
        return _installed
    if _APP is None:                    # no database in this process
        return None
    now = time.monotonic()
    cached = _resolved
    if cached is not None and (now - cached[0]) < RESOLVE_TTL_S:
        return cached[1]
    try:
        value = _read()
    except Exception as exc:  # noqa: BLE001 - must never break an outbound call
        log.warning("outbound proxy setting unreadable, connecting without it: %s", exc)
        return None
    with _lock:
        _resolved = (now, value)
    return value


def invalidate() -> None:
    """Make the next client of THIS process re-read the setting; the others
    pick a change up within RESOLVE_TTL_S."""
    global _resolved
    with _lock:
        _resolved = None


def proxied(host: "str | None") -> bool:
    """True when a request to ``host`` leaves through the proxy."""
    cfg = current()
    return cfg is not None and not bypasses(cfg, host or "")


def wire() -> "dict | None":
    """The setting for a runner without a database. Holds the password: only
    for a 0600 request file the runner consumes."""
    cfg = current()
    return None if cfg is None else {
        "url": cfg.url, "username": cfg.username, "password": cfg.password,
        "bypass": list(cfg.bypass), "bypass_private": cfg.bypass_private,
        "fixed": list(cfg.fixed)}


def install(value: Any) -> None:
    """The other end of :func:`wire`: from now on this process uses ``value``."""
    global _installed
    _installed = ProxyConfig(
        url=str(value["url"]), username=str(value.get("username") or ""),
        password=str(value.get("password") or ""), bypass=tuple(value.get("bypass") or ()),
        bypass_private=bool(value.get("bypass_private", True)),
        fixed=tuple(value.get("fixed") or ()),
    ) if isinstance(value, dict) and value.get("url") else None


# ---------------------------------------------------------------------------
# what the HTTP clients use
# ---------------------------------------------------------------------------

class RoutingTransport:
    """An httpx transport that sends each request through the proxy or
    directly, per ``bypasses``. A redirect is a new request: decided again."""

    def __init__(self, cfg: ProxyConfig, verify: Any = True) -> None:
        import httpx
        self.cfg = cfg
        self._direct = httpx.HTTPTransport(verify=verify, trust_env=False)
        self._via = httpx.HTTPTransport(verify=verify, trust_env=False, proxy=cfg.proxy())

    def handle_request(self, request):
        direct = request.extensions.get(DIRECT) or bypasses(self.cfg, request.url.host)
        return (self._direct if direct else self._via).handle_request(request)

    def close(self) -> None:
        self._direct.close()
        self._via.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def client_kwargs(verify: Any = True, transport: Any = None, *,
                  cfg: "ProxyConfig | None" = None) -> dict:
    """What an ``httpx.Client(...)`` takes in place of ``verify=``. A transport
    handed in by the caller (a test's mock) is kept untouched."""
    if transport is not None:
        return {"transport": transport, "verify": verify}
    cfg = cfg if cfg is not None else current()
    return {"verify": verify} if cfg is None else {"transport": RoutingTransport(cfg, verify)}


def call_kwargs(url: str) -> dict:
    """What a one-shot ``httpx.get/post/request/stream`` adds. Nothing when the
    proxy is off; a bypassed host ignores the environment's proxy too."""
    cfg = current()
    if cfg is None:
        return {}
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return {}
    return {"trust_env": False} if bypasses(cfg, host) else {"proxy": cfg.proxy()}


class _Answer:
    """What a urllib caller reads off a response."""

    def __init__(self, client, resp) -> None:
        self._client, self._resp = client, resp
        self._chunks, self._buf = resp.iter_bytes(), b""
        self.status, self.url, self.headers = resp.status_code, str(resp.url), resp.headers

    def getcode(self) -> int:
        return self.status

    def read(self, n: "int | None" = -1) -> bytes:
        import httpx
        everything = n is None or n < 0
        parts, size = [self._buf], len(self._buf)
        try:
            while everything or size < n:
                chunk = next(self._chunks, None)
                if chunk is None:
                    break
                parts.append(chunk)
                size += len(chunk)
        except httpx.HTTPError as exc:
            raise urllib.error.URLError(str(exc) or type(exc).__name__) from exc
        data = b"".join(parts)
        cut = len(data) if everything else n
        self._buf = data[cut:]
        return data[:cut]

    def close(self) -> None:
        self._resp.close()
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def urlopen(req, *, timeout: float, context, redirects: bool = True, https_only: bool = False):
    """``urllib.request.urlopen`` that honours the setting, with urllib's own
    exceptions. Off: urllib itself. On: httpx, because urllib cannot speak TLS
    to an https:// proxy."""
    cfg = current()
    if cfg is None:
        return urllib.request.urlopen(req, timeout=timeout, context=context)
    import httpx
    if isinstance(req, str):
        req = urllib.request.Request(req)

    def check(request) -> None:
        if https_only and request.url.scheme != "https":
            raise httpx.UnsupportedProtocol("refusing a redirect away from HTTPS: %s" % request.url)

    client = httpx.Client(timeout=timeout, follow_redirects=redirects,
                          event_hooks={"request": [check]}, **client_kwargs(context, cfg=cfg))
    try:
        resp = client.send(client.build_request(
            req.get_method(), req.full_url, content=req.data,
            headers={"Accept-Encoding": "identity", **dict(req.header_items())}), stream=True)
        answer = _Answer(client, resp)
        if not 200 <= resp.status_code < 300:
            raise urllib.error.HTTPError(answer.url, resp.status_code, resp.reason_phrase,
                                         resp.headers, io.BytesIO(answer.read(1024 * 1024)))
        return answer
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        client.close()
        raise urllib.error.URLError(str(exc) or type(exc).__name__) from exc
    except BaseException:
        client.close()
        raise


def child_url(url: str) -> str:
    """The proxy, credentials included, a child process needs to reach ``url``;
    '' = none. For its environment or a 0600 request, never its arguments."""
    cfg = current()
    return cfg.full_url() if cfg is not None and proxied(urlsplit(url).hostname) else ""


def child_env(url: "str | None" = None) -> "tuple[dict, list[str]]":
    """``(environment, secrets to redact)`` for a child process. With ``url``
    (git) the decision for that host is made here; without one (an ACME client
    goes to several hosts) the rules travel as NO_PROXY. Empty when the proxy
    is off.

    shortcut: NO_PROXY cannot say "any single-label name", so an ACME client
    reaches those through the proxy; list such a host in the bypass entries."""
    cfg = current()
    if cfg is None:
        return {}, []
    if url is not None:
        direct = [] if proxied(urlsplit(url).hostname) else ["*"]
    else:
        direct = ["localhost", *map(str, _LOCAL_NETS), *cfg.fixed, *cfg._names, *map(str, cfg._nets)]
        if cfg.bypass_private:
            direct += [str(n) for n in _PRIVATE_NETS]
    env = {}
    for name, value in (("HTTP_PROXY", cfg.full_url()), ("HTTPS_PROXY", cfg.full_url()),
                        ("NO_PROXY", ",".join(direct))):
        env[name] = env[name.lower()] = value
    return env, [s for s in (cfg.password, quote(cfg.password, safe="")) if s]


# ---------------------------------------------------------------------------
# the settings page
# ---------------------------------------------------------------------------

def _env_proxy() -> list[str]:
    names = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    return sorted({n.upper() for n in names if os.environ.get(n)})


def overview() -> dict:
    value = _stored()
    return {
        "enabled": bool(value.get("enabled")),
        "url": value.get("url") or "",
        "username": value.get("username") or "",
        "has_password": bool(value.get("password")),
        "bypass": list(value.get("bypass") or []),
        "bypass_private": bool(value.get("bypass_private", True)),
        "updated_at": value.get("updated_at"),
        "updated_by": value.get("updated_by"),
        "refresh_seconds": int(RESOLVE_TTL_S),
        "environment_proxy": _env_proxy(),
        "default_test_url": DEFAULT_TEST_URL,
        "fixed": fixed_hosts(),
    }


def candidate(payload: dict) -> dict:
    """Validate a submitted form into the JSON that would be stored. A password
    left out (None) keeps the stored one; an empty string clears it."""
    old = _stored()
    enabled = bool(payload.get("enabled"))
    raw_url = str(payload.get("url") or "")
    url = normalise_url(raw_url) if (enabled or raw_url.strip()) else ""
    username = str(payload.get("username") or "").strip()
    if len(username) > 255:
        raise ProxyConfigError("the user name is too long")
    pw = payload.get("password")
    if pw is None:
        sealed = old.get("password") if username else None
    elif pw == "":
        sealed = None
    else:
        if not username:
            raise ProxyConfigError("a password needs a user name")
        if len(str(pw)) > 500:
            raise ProxyConfigError("the password is too long")
        # Encrypted here and never kept in the vault: reading a vault-held value
        # would itself need an outbound call, i.e. this proxy.
        from .encryption import encrypt
        sealed = encrypt(str(pw))
    bypass = payload.get("bypass") or []
    return {"enabled": enabled, "url": url, "username": username, "password": sealed,
            "bypass": normalise_bypass(bypass if isinstance(bypass, list) else [bypass]),
            "bypass_private": bool(payload.get("bypass_private", True))}


def save(payload: dict, *, actor: str = "") -> dict:
    """Store the setting; returns the audit changes (never a password)."""
    from .settings_store import set_json
    new, old = candidate(payload), _stored()
    defaults = {"enabled": False, "url": "", "username": "", "bypass": [], "bypass_private": True}
    changes: dict = {k: [old.get(k, d), new[k]] for k, d in defaults.items() if old.get(k, d) != new[k]}
    if old.get("password") != new["password"]:
        changes["password"] = "set" if new["password"] else "cleared"
    set_json(SETTINGS_KEY, {**new, "updated_by": actor[:255],
                            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    invalidate()
    return changes


def test(url: str, cfg: "ProxyConfig | None") -> dict:
    """One GET from this node to ``url`` the way a feed would make it: through
    the proxy described by ``cfg`` (or directly, if the rules say so). Any HTTP
    answer -- even 403 or a redirect -- proves the path works."""
    import httpx

    from . import trust_store
    url = str(url or "").strip() or DEFAULT_TEST_URL
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ProxyConfigError(f"not a valid address: {exc}") from None
    if parts.scheme not in ("http", "https") or not parts.hostname or len(url) > 2000:
        raise ProxyConfigError("test an http:// or https:// address")
    route = "direct" if cfg is None or bypasses(cfg, parts.hostname) else "proxy"
    out: dict = {"url": url, "route": route, "proxy": cfg.url if route == "proxy" else None,
                 "reachable": False, "status": None, "elapsed_ms": None, "error": None}
    verify = trust_store.verify_param()
    start = time.monotonic()
    try:
        with httpx.Client(timeout=15.0, follow_redirects=False, trust_env=False,
                          **(client_kwargs(verify, cfg=cfg) if cfg else {"verify": verify})) as client:
            with client.stream("GET", url, headers={"User-Agent": "SATOM proxy test"}) as resp:
                out["status"] = resp.status_code
        out["reachable"] = out["status"] != 407
        if out["status"] == 407:
            out["error"] = "the proxy asks for authentication (HTTP 407): set the user name and password"
    except httpx.ProxyError as exc:
        out["error"] = f"the proxy refused or could not complete the connection: {str(exc)[:200]}"
    except httpx.ConnectError as exc:
        where = "the proxy" if route == "proxy" else "the destination"
        out["error"] = f"could not connect to {where}: {str(exc)[:200]}"
    except httpx.TimeoutException:
        out["error"] = "timed out after 15 s" + (
            "" if route == "proxy" else ": direct traffic to the Internet is probably blocked -- set a proxy")
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        out["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    out["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    return out


def saved() -> "ProxyConfig | None":
    """The stored setting without the cache: what a test of "the setting as
    saved" must use, even within RESOLVE_TTL_S of a change."""
    return build(_stored())
