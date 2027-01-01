"""API Gateway: SATOM published to an untrusted network through a FortiWeb.

SATOM lives in a protected zone. Some consumers (automation, other teams) sit
on an untrusted network or VLAN and only need two things: the REST API
(``/api/v1/``) and the public manual (``/manual/``). The operator puts a
FortiWeb in front: a virtual server on the SPO side, HTTP content routing that
forwards only those two paths, and a server pool that holds the SATOM nodes.

This module is what SATOM itself does about it (Settings > System > API
Gateway, 2026-12-15):

* **Client address.** Requests that come through the FortiWeb reach nginx from
  the FortiWeb back-end address. Unless that address is a trusted proxy, every
  consumer shares one rate-limit bucket and the audit trail records the
  FortiWeb instead of the caller. :func:`trusted_proxies` feeds
  :func:`app.extensions.real_client_ip`.
* **Defence in depth.** A request whose last proxy hop is the gateway may only
  reach the published paths (plus ``/healthz/primary``, the pool health check);
  anything else answers 404 even if the FortiWeb content routing is later
  widened by mistake. An optional list of client ranges is enforced too.
* **The FortiWeb side.** :func:`render_fortiweb_cli` writes the complete CLI
  (VIP, virtual server, health check, pool, content routing, the web protection
  profile and its objects, the server policy). Every command and field name was
  measured on FortiWeb 7.6.8 (fortiweb23, 2026-12-15) and 8.0.8. Nothing is
  pushed from here: ``services.gateway_apply`` compares it with a device and
  writes what is missing, on request.

What this does NOT change: the nginx connection and request limits of
``/api/v1/`` are keyed on the address nginx sees, which is the FortiWeb. All
gateway consumers share those limits until nginx itself trusts the gateway
(an installer change, signed release).
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from typing import Any

KEY = "gateway.config"
CACHE_TTL = 5.0
HEALTH_PATH = "/healthz/primary"
API_PREFIX = "/api/v1"
DOCS_PREFIX = "/manual"
#: Where a person's password gets them an API token (services.own_tokens). Not
#: through the gateway unless switched on: it would let anybody outside try
#: passwords, and lock the accounts they try.
TOKEN_PATH = API_PREFIX + "/token"
#: Every plugin has its own address below the first one. The second one is where
#: all of them gave their results together: with a rule for each plugin it stays
#: closed from outside, because nobody could say which plugin a call is for.
APPS_PREFIX = API_PREFIX + "/apps"
RUNS_PREFIX = API_PREFIX + "/app-runs"
#: The state of the backends for one outside server (services.status_page).
STATUS_PREFIX = "/api/v1/backends"
MAX_ITEMS = 8

#: FortiWeb object names and interface names. FortiWeb accepts more, but a
#: conservative set never needs quoting and never collides with CLI syntax.
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,23}$")
_IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,14}$")
_HOST_RE = re.compile(r"^(?=.{1,253}(?::|$))[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?$")
_SLUG_RE = re.compile(r"^[a-z0-9_-]{2,48}$")        # StudioApp.slug
#: What a plugin gets when it is opened, and the most that can be given.
PLUGIN_LIMITS = {"rps": (5, 1000), "runs": (30, 600)}
#: HTTP content routing entries one server policy holds (FortiWeb 8.0 guide).
MAX_ROUTES = 256
_CERT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")

DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "proxies": [],
    "client_ranges": [],
    "publish_api": True,
    "publish_token": False,
    "publish_docs": True,
    # The servers that may read STATUS_PREFIX, and what they see: "" nothing,
    # "all" or "group:<id>". Holds with and without the FortiWeb in between.
    "status_servers": [],
    "status_scope": "",
    # The name other networks call SATOM by: every installation has its own.
    # Empty = the name of the page being read (:func:`public_base`).
    "public_name": "",
    # A rule for each plugin, and only the plugins of ``plugins`` are open:
    # {slug: {"ranges": [A-B], "rps": requests a second of one address,
    #         "runs": runs a minute of one caller}}
    "own_rules": True,
    "plugins": {},
    "prefix": "satom-gw",
    "spo_interface": "port2",
    "mgmt_interface": "port3",
    "mgmt_gateway": "",
    "vip": "",
    "nodes": [],
    "certificate": "",
    "harden_spo": True,
}


# ---------------------------------------------------------------- parsing --

def _split(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple)):
        items = [str(x) for x in raw]
    else:
        items = re.split(r"[\s,;]+", str(raw or ""))
    return [i.strip() for i in items if i and i.strip()]


def _ip(text: str) -> str:
    return str(ipaddress.ip_address(text.strip()))


def _range(text: str) -> str:
    """``A-B`` (FortiWeb content-routing form) from ``A-B``, ``A/len`` or ``A``."""
    t = text.strip()
    if "-" in t:
        a, b = (p.strip() for p in t.split("-", 1))
        lo, hi = ipaddress.ip_address(a), ipaddress.ip_address(b)
        if lo.version != hi.version or int(lo) > int(hi):
            raise ValueError(t)
        return f"{lo}-{hi}"
    net = ipaddress.ip_network(t, strict=False)
    return f"{net[0]}-{net[-1]}"


def parse(form: Any) -> tuple[dict[str, Any], list[str]]:
    """``(config, problems)`` from a submitted form (any mapping with ``get``).

    A problem keeps the config from being saved; the form is shown again with
    the operator input intact.
    """
    cfg = dict(DEFAULTS)
    problems: list[str] = []

    def flag(name: str) -> bool:
        return str(form.get(name) or "").lower() in ("1", "on", "true", "yes")

    cfg["enabled"] = flag("enabled")
    cfg["publish_api"] = flag("publish_api")
    cfg["publish_token"] = flag("publish_token")
    cfg["publish_docs"] = flag("publish_docs")
    cfg["harden_spo"] = flag("harden_spo")
    cfg["own_rules"] = flag("own_rules")

    host = str(form.get("public_name") or "").strip()
    host = re.sub(r"^https?://", "", host, flags=re.I).rstrip("/").lower()
    if host and not _HOST_RE.match(host):
        problems.append("Name outside: only the host name, for example satom-api.example.com.")
    cfg["public_name"] = host

    def ips(field: str, label: str) -> list[str]:
        out = []
        items = _split(form.get(field))
        if len(items) > MAX_ITEMS:
            problems.append(f"{label}: at most {MAX_ITEMS} addresses.")
        for item in items[:MAX_ITEMS]:
            try:
                out.append(_ip(item))
            except ValueError:
                problems.append(f"{label}: \"{item}\" is not an IP address.")
        return list(dict.fromkeys(out))

    cfg["proxies"] = ips("proxies", "FortiWeb back-end address")
    cfg["nodes"] = ips("nodes", "SATOM node addresses")

    cfg["status_servers"] = ips("status_servers", "Status page server")
    scope = str(form.get("status_scope") or "").strip()
    if scope and not re.fullmatch(r"all|group:\d+", scope):
        problems.append("Status page: choose which services it shows.")
        scope = ""
    cfg["status_scope"] = scope
    if bool(cfg["status_servers"]) != bool(scope):
        problems.append("Status page: give both the address of the server and which services it "
                        "shows, or leave both empty.")

    ranges = []
    items = _split(form.get("client_ranges"))
    if len(items) > MAX_ITEMS:
        problems.append(f"Client networks: at most {MAX_ITEMS} entries.")
    for item in items[:MAX_ITEMS]:
        try:
            ranges.append(_range(item))
        except ValueError:
            problems.append(f"Client networks: \"{item}\" is not a range, network or address.")
    cfg["client_ranges"] = list(dict.fromkeys(ranges))

    prefix = str(form.get("prefix") or "").strip() or DEFAULTS["prefix"]
    if not _NAME_RE.match(prefix):
        problems.append("Object name prefix: a letter, then letters, digits, - or _ (24 at most).")
    cfg["prefix"] = prefix

    for field, label in (("spo_interface", "SPO interface"),
                         ("mgmt_interface", "Management interface")):
        val = str(form.get(field) or "").strip() or DEFAULTS[field]
        if not _IFACE_RE.match(val):
            problems.append(f"{label}: \"{val}\" is not an interface name.")
        cfg[field] = val

    gw = str(form.get("mgmt_gateway") or "").strip()
    if gw:
        try:
            gw = _ip(gw)
        except ValueError:
            problems.append(f"Management gateway: \"{gw}\" is not an IP address.")
    cfg["mgmt_gateway"] = gw

    vip = str(form.get("vip") or "").strip()
    if vip:
        try:
            iface = ipaddress.ip_interface(vip if "/" in vip else vip + "/24")
            if "/" not in vip:
                problems.append("Virtual IP: give the mask too, for example 192.0.2.10/24.")
            vip = str(iface)
        except ValueError:
            problems.append(f"Virtual IP: \"{vip}\" is not an address with a mask.")
    cfg["vip"] = vip

    cert = str(form.get("certificate") or "").strip()
    if cert and not _CERT_RE.match(cert):
        problems.append("Certificate: use the local certificate name exactly as the FortiWeb lists it.")
    cfg["certificate"] = cert

    if cfg["enabled"] and not cfg["proxies"]:
        problems.append("Enabling the gateway needs the FortiWeb back-end address "
                        "(the address SATOM sees the FortiWeb connect from).")
    return cfg, problems


def parse_plugins(form: Any, known: set[str]) -> tuple[dict[str, Any], list[str]]:
    """``(plugins, problems)`` from the table of plugins: ``open`` lists the slugs
    that are open, ``ranges-<slug>``, ``rps-<slug>`` and ``runs-<slug>`` their values."""
    out: dict[str, Any] = {}
    problems: list[str] = []
    for slug in form.getlist("open"):
        if slug not in known:
            continue
        row: dict[str, Any] = {"ranges": []}
        items = _split(form.get("ranges-" + slug))
        if len(items) > MAX_ITEMS:
            problems.append(f"{slug}: at most {MAX_ITEMS} networks.")
        for item in items[:MAX_ITEMS]:
            try:
                row["ranges"].append(_range(item))
            except ValueError:
                problems.append(f"{slug}: \"{item}\" is not a range, network or address.")
        for key, (default, most) in PLUGIN_LIMITS.items():
            raw = str(form.get(f"{key}-{slug}") or default).strip()
            if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= most:
                problems.append(f"{slug}: the limits are whole numbers, here from 1 to {most}.")
                raw = str(default)
            row[key] = int(raw)
        row["ranges"] = list(dict.fromkeys(row["ranges"]))
        out[slug] = row
    return out, problems


# ------------------------------------------------------------------ store --

def load() -> dict[str, Any]:
    """The saved configuration merged over the defaults (never raises)."""
    try:
        from . import settings_store as store
        raw = store.get_json(KEY, {})
    except Exception:  # noqa: BLE001 - a broken row must not break requests
        raw = {}
    cfg = dict(DEFAULTS)
    if isinstance(raw, dict):
        for k in DEFAULTS:
            if k in raw:
                cfg[k] = raw[k]
        if raw.get("enabled") and "own_rules" not in raw:
            cfg["own_rules"] = False    # in use before plugins had rules: closes nothing by itself
    return cfg


def save(cfg: dict[str, Any]) -> None:
    from . import settings_store as store, studio_connections
    store.set_json(KEY, {k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS})
    _forget()
    studio_connections._hostguard_changed()     # a managed server may be one of the status servers


def close_plugin(slug: str) -> None:
    cfg = load()
    if slug in (cfg.get("plugins") or {}):
        save({**cfg, "plugins": {k: v for k, v in cfg["plugins"].items() if k != slug}})


def _forget() -> None:
    try:
        from flask import current_app
        current_app.extensions.pop("api_gateway_cache", None)
    except RuntimeError:
        pass


def current() -> dict[str, Any]:
    """:func:`load`, cached per application for a few seconds.

    Read on every request (client address, path gate), so it is not a query
    per request. The cache lives on the app object: two apps in one process
    (the test suite) never see each other.
    """
    from flask import current_app
    hit = current_app.extensions.get("api_gateway_cache")
    now = time.monotonic()
    if hit and now - hit[0] < CACHE_TTL:
        return hit[1]
    cfg = load()
    current_app.extensions["api_gateway_cache"] = (now, cfg)
    return cfg


def trusted_proxies() -> set[str]:
    """Gateway addresses to trust for X-Forwarded-For (empty when disabled)."""
    try:
        cfg = current()
    except Exception:  # noqa: BLE001 - outside an app, or no database yet
        return set()
    if not cfg.get("enabled"):
        return set()
    return {str(p) for p in cfg.get("proxies") or []}


# ------------------------------------------------------------------- gate --

def _env_trusted() -> set[str]:
    import os
    raw = os.environ.get("TRUSTED_PROXIES", "127.0.0.1,::1")
    return {p.strip() for p in raw.split(",") if p.strip()}


def came_through_gateway(cfg: dict[str, Any] | None = None) -> bool:
    """True when the hop closest to this node is the gateway FortiWeb.

    The last X-Forwarded-For entry is appended by the local nginx (a trusted
    peer) and is the address nginx saw, so a client cannot forge it. A client
    on the untrusted network can only ever arrive with the gateway as that hop.
    """
    from flask import request
    cfg = cfg or current()
    proxies = {str(p) for p in cfg.get("proxies") or []}
    if not cfg.get("enabled") or not proxies:
        return False
    peer = request.remote_addr or ""
    if peer in proxies:
        return True
    if peer not in _env_trusted():
        return False
    hops = [h.strip() for h in request.headers.get("X-Forwarded-For", "").split(",") if h.strip()]
    return bool(hops) and hops[-1] in proxies


def is_status_path(path: str) -> bool:
    return path == STATUS_PREFIX or path.startswith(STATUS_PREFIX + "/")


def status_source_allowed(ip: str, cfg: dict[str, Any]) -> bool:
    """Only the servers of the list; an empty list lets nobody in."""
    return bool(ip) and ip in {str(x) for x in cfg.get("status_servers") or []}


def app_of(path: str) -> str:
    """The plugin a path belongs to, "" for any other path."""
    if not path.startswith(APPS_PREFIX + "/"):
        return ""
    slug = path[len(APPS_PREFIX) + 1:].split("/", 1)[0]
    return slug if _SLUG_RE.match(slug) else ""


def plugin_limit(slug: str, key: str, cfg: dict[str, Any] | None = None) -> int:
    row = ((cfg or current()).get("plugins") or {}).get(slug) or {}
    return int(row.get(key) or PLUGIN_LIMITS[key][0])


def public_base() -> str:
    """``https://<name>`` to write in an example: the name other networks use when
    there is one, else the name this page was opened with. Never a fixed one:
    each installation lives in the domain of its customer."""
    from flask import has_request_context, request
    cfg = current()
    if cfg.get("enabled") and cfg.get("public_name"):
        return "https://" + cfg["public_name"]
    if has_request_context() and _HOST_RE.match(request.host or ""):
        return "https://" + request.host
    return "https://<satom>"


def path_allowed(path: str, cfg: dict[str, Any]) -> bool:
    if "/../" in path or path.endswith("/..") or "/./" in path or "//" in path:
        return False
    if path == HEALTH_PATH:
        return True
    if is_status_path(path):
        return bool(cfg.get("status_servers"))
    if path.rstrip("/") == TOKEN_PATH and not cfg.get("publish_token"):
        return False
    if cfg.get("own_rules"):
        if path.startswith(APPS_PREFIX + "/"):
            return app_of(path) in (cfg.get("plugins") or {})
        if path == RUNS_PREFIX or path.startswith(RUNS_PREFIX + "/"):
            return False
    if cfg.get("publish_api", True) and (path == API_PREFIX or path.startswith(API_PREFIX + "/")):
        return True
    if cfg.get("publish_docs") and (path == DOCS_PREFIX or path.startswith(DOCS_PREFIX + "/")):
        return True
    return False


def client_allowed(ip: str, cfg: dict[str, Any]) -> bool:
    return in_ranges(ip, cfg.get("client_ranges") or [])


def plugin_ranges(slug: str, cfg: dict[str, Any]) -> list[str]:
    """Who may call a plugin: its own networks, or those of the gateway."""
    row = (cfg.get("plugins") or {}).get(slug) or {}
    return list(row.get("ranges") or cfg.get("client_ranges") or [])


def in_ranges(ip: str, ranges: list[str]) -> bool:
    if not ranges:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for r in ranges:
        try:
            a, b = (ipaddress.ip_address(x) for x in str(r).split("-", 1))
        except ValueError:
            continue
        if addr.version == a.version and int(a) <= int(addr) <= int(b):
            return True
    return False


def gate():
    """``before_request``: what may come in through the gateway, and who may
    ask for the state of the backends.

    The status path answers only the servers of ``status_servers``, whichever
    way the request came. Not through the gateway (or gateway off) -> nothing happens. Through it ->
    only the published paths, and only from the configured client ranges.
    The health check of the FortiWeb pool comes from the FortiWeb itself and is
    always allowed on ``/healthz/primary``.
    """
    from flask import abort, jsonify, request
    try:
        cfg = current()
    except Exception:  # noqa: BLE001
        return None
    from ..extensions import real_client_ip
    status = is_status_path(request.path)
    if status and not status_source_allowed(real_client_ip(), cfg):
        return jsonify({"error": "source_not_allowed", "message":
                        "The address %s may not read the state of the backends. An administrator "
                        "allows it in Settings > System > API Gateway." % real_client_ip()}), 403
    if not cfg.get("enabled") or not came_through_gateway(cfg):
        return None
    if not path_allowed(request.path, cfg):
        abort(404)
    if status or request.path == HEALTH_PATH:
        return None
    slug = app_of(request.path) if cfg.get("own_rules") else ""
    if slug:
        if not in_ranges(real_client_ip(), plugin_ranges(slug, cfg)):
            return jsonify({"error": "source_not_allowed", "message":
                            "The address %s may not use this plugin." % real_client_ip()}), 403
    elif not client_allowed(real_client_ip(), cfg):
        abort(403)
    return None


# ------------------------------------------------------------ FortiWeb CLI --

def _ph(value: Any, placeholder: str) -> str:
    return str(value) if value else placeholder


class _Names(dict):
    __getattr__ = dict.__getitem__


def names(cfg: dict[str, Any]) -> "_Names":
    """Prefix names; ``cfg["names"]`` (services.gateway_apply, never saved) puts
    the names of a service that exists in their place."""
    p = cfg.get("prefix") or DEFAULTS["prefix"]
    return _Names({**{k: f"{p}-{s}" for k, s in (
        ("vip", "vip"), ("vs", "vs"), ("hc", "hc"), ("pool", "pool"),
        ("cr_api", "api"), ("cr_docs", "docs"), ("cr_status", "status"), ("xff", "xff"),
        ("methods", "methods"), ("rate", "rate"), ("conn", "conn"),
        ("dos", "dos"), ("wpp", "wpp"), ("policy", "policy"),
        ("openapi", "openapi"))}, **(cfg.get("names") or {})})


def plugin_name(cfg: dict[str, Any], slug: str) -> str:
    """The name of a plugin's objects. FortiWeb cuts a name at 63 characters
    without an error, and four are left for the number of the network."""
    name = f"{cfg.get('prefix') or DEFAULTS['prefix']}-app-{slug}"
    if len(name) <= 59:
        return name
    return name[:52] + "-" + hashlib.sha256(slug.encode()).hexdigest()[:6]


#: Row of an entry's match list that leaves the status path out. High, so it is
#: added to and deleted from an existing entry without touching its other rows.
_LEAVE_OUT_ROW = 9
#: The same for what the plugins have to themselves.
_PLUGIN_ROWS = ((7, APPS_PREFIX), (8, RUNS_PREFIX))


def _leave_out(name: str, row: int = _LEAVE_OUT_ROW, prefix: str = STATUS_PREFIX) -> list[str]:
    """Everything the entry matches BUT this path, so the FortiWeb itself drops a
    request the entry of that path does not take. ``reverse`` and not a regular
    expression: the FortiWeb CLI swallows the "?" of a pasted "(?!…)"."""
    return ["config server-policy http-content-routing-policy", f"  edit \"{name}\"",
            "    config content-routing-match-list", f"      edit {row}",
            "        set concatenate and", "        set match-object http-request",
            "        set match-condition match-begin",
            f"        set match-expression {prefix}/", "        set reverse enable",
            "      next", "    end", "  next", "end"]


def _route(pool: str, name: str, prefix: str, rng: str) -> list[str]:
    """One content routing entry: the path, AND the source when *rng* is given.
    A plugin answers on its bare name too, and "begins with" would also take the
    plugin whose name starts the same. No "?" in it: the CLI swallows it."""
    how = ("reg", f'"^{prefix}([^a-z0-9_-]|$)"') if prefix.startswith(APPS_PREFIX + "/") else ("begin", prefix + "/")
    lines = ["config server-policy http-content-routing-policy", f"  edit \"{name}\"",
             f"    set server-pool {pool}", "    config content-routing-match-list",
             "      edit 1", "        set match-object http-request",
             f"        set match-condition match-{how[0]}", f"        set match-expression {how[1]}",
             "      next"]
    if rng:
        lines += ["      edit 2", "        set concatenate and",
                  "        set match-object source-ip", "        set match-condition ip-range",
                  f"        set ip-range {rng}", "      next"]
    return lines + ["    end", "  next", "end"]


def _status_routes(cfg: dict[str, Any]) -> list[tuple[str, str]]:
    """``[(entry name, A-A)]``: one per server allowed to read the status."""
    base = names(cfg).cr_status
    return [(base if i == 1 else f"{base}-{i}", _range(str(ip)))
            for i, ip in enumerate(cfg.get("status_servers") or [], 1)]


#: Row numbers of the status entries in the policy's routing list when they are
#: added to a policy that already exists: high, so they never hit one in use.
_STATUS_ROW = 90


def status_cli(cfg: dict[str, Any]) -> dict[str, str]:
    """``{add, undo}``: only the status rule, for a server policy that already
    exists (this page's or another one with content routing)."""
    routes = _status_routes(cfg)
    if not routes:
        return {"add": "", "undo": ""}
    n = names(cfg)
    add: list[str] = []
    for name, rng in routes:
        add += _route(n.pool, name, STATUS_PREFIX, rng)
    undo: list[str] = []
    if cfg.get("publish_api", True):
        # The general API entry must stop matching the status path, or any
        # source it lets in would reach SATOM with it (SATOM still refuses).
        for i in range(1, max(1, len(cfg.get("client_ranges") or [])) + 1):
            name = n.cr_api if i == 1 else f"{n.cr_api}-{i}"
            add += _leave_out(name)
            undo += ["config server-policy http-content-routing-policy", f"  edit \"{name}\"",
                     "    config content-routing-match-list", f"      delete {_LEAVE_OUT_ROW}",
                     "    end", "  next", "end"]
    rows = range(_STATUS_ROW, _STATUS_ROW + len(routes))
    head = ["config server-policy policy", f"  edit \"{n.policy}\"",
            "    config http-content-routing-list"]
    tail = ["    end", "  next", "end"]
    add += head
    for row, (name, _rng) in zip(rows, routes):
        add += [f"      edit {row}", f"        set content-routing-policy-name {name}",
                "        set profile-inherit enable", "      next"]
    add += tail
    undo = (head + [f"      delete {row}" for row in rows] + tail
            + ["config server-policy http-content-routing-policy"]
            + [f"  delete \"{name}\"" for name, _rng in routes] + ["end"] + undo)
    return {"add": "\n".join(add), "undo": "\n".join(undo)}


#: The parts of a web protection profile that are not the gateway's own objects.
WPP_BASE = {"signature-rule": "Standard Protection", "syntax-based-attack-detection": "Standard Protection",
            "http-protocol-parameter-restriction": "Standard Protection",
            "custom-access-policy": "Predefined - Advanced Protection",
            "file-upload-policy": "WebShell-Uploading", "webshell-detection-policy": "WebShell-Uploading",
            "ip-intelligence": "enable"}


def _profile(name: str, fields: dict[str, str]) -> list[str]:
    return ["config waf web-protection-profile inline-protection", f"  edit \"{name}\"",
            *(f"    set {k} \"{v}\"" if " " in str(v) else f"    set {k} {v}" for k, v in fields.items()),
            "  next", "end"]


def render_fortiweb_cli(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """The FortiWeb configuration as ordered blocks ``{title, note, lines}``.

    Order matters: every block only references objects created above it, so
    the whole text can be pasted in one go. Values not configured yet appear
    as ``<PLACEHOLDER>`` and must be replaced before pasting.
    """
    n = names(cfg)
    spo = cfg.get("spo_interface") or DEFAULTS["spo_interface"]
    mgmt = cfg.get("mgmt_interface") or DEFAULTS["mgmt_interface"]
    nodes = list(cfg.get("nodes") or []) or ["<SATOM-NODE-1>", "<SATOM-NODE-2>"]
    ranges = list(cfg.get("client_ranges") or [])
    gw = cfg.get("mgmt_gateway") or ""
    vip_txt = _ph(cfg.get("vip"), "<VIP-IP>/<MASK>")
    cert_txt = _ph(cfg.get("certificate"), "<CERTIFICATE>")
    blocks: list[dict[str, Any]] = []

    def add(title: str, note: str, lines: list[str]) -> None:
        blocks.append({"title": title, "note": note, "lines": lines})

    if cfg.get("harden_spo"):
        add("SPO interface: administrative access",
            f"Replaces the whole allowaccess list of {spo}: only ping answers there, "
            "never the GUI or SSH. Check first with: show system interface " + spo,
            ["config system interface", f"  edit \"{spo}\"", "    set allowaccess ping",
             "  next", "end"])

    if cfg.get("mgmt_gateway"):
        lines = ["config router static"]
        for node in nodes:
            lines += ["  edit 0", f"    set dst {node}/32",
                      f"    set gateway {gw}", f"    set device {mgmt}", "  next"]
        lines.append("end")
        add("Routes to the SATOM nodes",
            f"Host routes only: the FortiWeb reaches the SATOM nodes through {mgmt} and nothing else there.",
            lines)

    add("Virtual IP and virtual server", f"The address the untrusted network connects to, on {spo}.",
        ["config system vip", f"  edit \"{n.vip}\"",
         f"    set vip {vip_txt}",
         f"    set interface {spo}", "  next", "end",
         "config server-policy vserver", f"  edit \"{n.vs}\"", "    config vip-list",
         "      edit 1", f"        set interface {spo}", f"        set vip {n.vip}",
         "      next", "    end", "  next", "end"])

    add("Health check", "Answers 200 only on the node whose database is read-write, so only the "
        "primary receives traffic and a promotion moves it by itself. Over TLS because the pool "
        "members have SSL enabled.",
        ["config server-policy health", f"  edit \"{n.hc}\"", "    config health-list",
         "      edit 1", "        set type http", f"        set url-path {HEALTH_PATH}",
         "        set method get", "        set match-type response-code",
         "        set response-code 200", "        set interval 10", "        set timeout 3",
         "        set retry-times 3", "      next", "    end", "  next", "end"])

    pool = ["config server-policy server-pool", f"  edit \"{n.pool}\"",
            "    set type reverse-proxy", "    set server-balance enable",
            "    set lb-algo round-robin", f"    set health {n.hc}",
            "    set http-reuse never", "    config pserver-list"]
    for i, node in enumerate(nodes, 1):
        pool += [f"      edit {i}", f"        set ip {node}", "        set port 443",
                 "        set ssl enable", "        set tls-v10 disable", "        set tls-v11 disable",
                 "        set tls-v12 enable", "        set tls-v13 enable", "      next"]
    pool += ["    end", "  next", "end"]
    add("Server pool", "Both nodes, re-encrypted to their port 443. The health check, not the "
        "algorithm, decides which one is used.", pool)

    # One routing entry per client network, each "path AND network". Chaining
    # several networks with "or" in one entry would hang on how FortiWeb
    # groups and/or; this form has a single reading.
    routes: list[str] = []
    status = _status_routes(cfg)
    own = bool(cfg.get("own_rules"))

    def publish(base: str, prefix: str, title: str, note: str) -> None:
        lines: list[str] = []
        for i, rng in enumerate(ranges or [""], 1):
            name = base if i == 1 else f"{base}-{i}"
            routes.append(name)
            lines += _route(n.pool, name, prefix, rng)
            if status and prefix == API_PREFIX:
                lines += _leave_out(name)
            if own and prefix == API_PREFIX:
                for row, path in _PLUGIN_ROWS:
                    lines += _leave_out(name, row, path)
        add(title, note, lines)

    note = ("Only requests that start with the path" + (" and come from a client network" if ranges else "")
            + " are routed. No routing entry is the default, so everything else is dropped by the FortiWeb.")
    if status:
        lines = []
        for name, rng in status:
            routes.append(name)
            lines += _route(n.pool, name, STATUS_PREFIX, rng)
        add("Content routing: state of the backends, one server only",
            f"{STATUS_PREFIX}/ is routed only when the source is the server of the status page. "
            "Every other source is dropped here, and refused by SATOM too.", lines)
    if cfg.get("publish_api", True):
        publish(n.cr_api, API_PREFIX, "Content routing: REST API", note + (
            " The state of the backends is left out: it has its own entry above." if status else "") + (
            " The plugins are left out: each open one has its own entry below." if own else ""))
    if cfg.get("publish_docs"):
        publish(n.cr_docs, DOCS_PREFIX, "Content routing: manual (Docs Center)",
                "The manual is public on purpose and its pages load their style sheets from "
                "/manual/, so the whole prefix is published.")

    plugins = sorted((cfg.get("plugins") or {})) if own else []
    of_plugin: dict[str, str] = {}              # routing entry -> profile
    for slug in plugins:
        base, path, lines = plugin_name(cfg, slug), f"{APPS_PREFIX}/{slug}", []
        for i, rng in enumerate(plugin_ranges(slug, cfg) or [""], 1):
            name = base if i == 1 else f"{base}-N{i}"       # a slug has no capitals
            routes.append(name)
            of_plugin[name] = base
            lines += _route(n.pool, name, path, rng)
        add(f"Plugin {slug}: content routing", f"Only {path}/ and only from the networks of this plugin.", lines)

    add("X-Forwarded-For", "SATOM reads the caller from X-Forwarded-For; the FortiWeb back-end "
        "address must be listed in SATOM as the gateway.",
        ["config waf x-forwarded-for", f"  edit \"{n.xff}\"",
         "    set x-forwarded-for-support enable", "    set x-real-ip enable",
         "    set x-forwarded-proto enable", "  next", "end"])

    add("Allowed methods", "The methods the SATOM REST API uses (GET, POST, PUT, DELETE) plus HEAD and OPTIONS.",
        ["config waf allow-method-policy", f"  edit \"{n.methods}\"",
         "    set allow-method get post put delete head options", "  next", "end"])

    add("Rate and connection limits", "Per client address. SATOM allows 50 requests per second "
        "and 8 concurrent connections on the API; the FortiWeb blocks earlier.",
        ["config waf layer4-access-limit-rule", f"  edit \"{n.rate}\"",
         "    set access-limit-standalone-ip 50", "    set access-limit-share-ip 200",
         "    set action alert_deny", "  next", "end",
         "config waf layer4-connection-flood-check-rule", f"  edit \"{n.conn}\"",
         "    set layer4-connection-threshold 8", "    set action alert_deny", "  next", "end",
         "config waf application-layer-dos-prevention", f"  edit \"{n.dos}\"",
         "    set enable-http-session-based-prevention disable",
         "    set enable-layer4-dos-prevention enable",
         f"    set layer4-access-limit-rule {n.rate}",
         f"    set layer4-connection-flood-check-rule {n.conn}", "  next", "end"])

    add("Web protection profile", "Built on the predefined Standard Protection objects. No bot "
        "mitigation: its challenges stop machine clients, which is all an API has.",
        _profile(n.wpp, {**WPP_BASE, "x-forwarded-for-rule": n.xff, "allow-method-policy": n.methods,
                         "application-layer-dos-prevention": n.dos}))

    if plugins:
        conn = plugin_name(cfg, "conn")
        add("Plugins: connections", "Connections of one address to a plugin.",
            ["config waf layer4-connection-flood-check-rule", f"  edit \"{conn}\"",
             "    set layer4-connection-threshold 8", "    set action alert_deny", "  next", "end"])
    for slug in plugins:
        name, rps = plugin_name(cfg, slug), plugin_limit(slug, "rps", cfg)
        add(f"Plugin {slug}: limits and profile",
            f"{rps} requests a second of one address, counted for this plugin alone.",
            ["config waf layer4-access-limit-rule", f"  edit \"{name}\"",
             f"    set access-limit-standalone-ip {rps}", f"    set access-limit-share-ip {rps * 4}",
             "    set action alert_deny", "  next", "end",
             "config waf application-layer-dos-prevention", f"  edit \"{name}\"",
             "    set enable-http-session-based-prevention disable",
             "    set enable-layer4-dos-prevention enable",
             f"    set layer4-access-limit-rule {name}",
             f"    set layer4-connection-flood-check-rule {conn}", "  next", "end"]
            + _profile(name, {**WPP_BASE, **(cfg.get("wpp_base") or {}), "x-forwarded-for-rule": n.xff,
                              "allow-method-policy": n.methods, "application-layer-dos-prevention": name}))

    pol = ["config server-policy policy", f"  edit \"{n.policy}\"",
           "    set deployment-mode http-content-routing", f"    set vserver {n.vs}",
           "    set service HTTP", "    set https-service HTTPS", "    set http-to-https enable",
           "    set ssl enable", f"    set certificate {cert_txt}",
           "    set use-ciphers-group enable", "    set ssl-ciphers-group Mozilla-Intermediate",
           f"    set web-protection-profile {n.wpp}", "    config http-content-routing-list",
           ]
    for i, name in enumerate(routes, 1):
        pol += [f"      edit {i}", f"        set content-routing-policy-name {name}",
                *(["        set profile-inherit disable",
                   f"        set web-protection-profile {of_plugin[name]}"] if name in of_plugin
                  else ["        set profile-inherit enable"]), "      next"]
    pol += ["    end", "  next", "end"]
    add("Server policy", "HTTPS only (HTTP redirects), TLS 1.2 and 1.3. A routing entry inherits "
        "the profile unless it has its own (the plugins); none is the default.", pol)
    return blocks


def cli_text(cfg: dict[str, Any]) -> str:
    return "\n".join("\n".join(b["lines"]) for b in render_fortiweb_cli(cfg)) + "\n"


def placeholders(cfg: dict[str, Any]) -> list[str]:
    found = re.findall(r"<[A-Z0-9-]+>", cli_text(cfg))
    return list(dict.fromkeys(found))


def openapi_steps(cfg: dict[str, Any]) -> list[str]:
    """API schema validation needs a file upload, which the CLI cannot do."""
    n = names(cfg)
    return [
        "Download the schema with the OpenAPI schema button on this page (the same document as "
        "GET /api/v1/openapi.json, which needs an API token).",
        "FortiWeb: Web Protection > API Protection > OpenAPI Validation: upload the file, "
        f"create the policy {n.openapi} with action Alert first.",
        "Attach it: config waf web-protection-profile inline-protection / edit "
        f"\"{n.wpp}\" / set openapi-validation-policy {n.openapi} / next / end.",
        "After a few days without false positives, change the action to Alert & Deny.",
    ]
