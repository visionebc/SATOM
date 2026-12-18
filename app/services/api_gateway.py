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
  measured on FortiWeb 7.6.8 (fortiweb23, 2026-12-15); nothing is pushed to a
  device from here.

What this does NOT change: the nginx connection and request limits of
``/api/v1/`` are keyed on the address nginx sees, which is the FortiWeb. All
gateway consumers share those limits until nginx itself trusts the gateway
(an installer change, signed release).
"""
from __future__ import annotations

import ipaddress
import re
import time
from typing import Any

KEY = "gateway.config"
CACHE_TTL = 5.0
HEALTH_PATH = "/healthz/primary"
API_PREFIX = "/api/v1"
DOCS_PREFIX = "/manual"
MAX_ITEMS = 8

#: FortiWeb object names and interface names. FortiWeb accepts more, but a
#: conservative set never needs quoting and never collides with CLI syntax.
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,23}$")
_IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,14}$")
_CERT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")

DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "proxies": [],
    "client_ranges": [],
    "publish_docs": True,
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
    cfg["publish_docs"] = flag("publish_docs")
    cfg["harden_spo"] = flag("harden_spo")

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
    return cfg


def save(cfg: dict[str, Any]) -> None:
    from . import settings_store as store
    store.set_json(KEY, {k: cfg.get(k, DEFAULTS[k]) for k in DEFAULTS})
    _forget()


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


def path_allowed(path: str, cfg: dict[str, Any]) -> bool:
    if "/../" in path or path.endswith("/..") or "/./" in path or "//" in path:
        return False
    if path == HEALTH_PATH:
        return True
    if path == API_PREFIX or path.startswith(API_PREFIX + "/"):
        return True
    if cfg.get("publish_docs") and (path == DOCS_PREFIX or path.startswith(DOCS_PREFIX + "/")):
        return True
    return False


def client_allowed(ip: str, cfg: dict[str, Any]) -> bool:
    ranges = cfg.get("client_ranges") or []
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
    """``before_request``: what may come in through the gateway.

    Not through the gateway (or gateway off) -> nothing happens. Through it ->
    only the published paths, and only from the configured client ranges.
    The health check of the FortiWeb pool comes from the FortiWeb itself and is
    always allowed on ``/healthz/primary``.
    """
    from flask import abort, request
    try:
        cfg = current()
    except Exception:  # noqa: BLE001
        return None
    if not cfg.get("enabled") or not came_through_gateway(cfg):
        return None
    if not path_allowed(request.path, cfg):
        abort(404)
    if request.path == HEALTH_PATH:
        return None
    from ..extensions import real_client_ip
    if not client_allowed(real_client_ip(), cfg):
        abort(403)
    return None


# ------------------------------------------------------------ FortiWeb CLI --

def _ph(value: Any, placeholder: str) -> str:
    return str(value) if value else placeholder


class _Names(dict):
    __getattr__ = dict.__getitem__


def names(cfg: dict[str, Any]) -> "_Names":
    p = cfg.get("prefix") or DEFAULTS["prefix"]
    return _Names({k: f"{p}-{s}" for k, s in (
        ("vip", "vip"), ("vs", "vs"), ("hc", "hc"), ("pool", "pool"),
        ("cr_api", "api"), ("cr_docs", "docs"), ("xff", "xff"),
        ("methods", "methods"), ("rate", "rate"), ("conn", "conn"),
        ("dos", "dos"), ("wpp", "wpp"), ("policy", "policy"),
        ("openapi", "openapi"))})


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

    def route(name: str, prefix: str, rng: str) -> list[str]:
        lines = ["config server-policy http-content-routing-policy", f"  edit \"{name}\"",
                 f"    set server-pool {n.pool}", "    config content-routing-match-list",
                 "      edit 1", "        set match-object http-request",
                 "        set match-condition match-begin", f"        set match-expression {prefix}/",
                 "      next"]
        if rng:
            lines += ["      edit 2", "        set concatenate and",
                      "        set match-object source-ip", "        set match-condition ip-range",
                      f"        set ip-range {rng}", "      next"]
        lines += ["    end", "  next", "end"]
        return lines

    # One routing entry per client network, each "path AND network". Chaining
    # several networks with "or" in one entry would hang on how FortiWeb
    # groups and/or; this form has a single reading.
    routes: list[str] = []

    def publish(base: str, prefix: str, title: str, note: str) -> None:
        lines: list[str] = []
        for i, rng in enumerate(ranges or [""], 1):
            name = base if i == 1 else f"{base}-{i}"
            routes.append(name)
            lines += route(name, prefix, rng)
        add(title, note, lines)

    note = ("Only requests that start with the path" + (" and come from a client network" if ranges else "")
            + " are routed. No routing entry is the default, so everything else is dropped by the FortiWeb.")
    publish(n.cr_api, API_PREFIX, "Content routing: REST API", note)
    if cfg.get("publish_docs"):
        publish(n.cr_docs, DOCS_PREFIX, "Content routing: manual (Docs Center)",
                "The manual is public on purpose and its pages load their style sheets from "
                "/manual/, so the whole prefix is published.")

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
        ["config waf web-protection-profile inline-protection", f"  edit \"{n.wpp}\"",
         "    set signature-rule \"Standard Protection\"",
         "    set syntax-based-attack-detection \"Standard Protection\"",
         "    set http-protocol-parameter-restriction \"Standard Protection\"",
         "    set custom-access-policy \"Predefined - Advanced Protection\"",
         "    set file-upload-policy WebShell-Uploading",
         "    set webshell-detection-policy WebShell-Uploading",
         f"    set x-forwarded-for-rule {n.xff}",
         f"    set allow-method-policy {n.methods}",
         f"    set application-layer-dos-prevention {n.dos}",
         "    set ip-intelligence enable", "  next", "end"])

    pol = ["config server-policy policy", f"  edit \"{n.policy}\"",
           "    set deployment-mode http-content-routing", f"    set vserver {n.vs}",
           "    set service HTTP", "    set https-service HTTPS", "    set http-to-https enable",
           "    set ssl enable", f"    set certificate {cert_txt}",
           "    set use-ciphers-group enable", "    set ssl-ciphers-group Mozilla-Intermediate",
           f"    set web-protection-profile {n.wpp}", "    config http-content-routing-list",
           ]
    for i, name in enumerate(routes, 1):
        pol += [f"      edit {i}", f"        set content-routing-policy-name {name}",
                "        set profile-inherit enable", "      next"]
    pol += ["    end", "  next", "end"]
    add("Server policy", "HTTPS only (HTTP redirects), TLS 1.2 and 1.3. Every routing entry inherits "
        "the profile; none is the default.", pol)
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
