"""Settings → Integrations → Cloudflare: block a source at Cloudflare's edge.

SATOM keeps ONE custom WAF rule per enabled zone (``ref`` :data:`RULE_REF`) and
rewrites that rule only; every other rule of the zone is left alone. Measured on
a Free-plan zone, 2026-12-22.

**The rule expires on its own.** Cloudflare has no TTL on a custom rule, but its
expression may read ``http.request.timestamp.sec``. Every address is written as
``ip.src in {…} and http.request.timestamp.sec lt <expiry>``, so a block stops
matching at its expiry even if SATOM is down. Expiries are rounded UP to the hour
to share one clause; SATOM removes the address at the exact minute.

Cloudflare only sees traffic to a PROXIED name, so a zone can enforce a block for
a VIP only when one of its proxied names leads to that VIP (:func:`coverage`):
read from the zone's A/AAAA records, or typed by the operator for names behind a
tunnel or a load balancer, whose record carries no address.

Nothing here runs while a page renders, except reading the stored answers.
"""
from __future__ import annotations

import ipaddress
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

import httpx

from . import settings_store as store
from . import outbound_proxy, trust_store

logger = logging.getLogger(__name__)

API = "https://api.cloudflare.com/client/v4"
K_ENABLED = "integrations.cloudflare.enabled"
K_TOKEN = "integrations.cloudflare.token"      # Fernet-encrypted, NEVER plain
K_ZONES = "integrations.cloudflare.zones"      # JSON: last read of the account
K_ON = "integrations.cloudflare.zones_on"      # JSON list of enabled zone ids
K_NAMES = "integrations.cloudflare.names"      # "host = VIP" lines
K_RANGES = "integrations.cloudflare.ranges"    # JSON: Cloudflare's own networks
K_CHECKED = "integrations.cloudflare.checked_at"

RULE_REF = "satom_sentinel_block"
RULE_NAME = "SATOM IP blocking — managed by SATOM, do not edit"
PHASE = "http_request_firewall_custom"
#: Cloudflare refuses a longer expression.
# shortcut: one rule per zone holds about 200 IPv4 addresses, move to a
# Cloudflare List when a zone needs more.
MAX_EXPR = 4096
TIMEOUT = httpx.Timeout(20.0, connect=5.0)
#: What the token needs on each zone, as Cloudflare's token page names it.
TOKEN_SCOPES = ("Zone · Zone · Read", "Zone · DNS · Read",
                "Zone · Zone WAF · Edit", "Zone · Analytics · Read")


class CloudflareError(RuntimeError):
    """A refusal, in Cloudflare's own words. Never carries the token."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message[:400])
        self.status = status


# --------------------------------------------------------------------------- #
#  Configuration                                                                #
# --------------------------------------------------------------------------- #
def _json(key: str, default):
    try:
        value = json.loads(store.get_str(key, "") or "null")
    except (TypeError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


def _token() -> str:
    from .encryption import decrypt
    enc = store.get_str(K_TOKEN, "") or ""
    try:
        return decrypt(enc) if enc else ""
    except Exception:  # noqa: BLE001 — a key change must read as "no token"
        return ""


def config() -> dict[str, Any]:
    """Everything a page or the API may show. The token is never in it."""
    on = set(_json(K_ON, []))
    zones = [dict(z, enabled=z["id"] in on) for z in _json(K_ZONES, [])]
    return {"enabled": store.get_str(K_ENABLED, "0") == "1",
            "has_token": bool(store.get_str(K_TOKEN, "")),
            "zones": zones, "names": store.get_str(K_NAMES, "") or "",
            "checked_at": store.get_str(K_CHECKED, "") or "",
            "ready": bool(store.get_str(K_ENABLED, "0") == "1"
                          and store.get_str(K_TOKEN, "")
                          and any(z["enabled"] for z in zones))}


def parse_names(text: str) -> dict[str, str]:
    """``host = VIP address`` lines → ``{host: address}``. Bad lines raise."""
    out: dict[str, str] = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        host, sep, addr = (p.strip() for p in line.partition("="))
        try:
            if not (host and sep):
                raise ValueError
            out[host.lower().rstrip(".")] = str(ipaddress.ip_address(addr))
        except ValueError:
            raise ValueError(f"'{line[:120]}' is not 'host name = VIP address'") from None
    return out


def save_config(form: Mapping[str, Any]) -> None:
    """A blank ``token`` keeps the stored one; ``clear_token`` removes it. A key
    absent from *form* leaves that setting as it is. Validates before writing."""
    names = parse_names(form["names"]) if "names" in form else None
    if names:
        known = [z["name"] for z in _json(K_ZONES, [])]
        for host in names:
            if known and not any(host == z or host.endswith("." + z) for z in known):
                raise ValueError(f"'{host}' is not in any zone this token can read")
    token = str(form.get("token") or "").strip()
    if token:
        from .encryption import encrypt
        store.set_str(K_TOKEN, encrypt(token))
    elif form.get("clear_token"):
        store.set_str(K_TOKEN, "")
    if "enabled" in form:
        store.set_str(K_ENABLED, "1" if str(form["enabled"]).lower()
                      in ("1", "true", "on", "yes") else "0")
    if names is not None:
        store.set_str(K_NAMES, "\n".join(f"{h} = {a}" for h, a in names.items()))
    if "zones_on" in form:
        known_ids = {z["id"] for z in _json(K_ZONES, [])}
        store.set_str(K_ON, json.dumps([z for z in form["zones_on"] if z in known_ids]))


# --------------------------------------------------------------------------- #
#  Transport                                                                    #
# --------------------------------------------------------------------------- #
def _call(method: str, path: str, body=None, params=None) -> dict:
    token = _token()
    if not token:
        raise CloudflareError("no Cloudflare API token is stored")
    try:
        resp = httpx.request(method, API + path, json=body, params=params,
                             timeout=TIMEOUT, verify=trust_store.verify_param(),
                             headers={"Authorization": f"Bearer {token}"},
                             **outbound_proxy.call_kwargs(API))
    except httpx.HTTPError as exc:
        raise CloudflareError(f"Cloudflare did not answer: {type(exc).__name__}") from None
    try:
        data = resp.json()
    except ValueError:
        data = {}
    # GraphQL answers without "success"; its refusals travel in "errors".
    if resp.status_code >= 400 or not isinstance(data, dict) or data.get("errors"):
        errors = data.get("errors") if isinstance(data, dict) else None
        text = "; ".join(str(e.get("message", "")) for e in errors or []
                         if isinstance(e, dict)) or "no detail"
        raise CloudflareError(f"HTTP {resp.status_code}: {text}", resp.status_code)
    return data


def _pages(path: str, **params) -> list:
    out, page = [], 1
    while True:
        data = _call("GET", path, params=dict(params, page=page))
        out += data.get("result") or []
        if page >= int((data.get("result_info") or {}).get("total_pages") or 1):
            return out
        page += 1


# --------------------------------------------------------------------------- #
#  Reading the account                                                          #
# --------------------------------------------------------------------------- #
def refresh() -> dict:
    """Read the zones, their proxied names and Cloudflare's own networks. The
    connection test and the source of :func:`coverage`."""
    zones = []
    for z in _pages("/zones", per_page=50):
        hosts = {r["name"].lower(): r.get("content") or ""
                 for r in _pages(f"/zones/{z['id']}/dns_records",
                                 proxied="true", per_page=1000)
                 if r.get("type") in ("A", "AAAA", "CNAME")}
        zones.append({"id": z["id"], "name": z["name"], "status": z.get("status", ""),
                      "plan": (z.get("plan") or {}).get("name", ""),
                      "can_block": "#waf:edit" in (z.get("permissions") or []),
                      "hosts": hosts})
    nets = _call("GET", "/ips").get("result") or {}
    store.set_str(K_RANGES, json.dumps((nets.get("ipv4_cidrs") or [])
                                       + (nets.get("ipv6_cidrs") or [])))
    store.set_str(K_ZONES, json.dumps(zones))
    store.set_str(K_CHECKED, datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
    return config()


def own_address(ip: str) -> bool:
    """Is *ip* one of Cloudflare's own addresses? Blocking one cuts every
    visitor who arrives through Cloudflare."""
    addr = ipaddress.ip_address(ip)
    return any(addr in ipaddress.ip_network(n) for n in _json(K_RANGES, []))


def coverage(addresses) -> list[dict]:
    """Enabled zones that front any of *addresses*: ``[{id, name, hosts}]``."""
    cfg = config()
    if not (cfg["enabled"] and cfg["has_token"]):
        return []
    wanted, typed = set(addresses), parse_names(cfg["names"])
    out = []
    for z in cfg["zones"]:
        if not z["enabled"]:
            continue
        hosts = sorted({h for h, content in z["hosts"].items() if content in wanted}
                       | {h for h, addr in typed.items() if addr in wanted
                          and h in z["hosts"]})
        if hosts:
            out.append({"id": z["id"], "name": z["name"], "hosts": hosts})
    return out


_SEEN_QUERY = """query($z: String!, $s: Time!, $e: Time!, $ip: String!) {
 viewer { zones(filter: {zoneTag: $z}) { httpRequestsAdaptiveGroups(limit: 1,
  filter: {datetime_geq: $s, datetime_lt: $e, clientIP: $ip}) { count } } } }"""


def seen(zone: dict, ip: str) -> dict:
    """Did this zone log *ip* as a client in the last day? Same shape as
    ``sentinel.edge.probe``, so the same veto judges both."""
    from .sentinel import edge
    now = datetime.utcnow()
    base = dict(enabled=True, mapped=True,
                scope=f"Cloudflare zone {zone['name']}, last 24 h")
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    try:
        data = _call("POST", "/graphql", {"query": _SEEN_QUERY, "variables": {
            "z": zone["id"], "ip": ip, "e": now.strftime(fmt),
            # the Free plan refuses a range of a full day
            "s": (now - timedelta(hours=23, minutes=55)).strftime(fmt)}})
        rows = data["data"]["viewer"]["zones"][0]["httpRequestsAdaptiveGroups"]
    except CloudflareError as exc:
        return edge.blank("", error=str(exc), **base)
    except (KeyError, IndexError, TypeError):
        return edge.blank("", error="Cloudflare analytics answered an unknown shape", **base)
    hits = sum(int(r.get("count") or 0) for r in rows)
    return edge.blank("", checked=True, corroborated=hits > 0, hits=hits,
                      verdict="corroborated" if hits else "not_seen", **base)


# --------------------------------------------------------------------------- #
#  The rule                                                                     #
# --------------------------------------------------------------------------- #
def render(entries) -> tuple[str, list[str]]:
    """``[(ip, expires_at UTC)]`` → ``(expression, addresses that did not fit)``.
    Earlier entries win the space, so a new block never pushes a live one out."""
    buckets: dict[int, list[str]] = {}
    left_out = []

    def text() -> str:
        return " or ".join(
            "(ip.src in {%s} and http.request.timestamp.sec lt %d)" % (" ".join(ips), exp)
            for exp, ips in sorted(buckets.items()))

    for ip, expires in entries:
        ts = expires.replace(tzinfo=timezone.utc).timestamp()
        exp = int(-(-ts // 3600) * 3600)
        buckets.setdefault(exp, []).append(ip)
        if len(text()) > MAX_EXPR:
            buckets[exp].pop()
            if not buckets[exp]:
                del buckets[exp]
            left_out.append(ip)
    return text(), left_out


def _ruleset(zone_id: str):
    """The zone's custom-rule set, or None when it has none yet (exactly 404)."""
    try:
        return _call("GET", f"/zones/{zone_id}/rulesets/phases/{PHASE}/entrypoint")["result"]
    except CloudflareError as exc:
        if exc.status == 404:
            return None
        raise


def _mine(ruleset) -> dict | None:
    return next((r for r in (ruleset or {}).get("rules") or []
                 if r.get("ref") == RULE_REF), None)


def sync(zone_id: str, entries) -> list[str]:
    """Make SATOM's rule in *zone_id* hold exactly *entries*, then read it back.
    Returns the addresses that did not fit. Zero writes when it already does."""
    expression, left_out = render(entries)
    ruleset = _ruleset(zone_id)
    rule = _mine(ruleset)
    path = f"/zones/{zone_id}/rulesets"
    want = {"action": "block", "ref": RULE_REF, "description": RULE_NAME,
            "enabled": True, "expression": expression}
    if rule and all(rule.get(k) == v for k, v in want.items()):
        return left_out
    if not expression:
        if not rule:
            return left_out
        _call("DELETE", f"{path}/{ruleset['id']}/rules/{rule['id']}")
    elif rule:
        _call("PATCH", f"{path}/{ruleset['id']}/rules/{rule['id']}", want)
    elif ruleset:
        # First: a later "skip" rule of the zone must not let the address in.
        _call("POST", f"{path}/{ruleset['id']}/rules",
              dict(want, position={"index": 1}))
    else:
        _call("PUT", f"{path}/phases/{PHASE}/entrypoint", {"rules": [want]})
    after = _mine(_ruleset(zone_id))
    if (after or {}).get("expression", "") != expression:
        raise CloudflareError("the rule read back from Cloudflare is not the one sent")
    return left_out
