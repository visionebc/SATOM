"""The attack signatures of each FortiADC: its IPS database and its web attack signatures.

``collect`` reads one unit, read-only, and keeps the result where the FortiGates keep theirs
(``models_ips``): the versions every hour, the signatures when a version moves, once a day or on
demand. It says which signatures a unit HAS, not whether a virtual server uses them.

Measured on fortiadc14 and fortiadc15 (8.0.4, 2026-12-30). None of these paths is in the REST
reference: they are what the unit's own GUI calls, and they answer without naming a profile.

    system_fortiguard/get_services_info                  versions: NIDB = IPS, ADDB = web attacks
    security_ips_sigs_get                                18,432 signatures in one answer
    security_waf_web_attack_signature/search_signature   1,758 signatures in one answer
"""
from __future__ import annotations

import html
import json
import re
from datetime import datetime

from ..extensions import db
from . import ips_catalog as ips

SERVICES = "/api/system_fortiguard/get_services_info"
IPS_RULES = "/api/security_ips_sigs_get?vdom=root"
WEB_RULES = "/api/security_waf_web_attack_signature/search_signature?vdom=root&sig_id=&desc_pattern=&cve=&offset=0&count=99999"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def cves_in(value) -> list[str]:
    return sorted({c.upper() for c in CVE_RE.findall(str(value or ""))})


def _updated(raw) -> datetime | None:
    """When the unit last downloaded a database; the epoch it shows for "never" is None."""
    try:
        at = datetime.strptime(str(raw or ""), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return at if at.year > 1970 else None


def _licence(service: dict) -> str:
    if str(service.get("expire") or "Unknown") == "Unknown":
        return "no_license"
    return {0: "licensed", 1: "expires_soon"}.get(service.get("expiry"), "expired")


def _ips_row(r: dict) -> dict:
    return {"family": "ips", "rule_id": int(r["rule-id"]), "name": str(r.get("Name") or ""),
            "severity": str(r.get("Severity") or "").strip().lower(), "action": str(r.get("Action") or ""),
            "location": str(r.get("Target") or ""), "os": str(r.get("OS") or ""),
            "application": str(r.get("Application") or ""), "service": str(r.get("Protocol") or ""), "cves": cves_in(r.get("cve"))}


def _web_row(r: dict) -> dict:
    # no action: each signature policy sets its own per severity
    return {"family": "web", "rule_id": int(r["mkey"]), "name": str(r.get("name") or ""),
            "severity": str(r.get("severity") or "").strip().lower(), "location": "server", "os": str(r.get("target_os") or ""),
            "application": str(r.get("target_app") or "").strip(), "service": "HTTP",
            "category": " › ".join(str(r[k]) for k in ("category_name", "sub_category_name") if r.get(k)),
            "description": html.unescape(str(r.get("desc") or "")), "cves": cves_in(r.get("cve-number"))}


def collect(appliance, *, full: bool = False, client=None, now: datetime | None = None):
    """Read one FortiADC and store it. Raises :class:`ips_catalog.IpsError`, keeping the last good reading."""
    from ..clients.fortiadc import FortiADCClient
    now = now or datetime.utcnow()
    client = client or FortiADCClient(appliance, timeout=120.0)

    def read(path):
        what = path.split("?")[0].removeprefix("/api/")
        try:
            resp = client.api_call("GET", path)
            err = FortiADCClient._device_error(resp)
            got = None if err else FortiADCClient._payload(resp)
        except Exception as exc:  # noqa: BLE001 — transport or a body that is not JSON
            raise ips.IpsError("%s: %s: %s" % (what, type(exc).__name__, exc)) from exc
        if err:
            raise ips.IpsError("%s: %s" % (what, err))
        return got

    with ips.reading(appliance, now) as row:
        services = read(SERVICES)
        if not isinstance(services, dict) or not isinstance(services.get("NIDB"), dict):
            raise ips.IpsError("system_fortiguard: the unit did not say its database versions")
        nidb, addb = services["NIDB"], services.get("ADDB") or {}
        version, web = str(nidb.get("version") or ""), str(addb.get("version") or "")
        if full or ips.due(row, now) or (version, web) != (row.db_version, row.doc.get("web_version")):
            found = read(WEB_RULES)
            found = found.get("signatures") if isinstance(found, dict) else None
            rules = [_ips_row(r) for r in read(IPS_RULES) or [] if isinstance(r, dict)] + [_web_row(r) for r in found or []]
            if {r["family"] for r in rules} != {"ips", "web"}:
                raise ips.IpsError("the unit listed no signature")
            row.catalogue, row.catalogue_at = ips.store(rules), now
        row.db_version, row.db_date, row.licence = version, _updated(nidb.get("update_time")), _licence(nidb)
        row.engine = str((services.get("NIEN") or {}).get("version") or "")
        date = _updated(addb.get("update_time"))
        row.posture = json.dumps({"web_version": web, "web_date": date.isoformat() if date else None})
    return row
