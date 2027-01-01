"""IDS / IPS of the FortiGates: which signatures each unit has and what it does with them.

``collect`` reads one unit (read-only): the IPS database version and licence, the sensors, the
firewall policies that use them, the one-arm sniffers and the addresses behind each policy. The
signatures themselves (``ips/rule``, thousands of rows) are read when the database version moves,
once a day, or on demand.

``coverage`` answers, per CVE, what that unit does today:

    block      IPS: a policy in use stops every signature of the CVE
    detect     IDS: a policy or a sniffer sees it, nothing is stopped
    unused     the unit has the signature, no policy in use applies it
    absent     the unit has no signature for that CVE

It never says more than the configuration proves. What a block does not reach is a ``gap``:
encrypted traffic nobody opens, another policy that lets the same servers be reached without
that block, only some of the CVE's signatures blocking. Traffic that does not cross the
FortiGate is outside of what any of this can say.

FortiOS facts this relies on (fgt02, FortiOS 8.0.3, 2026-12-30): the CVEs of a signature are in
``ips/rule`` ``metadata`` with ``metaid`` 13, as year + number (``20146271`` = CVE-2014-6271);
``monitor/license/status`` carries the database version and its date.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone

from ..extensions import db

CVE_META = 13
FULL_EVERY = timedelta(hours=24)
#: A reading older than this proves nothing: SATOM reads every hour.
STALE_AFTER = timedelta(hours=26)
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATES = ("block", "detect", "unused", "absent")
_BLOCKS = ("block", "reset")


class IpsError(RuntimeError):
    """The unit did not answer one of the reads."""


# --------------------------------------------------------------------------- #
#  Reading a unit                                                              #
# --------------------------------------------------------------------------- #
def signature_cves(rule: dict) -> list[str]:
    out = []
    for m in rule.get("metadata") or []:
        v = str(m.get("valueid") or "")
        if m.get("metaid") == CVE_META and v.isdigit() and len(v) >= 5 and 1988 <= int(v[:4]) <= 2100:
            out.append("CVE-%s-%s" % (v[:4], v[4:].zfill(4)))
    return sorted(set(out))


def _names(rows) -> list[str]:
    return [str(r.get("name") or "") for r in rows or [] if isinstance(r, dict) and r.get("name")]


def _net(value) -> str:
    """``192.0.2.0 255.255.255.0`` (or a list, as some builds serve it) -> ``192.0.2.0/24``; "" = no address."""
    parts = value if isinstance(value, list) else str(value or "").replace("/", " ").split()
    try:
        net = ipaddress.ip_network("/".join(map(str, parts[:2])), strict=False)
    except ValueError:
        return ""
    return "" if net.prefixlen == 0 or str(net.network_address) == "0.0.0.0" else str(net)


def _when(epoch) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(epoch), timezone.utc).replace(tzinfo=None) if epoch else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _entry(e: dict) -> dict:
    words = lambda k: str(e.get(k) or "all").lower().split()  # noqa: E731
    return {"id": e.get("id"), "rules": [int(r["id"]) for r in e.get("rule") or [] if str(r.get("id", "")).isdigit()],
            "cves": [str(c.get("cve-entry") or "").upper() for c in e.get("cve") or []],
            "severity": words("severity"), "location": words("location"), "os": words("os"),
            "protocol": words("protocol"), "application": words("application"),
            "default_action": str(e.get("default-action") or "all"), "default_status": str(e.get("default-status") or "all"),
            "status": str(e.get("status") or "default"), "action": str(e.get("action") or "default"),
            "log": e.get("log") == "enable", "quarantine": str(e.get("quarantine") or "none") != "none",
            "rate": int(e.get("rate-count") or 0), "exempt": len(e.get("exempt-ip") or []),
            # filters SATOM cannot evaluate against the catalogue: what they select is not known
            "opaque": bool(e.get("vuln-type") or str(e.get("last-modified") or "").strip())}


def _addresses(read) -> tuple[dict, dict]:
    """``({object name: [cidr]}, {name: [member]})``. An object that is not a plain subnet or range maps to None."""
    nets: dict = {"all": None}
    for a in read("firewall/address"):
        name, kind = str(a.get("name") or ""), str(a.get("type") or "ipmask")
        if name == "all":
            continue
        if kind in ("ipmask", "interface-subnet"):
            n = _net(a.get("subnet"))
            nets[name] = [n] if n else None
        elif kind == "iprange":
            try:
                nets[name] = [str(n) for n in ipaddress.summarize_address_range(
                    ipaddress.ip_address(a.get("start-ip")), ipaddress.ip_address(a.get("end-ip")))]
            except (ValueError, TypeError):
                nets[name] = None
        else:
            nets[name] = None
    for v in read("firewall/vip"):
        got = []
        for m in v.get("mappedip") or []:
            lo, _, hi = str(m.get("range") or "").partition("-")
            try:
                got += [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(lo), ipaddress.ip_address(hi or lo))]
            except ValueError:
                got = []
                break
        nets[str(v.get("name") or "")] = got or None
    groups = {str(g.get("name") or ""): _names(g.get("member")) for t in ("firewall/addrgrp", "firewall/vipgrp") for g in read(t)
              if g.get("exclude") != "enable"}
    return nets, groups


def _expand(name: str, nets: dict, groups: dict, seen=()) -> list[str] | None:
    """The networks of one address object or group; None = SATOM cannot tell."""
    if name in groups and name not in seen:
        out: list[str] = []
        for m in groups[name]:
            got = _expand(m, nets, groups, (*seen, name))
            if got is None:
                return None
            out += got
        return out
    return nets.get(name)


def _posture(read) -> dict:
    """Sensors, policies and sniffers of the unit, reduced to what ``coverage`` needs."""
    # shortcut: IPv4 only; read dstaddr6 and the interfaces' ip6 when an IPv6 network must be proven
    settings = read("system/settings")
    if isinstance(settings, dict) and settings.get("ngfw-mode") == "policy-based":
        raise IpsError("this VDOM is in policy-based NGFW mode, which SATOM does not evaluate")
    sensors = {str(s.get("name")): [_entry(e) for e in s.get("entries") or []] for s in read("ips/sensor")}
    profile_groups = {str(g.get("name")): g for g in read("firewall/profile-group")}
    deep = {str(p.get("name")) for p in read("firewall/ssl-ssh-profile")
            if (p.get("https") or {}).get("status") == "deep-inspection" or (p.get("ssl") or {}).get("inspect-all") == "deep-inspection"}
    nets, groups = _addresses(read)
    behind: dict[str, set] = {}
    for i in read("system/interface"):
        n = _net(i.get("ip"))
        behind.setdefault(str(i.get("name")), set()).update([n] if n else [])
    for r in read("router/static"):
        n = _net(r.get("dst"))
        if n and r.get("status") != "disable" and r.get("blackhole") != "enable":
            behind.setdefault(str(r.get("device")), set()).add(n)
    zones = {str(z.get("name")): [str(m.get("interface-name") or m.get("name") or "") for m in z.get("interface") or []]
             for z in read("system/zone")}
    policies = []
    for p in read("firewall/policy"):
        if p.get("action") != "accept":
            continue
        utm = p.get("utm-status") == "enable"
        src = profile_groups.get(str(p.get("profile-group"))) if p.get("profile-type") == "group" else p
        src = src or {}
        dst = _names(p.get("dstaddr"))
        dstintf = _names(p.get("dstintf"))
        ifaces = [m for d in dstintf for m in zones.get(d, [d])]
        known = sorted({n for i in ifaces for n in (behind.get(i) or ())} if "any" not in ifaces
                       else {n for s in behind.values() for n in s})
        reach: list[str] = []
        unresolved = p.get("dstaddr-negate") == "enable" or p.get("internet-service") == "enable"
        if not unresolved:
            for name in dst:
                got = known if name == "all" else _expand(name, nets, groups)
                if got is None:
                    unresolved = True
                else:
                    reach += got
        services = _names(p.get("service"))
        policies.append({
            "id": p.get("policyid"), "name": str(p.get("name") or ""), "enabled": p.get("status") != "disable",
            "src": _names(p.get("srcintf")), "dst": dstintf, "services": services,
            "sensor": str(src.get("ips-sensor") or "") if utm else "",
            "tls": str(src.get("ssl-ssh-profile") or ""), "deep": str(src.get("ssl-ssh-profile") or "") in deep,
            # a policy for clear-text services only has no encrypted traffic to miss
            "clear": bool(services) and set(services) <= {"HTTP", "PING", "DNS", "ALL_ICMP", "FTP", "TELNET"},
            "networks": sorted(set(reach)), "unresolved": unresolved,
            # what it can reach when SATOM cannot tell: everything behind its interfaces
            "may_reach": known if unresolved else sorted(set(reach))})
    sniffers = [{"id": s.get("id"), "interface": str(s.get("interface") or ""), "sensor": str(s.get("ips-sensor") or "")}
                for s in read("firewall/sniffer") if s.get("status") != "disable" and s.get("ips-sensor-status") == "enable"]
    return {"sensors": sensors, "policies": policies, "sniffers": sniffers}


@contextmanager
def reading(appliance, now: datetime):
    """The row of one unit while it is read: stored as good at the end, or with the reason it failed."""
    from ..models_ips import IpsDevice
    row = IpsDevice.query.filter_by(appliance_id=appliance.id).first() or IpsDevice(appliance_id=appliance.id)
    row.tried_at = now
    db.session.add(row)
    try:
        with db.session.no_autoflush:
            yield row
    except IpsError as exc:
        row.error = str(exc)[:500]
        db.session.commit()
        raise
    row.read_at, row.error = now, ""
    db.session.flush()
    _drop_orphans()
    db.session.commit()


def due(row, now: datetime) -> bool:
    """The signatures are read again once a day even when the version did not move."""
    return not row.catalogue or not row.catalogue_at or now - row.catalogue_at > FULL_EVERY


def collect(appliance, *, full: bool = False, client=None, now: datetime | None = None):
    """Read one FortiGate or FortiADC and store it. Raises :class:`IpsError` and records why, keeping the last good reading."""
    if appliance.kind == "fortiadc":
        from . import adc_signatures
        return adc_signatures.collect(appliance, full=full, client=client, now=now)
    from ..clients.fortigate import FortiGateClient
    now = now or datetime.utcnow()
    client = client or FortiGateClient(appliance, timeout=120.0)

    def read(path, optional=False):
        got, err = client.cmdb(path)
        if err:
            raise IpsError("%s: %s" % (path, err))
        return got if isinstance(got, dict) else [r for r in got or [] if isinstance(r, dict)]
    with reading(appliance, now) as row:
        lic, err = client.monitor("license/status")
        if err:
            raise IpsError("license/status: %s" % err)
        ips = (lic or {}).get("ips") if isinstance(lic, dict) else None
        ips = ips if isinstance(ips, dict) else {}
        version = str(ips.get("version") or "")
        posture = _posture(read)
        custom = read("ips/custom")
        if full or version != row.db_version or due(row, now):
            rules = read("ips/rule")
            if not rules:
                raise IpsError("ips/rule: the unit listed no signature")
            row.catalogue, row.catalogue_at = store([_rule(r) for r in rules]), now
        posture["custom"] = [_custom(c) for c in custom if c.get("rule-id")]
        row.db_version, row.db_date, row.licence = version, _when(ips.get("last_update")), str(ips.get("status") or "")
        row.engine = str((ips.get("engine") or {}).get("version") or "") if isinstance(ips.get("engine"), dict) else ""
        row.posture = json.dumps(posture, sort_keys=True)
        db.session.flush()
        posture["counts"] = counts(coverage(row))    # the list of units shows it without working it out again
        row.posture = json.dumps(posture, sort_keys=True)
    return row


def _custom(c: dict) -> dict:
    return {"rule_id": int(c["rule-id"]), "name": str(c.get("tag") or ""), "severity": str(c.get("severity") or "").strip(),
            "action": str(c.get("action") or "pass"), "enabled": c.get("status") != "disable",
            "location": str(c.get("location") or ""), "os": str(c.get("os") or ""),
            "application": str(c.get("application") or ""), "service": str(c.get("protocol") or "")}


def _rule(r: dict) -> dict:
    """One row of FortiOS ``ips/rule`` in the words of the catalogue."""
    d = _when(r.get("date"))
    return {"family": "ips", "rule_id": int(r["rule-id"]), "name": str(r.get("name") or ""), "severity": str(r.get("severity") or "").strip(),
            "action": str(r.get("action") or ""), "enabled": r.get("status") != "disable", "location": str(r.get("location") or ""),
            "os": str(r.get("os") or ""), "application": str(r.get("application") or ""), "service": str(r.get("service") or ""),
            "date": d.date() if d else None, "cves": signature_cves(r)}


def store(rules: list[dict]) -> str:
    """Keep this catalogue once, whoever it was read from; its hash."""
    from ..models_ips import IpsSignature
    blank = {"family": "ips", "enabled": True, "date": None}
    size = {"name": 255, "severity": 16, "action": 16, "location": 32, "os": 128, "application": 255, "service": 255,
            "category": 255, "description": None}
    rows = [{**blank, **r, **{k: (r.get(k) or "")[:n] for k, n in size.items()}, "cves": "".join(" " + c for c in r["cves"]) + " "}
            for r in {r["rule_id"]: r for r in rules}.values()]
    rows.sort(key=lambda r: r["rule_id"])
    key = hashlib.sha256(json.dumps(rows, default=str, sort_keys=True).encode()).hexdigest()
    if not db.session.query(IpsSignature.id).filter_by(catalogue=key).first():
        db.session.bulk_insert_mappings(IpsSignature, [{**r, "catalogue": key} for r in rows])
    return key


def _drop_orphans() -> None:
    from ..models_ips import IpsDevice, IpsSignature
    used = db.session.query(IpsDevice.catalogue)
    IpsSignature.query.filter(~IpsSignature.catalogue.in_(used)).delete(synchronize_session=False)


def metrics(appliance, params, ts) -> list:
    """The ``fgt_ips`` collector: the hourly reading, and what it found as series."""
    from . import vm_store
    row = collect(appliance)
    n = row.doc["counts"]
    labels = {"device": appliance.name, "kind": appliance.kind}
    out = [vm_store.line("satom_fgt_ips_cves", {**labels, "state": s}, n[s], ts) for s in ("block", "detect", "unused")]
    if row.db_date:
        out.append(vm_store.line("satom_fgt_ips_db_age_days", labels, age_days(row), ts))
    return out


def catalogue_metrics(appliance, ts) -> list:
    """The ``adc_signatures`` collector: the hourly reading of a FortiADC, and how many signatures it has."""
    from ..models_ips import IpsSignature as S
    from . import vm_store
    row = collect(appliance)
    n = dict(db.session.query(S.family, db.func.count()).filter(S.catalogue == row.catalogue).group_by(S.family))
    return [vm_store.line("satom_signatures", {"device": appliance.name, "kind": appliance.kind, "family": f}, n[f], ts) for f in sorted(n)]


# --------------------------------------------------------------------------- #
#  What the unit does with a signature                                         #
# --------------------------------------------------------------------------- #
def _any(want: list[str], have: str) -> bool:
    if "all" in want:
        return True
    got = {w.strip().lower() for w in have.replace(",", " ").split()}
    return "all" in got or bool(got & set(want))


def _match(e: dict, s: dict) -> bool | None:
    """Whether sensor entry ``e`` selects signature ``s``; None = SATOM cannot tell."""
    if e["rules"]:
        return s["rule_id"] in e["rules"]
    if e["cves"] and not set(e["cves"]) & set(s["cves"]):
        return False
    if e["default_action"] not in ("all", s["action"]) or e["default_status"] not in ("all", "enable" if s["enabled"] else "disable"):
        return False
    if not (_any(e["severity"], s["severity"]) and _any(e["location"], s["location"]) and _any(e["os"], s["os"])
            and _any(e["protocol"], s["service"]) and _any(e["application"], s["application"])):
        return False
    return None if e["opaque"] else True


def decide(entries: list[dict], s: dict) -> str:
    """What a sensor does with one signature: ``block`` · ``detect`` · ``off``. The first entry that
    selects it decides. What SATOM cannot evaluate is never reported as a block."""
    for e in entries:
        hit = _match(e, s)
        if hit is False:
            continue
        if e["status"] == "disable" or e["status"] == "default" and not s["enabled"]:
            return "off"
        action = s["action"] if e["action"] == "default" else e["action"]
        # a rate entry only blocks after N matches, an exempt address is never blocked
        return "block" if hit and action in _BLOCKS and not e["rate"] and not e["exempt"] else "detect"
    return "off"


def _overlap(a: str, b: list[str]) -> bool:
    n = ipaddress.ip_network(a)
    return any(n.version == m.version and n.overlaps(m) for m in map(ipaddress.ip_network, b))


def _zones(blocking: list[dict], others: list[dict]) -> list[dict]:
    """``[{network, policies, gaps}]``: each network a blocking policy leads to, and what still gets past."""
    out: dict[str, dict] = {}
    for p in blocking:
        for n in p["networks"]:
            z = out.setdefault(n, {"network": n, "policies": [], "gaps": []})
            z["policies"].append(p["id"])
            if not p["deep"] and not p["clear"]:
                z["gaps"].append("policy %s does not open encrypted traffic (%s)" % (p["id"], p["tls"] or "no TLS profile"))
    # shortcut: a policy that a previous one hides still counts as a way in; order policies by match when that is reported
    for n, z in out.items():
        z["gaps"] += ["policy %s%s also reaches it without this block" % (o["id"], " (%s)" % o["name"] if o["name"] else "")
                      for o in others if _overlap(n, o["may_reach"])]
    return [out[n] for n in sorted(out)]


def signatures(row, cve: str = "") -> list[dict]:
    """Fortinet's signatures of this unit plus the custom ones, FORGE's with the CVE they were made for."""
    from ..models_ips import IpsSignature
    q = IpsSignature.query.filter_by(catalogue=row.catalogue)
    if cve:
        q = q.filter(IpsSignature.cves.contains(" %s " % cve, autoescape=True))
    out = [{"rule_id": s.rule_id, "name": s.name, "severity": s.severity, "action": s.action, "enabled": s.enabled,
            "location": s.location, "os": s.os, "application": s.application, "service": s.service, "date": s.date,
            "cves": s.cve_list, "custom": False} for s in q.order_by(IpsSignature.rule_id)]
    made_for = _forge_cves(row.appliance_id)
    for c in row.doc.get("custom") or []:
        cves = made_for.get(c["name"], [])
        if not cve or cve in cves:
            out.append({**c, "date": None, "cves": cves, "custom": True})
    return out


def _forge_cves(appliance_id: int) -> dict[str, list[str]]:
    """``{custom signature name: CVEs}`` of what FORGE deployed here."""
    from ..models_forge import ForgeImport
    out = {}
    for i in ForgeImport.query.filter_by(appliance_id=appliance_id, deploy_ok=True):
        doc = i.control_doc or {}
        for o in (doc.get("payload") or {}).get("objects") or []:
            if o.get("collection") == "ips/custom":
                out[o["name"]] = doc.get("cves") or []
    return out


def coverage(row, cve: str = "") -> dict:
    """``{CVE: {state, signatures, zones, policies}}`` for one unit; with ``cve`` always that one key."""
    doc = row.doc
    sensors = doc.get("sensors") or {}
    policies = [p for p in doc.get("policies") or [] if p["enabled"]]
    used = {p["sensor"] for p in policies if p["sensor"]} | {s["sensor"] for s in doc.get("sniffers") or []}
    by_cve: dict[str, list] = {cve: []} if cve else {}
    for s in signatures(row, cve):
        verdicts = {name: decide(sensors.get(name) or [], s) for name in used}
        for c in s["cves"]:
            if not cve or c == cve:
                by_cve.setdefault(c, []).append((s, verdicts))
    cache: dict = {}
    out = {}
    for c, sigs in by_cve.items():
        # a policy blocks the CVE when it blocks every signature the unit has for it
        blocking = tuple(p["id"] for p in policies if p["sensor"] and all(v.get(p["sensor"]) == "block" for _s, v in sigs)) if sigs else ()
        partial = [p["id"] for p in policies if p["sensor"] and p["id"] not in blocking
                   and any(v.get(p["sensor"]) == "block" for _s, v in sigs)]
        seen = any(v.get(p["sensor"]) == "detect" for p in policies for _s, v in sigs) \
            or any(v.get(n["sensor"]) in ("block", "detect") for n in doc.get("sniffers") or [] for _s, v in sigs)
        if blocking and blocking not in cache:
            cache[blocking] = _zones([p for p in policies if p["id"] in blocking], [p for p in policies if p["id"] not in blocking])
        state = "absent" if not sigs else "block" if blocking else "detect" if seen or partial else "unused"
        out[c] = {"state": state, "policies": list(blocking), "partial": partial, "zones": cache[blocking] if blocking else [],
                  "signatures": [{"id": s["rule_id"], "name": s["name"], "severity": s["severity"], "action": s["action"],
                                  "custom": s["custom"]} for s, _v in sigs]}
    return out


def counts(cov: dict) -> dict:
    out = dict.fromkeys(STATES, 0)
    for c in cov.values():
        out[c["state"]] += 1
    return out


# --------------------------------------------------------------------------- #
#  How good is the reading, and what to do next                                #
# --------------------------------------------------------------------------- #
def age_days(row, now: datetime | None = None) -> int | None:
    return max(0, ((now or datetime.utcnow()) - row.db_date).days) if row.db_date else None


def db_old(row) -> bool:
    from .signature_freshness import max_days
    age = age_days(row)
    return age is None or age > max_days()


def stale(row, now: datetime | None = None) -> bool:
    """No successful reading recently: what is stored describes the past, not the unit."""
    return row.read_at is None or (now or datetime.utcnow()) - row.read_at > STALE_AFTER


def licensed(row) -> bool:
    return row.licence in ("licensed", "expires_soon")


#: What to do with a CVE on one unit; the wording lives with each screen.
NEXT = ("none", "close_gaps", "block", "apply", "update", "write", "read")


def next_step(row, item: dict) -> str:
    if stale(row):
        return "read"
    state = item["state"]
    if state == "block":
        # one network without a gap does not make the others covered
        return "close_gaps" if any(z["gaps"] for z in item["zones"]) or not item["zones"] else "none"
    if state == "detect":
        return "block"
    if state == "unused":
        return "apply"
    return "update" if db_old(row) else "write"


def device_api(row, now: datetime | None = None) -> dict:
    a = row.appliance
    return {"appliance_id": row.appliance_id, "name": a.name, "host": a.host, "firmware": a.firmware or "",
            "read_at": row.read_at.isoformat() + "Z" if row.read_at else None, "stale": stale(row, now), "error": row.error,
            "db_version": row.db_version, "db_date": row.db_date.isoformat() + "Z" if row.db_date else None,
            "db_old": db_old(row), "licence": row.licence, "licensed": licensed(row),
            "revision": hashlib.sha256((row.catalogue + row.posture + repr(sorted(_forge_cves(row.appliance_id).items()))).encode()).hexdigest()}


def missing_signature(appliance, payload: dict) -> str:
    """Why a control that switches on Fortinet's signature of a CVE would do nothing here; "" = it works."""
    cves = {str(c.get("cve-entry") or "").upper() for o in payload.get("objects") or [] if o.get("collection") == "ips/sensor"
            for e in (o.get("fields") or {}).get("entries") or [] if isinstance(e, dict) for c in e.get("cve") or []}
    if not cves:
        return ""
    from ..models_ips import IpsDevice
    row = IpsDevice.query.filter_by(appliance_id=appliance.id).first()
    if row is None or stale(row):
        try:
            row = collect(appliance)
        except IpsError as exc:
            return "SATOM could not read the signatures of %s: %s" % (appliance.name, exc)
    absent = sorted(c for c in cves if not signatures(row, c))
    if not absent:
        return ""
    when = row.db_date.date().isoformat() if row.db_date else "unknown date"
    return ("%s has no signature for %s (IPS database %s, %s): %s" % (
        appliance.name, ", ".join(absent), row.db_version or "?", when,
        "update it from FortiGuard first" if db_old(row) else "deploy a signature written by FORGE instead"))


def policies_using(appliance_id: int, sensor: str, but: str = "") -> list[str]:
    from ..models_ips import IpsDevice
    row = IpsDevice.query.filter_by(appliance_id=appliance_id).first()
    return [str(p["id"]) for p in (row.doc.get("policies") or [] if row else []) if p["sensor"] == sensor and str(p["id"]) != but]


# --------------------------------------------------------------------------- #
#  Catalogue search                                                            #
# --------------------------------------------------------------------------- #


def search(row, f: dict, sort: str = "date", desc: bool = True, family: str = "ips"):
    """Query of the Fortinet signatures of one unit; every filter runs in the database."""
    from ..models_ips import IpsSignature as S
    q = S.query.filter_by(catalogue=row.catalogue, family=family)
    if (f.get("id") or "").isdigit():
        q = q.filter(S.rule_id == int(f["id"]))
    for key, col in (("name", S.name), ("os", S.os), ("application", S.application), ("service", S.service), ("cve", S.cves),
                     ("category", S.category), ("description", S.description)):
        if f.get(key):
            q = q.filter(col.icontains(f[key], autoescape=True))
    for key, col in (("severity", S.severity), ("action", S.action)):
        if f.get(key):
            q = q.filter(col == f[key])
    if f.get("location"):
        q = q.filter(S.location.contains(f["location"], autoescape=True))
    if f.get("date"):
        try:
            q = q.filter(S.date >= date.fromisoformat(f["date"]))
        except ValueError:
            pass
    col = {"id": S.rule_id, "name": S.name, "severity": S.severity, "action": S.action, "date": S.date}.get(sort, S.date)
    return q.order_by(col.desc() if desc else col, S.rule_id.desc())


def in_use(row, sigs) -> dict[int, str]:
    """``{rule id: block | detect | unused}``: the most any policy or sniffer in use does with each signature."""
    doc = row.doc
    inline = {p["sensor"] for p in doc.get("policies") or [] if p["enabled"] and p["sensor"]}
    passive = {s["sensor"] for s in doc.get("sniffers") or []} - inline
    out = {}
    for s in sigs:
        one = {"rule_id": s.rule_id, "cves": s.cve_list, "severity": s.severity, "action": s.action, "enabled": s.enabled,
               "location": s.location, "os": s.os, "application": s.application, "service": s.service}
        got = {decide(doc["sensors"].get(n) or [], one) for n in inline}
        seen = "detect" in got or any(decide(doc["sensors"].get(n) or [], one) != "off" for n in passive)
        out[s.rule_id] = "block" if "block" in got else "detect" if seen else "unused"
    return out


def sensor_counts(row) -> dict[str, dict]:
    """``{sensor: {block, detect, off, entries}}`` over the whole catalogue of the unit."""
    sigs, out = signatures(row), {}
    for name, entries in (row.doc.get("sensors") or {}).items():
        n = {"block": 0, "detect": 0, "off": 0}
        for s in sigs:
            n[decide(entries, s)] += 1
        out[name] = {**n, "entries": len(entries)}
    return out
