"""How one published service is doing, in the words of the person who runs the
application behind it.

:func:`ask` goes to the device; :func:`answer` is what the owners read: the
stored answer, and a new question at most once a minute per service, whoever
presses refresh and on whichever worker. The rest (address, certificate, names)
comes from SATOM's copy.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta

from ..extensions import db
from ..models import AppIdPolicy, DeviceCertificate
from ..models_service_owners import ServiceAnswer
from . import dns_tool
from . import monitor_window as mw

logger = logging.getLogger(__name__)

FRESH_S = 60
WARN_DAYS = 30
MAX_NAMES = 12
MAX_POOLS = 10


def _now():
    return datetime.utcnow()


# -- the device --------------------------------------------------------------- #
def _member(pool, member, address, status, health, raw, backup="backup") -> dict:
    """*raw*: the row of the device. ``own`` is the status of the member itself
    (on FortiADC ``status`` is also out when its real server is switched off)."""
    weight = str(raw.get("weight") or "1").strip()
    return {"pool": str(pool), "member": str(member), "address": str(address),
            "status": str(status or "enable"), "health": health,
            "own": str(raw.get("status") or "enable"), "weight": int(weight) if weight.isdigit() else 1,
            "backup": raw.get(backup) == "enable", "hc": str(raw.get("hc_status") or "")}


def _ask_fortiweb(ap, name, obj) -> dict:
    from . import policy_health
    from . import server_maint as sm
    got = policy_health.probe(ap, name)
    if not got["ok"]:
        raise RuntimeError(got["error"])
    health = {(m["pool"], m["ip"], m["port"]): m["health"] for m in got["members"]}
    pools = [obj.get("server-pool") or ""] + [m["pool"] for m in got["members"]]
    client, members = ap.build_client(timeout=20.0), []
    for pool in [p for p in dict.fromkeys(pools) if p][:MAX_POOLS]:
        for r in sm._fwb_rows(client, "%s?mkey=%s" % (sm.FWB_MEMBERS, sm.quote(pool, safe=""))):
            host = str(r.get("ip") or "").strip()
            if not host or host == "0.0.0.0":
                host = str(r.get("domain") or "").strip()
            port = str(r.get("port") or "").strip()
            members.append(_member(pool, r.get("id") or r.get("mkey") or "",
                                   "%s:%s" % (host, port), r.get("status"),
                                   {"up": "up", "down": "down"}.get(
                                       health.get((pool, host, port)), "unknown"),
                                   r, "backup-server"))
    return {"members": members, "enabled": obj.get("status") != "disable",
            "monitor": obj.get("monitor-mode") == "enable", "device_says": ""}


def _ask_fortiadc(ap, name, obj) -> dict:
    from ..clients.fortiadc import FortiADCClient
    from . import adc_ops
    client = FortiADCClient(ap, timeout=20.0)
    client.login()
    row = next(iter(adc_ops.vs_runtime(client, ap.vdom or "root", only=name)), None)
    if row is None:
        raise RuntimeError("the device does not list this virtual server")
    health = {(m["pool"], m["name"], str(m["port"])): (
        "unknown" if m["health"] == "disable" else "up" if m["up"] else "down")
        for m in row["members"]}
    address = {(m["pool"], m["name"]): m["server"] for m in row["members"]}
    servers, err = client.list_with_error("load_balance_real_server", vdom=ap.vdom or "root")
    known = {} if err else {str(r.get("mkey")): r for r in servers if isinstance(r, dict)}
    pools = list(dict.fromkeys([str(obj.get("pool") or "").strip()]
                               + [m["pool"] for m in row["members"]]))
    members = []
    for pool in [p for p in pools if p][:MAX_POOLS]:
        rows, err = client.list_with_error("load_balance_pool_child_pool_member", pkey=pool,
                                           vdom=ap.vdom or "root")
        if err:
            raise RuntimeError(str(err))
        for m in rows:
            rs = str(m.get("real_server_id") or "")
            port = str(m.get("port") or "").strip()
            rec = known.get(rs) or {}
            host = address.get((pool, rs)) or (
                rec.get("address") if str(rec.get("address") or "") not in ("", "0.0.0.0")
                else rec.get("FQDN")) or rs
            status = m.get("status") if rec.get("status") in (None, "enable") else rec["status"]
            members.append(_member(pool, m.get("mkey"), "%s:%s" % (host, port), status,
                                   health.get((pool, rs, port), "unknown"), m))
    return {"members": members, "enabled": row["status"] == "enable",
            "monitor": obj.get("waf-profile") == "Alert-Only",
            "device_says": row["availability"]}


def ask(service) -> dict:
    """What the device answers now. Raises when it does not."""
    ap = service.appliance
    state, obj = mw._look(ap, service.name)
    if state == "absent":
        raise RuntimeError("the service is no longer on the device")
    if state != "found":
        raise RuntimeError("the device did not answer")
    box = mw._target(ap)
    return (_ask_fortiadc if ap.kind == "fortiadc" else _ask_fortiweb)(box, service.name, obj)


def _row(service) -> ServiceAnswer:
    q = ServiceAnswer.query.filter_by(appliance_id=service.appliance.id, service=service.name)
    row = q.first()
    if row is None:
        db.session.add(ServiceAnswer(appliance_id=service.appliance.id, service=service.name))
        try:
            db.session.commit()
        except Exception:  # noqa: BLE001 -- another worker made it first
            db.session.rollback()
        row = q.first()
    return row


def answer(service, refresh: bool = False) -> dict:
    """``{at, error, members, ...}``: the stored answer. *refresh* asks the
    device, unless somebody asked less than a minute ago or it is in
    maintenance."""
    refresh = refresh and not service.appliance.maintenance
    row = _row(service) if refresh else ServiceAnswer.query.filter_by(
        appliance_id=service.appliance.id, service=service.name).first()
    if row is None:                    # never asked, or a read-only standby
        return {"at": None, "error": ""}
    if refresh:
        # One UPDATE decides who asks: two workers never both do.
        mine = (ServiceAnswer.query.filter(
            ServiceAnswer.id == row.id,
            db.or_(ServiceAnswer.asked_at.is_(None),
                   ServiceAnswer.asked_at < _now() - timedelta(seconds=FRESH_S)))
            .update({"asked_at": _now()}, synchronize_session=False))
        db.session.commit()
        if mine:
            store(service)
        db.session.refresh(row)
    return dict(row.payload, at=row.answered_at)


def store(service) -> dict:
    """Ask the device now and store what it says. A device that does not
    answer keeps the last answer and says so."""
    row = _row(service)
    try:
        got = dict(ask(service), error="")
    except Exception as exc:  # noqa: BLE001 -- a dead device is an answer
        logger.info("service status: %s on %s: %s", service.name, service.appliance.name, exc)
        got = dict(row.payload, error="The device did not answer the last question.")
        row.payload_json = json.dumps(got)
        db.session.commit()
        return got
    row.payload_json, row.answered_at, row.asked_at = json.dumps(got), _now(), _now()
    db.session.commit()
    return got


# -- SATOM's copy -------------------------------------------------------------- #
def cached_many(services) -> dict:
    """``{service.key: DNS & LB Lookup row}`` of the services that are cached."""
    out, by_device = {}, {}
    for s in services:
        by_device.setdefault(s.appliance.id, []).append(s)
    for group in by_device.values():
        ap, names = group[0].appliance, {s.name for s in group}
        try:
            rows = (dns_tool._fortiadc_cached_rows(ap) or []) if ap.kind == "fortiadc" \
                else dns_tool._fortiweb_rows(ap, only=names)
        except Exception as exc:  # noqa: BLE001 -- the rest of the page still answers
            logger.info("service status: no copy of %s: %s", ap.name, exc)
            continue
        out.update({"%d|%s" % (ap.id, r["policy"]): r for r in rows if r["policy"] in names})
    return out


def cached(service) -> dict:
    return cached_many([service]).get(service.key, {})


def certificates(service, row=None) -> list:
    """``[{name, cn, names, days, until, state}]`` of the certificates in use."""
    row = cached(service) if row is None else row
    ap, name = service.appliance, service.name
    # The labels cert_manager._bindings_index / cert_adc._bindings write, whole:
    # a part of one would show the certificate of another service.
    if ap.kind == "fortiadc":
        labels, own = {"Virtual server " + name}, ""
    else:
        labels, own = {name}, row.get("certificate") or ""
        if row.get("sni"):
            labels.add("SNI " + row["sni"].split(" (")[0])
    out = []
    for c in DeviceCertificate.query.filter_by(appliance_id=ap.id).order_by(DeviceCertificate.name):
        if not labels & set(c.bindings) and c.name != own:
            continue
        days = c.days_left
        out.append({"name": c.name, "cn": c.cn or "", "names": c.sans or ([c.cn] if c.cn else []),
                    "days": days, "until": c.not_after.strftime("%Y-%m-%d") if c.not_after else "",
                    "state": "unknown" if days is None else "expired" if days < 0
                    else "soon" if days < WARN_DAYS else "ok"})
    return out


def shared_with(service, members) -> list:
    """Other services of the device on the same pools, by name or through a
    content routing rule."""
    from ..models_cache import DeviceObject
    pools = {m["pool"] for m in members}
    ap = service.appliance
    adc = ap.kind == "fortiadc"
    objs = lambda logical: DeviceObject.query.filter_by(  # noqa: E731
        appliance_id=ap.id, logical_name=logical, layer="config", depth=0)
    routes = {o.mkey for o in objs("load_balance_content_routing" if adc else "http_content_routing")
              if (o.payload or {}).get("pool" if adc else "server-pool") in pools}
    if adc:
        rows = dns_tool._fortiadc_cached_rows(ap) or []
        via = {o.mkey: str((o.payload or {}).get("content-routing-list") or "").split()
               for o in objs("load_balance_virtual_server")}
    else:
        rows = dns_tool._fortiweb_rows(ap)
        via = {r["policy"]: str(r.get("routing") or "").split(", ") for r in rows}
    return sorted({r["policy"] for r in rows if r["policy"] != service.name
                   and (r.get("pool") in pools or routes & set(via.get(r["policy"]) or ()))})


def names_of(service, row, certs) -> list:
    """The DNS names the service answers for, as far as SATOM can tell."""
    out = []
    for n in [dns_tool.spo_fqdn(service.name, dns_tool.spo_rules())] + [
            x for c in certs for x in c["names"]]:
        n = str(n or "").strip().rstrip(".").lower()
        if n and "*" not in n and dns_tool._FQDN_RE.match(n) and n not in out:
            out.append(n)
    return out[:MAX_NAMES]


def check_names(names, vip) -> list:
    """``[{name, state, text}]``: does each name lead to the service?"""
    servers = [s for s in dns_tool.dns_servers() if s.get("enabled", True)]
    if not names or not servers:
        return []
    want = {dns_tool.norm_ip(v) for v in str(vip or "").split(",")} - {""}
    got = dns_tool.lookup_many(list(names), servers)
    out = []
    for n in names:
        ips = {ip for s in servers for ip in dns_tool.answer_ips(got.get((n, s["name"]), []))}
        if not ips:
            state, text = "none", "DNS does not know this name."
        elif not want:
            state, text = "unknown", "SATOM does not know the address of the service."
        elif ips <= want:
            state, text = "ok", "Leads to your service."
        elif ips & want:
            state, text = "mixed", "Some DNS servers lead to your service, others elsewhere."
        else:
            state, text = "elsewhere", ("Leads to another address. That is normal behind address "
                                        "translation or a CDN.")
        out.append({"name": n, "state": state, "text": text})
    return out


def appid_of(service) -> str:
    b = AppIdPolicy.query.filter_by(appliance_id=service.appliance.id,
                                    server_policy=service.name).first()
    return b.app.app_id if b is not None and b.app else ""


# -- one sentence --------------------------------------------------------------- #
def count(ans) -> tuple:
    """``(answering, total)`` of the servers."""
    members = ans.get("members") or []
    return (sum(m["status"] == "enable" and m["health"] != "down" for m in members), len(members))


def verdict(service, ans, certs) -> dict:
    """``{light: ok|warn|bad|unknown, text}``: what is wrong, worst first."""
    def say(light, text):
        return {"light": light, "text": text}
    if service.appliance.maintenance:
        return say("unknown", "The device is in maintenance. The WAF team is working on it.")
    if not ans.get("at"):
        return say("unknown", ans.get("error") or "Not checked yet. Press Refresh.")
    if not ans.get("enabled"):
        return say("bad", "The service is switched off.")
    members = ans.get("members") or []
    up, total = count(ans)
    out = [m for m in members if m["status"] != "enable"]
    if not total:
        return say("bad", "The service has no server.")
    if not up:
        return say("bad", "Your application does not answer: none of the %d servers is up." % total
                   if total > 1 else "Your application does not answer: its server is down.")
    expired = [c for c in certs if c["state"] == "expired"]
    if expired:
        return say("bad", "The certificate %s expired on %s." % (expired[0]["name"],
                                                                 expired[0]["until"]))
    if ans.get("error"):
        return say("unknown", ans["error"] + " This is the answer before that.")
    if up < total:
        if len(out) == total - up:
            return say("warn", "%d of %d servers are up; %s out for maintenance." % (
                up, total, "one is" if len(out) == 1 else "%d are" % len(out)))
        return say("warn", "%d of %d servers are up." % (up, total))
    # Nobody checks these servers: "answers" would be a guess.
    blind = all(m["health"] == "unknown" for m in members)
    said = ("The service is on. Its servers have no health check, so SATOM cannot tell "
            "whether they answer." if blind else "Your application answers.")
    soon = [c for c in certs if c["state"] == "soon"]
    if soon:
        return say("warn", said + " The certificate %s ends in %d days." % (
            soon[0]["name"], soon[0]["days"]))
    if ans.get("monitor"):
        return say("warn", said + " Attacks are only logged, not blocked.")
    return say("unknown" if blind else "ok", said)
