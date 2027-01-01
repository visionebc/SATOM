"""Retire a device: the guided way out of SATOM (views/device_retire.py).

The list of steps is computed from SATOM's own database each time somebody
looks at it, so it can be stopped and continued on another day by somebody
else. Only a button asks the device or a DNS system. A step SATOM cannot check
needs a person's tick with a note, and the tick counts for what was on the
screen at that moment: when the step lists something else later, it is open
again.

The end is the existing delete (``device_identity.deregister``). Before it, the
last backup is proven, every step is checked once more and the report is
stored; after it, SATOM looks whether the passwords are really gone.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from types import SimpleNamespace

from flask_babel import gettext as _
from sqlalchemy import and_, or_
from sqlalchemy.exc import IntegrityError

from ..extensions import db
from ..models import (AppSetting, Appliance, ChangeRequest, DeviceCertificate, ManagedCertificate,
                      MonitorProbe, Profile, ScheduledAction, chassis_siblings)
from ..models_backup import ConfigBackup
from ..models_daily import DeviceRetirement as R
from . import backup, device_accounts, dns_tool, job_progress, secret_backend
from .audit import log_action

#: A step in one of these states does not hold up the end.
FINE = ("done", "none", "end")
#: Somebody who started the end and never came back frees it after this.
STUCK = timedelta(minutes=10)
#: What DNS answered counts as checked for this long.
DNS_AGE = timedelta(hours=24)
#: The DNS systems hand over at most this many records in one answer.
DNS_CAP = 200
KEEP_DAYS = (30, 90, 365, 1095, 3650)


class RetireError(ValueError):
    """A plain sentence for the person in front of the page."""


def titles() -> dict:
    return {
        "backup": _("Last backup"),
        "services": _("Services still on it"),
        "dns": _("DNS names that point to it"),
        "certificates": _("Certificates and private keys"),
        "accounts": _("Accounts and passwords"),
        "licence": _("Licence and erasing"),
        "monitoring": _("Monitoring"),
        "automations": _("Automations and templates"),
        "logs": _("Logs sent elsewhere"),
        "inventory": _("Inventory outside SATOM"),
        "changes": _("Open changes and incidents"),
    }


# --------------------------------------------------------------------------- #
#  the device                                                                  #
# --------------------------------------------------------------------------- #
def _rows(appliance) -> list:
    """This row, and the members that go with a cluster."""
    return [appliance] + (appliance.cluster_members() if appliance.is_cluster else [])


def _stays(appliance) -> str:
    """The name through which the same box stays in SATOM (another ADOM row)."""
    if appliance.is_cluster:
        return ""
    others = chassis_siblings(appliance, include_self=False)
    return others[0].name if others else ""


def _is_ip(text) -> bool:
    return dns_tool._is_ip((text or "").strip())


def facts_of(appliance) -> dict:
    from .device_identity import for_slug, slug_for
    ident = for_slug(slug_for(appliance.name))
    rows = _rows(appliance)
    return {"id": appliance.id, "kind": appliance.kind, "host": appliance.host, "port": appliance.port,
            "vdom": appliance.vdom, "firmware": appliance.firmware or "",
            "serial": appliance.serial or (ident.serial if ident else "") or "",
            "members": [m.name for m in rows[1:]], "stays": _stays(appliance),
            "cluster": appliance.parent.name if appliance.is_cluster_member and appliance.parent else "",
            "ips": sorted({r.host for r in rows if _is_ip(r.host)} | set(_service_ips(appliance)))}


def appliance_of(rec):
    return db.session.get(Appliance, rec.appliance_id) if rec.appliance_id else None


def visible(rec, user) -> bool:
    """May this person see the retirement? Same rule as the device; when that is
    gone, the same rule on what was noted about it."""
    from ..models import can_view_maintenance, visible_appliances
    from . import device_scope, product_scope
    if appliance_of(rec) is not None:
        return visible_appliances(user=user).filter(Appliance.id == rec.appliance_id).count() > 0
    gone = SimpleNamespace(is_cluster=False, **{k: rec.facts.get(k) for k in ("id", "kind", "host", "port", "vdom")})
    return (can_view_maintenance(user) and product_scope.visible_product(gone.kind)
            and device_scope.reaches(gone, product_scope.adoms_of(user), product_scope.device_scope_of(user)))


def open_for(appliance_id):
    return R.query.filter(R.appliance_id == appliance_id, R.state.in_((R.OPEN, R.ENDING))).first()


# --------------------------------------------------------------------------- #
#  the steps                                                                   #
# --------------------------------------------------------------------------- #
def _step(state, text, items=(), how="", links=()) -> dict:
    return {"state": state, "text": text, "items": list(items), "how": how, "links": list(links)}


def _day(at) -> str:
    return at.strftime("%Y-%m-%d %H:%M") + " UTC" if at else _("never")


def _service_rows(appliance) -> list[dict]:
    """The services in SATOM's copy of the device; no call to it."""
    from ..views.architecture import _policy_names
    out = {}
    for row in _rows(appliance):
        if row.kind == "fortiweb":
            found = dns_tool._fortiweb_rows(row)
            # The daily copy knows first that a service is gone; the deep one may be older.
            now = set(_policy_names(row.id, "config"))
            if now or _read_at([row.id]):
                known = {r["policy"]: r for r in found}
                found = [known.get(n) or {"policy": n, "_aid": row.id} for n in now]
        elif row.kind == "fortiadc":
            found = dns_tool._fortiadc_cached_rows(row) or []
        else:
            found = []
        for r in found:
            out.setdefault(r["policy"], r)
    return [out[k] for k in sorted(out)]


def _service_ips(appliance) -> list[str]:
    return dns_tool.match_ips(_service_rows(appliance))


def _read_at(ids):
    """When SATOM last read the whole device well."""
    from ..models_cache import SyncRun
    return db.session.query(db.func.max(SyncRun.started_at)).filter(
        SyncRun.appliance_id.in_(ids), SyncRun.section == "_all", SyncRun.status == "ok").scalar()


def _backup_step(c):
    b = c.rec.backup
    if not b:
        return _step("todo", _("Nothing is removed before the last backup of this device is proven."))
    try:
        cb = db.session.get(ConfigBackup, b["id"])
        if cb is None:
            raise RetireError(_("the file is no longer in SATOM"))
        if hashlib.sha256(backup.read_vault_bytes(cb)).hexdigest() != b["sha256"]:
            raise RetireError(_("the file is not the one that was proven"))
    except Exception as exc:  # noqa: BLE001 -- whatever the disk says, the proof is gone
        return _step("todo", _("The proven backup cannot be used any more: %(why)s. Take another one.", why=exc))
    return _step("done", b["text"], [_("File %(file)s, %(size)s bytes", file=b["file"], size=b["size"]),
                                     "SHA-256 %s" % b["sha256"]])


def _services_step(c):
    from ..models_emergency import MonitorWindow
    a = c.appliance
    if c.cluster:
        return _step("none", _("The services belong to the cluster %(name)s, which stays in SATOM.", name=c.cluster))
    links = [(_("Service management"), "workspace.appliance", {"appliance_id": a.id})] if a.kind == "fortiweb" else []
    links += [(label, "apps.page", {"slug": slug}) for slug, label in (
        ("fleet-clone", _("Clone services to several devices")), ("spo-delete", _("Delete a service")))
        if c.plugin(slug)]
    if a.kind not in ("fortiweb", "fortiadc"):
        return _step("unknown", _("SATOM keeps no list of services for this product. Look on the device who still uses it."))
    rows = _service_rows(a)
    dns_tool.attach_appids(rows)
    items = []
    for r in rows:
        fields = (r.get("_appid") or {}).get("fields") or {}
        who = " ".join(str(fields.get(k) or "") for k in ("customer", "label")).strip()
        bits = [r["policy"], r.get("service_ip") or "", "AppID %s" % r["app_id"] if r.get("app_id") else "", who]
        items.append(" · ".join(b for b in bits if b))
    items += [_("Traffic is being moved on %(service)s: finish it or go back first", service=w.service)
              if w.kind == "shift" else _("Monitor only is still open on %(service)s: end it first", service=w.service)
              for w in MonitorWindow.query.filter(MonitorWindow.appliance_id.in_(c.ids),
                                                  MonitorWindow.state.in_(MonitorWindow.ACTIVE))]
    read = _read_at(c.ids)
    if items:
        return _step("todo", _("Move these services to another device, or delete them. Last read: %(at)s.", at=_day(read)), items,
                     _("If the services may stop together with the device, tick the step and write who agreed."), links)
    if read is None:
        return _step("unknown", _("SATOM has not read this device yet, so it knows no service. Read the device again."))
    if read < c.rec.started_at:
        return _step("unknown", _("SATOM's copy lists no service, but it is older than the start of this list (%(at)s). Read the device again.",
                                  at=_day(read)))
    return _step("done", _("No service is left on it. Read from the device: %(at)s.", at=_day(read)))


def _dns_step(c):
    asked = c.steps.get("dns", {}).get("asked")
    links = [(_("Delete a hostname and its service"), "apps.page", {"slug": "dns-decommission"})] \
        if c.plugin("dns-decommission") else []
    if not asked:
        return _step("unknown", _("Not asked yet. SATOM asks the DNS systems it knows for names that point to %(ips)s.",
                                  ips=", ".join(c.ips) or c.appliance.host or "-"), links=links)
    at = datetime.fromisoformat(asked["at"])
    text = _("Asked %(at)s: %(who)s.", at=_day(at), who=", ".join(asked["who"]) or _("no DNS system is set up in SATOM"))
    if asked["records"]:
        return _step("todo", text, asked["records"], _("Delete these names, or let them point to the new device. Then ask again."), links)
    if asked["problems"] or not asked["who"]:
        return _step("unknown", text, asked["problems"],
                     _("SATOM cannot say that no name is left. Search your DNS for the addresses and tick the step."), links)
    if datetime.utcnow() - at > DNS_AGE:
        return _step("unknown", _("No name was found, but that was asked at %(at)s. Ask again.", at=_day(at)), links=links)
    return _step("done", text + " " + _("No name points to it."))


def _certificates_step(c):
    certs = [m for m in ManagedCertificate.query.filter(ManagedCertificate.appliance_id.in_(c.ids))
             .order_by(ManagedCertificate.name) if m.has_private_key]
    on_box = DeviceCertificate.query.filter(DeviceCertificate.appliance_id.in_(c.ids),
                                            DeviceCertificate.store == "Local").count()
    note = _("%(n)s local certificates are stored on the device itself; their keys go when it is erased.", n=on_box) if on_box else ""
    if not certs:
        return _step("none", " ".join(filter(None, (_("SATOM keeps no private key for this device."), note))))
    return _step("todo", " ".join(filter(None, (_("SATOM deletes these certificates and their private keys together with the device."), note))),
                 [_("%(name)s, valid until %(day)s", name=m.name, day=m.expires_at.strftime("%Y-%m-%d") if m.expires_at else "?") for m in certs],
                 _("Are they needed on another device? Move them first. Then tick the step."),
                 [(_("Certificates"), "cert_manager.index", {})])


def _accounts_step(c):
    if c.cluster or c.stays:
        return _step("none", _("The accounts belong to %(name)s, which stays in SATOM.", name=c.cluster or c.stays))
    A = device_accounts.Account
    kinds = {A.KIND_SATOM: _("SATOM signs in with it"), A.KIND_EMERGENCY: _("emergency account"), A.KIND_TEMPORARY: _("temporary account")}
    items = ["%s (%s)" % (x.username, kinds.get(x.kind, x.kind)) for x in _accounts(c.ids)]
    text = (_("At the end SATOM deletes the passwords of this device from its database and from the Vault.")
            if secret_backend.active() else _("At the end SATOM deletes the passwords of this device from its database."))
    if not items:
        return _step("end", text)
    return _step("todo", text + " " + _("These accounts made by SATOM are still on the device:"), items,
                 _("Remove the emergency and temporary accounts with the button. The account SATOM signs in with goes when the device is erased: tick the step when that is arranged."))


def _licence_step(c):
    if c.stays:
        return _step("none", _("The box stays in SATOM as %(name)s.", name=c.stays))
    return _step("todo", _("SATOM cannot do this. Serial number: %(serial)s.", serial=c.rec.facts.get("serial") or _("unknown")), [],
                 _("In the Fortinet support portal, take the licence off this serial number or move it to the new device. Then erase the device (factory reset) or destroy its disk: it still holds the configuration, keys and passwords."))


def _monitoring_step(c):
    from ..models_metrics import ScrapeTarget
    from ..models_service_checks import ServiceCheck
    n = (MonitorProbe.query.filter(MonitorProbe.appliance_id.in_(c.ids)).count()
         + ScrapeTarget.query.filter(ScrapeTarget.appliance_id.in_(c.ids)).count())
    text = _("SATOM removes %(n)s probes and metric collectors of this device at the end. Until then it is in maintenance: no alerts.", n=n)
    ips = [] if c.stays else c.ips
    here = re.compile(r"(?<![\d.])(%s)(?![\d.])" % "|".join(re.escape(i) for i in ips)) if ips else None
    checks = [s for s in ServiceCheck.query.filter_by(enabled=True) if here and here.search(s.target_json or "")]
    if checks:
        return _step("todo", text + " " + _("These service checks still ask one of its addresses and would raise an alarm:"),
                     [s.name for s in checks], _("Delete them or give them the new address."),
                     [(_("Service checks"), "service_checks.index", {})])
    return _step("end", text)


def _automations_step(c):
    from ..models_triggers import Trigger
    from . import device_scope, template_bindings
    only, less = [], []
    ids = set(map(str, c.ids))
    for kind, name, on, targets in (
            [(_("Automation"), x.name, x.enabled, x.targets_list) for x in ScheduledAction.query.order_by(ScheduledAction.name)]
            + [(_("Trigger"), x.name, x.enabled, json.loads(x.conditions_json or "{}").get("appliance_ids") or [])
               for x in Trigger.query.order_by(Trigger.name)]):
        targets = set(map(str, targets))
        if on and targets & ids:
            (less if targets - ids else only).append((kind, name))
    keys = set() if c.stays else {device_scope.entry_key(r) for r in c.rows}
    profiles = [p.name for p in Profile.query.order_by(Profile.name)
                if any(keys & set(v) for v in (p.device_scope_map or {}).values() if isinstance(v, dict))]
    items = [_("%(kind)s %(name)s: only for this device, SATOM switches it off", kind=k, name=n) for k, n in only]
    items += [_("Profile %(name)s is limited to this device: change its device list", name=n) for n in profiles]
    more = [_("%(kind)s %(name)s: goes on without this device", kind=k, name=n) for k, n in less]
    more += [_("Template %(name)s: the assignment is removed, the template stays", name=b.name)
             for i in c.ids for b in template_bindings.for_appliance(i)]
    links = [(_("Automations"), "scheduled_actions.index", {}), (_("Triggers"), "triggers.index", {})]
    if items:
        return _step("todo", _("Look whether another device must take over the work of these."), items + more, links=links)
    if more:
        return _step("end", _("SATOM takes this device out at the end."), more)
    return _step("none", _("Nothing is tied to this device."))


def _logs_step(c):
    from ..models_sentinel import SentinelEdgeMap
    users = [db.session.get(Appliance, m.appliance_id) for m in
             SentinelEdgeMap.query.filter(SentinelEdgeMap.analyzer_id.in_(c.ids))]
    users = sorted(u.name for u in users if u is not None)
    if users:
        return _step("todo", _("SATOM reads the border logs of these devices from this FortiAnalyzer:"), users,
                     _("Choose another FortiAnalyzer for them in Sentinel. Let every device that sends logs here send them elsewhere."))
    if c.stays:
        return _step("none", _("The box stays in SATOM as %(name)s.", name=c.stays))
    return _step("todo", _("SATOM cannot see where the device is registered."), [],
                 _("FortiAnalyzer: Device Manager, choose the device, Delete; keep its old logs as long as your rules ask. Syslog server or SIEM: remove %(host)s as a source, so that its silence raises no alarm.",
                   host=c.appliance.host or ", ".join(r.host or "" for r in c.rows[1:])))


def _inventory_step(c):
    from . import netbox_client, veyrs_link
    pairs = netbox_client.device_map()
    items = [_("NetBox: %(name)s is linked to object %(id)s. Set it to Decommissioning there or delete it.", name=r.name, id=pairs[str(r.id)])
             for r in c.rows if str(r.id) in pairs]
    if not items and netbox_client.is_configured():
        items.append(_("NetBox: SATOM knows no link. Search there for the name and the serial number."))
    if veyrs_link.config()["enabled"]:
        items.append(_("VEYRS: delete the asset with this name, or its open findings stay."))
    if not items:
        return _step("none", _("No inventory system is connected to SATOM."))
    return _step("todo", _("SATOM changes nothing in these systems."), items)


def _changes_step(c):
    from ..models_incidents import OpIncident
    from ..models_service_owners import ServiceRequest
    ids = set(map(str, c.ids))
    items = [_("Change request %(ref)s (%(status)s): %(title)s", ref=cr.ref or "#%s" % cr.id, status=cr.status, title=cr.title)
             for cr in ChangeRequest.query.filter(ChangeRequest.status.notin_(ChangeRequest.TERMINAL)).order_by(ChangeRequest.id)
             if ids & set(map(str, cr.device_ids_list))]
    items += [_("Incident %(ref)s: %(title)s", ref=i.ref, title=i.title) for i in
              OpIncident.query.filter(OpIncident.appliance_id.in_(c.ids), OpIncident.status.in_(OpIncident.OPEN_STATUSES))]
    items += [_("Request from a service owner: %(title)s", title=r.title) for r in
              ServiceRequest.query.filter(ServiceRequest.appliance_id.in_(c.ids), ServiceRequest.state == "open")]
    if not items:
        return _step("done", _("No change request and no incident is open for this device."))
    return _step("todo", _("Finish or cancel these first."), items,
                 _("A change that also covers other devices may stay open: tick the step and say so."),
                 [(_("Change requests"), "change_requests.index", {}), (_("Incidents"), "incidents.index", {}),
                  (_("Requests from owners"), "service_requests.index", {})])


STEPS = (("backup", _backup_step), ("services", _services_step), ("dns", _dns_step),
         ("certificates", _certificates_step), ("accounts", _accounts_step), ("licence", _licence_step),
         ("monitoring", _monitoring_step), ("automations", _automations_step), ("logs", _logs_step),
         ("inventory", _inventory_step), ("changes", _changes_step))


def _accounts(ids) -> list:
    A = device_accounts.Account
    return A.query.filter(A.appliance_id.in_(ids), A.state != A.REMOVED).order_by(A.id).all()


def _seen(step) -> str:
    """What a tick stands for: the things listed, not the wording around them."""
    return hashlib.sha256(json.dumps(sorted(step["items"])).encode()).hexdigest()[:16]


def steps(rec) -> list[dict]:
    from . import studio_apps
    appliance = appliance_of(rec)
    rows = _rows(appliance)
    c = SimpleNamespace(rec=rec, appliance=appliance, rows=rows, ids=[r.id for r in rows], steps=rec.steps,
                        stays=_stays(appliance),
                        cluster=appliance.parent.name if appliance.is_cluster_member and appliance.parent else "",
                        plugin=lambda slug: studio_apps.get(slug) is not None, ips=rec.facts.get("ips") or [])
    names, out = titles(), []
    for key, compute in STEPS:
        try:
            step = compute(c)
        except Exception as exc:  # noqa: BLE001 -- one unreadable corner is "not checked", never "fine"
            db.session.rollback()
            step = _step("unknown", _("SATOM could not check this: %(why)s", why="%s: %s" % (type(exc).__name__, exc)))
        step.update(key=key, title=names[key], seen=_seen(step), tick=None, stale=False,
                    can_tick=key != "backup" and step["state"] in ("todo", "unknown"))
        tick = rec.steps.get(key, {}).get("tick")
        if tick and step["can_tick"]:
            step["stale"] = tick["seen"] != step["seen"]
            step["tick"] = None if step["stale"] else tick
        step["ok"] = step["state"] in FINE or bool(step["tick"])
        out.append(step)
    return out


def missing(found) -> list[str]:
    return [s["title"] for s in found if not s["ok"]]


# --------------------------------------------------------------------------- #
#  start, tick, cancel                                                         #
# --------------------------------------------------------------------------- #
def start(appliance, reason: str, user):
    reason = " ".join((reason or "").split())
    if len(reason) < 5:
        raise RetireError(_("Write why this device is retired."))
    facts = facts_of(appliance)
    facts["maintenance"] = {str(r.id): bool(r.maintenance) for r in _rows(appliance)}
    rec = R(appliance_id=appliance.id, device_name=appliance.name, facts_json=json.dumps(facts),
            open_key=str(appliance.id), reason=reason[:500], started_by=user.username)
    db.session.add(rec)
    for row in _rows(appliance):
        row.maintenance = True
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        if open_for(facts["id"]) is None:
            raise
        raise RetireError(_("Somebody has already started to retire this device.")) from None
    log_action("appliance.retire_start", target=appliance.name, extra={"reason": rec.reason})
    return rec


def _open(rec) -> None:
    db.session.refresh(rec)
    if rec.state != R.OPEN or appliance_of(rec) is None:
        raise RetireError(_("This list is no longer open."))


def _note(rec, key, **values) -> None:
    data = rec.steps
    entry = data.setdefault(key, {})
    entry.update(values)
    data[key] = {k: v for k, v in entry.items() if v is not None}
    rec.steps_json = json.dumps(data)
    db.session.commit()


def tick(rec, key: str, note: str, seen: str, user) -> None:
    _open(rec)
    step = next((s for s in steps(rec) if s["key"] == key and s["can_tick"]), None)
    if step is None:
        raise RetireError(_("This step cannot be ticked by hand."))
    if step["seen"] != seen:
        raise RetireError(_("This step changed while you had the page open. Read it again."))
    note = " ".join((note or "").split())
    if len(note) < 3:
        raise RetireError(_("Write a short note: what was done, or who agreed."))
    _note(rec, key, tick={"by": user.username, "at": datetime.utcnow().isoformat(), "note": note[:300], "seen": seen})
    log_action("appliance.retire_step", target=rec.device_name, extra={"step": key, "note": note[:300]})


def untick(rec, key: str) -> None:
    _open(rec)
    _note(rec, key, tick=None)
    log_action("appliance.retire_step", target=rec.device_name, extra={"step": key, "note": "tick removed"})


def cancel(rec, user) -> None:
    """The device stays; its maintenance is what it was before the start."""
    won = R.query.filter_by(id=rec.id, state=R.OPEN).update(
        {"state": R.CANCELLED, "open_key": None, "ended_by": user.username, "ended_at": datetime.utcnow()},
        synchronize_session=False)
    for row_id, before in (rec.facts.get("maintenance") or {}).items() if won else ():
        row = db.session.get(Appliance, int(row_id))
        if row is not None:
            row.maintenance = before
    db.session.commit()
    if not won:
        raise RetireError(_("This list is no longer open."))
    log_action("appliance.retire_cancel", target=rec.device_name)


# --------------------------------------------------------------------------- #
#  the buttons that ask or change something outside SATOM                      #
# --------------------------------------------------------------------------- #
def read_again(rec, user) -> None:
    from . import device_sync
    _open(rec)
    run = device_sync.sync_device(appliance_of(rec), publish=False, user_label=user.username)
    if run.status != "ok":
        raise RetireError(_("The device could not be read: %(why)s", why=run.detail or run.status))


def ask_dns(rec, user) -> None:
    """Reverse names of every address, and every record the DNS systems hand over."""
    from .dns_providers.resolver import enabled_backends
    _open(rec)
    appliance = appliance_of(rec)
    ips = set(rec.facts.get("ips") or []) | set(_service_ips(appliance))
    if _stays(appliance):
        ips.discard(appliance.host)      # the box keeps its own name
    who, problems, records = [], [], set()
    for backend in enabled_backends("dns"):
        job_progress.step(_("Asking %(name)s", name=backend.name))
        who.append(backend.name)
        try:
            found = backend.instance().list_records()
        except Exception as exc:  # noqa: BLE001
            problems.append(_("%(name)s did not answer: %(why)s", name=backend.name, why=str(exc)[:200]))
            continue
        records |= {"%s %s %s (%s)" % (r.name, r.type, r.value, backend.name) for r in found if (r.value or "").split("/")[0] in ips}
        if not found:
            problems.append(_("%(name)s hands over no list of its records", name=backend.name))
        elif len(found) >= DNS_CAP:
            problems.append(_("%(name)s handed over only its first %(n)s records", name=backend.name, n=len(found)))
    servers = [s for s in dns_tool.dns_servers() if s.get("enabled", True)]
    job_progress.step(_("Asking %(n)s DNS servers for reverse names", n=len(servers)))
    for (ip, server), names in dns_tool.lookup_many(sorted(ips), servers).items():
        bad = [n for n in names if n in ("timeout", "error", "invalid server")]
        records |= {"%s PTR %s (%s)" % (ip, n, server) for n in names if n not in bad and n not in ("No result", "invalid name")}
        if bad:
            problems.append(_("%(name)s did not answer: %(why)s", name=server, why=bad[0]))
    if not who:
        problems.append(_("No DNS system with a list of records is set up in SATOM, so names that only point forward are not seen"))
    data = rec.facts
    data["ips"] = sorted(ips)
    rec.facts_json = json.dumps(data)
    _note(rec, "dns", asked={"at": datetime.utcnow().isoformat(), "by": user.username, "records": sorted(records),
                             "problems": sorted(set(problems)), "who": who + [s["name"] for s in servers]})


def remove_accounts(rec, user) -> tuple[int, list[str]]:
    """The emergency and temporary accounts SATOM made, deleted on the device."""
    _open(rec)
    if _backup_step(SimpleNamespace(rec=rec))["state"] != "done":
        raise RetireError(_("Nothing is removed before the last backup of this device is proven."))
    A, n, failed = device_accounts.Account, 0, []
    for account in _accounts([r.id for r in _rows(appliance_of(rec))]):
        if account.kind == A.KIND_SATOM:
            continue
        name = account.username
        try:
            device_accounts.remove(account.id, retiring=True)
            n += 1
        except Exception as exc:  # noqa: BLE001 -- the next account may still work
            failed.append("%s: %s" % (name, exc))
    return n, failed


# --------------------------------------------------------------------------- #
#  the last backup                                                             #
# --------------------------------------------------------------------------- #
def existing_backups(appliance) -> list:
    ids = {r.id for r in _rows(appliance) + chassis_siblings(appliance)}
    if appliance.parent is not None:
        ids.add(appliance.parent_id)
    return (ConfigBackup.query.filter(ConfigBackup.appliance_id.in_(ids))
            .order_by(ConfigBackup.id.desc()).limit(20).all())


def _prove(cb, kind: str) -> tuple[dict, str]:
    """``(facts, sentence)`` of a stored file; RetireError when it proves nothing."""
    from . import backup_server, device_maint
    try:
        data = backup.read_vault_bytes(cb)
    except Exception as exc:  # noqa: BLE001
        raise RetireError(_("The stored file cannot be read: %(why)s", why=exc)) from None
    if not data:
        raise RetireError(_("The file is empty."))
    texts = [s["text"] for s in backup_server._extract_texts(cb.filename, data)["sections"]]
    entries = sum(sum(device_maint._object_counts(t).values()) for t in texts)
    refusal = device_maint.restore_refusal(SimpleNamespace(kind=kind), data, device_maint.device_password())
    # A text copy opens too, but no device is known to take it back.
    own_file = not refusal and (kind == "fortiadc" or (kind == "fortiweb" and backup.classify(data) == backup.pkg.KIND_PACKAGE))
    closed = not entries and not refusal and (data[:5] == b"#FGBK" or kind == "fortiauthenticator")
    if not entries and not closed:
        raise RetireError(_("SATOM finds no configuration in this file."))
    if closed:
        text = _("The device's own backup file. SATOM cannot look inside: it checked the kind of file, its size and its checksum.")
    elif own_file:
        text = _("Opened: %(n)s configuration entries. The device can restore this file.", n=entries)
    else:
        text = _("Opened: %(n)s configuration entries. It is readable text: good for looking things up, but do not count on restoring it.", n=entries)
    return {"id": cb.id, "file": cb.filename, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "taken_at": cb.created_at.isoformat(), "entries": entries}, text


def _keep(rec, cb, user, note: str = "") -> None:
    found, text = _prove(cb, appliance_of(rec).kind)
    when = _("Taken %(at)s.", at=_day(cb.created_at))
    if note:
        when += " " + _("Older file accepted by %(who)s: %(note)s.", who=user.username, note=note.rstrip("."))
    found.update(text=when + " " + text, note=note, by=user.username, proven_at=datetime.utcnow().isoformat())
    rec.backup_json = json.dumps(found)
    rec.keep_until = datetime.utcnow() + timedelta(days=365)     # the person chooses at the end
    db.session.commit()
    log_action("appliance.retire_backup", target=rec.device_name,
               extra={"file": cb.filename, "sha256": found["sha256"], "accepted": bool(note)})


def take_backup(rec, user) -> None:
    from . import device_backup_sched, device_maint, ha
    _open(rec)
    owner = device_backup_sched.owner(appliance_of(rec))
    job_progress.step(_("Asking %(name)s for its configuration", name=owner.name))
    try:
        data, ext, note = device_backup_sched._file(ha.connection_row(owner))
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        raise RetireError(_("The device gave no backup: %(why)s. If it can no longer be reached, accept an older file below.",
                            why=exc)) from None
    cb = backup.store_bytes(appliance_id=owner.id, appliance_name=owner.name, data=data,
                            filename="satom_last_%s_%s%s" % (owner.name, device_maint.stamp(), ext),
                            source="device", created_by=user.username, firmware=owner.firmware, note=note)
    job_progress.step(_("Reading the stored file back"))
    _keep(rec, cb, user)


def accept_backup(rec, backup_id, note: str, user) -> None:
    _open(rec)
    cb = next((b for b in existing_backups(appliance_of(rec)) if b.id == backup_id), None)
    if cb is None:
        raise RetireError(_("Choose one of the files in the list."))
    note = " ".join((note or "").split())
    if len(note) < 5:
        raise RetireError(_("Write why an older file is good enough."))
    _keep(rec, cb, user, note[:300])


def delete_backup(rec) -> None:
    """After its date only: ``backup.delete_vault`` refuses before."""
    cb = db.session.get(ConfigBackup, rec.backup.get("id") or 0)
    if rec.state != R.DONE or cb is None:
        raise RetireError(_("The file is no longer in SATOM"))
    try:
        backup.delete_vault(cb)
    except backup.BackupKept:
        raise RetireError(_("This backup must be kept until %(day)s.", day=rec.keep_until.strftime("%Y-%m-%d"))) from None
    log_action("appliance.retire_backup_delete", target=rec.device_name, extra={"file": rec.backup.get("file")})


# --------------------------------------------------------------------------- #
#  the end                                                                     #
# --------------------------------------------------------------------------- #
def end(rec, typed: str, keep_days, user) -> None:
    """One person ends it. Whatever stops it before the device is gone leaves the
    list open; after that, calling it again finishes the rest."""
    from . import device_identity
    if (typed or "").strip() != rec.device_name:
        raise RetireError(_("The name is not the name of the device. Nothing was removed."))
    if keep_days not in KEEP_DAYS:
        raise RetireError(_("Choose how long the last backup is kept."))
    now = datetime.utcnow()
    won = R.query.filter(R.id == rec.id, or_(R.state == R.OPEN, and_(R.state == R.ENDING, R.ended_at < now - STUCK))).update(
        {"state": R.ENDING, "ended_by": user.username, "ended_at": now}, synchronize_session=False)
    db.session.commit()
    if won != 1:
        raise RetireError(_("Somebody else is ending this right now, or it is already over."))
    db.session.refresh(rec)
    rec_id, appliance_id = rec.id, rec.appliance_id
    if appliance_of(rec) is not None:
        try:
            _remove(rec, now + timedelta(days=keep_days), device_identity)
        except Exception as exc:  # noqa: BLE001
            db.session.rollback()
            rec = db.session.get(R, rec_id)
            if appliance_id and Appliance.query.filter_by(id=appliance_id).count():
                rec.state, rec.ended_by, rec.ended_at = R.OPEN, "", None
                db.session.commit()
                if isinstance(exc, RetireError):
                    raise
                log_action("appliance.retire_failed", target=rec.device_name, extra={"error": type(exc).__name__})
                raise RetireError(_("The device could not be removed: %(why)s. It is still in SATOM and this list is open again.",
                                    why=type(exc).__name__)) from exc
            # the row is gone and only the clean-up after it failed: go on, and look below
    _finish(rec)
    log_action("appliance.retire_end", target=rec.device_name,
               extra={"backup": rec.backup.get("file"), "keep_until": rec.keep_until.strftime("%Y-%m-%d"),
                      "not_clean": [x["text"] for x in rec.report["after"] if not x["ok"]]})


def _remove(rec, keep_until, device_identity) -> None:
    appliance = appliance_of(rec)
    found = steps(rec)
    todo = missing(found)
    if todo:
        raise RetireError(_("Not ended. Still open: %(steps)s.", steps=", ".join(todo)))
    names = {"done": _("done"), "none": _("not needed"), "end": _("done by SATOM at the end")}
    rows = _rows(appliance)
    facts = rec.facts
    facts.update({k: v for k, v in facts_of(appliance).items() if k != "ips"})
    rec.facts_json = json.dumps(facts)
    rec.keep_until = keep_until
    rec.report_json = json.dumps({
        "names": [r.name for r in rows], "ids": [r.id for r in rows],
        "accounts": [a.id for a in _accounts([r.id for r in rows])],
        "steps": [{"title": s["title"], "text": s["text"], "items": s["items"], "tick": s["tick"],
                   "state": _("ticked by a person") if s["tick"] else names[s["state"]]} for s in found],
        "after": []})
    db.session.commit()
    device_identity.deregister(appliance, note="retired from SATOM (%s)" % rec.id)


def _finish(rec) -> None:
    """What is really gone, looked up and written into the report."""
    report, after = rec.report, []

    def line(ok, text):
        after.append({"ok": bool(ok), "text": text})
    left = Appliance.query.filter(Appliance.id.in_(report["ids"])).count()
    line(not left, _("%(names)s: removed from SATOM's list of devices.", names=", ".join(report["names"])) if not left
         else _("Some of these devices are still in SATOM: %(names)s", names=", ".join(report["names"])))
    if secret_backend.active():
        for name in report["names"]:
            try:
                there = secret_backend.read(secret_backend.appliance_path(name))
                if there and secret_backend.forget_appliance(name):
                    there = secret_backend.read(secret_backend.appliance_path(name))
                line(not there, _("%(name)s: its passwords are deleted in the Vault. A Vault administrator can still restore the old version.", name=name)
                     if not there else _("%(name)s: its passwords are still in the Vault. Ask a Vault administrator to delete %(path)s.",
                                         name=name, path=secret_backend.appliance_path(name)))
            except Exception as exc:  # noqa: BLE001
                line(False, _("%(name)s: SATOM could not look into the Vault (%(why)s). Ask a Vault administrator to delete %(path)s.",
                              name=name, why=type(exc).__name__, path=secret_backend.appliance_path(name)))
    kept = [i for i in report["accounts"] if AppSetting.get(device_accounts.SECRET_PREFIX + str(i))]
    if report["accounts"]:
        line(not kept, _("The passwords of the accounts SATOM made on it are deleted.") if not kept
             else _("Some passwords of accounts SATOM made on it are not deleted yet. SATOM tries again by itself every few minutes."))
    b = rec.backup
    try:
        cb = db.session.get(ConfigBackup, b["id"])
        same = hashlib.sha256(backup.read_vault_bytes(cb)).hexdigest() == b["sha256"]
    except Exception:  # noqa: BLE001
        same = False
    line(same, _("The last backup %(file)s is in SATOM and cannot be deleted before %(day)s.", file=b["file"], day=rec.keep_until.strftime("%Y-%m-%d"))
         if same else _("The last backup %(file)s cannot be read any more.", file=b["file"]))
    report["after"] = after
    rec.report_json = json.dumps(report)
    rec.state, rec.open_key, rec.ended_at = R.DONE, None, datetime.utcnow()
    db.session.commit()


# --------------------------------------------------------------------------- #
#  the report                                                                  #
# --------------------------------------------------------------------------- #
def report_pdf(rec) -> bytes:
    import io

    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    from .pdf_kit import esc, table_flowable
    styles = getSampleStyleSheet()
    body = ParagraphStyle("ret-body", parent=styles["BodyText"], fontSize=8.5, leading=11)
    out, width = io.BytesIO(), A4[0] - 28 * mm
    title = _("Device retired: %(name)s", name=rec.device_name)
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm,
                            bottomMargin=14 * mm, title=title, author="SATOM")

    def table(columns, rows):
        return table_flowable({"columns": columns, "rows": rows}, width, body, max_rows=500, cell_cap=4000)
    story = [Paragraph(esc(title), styles["Heading1"]), table([_("What"), ""], summary(rec)), Spacer(1, 5 * mm),
             Paragraph(esc(_("What was checked")), styles["Heading2"]),
             table([_("Step"), _("Result"), _("Details"), _("Ticked by")], [
                 [s["title"], s["state"], " ".join([s["text"]] + ["- %s;" % i for i in s["items"]]),
                  "%s, %s: %s" % (s["tick"]["by"], _day(datetime.fromisoformat(s["tick"]["at"])), s["tick"]["note"]) if s["tick"] else ""]
                 for s in rec.report["steps"]]),
             Spacer(1, 5 * mm), Paragraph(esc(_("After the end")), styles["Heading2"])]
    story += [Paragraph(esc(("" if x["ok"] else _("NOT CLEAN: ")) + x["text"]), body) for x in rec.report["after"]]
    doc.build(story)
    return out.getvalue()


def summary(rec) -> list[list[str]]:
    f = rec.facts
    rows = [[_("Device"), rec.device_name], [_("Product"), f.get("kind") or ""],
            [_("Address"), "%s:%s" % (f["host"], f["port"]) if f.get("host") else ""], [_("ADOM (vdom)"), f.get("vdom") or ""],
            [_("Serial number"), f.get("serial") or _("unknown")], [_("Firmware"), f.get("firmware") or ""],
            [_("Cluster members"), ", ".join(f.get("members") or [])], [_("The box stays in SATOM as"), f.get("stays") or ""],
            [_("Reason"), rec.reason], [_("Started"), "%s, %s" % (rec.started_by, _day(rec.started_at))],
            [_("Ended"), "%s, %s" % (rec.ended_by, _day(rec.ended_at)) if rec.ended_at else ""],
            [_("Last backup kept until"), rec.keep_until.strftime("%Y-%m-%d") if rec.keep_until else ""]]
    return [r for r in rows if r[1]]
