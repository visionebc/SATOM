"""One template with a device's system settings, taken in one step.

The rules here are FortiWeb's; the other products have theirs in
``gui_system``, and :func:`options` / :func:`start` hand them over.

*Save as template* works on one form or object at a time. This takes every
System, Network and Log & Report setting the operator leaves ticked, stores
them as ONE system profile (one approval, one entry in a baseline) and names
the zone / line / department it is meant for. Approving it puts it there
(``baselines.assign_on_approval``).

The page is drawn from the device cache; :func:`capture` reads the ticked
elements from the device, because the cache holds no sub-table rows (NTP
servers, syslog servers). A value that belongs to ONE device never enters the
template: applied to a whole classification, an interface address or a host
name would take the other devices off the network.
"""
from __future__ import annotations

import re

from . import clone_scope, config_catalog, gui_system, objform, provisioning, read_layer
from . import secret_mask
from . import object_refresh
from .fortiweb_ops import sanitize_payload

SECTIONS = ("system", "network", "log_report")
PRODUCTS = ("fortiweb",) + gui_system.PRODUCTS

_ADDRESSES = "Addresses, ports and routes of this device"
_PAIRING = "Ties this device to another system"
_HARDWARE = "Depends on this device's hardware"
_CERTIFICATE = "Certificates and keys cannot be read from the device"
#: What never enters the template: (logical name pattern, why).
_LEFT_OUT = [(re.compile(p), why) for p, why in (
    (r"certificate|^system_nethsm|^system_hsm", _CERTIFICATE),
    (r"^(interface|interface_2|route|route_policy|vip|v_zone|overlay_tunnel|system_wccp)$", _ADDRESSES),
    (r"^system_firewall_", _ADDRESSES),
    (r"^system_ha($|_)", "High availability is set per cluster"),
    (r"^system_(csf|manager|central_management|conf_sync|fortigate_integration|saml|eventhub"
     r"|sdn_connector|endpoint_control_.*)$", _PAIRING),
    (r"^system_(raid|fail_open)$", _HARDWARE),
    (r"^system_(admin|sso_admin)$", "Administrator accounts"),
    (r"^system_(fips_cc|encryption_method)$", "Changing it resets or re-encrypts the device"),
    (r"^(system_fortisandbox_statistics|system_tcpdump|system_time|log_reports)$", "Not a setting"),
)]
#: Fields of a captured setting that belong to the device itself. The admin
#: ports are how SATOM reaches it; ``opmode`` and ``adom-admin`` rebuild it.
_DEVICE_FIELDS = {
    "global": {"hostname", "admin-port", "admin-sport", "admin-host-whitelist",
               "adom-admin", "contract-update", "confsync-enable", "confsync-port"},
    "system_settings": {"opmode", "gateway"},
    "log_disk": {"log-used-disk"},
}
#: Settings the FortiWeb refuses (errcode -90, 7.6.8 and 8.0.8) while their
#: switch in Global is off.
_SWITCH = {"system_fds_proxy_override": "fds-proxy", "system_fds_proxy_schedule": "fds-proxy"}
_CERT_FIELD = re.compile(r"cert(ificate)?(-group)?$")


def _reason(logical: str) -> str:
    return next((why for rx, why in _LEFT_OUT if rx.search(logical)), "")


def _own(logical: str, field: str, value) -> bool:
    """A secret, a certificate name or a value that belongs to one device."""
    return bool(_secret(field, value) or _CERT_FIELD.search(field)
                or field in _DEVICE_FIELDS.get(logical, ()))


def _secret(field: str, value) -> bool:
    return secret_mask.is_secret_key(field) or secret_mask._is_enc(value)


def options(appliance) -> dict:
    """What the page offers, from the cache:
    ``{"groups": [{key, label, items}], "left_out": [{label, why}], "read_at"}``."""
    if appliance.kind in gui_system.PRODUCTS:
        return gui_system.options(appliance)
    groups, left_out, read_at = [], [], None
    switches = (read_layer.read_objects(appliance.id, "global")[0] or [{}])[0]
    for key in SECTIONS:
        items = []
        for ot in config_catalog.section_catalog(key):
            logical = ot["logical"]
            rows, meta = read_layer.read_objects(appliance.id, logical)
            if not rows:
                continue
            read_at = max(filter(None, (read_at, meta["generated_at"])), default=None)
            why = _reason(logical)
            if logical in _SWITCH and switches.get(_SWITCH[logical]) != "enable":
                why = "Switched off in the Global settings of this device"
            for row in rows if not why else ():
                name = str(row.get("name") or "")
                label = "%s: %s" % (ot["label"], name) if name else ot["label"]
                if name and clone_scope.is_factory(row):
                    left_out.append({"label": label, "why": "Built in: every FortiWeb has it"})
                elif name and any(_secret(k, v) for k, v in row.items()):
                    left_out.append({"label": label, "why": "Needs a password, which a template never stores"})
                elif not name and "id" in row:
                    left_out.append({"label": label, "why": "Has no name to find it by on another device"})
                else:
                    items.append({"id": "%s:%s" % (logical, name), "label": label,
                                  "without": sorted(k for k, v in row.items()
                                                    if v not in (None, "") and _own(logical, k, v))})
            if why:
                left_out.append({"label": ot["label"], "why": why})
        if items:
            groups.append({"key": key, "label": config_catalog.SECTION_BY_KEY[key].label,
                           "items": items})
    return {"groups": groups, "left_out": left_out, "read_at": read_at}


def _fields(logical: str, row: dict) -> dict:
    return {k: v for k, v in sanitize_payload(row).items()
            if k != "id"        # the number it has on THIS device
            and not _own(logical, k, v) and not k.startswith("sz_")
            and not isinstance(v, (dict, list))}


def _item(logical: str, data: dict, **kw) -> provisioning.ProvisionItem:
    spec = provisioning.CATALOG_BY_ENDPOINT.get(logical)
    return provisioning.ProvisionItem(
        key=spec.key if spec else logical, endpoint=logical, data=data, **kw)


def _in_order(objects: list) -> list:
    """``[(name, items)]`` with an object after the ones its fields name: a
    trigger policy is refused while its syslog policy does not exist."""
    out, left = [], list(objects)
    while left:
        names = {n for n, _i in left}
        ready = [o for o in left if not (names - {o[0]}) & {
            str(v) for it in o[1] for v in it.data.values()}]
        ready = ready or left[:1]       # a loop: keep the order read
        out += ready
        left = [o for o in left if o not in ready]
    return out


def capture(appliance, picks, client, progress=lambda done, total, label: None) -> list:
    """The profile items of ``picks`` (ids of :func:`options`), read from the
    device now. Raises ``ValueError`` naming what could not be read: a template
    that silently lacks something the operator ticked is worse than none."""
    offered = {it["id"]: it["label"] for g in options(appliance)["groups"] for it in g["items"]}
    picks = [p for p in dict.fromkeys(picks) if p in offered]
    if not picks:
        raise ValueError("Tick at least one element")
    urns = {ot["logical"]: ot["urn"] for key in SECTIONS
            for ot in config_catalog.section_catalog(key)}
    settings, objects, failed = [], [], []
    for n, pick in enumerate(picks):
        progress(n, len(picks), offered[pick])
        logical, _, name = pick.partition(":")
        path = urns[logical]
        if name:
            key, row = object_refresh.find(client, path, name)
        else:
            key, row = "", object_refresh._read(client, path)
        if not isinstance(row, dict) or not row:
            failed.append(offered[pick])
            continue
        items = [_item(logical, _fields(logical, row), singleton=not name,
                       mkey=name or None, label=offered[pick])]
        for st in objform.subtables_for(path):
            rows = object_refresh._read(
                client, objform.scoped_path(st["collection"], key) if name
                else objform.rest_path(st["collection"]))
            if rows is object_refresh._ABSENT:
                rows = []
            if not isinstance(rows, list):
                failed.append("%s › %s" % (offered[pick], st["label"]))
                continue
            for r in rows:
                data = {k: v for k, v in _fields(st["key"], r).items() if v not in (None, "")}
                if data:
                    items.append(_item(st["key"], data, mkey=name or None,
                                       label="%s › %s" % (offered[pick], st["label"])))
        if name:
            objects.append((name, items))
        else:
            settings += items
    if failed:
        raise ValueError("Not read from %s, nothing was saved: %s"
                         % (appliance.name, ", ".join(failed)))
    settings.sort(key=lambda it: it.endpoint != "global")   # it holds switches of the others
    return [it for _n, its in _in_order(objects) for it in its] + settings


def start(flask_app, appliance, picks, *, name: str, scope: dict, by: str) -> dict:
    """Capture and save as a background job; returns the job."""
    from . import jobs
    job = jobs.create_job("system_capture", 'Save the system settings of %s as "%s"'
                          % (appliance.name, name), by=by, cancelable=False,
                          meta={"appliance_id": appliance.id})
    appliance_id = appliance.id

    def _worker(app, job_id):
        with app.app_context():
            from ..clients.fortiweb import FortiWebClient
            from ..models import Appliance, db
            from . import template_compat as tc
            from .audit import log_action
            appl = db.session.get(Appliance, appliance_id)

            def _progress(n, total, label):
                jobs.set_progress(job_id, int(n * 100 / total), label)
            try:
                items = (gui_system.capture(appl, picks, _progress)
                         if appl.kind in gui_system.PRODUCTS
                         else capture(appl, picks, FortiWebClient(appl), _progress))
                row = provisioning.save_profile(
                    provisioning.SystemProfile(name, items, scope=scope, product=appl.kind,
                                               assign=any(scope.values())),
                    note="Captured from %s" % appl.name, author=by,
                    stamp=tc.stamp_from_appliance(appl))
            except ValueError as exc:
                jobs.finish_error(job_id, str(exc))
                return
            log_action("provisioning.capture", target=row.name, appliance_id=appl.id,
                       detail="by=%s v%s, %d item(s)" % (by, row.version, len(items)))
            jobs.finish_success(job_id, result={"template_id": row.id, "items": len(items)},
                                message='"%s" v%s saved, waiting for approval'
                                        % (row.name, row.version))

    jobs.run_async(flask_app, job["id"], _worker)
    return job
