"""System settings of a FortiGate, FortiADC, FortiAnalyzer or FortiAuthenticator as ONE
template, and their way back to a device.

The FortiWeb side is ``system_capture`` (which hands these products over to
this module). Reads are live: SATOM keeps no full copy of these settings.
:func:`options` draws the page, :func:`capture` builds the profile items and
:func:`ensure` makes a device hold one item: it reads the object, writes ONLY
the fields that differ (through ``gui_products.GuiOps``: audited, re-read) and
creates a named object the device lacks.

What the page offers is a list, not "everything the API serves": an interface
address, a cluster role or a VDOM mode pushed to a whole classification takes
the other devices off the network.
"""
from __future__ import annotations

import re
from contextlib import nullcontext

from . import gui_products as gp
from . import secret_mask
from .object_refresh import VERIFIED
from .provisioning import ProvisionItem

_FAZ = "/cli/global/"
_ADDRESSES = "Addresses, ports and routes of this device"
_CLUSTER = "High availability is set per cluster"
_PAIRING = "Ties this device to another system"
_CERTIFICATE = "Certificates and keys cannot be read from the device"
_ACCOUNTS = "Administrator accounts"
_PASSWORD = "Needs a password, which a template never stores"
_UNNAMED = "Has no name to find it by on another device"
_LOG_TARGETS = [("log.%s%s/%s" % (kind, n, part), "%s%s: %s" % (label, " %s" % n if n else "", part))
                for kind, label, many in (("fortianalyzer", "FortiAnalyzer logging", ("", 2, 3)),
                                          ("syslogd", "Syslog", ("", 2, 3, 4)),
                                          ("tacacs+accounting", "TACACS+ accounting", ("", 2, 3)))
                for n in many for part in ("setting", "filter")]

#: product -> sections: (key, title, [(endpoint, label)]). An endpoint the
#: build does not serve is listed under "Left out" with the device's answer.
SECTIONS = {
    gp.FORTIGATE: [
        ("system", "System", [
            ("system/global", "Global settings"),
            ("system/settings", "VDOM settings"),
            ("system/dns", "DNS"),
            ("system/vdom-dns", "DNS of the VDOM"),
            ("system/dns64", "DNS64"),
            ("system/ntp", "NTP"),
            ("system/password-policy", "Password policy"),
            ("system/password-policy-guest-admin", "Password policy of guest administrators"),
            ("system/accprofile", "Administrator profile"),
            ("system/ssh-config", "SSH algorithms"),
            ("system/console", "Console"),
            ("system/fortiguard", "FortiGuard"),
            ("system.autoupdate/schedule", "FortiGuard update schedule"),
            ("system/email-server", "Email server"),
            ("system.snmp/sysinfo", "SNMP agent"),
            ("system.snmp/community", "SNMP community"),
            ("system.snmp/user", "SNMP user"),
            ("system/netflow", "NetFlow"),
            ("system/sflow", "sFlow"),
            ("system/vdom-netflow", "NetFlow of the VDOM"),
            ("system/vdom-sflow", "sFlow of the VDOM"),
            ("system/session-ttl", "Session TTL"),
            ("system/probe-response", "Probe response"),
            ("system/network-visibility", "Network visibility"),
            ("system/ips", "IPS signature hold"),
            ("system/ngfw-settings", "NGFW settings"),
            ("system/alarm", "Alarm"),
            ("system/ftm-push", "FortiToken Mobile push"),
        ]),
        ("log", "Log & Report", [
            ("log/setting", "Log settings"),
            ("log/eventfilter", "Event log filter"),
            ("log/gui-display", "Log display"),
            ("log/threat-weight", "Threat weight"),
            ("log.disk/setting", "Disk logging: setting"),
            ("log.disk/filter", "Disk logging: filter"),
            ("log.memory/setting", "Memory logging: setting"),
            ("log.memory/global-setting", "Memory logging: thresholds"),
            ("log.memory/filter", "Memory logging: filter"),
            *_LOG_TARGETS,
            ("log.fortiguard/setting", "FortiGate Cloud logging: setting"),
            ("log.fortiguard/filter", "FortiGate Cloud logging: filter"),
            ("alertemail/setting", "Alert email"),
        ]),
    ],
    gp.FORTIANALYZER: [
        ("system", "System", [
            (_FAZ + "system/global", "Global settings"),
            (_FAZ + "system/admin/setting", "Administration settings"),
            (_FAZ + "system/admin/profile", "Administrator profile"),
            (_FAZ + "system/password-policy", "Password policy"),
            (_FAZ + "system/dns", "DNS"),
            (_FAZ + "system/ntp", "NTP"),
            (_FAZ + "system/snmp/sysinfo", "SNMP agent"),
            (_FAZ + "system/snmp/community", "SNMP community"),
            (_FAZ + "system/mail", "Mail server"),
            (_FAZ + "system/syslog", "Syslog server"),
            (_FAZ + "system/alertemail", "Alert email"),
            (_FAZ + "system/alert-console", "Alert console"),
            (_FAZ + "fmupdate/publicnetwork", "FortiGuard: public network"),
            (_FAZ + "fmupdate/server-access-priorities", "FortiGuard: server priorities"),
            (_FAZ + "fmupdate/service", "FortiGuard: services"),
        ]),
        ("log", "Log & Report", [
            (_FAZ + "system/log/settings", "Log settings"),
            (_FAZ + "system/locallog/setting", "Local log settings"),
            (_FAZ + "system/auto-delete", "Automatic deletion"),
            (_FAZ + "system/log-forward-service", "Log aggregation service"),
            (_FAZ + "system/log-fetch/server-settings", "Log fetch server"),
            (_FAZ + "system/fortiview/setting", "FortiView"),
            (_FAZ + "system/report/est-browse-time", "Report: estimated browse time"),
        ]),
    ],
    gp.FORTIADC: [
        ("system", "System", [
            ("system_global", "Global settings"),
            ("system_dns", "DNS"),
            ("system_time_manual", "Time zone"),
            ("system_time_ntp", "NTP"),
            ("system_password_policy", "Password policy"),
            ("system_accprofile", "Administrator profile"),
            ("system_snmp_sysinfo", "SNMP agent"),
            ("system_snmp_community", "SNMP community"),
            ("system_snmp_user", "SNMP user"),
            ("system_mailserver", "Mail server"),
            ("system_fortiguard", "FortiGuard"),
            ("system_web_filter", "FortiGuard web filter cache"),
            ("system_feature_visibility", "Feature visibility"),
            ("system_feature_visibility_global", "Feature visibility: global"),
            ("system_replacemsg_admin", "Login disclaimer"),
        ]),
        ("log", "Log & Report", [
            ("log_setting_local", "Local logging"),
            ("log_setting_fast_stats", "Fast statistics"),
            ("log_setting_global_remote", "Syslog server"),
            ("log_setting_global_faz", "FortiAnalyzer logging"),
            ("system_alert_email", "Alert: email"),
            ("system_alert_syslog", "Alert: syslog"),
            ("system_alert_snmp_trap", "Alert: SNMP trap"),
        ]),
    ],
    gp.FORTIAUTH: [
        ("system", "System", [
            ("system_log_settings", "Log settings"),
            ("system_syslog_servers", "Syslog server"),
            ("system_smtp_servers", "SMTP server"),
            ("system_snmp_general", "SNMP agent"),
        ]),
        ("policy", "Authentication policies", [
            ("policy_user_lockout", "User lockout policy"),
            ("token_ftm_provisioning", "FortiToken Mobile provisioning"),
        ]),
    ],
}
PRODUCTS = tuple(SECTIONS)

#: What the page never takes, and why.
LEFT_OUT = {
    gp.FORTIGATE: [
        ("Interfaces, zones, routes, tunnels, DHCP, SD-WAN and VLANs", _ADDRESSES),
        ("High availability, standalone cluster and auto scaling", _CLUSTER),
        ("VDOMs", "Creating one splits the device"),
        ("Security Fabric, FortiManager, FortiSandbox, FortiNDR, external connectors and automation",
         _PAIRING),
        ("Certificates, ACME and SAML", _CERTIFICATE),
        ("Administrators, API users and SSO administrators", _ACCOUNTS),
        ("FIPS-CC", "Changing it resets or re-encrypts the device"),
        ("Resource limits and storage", "Depends on this device's hardware"),
        ("Replacement messages, session helpers and dashboards", "Not part of the system settings"),
    ],
    gp.FORTIANALYZER: [
        ("Interfaces and routes", _ADDRESSES),
        ("High availability", _CLUSTER),
        ("Fabric, SAML and log fetch profiles", _PAIRING),
        ("Certificates", _CERTIFICATE),
        ("Administrators", _ACCOUNTS),
        ("LDAP, RADIUS and scheduled backup", _PASSWORD),
        ("Log forwarding", _UNNAMED),
        ("SQL database", "Changing it rebuilds the log database"),
    ],
    gp.FORTIADC: [
        ("Interfaces, routes and address objects", _ADDRESSES),
        ("High availability and traffic groups", _CLUSTER),
        ("Virtual domains", "Creating one splits the device"),
        ("Security Fabric, central management, FortiSandbox, HSM and SDN connectors", _PAIRING),
        ("Certificates and SAML", _CERTIFICATE),
        ("Administrators", _ACCOUNTS),
        ("Scheduled backup", _PASSWORD),
        ("Alert actions and policies, SNMP thresholds, high speed logging, DNS and log servers per VDOM",
         "The FortiADC API does not let them be changed"),
        ("Health checks, scripts, schedules, services and reports", "Not part of the system settings"),
    ],
    gp.FORTIAUTH: [
        ("Local, LDAP and RADIUS users, groups, clients and policies", "Not part of the system settings"),
        ("SNMP hosts", _UNNAMED),
        ("FTP servers", _PASSWORD),
        ("Scheduled backup, password policy and FortiToken policy",
         "The FortiAuthenticator API does not let them be changed"),
        ("Network, DNS, NTP, administrators and high availability",
         "The FortiAuthenticator API does not serve them"),
    ],
}

#: The field that names a row of a table; everything else is a settings object.
_NAME = {
    "system/accprofile": "name", "system.snmp/community": "name", "system.snmp/user": "name",
    _FAZ + "system/admin/profile": "profileid", _FAZ + "system/mail": "id",
    _FAZ + "system/syslog": "name", _FAZ + "system/snmp/community": "name",
    "system_syslog_servers": "name", "system_smtp_servers": "name",
    "system_snmp_community": "name", "system_accprofile": "mkey", "system_snmp_user": "mkey",
    "system_replacemsg_admin": "mkey", "log_setting_global_remote": "address",
    "log_setting_global_faz": "address", "system_alert_email": "mkey",
    "system_alert_syslog": "mkey", "system_alert_snmp_trap": "mkey",
}
#: Tables the device keys by its own number, not by the name.
_NUMBERED = {"system.snmp/community": "id", _FAZ + "system/snmp/community": "id",
             "system_snmp_community": "mkey", "log_setting_global_remote": "mkey",
             "log_setting_global_faz": "mkey"}
#: Lists a FortiADC serves inside their object and takes row by row elsewhere.
_CHILD = {("system_time_ntp", "ntp_server"): "system_time_ntp_child_ntp_server",
          ("system_snmp_community", "hosts"): "system_snmp_community_child_host",
          ("system_snmp_user", "hosts"): "system_snmp_user_child_host"}
#: Fields the device keeps as they are, whatever it is sent, while a switch has
#: this value: ``(switch, value, fields)``, ``None`` = all the others.
_IDLE = {"system_time_ntp": ("ntpsync", "disable", None),
         "system_password_policy": ("status", "disable", None),
         "system/ntp": ("type", "fortiguard", ("ntpserver",)),
         **{ep: ("status", "disable", None) for ep, _l in _LOG_TARGETS if ep.endswith("/setting")}}
#: The other fields are the clock.
_ONLY = {"system_time_manual": ("tz", "dst")}
_BUILT_IN = {
    "system/accprofile": {"super_admin", "super_admin_readonly", "prof_admin"},
    _FAZ + "system/admin/profile": {"Restricted_User", "Standard_User", "Super_User",
                                    "Package_User", "No_Permission_User", "Password_Change_User"},
}

#: Fields that belong to ONE device, wherever they appear.
_OWN = re.compile(
    r"^(source-ip.*|.*interface|interface-select-method|vrf-select|.*[-_]cert(ificate)?"
    r"|certificate|.*[-_]cert[-_]ca|.*affinity|.*worker-count|engine-id|uuid)$")
_OWN_AT = {
    # The admin ports and names are how SATOM reaches it; the VDOM mode, the
    # NGFW mode and central NAT rebuild the policies.
    "system/global": re.compile(
        r"^(hostname|alias|admin-(host|port|sport|ssh-port|telnet-port)|management-.*"
        r"|vdom-(mode|admin)|long-vdom-name|private-data-encryption|.*-reserved-network"
        r"|gui-device-l(at|ong)itude|scanunit-count|url-filter-count|wad-csvc-.*|miglogd-children"
        r"|sflowd-max-children-num|user-device-store-max-.*|faz-disk-buffer-size)$"),
    "system/settings": re.compile(
        r"^(comments|vdom-type|opmode|ngfw-mode|central-nat|status|manageip6?|gateway6?|ip6?|device"
        r"|location-id|dhcp.*|lan-extension-controller-addr)$"),
    "system/ntp": re.compile(r"^server-mode$"),
    "system/fortiguard": re.compile(
        r"^(.*-(license|expiration)|vdom|service-account-id|auto-join-forticloud)$"),
    "system/ftm-push": re.compile(r"^server(-ip)?$"),
    "log.memory/global-setting": re.compile(r"^max-size$"),
    "log.disk/setting": re.compile(r"^.*-quota$"),
    "log.fortianalyzer/setting": re.compile(r"^(mgmt-name|__change_ip)$"),
    "log.fortianalyzer2/setting": re.compile(r"^(mgmt-name|__change_ip)$"),
    "log.fortianalyzer3/setting": re.compile(r"^(mgmt-name|__change_ip)$"),
    _FAZ + "system/global": re.compile(
        r"^(hostname|admin-host|management-.*|adom-(mode|status)|private-data-encryption"
        r"|l(at|ong)itude|log-mode|fabric-storage-pool-.*|ha-member-auto-grouping|usg"
        r"|vm-swappiness)$"),
    _FAZ + "system/admin/setting": re.compile(
        r"^(https?_port|auth-(addr|port)|preferred-fgfm-intf)$"),
    "system_global": re.compile(
        r"^(hostname|use-default-hostname|(https?|ssh|telnet)-port|config-sync-.*|default-admin"
        r"|default-intermediate-ca-group|gui-device-.*|vdom-.*"
        r"|ip_primary|ip_second)$"),
    # They name another object of this device by its number.
    "system_log_settings": re.compile(r"^(backup_.*|remote_syslog_.*)$"),
}
#: Bookkeeping, not configuration.
_NOISE = re.compile(r"^(q_.*|obj flags|(faz|syslog)-type|resource_uri|_prefetched.*"
                    r"|mkey|_non(delet|edit)able|hidden|(hosts|ntp_server)_count|isSystemAdmin)$")
_EMPTY = (None, "", [], {})
_DEFAULT = ("0.0.0.0", "0.0.0.0 0.0.0.0", "::", "::/0", "auto", "disable", 0, False)
#: An answer of the device ("403 forbidden", "HTTP 405"); anything else is a
#: device that did not answer.
_ANSWERED = re.compile(r"^(HTTP )?(40[02-9]|4[1-9]\d|5\d\d)\b|^device errcode |not served by ")


# --------------------------------------------------------------------------- #
#  Reading                                                                      #
# --------------------------------------------------------------------------- #
def _read(appliance, endpoints, progress=lambda n: None) -> dict:
    """``{endpoint: (rows, error)}`` read from the device now over one
    connection. Raises ``ValueError`` when the device stops answering: the
    other reads would only wait for the same timeout."""
    ad = gp.adapter(appliance)
    # the FortiADC adapter opens its own client per call
    client = None if ad.product == gp.FORTIADC else ad._client(appliance)
    out = {}
    with client.keep_alive() if client else nullcontext():
        try:
            for n, ep in enumerate(endpoints):
                progress(n)
                if ad.product == gp.FORTIGATE:
                    got, err = client.cmdb(ep)
                elif ad.product == gp.FORTIANALYZER:
                    got, err = client.call("get", ep)
                elif ad.product == gp.FORTIADC:
                    got, err = ad._get(appliance, ep, cached=False)
                else:
                    got, err = client.list_path_with_error(ad.resolve(appliance, ep)[1])
                if err and not (_ANSWERED.match(str(err)) or gp._faz_code(err) is not None):
                    raise ValueError("%s did not answer: %s" % (appliance.name, err))
                rows = got if isinstance(got, list) else [got] if got else []
                out[ep] = ([r for r in rows if isinstance(r, dict)], err)
        finally:
            if ad.product == gp.FORTIANALYZER:
                try:
                    client.logout()
                except Exception:  # noqa: BLE001 -- the session dies with the client
                    pass
    return out


def _secret(ad, key, value) -> bool:
    return key not in secret_mask.NOT_SECRET and bool(
        ad.secret(key, value) or secret_mask.is_secret_key(key))


def _password_used(obj: dict) -> bool:
    """FortiAnalyzer answers a cipher text for a password nobody set: the user
    name or the switch beside it says whether there is one."""
    for keys in (("user", "username", "username2", "username3", "smtpuser"),
                 ("authentication", "auth", "datamask")):
        seen = [obj[k] for k in keys if k in obj]
        if seen:
            return any(v not in _EMPTY and v not in (0, "disable") for v in seen)
    return True


def _holds_secret(ad, value) -> bool:
    if isinstance(value, dict):
        return any((_secret(ad, k, v) and v not in _EMPTY and _password_used(value))
                   or _holds_secret(ad, v) for k, v in value.items())
    return isinstance(value, list) and any(_holds_secret(ad, v) for v in value)


def _tidy(ad, value):
    """A nested value without bookkeeping, own fields and empty secrets."""
    if isinstance(value, dict):
        return {k: _tidy(ad, v) for k, v in value.items()
                if not (_NOISE.match(k) or _OWN.match(k) or _secret(ad, k, v))}
    if isinstance(value, list):
        return [_tidy(ad, v) for v in value]
    return value


def _name_field(ep: str, row: dict) -> str | None:
    """The field that names ``row``: a log server set by FQDN has no address."""
    field = _NAME.get(ep)
    return "fqdn" if field == "address" and row.get("addr_type") == "fqdn" else field


def _fields(ad, ep: str, row: dict) -> tuple:
    """``(data, without, needs)`` of one object: what the template takes, the
    fields that stay with this device, and whether a password was among them."""
    at, field = _OWN_AT.get(ep), _name_field(ep, row)
    switch, value, idle = _IDLE.get(ep, ("", None, None))
    if switch and row.get(switch) == value:
        row = {k: v for k, v in row.items() if k == switch or (idle and k not in idle)}
    data, without, needs = {}, [], False
    for k, v in row.items():
        if (_NOISE.match(k) or k == field or (ep in _NAME and k == "id")
                or k not in _ONLY.get(ep, (k,))):
            continue
        # a table with a password in one of its rows is written whole: without
        # the password the other device would lose its own
        secret = _secret(ad, k, v)
        if secret and not _password_used(row):
            continue
        secret = secret or _holds_secret(ad, v)
        if secret or _OWN.match(k) or (at and at.match(k)):
            if v not in _EMPTY and v not in _DEFAULT:
                without.append(k)
                needs = needs or secret
            continue
        data[k] = _tidy(ad, v)
    return data, sorted(without), needs


def _objects(ad, ep: str, label: str, rows: list):
    """``(name, label, row, why)`` of every object of one endpoint; ``why`` is
    the reason it is left out."""
    seen = set()
    for row in rows:
        field = _name_field(ep, row)
        name = str(row.get(field) or "") if field else ""
        text = "%s: %s" % (label, name) if name else label
        why = ""
        if field and not name:
            why = _UNNAMED
        elif name in seen:
            why = "Another one has the same name or address"
        elif name in _BUILT_IN.get(ep, ()) or row.get("_noneditable"):
            why = "Built in: every device of this kind has it"
        elif field and (_fields(ad, ep, row)[2] or row.get("authentication") is True):
            why = _PASSWORD
        elif not _fields(ad, ep, row)[0]:
            why = "Nothing in it can be copied to another device"
        seen.add(name)
        yield name, text, row, why


def _labels(product: str) -> dict:
    return {ep: label for _k, _t, eps in SECTIONS[product] for ep, label in eps}


def options(appliance) -> dict:
    """What the page offers, read now; same shape as
    ``system_capture.options`` plus ``error``."""
    product = appliance.kind
    out = {"groups": [], "left_out": [], "read_at": None, "error": ""}
    ad = gp.adapter(appliance)
    try:
        read = _read(appliance, list(_labels(product)))
    except ValueError as exc:
        return {**out, "error": str(exc)}
    for key, title, eps in SECTIONS[product]:
        items = []
        for ep, label in eps:
            rows, err = read[ep]
            if err:
                out["left_out"].append({"label": label, "why": "Not read: %s" % err})
            for name, text, row, why in _objects(ad, ep, label, rows):
                if why:
                    out["left_out"].append({"label": text, "why": why})
                else:
                    items.append({"id": "%s:%s" % (ep, name), "label": text,
                                  "without": _fields(ad, ep, row)[1]})
        if items:
            out["groups"].append({"key": key, "label": title, "items": items})
    out["left_out"] += [{"label": a, "why": b} for a, b in LEFT_OUT[product]]
    return out


def capture(appliance, picks, progress=lambda done, total, label: None) -> list:
    """The profile items of ``picks`` (ids of :func:`options`), read from the
    device now. Raises ``ValueError`` naming what could not be read."""
    labels = _labels(appliance.kind)
    want: dict = {}
    for pick in dict.fromkeys(picks):
        ep, _, name = pick.partition(":")
        if ep in labels and bool(name) == (ep in _NAME):
            want.setdefault(ep, []).append(name)
    if not want:
        raise ValueError("Tick at least one element")
    ad = gp.adapter(appliance)
    eps = list(want)
    read = _read(appliance, eps, lambda n: progress(n, len(eps), labels[eps[n]]))
    named, settings, failed = [], [], []
    for ep, names in want.items():
        found = {name: (text, row) for name, text, row, why
                 in _objects(ad, ep, labels[ep], read[ep][0]) if not why}
        for name in names:
            if name not in found:
                failed.append("%s: %s" % (labels[ep], name) if name else labels[ep])
                continue
            text, row = found[name]
            data, _without, needs = _fields(ad, ep, row)
            (named if name else settings).append(ProvisionItem(
                key=ep, endpoint=ep, data=data, singleton=not name, mkey=name or None,
                label=text, sensitive=needs))
    if failed:
        raise ValueError("Not read from %s, nothing was saved: %s"
                         % (appliance.name, ", ".join(failed)))
    return named + settings         # a setting may name one of the objects


# --------------------------------------------------------------------------- #
#  Writing                                                                      #
# --------------------------------------------------------------------------- #
def _same(ad, held, sent, key="") -> bool:
    """Does the device already hold ``sent``? Tables compare row by row,
    whatever their order; a field the device does not return does not count."""
    if held in _EMPTY and sent in _EMPTY:
        return True
    if isinstance(held, dict) and isinstance(sent, dict):
        return all(k not in held or _same(ad, held[k], v, k) for k, v in sent.items())
    if isinstance(held, list) and isinstance(sent, list):
        left = list(held)
        for s in sent:
            hit = next((h for h in left if _same(ad, h, s, key)), None)
            if hit is None:
                return False
            left.remove(hit)
        return not left
    if isinstance(held, (dict, list)) or isinstance(sent, (dict, list)):
        return False
    return (str(ad.norm_value(key, held)).strip().lower()
            == str(ad.norm_value(key, sent)).strip().lower())


def _ensure_rows(ops, endpoint: str, parent: str, held: list, want: list) -> dict | None:
    """Make a child table hold ``want``; the last write, None when it already
    did. Rows are added before the others go: a FortiADC keeps its last NTP
    server while NTP is on."""
    left, add = list(held), []
    for row in want:
        hit = next((h for h in left if _same(ops.ad, h, row)), None)
        if hit is None:
            add.append(row)
        else:
            left.remove(hit)
    r = None
    for op, key, row in ([("create", None, row) for row in add]
                         + [("delete", str(h["mkey"]), None) for h in left]):
        r = ops.run(op, endpoint, key, row, dry_run=False, pkey=parent)
        if not r.get("ok"):
            break
    return r


def ensure(appliance, it: dict, dry_run: bool) -> dict:
    """Make the device hold ``it`` (``{endpoint, mkey, data}``): nothing is
    sent when it already does, else only the fields that differ; a named
    object the device lacks is created."""
    ops = gp.GuiOps(appliance)
    ad = ops.ad
    ep, name, data = it["endpoint"], it.get("mkey"), dict(it.get("data") or {})
    field = _name_field(ep, data) or "name"
    tables = {k: child for (e, k), child in _CHILD.items() if e == ep and k in data}
    whole = {field: name, **data} if name else data
    tag = {"action": it["action"], "endpoint": ep, "mkey": name}
    if dry_run:
        r = ops.run("create" if name else "update", ep, None, whole, dry_run=True)
        update = ad.write_method("update", ep, None) or ad.update_method
        r["request"]["method"] = ("%s or %s" % (update, r["request"]["method"]) if name
                                  else "%s if different" % update)
        return {**r, **tag}
    base = {**tag, "ok": False, "dry_run": False, "request": None, "before": None, "after": None}
    try:
        rows, err = _read(appliance, [ep])[ep]
    except Exception as exc:  # noqa: BLE001 -- nothing read, nothing written
        rows, err = [], exc
    held = next((r for r in rows if not name or str(r.get(_name_field(ep, r))) == str(name)), None)
    if err or (held is None and not name):
        return {**base, "error": "could not read %s on the device (%s); nothing was written"
                % (ep, err or "no answer")}
    if held is None:
        number = _NUMBERED.get(ep)
        if number:
            whole[number] = 1 + max([int(r[number]) for r in rows
                                     if str(r.get(number)).isdigit()] or [0])
        r = ops.run("create", ep, None, {k: v for k, v in whole.items() if k not in tables},
                    dry_run=False)
        key = r.get("mkey")
    else:
        changed = {k: v for k, v in data.items() if k in held and not _same(ad, held[k], v, k)}
        if not changed:
            return {**base, "ok": True, "action": "unchanged", "after": data, "error": "",
                    "verify": {"verdict": VERIFIED}}
        key = None if not name else (str(held.get(_NUMBERED.get(ep, field)))
                                     if ad.product == gp.FORTIANALYZER else ad.mkey_of(held, ep))
        plain = {k: v for k, v in changed.items() if k not in tables}
        r = (ops.run("update", ep, key, plain, dry_run=False) if plain
             else {**base, "ok": True, "error": ""})
    for k, child in tables.items():
        if r.get("ok"):
            r = _ensure_rows(ops, child, key or "", (held or {}).get(k) or [], data[k]) or r
    if r.get("ok") and tables:
        state, r["after"] = ad.read_back(appliance, ep, key)
        if state == gp.UNREAD:
            r["verify"] = {**(r.get("verify") or {}), "verdict": "unverified"}
    after = r.get("after")
    if r.get("ok") and isinstance(after, dict):
        # GuiOps compares plain values; the tables inside are compared here
        kept = [k for k, v in data.items() if k in after and not _same(ad, after[k], v, k)]
        if kept:
            r["ok"], r["error"] = False, ("accepted, but the device still holds its own value of: "
                                          + ", ".join(kept))
        elif data.keys() & after.keys():
            r["verify"] = {**(r.get("verify") or {}), "verdict": VERIFIED}
    return {**r, **tag}
