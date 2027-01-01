"""The box-wide (global) configuration of a FortiWeb seen through several rows.

A FortiWeb in ADOM mode is one appliance row per ADOM (``models.chassis_key``),
and an HA pair with ADOMs is one cluster container per ADOM. What the device
keeps under ``config global`` -- interfaces, static routes, DNS, NTP, local
users, HA, log settings... -- is ONE object on the box: every ADOM row reads the
same thing (verified on fortiweb09, 7.6.8). Each row caches what it reads, so
until 2026-12-17 a change made from one row (or read by one row's discovery)
left the other rows on their old copy until their own discovery ran: "I changed
it in root and adom x2 still shows the old one".

The rule here: whenever a row's cache of a GLOBAL type changes (a discovery
ingest, the write-through after a write), the same rows are copied, in the same
transaction, to every other row of the box. The last read wins; the device
answers a global type identically from every ADOM, so the last read is the
truth. Readers do not change: each row still reads its own rows, and those can
no longer disagree.

Which types are global is MEASURED, never guessed: the CLI sections under
``config global`` of the box's own newest vault backup (every FortiWeb backup
carries the ``config global`` / ``config vdom`` split, ADOMs on or off), else
the set measured on 7.6.x and 8.0.x backups (:data:`GLOBAL_CLI`). A section
printed under BOTH (``system admin``, ``system vip``, ``system sso-admin``,
``system dashboard-widget``) holds per-ADOM content and is never mirrored.

The same box answers to "which row speaks for the hardware": :func:`owner` --
``models.chassis_device_row`` for ADOM rows, the root container for an HA pair
-- is the one row whose box-wide collectors and probes run (interfaces, CPU,
memory...), so an ADOM no longer counts as one more device to poll and alarm.
"""
from __future__ import annotations

import copy
import logging
import re

log = logging.getLogger(__name__)

#: CLI sections under ``config global`` and NOT under ``config vdom``, measured
#: 2026-12-17 on the vault backups of fortiweb19 (8.0.x, 2026-11-08: 125) and
#: fortiweb15 (7.6.x, 2026-09-18: 124, no ``system decoding-enhancement``).
#: Only the fallback: a box with a readable backup in the vault is measured.
GLOBAL_CLI = frozenset({
    "fds update-flag", "log alertmail", "log analyzer-sync", "log attack-log", "log cloud",
    "log custom-sensitive-rule", "log disk", "log email-policy", "log event-log",
    "log forti-analyzer", "log fortianalyzer-policy", "log ftp-policy", "log sensitive",
    "log siem-message-policy", "log siem-policy", "log syslog-custom-field",
    "log syslog-policy", "log syslogd", "log traffic-log", "log trigger-policy",
    "router policy", "router setting", "router static", "server-policy setting",
    "system accprofile", "system admin-certificate ca",
    "system admin-certificate intermediate-ca",
    "system admin-certificate intermediate-ca-group", "system admin-certificate local",
    "system admin-certificate remote", "system advanced", "system antivirus",
    "system automation-action", "system automation-email",
    "system automation-fortigate-ip-ban", "system automation-jira",
    "system automation-script", "system automation-slack", "system automation-stitch",
    "system automation-teams", "system automation-trigger", "system automation-webhook",
    "system autoupdate override", "system autoupdate schedule",
    "system autoupdate tunneling", "system backup", "system captcha", "system centmgmt",
    "system central-management", "system conf-sync", "system console",
    "system cpumem-monitor", "system credential-stuffing-online-check", "system csf",
    "system dashboard", "system decoding-enhancement", "system dns",
    "system encryption-method", "system endpoint-control fctems",
    "system endpoint-control tags", "system feature-visibility", "system fips-cc",
    "system firewall address", "system firewall admin-policy",
    "system firewall dnat-policy", "system firewall firewall-policy",
    "system firewall fwmark-policy", "system firewall service",
    "system firewall snat-policy", "system fortigate-integration", "system fortiguard",
    "system fortisandbox", "system global", "system ha", "system icapserver",
    "system interface", "system ip-detection", "system nethsm", "system network-option",
    "system ntp", "system object-tagging", "system one-click-gslb",
    "system overlay-tunnel", "system password-policy", "system recaptcha-api",
    "system saml", "system sdn-connector", "system settings", "system snmp community",
    "system snmp sysinfo", "system snmp user", "system tcpdump", "system wccp",
    "user admin-usergrp", "user kerberos-user", "user ldap-user", "user local-user",
    "user ntlm-user", "user oauth-user json-web-key", "user oauth-user json-web-token",
    "user oauth-user request", "user oauth-user server", "user pki-user",
    "user radius-user", "user recaptcha-user", "user saml-user", "user tacacs+-user",
    "user user-group", "wad file-filter", "wad website", "waf av-update-flag",
    "waf cryptokey-update-flag", "waf dlp-signature-flag", "waf fds-update-flag",
    "waf fsa-db-update-flag", "waf geo-block-flag", "waf harvest-credential-flag",
    "waf ip-intelligence-flag", "waf signature_update_policy", "waf staged_signature_list",
    "wvs limit", "wvs policy", "wvs profile", "wvs schedule", "wvs template",
})

#: A backup that yields fewer global sections than this is not a full
#: configuration (a trimmed export): the measured fallback is used instead.
_MIN_MEASURED = 40

#: backup id -> measured global-only sections (frozenset(); empty = unusable)
_measured: dict = {}

_CONFIG_RE = re.compile(r"^config (.+)$")


# --------------------------------------------------------------------------- #
# Which rows are ONE box
# --------------------------------------------------------------------------- #

def pair_key(node0) -> frozenset:
    """What identifies the HA pair behind a cluster container: its members'
    chassis keys, plus its VIP in vip mode. Two containers sharing any of them
    are two ADOMs of the same pair."""
    from ..models import chassis_key
    keys = {chassis_key(m) for m in (getattr(node0, "members", None) or [])}
    keys.discard(None)
    host = (getattr(node0, "host", "") or "").strip().lower()
    if (getattr(node0, "ha_mode", "") or "").lower() == "vip" and host:
        keys.add("vip|%s|%s" % (host, getattr(node0, "port", None) or 443))
    return frozenset(keys)


def peers(appl, *, include_self: bool = False) -> list:
    """Every row that reads the same FortiWeb box as ``appl`` (by name): the
    ADOM rows of its chassis (``models.chassis_siblings``; cluster members
    included), or -- for an HA cluster container -- the other containers of the
    same pair (:func:`pair_key`). Other products: none."""
    if appl is None:
        return []
    if (getattr(appl, "kind", "") or "") != "fortiweb":
        return [appl] if include_self else []
    from ..models import Appliance, chassis_siblings
    if getattr(appl, "is_cluster", False):
        key = pair_key(appl)
        rows = []
        if key:
            rows = [c for c in (Appliance.query
                                .filter(Appliance.kind == "fortiweb",
                                        Appliance.is_cluster.is_(True))
                                .order_by(Appliance.name).all())
                    if pair_key(c) & key]
        if all(r.id != appl.id for r in rows):
            rows.append(appl)
    else:
        rows = chassis_siblings(appl)
    if not include_self:
        rows = [r for r in rows if r.id != appl.id]
    return rows


def owner(appl):
    """The one row of the box that speaks for the hardware (box-wide
    collectors and probes): the row in root (or with no ADOM), else the first
    by name -- ``models.chassis_device_row``'s rule, for HA containers too.
    ``appl`` itself when it shares its box with no other row."""
    from ..models import DEVICE_SCOPE_ADOMS, chassis_device_row
    if appl is None:
        return None
    if not getattr(appl, "is_cluster", False):
        return chassis_device_row(appl) or appl
    rows = sorted(peers(appl, include_self=True), key=lambda r: r.name or "")
    for r in rows:
        if (getattr(r, "vdom", "") or "").strip().lower() == "root":
            return r
    for r in rows:
        if (getattr(r, "vdom", "") or "").strip().lower() in DEVICE_SCOPE_ADOMS:
            return r
    return rows[0] if rows else appl


# --------------------------------------------------------------------------- #
# Which types are global
# --------------------------------------------------------------------------- #

def cli_path(urn: str) -> str:
    """``/api/v2.0/cmdb/system/admin-certificate.local`` -> ``system
    admin-certificate local`` ("" for anything that is not a cmdb path)."""
    u = (urn or "").split("?", 1)[0]
    m = re.search(r"/cmdb/(.+)$", "/" + u.lstrip("/"))
    if not m:
        return ""
    return " ".join(p for p in re.split(r"[/.]", m.group(1).strip("/")) if p)


def _tops(lines) -> set:
    return {m.group(1).strip() for m in (_CONFIG_RE.match(str(l)) for l in lines or []) if m}


def sections_of_dump(text: str) -> frozenset:
    """The global-only sections of a FortiWeb CLI dump (frozenset() when it
    has no ``config global`` / ``config vdom`` split or is not a full one)."""
    from .fwb_config_package import split_cli_dump
    try:
        parts = split_cli_dump(text)
    except Exception:  # noqa: BLE001 -- not a dump this module can read
        return frozenset()
    g = _tops(parts.get("global"))
    v: set = set()
    for k, lines in parts.items():
        if k != "global":
            v |= _tops(lines)
    out = frozenset(g - v)
    return out if len(out) >= _MIN_MEASURED else frozenset()


def _from_backup(b) -> frozenset:
    hit = _measured.get(b.id)
    if hit is not None:
        return hit
    out = frozenset()
    try:
        with open(b.stored_path, "rb") as fh:
            raw = fh.read(32 * 1024 * 1024)
        out = sections_of_dump(raw.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 -- unreadable: the measured fallback
        out = frozenset()
    _measured[b.id] = out
    return out


def global_sections(appl) -> frozenset:
    """Global-only CLI sections of THIS box: measured on its newest readable
    vault backup (any row of the box), else :data:`GLOBAL_CLI`."""
    try:
        from ..models_backup import ConfigBackup
        ids = [r.id for r in peers(appl, include_self=True)]
        for m in (getattr(appl, "members", None) or []):
            ids.append(m.id)
        rows = (ConfigBackup.query
                .filter(ConfigBackup.appliance_id.in_(ids),
                        ConfigBackup.encrypted.is_(False))
                .order_by(ConfigBackup.created_at.desc()).limit(3).all())
        for b in rows:
            got = _from_backup(b)
            if got:
                return got
    except Exception:  # noqa: BLE001 -- no vault: the measured fallback
        pass
    return GLOBAL_CLI


def logical_cli(appl, logical: str) -> str:
    """The CLI section a cached registry type is (``interface_2`` -> ``system
    interface``); "" when the build does not serve it or it is no cmdb type."""
    if not logical or "/" in logical:
        return ""
    from ..registry import loader
    try:
        return cli_path(loader.resolve_for("fortiweb", logical, loader.version_of(appl)))
    except Exception:  # noqa: BLE001 -- unknown / not served: not global
        return ""


def is_global(appl, logical: str, sections: frozenset | None = None) -> bool:
    cli = logical_cli(appl, logical)
    return bool(cli) and cli in (sections if sections is not None else global_sections(appl))


def endpoint_is_global(appl, endpoint: str) -> bool:
    """A GUI page collection (``system/interface``, ``cmdb/router/static``)."""
    ep = (endpoint or "").strip("/")
    if not ep:
        return False
    if "cmdb/" not in ep:
        ep = "api/v2.0/cmdb/" + ep
    cli = cli_path(ep)
    return bool(cli) and cli in global_sections(appl)


# --------------------------------------------------------------------------- #
# The mirror
# --------------------------------------------------------------------------- #

def _rows_of(session, appliance_id, logical, layers=None):
    from ..models_cache import DeviceObject
    q = (session.query(DeviceObject)
         .filter(DeviceObject.appliance_id == appliance_id)
         .filter((DeviceObject.logical_name == logical)
                 | DeviceObject.logical_name.startswith(logical + "/", autoescape=True)))
    if layers is not None:
        q = q.filter(DeviceObject.layer.in_(list(layers)))
    return q.order_by(DeviceObject.layer, DeviceObject.depth, DeviceObject.id).all()


def _replace(session, peer_id: int, logical: str, src_rows: list) -> int:
    """The rows of ``logical`` (and its sub-tables) on ``peer_id`` become a copy
    of ``src_rows``, layer by layer (a layer the source does not hold is left
    alone). Each copy keeps the peer's own section and snapshot for that
    layer when it had the type, so the peer's next ingest still replaces it."""
    from ..models_cache import DeviceObject, DeviceSnapshot
    layers = sorted({r.layer for r in src_rows})
    old = _rows_of(session, peer_id, logical, layers)
    home = {}
    for r in old:
        if r.depth == 0 and r.layer not in home:
            home[r.layer] = (r.section, r.snapshot_id)
    if old:
        session.query(DeviceObject).filter(DeviceObject.id.in_([r.id for r in old])).delete(
            synchronize_session=False)
        for r in old:   # gone from the table: out of the session too
            session.expunge(r)
    id_map: dict = {}
    n = 0
    for r in src_rows:
        if r.parent_id is not None and r.parent_id not in id_map:
            continue  # its parent is not part of this type: never orphaned
        sec, snap = home.get(r.layer) or (r.section, None)
        if snap is None:
            s = (session.query(DeviceSnapshot.id)
                 .filter_by(appliance_id=peer_id, layer=r.layer, section=sec)
                 .order_by(DeviceSnapshot.generated_at.desc()).first())
            snap = s[0] if s else None
        new = DeviceObject(appliance_id=peer_id, snapshot_id=snap,
                           parent_id=id_map.get(r.parent_id) if r.parent_id else None,
                           layer=r.layer, section=sec, logical_name=r.logical_name,
                           urn=r.urn, mkey=r.mkey, subtable=r.subtable,
                           payload=copy.deepcopy(r.payload), content_hash=r.content_hash,
                           depth=r.depth, idx=r.idx)
        session.add(new)
        session.flush()
        id_map[r.id] = new.id
        n += 1
    return n


def mirror(src_id: int, logicals=None, *, session=None, layers=None) -> dict:
    """Copy ``src_id``'s cached rows of every GLOBAL type it holds (or only
    those in ``logicals``; only in ``layers`` when given) to every other row of
    its box. A type the source holds NO row of is left alone on the peers: an
    empty read may be a failed one, and it must never wipe the other rows
    (a deleted object travels through :func:`mirror_delete`). Flushes, never
    commits (the caller's transaction carries it). Returns ``{"types": [...],
    "rows": n, "peers": [names]}``; ``{}`` when there is nothing to mirror."""
    from ..extensions import db
    from ..models import Appliance
    from ..models_cache import DeviceObject
    session = session or db.session
    src = session.get(Appliance, src_id)
    if src is None or (src.kind or "") != "fortiweb":
        return {}
    others = peers(src)
    if not others:
        return {}
    q = (session.query(DeviceObject.logical_name)
         .filter(DeviceObject.appliance_id == src_id, DeviceObject.depth == 0))
    if layers is not None:
        q = q.filter(DeviceObject.layer.in_(list(layers)))
    present = {ln for (ln,) in q.distinct() if ln and "/" not in ln}
    if logicals is not None:
        present &= {str(x).split("/", 1)[0] for x in logicals if x}
    gl = global_sections(src)
    todo = sorted(ln for ln in present if is_global(src, ln, gl))
    n = 0
    for ln in todo:
        src_rows = _rows_of(session, src_id, ln, layers)
        for p in others:
            n += _replace(session, p.id, ln, src_rows)
    session.flush()
    return {"types": todo, "rows": n, "peers": [p.name for p in others]} if todo else {}


def mirror_delete(src_id: int, logical: str, mkey, *, session=None) -> int:
    """An object of a GLOBAL type was deleted from ``src_id``'s cache: delete it
    (and what hangs under it) from every other row of the box. Flushes."""
    from ..extensions import db
    from ..models import Appliance
    from ..models_cache import DeviceObject
    session = session or db.session
    src = session.get(Appliance, src_id)
    if src is None or not logical or not is_global(src, logical):
        return 0
    n = 0
    for p in peers(src):
        roots = [o.id for o in session.query(DeviceObject.id).filter_by(
            appliance_id=p.id, logical_name=logical, mkey=str(mkey), depth=0)]
        ids, frontier = list(roots), list(roots)
        while frontier:
            frontier = [k for (k,) in session.query(DeviceObject.id)
                        .filter(DeviceObject.parent_id.in_(frontier))]
            ids.extend(frontier)
        if ids:
            session.query(DeviceObject).filter(DeviceObject.id.in_(ids)).delete(
                synchronize_session=False)
            n += len(roots)
    session.flush()
    return n


def _safely(fn, *args, session=None, **kw):
    """``fn`` inside a savepoint: a failure costs the mirror, never the
    caller's own write (an ingest, a write-through). Logged, never raised."""
    from ..extensions import db
    session = session or db.session
    try:
        with session.begin_nested():
            return fn(*args, session=session, **kw)
    except Exception as exc:  # noqa: BLE001
        log.warning("fwb_global %s failed: %s", getattr(fn, "__name__", fn), exc)
        return None


def mirror_safely(src_id: int, logicals=None, *, session=None, layers=None) -> dict:
    """:func:`mirror` that never raises (see :func:`_safely`)."""
    return _safely(mirror, src_id, logicals, session=session, layers=layers) or {}


def mirror_delete_safely(src_id: int, logical: str, mkey, *, session=None) -> int:
    return _safely(mirror_delete, src_id, logical, mkey, session=session) or 0

