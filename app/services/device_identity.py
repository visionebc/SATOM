"""Maintain :class:`app.models_identity.DeviceIdentity` — the record of who a
device is, and who it was.

Three writers, and only three:

* :func:`observe` — called from ``firmware_probe.refresh`` on the ONE status
  call that already runs. No extra device I/O is introduced anywhere: the
  serial was already being read off that payload and thrown away (it was used
  to guess ``hw_type`` and then discarded).
* :func:`retire` — called when an appliance is de-registered. Sets a timestamp;
  never deletes.
* :func:`reconcile` — idempotent, boot- and page-safe: makes sure every
  appliance and every device the SoT store has ever recorded HAS a row, so the
  history is reachable from a page instead of only from psql.

The product of a device that no longer has an appliance row is established by
:func:`fingerprint_product`, which matches the snapshot's own endpoint keys
against the five endpoint registries (seeded from each product's baseline). That is a measurement of the
snapshot, not a guess from the name: a device called ``fw7`` and a device called
``fortiweb11`` are identified the same way, and a name that lies is ignored.
A snapshot that matches nothing leaves the product EMPTY rather than picking the
most popular family — an unassigned device is visible and askable; one filed
under the wrong ADOM is neither.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

#: The products a snapshot can be fingerprinted as — the five with an
#: endpoint registry (FortiGate since 2026-10-11; its 624 names share at most
#: 37 with another catalog, FortiADC's, well inside MIN_MARGIN).
CATALOGS = ("fortiweb", "fortiadc", "fortianalyzer", "fortiauthenticator",
            "fortigate")

#: A fingerprint is accepted only when the best family explains this fraction of
#: the snapshot's endpoint keys. The catalogs overlap on generic names
#: (``system_global``, ``system_interface`` …), so a bare "highest score wins"
#: would confidently file a 3-endpoint snapshot under whichever family happens
#: to list those three.
MIN_COVERAGE = 0.55
#: …and only when it beats the runner-up by this much. Two families that
#: explain a snapshot equally well have not identified it.
MIN_MARGIN = 0.15


def slug_for(name: str) -> str:
    from .device_sync import slugify
    return slugify(name or "")


def _catalog_keys() -> dict:
    """product -> frozenset of endpoint keys, read from the endpoint registry.

    The registry is seeded from the product's baseline and falls back to the
    shipped baseline without a database, so this works in a bare script too.
    Not memoised here: the loader already caches with a TTL, and a promotion
    must be able to change the answer without a restart.
    """
    from ..registry import loader
    out = {}
    for product in CATALOGS:
        try:
            out[product] = frozenset(loader.load_product_registry(product))
        except Exception:  # noqa: BLE001 — one product must not blind the rest
            out[product] = frozenset()
    return out


def snapshot_endpoint_keys(snapshot: dict) -> set:
    """The endpoint keys a harvested snapshot actually contains."""
    keys = set()
    for endpoints in ((snapshot or {}).get("sections") or {}).values():
        if isinstance(endpoints, dict):
            keys.update(str(k) for k in endpoints)
    return keys


def fingerprint_product(snapshot: dict) -> str:
    """Which family this snapshot came from, or "" when it cannot be told."""
    keys = snapshot_endpoint_keys(snapshot)
    if not keys:
        return ""
    scores = sorted(
        ((len(keys & cat) / len(keys), product)
         for product, cat in _catalog_keys().items()),
        reverse=True)
    best, runner = scores[0], (scores[1] if len(scores) > 1 else (0.0, ""))
    if best[0] < MIN_COVERAGE or (best[0] - runner[0]) < MIN_MARGIN:
        return ""
    return best[1]


#: Where a harvested FortiWeb snapshot carries the name of the CHASSIS.
#: Section, endpoint, field — measured on the live store 2026-08-30: all four
#: snapshots of fortiweb12 (the box and its three ADOM rows) answer
#: ``fortiweb12`` here, and all four of fortiweb09 answer ``fortiweb09``.
CHASSIS_HOSTNAME_PATH = ("System", "global", "hostname")


def chassis_from_snapshot(snapshot: dict) -> str:
    """The hostname the BOX answered with, or "".

    This is a measurement, not a reading of the row's name. Operators name a
    per-ADOM row ``<device>@<adom>`` BY HAND and nothing enforces it, which is
    why :func:`models.appliance_name_parts` refuses to trust the text after
    '@' on its own. The snapshot does not have that problem — and it is the
    ONLY authority left for a de-registered device, whose appliance row (and
    with it the ``vdom`` that proved the suffix) no longer exists.
    """
    sec, endpoint, field = CHASSIS_HOSTNAME_PATH
    section = ((snapshot or {}).get("sections") or {}).get(sec)
    rows = section.get(endpoint) if isinstance(section, dict) else None
    if isinstance(rows, dict):
        rows = rows.get("results", rows)
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        return ""
    for entry in rows:
        if isinstance(entry, dict) and str(entry.get(field) or "").strip():
            return str(entry[field]).strip()
    return ""


def chassis_from_appliance(appl) -> tuple:
    """``(chassis slug, adom)`` for an appliance row, or ``("", "")``.

    Delegates the split to :func:`models.appliance_name_parts` — the product's
    ONE answer to "what is this row called" — and accepts it only when it
    actually stripped something. ``vdom`` is ``root`` on every FortiWeb,
    whether or not ADOM mode is on (measured on fortiweb12/13, 2026-08-27), so
    a non-empty ``vdom`` proves nothing by itself.
    """
    from ..models import appliance_name_parts
    stem, adom = appliance_name_parts(appl)
    name = (getattr(appl, "name", "") or "").strip()
    if not adom or not stem or stem == name:
        return "", ""
    return slug_for(stem), adom


# --------------------------------------------------------------------------- #
#  Writers                                                                     #
# --------------------------------------------------------------------------- #

def _row(slug: str):
    from ..models_identity import DeviceIdentity
    return DeviceIdentity.query.filter_by(slug=slug).first()


def observe(appliance, *, serial: str = "", firmware: str = "",
            model: str = "", hw_type: str = "") -> dict:
    """Record what a live status call just told us about this appliance.

    A blank field never erases a known one: the four kinds answer with
    different payloads (FortiAuthenticator carries no hostname at all), so an
    absent field means "this payload did not say", not "the value is now
    empty". That is the same attestation rule ``firmware_probe`` applies to
    ``firmware_checked_at``.
    """
    from ..extensions import db
    from ..models_identity import DeviceIdentity

    name = getattr(appliance, "name", "") or ""
    slug = slug_for(name)
    if not slug:
        return {"ok": False, "detail": "unnamed appliance"}
    now = datetime.utcnow()
    row = _row(slug)
    created = row is None
    if created:
        row = DeviceIdentity(slug=slug, name=name, first_seen_at=now,
                             names=json.dumps([name]))
        db.session.add(row)

    history = row.name_history
    if name and name not in history:
        history.append(name)
        row.names = json.dumps(history)
    if name:
        row.name = name

    serial_changed = bool(serial) and (row.serial or "") != serial
    if serial:
        row.serial = serial
    if firmware:
        row.firmware = firmware
    if model:
        row.model = model
    if hw_type:
        row.hw_type = hw_type
    if getattr(appliance, "host", ""):
        row.host = appliance.host
    if getattr(appliance, "kind", ""):
        row.product = appliance.kind
    # Assigned, not or-ed with what is already stored: a LIVE appliance row is
    # the authority on which box it administers, so a row renamed out of its
    # ADOM must stop claiming the old chassis on the very next observation.
    chassis, adom = chassis_from_appliance(appliance)
    row.chassis_slug = chassis or slug
    row.adom = adom
    row.appliance_id = getattr(appliance, "id", None)
    # Seeing a device again un-retires it: a box that answers a status call is
    # not retired, whatever a stale timestamp says.
    row.retired_at = None
    row.last_seen_at = now
    db.session.commit()
    return {"ok": True, "created": created, "slug": slug,
            "serial": row.serial or "", "serial_changed": serial_changed}


def retire(name_or_slug: str, note: str = "") -> dict:
    """Mark a device retired. Never deletes: its backups and SoT versions stay
    on the server and this row is the only thing that can still name them."""
    from ..extensions import db
    slug = slug_for(name_or_slug) or name_or_slug
    row = _row(slug)
    if row is None:
        return {"ok": False, "detail": "no identity for %s" % slug}
    row.retired_at = row.retired_at or datetime.utcnow()
    row.appliance_id = None
    if note:
        row.note = ((row.note + "\n") if row.note else "") + note
    db.session.commit()
    return {"ok": True, "slug": slug,
            "retired_at": row.retired_at.isoformat(timespec="seconds")}


def deregister(appliance, note: str = "de-registered from SATOM") -> str:
    """Delete an appliance row the one way every caller must: identity
    recorded and retired first, datasheet PDF removed, then the row (its
    interfaces cascade). Shared by the UI delete and ``DELETE /api/appliances``
    so the REST path no longer leaves an orphaned identity and PDF behind.
    Returns the deleted appliance's name. Commits."""
    from ..extensions import db
    from . import datasheets
    # The members of a cluster go with it: each one leaves this same way, or its
    # identity, its passwords in the vault and its files would stay behind.
    for member in list(appliance.members) if appliance.is_cluster else []:
        deregister(member, note=note)
    name, appliance_id = appliance.name, appliance.id
    host, ssh_port = appliance.host, appliance.ssh_port or 22
    # Record the identity BEFORE the row goes: everything hanging off
    # appliances.id is ON DELETE CASCADE, so after the delete there is nothing
    # left to read a serial or a model from -- and its backups are still on
    # the server, still needing an owner.
    try:
        observe(appliance)
        retire(name, note=note)
    except Exception:  # noqa: BLE001 -- never block a delete on bookkeeping
        db.session.rollback()
    close_incidents_of(appliance.id, name)
    datasheets.delete(appliance.id)
    from . import device_accounts, secret_backend
    try:
        device_accounts._rehome([appliance], leaving=appliance)   # another ADOM row of the box stays
    except Exception:  # noqa: BLE001 -- never block a delete on bookkeeping
        db.session.rollback()
        logger.exception("the device accounts of %s stay with the deleted row", name)
    cleaned = forget_references(appliance)
    db.session.delete(appliance)
    db.session.commit()
    if cleaned:
        from .audit import log_action
        log_action("appliance.references_cleaned", target=name, extra={"cleaned": cleaned})
    forget_files(appliance_id)
    forget_unused_ssh_pin(name, host, ssh_port)
    secret_backend.forget_appliance(name)   # its passwords; names are unique
    try:
        device_accounts._forget_orphans()   # the passwords of the accounts SATOM made on it
    except Exception:  # noqa: BLE001 -- the scheduler comes back for them
        db.session.rollback()
    return name


def forget_references(appliance) -> list[str]:
    """What points at this device without a foreign key, cleaned before the row
    goes. Returns one plain line per thing changed. Never blocks the delete.

    A list of targets that would become EMPTY is never emptied: empty means
    "every device". Its owner is switched off instead and keeps the old id
    (the full table list with reasons: tests/test_device_retire.py)."""
    from ..extensions import db
    from ..models import AppSetting, ScheduledAction
    from ..models_analytics import MonitorPanel, _csv_ints
    from ..models_artifact_refs import WafArtifactRef, WafArtifactScan
    from ..models_cache import ResourceLock
    from ..models_daily import DeviceRetirement
    from ..models_sentinel import SentinelEdgeMap
    from ..models_service_owners import ServiceRequest
    from ..models_service_checks import ServiceCheck
    from ..models_triggers import Trigger
    from . import auth_store, netbox_client, signature_index
    from .sentinel import config as sentinel
    aid, done = appliance.id, []

    def rows():
        for model in (ResourceLock, WafArtifactRef, WafArtifactScan):
            model.query.filter_by(appliance_id=aid).delete(synchronize_session=False)
        SentinelEdgeMap.query.filter_by(analyzer_id=aid).update(
            {"analyzer_id": None}, synchronize_session=False)
        # An IPsec check goes on with its own probe, without the tunnel table.
        ServiceCheck.query.filter_by(fgt_appliance_id=aid).update(
            {"fgt_appliance_id": None, "fgt_tunnel": ""}, synchronize_session=False)
        # Deleted by hand in the middle of "Retire this device".
        DeviceRetirement.query.filter_by(appliance_id=aid, state=DeviceRetirement.OPEN).update(
            {"state": DeviceRetirement.CANCELLED, "open_key": None, "ended_at": datetime.utcnow(),
             "ended_by": "satom"}, synchronize_session=False)
        # Nobody can approve it any more, and the person must not wait for an answer.
        ServiceRequest.query.filter_by(appliance_id=aid, state="open").update(
            {"state": "rejected", "open_key": None, "decided_at": datetime.utcnow(), "decided_by": "satom",
             "answer": "The device of this service was taken out of SATOM."}, synchronize_session=False)

    def automations():
        for action in ScheduledAction.query.all():
            ids = [str(i) for i in action.targets_list]
            if str(aid) not in ids:
                continue
            if set(ids) == {str(aid)}:
                action.enabled = False
                done.append("Automation %s switched off: this was its only device." % action.name)
            else:
                action.targets = json.dumps([i for i in action.targets_list if str(i) != str(aid)])
                done.append("Automation %s goes on without this device." % action.name)
        for trigger in Trigger.query.all():
            cond = json.loads(trigger.conditions_json or "{}")
            ids = cond.get("appliance_ids") or []
            if aid not in ids:
                continue
            if set(ids) == {aid}:
                trigger.enabled = False
                done.append("Trigger %s switched off: this was its only device." % trigger.name)
            else:
                cond["appliance_ids"] = [i for i in ids if i != aid]
                trigger.conditions_json = json.dumps(cond)
                done.append("Trigger %s goes on without this device." % trigger.name)
        for panel in MonitorPanel.query.filter(MonitorPanel.rule_devices != ""):
            ids = _csv_ints(panel.rule_devices)
            if aid in ids and set(ids) != {aid}:
                panel.rule_devices = ",".join(str(i) for i in ids if i != aid)

    def settings():
        pairs = netbox_client.device_map()
        if pairs.pop(str(aid), None):
            netbox_client.save_device_map(pairs)
            done.append("The link to its NetBox object was removed. NetBox itself was not changed.")
        if signature_index.source_id(appliance.kind) == aid:
            signature_index.set_source(appliance.kind, None)
            done.append("It was the source of the signature index: choose another device.")
        gates = str(sentinel.get("block_fortigates") or "").split(",")
        if str(aid) in gates:
            sentinel.set_value("block_fortigates", ",".join(g for g in gates if g != str(aid)))
            done.append("Sentinel no longer writes blocks to it.")
        if str(AppSetting.get(auth_store.K_R_SYNC_APPLIANCE) or "") == str(aid):
            AppSetting.set(auth_store.K_R_SYNC_APPLIANCE, "0")
            done.append("RADIUS users were synchronised from it: choose another device.")

    for part in (rows, automations, settings):
        try:
            part()
            db.session.commit()
        except Exception:  # noqa: BLE001 -- never block a delete on bookkeeping
            db.session.rollback()
            logger.exception("references of appliance %s: %s was not cleaned", aid, part.__name__)
    return done


def forget_files(appliance_id: int) -> None:
    """The discovery copies of a deleted device: its whole configuration."""
    import shutil
    from .rediscovery import _data_dir
    shutil.rmtree(_data_dir() / str(int(appliance_id)), ignore_errors=True)


def forget_unused_ssh_pin(name: str, host: str, ssh_port: int = 22) -> int:
    """Drop the SSH host-key pin of an address no appliance dials any more
    (:func:`app.services.ssh_pinning.forget`). Kept while any row -- another
    ADOM row of the same box, another product -- still uses the address.
    Audited when it removes something; never blocks the delete."""
    from sqlalchemy import func
    from ..models import Appliance
    try:
        if not host or Appliance.query.filter(
                func.lower(Appliance.host) == host.strip().lower()).count():
            return 0
        from .ssh_ops import _data_dir
        from .ssh_pinning import forget
        n = forget(_data_dir() / "known_hosts", host, ssh_port)
    except Exception:  # noqa: BLE001 -- never block a delete on bookkeeping
        return 0
    if n:
        from .audit import log_action
        log_action("appliance.ssh_pin_forget", target=name,
                   extra={"host": host, "port": ssh_port, "pins": n,
                          "reason": "no appliance dials this address any more"})
    return n


#: Note written on every incident closed because its device was deleted.
DEVICE_REMOVED_NOTE = ("Closed automatically: device %s was removed from SATOM, "
                       "so nobody can open, verify or mitigate this incident.")


def close_incidents_of(appliance_id: int, name: str) -> int:
    """Close the live Sentinel incidents of a device that is being deleted.

    ``sentinel_incident.appliance_id`` is ON DELETE SET NULL, and the console
    lists an incident only when its appliance is visible -- so before this, an
    open incident of a deleted device stayed ``open`` forever, out of every
    screen and every close button, and still counted in the sweep's
    ``open_incidents`` (2026-10-30: three of fortiweb13's, deleted in August).
    Closed with a note, not deleted: the timeline is still the record of what
    happened. Returns how many were closed; never blocks the delete."""
    from ..extensions import db
    from ..models_sentinel import SentinelIncident
    from .sentinel import incident as inc_svc
    try:
        # A savepoint: a failure here must undo only these closes, not the
        # identity bookkeeping the caller already did in this transaction.
        with db.session.begin_nested():
            live = (SentinelIncident.query
                    .filter(SentinelIncident.appliance_id == appliance_id,
                            SentinelIncident.status.in_(LIVE_INCIDENT_STATUSES))
                    .all())
            for inc in live:
                inc_svc.close(inc, SentinelIncident.STATUS_CLOSED, by="satom",
                              note=DEVICE_REMOVED_NOTE % name)
        return len(live)
    except Exception:  # noqa: BLE001 -- never block a delete on bookkeeping
        return 0


#: Incident states somebody still has to act on.
LIVE_INCIDENT_STATUSES = ("open", "verifying", "mitigated")


def reconcile() -> dict:
    """Give every appliance and every SoT device a row. Idempotent.

    Two passes, in this order on purpose: a LIVE appliance is authoritative
    about its own family, so it must win over a fingerprint of an old snapshot.
    """
    from ..extensions import db
    from ..models import Appliance
    from ..models_identity import DeviceIdentity
    from ..models_sot import SotVersion

    now = datetime.utcnow()
    created = adopted = 0

    live_slugs = set()
    for app_row in Appliance.query.order_by(Appliance.id).all():
        slug = slug_for(app_row.name or "")
        if not slug:
            continue
        live_slugs.add(slug)
        row = _row(slug)
        if row is None:
            row = DeviceIdentity(slug=slug, name=app_row.name or "",
                                 names=json.dumps([app_row.name or ""]),
                                 first_seen_at=now)
            db.session.add(row)
            created += 1
        row.name = app_row.name or row.name
        row.product = app_row.kind or row.product or ""
        row.host = app_row.host or row.host
        row.model = app_row.model or row.model
        row.firmware = app_row.firmware or row.firmware
        row.hw_type = app_row.hw_type or row.hw_type
        chassis, adom = chassis_from_appliance(app_row)
        row.chassis_slug = chassis or slug
        row.adom = adom
        row.appliance_id = app_row.id
        row.retired_at = None
        if getattr(app_row, "serial", "") and not row.serial:
            row.serial = app_row.serial
        row.last_seen_at = row.last_seen_at or now
    db.session.commit()

    # Devices the SoT remembers but no appliance row claims — the four
    # FortiWebs whose history is currently unreachable from any page.
    seen = {d for (d,) in db.session.query(SotVersion.device).distinct()}
    for slug in sorted(seen - live_slugs):
        if _row(slug) is not None:
            continue
        newest = (SotVersion.query.filter_by(device=slug)
                  .order_by(SotVersion.taken_at.desc()).first())
        product = ""
        try:
            from . import sot_store
            snap = sot_store.load(newest.id) if newest else None
            product = fingerprint_product(snap or {})
        except Exception:  # noqa: BLE001 — an unreadable blob must not block
            product = ""
        row = DeviceIdentity(
            slug=slug, name=slug, names=json.dumps([slug]),
            product=product,
            first_seen_at=(newest.taken_at if newest else now),
            last_seen_at=(newest.last_seen_at if newest else now),
            retired_at=now,
            note="adopted from SoT history: no appliance row exists")
        db.session.add(row)
        adopted += 1
    db.session.commit()

    # Pass three: rows with no chassis yet — everything written before the
    # column existed, plus the ones just adopted. Deliberately its OWN pass
    # rather than a line inside the two above, so it cannot depend on the
    # order in which peers happen to be created: the guard below asks whether
    # the chassis names a device THIS store already knows, and in pass two
    # half of them do not exist yet.
    filled = _resolve_chassis()
    return {"created": created, "adopted": adopted, "chassis": filled}


def _resolve_chassis() -> int:
    """Fill ``chassis_slug`` wherever it is still blank. Returns how many.

    Order of authority: the appliance row (free, and the operator authored
    it), then the device's own newest snapshot. A snapshot may cost an SFTP
    round trip for an evacuated payload — acceptable here because this only
    ever runs behind the *Reconcile identity* button, never in a page render.
    """
    from ..extensions import db
    from ..models import Appliance
    from ..models_identity import DeviceIdentity
    from ..models_sot import SotVersion

    pending = DeviceIdentity.query.filter(
        db.or_(DeviceIdentity.chassis_slug == "",
               DeviceIdentity.chassis_slug.is_(None))).all()
    known = {r.slug: r for r in DeviceIdentity.query.all()}
    filled = 0
    for row in pending:
        chassis = ""
        if row.appliance_id:
            appl = db.session.get(Appliance, row.appliance_id)
            if appl is not None:
                chassis, adom = chassis_from_appliance(appl)
                if adom:
                    row.adom = adom
        if not chassis:
            newest = (SotVersion.query.filter_by(device=row.slug)
                      .order_by(SotVersion.taken_at.desc()).first())
            if newest is not None:
                try:
                    from . import sot_store
                    chassis = slug_for(
                        chassis_from_snapshot(sot_store.load(newest.id) or {}))
                except Exception:  # noqa: BLE001 — an unreadable blob must
                    chassis = ""   # not block the rest of the reconciliation
        # A hostname that names no device of this family identifies NOTHING,
        # and adopting it anyway would file one box's backups under another
        # box's row. Two chassis with one hostname is a real configuration;
        # silently merging them is not a real answer.
        if chassis and chassis != row.slug:
            peer = known.get(chassis)
            if peer is None or (peer.product or "") != (row.product or ""):
                chassis = ""
        row.chassis_slug = chassis or row.slug
        filled += 1
    db.session.commit()
    return filled


# --------------------------------------------------------------------------- #
#  Readers                                                                     #
# --------------------------------------------------------------------------- #

def product_for_slug(slug: str) -> str:
    row = _row(slug)
    return (row.product or "") if row else ""


def for_slug(slug: str):
    return _row(slug)


def by_product(product: str = "", include_retired: bool = True) -> list:
    from ..models_identity import DeviceIdentity
    q = DeviceIdentity.query
    if product:
        q = q.filter_by(product=product)
    if not include_retired:
        q = q.filter(DeviceIdentity.retired_at.is_(None))
    return q.order_by(DeviceIdentity.retired_at.isnot(None),
                      DeviceIdentity.name).all()


def chassis_groups(product: str = "") -> list:
    """Identities folded onto the chassis whose stored artefacts they share.

    One entry per DEVICE, which is the unit the backup server stores. Sibling
    ADOM rows never carry a folder of their own — the box pushes one file
    under one name — so listing them beside the chassis prints N-1 permanent
    "never pushed" lines for a device that is pushing perfectly well.

    Rows whose chassis could not be established group as themselves. Nothing
    is dropped and nothing is merged on a guess.
    """
    groups = {}
    for row in by_product(product):
        g = groups.setdefault(row.chassis, {"chassis": row.chassis, "rows": []})
        g["rows"].append(row)
    out = []
    for key, g in groups.items():
        # The row that speaks for the box first: no ADOM, then the one whose
        # slug IS the chassis, then still-live over retired. Deterministic, so
        # the same device does not change identity between two renders.
        g["rows"].sort(key=lambda r: (bool(r.adom), r.slug != key,
                                      r.retired_at is not None, r.name))
        g["primary"] = g["rows"][0]
        g["folded"] = len(g["rows"]) - 1
        out.append(g)
    out.sort(key=lambda g: (g["primary"].retired_at is not None,
                            g["primary"].name))
    return out
