"""Phase 5 — approval diff + write-through to the local source of truth.

After a write is APPROVED and applied to the device, we keep the DB-first cache
consistent WITHOUT re-sweeping the whole device (the 2000-object problem): we
update just the affected cached object in place. We also expose a pure ``diff``
the approval modal shows before the user confirms (proposed vs the cached
before-state).

All functions are best-effort over the cache and NEVER raise into the write
path — a stale cache row just gets refreshed on the next ⟳.
"""
from __future__ import annotations

from . import device_store


def _norm_tail(urn: str) -> str:
    """The part of a urn after the cmdb/ prefix, hyphen path (match key)."""
    u = (urn or "").lstrip("/")
    if "cmdb/" in u:
        u = u.split("cmdb/", 1)[1]
    elif "/api/" in u:
        u = u.split("/", 3)[-1]
    return u.strip("/")


def _tail_to_logical(version: str = "") -> dict:
    """Reverse the registry {logical: urn} into {cmdb-tail: logical}.

    ``version`` is the box's build (``loader.registry_for``; empty → the pure
    registry). Not memoised here: the loader already caches the map with its
    TTL, and a process-lifetime memo never saw a registry edit.
    """
    from ..registry import loader
    out = {}
    for logical, urn in (loader.registry_for("fortiweb", version) or {}).items():
        out[_norm_tail(urn)] = logical
    return out


def _version_for(session, appliance_id) -> str:
    """The build the cached appliance runs, ``""`` when unknown."""
    if appliance_id is None:
        return ""
    try:
        from ..models import Appliance
        from ..registry import loader
        return loader.version_of(session.get(Appliance, appliance_id))
    except Exception:  # noqa: BLE001 — best-effort, like the rest of this module
        return ""


def logical_for_collection(coll: str, version: str = "") -> str | None:
    """Map an objedit collection (``server-policy/server-pool``) to the cache
    logical name (``server_pool``) for a box on ``version``. Falls back to
    None when unknown."""
    if not coll:
        return None
    by_tail = _tail_to_logical(version)
    # The object editor passes the cmdb tail; a template body may carry the
    # full REST path (``/api/v2.0/cmdb/system/ntp``) or the registry's own
    # logical name (``signature``). All three name one collection, and the
    # intent comparison reads template bodies -- so all three resolve.
    found = by_tail.get(coll.strip("/")) or by_tail.get(_norm_tail(coll))
    if found:
        return found
    bare = coll.strip("/")
    if bare in by_tail.values():
        return bare
    return None


def _find(session, appliance_id, mkey, logical=None):
    from ..models_cache import DeviceObject
    q = (session.query(DeviceObject)
         .filter_by(appliance_id=appliance_id, depth=0, mkey=mkey))
    if logical:
        q = q.filter_by(logical_name=logical)
    return q.first()


def diff_object(appliance_id, coll, mkey, proposed, *, session=None):
    """Pure: {field: {before, after}} for fields the proposed payload changes
    vs the cached before-state. Unknown/absent cache → all proposed are 'new'."""
    from ..extensions import db
    session = session or db.session
    logical = logical_for_collection(coll, _version_for(session, appliance_id))
    obj = _find(session, appliance_id, mkey, logical)
    before = (obj.payload if obj and obj.payload else {}) or {}
    changes = {}
    for k, v in (proposed or {}).items():
        old = before.get(k)
        if old != v:
            changes[k] = {"before": old, "after": v}
    return changes


def _mirror(session, appliance_id, logical) -> None:
    """A FortiWeb GLOBAL type just changed in this row's cache: every other row
    of the same box (its ADOMs, the other containers of an HA pair) gets the
    same rows before the commit (services/fwb_global, 2026-12-17)."""
    if not logical:
        return
    from . import fwb_global
    fwb_global.mirror_safely(appliance_id, [logical], session=session)


def local_update(appliance_id, coll, mkey, fields, *, session=None):
    """Merge approved field changes into the cached object payload (+ recompute
    hash, refresh the typed projection) of EVERY cached layer that holds the
    object (config, deep…): the readers pick one layer, so updating only the
    first row found could leave the page on the old value. Best-effort;
    returns True if a row was updated."""
    from ..extensions import db
    session = session or db.session
    logical = logical_for_collection(coll, _version_for(session, appliance_id))
    if logical:
        return local_refresh(appliance_id, logical, mkey, dict(fields or {}),
                             session=session) > 0
    obj = _find(session, appliance_id, mkey, logical)
    if obj is None:
        return False
    payload = dict(obj.payload or {})
    payload.update(fields or {})
    obj.payload = payload
    try:
        obj.content_hash = device_store.content_hash(payload)
    except Exception:  # noqa: BLE001
        pass
    _refresh_projection(session, obj)
    session.flush()
    _mirror(session, appliance_id, (obj.logical_name or "").split("/", 1)[0])
    session.commit()
    return True


def local_refresh(appliance_id, logical, mkey, payload, *, session=None) -> int:
    """Merge a fresh device read of one top-level object into EVERY cached
    layer that holds it (config, deep…): the readers pick one layer, so
    updating only the first row found can leave the page on the old value.
    Keys the read did not return are kept. Returns the rows updated."""
    from ..extensions import db
    from ..models_cache import DeviceObject
    session = session or db.session
    if not isinstance(payload, dict) or not payload:
        return 0
    rows = (session.query(DeviceObject)
            .filter_by(appliance_id=appliance_id, logical_name=logical,
                       mkey=str(mkey), depth=0).all())
    for obj in rows:
        merged = {**(obj.payload or {}), **payload}   # new dict: the JSON column sees it
        obj.payload = merged
        try:
            obj.content_hash = device_store.content_hash(merged)
        except Exception:  # noqa: BLE001
            pass
        _refresh_projection(session, obj)
    if rows:
        session.flush()
        _mirror(session, appliance_id, logical)
        session.commit()
    return len(rows)


def local_refresh_singleton(appliance_id, logical, payload, *, session=None) -> int:
    """:func:`local_refresh` for a SINGLETON type (``system/global``,
    ``system/dns``...): one cached row per layer and no name to match on. A
    write to a singleton used to leave the cache on the old value until the
    next discovery ("write names no object"). Returns the rows updated; 0 when
    the type is not cached or is not one row per layer (then it is a table)."""
    from ..extensions import db
    from ..models_cache import DeviceObject
    session = session or db.session
    if not isinstance(payload, dict) or not payload or not logical:
        return 0
    rows = (session.query(DeviceObject)
            .filter_by(appliance_id=appliance_id, logical_name=logical, depth=0).all())
    if not rows or len(rows) != len({r.layer for r in rows}):
        return 0
    for obj in rows:
        merged = {**(obj.payload or {}), **payload}
        obj.payload = merged
        try:
            obj.content_hash = device_store.content_hash(merged)
        except Exception:  # noqa: BLE001
            pass
    session.flush()
    _mirror(session, appliance_id, logical)
    session.commit()
    return len(rows)


def local_subrows(appliance_id, logical, mkey, subtable, rows, *, session=None) -> int | None:
    """Replace the cached rows of ONE sub-table of a deep-captured object with
    a fresh device read of that sub-table (``rows``: the whole list, so a row
    the device no longer has is dropped and a new one is added). Rows match on
    ``id``. Returns the rows now cached, or None when the object has no deep
    capture (its sub-tables are unknown, not empty)."""
    from ..extensions import db
    from ..models_cache import DeviceObject
    session = session or db.session
    if not isinstance(rows, list):
        return None
    root = (session.query(DeviceObject)
            .filter_by(appliance_id=appliance_id, logical_name=logical, mkey=str(mkey),
                       depth=0, layer="deep").first())
    if root is None:
        return None
    kids = (session.query(DeviceObject)
            .filter_by(parent_id=root.id, subtable=subtable).order_by(DeviceObject.idx).all())
    by_id = {str((k.payload or {}).get("id")): k for k in kids}
    proto = kids[0] if kids else None
    fresh = [r for r in rows if isinstance(r, dict)]
    seen = set()
    for i, r in enumerate(fresh):
        rid = str(r.get("id"))
        seen.add(rid)
        row = by_id.get(rid)
        if row is None and proto is not None:
            row = DeviceObject(appliance_id=appliance_id, snapshot_id=proto.snapshot_id,
                               parent_id=root.id, layer=proto.layer, section=proto.section,
                               logical_name=proto.logical_name, urn=proto.urn,
                               subtable=subtable, depth=proto.depth)
            session.add(row)
            row.mkey = rid if proto.mkey not in (None, "") else None
        elif row is None:
            # The FIRST row of a sub-table the capture saw empty: the identity
            # the deep store gives every child row (device_store._build_node) —
            # the root's snapshot, layer and section, ``<root>/<subtable>``.
            row = DeviceObject(appliance_id=appliance_id, snapshot_id=root.snapshot_id,
                               parent_id=root.id, layer=root.layer, section=root.section,
                               logical_name="%s/%s" % (root.logical_name, subtable),
                               subtable=subtable, depth=(root.depth or 0) + 1,
                               mkey=device_store._mkey_of(r))
            session.add(row)
        row.payload = dict(r)
        row.idx = i
        try:
            row.content_hash = device_store.content_hash(row.payload)
        except Exception:  # noqa: BLE001
            pass
    for rid, k in by_id.items():
        if rid not in seen:
            session.delete(k)
    session.flush()
    _mirror(session, appliance_id, logical)
    session.commit()
    return len(fresh)


def covered_section(session, appliance_id, logical):
    """The section under which the device's last good sweep READ ``logical``
    (empty), from :class:`DeviceCoverage`; None when that sweep did not read
    it (SATOM does not cache that type: nothing is invented)."""
    try:
        from .device_sync import coverage_for
        cov = coverage_for(appliance_id, session=session)
        return ((cov.tables or {}).get(logical) or None) if cov is not None else None
    except Exception:  # noqa: BLE001 — not known: not cached
        return None


def local_insert(appliance_id, logical, mkey, payload, *, session=None,
                 section: str | None = None) -> bool:
    """Cache a top-level object just created on the device (config layer),
    with the cache identity (section, urn, snapshot) of a sibling of the same
    type. False when there is no sibling to copy it from or it is already
    cached (then :func:`local_refresh` applies).

    ``section``: the table had no sibling because it was EMPTY when last swept
    (the caller read that from ``DeviceCoverage``) -- cache the object under
    that section, without a snapshot id, instead of not at all."""
    from ..extensions import db
    from ..models_cache import DeviceObject
    session = session or db.session
    if not isinstance(payload, dict) or not payload:
        return False
    if _find(session, appliance_id, str(mkey), logical) is not None:
        return local_refresh(appliance_id, logical, mkey, payload, session=session) > 0
    sib = (session.query(DeviceObject)
           .filter_by(appliance_id=appliance_id, logical_name=logical, depth=0,
                      layer="config").first())
    if sib is None and not section:
        # the first object of a table the last good sweep read EMPTY: every
        # writer (FortiWeb object editor, FortiAuthenticator, FortiADC, the
        # re-read after a write) caches it under the section DeviceCoverage
        # recorded -- not only the callers that remembered to pass it
        section = covered_section(session, appliance_id, logical)
    if sib is None and not section:
        return False
    obj = DeviceObject(appliance_id=appliance_id,
                       snapshot_id=sib.snapshot_id if sib is not None else None,
                       parent_id=None, layer="config",
                       section=sib.section if sib is not None else section,
                       logical_name=logical,
                       urn=sib.urn if sib is not None else None,
                       mkey=str(mkey), payload=dict(payload), depth=0,
                       idx=(session.query(DeviceObject)
                            .filter_by(appliance_id=appliance_id, logical_name=logical,
                                       depth=0, layer="config").count()))
    try:
        obj.content_hash = device_store.content_hash(obj.payload)
    except Exception:  # noqa: BLE001
        pass
    session.add(obj)
    session.flush()
    _refresh_projection(session, obj)
    session.flush()
    _mirror(session, appliance_id, logical)
    session.commit()
    return True


def local_create(appliance_id, coll, mkey, payload, *, session=None) -> bool:
    """:func:`local_insert` by REST collection (what the object editor knows):
    an object created or cloned shows in its list without waiting for a sync."""
    from ..extensions import db
    session = session or db.session
    logical = logical_for_collection(coll, _version_for(session, appliance_id))
    return bool(logical) and local_insert(appliance_id, logical, mkey, payload, session=session)


def local_delete(appliance_id, coll, mkey, *, session=None):
    """Delete the cached object and all its descendants (by-parent rows), in
    EVERY layer: a policy deleted from the config layer alone stayed in the
    deep one (with its virtual server and sub-tables) and the readers that
    prefer deep went on drawing it."""
    from ..extensions import db
    from ..models_cache import DeviceObject
    session = session or db.session
    logical = logical_for_collection(coll, _version_for(session, appliance_id))
    q = (session.query(DeviceObject)
         .filter_by(appliance_id=appliance_id, depth=0, mkey=str(mkey)))
    if logical:
        q = q.filter_by(logical_name=logical)
    hit = q.all()
    roots = [o.id for o in hit]
    if not roots:
        return False
    gone_types = {(o.logical_name or "").split("/", 1)[0] for o in hit if o.logical_name}
    # collect the subtrees (depth-first via parent_id chain)
    ids = list(roots)
    frontier = list(roots)
    while frontier:
        kids = (session.query(DeviceObject.id)
                .filter(DeviceObject.parent_id.in_(frontier)).all())
        kid_ids = [k[0] for k in kids]
        ids.extend(kid_ids)
        frontier = kid_ids
    (session.query(DeviceObject)
     .filter(DeviceObject.id.in_(ids)).delete(synchronize_session=False))
    # the same object is gone from every row of the box when its type is global
    from . import fwb_global
    for ln in sorted(gone_types):
        fwb_global.mirror_delete_safely(appliance_id, ln, mkey, session=session)
    session.commit()
    return True


def _refresh_projection(session, obj):
    """Keep the hot typed projection (server policy) consistent after an update."""
    from ..models_cache import DeviceServerPolicy, DeviceServerPool
    p = obj.payload or {}
    if obj.logical_name == "server_policy":
        row = session.get(DeviceServerPolicy, obj.id)
        if row is not None:
            row.deployment_mode = p.get("deployment-mode")
            row.vserver = p.get("vserver")
            row.server_pool = p.get("server-pool")
            row.web_protection_profile = p.get("web-protection-profile")
            row.status = p.get("status")
            row.monitor_mode = p.get("monitor-mode")
    elif obj.logical_name == "server_pool":
        row = session.get(DeviceServerPool, obj.id)
        if row is not None:
            row.type = p.get("type")
            row.protocol = p.get("protocol")
