"""What changed between two configuration snapshots of a device, object by object
(``models_emergency.DeviceChange``), and whether SATOM made it.

Worked out once, when ``sot_store.record`` stores a new version: comparing two
snapshots later means reading megabytes, often from the backup server, and a
page must open in under a second."""
from __future__ import annotations

import json
import logging
from datetime import timedelta

from ..extensions import db
from . import secret_mask

log = logging.getLogger(__name__)

#: One import on the device can move thousands of objects: the rest is on the
#: page that compares the two versions.
MAX_ROWS = 200
KEEP_DAYS = 180


def _objects(snapshot: dict) -> dict:
    """``{(section, endpoint, key): object}``, keyed as ``sot_store._flatten``."""
    out = {}
    for sec, endpoints in ((snapshot or {}).get("sections") or {}).items():
        for ep, rows in (endpoints.items() if isinstance(endpoints, dict) else ()):
            for i, obj in enumerate(rows if isinstance(rows, list) else ()):
                if isinstance(obj, dict):
                    key = str(obj.get("name") or obj.get("id") or obj.get("mkey") or i)
                    out[(sec, ep, key)] = obj
    return out


def compare(old: dict, new: dict) -> list[tuple]:
    """``[(section, endpoint, key, action, before, after)]``; reference counters
    and other values the device computes are not changes."""
    from .change_undo import _NOISE

    def real(obj):
        return {k: v for k, v in obj.items() if not _NOISE.match(k)}
    a, b = _objects(old), _objects(new)
    out = []
    for k in sorted({*a, *b}, key=str):
        if k not in a:
            out.append((*k, "create", None, b[k]))
        elif k not in b:
            out.append((*k, "delete", a[k], None))
        elif real(a[k]) != real(b[k]):
            out.append((*k, "update", a[k], b[k]))
    return out


def _satom_writes(appliance, start, end) -> tuple:
    """``({(collection or "", key)}, SATOM wrote anything)`` in the window."""
    from ..models import ChangeHistory
    from . import drift_attribution, write_through
    from .change_undo import _collection
    named = set()
    for r in ChangeHistory.query.filter(
            ChangeHistory.appliance_id == appliance.id, ChangeHistory.dry_run.is_(False),
            ChangeHistory.error == "", ChangeHistory.ts >= start, ChangeHistory.ts <= end):
        coll = _collection(r.endpoint, appliance.kind or "fortiweb")
        key = r.pkey if r.pkey not in (None, "") else r.mkey
        parent = coll.split("_child_", 1)[0]
        for c in (coll, parent, coll.rsplit("/", 1)[0]):
            named.add((write_through.logical_for_collection(c) or c, key or ""))
    return named, bool(named or drift_attribution.receipts(appliance, start, end))


def store(prev, row, new_body: dict) -> int:
    """The changes of version ``row`` against ``prev``. Never raises: a harvest
    does not fail over its diary."""
    from ..models import Appliance
    from ..models_emergency import DeviceChange
    from . import drift_attribution, sot_store
    from .device_sync import slugify
    try:
        old = sot_store.load(prev.id)
        if old is None:
            return 0
        diff = compare(old, new_body)
        if not diff:
            return 0
        ap = next((a for a in Appliance.query.all() if slugify(a.name or "") == row.device), None)
        start, end = drift_attribution.window(prev, row)
        named, wrote = _satom_writes(ap, start, end) if ap is not None else (set(), False)
        for section, ep, key, action, before, after in diff[:MAX_ROWS]:
            origin = "satom" if (ep, key) in named or (ep, "") in named else (
                "unsure" if wrote else "outside")
            db.session.add(DeviceChange(
                version_id=row.id, appliance_id=getattr(ap, "id", None), ts=row.taken_at,
                since=start, section=section[:120], endpoint=ep[:160], mkey=key[:256],
                action=action, origin=origin,
                before=json.dumps(secret_mask.mask(before), default=str) if before else "",
                after=json.dumps(secret_mask.mask(after), default=str) if after else ""))
        DeviceChange.query.filter(DeviceChange.ts < row.taken_at - timedelta(days=KEEP_DAYS)) \
            .delete(synchronize_session=False)
        db.session.commit()
        return len(diff)
    except Exception:  # noqa: BLE001
        db.session.rollback()
        log.warning("changes of version %s of %s were not stored", getattr(row, "id", "?"),
                    getattr(row, "device", "?"), exc_info=True)
        return 0
