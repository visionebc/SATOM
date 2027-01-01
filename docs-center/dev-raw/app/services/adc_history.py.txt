"""The change history of the FortiADC client's own writes (the object pages,
clone, certificates, maintenance): the same row ``GuiOps`` and ``FortiWebOps``
write, so "Undo" and "What changed?" see them too. Never breaks the write."""
from __future__ import annotations

import json
import logging
from contextlib import contextmanager
from datetime import datetime

log = logging.getLogger(__name__)


def _keys(client, logical, pkey) -> set | None:
    try:
        rows = client._read_for_history(logical, {"pkey": pkey})
        return {str(r.get("mkey")) for r in rows or []} if isinstance(rows, list) else None
    except Exception:  # noqa: BLE001 -- the row's number stays unknown
        return None


def _before(client, op, logical, mkey, pkey):
    from .gui_products import adc_stored
    if op == "delete" and pkey is None:
        return adc_stored(logical, mkey, client._read_for_history)
    params = {"mkey": mkey} if mkey else {}
    if pkey is not None:
        params["pkey"] = pkey
    try:
        obj = client._read_for_history(logical, params)
    except Exception:  # noqa: BLE001 -- unread: the undo says so
        return None
    if isinstance(obj, list):
        obj = next((r for r in obj if isinstance(r, dict)
                    and str(r.get("mkey", mkey)) == str(mkey)), None)
    return obj if isinstance(obj, dict) and obj else None


@contextmanager
def recorded(client, op: str, logical: str, mkey: str, data, params: dict):
    """Around one write: what the object was before, then one history row (with
    the device's refusal, if it refused)."""
    aid = getattr(getattr(client, "appliance", None), "id", None)
    if aid is None:                      # not a registered device: nothing to undo
        yield
        return
    pkey = (params or {}).get("pkey")
    before = known = None
    if op != "create":
        before = _before(client, op, logical, mkey, pkey)
    elif pkey is not None and not (data or {}).get("mkey"):
        known = _keys(client, logical, pkey)      # FortiADC numbers the row itself
    error = ""
    try:
        yield
    except Exception as exc:
        error = str(exc) or type(exc).__name__
        raise
    finally:
        if op == "create":
            mkey = str((data or {}).get("mkey") or "")
            if known is not None and not error:
                new = (_keys(client, logical, pkey) or set()) - known
                mkey = new.pop() if len(new) == 1 else ""
        _store(aid, op, logical, mkey, before, data, pkey, error)


def _store(aid, op, logical, mkey, before, after, pkey, error) -> None:
    from ..models import ChangeHistory, db
    from . import secret_mask
    from .fortiweb_ops import _current_username
    try:
        db.session.add(ChangeHistory(
            appliance_id=aid, endpoint="fortiadc:%s" % logical, mkey=str(mkey or ""), action=op,
            before=json.dumps(secret_mask.mask(before)) if before is not None else "",
            after=json.dumps(secret_mask.mask(after)) if after is not None else "",
            dry_run=False, username=_current_username(), ts=datetime.utcnow(),
            pkey=None if pkey is None else str(pkey), error=error[:2000]))
        db.session.commit()
    except Exception:  # noqa: BLE001 -- the write already happened
        log.warning("change history of %s %s was not stored", op, logical, exc_info=True)
        try:
            db.session.rollback()
        except Exception:  # noqa: BLE001 -- no app context
            pass
