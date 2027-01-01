"""One server of a service out of its pool for a while, put back by SATOM.

The guarantees are those of "Monitor only" and its code
(:mod:`.monitor_window`): the end time is stored before the device changes, a
return that fails is tried again and reported, a change somebody made by hand
is not overwritten. What is here: which server, the refusals, and the write
(:func:`.server_maint.set_status`, the one of the server maintenance job).

Refused: the last server that answers, a server that is already out, and a
pool that also serves an application of somebody else.

Two people who take out two servers of one pool at the same moment: both rows
are stored first and each then counts the other's server as out, so at least
one server always stays (:func:`_enough_left`).
"""
from __future__ import annotations

import contextlib
import logging
from datetime import datetime, timedelta

from ..models_emergency import MonitorWindow
from . import change_freeze
from . import monitor_window as mw
from . import server_maint as sm

logger = logging.getLogger(__name__)

LAST_ONE = ("it is the last server that answers. Your application would stop, so SATOM does not "
            "take it out")
MINUTES = (15, 30, 60, 120, 240)
WORDS = {"audit": "service.backend_maintenance", "name": "Server maintenance",
         "link": "/service-requests/",
         "back": "%(thing)s takes requests for %(service)s again.",
         "still": "%(thing)s is still out of %(service)s: %(error)s.",
         "late": "%(thing)s takes no requests for %(service)s since %(since)s UTC."}


def _parts(win) -> tuple:
    pool, member, address = (win.target.split("|", 2) + ["", "", ""])[:3]
    return pool, member, address


def label(win) -> str:
    pool, member, address = _parts(win)
    return "%s (pool %s, member %s)" % (address or member, pool, member)


def _link(win) -> dict:
    pool, member, _address = _parts(win)
    return {"pool": pool, "member": member}


def look(appliance, win) -> tuple:
    """Same answers as ``monitor_window._look``."""
    box = mw._target(appliance)
    try:
        return "found", sm.read_member(box, _link(win))
    except sm.MaintError as exc:
        return ("absent" if "no longer on" in str(exc) else "unread"), None
    except Exception as exc:  # noqa: BLE001 -- a dead device is an answer
        logger.info("backend window: %s not read: %s", win.target, exc)
        return "unread", None


def write(appliance, win, value: str) -> str:
    """Set the member's status and read it back. "" or the error. Days
    without changes stop taking a server out, never putting it back."""
    out = value == win.temp
    try:
        with contextlib.nullcontext() if out else change_freeze.passing("a server goes back into its pool"):
            res = sm.set_status(mw._target(appliance), _link(win), value,
                                expect=win.former if out else win.temp)
    except Exception as exc:  # noqa: BLE001
        return "%s: %s" % (type(exc).__name__, exc)
    return "" if res["ok"] else (res["error"] or "the device refused the change")


def open_ones(appliance_ids=None):
    return mw.active(appliance_ids, "backend")


def _enough_left(win, members) -> str:
    """"" when another server of the pool still answers without this one and
    without those other windows are taking out right now."""
    pool, member, _a = _parts(win)
    leaving = {_parts(w)[1] for w in open_ones([win.appliance_id]) if _parts(w)[0] == pool}
    on = [m for m in members if m["pool"] == pool and m["status"] == "enable"]
    # A server whose check has not answered yet (just put back) is not "answers";
    # only a pool without any health check is taken at its word.
    good = ("up",) if any(m["health"] != "unknown" for m in on) else ("unknown",)
    left = [m for m in on if m["member"] != member and m["member"] not in leaving
            and m["health"] in good]
    return "" if left else LAST_ONE


def start(service, member_key: str, minutes, reason: str, *, user, members, shared_with=()):
    """Take one server of *service* (``service_owners.Service``) out.
    *members*: what the device just answered (``service_status.ask``)."""
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = 0
    if minutes not in MINUTES:
        raise mw.MonitorError("Choose 15, 30, 60, 120 or 240 minutes.")
    reason = " ".join((reason or "").split())[:300]
    if not reason:
        raise mw.MonitorError("Write why the server is out: it is kept in the audit log.")
    ap = service.appliance
    m = next((x for x in members if "%s|%s" % (x["pool"], x["member"]) == member_key), None)
    if m is None:
        raise mw.MonitorError("%s has no such server." % service.name)
    open_key = "%d:backend:%s" % (ap.id, member_key)
    already = "%s is already out until %s UTC."
    there = MonitorWindow.query.filter_by(open_key=open_key).first()
    if there is not None:
        raise mw.MonitorError(already % (m["address"], there.ends_at.strftime("%H:%M")))
    if m["status"] != "enable":
        raise mw.MonitorError("%s is already out of service. SATOM did not take it out, so it will "
                              "not put it back." % m["address"])
    if shared_with:
        raise mw.MonitorError("The servers of this service also work for another application that is "
                              "not yours. Ask the WAF team.")
    if mw.of_service(ap.id, "shift:" + m["pool"]) is not None:
        raise mw.MonitorError("The WAF team is moving the traffic of this service to other servers right "
                              "now. Try again when they are ready.")
    now = datetime.utcnow()
    target = "%s|%s|%s" % (m["pool"], m["member"], m["address"])
    if len(target) > 300:
        raise mw.MonitorError("The name of the pool is too long.")
    win = MonitorWindow(
        kind="backend", target=target, appliance_id=ap.id, device_name=ap.name,
        product=mw.kind_of(ap), service=service.name, field="status", former="enable",
        temp=sm.DRAIN[mw.kind_of(ap)][0], reason=reason, started_by=user.username[:64],
        user_id=user.id, started_at=now, ends_at=now + timedelta(minutes=minutes),
        open_key=open_key)
    try:
        opened = mw.open_window(ap, win, check=lambda: _enough_left(win, members))
    except mw.Refused as exc:
        # the device's own words may name it; the audit log keeps them
        raise mw.MonitorError("Nothing was changed: %s." % (
            LAST_ONE if str(exc) == LAST_ONE else "the device did not take the change"))
    except mw.Lost:
        raise mw.MonitorError("The device stopped answering during the change. SATOM keeps trying "
                              "and puts the server back as soon as it answers.")
    if opened is not win:
        raise mw.MonitorError(already % (m["address"], opened.ends_at.strftime("%H:%M")))
    mw._audit(win, "start", minutes=minutes, reason=reason, field="status", former=win.former,
              value=win.temp, ends_at=win.ends_at.isoformat(timespec="seconds"))
    mw._tell(win, "started", "%s took %s out of %s for %d minutes. Reason: %s"
             % (user.username, m["address"], service.name, minutes, reason), "info")
    return win
