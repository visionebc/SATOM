"""Monitor only for a while: "the WAF blocks a good customer".

One service (a FortiWeb server policy, a FortiADC virtual server with a WAF
profile) stops blocking and only logs attacks for 15 to 240 minutes; SATOM puts
back exactly what was there.

* The end time is stored BEFORE the device is touched, so a SATOM that dies in
  between still puts the service back.
* :func:`return_due` puts back what is due. The scheduler calls it every few
  seconds (its own thread) and once more as the scheduled action
  ``monitor_return``; both only look at the stored end time, so a SATOM that
  was off catches up at its first run.
* A return that fails stays open, is tried again and is reported to the
  administrators until it succeeds.
* If somebody changed the mode by hand meanwhile, SATOM writes nothing and says
  so.

The same guarantees carry a second kind of window, one backend out of its pool
for a while (:mod:`.backend_window`): it brings its own read, write and words
(:func:`_how`); storing, returning, retrying and reporting are these functions.
A traffic shift (:mod:`.traffic_shift`) uses the row, the claim and the reports,
and has its own steps.

Measured (2026-12-29): FortiWeb 8.0.8, the policy field ``monitor-mode``
``enable`` lets the same attack through and logs it, ``disable`` blocks it
again. FortiADC 8.0.4 has no such switch: the virtual server's ``waf-profile``
is pointed at the built-in profile ``Alert-Only`` and back.
"""
from __future__ import annotations

import contextlib
import logging
from datetime import datetime, timedelta

from flask_babel import gettext as _

from ..extensions import db
from ..models import Appliance
from ..models_emergency import MonitorWindow
from . import alerts, change_freeze, lock_service, notifications
from .audit import log_action

logger = logging.getLogger(__name__)

MINUTES = (15, 30, 60, 120)
STEP = 30                      # "+30 minutes"
MAX_MINUTES = 240              # in total, from the start
CLAIM_S = 180                  # a writer that died frees the row after this
RETRY_S = 60                   # a return that failed is tried again after this
REPEAT_TRIES = 30              # one more bell every so many failed tries
LIST_LINK = "/what-changed/monitor-only"

FWB_POLICY = "/api/v2.0/cmdb/server-policy/policy"
ADC_VS = "load_balance_virtual_server"
#: product -> (collection, field, value that only logs)
SWITCH = {"fortiweb": (FWB_POLICY, "monitor-mode", "enable"),
          "fortiadc": (ADC_VS, "waf-profile", "Alert-Only")}


class MonitorError(ValueError):
    """Why nothing was changed, in words for the page."""


class Refused(Exception):
    """The device kept what it had; the window is closed as failed."""


class Lost(Exception):
    """The device stopped answering during the change; SATOM undoes it as soon
    as it answers."""


#: What the messages of this kind of window say.
WORDS = {"audit": "protection.monitor_only", "name": "Monitor only", "link": LIST_LINK,
         "back": "%(thing)s blocks attacks again (%(field)s = %(former)s).",
         "still": "%(thing)s still only logs attacks: %(error)s.",
         "late": "Attacks on %(thing)s are not blocked since %(since)s UTC."}


def _how(win) -> dict:
    """``{look, write, words, thing}`` of the window's kind."""
    if win.kind == "backend":
        from . import backend_window as bw
        return {"look": bw.look, "write": bw.write, "words": bw.WORDS, "thing": bw.label(win)}
    if win.kind == "shift":             # several servers: it writes and returns by itself
        from . import traffic_shift as ts
        return {"words": ts.WORDS, "thing": ts.thing(win)}
    return {"look": lambda ap, w: _look(ap, w.service),
            "write": lambda ap, w, value: _write(ap, w.service, value),
            "words": WORDS, "thing": win.service}


def _say(win, key: str, **kw) -> str:
    how = _how(win)
    return how["words"][key] % {"thing": how["thing"], "service": win.service,
                                "field": win.field, "former": win.former, **kw}


def _now() -> datetime:
    return datetime.utcnow()


def kind_of(appliance) -> str:
    return (getattr(appliance, "kind", "") or "fortiweb")


def supported(appliance) -> bool:
    return kind_of(appliance) in SWITCH


# -- the device ------------------------------------------------------------ #
def _target(appliance):
    """The box a write must reach (the primary member of a cluster)."""
    if getattr(appliance, "is_cluster", False):
        from .ha import resolve_write_target
        return resolve_write_target(appliance)
    return appliance


def _look(appliance, service: str) -> tuple:
    """``("found", object)`` / ``("absent", None)`` / ``("unread", None)``."""
    try:
        if kind_of(appliance) == "fortiadc":
            from . import gui_products as gp
            box = _target(appliance)
            state, obj = gp.adapter(box).read_back(box, ADC_VS, service)
            return {gp.FOUND: "found", gp.ABSENT: "absent"}.get(state, "unread"), obj
        from . import object_refresh as ob
        got = ob._read(appliance.build_client(), "%s?mkey=%s" % (
            FWB_POLICY.lstrip("/"), ob.quote(str(service), safe="")))
        if got is ob._ABSENT:
            return "absent", None
        obj = ob.object_at(got, service)
        return ("found", obj) if isinstance(obj, dict) else ("unread", None)
    except Exception as exc:  # noqa: BLE001 -- a dead device is an answer
        logger.info("monitor only: %s not read: %s", service, exc)
        return "unread", None


@contextlib.contextmanager
def _past_the_edit_lease(appliance, coll, service):
    """This write changes one field, in an emergency: it does not wait for
    somebody who has the object open in an editor (their next save is still
    checked against what the device then holds)."""
    held = lock_service.holder(appliance.id, coll, service)
    if not held:
        yield
        return
    with lock_service.acting_as(held["owner_user_id"]):
        yield


@change_freeze.always_passes("monitor only: the start and the automatic return")
def _write(appliance, service: str, value: str) -> str:
    """Set the one field and read it back. "" or the error."""
    coll, field, _temp = SWITCH[kind_of(appliance)]
    try:
        with _past_the_edit_lease(appliance, coll, service):
            if kind_of(appliance) == "fortiadc":
                from .gui_products import GuiOps
                res = GuiOps(_target(appliance)).run("update", ADC_VS, service,
                                                     {"mkey": service, field: value},
                                                     dry_run=False)
            else:
                from .fortiweb_ops import FortiWebOps
                ops = FortiWebOps(appliance)
                ops._client = appliance.build_client()
                res = ops.update(coll, service, {"data": {field: value}}, dry_run=False)
    except Exception as exc:  # noqa: BLE001
        return "%s: %s" % (type(exc).__name__, exc)
    if not res.get("ok"):
        return res.get("error") or "the device refused the change"
    state, obj = _look(appliance, service)
    if state != "found":
        return "the device did not answer the check after the change"
    if str(obj.get(field) or "") != value:
        return "the device accepted the change but still has %s = %s" % (field, obj.get(field))
    return ""


# -- start, extend, end ---------------------------------------------------- #
def _key(appliance_id, service) -> str:
    return "%s:%s" % (appliance_id, service)


def active(appliance_ids=None, kind=None):
    q = MonitorWindow.query.filter(MonitorWindow.state.in_(MonitorWindow.ACTIVE))
    if kind is not None:
        q = q.filter(MonitorWindow.kind == kind)
    if appliance_ids is not None:
        q = q.filter(MonitorWindow.appliance_id.in_(list(appliance_ids) or [-1]))
    return q.order_by(MonitorWindow.ends_at)


def of_service(appliance_id, service) -> MonitorWindow | None:
    return MonitorWindow.query.filter_by(open_key=_key(appliance_id, service)).first()


def why_not(appliance, service: str) -> str:
    """Why the button is not offered, from SATOM's copy ("" = offered)."""
    if kind_of(appliance) == "fortiadc":
        from . import read_layer
        row = read_layer.object_by_mkey(appliance.id, ADC_VS, service)
        if row is not None and not (row.payload or {}).get("waf-profile"):
            return _("This virtual server has no WAF profile, so the WAF does not block anything on it.")
    return ""


def minutes_left(win) -> int:
    return max(0, -int((_now() - win.ends_at).total_seconds() // 60))


def _claim(win) -> bool:
    """One writer at a time, across workers and the scheduler."""
    n = (MonitorWindow.query
         .filter(MonitorWindow.id == win.id, MonitorWindow.state.in_(MonitorWindow.ACTIVE),
                 db.or_(MonitorWindow.busy_until.is_(None), MonitorWindow.busy_until < _now()))
         .update({"busy_until": _now() + timedelta(seconds=CLAIM_S)}, synchronize_session=False))
    db.session.commit()
    db.session.refresh(win)
    return bool(n)


def _tell(win, title: str, body: str, kind: str, **kw) -> None:
    how = _how(win)
    title = "%s %s — %s on %s" % (how["words"]["name"], title, how["thing"], win.device_name)
    ids = set(alerts._admin_ids())
    if win.user_id:
        ids.add(win.user_id)
    notifications.push_many(sorted(ids), title, kind=kind, body=body, link=how["words"]["link"],
                            product=win.product, **kw)


def _audit(win, what: str, **extra) -> None:
    how = _how(win)
    log_action("%s.%s" % (how["words"]["audit"], what),
               target="%s: %s" % (win.device_name, how["thing"]),
               extra={"appliance_id": win.appliance_id, "service": win.service,
                      "emergency": win.kind == "monitor", "window": win.id, **extra})


def _close(win, state: str, note: str, by: str) -> None:
    win.state, win.note, win.closed_by = state, note, by[:64]
    win.closed_at, win.open_key, win.busy_until = _now(), None, None
    db.session.commit()


def open_window(appliance, win, check=None) -> MonitorWindow:
    """Store *win* (its end time exists before the change does), then change
    the device and read it back. Answers the window that is already open when
    another request won. *check* runs once the row is stored, and refuses with
    its text. Raises :class:`Refused` or :class:`Lost`."""
    key, by = win.open_key, win.started_by
    win.state, win.busy_until = "opening", _now() + timedelta(seconds=CLAIM_S)
    db.session.add(win)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        other = MonitorWindow.query.filter_by(open_key=key).first()
        if other is None:
            raise
        return other
    how = _how(win)
    error = check() if check is not None else ""
    if error:
        _close(win, "failed", error, by)
        raise Refused(error)
    error = how["write"](appliance, win, win.temp)
    if error:
        state, obj = how["look"](appliance, win)
        if state == "found" and str((obj or {}).get(win.field) or "") != win.temp:
            _close(win, "failed", error, by)
            _audit(win, "failed", error=error)
            raise Refused(error)
        if state != "found":
            # It may be on the device: SATOM puts it back as soon as it answers.
            win.state, win.ends_at, win.last_error = "open", _now(), error
            win.busy_until = None
            db.session.commit()
            _audit(win, "uncertain", error=error)
            raise Lost(error)
    win.state, win.busy_until = "open", None
    db.session.commit()
    return win


def start(appliance, service: str, minutes, reason: str, *, user=None) -> MonitorWindow:
    """Put ``service`` in monitor only. Already open: extends it (never a
    second window). Raises :class:`MonitorError` when nothing was changed."""
    by, uid = getattr(user, "username", "") or "system", getattr(user, "id", None)
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = 0
    if minutes not in MINUTES:
        raise MonitorError(_("Choose 15, 30, 60 or 120 minutes."))
    reason = " ".join((reason or "").split())[:300]
    if not reason:
        raise MonitorError(_("Write a reason: it is kept in the audit log."))
    if not supported(appliance):
        raise MonitorError(_("This product has no way to only log attacks for one service."))
    win = of_service(appliance.id, service)
    if win is not None:
        return extend(win, until=_now() + timedelta(minutes=minutes), by=by, reason=reason)

    _coll, field, temp = SWITCH[kind_of(appliance)]
    state, obj = _look(appliance, service)
    if state == "absent":
        raise MonitorError(_("%(device)s has no service called %(service)s. Nothing was changed.",
                             device=appliance.name, service=service))
    if state == "unread":
        raise MonitorError(_("%(device)s did not answer. Nothing was changed.", device=appliance.name))
    former = str(obj.get(field) or "")
    if not former:
        raise MonitorError(_("This virtual server has no WAF profile, so the WAF blocks nothing here.")
                           if kind_of(appliance) == "fortiadc" else
                           _("This build does not report the Monitor Mode switch. Nothing was changed."))
    if former == temp:
        raise MonitorError(_("This service already only logs attacks (%(field)s = %(value)s). SATOM did "
                             "not set it, so it will not change it back.", field=field, value=temp))
    win = MonitorWindow(appliance_id=appliance.id, device_name=appliance.name,
                        product=kind_of(appliance), service=service, field=field, former=former,
                        temp=temp, reason=reason, started_by=by[:64], user_id=uid,
                        started_at=_now(), ends_at=_now() + timedelta(minutes=minutes),
                        open_key=_key(appliance.id, service))
    try:
        opened = open_window(appliance, win)
    except Refused as exc:
        raise MonitorError(_("%(device)s did not take the change: %(error)s. The service blocks "
                             "attacks as before.", device=appliance.name, error=str(exc)))
    except Lost:
        raise MonitorError(_("%(device)s stopped answering during the change. SATOM keeps trying "
                             "and puts the service back to blocking as soon as it answers.",
                             device=appliance.name))
    if opened is not win:
        return extend(opened, until=_now() + timedelta(minutes=minutes), by=by, reason=reason)
    _audit(win, "start", minutes=minutes, reason=reason, field=field, former=former, value=temp,
           ends_at=win.ends_at.isoformat(timespec="seconds"))
    _tell(win, "started",
          "%s: attacks on %s are logged but not blocked for %d minutes. Reason: %s"
          % (by, service, minutes, reason), "warning")
    return win


def extend(win, *, until: datetime | None = None, by: str, reason: str = "") -> MonitorWindow:
    """+30 minutes, or up to ``until``; never past four hours from the start."""
    if not _claim(win):
        raise MonitorError(_("SATOM is putting this service back right now. Start it again in a "
                             "moment if you still need it."))
    limit = win.started_at + timedelta(minutes=MAX_MINUTES)
    want = until or win.ends_at + timedelta(minutes=STEP)
    new = max(win.ends_at, min(want, limit))
    moved = new > win.ends_at
    win.ends_at, win.busy_until = new, None
    db.session.commit()
    if not moved and want > limit:
        raise MonitorError(_("Four hours is the most. End it, then decide on a real exception for "
                             "this customer."))
    if moved:
        _audit(win, "extend", ends_at=new.isoformat(timespec="seconds"), by=by, reason=reason)
    return win


def end(win, *, by: str) -> tuple:
    """Put it back now. ``(ok, sentence)``."""
    if not _claim(win):
        db.session.refresh(win)
        return (win.state not in MonitorWindow.ACTIVE,
                win.note or "SATOM is already putting this service back.")
    return _put_back(win, by)


def _put_back(win, by: str) -> tuple:
    """The row is claimed. Look first, write only what SATOM itself changed."""
    ap = db.session.get(Appliance, win.appliance_id) if win.appliance_id else None
    if ap is None:
        note = ("The device was removed from SATOM, so SATOM cannot put %s back. On the device, "
                "set %s to %s." % (_how(win)["thing"], win.field, win.former))
        _close(win, "gone", note, by)
        _audit(win, "gone")
        _tell(win, "NOT returned", note, "danger")
        return False, note
    how = _how(win)
    state, obj = how["look"](ap, win)
    if state == "absent":
        note = ("%s is no longer on %s under that name, so SATOM put nothing back. If it was "
                "renamed, set %s to %s there." % (how["thing"], ap.name, win.field, win.former))
        _close(win, "gone", note, by)
        _audit(win, "gone")
        _tell(win, "ended", note, "warning")
        return True, note
    if state == "unread":
        return _failed(win, ap, "%s did not answer" % ap.name)
    now_is = str(obj.get(win.field) or "")
    if now_is != win.temp:
        note = ("Somebody already put it back by hand. SATOM wrote nothing." if now_is == win.former
                else "Somebody changed it by hand: %s is now %s. SATOM did not overwrite it; "
                     "before, it was %s." % (win.field, now_is or "empty", win.former))
        _close(win, "changed", note, by)
        _audit(win, "changed_by_hand", now=now_is, former=win.former)
        _tell(win, "ended, changed by hand", note, "info" if now_is == win.former else "warning")
        return True, note
    error = how["write"](ap, win, win.former)
    if error:
        return _failed(win, ap, error)
    note = _say(win, "back")
    _close(win, "returned", note, by)
    _audit(win, "end", by=by, field=win.field, value=win.former,
           tries=win.tries + 1)
    _tell(win, "ended", note, "success")
    return True, note


def _failed(win, ap, error: str) -> tuple:
    win.tries = (win.tries or 0) + 1
    win.last_error, win.last_try_at, win.busy_until = error[:2000], _now(), None
    if win.ends_at > _now():
        win.ends_at = _now()           # "End now" was asked: keep trying, now
    db.session.commit()
    note = ("%s SATOM keeps trying. To do it by hand, set %s to %s on %s."
            % (_say(win, "still", error=error), win.field, win.former, ap.name))
    if win.tries % REPEAT_TRIES == 1:
        _audit(win, "return_failed", error=error, tries=win.tries)
        _tell(win, "NOT returned", note, "danger", refresh=True)
    return False, note


def _clock_went_back() -> None:
    """A clock that was set back leaves stamps in the future: they would hold
    the return until the clock is there again. Such a window is over now."""
    soon = _now() + timedelta(seconds=CLAIM_S)
    late = db.or_(MonitorWindow.started_at > soon, MonitorWindow.busy_until > soon,
                  MonitorWindow.last_try_at > soon)
    if MonitorWindow.query.filter(MonitorWindow.state.in_(MonitorWindow.ACTIVE), late).update(
            {"ends_at": _now(), "busy_until": None, "last_try_at": None},
            synchronize_session=False):
        db.session.commit()
        db.session.expire_all()


def return_due() -> dict:
    """Everything whose time is over, and a start that was cut short."""
    out = {"returned": 0, "failed": 0, "lines": []}
    _clock_went_back()
    due = active().filter(
        MonitorWindow.kind != "shift",           # traffic_shift.tick
        db.or_(MonitorWindow.ends_at <= _now(), MonitorWindow.state == "opening"),
        db.or_(MonitorWindow.busy_until.is_(None), MonitorWindow.busy_until < _now()),
        db.or_(MonitorWindow.last_try_at.is_(None),
               MonitorWindow.last_try_at < _now() - timedelta(seconds=RETRY_S))).all()
    for win in due:
        try:
            if not _claim(win):
                continue
            if win.state == "opening" and win.ends_at > _now():
                # SATOM stopped between storing the row and the answer of the
                # device: whatever is there, the stored end time stands.
                win.state, win.busy_until = "open", None
                db.session.commit()
                continue
            if win.ends_at > _now():     # extended since the query
                win.busy_until = None
                db.session.commit()
                continue
            ok, note = _put_back(win, "SATOM")
        except Exception as exc:  # noqa: BLE001 -- one window never stops the others
            db.session.rollback()
            logger.exception("monitor only: return of window %s", win.id)
            ok, note = False, "%s: %s" % (type(exc).__name__, exc)
        out["returned" if ok else "failed"] += 1
        out["lines"].append(note)
    return out


def alert_findings() -> list[dict]:
    """Overdue windows (``alerts._CHECKS``): e-mail and syslog as configured."""
    late = active().filter(MonitorWindow.ends_at < _now() - timedelta(minutes=5)).all()
    return [{"key": "monitor_only.%s" % w.id, "severity": alerts.SEV_CRITICAL,
             "title": "%s %s — %s on %s" % (
                 _how(w)["words"]["name"], _how(w)["words"].get("overdue", "NOT returned"),
                 _how(w)["thing"], w.device_name),
             "detail": "%s%s Last error: %s. On the device, set %s to %s." % (
                           _say(w, "late", since=w.started_at.strftime("%Y-%m-%d %H:%M")),
                           "" if w.kind == "shift" else " It had to end at %s UTC." % w.ends_at.strftime("%H:%M"),
                           w.last_error or "none", w.field, w.former),
             "product": w.product, "appliance_id": w.appliance_id} for w in late]


def scheduler_silent() -> bool:
    """No scheduled action ran for 15 minutes: nothing would put it back."""
    from ..models import ScheduledAction
    last = db.session.query(db.func.max(ScheduledAction.last_run)).scalar()
    return last is None or last < _now() - timedelta(minutes=15)
