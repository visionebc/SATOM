"""Days without changes.

An administrator writes down a period, a reason and what it covers. While it
lasts, :func:`write_refusal` refuses every write SATOM would send to a covered
device. It is asked at the only places a device can be written through:

* ``clients/base.py`` ``BaseClient._request`` -- every REST call of the five
  products (:func:`refused_response`);
* ``clients/fortiauthenticator_gui.py`` -- the restore form of FortiAuthenticator;
* the SSH sessions that may write: ``ssh_console.FortiWriteSSH``,
  ``cli_writer.CliWriteSession``, ``adc_clone.AdcCli`` and
  ``cert_ssh.FortiWebCertSSH`` (:func:`check_cli`).

``tests/test_change_freeze_channels.py`` walks the code and fails when a new way
to a device appears that is not in one of the lists there.

What passes: reads, logins, backups, and what is written inside
:func:`passing` -- "Monitor only" and its automatic return, the password work
of ``device_accounts``, the end of a Sentinel block, and the return of a server
to its pools. A change that was already writing to a device when the freeze began
is not cut in half: it ends, or undoes itself.
"""
from __future__ import annotations

import contextlib
import functools
import logging
import re
from collections import OrderedDict
from contextvars import ContextVar
from datetime import datetime, timedelta

from ..extensions import db

logger = logging.getLogger(__name__)

#: Minutes an emergency override may last.
OVERRIDE_MINUTES = (30, 60, 120, 240)

_PASS: ContextVar = ContextVar("freeze_pass", default="")
_OPERATION: ContextVar = ContextVar("freeze_operation", default=None)
_JOBS: OrderedDict = OrderedDict()      # job id -> ids of the devices it is already writing to


class Frozen(RuntimeError):
    """A write that a period without changes refused."""


# -- what always passes ---------------------------------------------------- #
@contextlib.contextmanager
def passing(why: str):
    """Writes inside the block are never refused by a freeze. ``why`` is only
    for whoever reads the code."""
    token = _PASS.set(why)
    try:
        yield
    finally:
        _PASS.reset(token)


def always_passes(why: str):
    def wrap(fn):
        @functools.wraps(fn)
        def inner(*a, **kw):
            with passing(why):
                return fn(*a, **kw)
        return inner
    return wrap


@contextlib.contextmanager
def operation():
    """One piece of work outside a job (a scheduled action): the device it
    already writes to stays open for it until it ends."""
    token = _OPERATION.set(set())
    try:
        yield
    finally:
        _OPERATION.reset(token)


def _admitted() -> set:
    """The devices the current job / request / scheduled run already writes to."""
    from . import jobs
    jid = jobs.current_job_id()
    if jid:
        if jid not in _JOBS:
            _JOBS[jid] = set()
            while len(_JOBS) > 500:
                _JOBS.popitem(last=False)
        return _JOBS[jid]
    held = _OPERATION.get()
    if held is not None:
        return held
    from flask import g, has_request_context
    if has_request_context():
        if not hasattr(g, "_freeze_admitted"):
            g._freeze_admitted = set()
        return g._freeze_admitted
    return set()


# -- which freeze applies -------------------------------------------------- #
def _model():
    from ..models_prevent import ChangeFreeze
    return ChangeFreeze


def active(now=None) -> list:
    F, now = _model(), now or datetime.utcnow()
    with db.session.no_autoflush:
        return (F.query.filter(F.cancelled_at.is_(None), F.starts_at <= now, F.ends_at > now)
                .order_by(F.ends_at.desc()).all())


def upcoming(days: int = 60, now=None) -> list:
    F, now = _model(), now or datetime.utcnow()
    return (F.query.filter(F.cancelled_at.is_(None), F.starts_at > now,
                           F.starts_at <= now + timedelta(days=days))
            .order_by(F.starts_at).all())


def _family(appliance) -> list:
    """The device itself, its cluster and the device whose ADOM it is: naming
    any of them covers it."""
    from ..models import Appliance, chassis_device_row
    rows = [appliance]
    parent = getattr(appliance, "parent_id", None)
    if parent:
        rows.append(db.session.get(Appliance, parent))
    if getattr(appliance, "id", None) and getattr(appliance, "host", None):
        rows.append(chassis_device_row(appliance))
    return [r for r in rows if r is not None]


def covers(freeze, appliance) -> bool:
    scope = freeze.scope or {}
    if scope.get("all"):
        return True
    if (getattr(appliance, "kind", "") or "fortiweb") in (scope.get("kinds") or ()):
        return True
    zones = {str(z).strip().lower() for z in scope.get("zones") or ()}
    devices = set(scope.get("devices") or ())
    if not zones and not devices:
        return False
    with db.session.no_autoflush:
        return any((getattr(r, "zone", "") or "").strip().lower() in zones - {""}
                   or getattr(r, "id", None) in devices for r in _family(appliance))


def of(appliance, now=None):
    """The freeze that covers this device now (the one that ends last), or None."""
    return next((f for f in active(now) if covers(f, appliance)), None)


def override_of(freeze, user_id, now=None):
    from ..models_prevent import FreezeOverride as O
    if not user_id or freeze is None:
        return None
    now = now or datetime.utcnow()
    return (O.query.filter(O.freeze_id == freeze.id, O.user_id == user_id, O.ends_at > now)
            .order_by(O.ends_at.desc()).first())


def until(freeze) -> str:
    from . import settings_store
    return settings_store.to_local(freeze.ends_at, "%Y-%m-%d %H:%M")


def sentence(freeze, name: str = "") -> str:
    return ("No changes until %s%s: %s. Nothing was sent to the device." % (
        until(freeze), " on %s" % name if name else "", (freeze.reason or "").rstrip(". ")))


def held(appliance, now=None):
    """The freeze that stops the CURRENT actor on this device, or None."""
    freeze = of(appliance, now)
    if freeze is None:
        return None
    from . import lock_service
    if override_of(freeze, lock_service.current_actor()[0], now):
        return None
    return freeze


def write_refusal(appliance) -> str:
    """"" when SATOM may write to this device now, else the sentence that says
    why not and until when. A database that cannot answer refuses nothing."""
    from flask import has_app_context
    if _PASS.get() or appliance is None or not has_app_context():
        return ""
    try:
        admitted = _admitted()
        aid = getattr(appliance, "id", None)
        if aid is not None and aid in admitted:
            return ""
        freeze = held(appliance)
        if freeze is not None:
            return sentence(freeze, getattr(appliance, "name", ""))
        if aid is not None:
            admitted.add(aid)
    except Exception:  # noqa: BLE001
        logger.exception("days without changes could not be read: the write goes on")
    return ""


# -- is it a write? -------------------------------------------------------- #
#: A POST that only reads, signs in, tests or takes a copy.
_READ_POST = re.compile(
    r"^/?(api/user/login|api/log_report/logs|api/upload/check_config"
    r"|api/v2/monitor/system/config/backup"
    r"|api/v2\.0/cmdb/system/tcpdump|api/v2\.0/system/tcpdump\.operation)/?$")
#: A GET that changes something.
_WRITE_GET = re.compile(
    r"^/?(api/platform/reboot|api/system_global/(swap_boot_partition|clear_tmp_space)"
    r"|api/v2\.0/system/maintenance\.backuprestorefirmwareboot)/?$")


def is_write(method: str, path: str, body=None) -> bool:
    """Does this REST call change the device?"""
    path = (path or "").split("?")[0]
    if str(method).upper() in ("GET", "HEAD", "OPTIONS"):
        return bool(_WRITE_GET.match(path))
    if path.strip("/") == "jsonrpc" and isinstance(body, dict):        # FortiAnalyzer
        verb = body.get("method")
        urls = [str((p or {}).get("url") or "") for p in body.get("params") or [{}]]
        if verb == "get":
            return False
        if verb == "exec":
            return not all(u in ("/sys/login/user", "/sys/logout") for u in urls)
        return not all(u.startswith("/logview/") for u in urls)       # a search it keeps a moment
    # shortcut: a packet capture (tcpdump) counts as a read although the box keeps
    # its filter row until SATOM deletes it; refuse it too if anybody objects.
    if "tcpdump" in path:
        return False
    return not _READ_POST.match(path)


_CLI_READ = re.compile(
    r"^\s*(g(e(t)?)?|sh(o(w)?)?|dia(g(n(o(s(e)?)?)?)?)?|tree|exit|quit|abort"
    r"|ex(e(c(u(t(e)?)?)?)?)?\s+(backup|ping\S*|traceroute\S*|telnettest|nslookup|date\s*$|time\s*$)"
    r")(\s|$)", re.I)


def cli_is_write(command: str) -> bool:
    """Does this console text change the device? Anything not known as a read
    does."""
    return any(line.strip() and not _CLI_READ.match(line)
               for line in (command or "").splitlines())


# -- the two refusals ------------------------------------------------------- #
def _tell(appliance, what: str, why: str) -> None:
    from .audit import log_action
    try:
        log_action("change_freeze.refused", target=getattr(appliance, "name", "") or "",
                   appliance_id=getattr(appliance, "id", None), detail="%s: %s" % (what, why))
    except Exception:  # noqa: BLE001 -- outside an app the answer still says it
        logger.info("%s refused: %s", what, why)


def refused_response(client, method, path, body=None):
    """For ``BaseClient._request``: a ready HTTP 409, or None. Nothing left SATOM."""
    if not is_write(method, path, body):
        return None
    appliance = getattr(client, "appliance", None)
    why = write_refusal(appliance)
    if not why:
        return None
    import httpx
    _tell(appliance, "%s %s" % (str(method).upper(), (path or "").split("?")[0]), why)
    return httpx.Response(
        409, request=httpx.Request(str(method).upper(),
                                   client.base_url.rstrip("/") + "/" + path.lstrip("/")),
        json={"error": why, "results": {"errcode": "change-freeze", "message": why}})


def check_cli(session, command: str) -> None:
    """For the SSH sessions that may write: raises :class:`FortiSSHError` before
    anything is typed."""
    if getattr(session, "_may_write", False) or not cli_is_write(command):
        return
    why = write_refusal(getattr(session, "appliance", None))
    if why:
        from .ssh_ops import FortiSSHError
        _tell(session.appliance, "command line", why)
        raise FortiSSHError(why)
    session._may_write = True       # never cut a session that already wrote


# -- for a whole run -------------------------------------------------------- #
def postpone(appliances) -> tuple:
    """``(freeze, names)`` of the devices a run would write to that are frozen
    for the current actor; ``(None, [])`` when it may start. The run is
    postponed as a whole: SATOM does not do half a change."""
    names, last = [], None
    for a in appliances:
        freeze = held(a) if a is not None else None
        if freeze is not None:
            names.append(a.name)
            last = freeze if last is None or freeze.ends_at > last.ends_at else last
    return last, names


# -- for the pages ---------------------------------------------------------- #
def banner() -> dict | None:
    """What the page header says while a freeze touches a device this person sees:
    ``{until, scope, reason, override}``. Nothing when it could not be read."""
    from ..models import Appliance, visible_appliances
    from flask_login import current_user
    try:
        now = datetime.utcnow()
        for f in active(now):
            s = f.scope or {}
            # shortcut: an ADOM row is matched by its own zone and id only; use covers()
            # when somebody may see an ADOM but not its device.
            mine = None if s.get("all") else visible_appliances().filter(db.or_(
                Appliance.kind.in_(s.get("kinds") or [""]), Appliance.zone.in_(s.get("zones") or []),
                Appliance.id.in_(s.get("devices") or [-1])))
            if mine is None or mine.first() is not None:
                own = override_of(f, current_user.id, now)
                ids = None if mine is None else {a.id for a in visible_appliances()}
                return {"until": until(f), "reason": f.reason, "scope": scope_text(s, ids),
                        "override": until(own) if own else ""}
    except Exception:  # noqa: BLE001 -- a banner must not take a page down
        logger.exception("days without changes: the banner")
        db.session.rollback()
    return None


def by_day(day_from, day_to) -> dict:
    """``{local date: reason}`` of the frozen days, for the calendar."""
    from . import settings_store
    F, out = _model(), {}
    for f in F.query.filter(F.cancelled_at.is_(None),
                            F.starts_at < datetime.combine(day_to, datetime.min.time()) + timedelta(days=2),
                            F.ends_at > datetime.combine(day_from, datetime.min.time()) - timedelta(days=1)):
        first = datetime.fromisoformat(settings_store.to_local(f.starts_at, "%Y-%m-%d")).date()
        last = datetime.fromisoformat(settings_store.to_local(f.ends_at - timedelta(seconds=1), "%Y-%m-%d")).date()
        day = max(first, day_from)
        while day <= min(last, day_to):
            out[day] = "%s; %s" % (out[day], f.reason) if day in out else f.reason
            day += timedelta(days=1)
    return out


def within(start, end, appliances) -> list:
    """The freezes that a window (naive UTC) meets on any of these devices."""
    if start is None:
        return []
    F = _model()
    rows = F.query.filter(F.cancelled_at.is_(None), F.starts_at < (end or start + timedelta(minutes=1)),
                          F.ends_at > start).order_by(F.starts_at).all()
    return [f for f in rows if any(covers(f, a) for a in appliances)]


# -- set, cancel, override --------------------------------------------------- #
def scope_text(scope: dict, visible=None) -> str:
    """In words. ``visible`` = ids the reader may see; other devices stay unnamed."""
    from flask_babel import gettext as _
    from ..models import Appliance
    if (scope or {}).get("all"):
        return _("All devices")
    parts = []
    if scope.get("kinds"):
        from ..branding import PRODUCTS
        parts.append(", ".join((PRODUCTS.get(k) or {}).get("name") or k for k in scope["kinds"]))
    if scope.get("zones"):
        parts.append(_("Zone: %(names)s", names=", ".join(scope["zones"])))
    if scope.get("devices"):
        rows = Appliance.query.filter(Appliance.id.in_(scope["devices"])).all()
        names = sorted(a.name for a in rows if visible is None or a.id in visible)
        if len(names) < len(rows):
            names.append(_("%(n)s other devices", n=len(rows) - len(names)))
        parts.append(", ".join(names) or _("devices that no longer exist"))
    return " · ".join(parts)


def create(*, starts_at, ends_at, reason: str, scope: dict, by: str):
    """Store one period (naive UTC). Raises ValueError with a plain reason."""
    from flask_babel import gettext as _
    reason = " ".join((reason or "").split())[:300]
    if not reason:
        raise ValueError(_("Write the reason: whoever is stopped by it will read it."))
    if starts_at is None or ends_at is None:
        raise ValueError(_("Give the start and the end."))
    if ends_at <= starts_at:
        raise ValueError(_("The end must be after the start."))
    if ends_at <= datetime.utcnow():
        raise ValueError(_("The end is already over."))
    if ends_at - starts_at > timedelta(days=366):
        raise ValueError(_("A period without changes cannot be longer than one year."))
    scope = ({"all": True} if scope.get("all") else
             {k: v for k, v in scope.items() if k in ("kinds", "zones", "devices") and v})
    if not scope:
        raise ValueError(_("Choose all devices, or at least one product, zone or device."))
    row = _model()(starts_at=starts_at, ends_at=ends_at, reason=reason, scope=scope, created_by=by)
    db.session.add(row)
    db.session.commit()
    _log("change_freeze.create", row, "%s - %s · %s · %s" % (
        starts_at.isoformat(timespec="minutes"), ends_at.isoformat(timespec="minutes"),
        scope_text(scope), reason))
    return row


def cancel(row, by: str) -> None:
    if row.cancelled_at is None:
        row.cancelled_at, row.cancelled_by = datetime.utcnow(), by
        db.session.commit()
        _log("change_freeze.cancel", row, row.reason)


def _log(action, row, detail):
    from .audit import log_action
    log_action(action, target="freeze #%s" % row.id, detail=detail)


def override(freeze, user, reason: str, minutes: int):
    """``user`` may write during ``freeze`` for ``minutes``. Every administrator
    is told. Raises ValueError with a plain reason."""
    from flask_babel import gettext as _
    from flask import url_for
    from ..models_prevent import FreezeOverride
    from . import notifications
    from .access import admin_capable_users
    reason = " ".join((reason or "").split())[:300]
    if len(reason) < 10:
        raise ValueError(_("Write why this cannot wait (at least 10 characters)."))
    if minutes not in OVERRIDE_MINUTES:
        raise ValueError(_("Choose one of the listed durations."))
    now = datetime.utcnow()
    if freeze.cancelled_at is not None or not (freeze.starts_at <= now < freeze.ends_at):
        raise ValueError(_("This period without changes is not running now."))
    row = FreezeOverride(freeze_id=freeze.id, user_id=user.id, username=user.username,
                         reason=reason, ends_at=min(now + timedelta(minutes=minutes), freeze.ends_at))
    db.session.add(row)
    db.session.commit()
    _log("change_freeze.override", freeze, "%s until %s: %s" % (
        user.username, row.ends_at.isoformat(timespec="minutes"), reason))
    try:
        link = url_for("prevention.freeze")
    except RuntimeError:
        link = None
    notifications.push_many(
        [u.id for u in admin_capable_users()], "Emergency change during days without changes — %s" % user.username,
        kind="warning", link=link,
        body="%s may change devices until %s although no changes are allowed (%s). Reason given: %s"
             % (user.username, until(row), freeze.reason, reason))
    return row
