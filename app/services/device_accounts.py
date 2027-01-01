"""Device accounts: the logins SATOM keeps on the devices and what protects them.

Four things share this module because they share one rule -- a password that
is on its way is written down BEFORE the device hears it:

* SATOM's own account (:data:`SATOM_USER`), its rotation and the way back;
* the emergency account (:data:`EMERGENCY_USER`), handed out with a reason;
* temporary users for a person, deleted when their time is over;
* the watch over every administrator of every device.

One password change, step by step (:func:`change_password`):

1. the new password is stored as ``pending`` and read back from the store; a
   store that cannot be written stops everything here, nothing was sent;
2. the device gets it;
3. SATOM signs in with it. Only then it becomes ``current``.

Whatever stops in between leaves ``pending`` behind, and the next run asks the
device which of the two it has (:func:`_settle`). "No answer" never counts as
"wrong password", and no password is in a job, a log, an audit entry, an error
or a page other than the answer of the one POST that hands it over.
"""
from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timedelta

from ..models import Appliance, AppSetting, AuditLog, User, chassis_device_row, chassis_siblings, db
from ..models_device_accounts import (DeviceAccount as Account, DeviceAccountEvent as Event,
                                      DeviceAccountUnit as Unit, DeviceAdmin as Admin)
from . import device_admins as devices
from .device_admins import FULL, NoAnswer, READ, Refused

_log = logging.getLogger(__name__)

ACTION = "device_accounts"
JOB_TYPE, WATCH_JOB = "device_accounts", "device_accounts_watch"
SATOM_USER, EMERGENCY_USER, TEMPORARY_PREFIX = "satom-svc", "emergency", "tmp-"
SECRET_PREFIX = "device_account.secret."
K_DAYS, K_HOSTS, K_SEALED = ("device_accounts.rotation_days", "device_accounts.hosts",
                             "device_accounts.sealed")
DEFAULT_DAYS, MAX_DAYS, MAX_HOSTS = 30, 365, 3
EMERGENCY_MINUTES = (30, 60, 120, 240, 480)
TEMPORARY_HOURS = (1, 2, 4, 8, 12, 24)
KEEP_OLD = 5
LOCK, RETRY, WATCH_EVERY = timedelta(minutes=15), timedelta(hours=1), timedelta(hours=1)
PAGE = "/device-accounts/"


class Problem(RuntimeError):
    """It was not done; the text is for the person and holds no secret."""


class Busy(Problem):
    """Another job is working on this device."""


# --------------------------------------------------------------------------- #
#  settings                                                                    #
# --------------------------------------------------------------------------- #
def rotation_days() -> int:
    try:
        return int(AppSetting.get(K_DAYS) or DEFAULT_DAYS)
    except ValueError:
        return DEFAULT_DAYS


def hosts() -> list:
    """Networks the accounts SATOM creates may sign in from; [] = any."""
    return (AppSetting.get(K_HOSTS) or "").split()


def save_settings(days, networks: str) -> None:
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise Problem("The number of days must be a number.") from None
    if not 0 <= days <= MAX_DAYS:
        raise Problem("Choose between 0 (never) and %d days." % MAX_DAYS)
    nets = []
    for text in re.split(r"[\s,;]+", (networks or "").strip()):
        if not text:
            continue
        try:
            net = ipaddress.IPv4Network(text, strict=False)
        except ValueError:
            raise Problem("%s is not an IPv4 network, for example 192.0.2.0/24." % text[:60]) from None
        if net.prefixlen:                       # 0.0.0.0/0 is the same as an empty box
            nets.append(str(net))
    if len(nets) > MAX_HOSTS:
        raise Problem("Enter at most %d networks." % MAX_HOSTS)
    AppSetting.set(K_DAYS, str(days))
    AppSetting.set(K_HOSTS, " ".join(nets))


# --------------------------------------------------------------------------- #
#  one device, whatever number of rows it has                                  #
# --------------------------------------------------------------------------- #
def unit_of(appliance):
    """The row that stands for the whole device: the cluster of a member, the
    owning row of a device registered once per ADOM."""
    if appliance.is_cluster_member and appliance.parent is not None:
        return appliance.parent
    return chassis_device_row(appliance) or appliance


def rows_of(unit) -> list:
    """Every row that signs in to this device."""
    return [unit] + unit.cluster_members() if unit.is_cluster else (chassis_siblings(unit) or [unit])


def address(unit) -> str:
    return unit.host or ", ".join(m.host or "" for m in unit.cluster_members())


def units(rows=None) -> list:
    """The devices behind ``rows`` (default: all), once each."""
    out = {}
    for row in Appliance.query.order_by(Appliance.name).all() if rows is None else rows:
        unit = unit_of(row)
        host = (unit.host or "").lower()
        if unit.kind in devices.KINDS and not host.endswith(".invalid"):
            out.setdefault(unit.id, unit)
    return sorted(out.values(), key=lambda u: u.name.lower())


def _driver(unit, username: str = "", password: str = ""):
    """The driver on the row a write goes to: in an HA pair the primary only.

    ``username``/``password``: the login the pair may have already while the rows
    still hold the former one. Without it nobody could ask who is primary, and a
    password change that stopped half way would never be finished."""
    from . import ha
    if not unit.is_cluster:
        return devices.driver(unit)
    try:
        return devices.driver(ha.resolve_write_target(unit))
    except ha.HAError as exc:
        for member in unit.cluster_members() if password else ():
            row = devices.login_as(member, username, password)
            row._own_client = lambda timeout=30.0, r=row: Appliance._own_client(r, timeout=timeout)
            if ha.member_role(row) == "primary":
                return devices.driver(row)
        raise NoAnswer(str(exc)) from None


def _rehome(rows, leaving=None) -> None:
    """The accounts follow the device when another row begins to stand for it (a
    cluster was made, another ADOM was registered, the row they hang on is
    ``leaving``): or nobody finds them again, and the delete takes them along."""
    for row in rows:
        unit = unit_of(row)
        if leaving is not None and unit.id == leaving.id:
            unit = next(iter(chassis_siblings(leaving, include_self=False)), None)
        if unit is None or unit.id == row.id or unit.is_cluster and leaving is not None:
            continue
        note = db.session.get(Unit, row.id)
        if leaving is None and note is not None and note.busy_until and note.busy_until > datetime.utcnow():
            continue                                    # a job holds it: the next run
        there = {a.username for a in Account.query.filter(Account.appliance_id == unit.id,
                                                          Account.state != Account.REMOVED)}
        for account in Account.query.filter_by(appliance_id=row.id):
            if account.username not in there or account.state == Account.REMOVED:
                account.appliance_id = unit.id
                Event.query.filter_by(account_id=account.id).update(
                    {"appliance_id": unit.id}, synchronize_session=False)
        if db.session.get(Unit, unit.id) is None:       # with what a person accepted
            for model in (Unit, Admin):
                model.query.filter_by(appliance_id=row.id).update({"appliance_id": unit.id},
                                                                  synchronize_session=False)
    db.session.commit()


def _in_maintenance(unit) -> bool:
    return any(r.maintenance for r in rows_of(unit))


@contextlib.contextmanager
def _lock(unit_id: int):
    """One worker per device, across processes. A worker that dies gives the
    device back after :data:`LOCK`. Yields a function that extends it."""
    now, token = datetime.utcnow(), secrets.token_hex(8)
    if db.session.get(Unit, unit_id) is None:
        db.session.add(Unit(appliance_id=unit_id))
        try:
            db.session.commit()
        except Exception:  # noqa: BLE001 -- somebody else made it in this moment
            db.session.rollback()
    mine = Unit.query.filter_by(appliance_id=unit_id)
    got = mine.filter(db.or_(Unit.busy_until.is_(None), Unit.busy_until < now)).update(
        {"busy_until": now + LOCK, "busy_token": token}, synchronize_session=False)
    db.session.commit()
    if not got:
        raise Busy("SATOM is already working on the accounts of this device. Try again in a minute.")

    def extend():
        still = mine.filter_by(busy_token=token).update({"busy_until": datetime.utcnow() + LOCK},
                                                        synchronize_session=False)
        db.session.commit()
        if not still:
            raise Busy("This took so long that another job works on the accounts of this device now.")
    try:
        yield extend
    finally:
        db.session.rollback()
        mine.filter_by(busy_token=token).update({"busy_until": None, "busy_token": None},
                                                synchronize_session=False)
        db.session.commit()


# --------------------------------------------------------------------------- #
#  the secret of an account                                                    #
# --------------------------------------------------------------------------- #
def _path(account_id) -> str:
    return "device-accounts/%s" % account_id


def _read(account) -> dict:
    """``{current, pending: {value, at}, old: [{value, until}], former}``."""
    from . import prefixed_secret
    value, problem = prefixed_secret.state(SECRET_PREFIX + str(account.id), _path(account.id))
    if problem:
        raise Problem("The secret store cannot be read: %s. No password was changed." % problem)
    return json.loads(value) if value else {}


def _write(account, data: dict) -> None:
    """Store and read back; anything but the same text means "not stored"."""
    from . import prefixed_secret
    text = json.dumps(data, sort_keys=True)
    try:
        prefixed_secret.store(SECRET_PREFIX + str(account.id), _path(account.id), text)
        back, problem = prefixed_secret.state(SECRET_PREFIX + str(account.id), _path(account.id))
    except Exception as exc:  # noqa: BLE001 -- a database or a vault that says no
        db.session.rollback()
        raise Problem("The secret store cannot be written (%s). No password was changed."
                      % type(exc).__name__) from None
    if problem or back != text:
        raise Problem("The secret store did not keep the new password. No password was changed.")


def _wipe(account_id) -> None:
    from . import prefixed_secret
    try:
        prefixed_secret.store(SECRET_PREFIX + str(account_id), _path(account_id), "")
    except Exception:  # noqa: BLE001 -- the account is gone already; _forget_orphans comes back for it
        db.session.rollback()
        _log.exception("device accounts: the secret of account %s was not wiped", account_id)


# --------------------------------------------------------------------------- #
#  telling people                                                              #
# --------------------------------------------------------------------------- #
def tell_admins(title: str, body: str, tab: str, *, mail: bool = False) -> None:
    """The bell of every administrator, and e-mail when ``mail``. The message
    leaves in a job of its own: a slow mail server never holds a password, and
    a notice that fails never takes one away from who needs it."""
    try:
        _tell_admins(title, body, tab, mail)
    except Exception:  # noqa: BLE001
        db.session.rollback()
        _log.exception("device accounts: the administrators could not be told")


def _tell_admins(title, body, tab, mail) -> None:
    from flask import current_app
    from . import alerts, email_service, jobs, notifications
    ids = alerts._admin_ids()
    notifications.push_many(ids, title, kind="warning", body=body, link=PAGE + "?tab=" + tab)
    if not mail:
        return
    to = {(u.recovery_email or "").strip() for u in User.query.filter(User.id.in_(ids), User.is_active)}
    to = sorted({a for a in to if a} | set(alerts.recipients()))
    if not to:
        return
    job = jobs.create_job("device_accounts_mail", title, cancelable=False, background=True)

    def work(app, job_id):
        with app.app_context():
            sent = email_service.send_email(to, "SATOM: " + title, body)
            if sent["ok"]:
                jobs.finish_success(job_id, message="Sent to %d address(es)" % len(to))
            else:
                jobs.finish_error(job_id, sent["detail"])
    jobs.run_async(current_app._get_current_object(), job["id"], work)


def _audit(action: str, unit, **extra) -> None:
    from .audit import log_action
    log_action("device_account." + action, target=unit.name if unit is not None else "", extra=extra)


@contextlib.contextmanager
def _recorded(account):
    """Keep a failure on the account, tell the administrators the first time,
    and leave the device alone for an hour."""
    account_id = account.id
    try:
        yield
    except Busy:
        raise
    except (Problem, Refused, NoAnswer) as exc:
        db.session.rollback()
        row = db.session.get(Account, account_id)
        first = not row.last_error
        row.last_error, row.next_try_at = str(exc)[:500], datetime.utcnow() + RETRY
        db.session.commit()
        if first:
            tell_admins("Device account %s on %s needs attention" % (row.username, row.appliance.name),
                        "%s SATOM tries again in an hour." % row.last_error,
                        "satom" if row.kind == Account.KIND_SATOM else row.kind)
        raise


def _clear(account) -> None:
    account.last_error = account.next_try_at = None


def _get(account_id) -> Account:
    account = db.session.get(Account, account_id, populate_existing=True)
    if account is None or account.state == Account.REMOVED:
        raise Problem("This account no longer exists.")
    return account


def _free(unit) -> None:
    if _in_maintenance(unit):
        raise Problem("%s is in maintenance: SATOM does not change its accounts now." % unit.name)


# --------------------------------------------------------------------------- #
#  SATOM's login on the device rows                                            #
# --------------------------------------------------------------------------- #
def _signs_in_with(row) -> str:
    """A FortiGate keeps its REST token (only the device can make one): there
    SATOM's own account is the SSH login."""
    return row.ssh_login if row.kind == "fortigate" else row.username


def _login_of(row) -> dict:
    out = {"username": row.username, "ssh_username": row.ssh_username,
           "ssh_password": row.ssh_secret if row.has_ssh_password else None}
    if row.kind != "fortigate":
        out["password"] = row.password
    return out


def _put_login(row, login: dict) -> None:
    row.username, row.ssh_username = login["username"], login["ssh_username"]
    if "password" in login:
        row.password = login["password"]
    row.set_ssh_password(login["ssh_password"])
    db.session.commit()
    if _login_of(row) != login:
        raise Problem("The login of %s was not kept by the secret store." % row.name)


def _satom_login(row, username, password) -> dict:
    if row.kind == "fortigate":
        return {"username": row.username, "ssh_username": username, "ssh_password": password}
    return {"username": username, "password": password, "ssh_username": None, "ssh_password": None}


# --------------------------------------------------------------------------- #
#  changing a password                                                         #
# --------------------------------------------------------------------------- #
def _settle(account, data: dict, order=("pending", "current"), drv=None) -> str:
    """Which password the device has: "pending", "current" or "" (neither).
    Raises :class:`NoAnswer` while nobody knows. ``drv``: who got the change."""
    if drv is None:
        ours = account.kind == Account.KIND_SATOM
        drv = _driver(account.appliance, account.username if ours else "",
                      (data["pending"] or {}).get("value", "") if ours else "")
    values = [(w, (data["pending"] or {}).get("value") if w == "pending" else data.get("current"))
              for w in order]
    for again in (False, True):
        if again:
            # Something that still used the old password may have locked the
            # account (3 failures on every product): wait it out, ask once more.
            time.sleep(_lockout(drv) + 5)
        for which, value in values:
            if value and drv.sign_in(account.username, value):
                return which
    return ""


def _lockout(drv) -> int:
    try:
        return min(300, int(drv.facts()["lockout"]))
    except (Refused, NoAnswer):
        return 120


def _promote(account, data: dict, which: str) -> None:
    """The device has ``which``: make SATOM say the same, the account last."""
    if which == "pending":
        new = data["pending"]["value"]
        if account.kind == Account.KIND_SATOM:
            for row in rows_of(account.appliance):
                if _signs_in_with(row) == account.username:
                    _put_login(row, _satom_login(row, account.username, new))
        if data.get("current"):
            data["old"] = ([{"value": data["current"], "until": _stamp()}] + data.get("old", []))[:KEEP_OLD]
        data["current"] = new
        account.changed_at = datetime.utcnow()
    data["pending"] = None
    _write(account, data)
    account.pending, account.state = False, Account.ACTIVE
    _clear(account)
    db.session.commit()


def _stamp() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M")


def _finish_pending(account, data: dict) -> None:
    """A change that stopped in the middle: find out how it ended."""
    which = _settle(account, data)
    if not which:
        account.state = Account.UNKNOWN
        db.session.commit()
        if account.kind == Account.KIND_SATOM:
            raise Problem("%s refuses both the old and the new password of %s. Use Find the working "
                          "password." % (account.appliance.name, account.username))
        return                               # SATOM's own login can still set a new one
    _promote(account, data, which)


def change_password(account_id: int) -> None:
    """Give one account a new random password. Returns when the device accepted
    a sign-in with it and it is stored; raises with everything as it was, or
    with the change left for the next run."""
    account = _get(account_id)
    unit = account.appliance
    with _lock(unit.id) as extend, _recorded(account):
        _get(account_id)                     # removed while this waited?
        _free(unit)
        started, out_until = datetime.utcnow(), account.expires_at
        data = _read(account)
        if data.get("pending"):
            _finish_pending(account, data)
            extend()
        _change(account, data)
        if account.kind == Account.KIND_EMERGENCY:
            # somebody may have taken it again while this ran: that one stays out
            Event.query.filter(Event.account_id == account.id, Event.returned_at.is_(None),
                               Event.at <= started).update({"returned_at": datetime.utcnow()},
                                                           synchronize_session=False)
            db.session.refresh(account)
            if account.expires_at == out_until:
                account.expires_at = None
            db.session.commit()
        _audit("password_changed", unit, account=account.username)


def _change(account, data: dict) -> None:
    if account.state == Account.UNKNOWN and account.kind == Account.KIND_SATOM:
        raise Problem("SATOM does not know the password of %s on %s. Use Find the working password."
                      % (account.username, account.appliance.name))
    if data.get("pending"):                  # neither was accepted: still worth remembering
        data["old"] = ([{"value": data["pending"]["value"], "until": _stamp()}] + data.get("old", []))[:KEEP_OLD]
    data["pending"] = {"value": devices.new_password(), "at": _stamp()}
    account.pending = True
    db.session.commit()
    _write(account, data)
    order, refusal, drv = ("pending", "current"), "", None
    try:
        drv = _driver(account.appliance)
        drv.set_password(account.username, data["pending"]["value"], data.get("current") or "")
    except Refused as exc:
        order, refusal = ("current", "pending"), str(exc)
    except NoAnswer:
        pass                                 # it may have heard it: ask
    which = _settle(account, data, order, drv)
    if not which:
        account.state = Account.UNKNOWN
        db.session.commit()
        raise Problem("%s refuses both the old and the new password of %s.%s" % (
            account.appliance.name, account.username, " " + refusal if refusal else ""))
    _promote(account, data, which)
    if which == "current":
        raise Problem("%s kept the old password.%s" % (account.appliance.name,
                                                       " " + refusal if refusal else ""))


def settle(account_id: int) -> None:
    """Finish a change that stopped in the middle, without starting another."""
    account = _get(account_id)
    with _lock(account.appliance_id), _recorded(account):
        _free(account.appliance)
        data = _read(account)
        if data.get("pending"):
            _finish_pending(account, data)
            if account.state == Account.UNKNOWN:
                _change(account, data)
        elif account.pending:                # it stopped before the store was written
            account.pending = False
            _clear(account)
            db.session.commit()


def find_password(account_id: int, progress=lambda text: None) -> None:
    """Try the passwords SATOM remembers, one per lock-out period (restoring a
    backup brings an old one back), then change it."""
    from . import ha
    account = _get(account_id)
    unit = account.appliance
    with _lock(unit.id) as extend, _recorded(account):
        _free(unit)
        data = _read(account)
        # any node of a pair can say it, and SATOM's own login may be the lost one
        drv = devices.driver(ha.connection_row(unit))
        known = [data.get("current"), (data.get("pending") or {}).get("value")]
        known = list(dict.fromkeys(v for v in known + [o["value"] for o in data.get("old", [])] if v))
        wait = _lockout(drv) + 5
        for i, value in enumerate(known):
            if i:
                progress("%d of %d did not work. Waiting %d seconds so the device does not lock the "
                         "account" % (i, len(known), wait))
                time.sleep(wait)
                extend()
            if drv.sign_in(account.username, value):
                break
        else:
            account.state = Account.UNKNOWN
            db.session.commit()
            raise Problem("None of the %d passwords SATOM remembers works for %s on %s." % (
                len(known), account.username, unit.name))
        progress("Found it. Giving the account a new password")
        data["old"] = [{"value": v, "until": _stamp()} for v in known if v != value][:KEEP_OLD]
        data["pending"], data["current"] = {"value": value, "at": _stamp()}, None
        _write(account, data)
        _promote(account, data, "pending")
        _change(account, data)
        _audit("password_found", unit, account=account.username)


# --------------------------------------------------------------------------- #
#  making and removing an account                                              #
# --------------------------------------------------------------------------- #
def _live(unit_id, **match):
    return Account.query.filter(Account.appliance_id == unit_id, Account.state != Account.REMOVED
                                ).filter_by(**match).first()


def _new(unit, kind, username, *, rights=FULL, user=None, **fields) -> Account:
    if not devices.can_create(unit.kind):
        raise Problem("%s cannot create administrators for SATOM: a FortiAuthenticator does not "
                      "let an API or a CLI do it." % unit.name)
    if _live(unit.id, username=username):
        raise Problem("SATOM already has the account %s on %s." % (username, unit.name))
    account = Account(appliance_id=unit.id, kind=kind, username=username, rights=rights,
                      created_by=getattr(user, "username", "") or "",
                      created_by_id=getattr(user, "id", None), **fields)
    db.session.add(account)
    db.session.commit()
    return account


def _make(account, extra: dict | None = None) -> dict:
    """Create ``account`` on its device and sign in with it. The password is
    in the store first; what cannot be finished is taken away again."""
    unit, data = account.appliance, dict(extra or {}, current=devices.new_password(), pending=None, old=[])
    try:
        _write(account, data)
        drv = _driver(unit)
        drv.create(account.username, data["current"], account.rights, hosts())
        if not drv.sign_in(account.username, data["current"]):
            raise Problem("%s made the account %s but refuses to sign it in. Check the networks "
                          "accounts may sign in from." % (unit.name, account.username))
    except devices.AlreadyThere as exc:
        account.last_error = str(exc)[:500]
        _gone(account)
        raise
    except (Problem, Refused, NoAnswer) as exc:
        _give_up(account, str(exc))
        raise
    return data


def _give_up(account, why: str) -> None:
    """Take an unfinished account away; when the device does not answer the
    next run does it (:func:`run_due`)."""
    db.session.rollback()
    account.last_error = why[:500]
    db.session.commit()
    try:
        if account.kind == Account.KIND_SATOM:
            _back_to_former(account)
        _discard(account)
    except (Problem, Refused, NoAnswer):
        _log.warning("an unfinished device account stays for the next run", exc_info=True)


def _back_to_former(account) -> None:
    """Every row that signs in with this account, or was left half way there,
    gets its former login. A login a person typed meanwhile stays."""
    data = _read(account)
    for row in rows_of(account.appliance):
        login = (data.get("former") or {}).get(str(row.id))
        if login and (_signs_in_with(row) == account.username
                      or data.get("current") in _login_of(row).values()):
            _put_login(row, login)


def _discard(account) -> None:
    """Delete an account that never got ready -- only when it is SATOM's: the
    password in the store must open it. One with that name that somebody else
    made is left alone."""
    unit, drv, data = account.appliance, _driver(account.appliance), _read(account)
    if account.username in drv.names():
        if not data.get("current") or not drv.sign_in(account.username, data["current"]):
            account.last_error = ("%s has an administrator called %s that SATOM did not make. It was "
                                  "left alone." % (unit.name, account.username))
        else:
            drv.delete(account.username)
    _gone(account)


def _gone(account) -> None:
    account.state, account.removed_at, account.pending = Account.REMOVED, datetime.utcnow(), False
    account.next_try_at = None
    # what the watch remembers of it is history too
    Admin.query.filter_by(appliance_id=account.appliance_id, name=account.username).delete()
    Event.query.filter_by(account_id=account.id, returned_at=None).update({"returned_at": datetime.utcnow()})
    db.session.commit()
    _wipe(account.id)


def _ready(account) -> None:
    account.state, account.changed_at = Account.ACTIVE, datetime.utcnow()
    _clear(account)
    db.session.commit()


def adopt(unit, user=None) -> Account:
    """Make SATOM's own account on ``unit``, prove it, and only then sign in
    with it from now on. The former login stays in the account's secret."""
    with _lock(unit.id):
        _free(unit)
        drv = _driver(unit)
        used_ssh = _ssh_works(unit, drv)
        if unit.kind == "fortigate" and not used_ssh:
            raise Problem("SATOM has no working SSH login on %s. Enter one in Appliances > Edit first."
                          % unit.name)
        rows = [r for r in rows_of(unit) if _signs_in_with(r)]
        former = {str(r.id): _login_of(r) for r in rows}
        account = _new(unit, Account.KIND_SATOM, SATOM_USER, user=user)
        data = _make(account, {"former": former})
        try:
            password = data["current"]
            if used_ssh and not drv.sign_in_ssh(account.username, password):
                raise Problem("%s does not let %s in over SSH." % (unit.name, account.username))
            # read something with REST through the login the rows will have
            devices.driver(devices.login_as(drv.row, account.username, password)).admins()
            for row in rows:
                _put_login(row, _satom_login(row, account.username, password))
        except Exception as exc:  # noqa: BLE001 -- whatever it was: back to the former login
            why = str(exc) if isinstance(exc, (Problem, Refused, NoAnswer)) else type(exc).__name__
            _give_up(account, why)
            raise Problem("SATOM keeps its former login on %s. %s" % (unit.name, why)) from None
        _ready(account)
        _audit("satom_adopted", unit, account=account.username,
               former=sorted({v["ssh_username"] or v["username"] for v in former.values()}))
        return account


def _ssh_works(unit, drv) -> bool:
    """Does SATOM reach this device over SSH today? What does not work with the
    present login is not asked of the new one."""
    try:
        return devices.ssh_works(drv.row)
    except NoAnswer:
        if unit.kind == "fortigate":
            raise
        return False


def undo_adopt(account_id: int) -> None:
    """Back to the login SATOM had before, after trying it, and remove the
    account SATOM made."""
    account = _get(account_id)
    unit = account.appliance
    with _lock(unit.id), _recorded(account):
        _free(unit)
        former = _read(account).get("former") or {}
        drv = _driver(unit)
        login = former.get(str(drv.row.id))
        if not login:
            raise Problem("SATOM does not know the former login of %s." % unit.name)
        name = login["ssh_username"] if unit.kind == "fortigate" else login["username"]
        password = login["ssh_password"] if unit.kind == "fortigate" else login["password"]
        if not drv.sign_in(name or "", password or ""):
            raise Problem("%s no longer accepts the former login %s. Nothing was changed." % (
                unit.name, name))
        _back_to_former(account)
        account.state = Account.CREATING       # from here on it only waits to be deleted
        db.session.commit()
        _discard(account)
        _audit("satom_undone", unit, account=account.username, former=name)


def make_emergency(unit, user=None) -> Account:
    with _lock(unit.id):
        _free(unit)
        account = _new(unit, Account.KIND_EMERGENCY, EMERGENCY_USER, user=user)
        _make(account)
        _ready(account)
        _audit("emergency_created", unit, account=account.username)
        return account


def make_temporary(account_id: int) -> None:
    account = _get(account_id)
    with _lock(account.appliance_id):
        _free(account.appliance)
        _make(account)
        _ready(account)


def remove(account_id: int, *, retiring: bool = False) -> None:
    """Delete an account from its device and check that it is gone.
    ``retiring``: the device is in maintenance because it leaves SATOM."""
    account = _get(account_id)
    if account.kind == Account.KIND_SATOM:
        raise Problem("SATOM signs in with this account. Use Back to the former login.")
    unit = account.appliance
    with _lock(unit.id), _recorded(account):
        _get(account_id)                     # removed while this waited?
        if not retiring:
            _free(unit)
        _driver(unit).delete(account.username)
        _clear(account)
        _gone(account)
        _audit("removed", unit, account=account.username, person=account.person)


# --------------------------------------------------------------------------- #
#  handing a password to a person                                              #
# --------------------------------------------------------------------------- #
def _reason(text) -> str:
    text = " ".join((text or "").split())
    if len(text) < 5:
        raise Problem("Write the reason: it is what the other administrators read.")
    return text[:500]


def _handed(account, what, user, reason) -> None:
    db.session.add(Event(account_id=account.id, appliance_id=account.appliance_id, what=what,
                         account=account.username, user_id=user.id, username=user.username,
                         reason=reason))


def take_emergency(account_id: int, user, reason: str, minutes) -> list:
    """The password(s) to try, in this order. One normally; two while a change
    is not settled -- in an emergency "ask later" is not an answer.

    Who took it, why and until when is stored before anything is returned."""
    account, reason = _get(account_id), _reason(reason)
    if account.kind != Account.KIND_EMERGENCY or account.state == Account.CREATING:
        raise Problem("This account is not ready yet.")
    if str(minutes) not in map(str, EMERGENCY_MINUTES):
        raise Problem("Choose one of the offered times.")
    data = _read(account)
    values = [v for v in ((data.get("pending") or {}).get("value"), data.get("current")) if v]
    if not values:
        raise Problem("SATOM has no password for this account.")
    until = datetime.utcnow() + timedelta(minutes=int(minutes))
    account.expires_at = max(until, account.expires_at or until)
    _handed(account, "emergency", user, reason)
    db.session.commit()
    unit = account.appliance
    _audit("emergency_taken", unit, account=account.username, reason=reason, minutes=int(minutes))
    tell_admins("Emergency password of %s taken by %s" % (unit.name, user.username),
                "%s took the password of the account %s on %s (%s). Reason: %s. SATOM changes the "
                "password when it is given back, or at %s UTC." % (
                    user.username, account.username, unit.name, address(unit), reason,
                    account.expires_at.strftime("%Y-%m-%d %H:%M")), "emergency", mail=True)
    return values


def person_username(person: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "-", (person or "").strip().lower().split("@")[0]).strip("-")
    if not name:
        raise Problem("Say who the user is for.")
    return (TEMPORARY_PREFIX + name)[:30].rstrip("-")


def ask_temporary(units_, person: str, rights: str, hours, reason: str, user) -> list:
    """Write down the temporary users that a job then creates."""
    if rights not in (FULL, READ):
        raise Problem("Choose read-only or full rights.")
    if str(hours) not in map(str, TEMPORARY_HOURS):
        raise Problem("Choose one of the offered times.")
    if not units_:
        raise Problem("Choose at least one device.")
    reason, username = _reason(reason), person_username(person)
    for unit in units_:                         # all or none: no half list to clean up
        _free(unit)
        if _live(unit.id, username=username):
            raise Problem("SATOM already has the account %s on %s." % (username, unit.name))
    until = datetime.utcnow() + timedelta(hours=int(hours))
    made = [_new(u, Account.KIND_TEMPORARY, username, rights=rights, user=user, reason=reason,
                 person=person.strip()[:128], expires_at=until) for u in units_]
    for account in made:
        _audit("temporary_asked", account.appliance, account=username, person=account.person,
               rights=rights, hours=int(hours), reason=reason)
    return made


def show_temporary(account_id: int, user) -> str:
    """The password, once, to who asked for the account. The store forgets it."""
    account = _get(account_id)
    if account.kind != Account.KIND_TEMPORARY or account.created_by_id != user.id:
        raise Problem("Only the person who created this user can see its password.")
    if account.state != Account.ACTIVE:
        raise Problem("This user is not ready yet.")
    value = _read(account).get("current")
    first = Account.query.filter_by(id=account.id, shown_at=None).update(
        {"shown_at": datetime.utcnow()}, synchronize_session=False)
    if not first or not value:
        db.session.commit()
        raise Problem("This password was already shown once. Remove the user and create it again.")
    _handed(account, "temporary", user, account.reason)
    db.session.commit()
    _wipe(account.id)
    _audit("temporary_shown", account.appliance, account=account.username, person=account.person)
    return value


# --------------------------------------------------------------------------- #
#  the sealed copy                                                             #
# --------------------------------------------------------------------------- #
def sealed_copy(passphrase: str, user) -> bytes:
    """The emergency accounts of every device in one file only ``passphrase``
    opens (scrypt + AES-256-GCM; scripts/open_sealed_accounts.py opens it)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from . import recovery_seal as rs
    if len(passphrase or "") < rs.MIN_PASSPHRASE:
        raise Problem("The passphrase needs at least %d characters." % rs.MIN_PASSPHRASE)
    rows = Account.query.filter(Account.kind == Account.KIND_EMERGENCY, Account.state.in_(
        (Account.ACTIVE, Account.UNKNOWN))).all()
    if not rows:
        raise Problem("There is no emergency account yet: create them first.")
    content = []
    for a in sorted(rows, key=lambda r: r.appliance.name.lower()):
        data, unit = _read(a), a.appliance
        content.append({"device": unit.name, "product": unit.kind, "username": a.username,
                        "address": address(unit),
                        "password": data.get("current"),
                        "also_try": (data.get("pending") or {}).get("value") or "",
                        "changed": a.changed_at.strftime("%Y-%m-%d %H:%M") if a.changed_at else ""})
    now = datetime.utcnow()
    salt, nonce = os.urandom(rs._SALT_LEN), os.urandom(rs._NONCE_LEN)
    header = {"what": "satom-emergency-accounts", "v": 1,
              "kdf": {"name": "scrypt", "n": rs._SCRYPT_N, "r": rs._SCRYPT_R, "p": rs._SCRYPT_P,
                      "salt": base64.b64encode(salt).decode()},
              "nonce": base64.b64encode(nonce).decode(),
              "created": now.strftime("%Y-%m-%d %H:%M UTC"), "by": user.username, "devices": len(content)}
    key = rs._derive(passphrase, salt, rs._SCRYPT_N, rs._SCRYPT_R, rs._SCRYPT_P)
    sealed = AESGCM(key).encrypt(nonce, json.dumps(content).encode(),
                                 json.dumps(header, sort_keys=True).encode())
    db.session.add(Event(what="sealed", account=EMERGENCY_USER, user_id=user.id, username=user.username,
                         reason="%d device(s)" % len(content), at=now))
    db.session.commit()
    AppSetting.set(K_SEALED, json.dumps({"at": now.isoformat(), "by": user.username}))
    _audit("sealed_copy", None, devices=len(content))
    tell_admins("Sealed copy of the emergency passwords downloaded by %s" % user.username,
                "%s downloaded a file with the emergency passwords of %d device(s), closed with a "
                "passphrase." % (user.username, len(content)), "emergency", mail=True)
    return json.dumps(dict(header, ct=base64.b64encode(sealed).decode()), indent=1).encode()


def sealed_state() -> dict:
    """``{at, by, stale}``; stale = a password changed after the last copy."""
    try:
        last = json.loads(AppSetting.get(K_SEALED) or "{}")
    except ValueError:
        last = {}
    at = datetime.fromisoformat(last["at"]) if last.get("at") else None
    newest = db.session.query(db.func.max(Account.changed_at)).filter(
        Account.kind == Account.KIND_EMERGENCY, Account.state != Account.REMOVED).scalar()
    return {"at": at, "by": last.get("by", ""), "stale": bool(newest and (at is None or newest > at))}


# --------------------------------------------------------------------------- #
#  somebody left                                                               #
# --------------------------------------------------------------------------- #
#: Audit entries that say a person typed or carried a device login elsewhere.
_KNEW = {"appliance.create": "typed its login", "appliance.update": "edited it and may know its login",
         "api.appliance.create": "typed its login", "api.appliance.update": "edited it and may know its login",
         "backup.download": "downloaded a configuration backup (it holds password hashes)"}


def leaver(user) -> dict:
    """What ``user`` saw or received: ``{events, temporary, units, knew, tasks}``."""
    events = Event.query.filter_by(user_id=user.id).order_by(Event.at.desc()).all()
    mine = (user.username or "").lower()
    temporary = [a for a in Account.query.filter(Account.kind == Account.KIND_TEMPORARY,
                                                 Account.state != Account.REMOVED).all()
                 if a.created_by_id == user.id or a.person.lower() == mine
                 or a.person.lower().split("@")[0] == mine.split("@")[0]]
    ids = {e.appliance_id for e in events if e.appliance_id} | {a.appliance_id for a in temporary}
    if any(e.what == "sealed" for e in events):
        ids |= {a.appliance_id for a in Account.query.filter_by(kind=Account.KIND_EMERGENCY).all()}
    every = {u.id: u for u in units()}
    by_row = {r.id: u for u in every.values() for r in rows_of(u)}
    by_name = {r.name: u for u in every.values() for r in rows_of(u)}
    knew: dict = {}
    for entry in AuditLog.query.filter(AuditLog.user_id == user.id, AuditLog.action.in_(list(_KNEW))):
        number = re.search(r"'appliance_id': (\d+)", entry.extra or "")
        unit = by_name.get(entry.target or "") or by_row.get(int(number.group(1)) if number else 0)
        if unit is not None:
            knew.setdefault(unit.id, {})[_KNEW[entry.action]] = max(
                entry.timestamp, knew.get(unit.id, {}).get(_KNEW[entry.action], entry.timestamp))
    found = [every[i] for i in sorted(ids | set(knew), key=lambda i: every[i].name.lower() if i in every else "")
             if i in every]
    return {"events": events, "temporary": temporary, "units": found, "knew": knew,
            "accounts": Account.query.filter(
                Account.appliance_id.in_([u.id for u in found]), Account.state != Account.REMOVED,
                Account.kind != Account.KIND_TEMPORARY).all(),
            "tasks": _leaver_tasks(user, found, knew)}


def _leaver_tasks(user, found, knew) -> list:
    """What no button changes: a person has to do it."""
    tasks = []
    if user.is_active:
        tasks.append("Switch off the SATOM user %s (Administrator > Users)." % user.username)
    ours = {(a.appliance_id, a.username) for a in Account.query.filter(Account.state != Account.REMOVED)}
    for unit in found:
        logins = sorted({_signs_in_with(r) for r in rows_of(unit) if _signs_in_with(r)})
        typed = any(k.startswith("typed") for k in knew.get(unit.id, ()))
        for name in logins:
            if typed and (unit.id, name) not in ours:
                tasks.append("%s: change the password of %s on the device and then in SATOM (Appliances > "
                             "Edit). SATOM signs in with it and does not manage it." % (unit.name, name))
        builtin = Admin.query.filter_by(appliance_id=unit.id, name="admin").first()
        if builtin is not None and builtin.data.get("enabled") and "admin" not in logins:
            tasks.append("%s: change the password of the shared account admin on the device." % unit.name)
        if unit.kind == "fortigate" and typed:
            tasks.append("%s: make a new REST token on the device; only the FortiGate can." % unit.name)
        if _in_maintenance(unit):
            tasks.append("%s is in maintenance: nothing is changed there until it ends." % unit.name)
    short = (user.username or "").lower().split("@")[0]
    for row in Admin.query.filter(db.func.lower(Admin.name) == short):
        tasks.append("%s: remove or lock the administrator %s on the device." % (row.appliance.name, row.name))
    return tasks


def leaver_work(user) -> list:
    """``[(text, function)]`` of the one button: emergency, SATOM's, temporary.
    What failed before goes last, so pressing the button again gets past it."""
    found = leaver(user)
    todo = sorted(found["accounts"] + found["temporary"], key=lambda a: (bool(a.last_error), a.kind))
    return [("Removing %s from %s" % (a.username, a.appliance.name), lambda i=a.id: remove(i))
            if a.kind == Account.KIND_TEMPORARY else
            ("Changing %s on %s" % (a.username, a.appliance.name), lambda i=a.id: change_password(i))
            for a in todo]


# --------------------------------------------------------------------------- #
#  the administrators of each device                                           #
# --------------------------------------------------------------------------- #
def read_admins(unit) -> list:
    """Read the administrators of one device and compare them with what a
    person accepted. Returns the news (told once). A read that fails changes
    nothing but the note of the failure."""
    with _lock(unit.id):
        note = db.session.get(Unit, unit.id)
        note.tried_at = datetime.utcnow()
        db.session.commit()
        try:
            drv = _driver(unit)
            found = {a["name"]: a for a in drv.admins()}
            facts = drv.facts()
        except (Refused, NoAnswer) as exc:
            note.error = str(exc)[:500]
            db.session.commit()
            raise
        news = _compare(unit, note, found)
        note.read_at, note.error, note.facts_json = datetime.utcnow(), None, json.dumps(facts)
        db.session.commit()
    if news:
        tell_admins("Administrators changed on %s" % unit.name,
                    "SATOM did not make this change: %s. Accept it, or remove the account on the device."
                    % "; ".join(news), "unknown", mail=True)
    return news


def _compare(unit, note, found: dict) -> list:
    known = {a.name: a for a in Admin.query.filter_by(appliance_id=unit.id)}
    ours = {a.username for a in Account.query.filter(Account.appliance_id == unit.id,
                                                     Account.state != Account.REMOVED)}
    now, news = datetime.utcnow(), []
    for name, data in found.items():
        text, row = json.dumps(data, sort_keys=True), known.get(name)
        if row is None:
            row = Admin(appliance_id=unit.id, name=name, first_seen=now, state_at=now, data_json=text)
            db.session.add(row)
            if note.read_at is None or name in ours:       # the first reading is the baseline
                row.accepted_json, row.state = text, Admin.ACCEPTED
                row.decided_by = "SATOM" if name in ours else "first reading"
            else:
                row.state = Admin.NEW
                news.append("new administrator %s (%s)" % (name, data["profile"] or "no profile"))
            continue
        before = row.data_json
        row.data_json = text
        if text == row.accepted_json or name in ours:
            if row.state != Admin.ACCEPTED:
                row.state, row.state_at = Admin.ACCEPTED, now
            row.accepted_json = text
        elif row.accepted_json and (row.state == Admin.ACCEPTED or row.state == Admin.GONE
                                    or before != text):
            row.state, row.state_at = Admin.CHANGED, now
            news.append("%s now has %s" % (name, describe(data)))
        elif row.state == Admin.GONE:                       # a new one that went and came back
            row.state, row.state_at = Admin.NEW, now
            news.append("new administrator %s (%s)" % (name, data["profile"] or "no profile"))
    for name, row in known.items():
        if name in found or row.state == Admin.GONE:
            continue
        if row.accepted_json is None or name in ours:       # never accepted: nothing to miss
            db.session.delete(row)
        else:
            row.state, row.state_at = Admin.GONE, now
            news.append("administrator %s was removed" % name)
    return news


def describe(data: dict) -> str:
    where = "any address" if data.get("open") else ", ".join(data.get("hosts") or []) or "addresses not shown"
    return "%s, from %s" % (data.get("profile") or "no profile", where)


def decide(admin_id: int, accept: bool, by: str) -> Admin:
    """A person's answer to a finding. "Not ours" keeps it red on the page; the
    account itself is removed on the device, by a person."""
    row = db.session.get(Admin, admin_id)
    if row is None or row.state == Admin.ACCEPTED:
        raise Problem("This finding is already settled.")
    if row.state == Admin.GONE and not accept:
        raise Problem("Create the administrator again on the device, or accept that it is gone.")
    unit, name, was = row.appliance, row.name, row.state
    if accept and row.state == Admin.GONE:
        db.session.delete(row)
    else:
        if accept:
            row.accepted_json = row.data_json
        row.state = Admin.ACCEPTED if accept else Admin.REFUSED
        row.decided_by, row.state_at = by, datetime.utcnow()
    db.session.commit()
    _audit("admin_accepted" if accept else "admin_refused", unit, account=name, finding=was)
    return row


#: The findings of the review, in the order of the filter.
FLAGS = ("open", "no_second_factor", "default_account", "password_policy")


def review(unit_ids) -> list:
    """Every administrator of these devices with what is weak about it."""
    facts = {u.appliance_id: u.facts for u in Unit.query.filter(Unit.appliance_id.in_(unit_ids))}
    out, logins = [], {}
    for row in Admin.query.filter(Admin.appliance_id.in_(unit_ids), Admin.state != Admin.GONE):
        data, unit = row.data, row.appliance
        if unit.id not in logins:
            logins[unit.id] = {_signs_in_with(r) for r in rows_of(unit)}
        flags = [f for f, weak in (
            ("open", data.get("open")), ("no_second_factor", data.get("second_factor") is False),
            ("default_account", row.name == "admin" and data.get("enabled")),
            ("password_policy", facts.get(unit.id, {}).get("password_policy") is False)) if weak]
        out.append({"row": row, "device": unit.name, "product": unit.kind, "data": data, "flags": flags,
                    "used_by_satom": row.name in logins[unit.id]})
    return sorted(out, key=lambda r: (-len(r["flags"]), r["device"].lower(), r["row"].name.lower()))


# --------------------------------------------------------------------------- #
#  jobs and the automation                                                     #
# --------------------------------------------------------------------------- #
def start(app, title: str, work: list, *, by: str = "", type_: str = JOB_TYPE, stop_after: int = 0,
          meta: dict | None = None) -> str:
    """Do ``[(text, function)]`` one after the other in a job. ``stop_after``
    failures in a row of the list end it (0 = go on). Returns the job id."""
    from . import jobs
    job = jobs.create_job(type_, title, by=by, meta=meta, cancelable=True, background=not by)

    def run(flask_app, job_id):
        with flask_app.app_context():
            failed = []
            for i, (text, function) in enumerate(work):
                jobs.checkpoint(job_id)
                jobs.set_progress(job_id, int(100 * i / len(work)), text)
                try:
                    function()
                except (Problem, Refused, NoAnswer) as exc:
                    db.session.rollback()
                    failed.append("%s: %s" % (text, exc))
                    if stop_after and len(failed) >= stop_after and i + 1 < len(work):
                        failed.append("Stopped after %d failures; %d not started."
                                      % (stop_after, len(work) - i - 1))
                        break
            if failed:
                jobs.finish_error(job_id, " | ".join(failed)[:1500])
            else:
                jobs.finish_success(job_id, message="Done: %d" % len(work))

    jobs.run_async(app, job["id"], run)
    return job["id"]


def _due(now: datetime) -> tuple:
    """``(accounts work, rotations, watch)`` that is due now."""
    ready = [a for a in Account.query.filter(Account.state != Account.REMOVED).order_by(Account.id)
             if (a.next_try_at is None or a.next_try_at <= now) and not _in_maintenance(a.appliance)]
    first, rotate, days = [], [], rotation_days()
    for a in ready:
        where = "%s on %s" % (a.username, a.appliance.name)
        if a.state == Account.CREATING:
            if a.created_at <= now - LOCK:
                first.append(("Removing the unfinished %s" % where, lambda i=a.id: _discard_due(i)))
        elif a.kind == Account.KIND_TEMPORARY:
            if a.expires_at and a.expires_at <= now:
                first.append(("Removing %s" % where, lambda i=a.id: remove(i)))
        elif a.kind == Account.KIND_EMERGENCY and a.expires_at and a.expires_at <= now:
            first.append(("Changing %s" % where, lambda i=a.id: change_password(i)))
        elif a.pending and (a.kind != Account.KIND_SATOM or a.state == Account.ACTIVE):
            first.append(("Checking %s" % where, lambda i=a.id: settle(i)))
        elif (a.kind == Account.KIND_SATOM and a.state == Account.ACTIVE and days
              and (a.changed_at or a.created_at) <= now - timedelta(days=days)
              and not _device_in_use(a.appliance)):
            rotate.append(("Changing %s" % where, lambda i=a.id: change_password(i)))
    tried = {u.appliance_id: u.tried_at for u in Unit.query}
    watch = [("Reading the administrators of %s" % u.name, lambda i=u.id: read_admins(db.session.get(Appliance, i)))
             for u in units() if not _in_maintenance(u)
             and (tried.get(u.id) is None or tried[u.id] <= now - WATCH_EVERY)]
    # Two accounts that failed within the hour: something larger is wrong, so
    # the other devices keep the password that works.
    if Account.query.filter(Account.kind == Account.KIND_SATOM, Account.state != Account.REMOVED,
                            Account.next_try_at > now).count() >= 2:
        rotate = []
    return first, rotate, watch


def _device_in_use(unit) -> bool:
    """A job that is talking to the device still has the old password."""
    from . import jobs
    return any(jobs.list_jobs(limit=1, active_only=True, appliance_id=r.id) for r in rows_of(unit))


def _discard_due(account_id) -> None:
    """An account that was being made, or undone, when SATOM stopped."""
    account = _get(account_id)
    with _lock(account.appliance_id), _recorded(account):
        if _get(account_id).state != Account.CREATING:      # it got ready meanwhile
            return
        if account.kind == Account.KIND_SATOM:
            _back_to_former(account)
        _discard(account)


def _forget_orphans() -> None:
    """The secret of an account that is gone, or whose device was deleted from SATOM."""
    # the secrets first: an account made between the two questions is not an orphan
    keys = db.session.query(AppSetting.key).filter(AppSetting.key.like(SECRET_PREFIX + "%")).all()
    ids = {i for (i,) in db.session.query(Account.id).filter(Account.state != Account.REMOVED)}
    for (key,) in keys:
        number = key[len(SECRET_PREFIX):]
        if number.isdigit() and int(number) not in ids:
            _wipe(number)
            AppSetting.query.filter_by(key=key).delete()
            db.session.commit()


def run_due(*, dry_run: bool = False) -> dict:
    """What the automation does every few minutes, on the primary only."""
    from flask import current_app
    from . import jobs, knowledge_fetch
    if knowledge_fetch.node_role() == "standby":
        return {"skipped": "standby node: the primary does it", "started": []}
    first, rotate, watch = _due(datetime.utcnow())
    if dry_run:
        return {"skipped": "", "started": [t for t, _f in first + rotate + watch]}
    _rehome({a.appliance for a in Account.query.filter(Account.state != Account.REMOVED)})
    _forget_orphans()
    app, started = current_app._get_current_object(), []
    for type_, title, work, stop in ((JOB_TYPE, "Device accounts", first, 0),
                                     (JOB_TYPE, "Device accounts: scheduled password change", rotate, 2),
                                     (WATCH_JOB, "Device accounts: reading the administrators", watch, 0)):
        if work and not any(j["title"] == title for j in jobs.list_jobs(type_=type_, active_only=True)):
            start(app, title, work, type_=type_, stop_after=stop)
            started += [t for t, _f in work]
    return {"skipped": "", "started": started}
