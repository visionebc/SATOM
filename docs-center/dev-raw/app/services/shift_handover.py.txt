"""Shift handover: what the next person must know, written by SATOM.

Operations › Shift handover. :func:`build` collects, from SATOM's own database
and never from a device, what is open now, what changed, what failed and what
is due. :func:`give` freezes it with the notes of the person who leaves;
:func:`take` stores who read it.

Who sees what
-------------
A frozen line keeps the devices it names and the page it came from. Every time
somebody reads it (screen, copy, e-mail) the line is judged again for THAT
person: he must see all of its devices now and may open its page, otherwise it
is left out and counted. The notes are free text and may name any device the
writer could see, so they are shown only to somebody who reaches all of those
devices. A shift covers every ADOM of a person, whatever ADOM the tab is in.
"""
from __future__ import annotations

import json
import logging
import re
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, time, timedelta, timezone
from itertools import islice
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from flask import current_app, g, has_request_context
from flask_babel import gettext as _
from sqlalchemy.orm import defer

from ..extensions import db
from ..models import Appliance, AppSetting, ChangeRequest, User
from ..models_daily import ShiftHandover
from . import product_scope, settings_store, what_changed

log = logging.getLogger(__name__)

SECTIONS = ("open", "changed", "failed", "due")
HOURS = (8, 12, 24)
#: No handover yet: this long; and never further back than MAX_HOURS.
DEFAULT_HOURS, MAX_HOURS = 12, 168
DUE_DAYS = 7
NOTES_MAX = 10000
#: shortcut: open lines per source; the rest is one line with the number. Raise
#: it when a site really works with more open incidents than this.
OPEN_MAX = 50
#: Lines per section in the e-mail; the page has all of them.
MAIL_MAX = 40

K_TIMES, K_USERS, K_SENT = "handover.mail_times", "handover.mail_users", "handover.mail_sent"
MAX_TIMES = 6

#: Page of a line whose own page is unknown: the writer and administrators.
PRIVATE = "@writer"


class HandoverError(ValueError):
    """Shown to the person as it is."""


# -- who may see what ---------------------------------------------------------- #
@contextmanager
def _every_adom():
    """Read as in the Global console: all the ADOMs of this person."""
    if not has_request_context():
        yield
        return
    before = g.get("product")
    g.product = product_scope.GLOBAL
    try:
        yield
    finally:
        g.product = before


def reach(user) -> frozenset | None:
    """The devices ``user`` may reach (None = all), maintenance or not."""
    return product_scope.reachable_appliance_ids(product_scope.adoms_of(user),
                                                 product_scope.device_scope_of(user))


def covers(mine, scope) -> bool:
    """Does somebody who reaches ``mine`` reach all of ``scope``? (None = all)"""
    return mine is None or (scope is not None and set(scope) <= set(mine))


def _page_of(link: str) -> str | None:
    try:
        return current_app.url_map.bind("").match(urlsplit(link).path)[0]
    except Exception:  # noqa: BLE001 -- not a page of SATOM: nobody can judge it
        return None


def _judge(lines: list[dict], user, writer_id) -> list[dict]:
    """The lines ``user`` may read now."""
    with _every_adom():
        now = datetime.utcnow()
        c = what_changed._Ctx(user, now, now, None)
        everything = reach(user) is None
        known = {i for (i,) in db.session.query(Appliance.id)}
        pages: dict = {}

        def device_ok(aid):
            # a device that is gone: only somebody who reached every device
            return aid in c.devs or (everything and aid not in known)

        def page_ok(page):
            if page == PRIVATE:
                return user.id == writer_id or user.can("user_manage")
            if page not in pages:
                pages[page] = not page or c.may(page)
            return pages[page]

        return [ln for ln in lines if all(map(device_ok, ln["devices"])) and page_ok(ln["page"])]


# -- the lines ------------------------------------------------------------------- #
class _Names:
    """Which devices a text names, whoever may see them."""

    def __init__(self):
        self.ids = {(n or "").lower(): i for i, n in db.session.query(Appliance.id, Appliance.name) if n}
        alt = "|".join(re.escape(n) for n in sorted(self.ids, key=len, reverse=True))
        self.re = re.compile(r"(?<![\w-])(?:%s)(?![\w-])" % alt, re.I) if alt else None

    def __call__(self, text) -> set:
        return {self.ids[m.lower()] for m in self.re.findall(text or "")} if self.re else set()


def _line(text, *, ts=None, device_id=None, device="", link="", page=None, bad=False,
          devices=()) -> dict:
    return {"text": text, "ts": ts, "device_id": device_id, "device": device or "", "link": link or "",
            "page": page, "bad": bool(bad), "devices": set(devices)}


def _capped(lines: list, more_link: str) -> list:
    if len(lines) <= OPEN_MAX:
        return lines
    rest = lines[OPEN_MAX:]
    ids = set().union(*({ln["device_id"]} | ln["devices"] for ln in rest)) - {None}
    return lines[:OPEN_MAX] + [_line(_("… and %(n)s more", n=len(rest)), link=more_link, devices=ids,
                                     bad=any(ln["bad"] for ln in rest))]


def _open_incidents(c):
    if not c.may("incidents.index"):
        return
    from ..models_incidents import OpIncident as I
    q = I.query.filter(I.status.in_(I.OPEN_STATUSES),
                       db.or_(I.appliance_id.in_(c.ids), I.appliance_id.is_(None)))
    for i in q.order_by(I.severity, I.id.desc()):
        yield _line(_("Incident %(ref)s (%(severity)s) is open: %(title)s", ref=i.ref, severity=i.severity,
                      title=i.title) + (" — " + _("owner: %(who)s", who=i.owner) if i.owner else ""),
                    ts=i.created_at, device_id=i.appliance_id, bad=True,
                    link=c.url("incidents.detail", iid=i.id))


def _open_security(c):
    if not c.may("sentinel.index"):
        return
    from ..models_sentinel import SentinelIncident as S
    q = S.query.filter(S.appliance_id.in_(c.ids),
                       S.status.in_((S.STATUS_OPEN, S.STATUS_VERIFYING)))
    for i in q.order_by(S.opened_at.desc()):
        yield _line(_("Security incident %(ref)s: attacks from %(ip)s on %(policy)s", ref=i.ref,
                      ip=i.src_ip, policy=i.policy or c.name(i.appliance_id)), ts=i.opened_at,
                    device_id=i.appliance_id, bad=True, link=c.url("sentinel.incident_view", iid=i.id))


def _open_devices(c):
    from . import device_health
    for aid, a in sorted(c.devs.items(), key=lambda kv: kv[1].name.lower()):
        link = c.url("appliances.detail", id=aid)
        if a.maintenance:
            yield _line(_("In maintenance: no checks and no alerts"), device_id=aid, link=link)
        elif c.may("monitoring.index"):
            sigs = [device_health.sync_signal(aid), device_health.probe_signal(aid)]
            bad = [s["text"] for s in sigs if s["status"] == "crit"]
            if bad:
                yield _line(_("Critical: %(why)s", why="; ".join(bad)), device_id=aid, bad=True,
                            link=c.url("monitoring.index"))


def _open_alerts(c):
    if c.may("observability_lab.proxy"):
        from ..observability_lab.models import Alert, Source
        from ..views.observability_lab import lab_app
        with lab_app().app_context():
            rows = (Alert.query.with_entities(Alert.first_seen, Alert.title, Source.config)
                    .outerjoin(Source, Source.id == Alert.source_id)
                    .filter(Alert.status == "active").order_by(Alert.first_seen.desc()).all())
        for ts, title, cfg in rows:
            aid = (cfg or {}).get("appliance_id")
            if aid in c.devs:
                yield _line(_("Alert: %(title)s", title=title), ts=ts, device_id=aid, bad=True,
                            link=c.url("observability_lab.proxy", rest="events"))
    if c.may("service_checks.index"):
        from ..models_service_checks import ServiceCheck as K
        q = product_scope.scope_query(K.query, K.product)
        for k in q.filter(K.enabled.is_(True), K.muted.is_(False),
                          K.last_status.in_(("down", "degraded"))).order_by(K.name):
            yield _line(_("The service check “%(name)s” is %(state)s: %(detail)s", name=k.name,
                          state=k.last_status, detail=what_changed._short_line(k.last_summary)),
                        ts=k.last_changed_at, bad=True, link=c.url("service_checks.index"))


def _open_monitor_only(c):
    from . import backend_window, monitor_window
    for w in backend_window.open_ones(c.ids):
        yield _line(_("%(server)s is out of %(service)s until %(when)s: %(reason)s",
                      server=backend_window.label(w), service=w.service, when=_local(w.ends_at),
                      reason=w.reason), ts=w.started_at, device_id=w.appliance_id, bad=w.ends_at < c.until,
                    link=c.url("service_requests.index"))
    for w in monitor_window.active(c.ids, "shift"):
        yield _line(_("The traffic of %(service)s is being moved to other servers: %(reason)s",
                      service=w.service, reason=w.reason), ts=w.started_at, device_id=w.appliance_id,
                    bad=bool(w.last_error), link=c.url("apps.page", slug="traffic-shift"))
    for w in monitor_window.active(c.ids, "monitor"):
        yield _line(_("%(service)s only logs attacks until %(when)s: %(reason)s", service=w.service,
                      when=_local(w.ends_at), reason=w.reason), ts=w.started_at,
                    device_id=w.appliance_id, bad=w.ends_at < c.until,
                    link=c.url("what_changed.monitor_only"))


def _open_passwords(c):
    if not c.may("device_accounts.index"):
        return
    from ..models_device_accounts import DeviceAccount as A, DeviceAccountEvent as E
    q = A.query.filter(A.kind == A.KIND_EMERGENCY, A.expires_at.isnot(None), A.appliance_id.in_(c.ids))
    for a in q.order_by(A.id):
        ev = (E.query.filter(E.account_id == a.id, E.returned_at.is_(None)).order_by(E.id.desc()).first())
        yield _line(_("Emergency password given to %(who)s until %(when)s: %(reason)s",
                      who=ev.username if ev else "?", when=_local(a.expires_at),
                      reason=ev.reason if ev else a.reason),
                    ts=ev.at if ev else None, device_id=a.appliance_id, bad=True,
                    link=c.url("device_accounts.index"))


def _open_changes(c):
    if not c.may("change_requests.index"):
        return
    mine = reach(c.user)
    q = ChangeRequest.query.filter(db.or_(
        ChangeRequest.status == "in_progress",
        db.and_(ChangeRequest.status.in_(("approved", "scheduled")),
                ChangeRequest.window_start <= c.until + timedelta(hours=24))))
    for cr in q.order_by(ChangeRequest.window_start):
        ids = cr.device_ids_list
        seen = [i for i in ids if i in c.devs]
        if ids and (not seen or not covers(mine, ids)):
            continue
        text = (_("Change request #%(id)s “%(title)s” is running", id=cr.id, title=cr.title)
                if cr.status == "in_progress" else
                _("Change request #%(id)s “%(title)s” is due %(when)s", id=cr.id, title=cr.title,
                  when=_local(cr.window_start)))
        yield _line(text, ts=cr.window_start, device_id=seen[0] if seen else None, devices=seen,
                    link=c.url("change_requests.detail", id=cr.id))


#: ``(source, the page with all of them)``
_OPEN = ((_open_incidents, "incidents.index"), (_open_security, "sentinel.index"),
         (_open_devices, "monitoring.index"), (_open_alerts, "monitoring.index"),
         (_open_monitor_only, "what_changed.monitor_only"),
         (_open_passwords, "device_accounts.index"), (_open_changes, "change_requests.index"))


def _failed_backups(c):
    """The backup server copy of a device; every other backup is a scheduled
    task, already in the timeline."""
    for a in c.devs.values():
        if a.server_backup_enabled and a.server_backup_error and a.server_backup_tried_at \
                and c.since <= a.server_backup_tried_at <= c.until:
            yield _line(_("The backup to the backup server failed: %(why)s",
                          why=what_changed._short_line(a.server_backup_error)),
                        ts=a.server_backup_tried_at, device_id=a.id, bad=True,
                        link=c.url("appliances.detail", id=a.id))


def _due(c):
    from . import expiries
    # With a list of devices, SATOM's own dates (its certificate, tokens, days
    # without changes) are left out: they come from a second call. _judge()
    # shows them only to somebody who may open their page.
    rows = expiries.items(appliance_ids=[a for a in c.ids if a != -1], within_days=DUE_DAYS)
    rows += [i for i in expiries.items(appliance_ids=None, within_days=DUE_DAYS)
             if i.get("appliance_id") is None]
    kinds = {"certificate": _("Certificate"), "licence": _("Licence")}     # the other labels say it
    for i in rows:
        due = i.get("due")
        what = ": ".join(filter(None, (kinds.get(i.get("kind")), i.get("label"))))
        yield _line("%s, %s" % (what, due.strftime("%Y-%m-%d") if hasattr(due, "strftime") else due),
                    device_id=i.get("appliance_id"), device=i.get("device") or "", link=i.get("link") or "",
                    bad=i.get("kind") != "freeze" and (i.get("days") or 0) <= 0
                    or i.get("severity") in ("critical", "danger"))


_FAIL_TYPES = ("job", "plugin", "change_request", "certificate")


def _from_timeline(entries, open_lines) -> tuple[list, list]:
    """The timeline in "what changed" and "what failed", without what is
    already listed as open."""
    links = {ln["link"] for ln in open_lines if ln["link"]}
    texts = {(ln["device_id"], ln["text"]) for ln in open_lines}
    changed, failed, times = [], [], Counter(e["key"] for e in entries)
    for e in entries:                            # newest first
        n = times.pop(e["key"], 0) if e["key"] else 1
        if not n:
            continue                             # one line per check that goes up and down
        if (e["type"] == "incident" and e["link"] in links) or (e["device_id"], e["text"]) in texts:
            continue
        text = e["text"] + (" " + _("(%(n)s changes in this time, this is the newest)", n=n) if n > 1 else "")
        ln = _line(text, ts=e["ts"], device_id=e["device_id"], link=e["link"], bad=e["bad"],
                   # these two have no link of their own
                   page={"plugin": "studio.index", "deploy": ""}.get(e["type"]))
        (failed if e["bad"] and e["type"] in _FAIL_TYPES else changed).append(ln)
    return changed, failed


def build(user, since: datetime, until: datetime) -> list[dict]:
    """The lines of one period as ``user`` sees them, ready to freeze."""
    with _every_adom():
        c = what_changed._Ctx(user, since, until, None)
        found: dict = {s: [] for s in SECTIONS}

        def add(section, source, more=""):
            try:
                rows = list(source(c))
                found[section] += _capped(rows, c.url(more)) if more else rows
            except Exception:  # noqa: BLE001 -- the other parts still answer
                db.session.rollback()
                log.exception("shift handover: %s", source.__name__)
                found[section].append(_line(_(
                    "SATOM could not read one of its own lists (%(name)s); the rest is complete.",
                    name=source.__name__.strip("_")), bad=True, page=""))

        for source, more in _OPEN:
            add("open", source, more)
        found["changed"], found["failed"] = _from_timeline(
            what_changed.timeline(user, since, until), found["open"])
        add("failed", _failed_backups)
        add("due", _due)
        names, out = _Names(), []
        for section in SECTIONS:
            for ln in found[section]:
                if not ln["device"]:
                    ln["device"] = c.name(ln["device_id"])
                ln["devices"] = sorted((ln["devices"] | names(ln["text"]) | {ln["device_id"]}) - {None})
                if ln["page"] is None:
                    ln["page"] = (_page_of(ln["link"]) if ln["link"] else None) or (
                        "" if ln["devices"] else PRIVATE)
                ln["when"] = _local(ln.pop("ts"))
                if ln["link"].startswith("/"):       # the tab may be in another ADOM
                    path, mark, rest = ln["link"].partition("#")
                    ln["link"] = path + ("&" if "?" in path else "?") + "_adom=global" + mark + rest
                out.append({"section": section, **ln})
    return _judge(out, user, user.id)


def _local(ts) -> str:
    return settings_store.to_local(ts, "%Y-%m-%d %H:%M") if ts else ""


# -- the record --------------------------------------------------------------------- #
def shares(h: ShiftHandover, user, mine=False) -> bool:
    """A handover concerns ``user`` when its writer shares a device with him."""
    mine = reach(user) if mine is False else mine
    return h.given_by_id == user.id or mine is None or h.scope is None or bool(set(h.scope) & mine)


def visible(user, limit: int = 50) -> list[ShiftHandover]:
    """The handovers that concern ``user``, newest first."""
    mine = reach(user)
    q = ShiftHandover.query.order_by(ShiftHandover.id.desc())
    q = q.options(defer(ShiftHandover.lines_json)).yield_per(50)
    return list(islice((h for h in q if shares(h, user, mine)), limit))


def latest(user) -> ShiftHandover | None:
    """The last handover that covered every device of ``user``: a team with
    fewer devices does not end somebody else's shift."""
    mine = reach(user)
    for h in visible(user):
        # a device added after it could not be in it
        born = set() if mine is None else {i for (i,) in db.session.query(Appliance.id).filter(
            Appliance.created_at > h.given_at)}
        if covers(h.scope if h.scope is None else frozenset(h.scope),
                  None if mine is None else mine - born):
            return h
    return None


def period(user, hours, now: datetime | None = None) -> tuple[datetime, datetime]:
    """``hours`` one of HOURS, anything else = since the last handover."""
    now = now or datetime.utcnow()
    if hours in HOURS:
        return now - timedelta(hours=hours), now
    last = latest(user)
    since = last.until if last else now - timedelta(hours=DEFAULT_HOURS)
    return max(since, now - timedelta(hours=MAX_HOURS)), now


def read(h: ShiftHandover, user) -> dict:
    """What ``user`` may read of a stored handover."""
    lines = h.lines
    shown = _judge(lines, user, h.given_by_id)
    return {"lines": shown, "hidden": len(lines) - len(shown),
            "notes_ok": not h.notes or h.given_by_id == user.id or covers(reach(user), h.scope)}


def give(user, hours, notes: str, seen_id: int) -> ShiftHandover:
    """Freeze the period and hand it over. ``seen_id`` = the last handover the
    person saw on the page; a newer one must be read first."""
    from .audit import log_action
    notes = (notes or "").replace("\r\n", "\n").strip()
    if len(notes) > NOTES_MAX:
        raise HandoverError(_("The notes are too long: at most %(n)s characters.", n=NOTES_MAX))
    last = latest(user)
    if last is not None and last.id != seen_id:
        raise HandoverError(_(
            "%(who)s has handed over meanwhile. The page now starts there: read it, then hand over "
            "again. Your notes are still here.", who=last.given_by))
    since, until = period(user, hours)
    mine = reach(user)
    h = ShiftHandover(since=since, until=until, notes=notes, given_by=user.username, given_by_id=user.id,
                      given_at=until, lines_json=json.dumps(build(user, since, until), ensure_ascii=False),
                      scope_json=None if mine is None else json.dumps(sorted(mine)))
    db.session.add(h)
    db.session.commit()
    log_action("shift_handover.give", target="#%d" % h.id,
               extra={"since": since.isoformat(timespec="minutes"), "lines": len(h.lines)})
    return h


def take(h: ShiftHandover, user) -> None:
    """The next person has read it. Once, and never the one who wrote it."""
    from .audit import log_action
    if h.given_by_id == user.id:
        raise HandoverError(_("You handed this shift over yourself. The person who comes confirms it."))
    seen = read(h, user)
    done = ShiftHandover.query.filter_by(id=h.id, taken_at=None).update(
        {"taken_at": datetime.utcnow(), "taken_by": user.username, "taken_by_id": user.id,
         "taken_hidden": seen["hidden"], "taken_no_notes": not seen["notes_ok"]},
        synchronize_session=False)
    db.session.commit()
    db.session.refresh(h)
    if not done:
        raise HandoverError(_("%(who)s has already confirmed it.", who=h.taken_by))
    log_action("shift_handover.take", target="#%d" % h.id,
               extra={"from": h.given_by, "lines_not_shown": seen["hidden"],
                      "notes_not_shown": not seen["notes_ok"]})


# -- as text ------------------------------------------------------------------------- #
def titles() -> dict:
    return {"open": _("Open now"), "changed": _("What changed"), "failed": _("What failed"),
            "due": _("Due in the next 7 days")}


def hidden_text(n: int) -> str:
    return _("Lines not shown to you: %(n)s. They are about devices or pages you may not see.", n=n)


def notes_hidden_text() -> str:
    return _("There are notes, but they are not shown to you: they may be about devices you may not see. "
             "Ask the person who wrote them.")


def as_text(lines, title, *, notes="", hidden=0, notes_ok=True, limit=None) -> str:
    out = [title]
    if notes:
        out += ["", _("Notes"), notes if notes_ok else notes_hidden_text()]
    for section, name in titles().items():
        rows = [ln for ln in lines if ln["section"] == section]
        if section == "due" and not rows:
            continue
        out += ["", "%s (%d)" % (name, len(rows))]
        for ln in rows[:limit]:
            out.append("- " + "  ".join(filter(None, (
                ln["when"], "[%s]" % ln["device"] if ln["device"] else "", ln["text"]))))
        if limit and len(rows) > limit:
            out.append("  " + _("… and %(n)s more", n=len(rows) - limit))
        if not rows:
            out.append("- " + _("nothing"))
    if hidden:
        out += ["", hidden_text(hidden)]
    return "\n".join(out)


def title_of(since, until) -> str:
    return _("Shift handover, %(since)s to %(until)s", since=_local(since), until=_local(until))


# -- e-mail at the shift times ---------------------------------------------------------- #
def mail_times() -> list[str]:
    return (AppSetting.get(K_TIMES) or "").split()


def mail_users() -> list[int]:
    return [int(i) for i in (AppSetting.get(K_USERS) or "").split()]


def _shifts(times, now: datetime) -> list[datetime]:
    """The last two shift times before ``now`` (UTC), newest first."""
    zone = ZoneInfo(settings_store.tz_name())
    today = now.replace(tzinfo=timezone.utc).astimezone(zone).date()
    past = {datetime.combine(today - timedelta(days=d), time.fromisoformat(t), zone)
            .astimezone(timezone.utc).replace(tzinfo=None) for d in range(4) for t in times}
    return sorted((p for p in past if p <= now), reverse=True)[:2]


def save_mail(times_text: str, user_ids, now: datetime | None = None) -> None:
    """No time = no e-mail. The first one leaves at the NEXT shift time."""
    times = set()
    for t in re.split(r"[\s,;]+", (times_text or "").strip()):
        if not t:
            continue
        m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", t)
        if not m:
            raise HandoverError(_("%(t)s is not a time. Write for example 06:00, 14:00, 22:00.", t=t[:20]))
        times.add("%02d:%s" % (int(m[1]), m[2]))
    if len(times) > MAX_TIMES:
        raise HandoverError(_("Enter at most %(n)s times.", n=MAX_TIMES))
    users = [u.id for u in _reachable_users() if str(u.id) in {str(i) for i in user_ids}]
    if times and not users:
        raise HandoverError(_("Choose at least one person who has an e-mail address in the profile."))
    AppSetting.set(K_TIMES, " ".join(sorted(times)))
    AppSetting.set(K_USERS, " ".join(map(str, users)))
    last = _shifts(times, now or datetime.utcnow())
    AppSetting.set(K_SENT, last[0].isoformat() if last else "")


def _reachable_users() -> list[User]:
    return [u for u in User.query.filter(User.is_active.is_(True)).order_by(User.username)
            if (u.recovery_email or "").strip()]


def mail_settings() -> dict:
    return {"times": ", ".join(mail_times()), "users": mail_users(), "choices": _reachable_users()}


def send_due(now: datetime | None = None) -> dict:
    """The summary of the shift that just ended, once per shift time: each
    person gets the lines he may see. A run that comes late, or after SATOM
    was off, sends the newest shift only; a failure is not sent again."""
    from . import email_service
    from .link_host import external_url
    now = now or datetime.utcnow()
    times = mail_times()
    if not times:
        return {"off": True, "sent": [], "failed": []}
    until, since = _shifts(times, now)
    if (AppSetting.get(K_SENT) or "") >= until.isoformat():
        return {"sent": [], "failed": []}
    AppSetting.set(K_SENT, until.isoformat())            # before: never twice
    out: dict = {"sent": [], "failed": []}
    app, chosen = current_app._get_current_object(), set(mail_users())
    for uid, name in [(u.id, u.username) for u in _reachable_users() if u.id in chosen]:
        try:
            # A request of that person, with a ``g`` of its own: every list
            # applies his rights and nothing is kept for the next one.
            with app.app_context(), app.test_request_context("/handover/", base_url="https://localhost"):
                user = db.session.get(User, uid)
                g.api_token_owner = user
                if not user.can("operations.view"):
                    raise HandoverError("may not open Operations")
                text = as_text(build(user, since, until), title_of(since, until), limit=MAIL_MAX)
                text += "\n\n" + external_url("shift_handover.index") + "\n"
                res = email_service.send_email([user.recovery_email.strip()],
                                               "[SATOM] " + title_of(since, until), text)
            if not res["ok"]:
                raise HandoverError(res["detail"])
            out["sent"].append(name)
        except Exception as exc:  # noqa: BLE001 -- the others still get theirs
            db.session.rollback()
            log.exception("shift handover: no e-mail to user %s", uid)
            out["failed"].append("%s: %s" % (name, exc if isinstance(exc, HandoverError) else type(exc).__name__))
    return out
