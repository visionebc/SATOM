"""What changed? One timeline of everything SATOM knows, for somebody on call.

:func:`timeline` is the entry point (the page ``/what-changed/`` and the shift
summary call it). It reads SATOM's own database only: it never calls a device,
and every source is bounded by the time range, the devices the user may see and
a row limit, so it opens fast on a large audit log.

An entry is a dict::

    ts         datetime (UTC)
    when       the same as text, in the configured time zone
    type       one of TYPES
    text       one sentence in plain words
    link       where the detail is ("" = none)
    device     name of the device ("" = SATOM itself)
    device_id  its id or None
    names      the objects it is about (policy, pool, address…)
    who        who did it ("" = nobody / unknown)
    bad        True: something went wrong here (an effect, not a cause)
    wide       True: it touches every service of the device (or of the fleet)
    reason     why it is a likely cause ("" = not marked)
    key        the same for every change of state of one check ("" = none)
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from flask import current_app, has_request_context
from flask_babel import gettext as _, ngettext

from ..extensions import db
from ..models import (Appliance, AuditLog, ChangeHistory, ChangeRequest, ChangeRequestEvent,
                      ManagedCertificate, ManagedCertificateEvent, MonitorProbe, MonitorSample,
                      ScheduledAction, ScheduledActionRun, visible_appliances)
from ..models_emergency import DeviceChange, MonitorWindow
from . import settings_store

log = logging.getLogger(__name__)

#: shortcut: per source, newest first; a week with more than this in one source
#: loses its oldest lines. Page through the sources when somebody needs them.
LIMIT = 300
MAX = 600
#: A change this long before a problem may have caused it.
CAUSE_MINUTES = 60
MAX_CAUSES = 5

TYPES = ("config", "outside", "monitor", "change_request", "job", "plugin", "deploy", "alert",
         "incident", "device", "certificate", "blocked", "attacks")
#: What can be the reason of a problem.
_CAUSES = {"config", "outside", "monitor", "job", "plugin", "deploy", "certificate", "blocked",
           "device", "attacks"}

#: Audit lines about SATOM itself, and about a whole device.
_DEPLOYS = ("self_update.apply", "update_package.apply", "system.code_rollback",
            "settings.rollback", "ha.promote")
_DEVICE_ACTIONS = ("appliance.reboot", "appliance.upgrade", "appliance.downgrade",
                   "appliance.boot_alternate", "appliance.restore", "appliance.failover")
#: Scheduled actions that only read or do SATOM's own housekeeping.
_ROUTINE = {"health_check", "ha_check", "backup", "device_sync", "device_inspect", "deep_capture",
            "signature_sync", "cert_scan", "schema_harvest", "monitor_return",
            "prevention_check", "restore_drill",
            "shift_handover", "ha_drill"}


class _Ctx:
    def __init__(self, user, since, until, device_ids):
        self.user, self.since, self.until, self._urls = user, since, until, None
        q = visible_appliances(user=user)
        if not has_request_context() and user is not None:
            # visible_appliances() asks the session; without one, the profile
            from . import product_scope as ps
            reach = ps.reachable_appliance_ids(ps.adoms_of(user), ps.device_scope_of(user))
            if reach is not None:
                q = q.filter(Appliance.id.in_(sorted(reach) or [-1]))
        self.devs = {a.id: a for a in q}
        self.fleet = device_ids is None          # nothing chosen: unattached things too
        if device_ids is not None:
            self.devs = {i: a for i, a in self.devs.items() if i in {int(d) for d in device_ids}}
        self.ids = sorted(self.devs) or [-1]

    def name(self, aid) -> str:
        a = self.devs.get(aid)
        return a.name if a is not None else ""

    def within(self, q, column):
        return q.filter(column >= self.since, column <= self.until)

    def may(self, endpoint) -> bool:
        """The page a line comes from decides who may read it (``user`` None:
        SATOM itself asks). An unknown page is nobody's."""
        from .concept_map import may_open
        app = current_app._get_current_object()
        return endpoint in app.view_functions and (
            self.user is None or may_open(self.user, endpoint, app))

    def url(self, endpoint, **values) -> str:
        """``url_for`` that also works in a scheduled task."""
        if self._urls is None:
            self._urls = current_app.url_map.bind("")
        return self._urls.build(endpoint, values) if self.may(endpoint) else ""

    def find(self, text) -> int | None:
        """The device an alert title names."""
        low = (text or "").lower()
        hits = [i for i, a in self.devs.items() if (a.name or "").lower() in low]
        return max(hits, key=lambda i: len(self.devs[i].name)) if hits else None


def _entry(c, ts, type_, text, *, link="", device_id=None, names=(), who="", bad=False,
           wide=False, key="") -> dict:
    return {"ts": ts, "type": type_, "text": text, "link": link, "device": c.name(device_id),
            "device_id": device_id, "names": sorted({str(n) for n in names if n not in (None, "")}),
            "who": who or "", "bad": bad, "wide": wide, "reason": "", "key": key}


def _short(value) -> str:
    if isinstance(value, (dict, list)):
        return _("a list")
    text = str(value)
    return (text[:40] + "…") if len(text) > 41 else (text or _("empty"))


# -- configuration ----------------------------------------------------------- #
def _fields_text(change) -> str:
    fields = change.fields
    if change.action != "update" or not fields:
        return ""
    parts = ["%s %s → %s" % (f["field"], "?" if f["old"] is None else _short(f["old"]),
                             _short(f["new"])) for f in fields[:2]]
    more = len(fields) - len(parts)
    return ": " + ", ".join(parts) + (" " + _("and %(n)s more", n=more) if more > 0 else "")


def _what(change) -> str:
    return "%s %s" % (change.label, change.name)


def _config(c):
    if not c.may("what_changed.device"):
        return
    from .change_undo import Change
    q = c.within(ChangeHistory.query.filter(ChangeHistory.appliance_id.in_(c.ids)),
                 ChangeHistory.ts).filter(ChangeHistory.dry_run.is_(False), ChangeHistory.error == "")
    last = None
    for r in q.order_by(ChangeHistory.ts.desc(), ChangeHistory.id.desc()).limit(LIMIT):
        ch = Change(r, c.devs[r.appliance_id].kind or "fortiweb")
        same = (r.appliance_id, r.username, r.action, r.endpoint, r.mkey, r.pkey)
        if last and last[0] == same and (last[1]["ts"] - r.ts) < timedelta(minutes=5):
            continue                             # one save of a form can be many writes
        verb = {"create": _("%(who)s created %(what)s"), "delete": _("%(who)s deleted %(what)s")
                }.get(r.action, _("%(who)s changed %(what)s"))
        text = verb % {"who": ch.who, "what": _what(ch)} + _fields_text(ch)
        if ch.undo_of:
            text += " " + _("(undo of an earlier change)")
        e = _entry(c, r.ts, "config", text, who=ch.who, device_id=r.appliance_id,
                   names=(ch.mkey, ch.pkey),
                   link=c.url("what_changed.device", id=r.appliance_id) + "#" + ch.ref)
        last = (same, e)
        yield e


def _outside(c):
    if not c.may("what_changed.device"):
        return
    from .change_undo import Change
    q = c.within(DeviceChange.query.filter(DeviceChange.appliance_id.in_(c.ids)), DeviceChange.ts)
    per: dict = {}
    for r in q.filter(DeviceChange.origin != "satom").order_by(DeviceChange.id.desc()).limit(LIMIT):
        per[r.version_id] = per.get(r.version_id, 0) + 1
        link = c.url("what_changed.device", id=r.appliance_id) + "#s%d" % r.id
        if per[r.version_id] > 10:
            if per[r.version_id] == 11:
                yield _entry(c, r.ts, "outside", _("More changes on the device itself: open the list"),
                             device_id=r.appliance_id, link=link)
            continue
        ch = Change(r, c.devs[r.appliance_id].kind or "fortiweb")
        verb = {"create": _("%(what)s appeared on the device"),
                "delete": _("%(what)s disappeared from the device")
                }.get(r.action, _("%(what)s changed on the device"))
        text = verb % {"what": _what(ch)} + _fields_text(ch)
        text += " " + (_("(perhaps SATOM: it wrote to this device in the same period)")
                       if r.origin == "unsure" else _("(not made through SATOM)"))
        yield _entry(c, r.ts, "outside", text, device_id=r.appliance_id, names=(r.mkey,), link=link)


def _monitor(c):
    W = MonitorWindow
    q = W.query.filter(W.appliance_id.in_(c.ids), W.state != "failed",
                       db.or_(W.started_at.between(c.since, c.until),
                              W.closed_at.between(c.since, c.until)))
    link = c.url("what_changed.monitor_only")
    for w in q.order_by(W.id.desc()).limit(LIMIT):
        kw = {"device_id": w.appliance_id, "names": (w.service,), "link": link}
        if w.kind == "shift":
            kw["link"] = c.url("apps.page", slug="traffic-shift")
            if c.since <= w.started_at <= c.until:
                yield _entry(c, w.started_at, "monitor", _(
                    "%(who)s started to move the traffic of %(service)s to other servers: %(reason)s",
                    who=w.started_by, service=w.service, reason=w.reason), who=w.started_by, **kw)
            if w.closed_at and c.since <= w.closed_at <= c.until:
                yield _entry(c, w.closed_at, "monitor", _(
                    "Moving the traffic of %(service)s ended: %(note)s", service=w.service, note=w.note),
                    who=w.closed_by, bad=w.state in ("gone", "changed"), **kw)
            continue
        if w.kind == "backend":
            from .backend_window import label
            kw["link"], server = c.url("service_requests.index"), label(w)
            if c.since <= w.started_at <= c.until:
                yield _entry(c, w.started_at, "monitor", _(
                    "%(who)s took %(server)s out of %(service)s for a while: %(reason)s",
                    who=w.started_by, server=server, service=w.service, reason=w.reason),
                    who=w.started_by, **kw)
            if w.closed_at and c.since <= w.closed_at <= c.until:
                yield _entry(c, w.closed_at, "monitor", w.note, who=w.closed_by,
                             bad=w.state == "gone", **kw)
            continue
        if c.since <= w.started_at <= c.until:
            yield _entry(c, w.started_at, "monitor", _(
                "%(who)s set %(service)s to only log attacks: %(reason)s", who=w.started_by,
                service=w.service, reason=w.reason), who=w.started_by, **kw)
        if w.closed_at and c.since <= w.closed_at <= c.until:
            yield _entry(c, w.closed_at, "monitor", _(
                "Monitor only ended on %(service)s: %(note)s", service=w.service, note=w.note),
                who=w.closed_by, bad=w.state == "gone", **kw)


# -- people and automations ---------------------------------------------------- #
def _change_requests(c):
    if not c.may("change_requests.index"):
        return
    q = (c.within(db.session.query(ChangeRequestEvent, ChangeRequest), ChangeRequestEvent.ts)
         .join(ChangeRequest, ChangeRequest.id == ChangeRequestEvent.cr_id))
    for ev, cr in q.order_by(ChangeRequestEvent.id.desc()).limit(LIMIT):
        try:
            ids = [int(i) for i in json.loads(cr.device_ids or "[]")]
            policies = json.loads(cr.policies or "[]")
        except (TypeError, ValueError):
            ids, policies = [], []
        mine = [i for i in ids if i in c.devs]
        if not mine and (ids or not c.fleet):
            continue
        names = [p.get("policy") or p.get("name") if isinstance(p, dict) else p for p in policies]
        yield _entry(c, ev.ts, "change_request", _(
            "Change request #%(id)s “%(title)s”: %(what)s", id=cr.id, title=cr.title,
            what=(ev.kind or "").replace("_", " ")), who=ev.by, names=names, wide=not names,
            device_id=mine[0] if mine else None, link=c.url("change_requests.detail", id=cr.id),
            bad=ev.kind in ("failed", "error"))


def _jobs(c):
    from . import jobs, product_scope
    if c.may("scheduled_actions.index"):
        from . import scheduled_actions as sa
        q = (c.within(db.session.query(ScheduledActionRun, ScheduledAction),
                      ScheduledActionRun.started_at)
             .join(ScheduledAction, ScheduledAction.id == ScheduledActionRun.action_id))
        routine = _ROUTINE | {k for k, s in sa.ALL_ACTIONS.items() if not s.needs_targets}
        q = q.filter(db.or_(ScheduledAction.action.notin_(sorted(routine)),
                            ScheduledActionRun.status.in_(("failed", "error"))))
        failed: dict = {}
        for run, act in q.order_by(ScheduledActionRun.started_at.desc()).limit(LIMIT):
            targets = _targets(act)
            mine = [i for i in targets if i in c.devs]
            if not mine and (targets or not c.fleet or (
                    has_request_context() and not product_scope.visible_product(act.product))):
                continue
            bad = run.status in ("failed", "error")
            if bad:
                failed[act.id] = failed.get(act.id, 0) + 1
                if failed[act.id] > 1:
                    continue                     # the newest failure speaks for the others
            yield _entry(c, run.started_at, "job", (
                _("The scheduled task “%(name)s” failed: %(why)s", name=act.name,
                  why=_short_line(run.summary)) if bad else
                _("The scheduled task “%(name)s” ran: %(why)s", name=act.name,
                  why=_short_line(run.summary))), bad=bad, wide=True,
                device_id=mine[0] if mine else None, link=c.url("scheduled_actions.index"))
    seen = [j for j in jobs.list_jobs(limit=LIMIT) if _job_ts(j) and c.since <= _job_ts(j) <= c.until]
    for j in seen:
        ids = product_scope.job_appliance_ids(j)
        mine = [i for i in ids if i in c.devs]
        if not mine and (ids or not c.fleet):
            continue
        if has_request_context() and not product_scope.job_visible(j):
            continue
        failed_job = j.get("status") in ("failed", "error")
        name = j.get("title") or j.get("type") or ""
        yield _entry(c, _job_ts(j), "job", (
            _("The job “%(name)s” failed", name=name) if failed_job else
            _("The job “%(name)s” ran", name=name)), who=j.get("by"), bad=failed_job,
            device_id=mine[0] if mine else None, wide=True,
            link=c.url("jobs.index"))


def _targets(action) -> list[int]:
    try:
        raw = json.loads(action.targets or "[]")
    except ValueError:
        return []
    out = []
    for t in raw if isinstance(raw, list) else []:
        t = t.get("id") if isinstance(t, dict) else t
        if str(t).isdigit():
            out.append(int(t))
    return out


def _short_line(text) -> str:
    line = " ".join(str(text or "").split())
    return line[:160] + ("…" if len(line) > 160 else "")


def _job_ts(job) -> datetime | None:
    try:
        return datetime.fromisoformat(str(job.get("created") or "").replace("Z", "+00:00")
                                      ).replace(tzinfo=None)
    except ValueError:
        return None


def _plugins(c):
    from ..models_studio import StudioApp, StudioAppRun
    if not c.may("studio.index"):
        return
    q = (c.within(db.session.query(StudioAppRun, StudioApp.name), StudioAppRun.started_at)
         .join(StudioApp, StudioApp.id == StudioAppRun.app_id).filter(StudioAppRun.armed.is_(True)))
    if has_request_context():
        from .product_scope import scope_query
        q = scope_query(q, StudioAppRun.product)
    for run, name in q.order_by(StudioAppRun.id.desc()).limit(LIMIT):
        aid = c.find((run.inputs_json or "") + (run.steps_json or "")[:20000])
        if aid is None and not c.fleet:
            continue
        yield _entry(c, run.started_at, "plugin", (
            _("The plugin “%(name)s” failed", name=name) if run.status == "failed" else
            _("The plugin “%(name)s” ran and could write", name=name)), who=run.user, wide=True,
            bad=run.status == "failed", device_id=aid)


def _action_text(action: str, name: str) -> str:
    return {
        "self_update.apply": _("SATOM was updated"),
        "update_package.apply": _("SATOM was updated from a package"),
        "system.code_rollback": _("SATOM went back to an earlier version"),
        "settings.rollback": _("SATOM settings went back to an earlier copy"),
        "ha.promote": _("SATOM's standby node took over"),
        "appliance.reboot": _("%(device)s was restarted", device=name),
        "appliance.upgrade": _("%(device)s got new firmware", device=name),
        "appliance.downgrade": _("%(device)s went back to older firmware", device=name),
        "appliance.boot_alternate": _("%(device)s started from its other partition", device=name),
        "appliance.restore": _("%(device)s got a configuration backup restored", device=name),
        "appliance.failover": _("%(device)s was switched over to the other cluster member", device=name),
    }[action]


def _audit(c):
    """Deploys of SATOM and whole-device operations, from the audit log."""
    from .drift_attribution import _extra, _first_token
    names = {a.name: i for i, a in c.devs.items()}
    q = c.within(AuditLog.query, AuditLog.timestamp).filter(
        AuditLog.action.in_([*_DEPLOYS, *_DEVICE_ACTIONS]))
    for r in q.order_by(AuditLog.timestamp.desc()).limit(LIMIT):
        if r.action in _DEPLOYS:
            yield _entry(c, r.timestamp, "deploy", "%s %s" % (_action_text(r.action, ""), r.target or ""),
                         who=r.username, wide=True)
            continue
        extra = _extra(r.extra)
        aid = extra.get("appliance_id") or names.get(_first_token(r.target or ""))
        if aid not in c.devs or extra.get("dry_run"):
            continue
        err = str(extra.get("error") or "")
        text = _action_text(r.action, c.name(aid))
        yield _entry(c, r.timestamp, "device", (
            _("%(who)s: %(what)s — it failed: %(why)s", who=r.username, what=text,
              why=_short_line(err)) if err else
            _("%(who)s: %(what)s through SATOM", who=r.username, what=text)),
            who=r.username, wide=True, device_id=aid, link=c.url("appliances.detail", id=aid), bad=bool(err))


# -- what went wrong ----------------------------------------------------------- #
def _alerts(c):
    from ..models_notifications import Notification
    from . import notification_guide as guide, notifications
    uid = getattr(c.user, "id", None)
    if uid:
        q = c.within(Notification.query.filter(Notification.user_id == uid), Notification.created_at)
        q = q.filter(Notification.kind.in_(("warning", "danger")))
        for n in q.order_by(Notification.created_at.desc()).limit(LIMIT):
            if guide.category_of(n.title) == guide.OTHER or n.title.startswith("Monitor only") \
                    or not notifications.shown(uid, n):
                continue
            aid = c.find(n.title + " " + (n.body or ""))
            if aid is None and not c.fleet:
                continue
            yield _entry(c, n.created_at, "alert", _("Alert: %(title)s", title=n.title), bad=True,
                         device_id=aid, wide=True, link=n.link or "")
    yield from _observability(c)


def _observability(c):
    if not c.may("observability_lab.proxy"):
        return
    from ..views.observability_lab import lab_app
    with lab_app().app_context():
        from ..observability_lab.models import Event, Source
        rows = (Event.query.with_entities(Event.at, Event.kind, Event.title, Source.config)
                .outerjoin(Source, Source.id == Event.source_id)
                .filter(Event.at >= c.since, Event.at <= c.until)
                .order_by(Event.at.desc()).limit(LIMIT).all())
    for at, kind, title, cfg in rows:
        aid = (cfg or {}).get("appliance_id")
        if aid not in c.devs:
            continue
        over = kind == "resolved"
        yield _entry(c, at, "alert", (_("Alert over: %(title)s", title=title) if over else
                                      _("Alert: %(title)s", title=title)),
                     bad=not over, device_id=aid, wide=True, link=c.url("observability_lab.proxy", rest="events"))


def _incidents(c):
    if c.may("incidents.index"):
        from ..models_incidents import OpIncident
        I = OpIncident
        q = I.query.filter(db.or_(I.created_at.between(c.since, c.until),
                                  I.resolved_at.between(c.since, c.until)))
        q = q.filter(db.or_(I.appliance_id.in_(c.ids), I.appliance_id.is_(None)) if c.fleet
                     else I.appliance_id.in_(c.ids))
        for i in q.order_by(I.id.desc()).limit(LIMIT):
            kw = {"device_id": i.appliance_id, "link": c.url("incidents.detail", iid=i.id), "wide": True}
            if c.since <= i.created_at <= c.until:
                yield _entry(c, i.created_at, "incident", _(
                    "Incident %(ref)s opened (%(severity)s): %(title)s", ref=i.ref,
                    severity=i.severity, title=i.title), bad=True, who=i.created_by, **kw)
            if i.resolved_at and c.since <= i.resolved_at <= c.until:
                yield _entry(c, i.resolved_at, "incident", _(
                    "Incident %(ref)s solved: %(title)s", ref=i.ref, title=i.title), **kw)
    if c.may("sentinel.index"):
        from ..models_sentinel import SentinelIncident as S
        q = c.within(S.query.filter(S.appliance_id.in_(c.ids)), S.opened_at)
        for i in q.order_by(S.opened_at.desc()).limit(LIMIT):
            yield _entry(c, i.opened_at, "incident", _(
                "Security incident %(ref)s: attacks from %(ip)s on %(policy)s", ref=i.ref,
                ip=i.src_ip, policy=i.policy or c.name(i.appliance_id)), bad=True,
                device_id=i.appliance_id, names=(i.policy, i.src_ip),
                link=c.url("sentinel.incident_view", iid=i.id))


def _transitions(c, model, key, at, ids):
    """Rows whose status differs from the row before them of the same probe."""
    if not ids:
        return []
    prev = db.func.lag(model.status).over(partition_by=key, order_by=(at, model.id)).label("prev")
    sub = (db.session.query(model.id.label("id"), prev)
           .filter(key.in_(ids), at >= c.since - timedelta(hours=1), at <= c.until).subquery())
    return (db.session.query(model, sub.c.prev).join(sub, sub.c.id == model.id)
            .filter(sub.c.prev.isnot(None), sub.c.prev != model.status, at >= c.since)
            .order_by(at.desc()).limit(LIMIT).all())


_BAD = ("down", "critical", "crit", "error", "fail", "failed", "offline", "warn", "warning",
        "degraded")


def _device_state(c):
    if c.may("monitoring.index"):
        probes = {p.id: p for p in MonitorProbe.query.filter(MonitorProbe.appliance_id.in_(c.ids))}
        for s, prev in _transitions(c, MonitorSample, MonitorSample.probe_id, MonitorSample.ts,
                                    list(probes)):
            if "unknown" in (prev, s.status):
                continue
            p = probes[s.probe_id]
            yield _entry(c, s.ts, "device", _(
                "The check “%(name)s” went from %(old)s to %(new)s: %(detail)s", name=p.name or p.kind,
                old=prev, new=s.status, detail=_short_line(s.detail)), bad=s.status in _BAD,
                device_id=p.appliance_id, names=(p.target,), wide=not p.target, key="probe:%d" % p.id,
                link=c.url("monitoring.index"))
    if c.fleet and c.may("service_checks.index"):
        from ..models_service_checks import ServiceCheck, ServiceCheckResult as R
        q = ServiceCheck.query
        if has_request_context():
            from .product_scope import scope_query
            q = scope_query(q, ServiceCheck.product)
        checks = {k.id: k for k in q}
        for r, prev in _transitions(c, R, R.check_id, R.at, list(checks)):
            if "unknown" in (prev, r.status):
                continue
            k = checks[r.check_id]
            yield _entry(c, r.at, "device", _(
                "The check “%(name)s” went from %(old)s to %(new)s: %(detail)s", name=k.name, old=prev,
                new=r.status, detail=_short_line(r.summary)), bad=r.status in _BAD,
                names=(k.name, *_hosts(k.target_json)), link=c.url("service_checks.index"),
                key="check:%d" % k.id)


def _hosts(target_json) -> list[str]:
    try:
        t = json.loads(target_json or "{}")
    except ValueError:
        return []
    from urllib.parse import urlsplit
    return [t.get("host"), t.get("sni"), urlsplit(str(t.get("url") or "")).hostname]


# -- certificates, signatures, blocks, attacks ---------------------------------- #
def _certificates(c):
    if c.may("cert_manager.index"):
        q = (c.within(db.session.query(ManagedCertificateEvent, ManagedCertificate),
                      ManagedCertificateEvent.ts)
             .join(ManagedCertificate, ManagedCertificate.id == ManagedCertificateEvent.cert_id))
        for ev, cert in q.order_by(ManagedCertificateEvent.id.desc()).limit(LIMIT):
            aid = getattr(cert, "appliance_id", None)
            if aid not in c.devs and (aid is not None or not c.fleet):
                continue
            yield _entry(c, ev.ts, "certificate", (
                _("Certificate %(name)s: %(what)s", name=cert.name, what=ev.kind) if ev.ok else
                _("Certificate %(name)s: %(what)s failed", name=cert.name, what=ev.kind)),
                who=ev.by, bad=not ev.ok, device_id=aid, names=(cert.name,), link=c.url("cert_manager.index"))
    from ..models_signatures import SignatureSnapshot as G
    q = c.within(G.query.filter(G.baseline.is_(False)), G.taken_at)
    for g in q.order_by(G.taken_at.desc()).limit(LIMIT):
        if not any((a.kind or "fortiweb") == g.product for a in c.devs.values()):
            continue
        yield _entry(c, g.taken_at, "certificate", _(
            "New attack signatures %(version)s (seen on %(device)s): %(added)s new, %(changed)s "
            "changed, %(removed)s removed", version=g.db_version, device=g.source_name,
            added=g.added, changed=g.changed, removed=g.removed), wide=True)


def _blocked(c):
    if not c.may("sentinel.index"):
        return
    from ..models_sentinel import SentinelBlockEntry as B
    q = B.query.filter(db.or_(B.created_at.between(c.since, c.until),
                              B.released_at.between(c.since, c.until)))
    q = q.filter(db.or_(B.appliance_id.in_(c.ids), B.appliance_id.is_(None)) if c.fleet
                 else B.appliance_id.in_(c.ids))
    for b in q.order_by(B.id.desc()).limit(LIMIT):
        kw = {"device_id": b.appliance_id, "names": (b.ip, b.vip, b.vip_label), "wide": not b.vip,
              "link": c.url("sentinel.blocklist")}
        where = b.vip_label or b.vip or _("every service")
        if b.created_at and c.since <= b.created_at <= c.until:
            yield _entry(c, b.created_at, "blocked", _(
                "The address %(ip)s was blocked for %(where)s: %(why)s", ip=b.ip, where=where,
                why=_short_line(b.reason)), who=b.created_by, **kw)
        if b.released_at and c.since <= b.released_at <= c.until:
            yield _entry(c, b.released_at, "blocked", _(
                "The address %(ip)s is no longer blocked for %(where)s", ip=b.ip, where=where), **kw)


def _attacks(c):
    """Attack volume per interval, only the intervals that stand out: at least
    20 attacks and five times the middle of the other intervals."""
    if not c.may("sentinel.index"):
        return
    from ..models_sentinel import SentinelEvent as E
    span = (c.until - c.since).total_seconds()
    step = 300 if span <= 7200 else 900 if span <= 6 * 3600 + 60 else 3600 if span <= 90000 else 21600
    epoch = (db.cast(db.func.strftime("%s", E.ts), db.Integer)
             if db.engine.dialect.name == "sqlite" else
             db.cast(db.func.extract("epoch", E.ts), db.BigInteger))
    slot = (epoch - epoch % step).label("slot")
    rows = (c.within(db.session.query(E.appliance_id, E.policy, slot,
                                      db.func.sum(db.func.coalesce(E.count, 1))), E.ts)
            .filter(E.appliance_id.in_(c.ids)).group_by(E.appliance_id, E.policy, slot).all())
    series: dict = {}
    for aid, policy, s, n in rows:
        series.setdefault((aid, policy or ""), {})[int(s)] = int(n or 0)
    slots = max(1, int(span // step))
    for (aid, policy), got in series.items():
        for s, n in got.items():
            others = sorted([v for k, v in got.items() if k != s])
            others = [0] * max(0, slots - 1 - len(others)) + others
            middle = others[len(others) // 2] if others else 0
            if n >= 20 and n >= 5 * max(1, middle):
                yield _entry(c, datetime.utcfromtimestamp(s), "attacks", _(
                    "%(n)s attacks on %(policy)s in %(minutes)s minutes (usual: %(usual)s)", n=n,
                    policy=policy or c.name(aid), minutes=step // 60, usual=middle), bad=True,
                    device_id=aid, names=(policy,), link=c.url("sentinel.index"), wide=not policy)


_SOURCES = (_config, _outside, _monitor, _change_requests, _jobs, _plugins, _audit, _alerts,
            _incidents, _device_state, _certificates, _blocked, _attacks)


# -- one service ----------------------------------------------------------------- #
def related(text: str, devices: dict) -> tuple:
    """What belongs to a service: ``(names in lower case, device ids)``. The
    text is a policy or virtual server name, a host name or an address; the
    objects that hold it in SATOM's copy, and what those policies use."""
    from ..models_cache import DeviceObject, DeviceServerPolicy as P
    needle = (text or "").strip().lower()
    names, ids = {needle}, set()
    if not needle or not devices:
        return names, ids
    like = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    O = DeviceObject
    held = (db.session.query(O.appliance_id, O.mkey)
            .filter(O.appliance_id.in_(list(devices)), O.depth == 0,
                    O.layer.in_(("config", "deep")),
                    db.or_(db.func.lower(O.mkey) == needle,
                           db.func.lower(db.cast(O.payload, db.Text)).like(like, escape="\\")))
            .limit(200).all())
    for aid, mkey in held:
        ids.add(aid)
        names.add((mkey or "").lower())
    held_names = names - {""}
    for p in P.query.filter(P.appliance_id.in_(list(devices))):
        used = {(v or "").lower() for v in (p.vserver, p.server_pool, p.web_protection_profile)}
        if {(p.name or "").lower(), (p.vserver or "").lower()} & held_names:
            names |= used | {(p.name or "").lower()}
            ids.add(p.appliance_id)
    return names - {""}, ids


def _about(e, needle, names, ids) -> bool:
    if needle in e["text"].lower() or {n.lower() for n in e["names"]} & names:
        return True
    return e["wide"] and (e["device_id"] is None or e["device_id"] in ids)


# -- causes ------------------------------------------------------------------------ #
def _mark_causes(entries: list[dict]) -> None:
    """The changes closest before a problem, on the same service first, then on
    the same device. A hint for a person, not a verdict."""
    found = []
    causes = [e for e in entries if e["type"] in _CAUSES]
    for bad in (e for e in entries if e["bad"]):
        for e in causes:
            gap = (bad["ts"] - e["ts"]).total_seconds()
            if e is bad or not 0 <= gap <= CAUSE_MINUTES * 60 or (e["bad"] and e["type"] == bad["type"]):
                continue
            same = bool({n.lower() for n in e["names"]} & {n.lower() for n in bad["names"]})
            near = e["device_id"] is not None and e["device_id"] == bad["device_id"]
            if same or near or e["type"] == "deploy":
                found.append((0 if same else 1 if near else 2, gap, id(e), e, bad))
    seen = set()
    for rank, gap, key, e, bad in sorted(found, key=lambda f: f[:2]):
        if key in seen or len(seen) >= MAX_CAUSES:
            continue
        seen.add(key)
        n = int(gap // 60)
        what = {"alert": _("the alert"), "incident": _("the incident"), "attacks": _("the attacks"),
                "device": _("the device check failed")}.get(bad["type"], _("the failure"))
        where = {0: _("on the same service"), 1: _("on the same device")}.get(
            rank, _("in SATOM itself"))
        e["reason"] = ngettext("%(num)s minute before %(what)s, %(where)s",
                               "%(num)s minutes before %(what)s, %(where)s", n, what=what,
                               where=where)


def timeline(user, since: datetime, until: datetime, device_ids=None, text: str = "") -> list[dict]:
    """Everything that changed or went wrong between two UTC times, newest
    first, that ``user`` may see. ``device_ids`` = only these devices;
    ``text`` = only what touches this policy, virtual server, host name or
    address. One source that fails is logged and left out."""
    c = _Ctx(user, since, until, device_ids)
    entries: list[dict] = []
    for source in _SOURCES:
        try:
            entries += list(source(c))
        except Exception:  # noqa: BLE001 -- the other sources still answer
            db.session.rollback()
            log.exception("what changed: %s", source.__name__)
            entries.append(_entry(c, until, "job", _(
                "SATOM could not read one of its own lists (%(name)s); the rest is complete.",
                name=source.__name__.strip("_"))))
    needle = (text or "").strip().lower()
    if needle:
        names, ids = related(needle, c.devs)
        entries = [e for e in entries if _about(e, needle, names, ids)]
    entries.sort(key=lambda e: e["ts"], reverse=True)
    entries = entries[:MAX]
    _mark_causes(entries)
    zone = ZoneInfo(settings_store.tz_name())    # once: the setting is a query
    for e in entries:
        e["when"] = e["ts"].replace(tzinfo=timezone.utc).astimezone(zone).strftime("%Y-%m-%d %H:%M")
    return entries


def as_text(entries: list[dict], title: str = "") -> str:
    """The timeline for a ticket: one line each, in the configured time zone."""
    lines = [title, ""] if title else []
    for e in entries:
        lines.append("%s  %s%s%s" % (
            e["when"],
            "[%s] " % e["device"] if e["device"] else "", e["text"],
            "  <-- %s" % e["reason"] if e["reason"] else ""))
    return "\n".join(lines)
