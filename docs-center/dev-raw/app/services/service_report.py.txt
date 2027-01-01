"""The month of one service, for the people who run the application: was it
on, what was blocked, how long the certificates last, what changed.

On comes from the measurements SATOM stored (``satom_policy_up``): on a FortiWeb
that the policy was switched on, on a FortiADC that the device called the virtual
server available. Neither is a visitor's request, and the text says so. When
there are none, or only for part of the month, the report says so instead of
showing a number that looks complete.
"""
from __future__ import annotations

import io
import logging
from calendar import monthrange
from datetime import datetime, timedelta

from ..models import AppSetting, ChangeHistory
from ..models_emergency import DeviceChange, MonitorWindow
from ..models_sentinel import SentinelEvent
from . import service_blocks, service_owners, service_status

logger = logging.getLogger(__name__)

K_SENT = "service_report.sent"           # last month e-mailed, "2026-11"
MAX_CHANGES = 40


def month_of(text="") -> str:
    """A valid ``YYYY-MM``; empty = this month."""
    text = str(text or "").strip()
    if not text:
        return datetime.utcnow().strftime("%Y-%m")
    try:
        at = datetime.strptime(text[:7], "%Y-%m")
    except ValueError:
        raise ValueError("Choose a month.")
    if at > datetime.utcnow() or at.year < 2000:
        raise ValueError("Choose a month that has started.")
    return at.strftime("%Y-%m")


def previous_month(now=None) -> str:
    return ((now or datetime.utcnow()).replace(day=1) - timedelta(days=1)).strftime("%Y-%m")


def _bounds(month: str) -> tuple:
    start = datetime.strptime(month, "%Y-%m")
    end = start + timedelta(days=monthrange(start.year, start.month)[1])
    return start, min(end, datetime.utcnow())


def _value(expr: str, at: datetime):
    from . import vm_store
    got = vm_store.query(expr, ts=(at - datetime(1970, 1, 1)).total_seconds())
    if got.get("status") != "success":
        raise RuntimeError(got.get("error") or "no answer")
    rows = (got.get("data") or {}).get("result") or []
    return float(rows[0]["value"][1]) if rows else None


def availability(service, start, end) -> dict:
    """``{percent, hours, of_hours, text}``; percent None = not measured."""
    from . import vm_store
    hours = max(1, int((end - start).total_seconds() // 3600))
    series = 'satom_policy_up{device="%s",policy="%s"}' % (
        vm_store.escape_label(service.appliance.name), vm_store.escape_label(service.name))
    try:
        percent = _value("avg_over_time(%s[%dh])" % (series, hours), end)
        have = _value("count_over_time((max_over_time(%s[1h]))[%dh:1h])" % (series, hours), end) \
            if percent is not None else 0
    except Exception as exc:  # noqa: BLE001 -- the rest of the report still stands
        logger.info("service report: availability of %s: %s", service.name, exc)
        return {"percent": None, "hours": 0, "of_hours": hours,
                "text": "SATOM could not read its measurements."}
    if percent is None or not have:
        return {"percent": None, "hours": 0, "of_hours": hours,
                "text": "SATOM has no measurements of this service for this month."}
    have = min(int(have), hours)
    # never round up to 100: a minute down is not "100 %"
    pct = int(percent * 10000) / 100
    text = ("Available %.2f %% of the time, as the device says." if service.appliance.kind == "fortiadc"
            else "Switched on %.2f %% of the time, as the device says. SATOM did not measure "
                 "whether the servers behind it answered.") % pct
    if have < hours * 0.95:
        text += " Measured in %d of %d hours only." % (have, hours)
    return {"percent": pct, "hours": have, "of_hours": hours, "text": text}


def _blocked(service, start, end) -> list:
    from .sentinel.normalize import _action_blocked
    E, out = SentinelEvent, {}
    for ev in E.query.filter(E.appliance_id == service.appliance.id, E.policy == service.name,
                             E.ts >= start, E.ts < end).yield_per(500):
        if _action_blocked(ev.action):
            what = service_blocks.family_words(ev)[0]
            out[what] = out.get(what, 0) + int(ev.count or 1)
    return [{"type": k, "count": n} for k, n in sorted(out.items(), key=lambda kv: -kv[1])]


def _changes(service, start, end) -> list:
    """Dates and what kind of change. Not who: that is the WAF team's."""
    aid, name, out = service.appliance.id, service.name, []
    H, D, W = ChangeHistory, DeviceChange, MonitorWindow
    words = {"create": "The service was created.", "delete": "The service was removed.",
             "update": "The settings of the service were changed."}
    for r in H.query.filter(H.appliance_id == aid, H.mkey == name, H.dry_run.is_(False), H.error == "",
                            H.ts >= start, H.ts < end):
        out.append((r.ts, words.get(r.action, words["update"])))
    for r in D.query.filter(D.appliance_id == aid, D.mkey == name, D.origin == "outside",
                            D.ts >= start, D.ts < end):
        out.append((r.ts, words.get(r.action, words["update"])))
    for w in W.query.filter(W.appliance_id == aid, W.service == name, W.state != "failed",
                            W.started_at >= start, W.started_at < end):
        until = w.closed_at or w.ends_at
        what = ("The server %s was out for maintenance" % w.target.rsplit("|", 1)[-1]
                if w.kind == "backend" else "The traffic was being moved to other servers"
                if w.kind == "shift" else "Attacks were only logged, not blocked")
        out.append((w.started_at, "%s until %s UTC." % (what, until.strftime("%Y-%m-%d %H:%M"))))
    return [{"at": at.strftime("%Y-%m-%d %H:%M"), "text": text}
            for at, text in sorted(set(out), key=lambda x: x[0])[-MAX_CHANGES:]]


def collect(service, month: str) -> dict:
    """The report as data."""
    start, end = _bounds(month)
    blocked = _blocked(service, start, end)
    E = SentinelEvent
    logged = E.query.filter(E.appliance_id == service.appliance.id, E.ts < end).first() is not None
    return {"service": service.name, "key": service.key, "month": month,
            "title": start.strftime("%B %Y"),
            "from": start.strftime("%Y-%m-%d"), "to": (end - timedelta(seconds=1)).strftime("%Y-%m-%d"),
            "availability": availability(service, start, end),
            "blocked": blocked, "blocked_total": sum(b["count"] for b in blocked),
            "blocked_text": "" if blocked else (
                "No attack on this service was blocked." if logged else
                "SATOM does not store the attack log of this device, so it cannot count attacks."),
            "certificates": service_status.certificates(service),
            "changes": _changes(service, start, end)}


def pdf(data: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    from . import pdf_kit as K
    css, out = getSampleStyleSheet(), io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title="%s, %s" % (data["service"], data["title"]), author="SATOM")
    def text(value, style="BodyText"):
        return Paragraph(K.esc(value), css[style])
    def table(columns, rows):
        return K.table_flowable({"columns": columns, "rows": rows}, doc.width, css["BodyText"],
                                max_rows=200)
    body = [text(data["service"], "Title"), text("Report for %s (%s to %s, times in UTC)" % (
        data["title"], data["from"], data["to"])), Spacer(1, 5 * mm),
        text("Was the service on?", "Heading2"), text(data["availability"]["text"]),
        text("Attacks that were blocked", "Heading2")]
    body += [table(["Protection", "Requests"], [[b["type"], b["count"]] for b in data["blocked"]])] \
        if data["blocked"] else [text(data["blocked_text"])]
    body.append(text("Certificates", "Heading2"))
    body += [table(["Certificate", "Name", "Valid until", "Days left"],
                   [[c["name"], c["cn"], c["until"] or "unknown",
                     "unknown" if c["days"] is None else c["days"]] for c in data["certificates"]])] \
        if data["certificates"] else [text("SATOM knows no certificate of this service.")]
    body.append(text("Changes", "Heading2"))
    body += [table(["When (UTC)", "What"], [[c["at"], c["text"]] for c in data["changes"]])] \
        if data["changes"] else [text("Nothing was changed.")]
    doc.build(body)
    return out.getvalue()


def send_monthly(month: str = "", dry_run: bool = False) -> dict:
    """E-mail last month's report of every service to its owners' addresses.
    One message per address, with one PDF per service. A month is sent once."""
    from ..models import Appliance
    from . import email_service
    from . import service_requests as SR
    month = month or previous_month()
    out = {"month": month, "sent": 0, "failed": 0, "services": 0, "lines": []}
    if not email_service.is_configured():
        out["lines"].append("E-mail is not configured (Settings > Email & Alerts): nothing was sent.")
        return out
    done = (AppSetting.get(K_SENT) or "").split("|")
    already = set(done[1].split(",")) if done[0] == month and len(done) > 1 else set()
    boxes: dict = {}
    for ap in Appliance.query.filter(Appliance.kind.in_(tuple(service_owners.LOGICAL)),
                                     Appliance.maintenance.is_(False)):
        for name in sorted(service_owners.names_on(ap)):
            for email in service_owners.owner_emails(ap.id, name):
                boxes.setdefault(email, []).append(service_owners.Service(ap, name, "report"))
    for email, services in sorted(boxes.items()):
        if email in already:
            continue
        if dry_run:
            out["lines"].append("%s: %d service(s)" % (email, len(services)))
            continue
        files, lines = [], []
        for s in services:
            data = collect(s, month)
            lines.append("%s: %s %d attacks blocked." % (s.name, data["availability"]["text"],
                                                         data["blocked_total"]))
            files.append(("%s-%s.pdf" % (s.name, month), pdf(data)))
        res = SR.send_mail(email, "Your services in %s" % month, "\n".join(lines), attachments=files)
        out["services"] += len(services) if res["ok"] else 0
        out["sent" if res["ok"] else "failed"] += 1
        out["lines"].append("%s: %s" % (email, res["detail"]))
        if res["ok"]:
            already.add(email)
            AppSetting.set(K_SENT, "%s|%s" % (month, ",".join(sorted(already))))
    return out
