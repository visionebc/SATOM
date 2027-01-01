"""Everything that ends on a known day, in one list: licences and support
contracts, certificates, SATOM's own certificate and tokens, firmware support,
exceptions to review, and days without changes that are about to begin.

Pages and other modules call :func:`items`; it reads SATOM's database only. The
licence dates are read from the devices once a day (:func:`refresh_licences`).
What each product tells was measured on the lab units (2026-12-29): FortiWeb and
FortiGate over REST, FortiAnalyzer and FortiADC over SSH, FortiAuthenticator
nothing. A date nobody gives stays unknown."""
from __future__ import annotations

import logging
import re
import time
from datetime import date, datetime, timedelta, timezone

from flask_babel import gettext as _

from ..extensions import db
from ..models_prevent import ChangeFreeze, Expiry

_log = logging.getLogger(__name__)

STEPS = (60, 30, 14, 7, 1)
KINDS = ("licence", "certificate", "satom", "firmware", "exception", "freeze")
READ_EVERY = timedelta(hours=20)
#: Seconds one hourly round may spend on reading licences; the rest is next hour's.
BUDGET = 240

#: End of support per firmware line. Only dates with a public source; the
#: Fortinet page needs a login, so a product without a public source is unknown.
FORTINET_LIFECYCLE = "https://support.fortinet.com/Information/ProductLifeCycle.aspx"
FORTIOS_SOURCE = "https://endoflife.date/fortios"        # read 2026-12-29
END_OF_SUPPORT = {
    ("fortigate", "6.4"): ("2024-09-30", FORTIOS_SOURCE), ("fortigate", "7.0"): ("2025-09-30", FORTIOS_SOURCE),
    ("fortigate", "7.2"): ("2026-09-30", FORTIOS_SOURCE), ("fortigate", "7.4"): ("2028-11-11", FORTIOS_SOURCE),
    ("fortigate", "7.6"): ("2030-01-25", FORTIOS_SOURCE), ("fortigate", "8.0"): ("2030-10-21", FORTIOS_SOURCE),
}


# --------------------------------------------------------------------------- #
#  licences: read from the devices                                             #
# --------------------------------------------------------------------------- #
def _fortiweb(appliance) -> list[tuple]:
    client = appliance.build_client(timeout=20)
    resp = client._request("GET", "/api/v2.0/system/config.fortiguard", headers=client._headers())
    try:
        body = resp.json()
    except ValueError:
        body = {}
    res = body.get("results") if isinstance(body, dict) else None
    if resp.status_code != 200 or not isinstance(res, dict) or res.get("errcode"):
        raise RuntimeError("the device answered HTTP %s%s" % (
            resp.status_code, " (no valid licence)" if resp.status_code == 423 else ""))
    out = []
    for key, v in res.items():
        day = _day(v.get("expired")) if isinstance(v, dict) else None
        if day and day.year > 1970:
            name = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", re.sub(r"Service$", "", key))
            out.append((name[:1].upper() + name[1:], day))
    return out


def _fortigate(appliance) -> list[tuple]:
    body, error = appliance.build_client(timeout=20)._call("GET", "/api/v2/monitor/license/status")
    if error or not isinstance((body or {}).get("results"), dict):
        raise RuntimeError(str(error or "no answer"))
    out = []
    for key, v in body["results"].items():
        parts = {"": v, **(v.get("support") or {})} if isinstance(v, dict) and isinstance(
            v.get("support"), dict) else {"": v}
        for sub, part in parts.items():
            if isinstance(part, dict) and isinstance(part.get("expires"), (int, float)) and part["expires"] > 0:
                name = " ".join(x for x in (key.replace("_", " "), sub.replace("_", " ")) if x)
                out.append((name[:1].upper() + name[1:],
                            datetime.fromtimestamp(part["expires"], timezone.utc).date()))
    return out


def _fortianalyzer(appliance) -> list[tuple]:
    from . import ssh_ops
    text = ssh_ops.run_command(appliance, "diagnose license list")
    if not re.search(r"^\s*Name\s+Status\s+Expiry", text, re.M):
        raise RuntimeError("the list of licences was not understood")
    return [("%s (%s)" % (m[3].strip(), m[1]) if m[3].strip() else m[1], _day(m[2]))
            for m in re.finditer(r"^[ \t]*(\w+)[ \t]+\w.*?[ \t]+(\d{4}-\d\d-\d\d)[ \t]*(.*)$", text, re.M)]


def _fortiadc(appliance) -> list[tuple]:
    from . import ssh_ops
    text = ssh_ops.run_command(appliance, "get system status")
    line = re.search(r"^\s*(?:VM Registration|License Status)\s*:\s*(.+)$", text, re.M)
    if not line:
        raise RuntimeError("the licence line was not found")
    left = re.search(r"Expire in (\d+) days?(?:\s+(\d+) hours?)?", line.group(1))
    if not left:
        return []
    end = datetime.utcnow() + timedelta(days=int(left[1]), hours=int(left[2] or 0))
    return [("Trial licence" if "rial" in line.group(1) else "VM licence", end.date())]


READERS = {"fortiweb": _fortiweb, "fortigate": _fortigate, "fortianalyzer": _fortianalyzer,
           "fortiadc": _fortiadc}


def _day(value) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def read_licences(row) -> int:
    """Read one device and replace what was stored for it. Never raises: what went
    wrong is stored and the last dates stay. Returns the number of dates."""
    now, marker = datetime.utcnow(), "licence:%s:" % row.id
    head = Expiry.query.filter_by(key=marker).first() or Expiry(key=marker, kind="read", appliance_id=row.id)
    db.session.add(head)
    head.read_at = now
    reader = READERS.get(row.kind)
    try:
        if reader is None:
            head.note, found = "This product does not tell its licence dates over any interface SATOM uses.", []
        else:
            found = reader(row)
            head.note = "" if found else "The device reports no licence with an end date."
    except Exception as exc:  # noqa: BLE001 -- the reason is what the page shows
        head.note = ("Could not be read: %s" % (str(exc) or type(exc).__name__))[:300]
        db.session.commit()
        return 0
    old = {e.key: e for e in Expiry.query.filter_by(kind="licence", appliance_id=row.id)}
    for label, day in found:
        key = (marker + label)[:200]
        rec = old.pop(key, None)
        if rec is None:
            rec = Expiry(key=key, kind="licence", appliance_id=row.id)
            db.session.add(rec)
        elif rec.due and abs((rec.due - day).days) == 1 and row.kind == "fortiadc":
            day = rec.due                    # "14 days 5 hours" moves around midnight
        rec.label, rec.due, rec.read_at = label[:200], day, now
    for gone in old.values():
        db.session.delete(gone)
    db.session.commit()
    return len(found)


def refresh_licences(rows, *, force: bool = False) -> int:
    """Read the devices whose dates are older than a day. Returns how many."""
    from . import backup_coverage
    end, n = time.monotonic() + BUDGET, 0
    seen = {e.appliance_id: e.read_at for e in Expiry.query.filter_by(kind="read")}
    rows = sorted(backup_coverage.owners(rows), key=lambda r: seen.get(r.id) or datetime.min)
    for row in rows:
        at = seen.get(row.id)
        if time.monotonic() > end or (at and not force and datetime.utcnow() - at < READ_EVERY):
            continue
        read_licences(row)
        n += 1
    return n


# --------------------------------------------------------------------------- #
#  the list                                                                    #
# --------------------------------------------------------------------------- #
def firmware_support(row) -> tuple[str, date | None, str]:
    """``(line, end of support, source link)``; no date = unknown."""
    found = re.search(r"(\d+\.\d+)(?:\.\d+)?", row.firmware or "")
    line = found.group(1) if found else ""
    day, link = END_OF_SUPPORT.get((row.kind, line), (None, FORTINET_LIFECYCLE))
    return line, _day(day), link


def _item(kind, key, label, due, link, device="", appliance_id=None, note="") -> dict:
    days = (due - date.today()).days
    return {"kind": kind, "key": key, "label": label, "device": device, "appliance_id": appliance_id,
            "due": due, "days": days, "link": link, "note": note,
            "severity": "info" if kind == "freeze" else
            "danger" if days <= 7 else "warning" if days <= 30 else "info"}


def _devices(rows) -> list[dict]:
    from ..models import DeviceCertificate, ManagedCertificate, WppException
    from . import backup_coverage
    names = {r.id: r.name for r in rows}
    hosts = {r.id: (r.host, r.port) for r in rows}
    boxes = {r.id: r for r in backup_coverage.owners(rows)}
    out = []
    for e in Expiry.query.filter(Expiry.kind == "licence", Expiry.appliance_id.in_(list(boxes))):
        if e.due:
            out.append(_item("licence", e.key, e.label, e.due, "/appliances/%s" % e.appliance_id,
                             boxes[e.appliance_id].name, e.appliance_id))
    for r in boxes.values():
        line, day, link = firmware_support(r)
        if day:
            out.append(_item("firmware", "firmware:%s:%s" % (r.id, line), _("Firmware %(line)s: end of support", line=line),
                             day, link, r.name, r.id))
    seen, known = {}, set()
    for c in DeviceCertificate.query.filter(DeviceCertificate.appliance_id.in_(list(names)),
                                            DeviceCertificate.not_after.isnot(None)).order_by(DeviceCertificate.id):
        known.add((c.appliance_id, c.name))
        # One line per certificate and device, whatever its copies and ADOM rows.
        first = seen.setdefault((hosts[c.appliance_id], c.cn or c.name, c.not_after), (c, set()))
        first[1].update(c.bindings)
    for c, used in seen.values():
        out.append(_item("certificate", "devcert:%s" % c.id, c.cn or c.name, c.not_after.date(), "/cert-manager/",
                         names[c.appliance_id], c.appliance_id,
                         note=", ".join(sorted(used)[:5]) or _("not used by any service")))
    for m in ManagedCertificate.query.filter(ManagedCertificate.appliance_id.in_(list(names)),
                                             ManagedCertificate.status.in_(("active", "staged")),
                                             ManagedCertificate.expires_at.isnot(None)):
        if (m.appliance_id, m.name) not in known and m.archived_at is None:
            out.append(_item("certificate", "cert:%s" % m.id, m.name, m.expires_at.date(), "/cert-manager/",
                             names[m.appliance_id], m.appliance_id, note=", ".join(m.bound_policies[:5])))
    for x in WppException.query.filter(WppException.appliance_id.in_(list(names)), WppException.review_on.isnot(None)).order_by(WppException.id):
        out.append(_item("exception", "exception:%s" % x.id,
                         _("Exception to review: %(name)s", name=x.name or x.exc_type), x.review_on,
                         "/exception-review/", names[x.appliance_id], x.appliance_id))
    return out


def satom() -> list[dict]:
    """What belongs to SATOM and to no device."""
    from ..models_api_token import ApiToken
    from ..models_trust import TrustedCa
    from . import cert_service
    out = []
    try:
        end = _day(cert_service.current().get("not_after"))
        if end:
            out.append(_item("satom", "satom:cert", _("Certificate of SATOM's own web page"), end,
                             "/settings/#tab-security"))
    except Exception:  # noqa: BLE001 -- the alert engine reports an unreadable certificate
        _log.warning("own certificate not readable", exc_info=True)
    for t in ApiToken.query.filter(ApiToken.expires_at.isnot(None), ApiToken.revoked.is_(False)):
        if t.is_own:                # lives 7 days and is renewed by signing in: no news
            continue
        out.append(_item("satom", "token:%s" % t.id, _("API token: %(name)s", name=t.name), t.expires_at.date(),
                         "/api-tokens/"))
    for c in TrustedCa.query.filter(TrustedCa.enabled.is_(True), TrustedCa.not_after.isnot(None)):
        out.append(_item("satom", "ca:%s" % c.id, _("Trusted CA: %(name)s", name=c.name), c.not_after.date(),
                         "/settings/#tab-security"))
    return out


def freezes() -> list[dict]:
    rows = ChangeFreeze.query.filter(ChangeFreeze.cancelled_at.is_(None),
                                     ChangeFreeze.starts_at > datetime.utcnow())
    return [_item("freeze", "freeze:%s" % f.id, _("Days without changes begin: %(why)s", why=f.reason),
                  f.starts_at.date(), "/change-freeze/") for f in rows]


def items(appliance_ids=None, within_days: int | None = 60) -> list[dict]:
    """What ends within ``within_days`` (what is over already included), soonest
    first: ``[{kind, label, device, appliance_id, due, days, severity, link}]``.
    ``appliance_ids`` = only these devices; None = everything, SATOM's own too."""
    from ..models import Appliance
    q = Appliance.query
    if appliance_ids is not None:
        q = q.filter(Appliance.id.in_(list(appliance_ids)))
    out = _devices(q.all())
    if appliance_ids is None:
        out += satom()
        out += freezes()
    return sorted((i for i in out if within_days is None or i["days"] <= within_days),
                  key=lambda i: (i["due"], i["label"]))


def unknown(rows) -> list[dict]:
    """The devices whose licence or firmware date nobody told SATOM, and why."""
    from . import backup_coverage
    boxes = backup_coverage.owners(rows)
    heads = {e.appliance_id: e for e in Expiry.query.filter_by(kind="read")}
    dated = {e.appliance_id for e in Expiry.query.filter_by(kind="licence")}
    out = []
    for r in boxes:
        line, day, link = firmware_support(r)
        head = heads.get(r.id)
        licence = "" if r.id in dated and not (head and head.note) else (
            head.note if head else _("Not read yet."))
        if licence or not day:
            out.append({"row": r, "licence": licence, "read_at": head.read_at if head else None,
                        "line": "" if day else line or "?", "link": link})
    return out


# --------------------------------------------------------------------------- #
#  the notices: 60, 30, 14, 7 and 1 days, once each                            #
# --------------------------------------------------------------------------- #
def step_of(days: int) -> int | None:
    return min((s for s in STEPS if days <= s), default=None)


def notify() -> list[str]:
    """Tell the administrators about everything that reached its next step. The
    exceptions have their own notice (``exception_review``). Returns the keys."""
    from . import alerts, notifications
    marks = {e.key: e for e in Expiry.query.all()}
    news = []
    for i in items(within_days=STEPS[0]):
        step, rec = step_of(i["days"]), marks.get(i["key"])
        if i["kind"] == "exception":
            continue
        if rec is not None and rec.notified_due == i["due"] and rec.notified is not None and rec.notified <= step:
            continue
        if rec is None:
            rec = Expiry(key=i["key"][:200], kind="notice", appliance_id=i["appliance_id"])
            db.session.add(rec)
        first = rec.notified is None
        rec.notified, rec.notified_due = step, i["due"]
        if not (first and i["days"] < -30):      # over for a long time when SATOM first saw it: only on the page
            news.append(i)
    db.session.commit()
    if not news:
        return []
    lines = ["%s: %s%s (%s)" % (
        i["due"], i["label"], " on " + i["device"] if i["device"] else "",
        "in %d days" % i["days"] if i["days"] > 1 else "tomorrow" if i["days"] == 1 else
        "today" if i["days"] == 0 else "over") for i in news]
    body = "\n".join(lines[:15]) + ("\n... and %d more" % (len(lines) - 15) if len(lines) > 15 else "")
    notifications.push_many(alerts._admin_ids(), "Expiring soon: %d" % len(news), kind="warning", body=body,
                            link="/expiries/", product="global")
    if alerts.is_enabled() and alerts.recipients():
        from . import email_service
        email_service.send_email(alerts.recipients(), "[SATOM] Expiring soon: %d" % len(news), "\n".join(lines))
    return [i["key"] for i in news]
