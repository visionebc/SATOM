"""WAF exceptions with an end date: on its "review on" day somebody has to say
whether an exception is still needed. SATOM never removes one by itself."""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import date, datetime, timedelta

from flask_babel import gettext as _

from ..extensions import db
from ..models import WppException
from . import settings_store as store
from .audit import log_action

K_DAYS = "exceptions.review_days"
MAX_DAYS = 730


def default_days() -> int:
    """0 = new exceptions get no date."""
    raw = store.get_str(K_DAYS)
    try:
        return max(0, min(MAX_DAYS, int(raw))) if raw else 90
    except ValueError:
        return 90


def lets_through(exc_type: str) -> bool:
    """A custom signature is kept in the same table, but it blocks: there is
    nothing to review about it."""
    from . import wpp_exceptions
    return not wpp_exceptions.canonical_type(exc_type).startswith("custom_signature")


def default_date(today: date | None = None) -> date | None:
    days = default_days()
    return (today or date.today()) + timedelta(days=days) if days else None


# --------------------------------------------------------------------------- #
#  is it still used?                                                           #
# --------------------------------------------------------------------------- #
def _matcher(exc):
    """``(predicate over an event, what it looks for)``; None = nothing in this
    exception can be found in an attack log line."""
    p = exc.payload_dict
    ident = str(p.get("signature_id") or p.get("sub_class_id") or "").lstrip("0")
    paths = []
    for key, value in p.items():
        value = str(value or "").strip()
        if value.lstrip("^").startswith("/") and key != "cookie-path":
            regex = "REGEX" in str(p.get("operator") or "").upper() or "regular" in (
                p.get("request-type"), p.get("url-type"), p.get("request-url-type"))
            try:
                paths.append(re.compile(value if regex else re.escape(value)))
            except re.error:
                paths.append(re.compile(re.escape(value)))
    ips = {str(p[k]).split("/")[0].strip() for k in ("ip", "source-ip", "client-ip", "ip-range")
           if p.get(k) and "-" not in str(p[k])}
    if not (ident or paths or ips):
        return None

    def match(ev) -> bool:
        if ident and not (ev.signature_id or "").lstrip("0").startswith(
                ident if p.get("signature_id") else ident.rstrip("0")):
            return False
        if paths and not any(r.search(ev.uri or "") for r in paths):
            return False
        return not ips or ev.src_ip in ips
    return match


#: Attack log lines read per exception.
MAX_EVENTS = 20000


def hits(exc, since: datetime | None = None) -> dict:
    """What the stored attack log says about ``exc`` since it was made or last
    kept: ``{since, logged, matches, last, known}``. ``known`` False = the log
    cannot answer (no line of this device, or nothing in it to look for)."""
    from ..models_sentinel import SentinelEvent as E
    since = since or exc.created_at
    q = E.query.filter(E.appliance_id == exc.appliance_id, E.ts >= since)
    if exc.policy_names:
        q = q.filter(E.policy.in_(exc.policy_names))
    match = _matcher(exc)
    out = {"since": since, "logged": 0, "matches": 0, "last": None, "known": False}
    for ev in q.order_by(E.ts.desc()).limit(MAX_EVENTS):
        out["logged"] += ev.count or 1
        if match and match(ev):
            out["matches"] += ev.count or 1
            out["last"] = out["last"] or ev.ts
    out["known"] = bool(match and out["logged"])
    return out


def hits_text(h: dict) -> str:
    """The device does not log what an exception lets through, and the reader has
    to know that before he believes a zero."""
    since = h["since"].strftime("%Y-%m-%d") if h["since"] else "?"
    if not h["known"]:
        return _("The attack log SATOM keeps cannot say it: no lines for these services since %(day)s, or nothing "
                 "in the exception to look for.", day=since)
    if h["matches"]:
        return _("%(n)s attack log lines since %(day)s match it, the last on %(last)s: it is still used.",
                 n=h["matches"], day=since, last=h["last"].strftime("%Y-%m-%d"))
    return _("No attack log line since %(day)s matches it. A device does not log what an exception lets through, "
             "so this alone does not prove that it is unused.", day=since)


# --------------------------------------------------------------------------- #
#  the three answers, and the bulk one                                         #
# --------------------------------------------------------------------------- #
def set_date(exc, on: date, reason: str, by: str) -> None:
    """"Still needed": a new date and the reason."""
    reason = (reason or "").strip()
    if not reason:
        raise ValueError(_("Write why it is still needed."))
    if not date.today() < on <= date.today() + timedelta(days=MAX_DAYS):
        raise ValueError(_("Choose a date between tomorrow and two years from now."))
    before = exc.review_on
    exc.review_on, exc.review_note, exc.review_notified = on, reason[:500], None
    db.session.commit()
    log_action("wpp_exception.review", target="wpp_exception:%s" % exc.id, extra={
        "answer": "still needed", "by": by, "from": str(before or ""), "to": str(on), "reason": reason[:500]})


def give_dates(rows, on: date, by: str) -> int:
    """A date for every exception that has none."""
    if not date.today() < on <= date.today() + timedelta(days=MAX_DAYS):
        raise ValueError(_("Choose a date between tomorrow and two years from now."))
    rows = [r for r in rows if r.review_on is None and lets_through(r.exc_type)]
    for r in rows:
        r.review_on = on
    db.session.commit()
    if rows:
        log_action("wpp_exception.review", target="%d exceptions" % len(rows), extra={
            "answer": "date given", "by": by, "to": str(on), "ids": [r.id for r in rows][:200]})
    return len(rows)


# --------------------------------------------------------------------------- #
#  the notice                                                                  #
# --------------------------------------------------------------------------- #
def _team() -> list:
    """Who can act on a FortiWeb exception: the profiles that may change it."""
    from ..models import User
    from .product_scope import adoms_of
    return [u for u in User.query.filter_by(is_active=True).all()
            if u.can("config_write") and u.can("protection.view")
            and (adoms_of(u) is None or "fortiweb" in adoms_of(u))]


def notify_due(today: date | None = None) -> list[int]:
    """Tell the author and the WAF team once about each exception whose day has
    come. Returns the ids. One notice per person, not one per exception."""
    from ..models import Appliance
    from . import notifications
    from .product_scope import adoms_of, device_scope_of, reachable_appliance_ids
    today = today or date.today()
    due = [e for e in WppException.query.filter(WppException.review_on <= today).order_by(WppException.id)
           if e.review_notified != e.review_on]
    if not due:
        return []
    names = {a.id: a.name for a in Appliance.query.with_entities(Appliance.id, Appliance.name)}
    lines = {e.id: "%s on %s (by %s): %s" % (e.name or e.exc_type, names.get(e.appliance_id, "?"),
                                              e.author or "unknown", hits_text(hits(e))) for e in due}
    for e in due:                       # first the mark: a failure below must not repeat the notice for ever
        e.review_notified = e.review_on
    db.session.commit()
    todo: dict = defaultdict(list)
    from ..models import User
    team = {u.id: u for u in _team()}
    authors = {u.username: u for u in User.query.filter(User.username.in_({e.author for e in due if e.author}))
               if u.is_active}
    for e in due:
        for u in {**team, **({authors[e.author].id: authors[e.author]} if e.author in authors else {})}.values():
            ids = reachable_appliance_ids(adoms_of(u), device_scope_of(u))
            if ids is None or e.appliance_id in ids:
                todo[u.id].append(e.id)
    for uid, ids in todo.items():
        notifications.push(uid, "WAF exceptions to review: %d" % len(ids), kind="warning", product="fortiweb",
                           body="\n".join(lines[i] for i in ids[:10]) +
                                ("\n... and %d more" % (len(ids) - 10) if len(ids) > 10 else ""),
                           link="/exception-review/")
    return [e.id for e in due]
