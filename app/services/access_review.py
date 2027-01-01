"""Access review: does everybody in this group still need to be in it?

A CAMPAIGN is the member list of one group (a FortiAuthenticator group or a
SATOM user group) on the day it starts, one responsible person and a date. That
person says for each member "stays" or "goes", with a reason, and signs. The
signed report cannot be changed; its fingerprint is written to the audit log.

SATOM removes nobody. The report ends with the list of people to remove, for
whoever does that on the system the group belongs to.

Kept in one data store of the app: ``rec`` = ``review`` (one row each) or
``member`` (one row per member of a review). :data:`COLUMNS` is its shape.
"""
from __future__ import annotations

import hashlib
import json
from datetime import date, datetime, timedelta

from . import studio_flow as F

COLUMNS = ("rec", "campaign", "kind", "group_id", "group_name", "responsible", "status",
           "started_by", "started_at", "due", "signed_by", "signed_at", "statement",
           "fingerprint", "reminded", "member", "facts", "answer", "reason", "on_date",
           "answered_by", "answered_at")
STAYS, GOES = "stays", "goes"
#: Days before the date, then once a week after it.
REMIND_BEFORE, REMIND_EVERY = (7, 1), 7
#: Starting a review, and answering in place of the responsible person.
MANAGE = "user_manage"


def _now() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M")


def _all(st, rec: str, **where) -> list[dict]:
    from . import studio_store as SS
    return SS.query(st, dict(where, rec=rec), limit=SS.MAX_QUERY_LIMIT)


def campaign(st, cid: str) -> dict:
    c = next(iter(_all(st, "review", campaign=str(cid or "").strip())), None)
    if c is None:
        raise F.FlowError("there is no access review %r" % cid)
    return c


def may_answer(user, c: dict) -> bool:
    return bool(user is not None and (user.username == c["responsible"] or user.can(MANAGE)))


def check_responsible(username: str):
    from ..models import User
    u = User.query.filter_by(username=str(username or "").strip()).first()
    if u is None or not u.is_active:
        raise F.FlowError("the responsible person %r is not an active SATOM user" % username)
    return u


def start(st, *, kind: str, group_id: str, group_name: str, members: list,
          responsible: str, days: int, by: str) -> dict:
    """*members* ``[{"member", "facts"}]``. One open review per group."""
    from . import studio_store as SS
    check_responsible(responsible)
    if not members:
        raise F.FlowError("group %s has no members: there is nothing to review" % group_name)
    if not 1 <= days <= 180:
        raise F.FlowError("the days to answer: 1 to 180")
    busy = _all(st, "review", kind=kind, group_id=group_id, status="open")
    if busy:
        raise F.FlowError("group %s already has an open review (%s, due %s)" % (
            group_name, busy[0]["campaign"], busy[0]["due"]))
    today = date.today()
    base = "AR-%s" % today.strftime("%Y%m%d")
    taken = {c["campaign"] for c in _all(st, "review")}
    n = 1
    while "%s-%d" % (base, n) in taken:
        n += 1
    cid = "%s-%d" % (base, n)
    # The members first: a review without its campaign row is invisible, one
    # without members could be signed empty.
    SS.insert_many(st, [{"rec": "member", "campaign": cid, "member": m["member"],
                         "facts": m.get("facts") or "", "answer": "", "reason": "", "on_date": "",
                         "answered_by": "", "answered_at": ""} for m in members], by)
    SS.insert_many(st, [{
        "rec": "review", "campaign": cid, "kind": kind, "group_id": group_id,
        "group_name": group_name, "responsible": responsible, "status": "open", "started_by": by, "started_at": _now(),
        "due": (today + timedelta(days=days)).isoformat(), "signed_by": "", "signed_at": "",
        "statement": "", "fingerprint": "", "reminded": ""}], by)
    return campaign(st, cid)


def decide(st, cid: str, answers, user) -> int:
    """*answers* ``[{"member", "answer", "reason", "date"}]``: all or none."""
    from . import studio_store as SS
    c = campaign(st, cid)
    if c["status"] != "open":
        raise F.FlowError("review %s is signed: it cannot be changed" % cid)
    if not may_answer(user, c):
        raise F.FlowError("only %s, or an administrator of users, answers review %s" % (
            c["responsible"], cid))
    if not isinstance(answers, list) or not answers:
        raise F.FlowError("no answer was given")
    have = {i["member"] for i in _all(st, "member", campaign=cid)}
    new = []
    for a in answers:
        a = a if isinstance(a, dict) else {}
        member, answer = str(a.get("member") or ""), str(a.get("answer") or "")
        reason, on = str(a.get("reason") or "").strip()[:500], str(a.get("date") or "").strip()
        if member not in have:
            raise F.FlowError("%r is not in review %s" % (member, cid))
        if answer not in (STAYS, GOES):
            raise F.FlowError("%s: the answer is %s or %s" % (member, STAYS, GOES))
        if not reason:
            raise F.FlowError("%s: write the reason" % member)
        try:
            on = date.fromisoformat(on or date.today().isoformat()).isoformat()
        except ValueError:
            raise F.FlowError("%s: the date %r is not YYYY-MM-DD" % (member, on)) from None
        new.append({"rec": "member", "campaign": cid, "member": member, "answer": answer,
                    "reason": reason, "on_date": on, "answered_by": user.username, "answered_at": _now()})
    SS.upsert_many(st, new, ["rec", "campaign", "member"], user.username)
    return len(new)


def rows(st, cid: str) -> list[dict]:
    got = sorted(_all(st, "member", campaign=cid), key=lambda i: i["member"].lower())
    return [{"Member": i["member"], "Account": i["facts"], "Answer": i["answer"] or "open",
             "Reason": i["reason"], "From / until": i["on_date"],
             "Answered by": "%s, %s UTC" % (i["answered_by"], i["answered_at"])
             if i["answered_by"] else ""} for i in got]


def fingerprint(c: dict, table: list) -> str:
    body = [c["campaign"], c["group_name"], c["responsible"], c["started_at"], c["signed_by"],
            c["signed_at"], c["statement"], table]
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def sign(st, cid: str, statement: str, user) -> dict:
    from . import studio_store as SS
    c = campaign(st, cid)
    if c["status"] != "open":
        raise F.FlowError("review %s was signed on %s" % (cid, c["signed_at"]))
    if not may_answer(user, c):
        raise F.FlowError("only %s, or an administrator of users, signs review %s" % (
            c["responsible"], cid))
    table = rows(st, cid)
    left = [r["Member"] for r in table if r["Answer"] == "open"]
    if left:
        raise F.FlowError("%d member(s) have no answer yet: %s" % (len(left),
                                                                  ", ".join(left[:10])))
    c.update(status="signed", signed_by=user.username, signed_at=_now(),
             statement=str(statement or "").strip()[:1000])
    c["fingerprint"] = fingerprint(c, table)
    SS.update(st, c["_id"], {k: c[k] for k in (
        "status", "signed_by", "signed_at", "statement", "fingerprint")}, user.username)
    return c


def overview(st, user) -> list[dict]:
    """The reviews this person started, answers or administers, open ones first."""
    counts: dict = {}
    for i in _all(st, "member"):
        n = counts.setdefault(i["campaign"], [0, 0, 0])
        n[0] += 1
        n[1] += bool(i["answer"])
        n[2] += i["answer"] == GOES
    out = []
    for c in _all(st, "review"):
        if not (may_answer(user, c) or c["started_by"] == getattr(user, "username", "")):
            continue
        n = counts.get(c["campaign"], [0, 0, 0])
        late = c["status"] == "open" and c["due"] < date.today().isoformat()
        out.append({"_may_answer": c["status"] == "open" and may_answer(user, c),
                    "Review": c["campaign"], "Group": c["group_name"],
                    "Status": "overdue" if late else c["status"], "Due": c["due"],
                    "Responsible": c["responsible"], "Answered": "%d of %d" % (n[1], n[0]),
                    "To remove": n[2], "Signed": "%s, %s UTC" % (c["signed_by"], c["signed_at"])
                    if c["signed_by"] else ""})
    out.sort(key=lambda r: r["Review"], reverse=True)
    out.sort(key=lambda r: r["Status"] == "signed")
    return out


def reminder_due(c: dict, today: date) -> bool:
    """Is a reminder to be sent today? (7 and 1 days before, then every week.)"""
    if c["status"] != "open":
        return False
    left = (date.fromisoformat(c["due"]) - today).days
    sent = date.fromisoformat(c["reminded"]) if c.get("reminded") else None
    if left >= 0:
        # the first run on or after the mark sends it, also if a day was missed
        mark = next((m for m in sorted(REMIND_BEFORE) if left <= m), None)
        return mark is not None and (
            sent is None or (date.fromisoformat(c["due"]) - sent).days > mark)
    return sent is None or (today - sent).days >= REMIND_EVERY or sent <= date.fromisoformat(
        c["due"])


def remind(st, by: str, *, link: str = "", today: date | None = None) -> list[str]:
    """Bell of the responsible person; after the date also of the administrators."""
    from . import alerts, notifications as notify, studio_store as SS
    today = today or date.today()
    said = []
    for c in _all(st, "review", status="open"):
        if not reminder_due(c, today):
            continue
        left = sum(1 for i in _all(st, "member", campaign=c["campaign"]) if not i["answer"])
        late = c["due"] < today.isoformat()
        from ..models import User
        u = User.query.filter_by(username=c["responsible"]).first()
        ids = {u.id} if u is not None and u.is_active else set()
        if late or not ids:
            ids |= set(alerts._admin_ids())
        title = "Access review %s %s" % (c["campaign"], "is overdue" if late else
                                         "is due on %s" % c["due"])
        body = "Group %s: %d member(s) without an answer. Responsible: %s." % (
            c["group_name"], left, c["responsible"])
        if left == 0:
            body = "Group %s: every member has an answer; the review is not signed yet. " \
                   "Responsible: %s." % (c["group_name"], c["responsible"])
        if notify.push_many(ids, title, body=body, link=link or None):
            SS.update(st, c["_id"], {"reminded": today.isoformat()}, by)
            said.append("%s: %s" % (c["campaign"], title.split(c["campaign"] + " ")[1]))
    return said
