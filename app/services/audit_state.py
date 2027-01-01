"""What was wrong last time -- so a scheduled audit tells people only what is new.

The audits of Plugin Studio (``studio_audit``: URLs, DNS names, tokens, old TLS,
FortiGate rules) run on a schedule and mostly find what they found yesterday.
Each one gives its findings as *states*: ``{"key", "state": ok | wrong | unknown,
"say"}``. :func:`settle` compares them with the ones kept in the app's own data
store (:data:`COLUMNS`) and answers what became wrong and what is right again.

* Only a SCHEDULED run keeps the states and sends a message, once per change: a
  person who tries the audit by hand must not make tomorrow's alarm silent.
* ``unknown`` (not reached, not readable) is no change: the last known state stays.
* The first scheduled run has nothing to compare with: one message with the count.
* The message goes out BEFORE the states are kept: if it cannot be sent, the next
  run finds the same change and tries again.
"""
from __future__ import annotations

from datetime import datetime

from . import studio_flow as F

#: The columns of the store an app gives this module (key, type).
COLUMNS = (("scope", "text"), ("key", "text"), ("state", "text"), ("say", "text"),
           ("since", "text"), ("checked", "text"))
STATES = ("ok", "wrong", "unknown")
#: Lines of a message; the run page has them all.
MAX_LINES = 20
#: The row that says a scope was checked: a check that found nothing is a memory too.
CHECKED = "*"


def now_text() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M")


def store(slug: str):
    from . import studio_store as SS
    st = SS.get(str(slug or "").strip())
    if st is None:
        raise F.FlowError("data store %r does not exist" % slug)
    return st


def compare(saved: dict, states: list) -> dict:
    """Pure: ``{"new", "fixed", "rows"}``. *saved* is
    ``{key: {"state", "say", "since", "checked"}}``; ``rows`` is what to keep."""
    now = now_text()
    out = {"new": [], "fixed": [], "rows": []}
    seen = set()
    for s in states:
        key = str(s["key"])
        if key in seen:
            continue
        seen.add(key)
        old = saved.get(key)
        state, say = s["state"], str(s.get("say") or "")
        if state not in STATES:
            raise F.FlowError("%r is not a state" % state)
        if state == "unknown":
            if old:
                out["rows"].append(dict(old, key=key))
            continue
        same = bool(old) and old["state"] == state
        out["rows"].append({"key": key, "state": state, "say": say, "checked": now,
                            "since": old["since"] if same else now})
        if state == "wrong" and not same:
            out["new"].append({"key": key, "say": say})
        elif state == "ok" and old and old["state"] == "wrong":
            out["fixed"].append({"key": key, "say": old["say"]})
    # what is no longer in the list at all (a service that was deleted)
    out["fixed"] += [{"key": k, "say": "no longer there"} for k, o in saved.items()
                     if k not in seen and o["state"] == "wrong"]
    return out


def saved_states(st, scope: str) -> dict:
    from . import studio_store as SS
    rows = SS.query(st, {"scope": scope}, limit=SS.MAX_QUERY_LIMIT)
    return {r["key"]: {k: r.get(k) or "" for k in ("state", "say", "since", "checked")}
            for r in rows}


def settle(ctx, slug: str, scope: str, states: list, title: str) -> dict:
    """Compare, and on an armed scheduled run tell people and keep the states.
    ``{"new", "fixed", "first", "last", "since", "note"}``."""
    from . import studio_store as SS
    st = store(slug)
    saved = saved_states(st, scope)
    last = saved.pop(CHECKED, {}).get("checked", "")
    res = compare(saved, states)
    out = {"new": res["new"], "fixed": res["fixed"], "first": not last, "last": last,
           "since": {r["key"]: r["since"] for r in res["rows"]}}
    if not (ctx.unattended and ctx.armed):
        if not last:
            out["new"] = []
        out["note"] = ("Compared with the scheduled check of %s UTC: %d new, %d right again."
                       % (last, len(res["new"]), len(res["fixed"])) if last else
                       "No scheduled check has run yet, so there is nothing to compare with.")
        return out
    out["note"] = "Compared with the last check: %d new, %d right again." % (
        len(res["new"]), len(res["fixed"]))
    if res["new"]:
        out["note"] += " " + alarm(ctx, title, res["new"], first=not last)
    # One commit for the whole scope: gone keys leave, the rest is written.
    gone = [k for k in saved if k not in {r["key"] for r in res["rows"]}]
    for k in gone:
        SS.delete_where(st, {"scope": scope, "key": k})
    done = {"key": CHECKED, "state": "ok", "say": "", "since": "", "checked": now_text()}
    SS.upsert_many(st, [dict(r, scope=scope) for r in res["rows"] + [done]], ["scope", "key"],
                   ctx.user)
    return out


def alarm(ctx, title: str, items: list, *, first: bool = False, lead: str = "") -> str:
    """One message to the administrators' bell, the owner's bell and the alert
    e-mail addresses. Raises when nobody at all could be told."""
    from . import alerts, email_service, notifications as notify
    lines = ["- %s: %s" % (i["key"], i["say"]) if i.get("say") else "- %s" % i["key"]
             for i in items[:MAX_LINES]]
    if len(items) > MAX_LINES:
        lines.append("... and %d more on the run page" % (len(items) - MAX_LINES))
    head = "%s: %d %s" % (title, len(items), "found by the first check" if first else "new")
    body = "\n".join(([lead] if lead else []) + lines)
    ids = set(alerts._admin_ids())
    if getattr(ctx.user_obj, "id", None):
        ids.add(ctx.user_obj.id)
    link = "/apps/runs/%d" % ctx.run_id if ctx.run_id else None
    rang = notify.push_many(ids, head, kind=notify.Notification.KIND_WARNING, body=body[:1500],
                            link=link)
    said = ["the bell of %d people" % rang] if rang else []
    to = alerts.recipients()
    if to:
        res = email_service.send_email(to, head, body) or {}
        said.append("%d e-mail address(es)" % len(to) if res.get("ok") else
                    "e-mail failed (%s)" % (res.get("detail") or "no reason given"))
        if not rang and not res.get("ok"):
            raise F.FlowError("the alarm reached nobody: %s" % said[-1])
    elif not rang:
        raise F.FlowError("the alarm reached nobody: no administrator and no alert address")
    return "Told: %s." % ", ".join(said)
