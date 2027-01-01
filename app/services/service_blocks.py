"""Why was this request blocked? -- for the person who runs the application.

:func:`find` looks for one blocked request of ONE service: first in the attack
log SATOM stored (``sentinel_event``), then in the device's own log, then in
FortiAnalyzer. :func:`explain` turns it into what the person may read: which
protection it was, in plain words, and what usually fixes it in the
application. Never: rule numbers, patterns, the text that matched (they tell an
attacker what to change) or an address the person did not type themselves.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta
from urllib.parse import unquote, urlsplit

from ..extensions import db
from ..models import Appliance
from ..models_sentinel import SentinelEvent
from ..models_service_owners import ServiceAnswer
from . import dns_tool, service_status
from .sentinel import normalize

logger = logging.getLogger(__name__)

AROUND = timedelta(minutes=15)
BACK = timedelta(hours=24)
LOG_FRESH_S = 15              # one read of a device's log per service
MAX_ROWS = 400


class BlockError(ValueError):
    """What is missing in the question, or why nobody could look."""


#: attack family -> (what stopped it, what usually fixes it in the application)
WORDS = {
    "sqli": ("Protection against database attacks (SQL injection)",
             "Part of the request looked like a database command. Send free text in the body of a "
             "POST request and encode special characters such as quotes. If the application really "
             "sends queries or filters written by hand, change them to named parameters."),
    "xss": ("Protection against scripts in requests (cross-site scripting)",
            "Part of the request looked like HTML or a script. Encode what people type before you "
            "send it. If the field is an editor that must send HTML, ask for an exception for that "
            "one field."),
    "rce": ("Protection against commands in requests",
            "Part of the request looked like a system command or program code. Do not send commands, "
            "templates or code in parameters."),
    "traversal": ("Protection against access to files outside the application",
                  "The address or a parameter pointed to a file by its path, for example with ../ in "
                  "it. Use an identifier instead of a file path."),
    "scanner": ("Protection against scanning tools",
                "The request looked like a tool that searches for weaknesses. If it is your own test "
                "or monitoring, tell the WAF team its address and the time."),
    "bot": ("Protection against automatic clients (bots)",
            "The client did not behave like a browser. If it is your own program, give it a clear "
            "User-Agent and tell the WAF team."),
    "dos": ("Limit on the number of requests",
            "Too many requests came from one address in a short time. Spread them out, or have the "
            "client wait and try again."),
    "bruteforce": ("Protection of the sign-in page",
                   "Too many sign-in attempts from one address. Wait a few minutes; check that no "
                   "program uses an old password."),
    "auth": ("Protection of sessions and cookies",
             "The session or a cookie did not match what the server had sent. Close the browser and "
             "sign in again. Do not change cookies in the application's own scripts."),
    "protocol": ("Check of the form of the request",
                 "The request broke a rule of the web protocol, or was larger, longer or of another "
                 "type than allowed here: a very long address, many parameters, an unusual method. "
                 "Check what the client sends."),
    "deserialization": ("Protection against prepared data objects",
                        "The data sent contained an object or an external reference. Send plain JSON "
                        "without type information, or XML without a document type."),
    "infoleak": ("Protection against leaking data",
                 "The ANSWER of your application contained something that must not go out, such as an "
                 "error with technical details or card numbers. Turn off detailed errors."),
}
#: Read from the log's own category when the family is "other".
MODULES = (
    ("geo", ("Block by country", "Requests from the country of this address are not allowed. If "
             "customers there need the application, ask the WAF team.")),
    ("reputation", ("List of addresses known for attacks", "The address of the client is on a list of "
                    "known attackers. It is often a shared or infected connection: try from another "
                    "network.")),
    ("ip list", ("List of blocked addresses", "The address of the client is blocked. Ask the WAF "
                 "team.")),
    ("file", ("Check of uploaded files", "The type, size or content of the file is not allowed. Check "
              "the file, or ask for an exception for the upload address.")),
    ("machine learning", ("Unusual request", "The request differs from what this application normally "
                          "receives. After a new version of the application this can be normal: tell "
                          "the WAF team what changed.")),
    ("cors", ("Check of requests from other sites", "Another site's page called the application. Add "
              "that site to the ones allowed.")),
    ("json", ("Check of the data format", "The JSON sent is not valid or is larger than allowed.")),
    ("xml", ("Check of the data format", "The XML sent is not valid or is larger than allowed.")),
    ("api", ("Check of the API description", "The call does not match the description of the API: "
             "path, method or a field.")),
)
OTHER = ("Another protection of the web application firewall",
         "SATOM has no plain explanation for this one. Send the WAF team the time and the address of "
         "the page.")


def _path(url) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    if "://" not in text and not text.startswith("/"):
        text = "//" + text
    return unquote(urlsplit(text).path or "/")


def _reference(text) -> str:
    from .attack_log import parse_reference
    try:
        return parse_reference(text).msg_id
    except ValueError:
        raise BlockError("This is not a reference SATOM knows. The block page shows it as "
                         "id-<name>-<number>; you can also type the number alone.")


def question(*, url="", client="", when=None, reference="") -> dict:
    """What the person typed, checked."""
    q = {"path": _path(url), "client": dns_tool.norm_ip(client), "when": None, "msg_id": ""}
    if str(client or "").strip() and not q["client"]:
        raise BlockError("The client address is not an IP address.")
    if str(reference or "").strip():
        # one entry only: an address typed next to it is not compared, so not repeated either
        q.update(msg_id=_reference(str(reference)), client="")
    elif not q["client"]:
        raise BlockError("Type the address of the client, or the reference of the block page.")
    text = str(when or "").strip()
    if text:
        try:
            at = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            raise BlockError("The time is not valid.")
        q["when"] = (at - at.utcoffset()).replace(tzinfo=None) if at.tzinfo else at
    return q


def _matches(ev, q, service) -> bool:
    if ev.policy != service.name:
        return False
    if q["msg_id"]:
        got = str((ev.raw or {}).get("msg_id") or "")
        return got.lstrip("0") == q["msg_id"].lstrip("0") and bool(got)
    if dns_tool.norm_ip(ev.src_ip) != q["client"]:
        return False
    if q["path"] and _path(ev.uri) != q["path"]:
        return False
    if q["when"]:
        return abs(ev.ts - q["when"]) <= AROUND
    return ev.ts >= datetime.utcnow() - BACK


def _best(events, q):
    """Blocked before only logged, then the closest in time."""
    at = q["when"] or datetime.utcnow()
    events = sorted(events, key=lambda e: (not normalize._action_blocked(e.action),
                                           abs((e.ts - at).total_seconds())))
    return events[0] if events else None


def _stored(service, q):
    E = SentinelEvent
    rows = E.query.filter(E.appliance_id == service.appliance.id, E.policy == service.name)
    if q["msg_id"]:
        rows = rows.filter(E.raw_json.like("%" + q["msg_id"].lstrip("0") + "%"))
    elif q["when"]:
        rows = rows.filter(E.ts.between(q["when"] - AROUND, q["when"] + AROUND))
    else:
        rows = rows.filter(E.ts >= datetime.utcnow() - BACK)
    return [e for e in rows.order_by(E.ts.desc()).limit(MAX_ROWS) if _matches(e, q, service)]


def _may_read_log(service) -> bool:
    row = service_status._row(service)
    if row is None:
        return False
    now = datetime.utcnow()
    ok = ServiceAnswer.query.filter(
        ServiceAnswer.id == row.id,
        db.or_(ServiceAnswer.log_read_at.is_(None),
               ServiceAnswer.log_read_at < now - timedelta(seconds=LOG_FRESH_S))).update(
        {"log_read_at": now}, synchronize_session=False)
    db.session.commit()
    return bool(ok)


def _device_rows(service, q) -> list:
    ap = service.appliance
    if ap.kind == "fortiadc":
        from . import adc_attack_log
        return adc_attack_log.recent(ap, limit=200)
    from . import attack_log
    if q["msg_id"]:
        return attack_log.search_by_msg_id(ap, q["msg_id"])
    since = (q["when"] - AROUND) if q["when"] else datetime.utcnow() - BACK
    return attack_log.rows_since(ap, int((since - datetime(1970, 1, 1)).total_seconds()))


def _faz_rows(service, q) -> list:
    """The same log where a FortiAnalyzer keeps it. A row counts only when it
    names this device and, if it names one, this ADOM of it: another team's
    policy there may have the same name."""
    from . import faz_logs
    ap, out = service.appliance, []
    start = (q["when"] - AROUND) if q["when"] else datetime.utcnow() - BACK
    end = (q["when"] + AROUND) if q["when"] else datetime.utcnow() + AROUND
    for faz in Appliance.query.filter_by(kind="fortianalyzer", maintenance=False):
        if not faz_logs.reachable(faz)[0]:
            continue
        # shortcut: the collector's own ADOM for FortiWeb / FortiADC, a setting when a site renames it
        rows, err = faz_logs.search(
            faz, adom="FortiWeb" if ap.kind == "fortiweb" else "FortiADC", logtype="attack",
            log_filter='policy="%s"' % service.name.replace('"', ""), start=start, end=end)
        if err:
            logger.info("why blocked: %s: %s", faz.name, err)
            continue
        out += [r for r in rows if isinstance(r, dict)
                and ap.name in (r.get("devname"), r.get("device_name"))
                and str(r.get("vd") or ap.vdom or "root") == (ap.vdom or "root")]
    return out


def find(service, q: dict) -> tuple:
    """``(event, source, notes)``. *event* is None when nothing matched."""
    got = _best(_stored(service, q), q)
    if got is not None:
        return got, "stored", []
    notes = []
    if service.appliance.maintenance:
        return None, "", ["The device is in maintenance, so SATOM only looked in its own copy."]
    if not _may_read_log(service):
        raise BlockError("SATOM read this log a moment ago. Try again in %d seconds." % LOG_FRESH_S)
    for source, read in (("device", _device_rows), ("fortianalyzer", _faz_rows)):
        try:
            events = [normalize.from_attack_log(service.appliance, r) for r in read(service, q)]
        except Exception as exc:  # noqa: BLE001 -- say it, and try the next place
            logger.info("why blocked: %s of %s: %s", source, service.appliance.name, exc)
            notes.append("The device's own log could not be read." if source == "device"
                         else "FortiAnalyzer could not be read.")
            continue
        got = _best([e for e in events if _matches(e, q, service)], q)
        if got is not None:
            return got, source, notes
    return None, "", notes


def not_found(service, notes) -> str:
    """The sentence for "nothing matched"; an unread log is not "not blocked"."""
    if notes:
        return ("SATOM cannot say whether this request was blocked on %s. %s Ask the WAF team." % (
            service.name, " ".join(notes)))
    return ("SATOM found no blocked request like this for %s. Check the address and the time; the "
            "request may also have been stopped somewhere else." % service.name)


def family_words(ev) -> tuple:
    """``(protection, fix)`` of one event."""
    if ev.attack_family in WORDS:
        return WORDS[ev.attack_family]
    raw = ev.raw or {}
    text = " ".join(str(raw.get(k) or "") for k in ("main_type", "sub_type")).lower()
    return next((w for key, w in MODULES if key in text), OTHER)


def explain(ev, q: dict) -> dict:
    """What the person reads."""
    protection, fix = family_words(ev)
    blocked = normalize._action_blocked(ev.action)
    ref = str((ev.raw or {}).get("msg_id") or "").lstrip("0")
    return {"blocked": blocked, "at": ev.ts.isoformat(timespec="seconds") + "Z",
            "protection": protection, "fix": fix,
            "what": ("The request was stopped." if blocked else
                     "The request was noticed but let through: this protection only writes it down."),
            "path": _path(ev.uri), "method": (ev.http_method or "").upper(),
            # only what the person typed and SATOM compared; with a reference it stays out
            "client": q["client"], "reference": ref}
