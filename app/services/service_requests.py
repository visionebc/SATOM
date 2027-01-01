"""What the owner of a service asks the WAF team for, and the team's answer.

Three kinds, one list (Operations > Requests from owners):

* ``exception``    a request of theirs was blocked. Approving creates a DRAFT
                   with the exception engine (``attack_carveout`` +
                   ``wpp_exceptions``); it reaches the device the normal way.
* ``new_service``  a form. Approving creates nothing: the values are offered to
                   the app ``spo-fortiweb``, already filled in.
* ``certificate``  "please renew this certificate". Told to the team once.

A request always names a service of the person's own list (the caller got it
from ``service_owners.resolve``). The evidence of a block is read again here,
from the log: nothing the browser sends is evidence.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from datetime import datetime

from ..extensions import db
from ..models import Appliance, User
from ..models_service_owners import ServiceRequest
from . import dns_tool, notifications
from .audit import log_action

logger = logging.getLogger(__name__)

LINK = "/service-requests/"
MAX_OPEN = 20                          # open requests of one person
SPO_APP = "spo-fortiweb"
STATE_WORDS = {"open": "Waiting for the WAF team", "approved": "Approved",
               "rejected": "Rejected"}
KIND_WORDS = {"exception": "Exception", "new_service": "New service",
              "certificate": "Certificate renewal"}


class RequestError(ValueError):
    """Why nothing was sent, in words for the page."""


# -- telling people ------------------------------------------------------------ #
def team_ids() -> list:
    """The people who can decide: console users with ``config_write``."""
    return [u.id for u in User.query.filter_by(is_active=True)
            if not u.is_apps_only and u.can("config_write")]


def send_mail(to, subject: str, body: str, **kw) -> dict:
    """An e-mail to *to* and to nobody else ("" = none is sent: the sender's
    default recipients are the administrators, not the owner)."""
    from . import email_service
    to = email_service.parse_recipients(to)
    if not to or not email_service.is_configured():
        return {"ok": False, "detail": "no address, or e-mail is not configured"}
    return email_service.send_email(to, subject, body, **kw)


def _tell_team(row) -> None:
    notifications.push_many(
        team_ids(), "Request from an owner — %s" % row.title, kind="info", link=LINK,
        body="%s asks: %s" % (row.username, row.title),
        product=_product(row))


def _product(row):
    ap = db.session.get(Appliance, row.appliance_id) if row.appliance_id else None
    return ap.kind if ap is not None else "global"


def _tell_person(row) -> None:
    text = "%s: %s.%s" % (row.title, STATE_WORDS[row.state],
                          " " + row.answer if row.answer else "")
    user = db.session.get(User, row.user_id) if row.user_id else None
    if user is not None and not user.is_apps_only:
        notifications.push(user.id, "Your request was %s — %s" % (row.state, row.title),
                           kind="success" if row.state == "approved" else "warning", body=text)
    if row.email:
        send_mail(row.email, "Your request was %s: %s" % (row.state, row.title), text)


# -- asking --------------------------------------------------------------------- #
def _text(value, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def email_of(value) -> str:
    from . import email_service
    text = str(value or "").strip()
    got = email_service.parse_recipients(text)
    if text and (got != [text] or "@" not in text):
        raise RequestError("Type one e-mail address, or leave it empty.")
    return got[0][:255] if got else ""


def _create(user, kind: str, *, title: str, reason: str, email: str, payload: dict,
            service=None, open_key: str = "") -> ServiceRequest:
    mine = ServiceRequest.query.filter_by(user_id=user.id, state="open")
    if open_key:
        same = ServiceRequest.query.filter_by(open_key=open_key).first()
        if same is not None:
            raise RequestError("This was already asked on %s. The WAF team has it." %
                               same.created_at.strftime("%Y-%m-%d"))
    if mine.count() >= MAX_OPEN:
        raise RequestError("You have %d open requests. Wait for an answer first." % MAX_OPEN)
    row = ServiceRequest(
        kind=kind, title=title[:300], reason=reason, email=email, user_id=user.id,
        username=user.username, payload_json=json.dumps(payload), open_key=open_key or None,
        appliance_id=service.appliance.id if service else None,
        service=service.name if service else "")
    db.session.add(row)
    try:
        db.session.commit()
    except Exception:  # noqa: BLE001 -- the same request, sent twice at once
        db.session.rollback()
        raise RequestError("This was already asked. The WAF team has it.")
    log_action("service.request.%s" % kind, target=row.title, appliance_id=row.appliance_id,
               extra={"request": row.id, "by": user.username, "service": row.service})
    _tell_team(row)
    return row


def ask_exception(user, service, q: dict, reason: str, email: str = "") -> ServiceRequest:
    """*q* is ``service_blocks.question``: the block is found again here."""
    from . import service_blocks as SB
    reason = str(reason or "").strip()[:2000]
    if len(reason) < 15:
        raise RequestError("Say why the application needs this request (a sentence).")
    ev, _source, notes = SB.find(service, q)
    if ev is None:
        raise RequestError(SB.not_found(service, notes))
    if not SB.normalize._action_blocked(ev.action):
        raise RequestError("This request was not blocked, so it needs no exception.")
    raw = {k: v for k, v in (ev.raw or {}).items() if k not in ("detail", "except_url")
           and isinstance(v, (str, int, float))}
    what = SB.explain(ev, q)
    ref = what["reference"] or "%s %s" % (ev.src_ip, ev.ts.isoformat(timespec="seconds"))
    return _create(user, "exception", service=service, reason=reason, email=email_of(email),
                   title="%s: allow %s %s" % (service.name, what["method"], what["path"]),
                   payload={"row": raw, "protection": what["protection"], "at": what["at"],
                            "source": ev.source},
                   open_key=("exception:%d:%s:%s" % (service.appliance.id, service.name, ref))[:400])


def ask_certificate(user, service, name: str, email: str = "") -> ServiceRequest:
    from . import service_status
    cert = next((c for c in service_status.certificates(service) if c["name"] == name), None)
    if cert is None:
        raise RequestError("Your service has no such certificate.")
    return _create(user, "certificate", service=service, email=email_of(email),
                   reason="", payload={"certificate": name, "until": cert["until"], "cn": cert["cn"]},
                   title="%s: renew the certificate %s" % (service.name, name),
                   open_key=("certificate:%d:%s" % (service.appliance.id, name))[:400])


_NAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
CERTIFICATES = {"new": "issue", "none": "none"}


def _port(value) -> int:
    text = str(value or "").strip()
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise RequestError("%s is not a port (1 to 65535)." % (text[:20] or "Empty"))
    return int(text)


def servers_of(text) -> list:
    """``192.0.2.5:8080, 192.0.2.6:8080`` -> the same, checked."""
    out = []
    for part in [p for p in re.split(r"[\s,;]+", str(text or "")) if p][:33]:
        host, _sep, port = part.rpartition(":")
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            raise RequestError("%s is not address:port, for example 192.0.2.10:8080." % part[:60])
        out.append("%s:%d" % ("[%s]" % ip if ip.version == 6 else ip, _port(port)))
    if not out:
        raise RequestError("Write at least one server, for example 192.0.2.10:8080.")
    if len(out) > 32:
        raise RequestError("32 servers is the most here.")
    return list(dict.fromkeys(out))


def ask_service(user, form: dict) -> ServiceRequest:
    name = str(form.get("name") or "").strip().rstrip(".").lower()
    if not _NAME.match(name):
        raise RequestError("Type the full name of the service, for example shop.example.com.")
    cert = str(form.get("certificate") or "new")
    if cert not in CERTIFICATES:
        raise RequestError("Choose if the service needs a certificate.")
    wanted = str(form.get("date") or "").strip()
    if wanted:
        try:
            wanted = datetime.strptime(wanted[:10], "%Y-%m-%d").strftime("%Y-%m-%d")
        except ValueError:
            raise RequestError("The date is not valid.")
        if wanted < datetime.utcnow().strftime("%Y-%m-%d"):
            raise RequestError("The date is in the past.")
    payload = {"name": name, "port": _port(form.get("port") or 443), "certificate": cert,
               "servers": servers_of(form.get("servers")), "date": wanted,
               "contact": _text(form.get("contact"), 200)}
    if not payload["contact"]:
        raise RequestError("Write who the team can talk to.")
    return _create(user, "new_service", payload=payload, email=email_of(form.get("email")),
                   reason=str(form.get("reason") or "").strip()[:2000],
                   title="New service %s" % name, open_key="new_service:%s" % name)


# -- what the person sees --------------------------------------------------------- #
def public(row: ServiceRequest) -> dict:
    out = {"id": row.id, "kind": KIND_WORDS.get(row.kind, row.kind), "title": row.title,
           "state": row.state, "state_text": STATE_WORDS.get(row.state, row.state),
           "asked": row.created_at.isoformat(timespec="minutes") + "Z", "reason": row.reason,
           "answer": row.answer,
           "decided": row.decided_at.isoformat(timespec="minutes") + "Z" if row.decided_at else ""}
    if row.kind == "exception" and row.state == "approved":
        out["state_text"] = "Approved. The WAF team puts it on the device"
    return out


def of_person(user, kind: str = "") -> list:
    q = ServiceRequest.query.filter_by(user_id=user.id)
    if kind:
        q = q.filter_by(kind=kind)
    return [public(r) for r in q.order_by(ServiceRequest.id.desc()).limit(50)]


# -- deciding ----------------------------------------------------------------------- #
def visible(appliance_ids):
    """The requests of the devices the reader sees, and those for a new
    service, which has no device yet. One whose device left SATOM is in the
    audit only: nothing says any more who could see that device."""
    R = ServiceRequest
    return R.query.filter(db.or_(R.appliance_id.in_(list(appliance_ids) or [-1]),
                                 db.and_(R.appliance_id.is_(None), R.kind == "new_service")))


def proposal(row: ServiceRequest) -> dict:
    """Which exception the engine would write for this block, without asking
    the device: ``{types, exc_type, payload, errors}``."""
    from . import attack_carveout as AC
    ap = db.session.get(Appliance, row.appliance_id) if row.appliance_id else None
    if ap is None or ap.kind != "fortiweb":
        return {"types": [], "exc_type": "", "payload": {}, "errors": []}
    log = row.payload.get("row") or {}
    types = AC.suggest_types(log)[:4]
    return dict(draft(log, types[0]["exc_type"]) if types else {"payload": {}, "errors": []},
                types=types, exc_type=types[0]["exc_type"] if types else "")


def draft(log: dict, exc_type: str) -> dict:
    from . import attack_carveout as AC
    built = AC.build(log, exc_type, AC.recommend(log, exc_type)["picked"])
    return {"payload": built["payload"], "errors": built["errors"]}


def _claim(row, state: str, by: str, answer: str) -> None:
    """One decision per request, whoever is first."""
    n = ServiceRequest.query.filter_by(id=row.id, state="open").update(
        {"state": state, "decided_by": by[:64], "decided_at": datetime.utcnow(),
         "answer": answer, "open_key": None}, synchronize_session=False)
    db.session.commit()
    db.session.refresh(row)
    if not n:
        raise RequestError("Somebody already answered this request.")


def reject(row, *, by: str, answer: str) -> None:
    answer = str(answer or "").strip()[:2000]
    if not answer:
        raise RequestError("Write the reason: the person reads it.")
    _claim(row, "rejected", by, answer)
    log_action("service.request.reject", target=row.title, appliance_id=row.appliance_id,
               extra={"request": row.id, "answer": answer})
    _tell_person(row)


def approve(row, *, by: str, answer: str = "", exc_type: str = "") -> ServiceRequest:
    exc = None
    if row.state != "open":
        raise RequestError("Somebody already answered this request.")
    if row.kind == "exception":
        wpp, payload = _checked_draft(row, exc_type)
        _claim(row, "approved", by, str(answer or "").strip()[:2000])
        if payload is not None:
            from . import wpp_exceptions
            log = row.payload.get("row") or {}
            exc = wpp_exceptions.add(
                row.appliance_id, wpp_mkey=wpp, exc_type=exc_type, payload=payload,
                name="request-%d" % row.id, author=by, policies=[row.service],
                reason=("Asked by %s (attack log entry %s): %s" % (
                    row.username, log.get("msg_id") or "?", row.reason))[:500])
            row.exception_id = exc.id
            db.session.commit()
    else:
        _claim(row, "approved", by, str(answer or "").strip()[:2000])
    log_action("service.request.approve", target=row.title, appliance_id=row.appliance_id,
               extra={"request": row.id, "exception": exc.id if exc else None,
                      "answer": row.answer})
    _tell_person(row)
    return row


def _checked_draft(row, exc_type: str) -> tuple:
    """``(profile, payload)``; payload None = this product has no exception
    engine in SATOM. Refuses a profile other services use too."""
    from . import attack_carveout as AC
    from . import wpp_scope
    ap = db.session.get(Appliance, row.appliance_id) if row.appliance_id else None
    if ap is None:
        raise RequestError("The device is no longer in SATOM.")
    if ap.kind != "fortiweb":
        return "", None
    log = row.payload.get("row") or {}
    if exc_type not in [t["exc_type"] for t in AC.suggest_types(log)]:
        raise RequestError("Choose one of the proposed exceptions.")
    got = draft(log, exc_type)
    if got["errors"]:
        raise RequestError(" ".join(got["errors"]))
    bound, err = wpp_scope.bindings(ap)
    wpp = bound.get(row.service, "")
    if not err and not wpp:
        raise RequestError("%s has no protection profile on the device." % row.service)
    scope = wpp_scope.check(ap, wpp, row.service, binding_map=bound, device_error=err)
    if scope.needs_clone:
        raise RequestError(" ".join(scope.reasons()) + " Use Attack search with the entry %s: it "
                           "gives this service its own copy of the profile first." % (
                               str(log.get("msg_id") or "").lstrip("0") or "of the log"))
    return wpp, got["payload"]


def spo_inputs(row: ServiceRequest) -> dict:
    """The form of the app ``spo-fortiweb``, filled in from the request."""
    p = row.payload
    return {"dns_name": p.get("name", ""), "port": str(p.get("port") or 443),
            "backends": ", ".join(p.get("servers") or []), "pool_mode": "new",
            "cert_mode": CERTIFICATES.get(p.get("certificate"), "issue")}
