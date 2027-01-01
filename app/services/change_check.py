"""The services of a device just before a change and just after it, and what got
worse in between. Read only, and never in the way: a picture that is not ready
in ``LIMIT`` seconds goes on without what is missing, and a fault here is only
noted.

FortiWeb server policies and FortiADC virtual servers. Whoever starts a change as
a job passes ``check=`` to ``jobs.run_async``; the scheduler calls :func:`around`
itself."""
from __future__ import annotations

import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from datetime import datetime, timedelta

from ..extensions import db
from ..models_prevent import ChangeCheck
from . import settings_store as store

_log = logging.getLogger(__name__)

K_ON = "change_check.on"
KINDS = ("fortiweb", "fortiadc")
#: Seconds one picture may take, all devices together.
LIMIT = 15
#: Services per device, the busiest first.
MAX_SERVICES = 20
#: A service that needs a moment after a change gets a second look.
SECOND_LOOK = 5
KEEP_DAYS = 180


def enabled() -> bool:
    return os.environ.get("SATOM_CHANGE_CHECK") != "off" and store.get_str(K_ON) != "0"


# --------------------------------------------------------------------------- #
#  one picture                                                                 #
# --------------------------------------------------------------------------- #
def _fortiweb(client, names) -> list[dict]:
    from .policy_health import hc_state
    rows, error = client.policy_status()
    if error:
        raise RuntimeError(str(error))
    out = []
    for r in rows or []:
        port = r.get("httpsPort") or r.get("httpPort")
        scheme = "https" if r.get("httpsPort") else "http"
        ip = str(r.get("vserver") or "").split("/")[0].strip()
        out.append({"service": str(r.get("name") or ""), "on": r.get("status") != "disable",
                    "url": "%s://%s:%s/" % (scheme, ip, port) if ip and port else "",
                    "sessions": int(r.get("sessionCount") or 0), "backends": {}})
    out = _busiest(out, names)
    for s in out:
        members, error = client.policy_health(s["service"]) if s["on"] else ([], None)
        for m in members or [] if not error else []:
            s["backends"]["%s:%s" % (m.get("ipDomainName") or m.get("ip"), m.get("port"))] = \
                hc_state(m.get("healthCheckStatus"))
    return out


def _fortiadc(client, names) -> list[dict]:
    from . import adc_ops
    out = []
    for r in adc_ops.vs_runtime(client):
        # shortcut: https is told from the port; read the client SSL profile when a
        # TLS service on another port has to be judged by its certificate.
        port = str(r.get("port") or "").split()[0] if r.get("port") else ""
        out.append({"service": r["name"], "on": r.get("status") != "disable", "sessions": r.get("sessions") or 0,
                    "url": "%s://%s:%s/" % ("https" if port in ("443", "8443") else "http", r["vserver"], port)
                    if r.get("vserver") and port else "",
                    "backends": {"%s:%s" % (m["server"], m["port"]): "na" if m["health"] == "disable" else
                                 "up" if m["up"] else "down" for m in r["members"]}})
    return _busiest(out, names)


def _busiest(rows, names) -> list[dict]:
    rows = [r for r in rows if r["service"] and (not names or r["service"] in names)]
    return sorted(rows, key=lambda r: (not r["on"], -r["sessions"], r["service"]))[:MAX_SERVICES]


def _knock(service: dict) -> None:
    """What a customer gets: does the address answer, with what, how fast, and
    which certificate. Without following redirects: they may lead elsewhere."""
    from . import service_probe, service_probes
    if not service["on"] or not service["url"]:
        return
    got = service_probe.probe_url(service["url"], timeout=4)
    if got.error.startswith(service_probe.REFUSED_PREFIX):
        return
    service.update(answers=got.ok, code=got.status, ms=got.elapsed_ms)
    if got.ok and service["url"].startswith("https"):
        host, port = service["url"][8:].rstrip("/").rsplit(":", 1)
        cert = service_probes.run("tls", {"host": host, "port": int(port), "verify_tls": False}, timeout=4).cert or {}
        service["cert"] = {"id": cert.get("sha256") or "", "name": cert.get("subject") or "",
                           "until": (cert.get("not_after") or "")[:10]}


def picture(appliances, names=None, limit: float = LIMIT) -> tuple[dict, list[str]]:
    """``({"<appliance id>:<service>": {...}}, [what could not be seen])``."""
    from flask import current_app
    app, end = current_app._get_current_object(), time.monotonic() + limit
    out, notes, clients = {}, [], {}
    for a in appliances:
        if a.kind not in KINDS:
            notes.append("%s: SATOM cannot look at the services of this product." % a.name)
            continue
        try:
            clients[a.id] = (a.name, a.kind, a.build_client(timeout=8))
        except Exception as exc:  # noqa: BLE001
            notes.append("%s: %s" % (a.name, exc))
    if not clients:
        return out, notes

    def read(kind, client):
        with app.app_context():
            return (_fortiweb if kind == "fortiweb" else _fortiadc)(client, names)
    pool = ThreadPoolExecutor(max_workers=16)
    try:
        asked = {pool.submit(read, kind, client): aid for aid, (_n, kind, client) in clients.items()}
        # Two thirds for the devices, the rest for the addresses.
        done, late = wait(asked, timeout=limit * 2 / 3)
        for f in late:
            notes.append("%s did not answer in time." % clients[asked[f]][0])
        for f in done:
            aid = asked[f]
            try:
                for s in f.result():
                    out["%s:%s" % (aid, s["service"])] = dict(s, device=clients[aid][0])
            except Exception as exc:  # noqa: BLE001
                notes.append("%s: %s" % (clients[aid][0], str(exc)[:200] or type(exc).__name__))
        knocks = [pool.submit(_knock, s) for s in out.values()]
        _done, late = wait(knocks, timeout=max(1.0, end - time.monotonic()))
        if late:
            notes.append("%d addresses were not tried in time." % len(late))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return {k: dict(v) for k, v in out.items()}, notes


# --------------------------------------------------------------------------- #
#  comparing                                                                   #
# --------------------------------------------------------------------------- #
def compare(before: dict, after: dict) -> tuple[list[dict], list[str]]:
    """``(what got worse, other differences worth reading)``. Only services seen
    both times are compared, and a service that is gone."""
    worse, other = [], []
    for key, b in before.items():
        aid, _sep, name = key.partition(":")
        a = after.get(key)

        def bad(what, was, now):
            worse.append({"appliance_id": int(aid), "device": b.get("device", ""), "service": name,
                          "what": what, "before": str(was), "after": str(now)})
        if a is None:
            if any(k.startswith(aid + ":") for k in after):
                bad("service", "there", "gone")
            continue
        if b["on"] and not a["on"]:
            bad("service", "on", "off")
            continue
        down = [n for n, state in b["backends"].items() if state == "up" and a["backends"].get(n) == "down"]
        for server in down:
            bad("server %s" % server, "up", "down")
        was, now = [list(x["backends"].values()).count("up") for x in (b, a)]
        if was and not now and not down:        # other servers than before, and none of them works
            bad("servers up", "%d of %d" % (was, len(b["backends"])), "0 of %d" % len(a["backends"]))
        if b.get("answers") and a.get("answers") is False:
            bad("address", "answers", "no answer")
        elif b.get("answers") and a.get("answers"):
            if a["code"] // 100 > max(3, b["code"] // 100):
                bad("HTTP code", b["code"], a["code"])
            if a["ms"] > 3 * b["ms"] and a["ms"] - b["ms"] > 1000:
                bad("answer time", "%d ms" % b["ms"], "%d ms" % a["ms"])
            cb, ca = b.get("cert") or {}, a.get("cert") or {}
            today = datetime.utcnow().date().isoformat()
            if cb.get("id") and ca.get("id") and cb["id"] != ca["id"]:
                if ca["until"] < today <= cb["until"]:
                    bad("certificate", "valid until %s" % cb["until"], "expired on %s" % ca["until"])
                else:
                    other.append("%s on %s serves another certificate: %s until %s (before: %s until %s)." % (
                        name, b.get("device", ""), ca["name"], ca["until"], cb["name"], cb["until"]))
        if b["sessions"] >= 20 and a["sessions"] == 0:
            bad("sessions", b["sessions"], 0)
    return worse, other


def _unseen(before: dict, after: dict) -> tuple[bool, list[str]]:
    """``(was anything comparable, services SATOM cannot vouch for)``. No server
    known to be up and no answer to SATOM before the change: that such a service
    looks the same after it says nothing."""
    blind = []
    judged = False
    for key, b in before.items():
        if not b["on"] or key not in after:
            continue
        if "up" in b["backends"].values() or (b.get("answers") and "answers" in after[key]):
            judged = True
        else:
            blind.append("%s (%s)" % (b["service"], b.get("device", "")))
    return judged, blind


# --------------------------------------------------------------------------- #
#  before and after                                                            #
# --------------------------------------------------------------------------- #
def before(ids, *, source: str, title: str = "", names=None, job_id: str | None = None,
           change_request_id: int | None = None, by: str = "", started=None) -> int | None:
    """Take the first picture of the devices ``ids``. Returns the id for
    :func:`after`; None = switched off or no device SATOM can look at. Never raises."""
    try:
        if not enabled():
            return None
        from ..models import Appliance
        appliances = Appliance.query.filter(Appliance.id.in_([int(i) for i in ids if i]),
                                            Appliance.maintenance.is_(False)).all()
        if not any(a.kind in KINDS for a in appliances):
            return None
        if started:
            started()
        seen, notes = picture(appliances, names)
        rec = ChangeCheck(source=source, title=title[:300], job_id=job_id, change_request_id=change_request_id,
                          by=by[:64], appliance_ids=[a.id for a in appliances], before=seen,
                          note="\n".join(notes)[:2000])
        db.session.add(rec)
        db.session.commit()
        return rec.id
    except Exception:  # noqa: BLE001 -- looking must never stop a change
        _log.exception("change check: the picture before")
        db.session.rollback()
        return None


def after(check_id: int | None, names=None) -> ChangeCheck | None:
    """Take the second picture, compare, store, and tell when something got worse.
    Never raises."""
    if check_id is None:
        return None
    try:
        from ..models import Appliance
        rec = db.session.get(ChangeCheck, check_id)
        rows = Appliance.query.filter(Appliance.id.in_(rec.appliance_ids or [])).all()
        seen, notes = picture(rows, names)
        worse, other = compare(rec.before or {}, seen)
        if worse:
            time.sleep(SECOND_LOOK)
            seen, notes = picture(rows, names)
            worse, other = compare(rec.before or {}, seen)
        rec.after, rec.worse, rec.finished_at = seen, worse, datetime.utcnow()
        judged, blind = _unseen(rec.before or {}, seen)
        rec.state = "worse" if worse else "same" if judged else "unknown"
        if blind:
            other.append("SATOM could not see before the change whether these work (no server known to be up, no "
                         "answer to SATOM), so it cannot say it now: %s." % ", ".join(blind))
        rec.note = "\n".join(dict.fromkeys([*(rec.note or "").splitlines(), *notes, *other]))[:4000]
        db.session.commit()
        if worse:
            _tell(rec)
        ChangeCheck.query.filter(ChangeCheck.created_at < datetime.utcnow() - timedelta(days=KEEP_DAYS)).delete()
        db.session.commit()
        return rec
    except Exception:  # noqa: BLE001
        _log.exception("change check %s: the picture after", check_id)
        db.session.rollback()
        return None


def line(w: dict) -> str:
    return "%s on %s: %s %s, before %s" % (w["service"], w["device"], w["what"], w["after"], w["before"])


def _tell(rec) -> None:
    """The person who made the change, and the administrators."""
    from ..models import Appliance, User
    from . import alerts, notifications
    ids = set(alerts._admin_ids())
    author = User.query.filter_by(username=rec.by).first() if rec.by else None
    if author is not None:
        ids.add(author.id)
    first = db.session.get(Appliance, rec.worse[0]["appliance_id"])
    notifications.push_many(ids, "Worse after a change — %s" % (rec.title or rec.source), kind="danger",
                            body="\n".join(line(w) for w in rec.worse[:8]) +
                                 "\nOpen it to undo the change or to see what else changed.",
                            link="/change-checks/%s" % rec.id, product=first.kind if first else "global")


@contextmanager
def around(ids, **kw):
    """The change runs inside. The second picture is taken when it failed too:
    half a change can break a service."""
    names = kw.get("names")
    check_id = before(ids, **kw)
    try:
        yield check_id
    finally:
        after(check_id, names)


def of(*, job_id: str | None = None, change_request_id: int | None = None) -> list[ChangeCheck]:
    q = ChangeCheck.query
    q = q.filter_by(job_id=job_id) if job_id else q.filter_by(change_request_id=change_request_id)
    return q.order_by(ChangeCheck.id.desc()).limit(20).all()
