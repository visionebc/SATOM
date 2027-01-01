"""FortiWeb machine learning in Sentinel: what each model knows, what it detected,
and what a person decided about it.

FortiWeb learns; SATOM reviews. Nothing here trains or scores anything.

Facts measured on FortiWeb 8.0.8 that shape this module:

* **"Running" does not mean "protecting".** While FortiWeb rebuilds a parameter's
  model its own pages keep saying Running, and the model gives no opinion on any
  request. ``anomalydetection.testsample`` tells them apart: a model in use
  answers, one that is not answers ``(null)``. That is ``answers`` below. An automatic
  rebuild may not end; the FortiWeb's own "Rebuild" of the parameter learns it again from
  zero, gives it new ids and drops its exceptions.
* **Raising the strictness value does not silence a value the threat models call an
  attack**, not even at 10. The fix for a false positive is FortiWeb's own "Create
  exception" on the attack log: the value becomes an additional sample.
* **That exception rebuilds the parameter's model and lets similar values pass**: after
  ``1' or 1=1 --``, ``1' or 2=2 --`` is normal too, while UNION SELECT, XSS and command
  injection are still detected. The page says so before the button is pressed.

A render reads the last stored reading; only the two jobs talk to an appliance.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from urllib.parse import quote, unquote

from ...models import Appliance, db
from ...models_sentinel import SentinelEvent, SentinelIncident
from .. import jobs, settings_store as store
from ..secret_scan import redact
from . import normalize

ML_TYPE = "Machine Learning"
K_STATE = "sentinel.ml.state.%d"
#: ``arg_learn_stat`` as the FortiWeb GUI names it.
STATES = {0: "None", 1: "Collecting", 2: "Building", 3: "Testing", 4: "Running",
          5: "Discarded", 6: "Backtesting", 7: "Unconfirmed"}
RUNNING = 4
ATTACK, FALSE_POSITIVE = "attack", "false_positive"
VALUE_MAX = 700             # the limit of the FortiWeb dialog
MAX_PROBES = 200            # shortcut: parameters probed per appliance; raise it if a site has more
_API = "/api/v2.0/"


class MLError(RuntimeError):
    """The appliance did not give, or did not take, what was asked."""


# --------------------------------------------------------------------------- #
#  learning state                                                               #
# --------------------------------------------------------------------------- #
def _get(client, path: str):
    r = client.api_call("GET", _API + path)
    try:
        # FortiWeb 8.0.8 puts uninitialised bytes after an additional sample: not always UTF-8.
        body = json.loads(r.content.decode("utf-8", "replace"), strict=False)
    except ValueError:
        raise MLError("HTTP %s without JSON on %s" % (r.status_code, path.split("?")[0])) from None
    if r.status_code != 200 or not isinstance(body, dict) or "results" not in body:
        raise MLError("%s: %s" % (path.split("?")[0], str(body)[:160]))
    return body["results"]


def _answers(client, mkey, db_id, arg_id) -> bool:
    """Whether the model in use gives an opinion (see the module docstring)."""
    r = client.api_call("GET", _API + "machine_learning/anomalydetection.testsample"
                        "?mkey=%s&db_id=%s&arg_id=%s&sample_name=1" % (mkey, db_id, arg_id))
    try:
        return "detection_result" in ((r.json() or {}).get("results") or {})
    except (ValueError, AttributeError):
        return False


def read_state(client) -> dict:
    """Every machine learning policy of one FortiWeb, down to each parameter."""
    names = {str(p.get("policy-id")): p.get("name") for p in _get(client, "cmdb/server-policy/policy")
             if isinstance(p, dict)}
    probes, policies = 0, []
    for pol in _get(client, "cmdb/waf/machine-learning-policy"):
        mkey, pid = str(pol["id"]), str(pol.get("policy-id") or "")
        row = {"mkey": mkey, "policy_id": pid, "policy": names.get(pid) or "",
               "action": pol.get("action-anomaly") or "", "strictness": pol.get("anomaly-detection-threshold"),
               "threat_models": (pol.get("svm-model") or "").split(), "domains": []}
        if not row["policy"]:
            row["error"] = "no server policy uses it"
            policies.append(row)
            continue
        for dom in _get(client, "machine_learning/policy.getdomaininfo?policy_name="
                        + quote(row["policy"], safe="")):
            q = ("domain=%s&db_id=%s&db_name=%s" % (
                quote(dom["domain_name"], safe=""), dom["db_id"], quote(dom["db_name"], safe="")))
            urls: dict = {}
            stack = list((_get(client, "machine_learning/policy.treejson?%s&policy_name=%s" % (
                q, quote(row["policy"], safe="")))).get("treeData") or [])
            while stack:
                node = stack.pop()
                urls[node.get("url_id")] = node.get("path") or ""
                stack += node.get("nodes") or []
            args = []
            for a in _get(client, "machine_learning/policy.args_para?mkey=%s&policy_id=%s&%s"
                          "&hmm_sample_level=%s" % (mkey, pid, q, dom.get("hmm_sample_level", 0))
                          ).get("treeData") or []:
                stat = int(a.get("arg_learn_stat") or 0)
                answers = None
                if stat == RUNNING and probes < MAX_PROBES:
                    probes += 1
                    answers = _answers(client, mkey, dom["db_id"], a["id"])
                args.append({"arg_id": a["id"], "url_id": a["url_id"], "name": a.get("label") or "",
                             "url": urls.get(a["url_id"]) or "", "state": stat,
                             "samples": a.get("arg_sample_cnt") or 0, "answers": answers})
            row["domains"].append({"name": dom["domain_name"], "db_id": dom["db_id"],
                                   "db_name": dom["db_name"], "args": args})
        policies.append(row)
    return {"at": datetime.utcnow().isoformat(timespec="seconds"), "ok": True, "policies": policies}


def refresh(appliance) -> dict:
    """Read one appliance and keep the reading. A failure is kept too, beside its reason."""
    from ...clients import client_for
    try:
        state = read_state(client_for(appliance))
    except Exception as exc:  # noqa: BLE001 - what went wrong is the reading
        state = {**(state_of(appliance.id) or {"policies": []}), "ok": False,
                 "error": ("%s: %s" % (type(exc).__name__, exc))[:300],
                 "tried_at": datetime.utcnow().isoformat(timespec="seconds")}
    store.set_str(K_STATE % appliance.id, json.dumps(state))
    return state


def state_of(appliance_id: int) -> dict | None:
    return store.get_json(K_STATE % appliance_id, None)


def is_stale(appliance_id: int, hours: int = 24) -> bool:
    """No attempt in the last ``hours``."""
    st = state_of(appliance_id) or {}
    last = st.get("tried_at") or st.get("at") or ""
    return last < (datetime.utcnow() - timedelta(hours=hours)).isoformat(timespec="seconds")


def names(event) -> bool:
    """Whether the last reading knows this detection's parameter (a rebuild gives it new ids)."""
    return bool(_argument(event)["name"])


def summary(state: dict | None) -> dict:
    """Counts for one appliance: parameters protected, blind (Running, no answer), learning."""
    args = [a for p in (state or {}).get("policies") or [] for d in p["domains"] for a in d["args"]]
    return {"parameters": len(args),
            "protected": sum(a["state"] == RUNNING and a["answers"] is True for a in args),
            "blind": sum(a["state"] == RUNNING and a["answers"] is False for a in args),
            "learning": sum(a["state"] in (1, 2, 3, 6, 7) for a in args),
            "discarded": sum(a["state"] == 5 for a in args)}


def refresh_job(flask_app, appliance_ids: list, *, by: str = "") -> dict:
    job = jobs.create_job("sentinel_ml_state", "Machine learning state - %d FortiWeb(s)"
                          % len(appliance_ids), by=by, meta={"appliances": appliance_ids})

    def worker(app, jid):
        with app.app_context():
            failed = []
            for i, aid in enumerate(appliance_ids):
                jobs.checkpoint(jid)
                ap = db.session.get(Appliance, aid)
                if ap is None:
                    continue
                jobs.set_progress(jid, int(i * 100 / len(appliance_ids)), ap.name)
                state = refresh(ap)
                if not state["ok"]:
                    failed.append("%s: %s" % (ap.name, state["error"]))
            if failed:
                jobs.finish_error(jid, "; ".join(failed)[:1000])
            else:
                jobs.finish_success(jid, message="%d FortiWeb(s) read" % len(appliance_ids))

    jobs.run_async(flask_app, job["id"], worker)
    return job


# --------------------------------------------------------------------------- #
#  detections                                                                   #
# --------------------------------------------------------------------------- #
def _is_ml():
    # ``raw_json`` is json.dumps of the log row: one spelling, and ``ts`` bounds the scan.
    return SentinelEvent.raw_json.contains('"main_type": "%s"' % ML_TYPE)


def value_in(url: str, name: str) -> str:
    """The parameter's value as the attack log wrote the request line; "" when it is not there
    (a POST body is never in the log)."""
    if not name:
        return ""
    m = re.search(r"[?&]%s(?:%%3D|=)(.*?)(?=&[^&=%%]*(?:%%3D|=)|$)" % re.escape(name), url or "", re.I | re.S)
    return unquote(m.group(1)) if m else ""


def _argument(event) -> dict:
    """Which parameter a detection is about, from the ids in the row and the last reading."""
    raw = event.raw
    ids = {k: str(raw.get(k) or "") for k in ("ml_domain_index", "ml_url_dbid", "ml_arg_dbid")}
    for pol in (state_of(event.appliance_id or 0) or {}).get("policies") or []:
        for dom in pol["domains"]:
            for a in dom["args"]:
                if (pol["policy"], str(dom["db_id"]), str(a["url_id"]), str(a["arg_id"])) == (
                        event.policy, ids["ml_domain_index"], ids["ml_url_dbid"], ids["ml_arg_dbid"]):
                    return {**ids, "name": a["name"], "url": a["url"], "answers": a["answers"],
                                "mkey": pol["mkey"], "db_name": dom["db_name"]}
    return {**ids, "name": "", "url": "", "answers": None}


def detections(appliance_ids: list, *, days: int = 30, limit: int = 200, incident_id: int = 0) -> list:
    """Newest machine learning detections (of one incident when given), each with
    ``only_ml``: no signature or other check logged the same request."""
    if not appliance_ids:
        return []
    since = datetime.utcnow() - timedelta(days=days)
    base = SentinelEvent.query.filter(SentinelEvent.appliance_id.in_(appliance_ids),
                                      SentinelEvent.ts >= since)
    mine = [SentinelEvent.incident_id == incident_id] if incident_id else []
    rows = base.filter(_is_ml(), *mine).order_by(SentinelEvent.ts.desc(), SentinelEvent.id.desc()).limit(limit).all()
    if not rows:
        return []
    seen = {(d, s, u, t) for d, s, u, t in base.filter(
        ~_is_ml(), SentinelEvent.src_ip.in_({r.src_ip for r in rows}),
        SentinelEvent.ts >= rows[-1].ts).with_entities(
            SentinelEvent.appliance_id, SentinelEvent.src_ip, SentinelEvent.uri, SentinelEvent.ts)}
    out = []
    for r in rows:
        arg = _argument(r)
        out.append({"event": r, "arg": arg, "value": value_in(r.uri, arg["name"]),
                    "threat": normalize._signature(r.raw).removeprefix("Machine Learning: "),
                    "can_teach": bool(arg["name"]) and (r.raw.get("sub_type") or "").startswith("Anomaly"),
                    "only_ml": (r.appliance_id, r.src_ip, r.uri, r.ts) not in seen})
    return out


def age_minutes(state: dict) -> int | None:
    """How old a reading is; None when there is none."""
    at = state.get("at")
    return int((datetime.utcnow() - datetime.fromisoformat(at)).total_seconds() // 60) if at else None


def protects(arg: dict) -> str:
    """Whether a parameter's model guards it now: "yes", "no", or "unknown" (not probed)."""
    if arg["state"] != RUNNING:
        return "no"
    return {True: "yes", False: "no"}.get(arg["answers"], "unknown")


def incidents_with(ids: list) -> set:
    """Which of these incidents hold a machine learning detection."""
    if not ids:
        return set()
    return {i for (i,) in db.session.query(SentinelEvent.incident_id).filter(
        SentinelEvent.incident_id.in_(ids), _is_ml()).distinct()}


def for_incident(inc) -> dict:
    """What Sentinel's model is told about the machine learning part of an incident; {} when
    there is none. ``client_values`` is text the client sent: redacted, cut and few."""
    found = detections([inc.appliance_id], incident_id=inc.id) if inc.id and inc.appliance_id else []
    if not found:
        return {}
    state = state_of(inc.appliance_id) or {}
    known = {(str(a["url_id"]), str(a["arg_id"]), str(d["db_id"]), p["policy"]): (a, p)
             for p in state.get("policies") or [] for d in p["domains"] for a in d["args"]}
    params: dict = {}
    verdicts = {"attack": 0, "false_positive": 0, "not_reviewed": 0}
    for d in found:
        a = d["arg"]
        verdicts[d["event"].verdict or "not_reviewed"] += 1
        row = params.setdefault((a["name"], a["url"]), {
            "parameter": a["name"] or "unknown", "url": a["url"], "detections": 0,
            "threats": [], "client_values": []})
        arg, pol = known.get((a["ml_url_dbid"], a["ml_arg_dbid"], a["ml_domain_index"],
                              d["event"].policy), (None, None))
        if arg:
            row.update(samples_learned=arg["samples"], model_protects_now=protects(arg),
                       fortiweb_action=pol["action"])
        row["detections"] += 1
        value = redact(d["value"] or d["event"].uri)[:160]
        if d["threat"] not in row["threats"]:
            row["threats"].append(d["threat"])
        if value and value not in row["client_values"] and len(row["client_values"]) < 3:
            row["client_values"].append(value)
    return {"detections": len(found), "seen_only_by_machine_learning": sum(d["only_ml"] for d in found),
            "operator_verdicts": verdicts, "models_read_at": state.get("at") or "never",
            "parameters": sorted(params.values(), key=lambda p: -p["detections"])[:5]}


# --------------------------------------------------------------------------- #
#  the verdict                                                                  #
# --------------------------------------------------------------------------- #
def judge(event, verdict: str, *, by: str) -> bool:
    """Record what a person decided. Returns True when that closed the incident: every
    event of it is a machine learning detection somebody called a false positive."""
    from . import incident
    if verdict not in (ATTACK, FALSE_POSITIVE):
        raise ValueError("unknown verdict")
    event.verdict, event.verdict_by, event.verdict_at, event.verdict_sent = (
        verdict, by[:120], datetime.utcnow(), False)
    inc = db.session.get(SentinelIncident, event.incident_id) if event.incident_id else None
    closed = False
    if inc is not None:
        incident.timeline_add(inc, "decision", "%s marked a machine learning detection as %s: %s" % (
            by, verdict.replace("_", " "), event.signature))
        live = (SentinelIncident.STATUS_OPEN, SentinelIncident.STATUS_VERIFYING)
        if verdict == FALSE_POSITIVE and inc.status in live and not SentinelEvent.query.filter(
                SentinelEvent.incident_id == inc.id,
                SentinelEvent.verdict != FALSE_POSITIVE).count():
            incident.close(inc, SentinelIncident.STATUS_FALSE_POSITIVE, by=by,
                           note="Every event is a machine learning false positive.",
                           fp_reason="noisy_signature")
            closed = True
    db.session.commit()
    return closed


def teach(client, event, value: str) -> str:
    """FortiWeb's own "Create exception" for this detection, then a re-read.

    Raises MLError unless the value is on the appliance afterwards. Idempotent: a value
    that is already there is not sent again (each one rebuilds the model).
    """
    arg = _argument(event)
    if not arg["name"]:
        raise MLError("the parameter is not in the last reading of this FortiWeb")
    path = ("machine_learning/policy.getarganormaly?domain_id=%s&db_name=%s&arg_id=%s&url_id=%s"
            "&mkey=%s&policy_name=%s" % (
                arg["ml_domain_index"], quote(arg["db_name"], safe=""), arg["ml_arg_dbid"],
                arg["ml_url_dbid"], arg["mkey"], quote(event.policy, safe="")))

    def there() -> bool:
        # The stray bytes after the value change on every read; now and then one is a quote.
        for tries_left in (2, 1, 0):
            try:
                kept = _get(client, path).get("args_additional_data") or []
                break
            except MLError:
                if not tries_left:
                    raise
        return any(str(s.get("value") or "").startswith(value) and len(str(s["value"])) <= len(value) + 4
                   for s in kept)

    if there():
        return "already there"
    r = client.api_call("POST", _API + "waf/ml.exception", {
        "ml_domain_index": arg["ml_domain_index"], "ml_arg_dbid": arg["ml_arg_dbid"],
        "ml_url_dbid": arg["ml_url_dbid"], "value": value, "policy": event.policy, "action": 1,
        "sub_type": event.raw.get("sub_type")})
    if r.status_code != 200 or not there():
        raise MLError("FortiWeb did not keep the value (HTTP %s: %s)" % (r.status_code, r.text[:160]))
    return "added"


def teach_job(flask_app, event_id: int, value: str, *, by: str = "") -> dict:
    event = db.session.get(SentinelEvent, event_id)
    job = jobs.create_job("sentinel_ml_exception", "Machine learning exception - %s / %s" % (
        event.device, event.policy), by=by, cancelable=False, meta={"event": event_id})

    def worker(app, jid):
        from ...clients import client_for
        from .. import audit
        with app.app_context():
            ev = db.session.get(SentinelEvent, event_id)
            ap = db.session.get(Appliance, ev.appliance_id)
            jobs.set_progress(jid, 30, "Adding the value to %s" % ap.name)
            try:
                res = teach(client_for(ap), ev, value)
            except Exception as exc:  # noqa: BLE001 - reported on the job
                audit.log_action("sentinel.ml.exception", target=ap.name,
                                 detail="failed event=%s :: %s" % (event_id, str(exc)[:300]), username=by)
                jobs.finish_error(jid, str(exc)[:500])
                return
            audit.log_action("sentinel.ml.exception", target=ap.name, username=by,
                             detail="%s policy=%s event=%s value=%r" % (res, ev.policy, event_id, value[:200]))
            refresh(ap)
            jobs.finish_success(jid, message="Value %s. FortiWeb is rebuilding this parameter's "
                                "model; machine learning gives no opinion on it until that ends." % res)

    jobs.run_async(flask_app, job["id"], worker)
    return job
