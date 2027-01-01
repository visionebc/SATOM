"""SATOM Sentinel — the console.

Four pages, and the split between them is the product's argument made visible:

* ``/sentinel/`` — the live picture: open incidents, pipeline health, baseline
  coverage, mirror freshness, and the honest state of the response engine.
* ``/sentinel/incident/<id>`` — ONE incident: timeline, evidence table, the
  time-aligned charts, the AI narrative clearly labelled as a model's opinion,
  and every gate that refused an action with its reason.
* ``/sentinel/context`` — trusted sources, maintenance windows, topology and
  the border map. The operator's levers over false positives.
* ``/sentinel/overview`` — health, the pipeline and the score explained, the
  demo lab, the CVE mirror and the decision log: Operations › Sentinel, not
  Settings, because none of it is configuration (operator, 2026-11-01).
* ``/sentinel/docs`` — the architecture, rendered FROM the live weight table,
  the live action catalog and the live settings spec. Not a copy of them.

Context and Response policy are configuration, so the Admin Console also
renders their partials as panes (Settings → AI → Sentinel) and the two surfaces
cannot disagree. The console, the overview and the architecture are
Operations › Sentinel pages only (operator, 2026-11-01: "what is configured stays
in Settings, the rest goes to Operations"). IP blocking (``/sentinel/blocklist``)
is Administrator › Security since 2026-12-22: its forms write rows, and the
response runner is what reaches a FortiGate or Cloudflare.

Two rules the routes keep
-------------------------
**A render never touches an appliance.** Every read is DB or loopback metrics
store. During an incident the device is by hypothesis already under load, and
a console that adds round-trips then becomes part of the outage. The one
exception (``/run`` and ``/vuln/sync``) is an explicit operator action, is a
POST, and says so. ``/run`` does not even do it in the request any more: it
starts a JOB over the devices the operator picked, because a synchronous
fleet sweep holds a gunicorn worker for as long as the slowest appliance
takes and reports no progress at all while it does.

**Nothing here executes a response against a device — still true, and now a
division of labour rather than an absence.** Approving an action moves its row
to ``queued``; ``satom-responder.timer`` picks it up in a separate process,
re-runs every gate against the state at that moment, asks the appliance whether
it can even enforce, and only then writes. A bug in this blueprint — a double
submit, a crawler, a stray retry — can at worst enqueue a request that the
runner will refuse on its own merits.

The one route here that does reach a device is ``/arm``, and it is not a
response to anything: it binds Sentinel's IP list to a policy's protection
profile because a person decided that policy may be enforced on. That decision
belongs in the audit log as theirs, never as a side effect of an attack.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect,
                   render_template, request, url_for)
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..models import Appliance, db, visible_appliances
from ..models_sentinel import (SentinelAction, SentinelBlockEntry,
                               SentinelEdgeMap, SentinelEvent,
                               SentinelEvidence, SentinelIncident,
                               SentinelMaintenanceWindow, SentinelPolicy,
                               SentinelTopology, SentinelTrustedSource,
                               SentinelVuln)

bp = Blueprint("sentinel", __name__, url_prefix="/sentinel")


def _svc():
    from ..services.sentinel import (actions, ai, baseline, config, correlate,
                                     incident, pipeline, responder, scoring,
                                     transports, vuln)
    return dict(actions=actions, ai=ai, baseline=baseline, config=config,
                correlate=correlate, incident=incident, pipeline=pipeline,
                responder=responder, scoring=scoring, transports=transports,
                vuln=vuln)


def _visible_names() -> set:
    return {a.name for a in visible_appliances().all()}


def _who() -> str:
    return getattr(current_user, "username", "") or "unknown"


# --------------------------------------------------------------------------- #
#  Console                                                                      #
# --------------------------------------------------------------------------- #
def _health() -> dict:
    """Everything the console needs to say whether Sentinel is actually working.

    Each field answers a question an operator would otherwise have to guess:
    is the pipeline running, can it judge behaviour yet, is the intelligence
    current, and can the response engine actually do anything. A page that
    shows incidents without these four can look perfectly healthy while
    detecting nothing.
    """
    s = _svc()
    from ..services import vm_store
    verified, total = s["actions"].verified_count()
    cov = s["baseline"].coverage()
    store = vm_store.health()
    last_sweep = None
    if store.get("up"):
        # The VALUE is the time of the last sample; the time an instant query
        # carries is "now", whatever the age of the sweep.
        res = vm_store.query("tlast_over_time(satom_sentinel_up[30d])")
        points = ((res.get("data") or {}).get("result") or []) \
            if res.get("status") == "success" else []
        if points:
            try:
                last_sweep = float(points[0]["value"][1])
            except (KeyError, IndexError, TypeError, ValueError):
                last_sweep = None
    return {
        "enabled": bool(s["config"].get("enabled")),
        "response_armed": bool(s["config"].get("response_enabled")),
        # Delegated to a peer responder (VEYRS): this node executes nothing,
        # whatever response_armed says. Both surfaces show who and since when.
        "delegation": s["config"].delegation(),
        "ai_enabled": bool(s["config"].get("ai_enabled")),
        "store": store,
        "baseline": cov,
        "vuln": s["vuln"].mirror_health(),
        "catalog_verified": verified, "catalog_total": total,
        "last_sweep_epoch": last_sweep,
        "last_sweep_age_s": (max(0, int(time.time() - last_sweep))
                             if last_sweep else None),
        "protect_errors": s["config"].protect_errors(),
        # The published list is part of "is Sentinel actually working": it is
        # the only response path whose enforcement lives outside this product,
        # so "how many addresses are we currently asking a firewall to block"
        # is a question the console must be able to answer without navigating.
        "blocklist": _bl().feed_state(),
    }


def console_context(status: str = "live", health: dict = None) -> dict:
    """Everything ``sentinel/_console_section.html`` needs — for BOTH surfaces.

    The section is rendered twice from that one file: on this blueprint's own
    page and inside the Admin Console pane Settings -> Sentinel -> Incidents
    console. It is therefore built ONCE, here. A second builder in the settings
    view would let the pane and the page disagree about the very incident list
    and health tiles the section exists to show — and neither would fail; they
    would simply answer differently depending on which URL the operator
    arrived by.

    ``health`` is taken as an argument rather than always recomputed because
    the caller may already hold it: :func:`_health` reaches the metrics store,
    and the Admin Console renders three Sentinel sections in one response.
    """
    s = _svc()
    names = _visible_names()
    q = SentinelIncident.query
    if status == "live":
        q = q.filter(SentinelIncident.status.in_([SentinelIncident.STATUS_OPEN,
                                                  SentinelIncident.STATUS_VERIFYING]))
    elif status != "all":
        q = q.filter(SentinelIncident.status == status)
    rows = [i for i in q.order_by(SentinelIncident.score.desc(),
                                  SentinelIncident.opened_at.desc())
            .limit(300).all() if _shows(i, names)]
    return {
        "incidents": [i.to_dict() for i in rows],
        "stats": s["incident"].stats(days=7),
        "health": _health() if health is None else health,
        "status": status,
        "sweep_targets": sweep_targets(),
        "bands": {"observe": SentinelIncident.BAND_OBSERVE,
                  "recommend": SentinelIncident.BAND_RECOMMEND,
                  "semi_auto": SentinelIncident.BAND_SEMI_AUTO}}


def _shows(inc, names) -> bool:
    """The console's visibility rule, in ONE place: the poll and the incident
    page used to skip it, so an incident hidden from the list was one URL (or
    one poll) away.

    An EMPTY ``names`` used to mean "show everything" whatever the reason: a
    session that could see no device (an ADOM with none, or a profile confined
    away from every FortiWeb) was shown every incident in the fleet. It now
    shows everything only when there is no fleet at all (a fresh or demo
    install, whose incidents name devices nobody registered) and the profile
    is not confined. Incidents with no device stay visible — no ADOM owns them."""
    if not inc.device or inc.device in names:
        return True
    return not names and _no_fleet_unconfined()


def _no_fleet_unconfined() -> bool:
    from flask import g
    from ..models import Appliance
    from ..services.product_scope import restricted_adoms
    key = "_sentinel_no_fleet"
    if key not in g.__dict__:
        g.__dict__[key] = (restricted_adoms() is None
                           and Appliance.query.first() is None)
    return g.__dict__[key]


def _incident_or_404(iid):
    """One incident, 404 unless the console would list it."""
    inc = SentinelIncident.query.get_or_404(iid)
    if not _shows(inc, _visible_names()):
        abort(404)
    return inc


def _visible_ids() -> set:
    return {a.id for a in visible_appliances().all()}


def _device_row_or_404(row):
    """A per-device Sentinel row (border map, block entry): 404 when it
    names a device this session cannot see. Rows with no device pass."""
    aid = getattr(row, "appliance_id", None)
    if aid and aid not in _visible_ids():
        abort(404)
    return row


@bp.route("/")
@login_required
@require_permission('monitoring.view')
def index():
    return render_template(
        "sentinel/index.html",
        **console_context(request.args.get("status", "live")))


@bp.route("/data")
@login_required
@require_permission('monitoring.view')
def data():
    """Poll target for the console. Same numbers, no page reload."""
    s = _svc()
    names = _visible_names()
    rows = (SentinelIncident.query
            .filter(SentinelIncident.status.in_([SentinelIncident.STATUS_OPEN,
                                                 SentinelIncident.STATUS_VERIFYING]))
            .order_by(SentinelIncident.score.desc()).limit(300).all())
    rows = [i for i in rows if _shows(i, names)]
    return jsonify({"incidents": [i.to_dict() for i in rows],
                    "stats": s["incident"].stats(days=7),
                    "health": _health()})


def _back_to(pane: str, endpoint: str):
    """Where a Sentinel POST returns to: the surface it was fired from.

    The pane posts ``return_to=pane``; anything else (the standalone page, a
    bookmark, a script) keeps the historical redirect. Same contract as the
    Sentinel settings form — an operator who never left the Admin Console must
    not be moved out of it by pressing a button inside it.

    One helper for all four sections rather than four near-copies: the pane
    anchor and the fallback endpoint are the only things that differ, and a
    copy per section is how one of them would keep the old redirect after the
    contract changed — silently, since every copy still works.
    """
    if request.form.get("return_to") == "pane":
        return redirect(url_for("settings.index") + "#" + pane)
    return redirect(url_for(endpoint))


def _back_to_console():
    # Not a pane since 2026-11-01: the console is Operations › Sentinel, so a
    # stale `return_to=pane` from an old Admin Console tab lands here too.
    return redirect(url_for("sentinel.index"))


def _back_to_context():
    return _back_to("tab-sentinel-context", "sentinel.context")


def _back_to_policies():
    return _back_to("tab-sentinel-policy", "sentinel.policies")


def _back_to_blocklist():
    # Operations › Sentinel since 2026-11-01 (see _back_to_console).
    return redirect(url_for("sentinel.blocklist"))


def _back_to_overview():
    return redirect(url_for("sentinel.overview"))


def sweep_targets() -> list:
    """The devices a sweep may read, as rows the picker renders.

    ``eligible`` is why the modal can show a device it will not run: a host in
    maintenance or pointed at ``.invalid`` is deliberately skipped by the
    pipeline, and hiding it would make the omission look like the device does
    not exist. The list is the pipeline's own ``SWEPT_KINDS`` — FortiWeb and,
    since 2026-11-26, FortiADC (its WAF attack log over REST) — so the picker
    can never offer a device the sweep would not read, or hide one it would.
    """
    from ..models import Appliance
    from ..services.sentinel.pipeline import SWEPT_KINDS
    rows = (visible_appliances().filter(Appliance.kind.in_(SWEPT_KINDS))
            .order_by(Appliance.name).all())
    out = []
    for a in rows:
        reason = ""
        if getattr(a, "maintenance", False):
            reason = "in maintenance — the sweep skips it"
        elif str(getattr(a, "host", "") or "").endswith(".invalid"):
            reason = "host is .invalid — retired, never contacted"
        out.append({"id": a.id, "name": a.name,
                    "host": getattr(a, "host", "") or "",
                    "eligible": not reason, "reason": reason})
    return out


@bp.route("/run", methods=["POST"])
@login_required
@require_permission("config_write")
def run_now():
    """Start a sweep as a JOB, over the devices the operator picked.

    It used to run the whole fleet synchronously inside this request. That is
    the defect, not the missing picker: one gunicorn worker was held for as
    long as the slowest appliance took, with no progress anywhere, and at the
    fleet this product is sized for (ninety appliances) the request is gone
    long before the sweep is. The work now goes to the shared job ledger, so
    it survives the page, reports progress per device and can be stopped at a
    safe checkpoint.

    An empty selection means EVERY eligible device — the historical behaviour,
    kept because that is what the button did before and a button that quietly
    changed meaning is worse than one that asks.
    """
    from flask import current_app
    from ..services.sentinel import sweep_job
    if not _svc()["config"].get("enabled"):
        flash("Sentinel is disabled in Settings — nothing was collected.",
              "warning")
        return _back_to_console()
    wanted = [n for n in request.form.getlist("device") if n]
    known = {r["name"]: r for r in sweep_targets()}
    unknown = [n for n in wanted if n not in known]
    if unknown:
        # Not silently dropped: a name the operator picked and this node does
        # not know is a stale page or a hand-built POST, and running "the rest
        # of them" would report a sweep of a selection nobody made.
        abort(400)
    skipped = [n for n in wanted if not known[n]["eligible"]]
    names = [n for n in wanted if known[n]["eligible"]]
    if wanted and not names:
        flash("Every device you picked is in maintenance or retired — a sweep "
              "would skip all of them, so none was started.", "warning")
        return _back_to_console()
    if not wanted:
        # "Every eligible device" is every eligible device THIS session can
        # see. Passing [] let the job default to the whole fleet, so a sweep
        # from one ADOM (or a confined profile) read every FortiWeb.
        names = [n for n, r in known.items() if r["eligible"]]
        if not names:
            flash("No eligible FortiWeb is visible here — nothing to sweep.",
                  "warning")
            return _back_to_console()
    job = sweep_job.start(current_app._get_current_object(), names, by=_who())
    flash(f"Sweep started as job {job['id']} over "
          f"{len(names) or len([r for r in known.values() if r['eligible']])} "
          f"device(s). Progress is in the Jobs dock; this page does not wait "
          f"for it."
          + (f" Skipped as ineligible: {', '.join(skipped)}." if skipped else ""),
          "success")
    return _back_to_console()


@bp.route("/baselines/recompute", methods=["POST"])
@login_required
@require_permission("config_write")
def recompute():
    """Rebuild behavioural baselines from the metrics store. Touches no device."""
    s = _svc()
    result = s["pipeline"].recompute_baselines()
    flash(f"Baselines recomputed: {result['detail']}", "success")
    if result.get("errors"):
        flash(f"{len(result['errors'])} series could not be read: "
              + "; ".join(result["errors"][:3]), "warning")
    return _back_to_console()


# --------------------------------------------------------------------------- #
#  One incident                                                                 #
# --------------------------------------------------------------------------- #
@bp.route("/incident/<int:iid>")
@login_required
@require_permission('monitoring.view')
def incident_view(iid):
    s = _svc()
    inc = _incident_or_404(iid)
    proposal = s["actions"].recommend(inc)
    gates = {key: s["actions"].evaluate(inc, key)
             for key in s["actions"].CATALOG}
    return render_template(
        "sentinel/incident.html",
        inc=inc, incident=inc.to_dict(),
        events=[e.to_dict() for e in
                SentinelEvent.query.filter_by(incident_id=inc.id)
                .order_by(SentinelEvent.ts).limit(500).all()],
        evidence=[e.to_dict() for e in inc.evidence],
        timeline=[t.to_dict() for t in inc.timeline],
        actions_taken=[a.to_dict() for a in inc.actions],
        recommendation=proposal,
        gates=gates,
        disagreement=s["ai"].disagreement(inc, proposal),
        fp_reasons=s["incident"].FP_REASONS,
        catalog=s["actions"].catalog_rows(),
        incident_vip=_incident_vip(inc),
        mo_appliance=db.session.get(Appliance, inc.appliance_id or 0), **block_form_context())


def _incident_vip(inc) -> str:
    from ..services.sentinel import vips
    return vips.of_incident(inc)


@bp.route("/incident/<int:iid>/charts")
@login_required
@require_permission('monitoring.view')
def incident_charts(iid):
    """Time-aligned series for the incident's window, one payload.

    Fetched AFTER the page rather than during the render: a store hiccup must
    degrade one card, not turn the whole incident view into a 500 at the
    moment someone needs to read it.
    """
    s = _svc()
    inc = _incident_or_404(iid)
    ctx = s["correlate"].build(inc.device, inc.src_ip, inc.attack_family,
                               inc.last_event_at or inc.opened_at,
                               appliance_id=inc.appliance_id)
    return jsonify({"t0": ctx.t0.isoformat(timespec="seconds"),
                    "start": ctx.start.isoformat(timespec="seconds"),
                    "end": ctx.end.isoformat(timespec="seconds"),
                    "store_ok": ctx.store_ok, "store_detail": ctx.store_detail,
                    "layers_unknown": ctx.layers_unknown,
                    "series": [r.to_dict() for r in ctx.readings],
                    "chain": ctx.to_dict()["chain"],
                    "http": ctx.http})


@bp.route("/incident/<int:iid>/rescore", methods=["POST"])
@login_required
@require_permission("config_write")
def incident_rescore(iid):
    s = _svc()
    inc = _incident_or_404(iid)
    s["incident"].rescore(inc)
    inc.similar = s["incident"].similar(inc)
    db.session.commit()
    flash(f"{inc.ref} re-correlated: score {inc.score}/100 ({inc.band}).",
          "success")
    return redirect(url_for("sentinel.incident_view", iid=iid))


@bp.route("/incident/<int:iid>/reason", methods=["POST"])
@login_required
@require_permission("config_write")
def incident_reason(iid):
    """Ask the model. Failure is reported, never raised at the operator."""
    s = _svc()
    inc = _incident_or_404(iid)
    if not s["ai"].enabled():
        flash("AI reasoning is disabled in Settings — the incident keeps its "
              "deterministic score and evidence.", "warning")
        return redirect(url_for("sentinel.incident_view", iid=iid))
    opinion = s["ai"].reason(inc, [e.to_dict() for e in inc.evidence])
    opinion["scored_at"] = inc.score
    inc.ai = opinion
    s["incident"].timeline_add(
        inc, "decision",
        f"AI assessment ({opinion.get('model', '?')}): "
        f"{opinion.get('assessment') or opinion.get('error', 'no answer')}")
    db.session.commit()
    flash("Model answered." if opinion.get("ok")
          else f"Model did not answer: {opinion.get('error')}",
          "success" if opinion.get("ok") else "warning")
    return redirect(url_for("sentinel.incident_view", iid=iid))


@bp.route("/incident/<int:iid>/close", methods=["POST"])
@login_required
@require_permission("config_write")
def incident_close(iid):
    s = _svc()
    inc = _incident_or_404(iid)
    status = request.form.get("status", "")
    try:
        s["incident"].close(inc, status, by=_who(),
                            note=request.form.get("note", ""),
                            fp_reason=request.form.get("fp_reason", ""))
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("sentinel.incident_view", iid=iid))
    db.session.commit()
    flash(f"{inc.ref} closed as {status}.", "success")
    return redirect(url_for("sentinel.index"))


@bp.route("/incident/<int:iid>/action", methods=["POST"])
@login_required
@require_permission("config_write")
def incident_action(iid):
    """Record an operator's approval of a proposed action.

    Approval ENQUEUES. It is not a promise that execution follows: the runner
    re-evaluates every gate at the moment it acts, so consent given at 12:00
    does not survive a kill switch thrown at 12:01. An approval is consent to a
    decision made under the state the approver could actually see.
    """
    s = _svc()
    inc = _incident_or_404(iid)
    action_type = request.form.get("action_type", "")
    if action_type not in s["actions"].CATALOG:
        abort(400)
    verdict = s["actions"].evaluate(inc, action_type)
    action = s["actions"].propose(inc, action_type, by=f"user:{_who()}",
                                  rationale=request.form.get("note", ""))
    if verdict["allowed"]:
        action.approved_by = _who()
        if s["transports"].get(action_type) is None:
            action.status = SentinelAction.STATUS_APPROVED
            msg = (f"{action_type} approved and recorded, but NOT queued: its "
                   f"mechanism has never been run against a live appliance of "
                   f"this product, so there is nothing to execute.")
            level = "warning"
        else:
            action.status = SentinelAction.STATUS_QUEUED
            msg = (f"{action_type} approved and queued. The runner re-checks "
                   f"every gate and asks the appliance whether it can enforce "
                   f"before writing anything.")
            level = "success"
    else:
        action.status = SentinelAction.STATUS_REJECTED
        msg = f"{action_type} refused by the policy engine: {verdict['reason']}."
        level = "danger"
    s["incident"].timeline_add(inc, "action",
                               f"{msg} (requested by {_who()})")
    db.session.commit()
    flash(msg, level)
    return redirect(url_for("sentinel.incident_view", iid=iid))


@bp.route("/arm", methods=["POST"])
@login_required
@require_permission("config_write")
def arm():
    """Bind Sentinel's IP list to a policy's web protection profile.

    Kept away from every response path deliberately. Until this has run, a
    block on that policy would add a member to a list nothing references:
    accepted by the appliance, green in our own records, and protecting
    nothing. The runner refuses to act rather than produce that, and it will
    not repair it either — an agent that binds its own enforcement point is an
    agent that can widen its own authority.
    """
    from ..clients import client_for
    from ..models import Appliance
    from ..services import audit
    s = _svc()
    device = (request.form.get("device") or "").strip()
    policy = (request.form.get("policy") or "").strip()
    if device not in _visible_names():
        abort(403)
    ap = Appliance.query.filter_by(name=device).first_or_404()
    # Which bridge to bind. Never both from one submit: arming address blocking
    # is a decision about one attacker, arming country blocking is a decision
    # about a market, and a single button that did both would make the larger
    # one a side effect of asking for the smaller.
    mechanism = (request.form.get("mechanism") or "ip").strip()
    if mechanism not in ("ip", "geo"):
        abort(400)
    arm_fn = (s["transports"].arm_geo_policy if mechanism == "geo"
              else s["transports"].arm_policy)
    try:
        out = arm_fn(client_for(ap), policy)
    except Exception as exc:
        flash(f"Could not arm {policy} on {device}: {exc}", "danger")
        return _back_to_context()
    detail = "; ".join(f"{st['name']}: {st['detail']}" for st in out["steps"])
    audit.log_action("sentinel.arm",
                     f"{device}/{policy} mechanism={mechanism} "
                     f"armed={out['ok']} :: {detail}")
    flash(f"{'Armed' if out['ok'] else 'Could not arm'} {policy} on {device} "
          f"({'country blocking' if mechanism == 'geo' else 'address blocking'}). "
          f"{detail}", "success" if out["ok"] else "danger")
    return _back_to_context()


# --------------------------------------------------------------------------- #
#  Machine learning (FortiWeb learns, a person decides here)                     #
# --------------------------------------------------------------------------- #
def _fortiwebs() -> list:
    from ..models import Appliance
    return visible_appliances().filter(Appliance.kind == "fortiweb").order_by(Appliance.name).all()


@bp.route("/ml")
@login_required
@require_permission('monitoring.view')
def ml():
    from ..services.sentinel import ml as svc
    boxes = _fortiwebs()
    states = [{"appliance": a, "state": st, "sum": svc.summary(st)}
              for a, st in ((a, svc.state_of(a.id)) for a in boxes)]
    return render_template(
        "sentinel/ml.html", states=states, stat_names=svc.STATES, running=svc.RUNNING,
        detections=svc.detections([a.id for a in boxes]), value_max=svc.VALUE_MAX)


@bp.route("/ml/refresh", methods=["POST"])
@login_required
@require_permission("config_write")
def ml_refresh():
    from ..services.sentinel import ml as svc
    ids = [a.id for a in _fortiwebs() if not getattr(a, "maintenance", False)
           and not str(a.host or "").endswith(".invalid")]
    if not ids:
        flash("No FortiWeb to read here.", "warning")
        return redirect(url_for("sentinel.ml"))
    job = svc.refresh_job(current_app._get_current_object(), ids, by=_who())
    flash(f"Reading the machine learning state of {len(ids)} FortiWeb(s) as job {job['id']}.", "success")
    return redirect(url_for("sentinel.ml"))


@bp.route("/ml/<int:eid>/verdict", methods=["POST"])
@login_required
@require_permission("config_write")
def ml_verdict(eid):
    from ..services import audit
    from ..services.sentinel import ml as svc
    ev = db.session.get(SentinelEvent, eid)
    if ev is None or ev.appliance_id not in {a.id for a in _fortiwebs()} \
            or ev.raw.get("main_type") != svc.ML_TYPE:
        abort(404)
    verdict = request.form.get("verdict") or ""
    value = request.form.get("value") or ""
    teach = verdict == svc.FALSE_POSITIVE and request.form.get("teach") == "1"
    if verdict not in (svc.ATTACK, svc.FALSE_POSITIVE) or len(value) > svc.VALUE_MAX \
            or (teach and not value.strip()):
        abort(400)
    closed = svc.judge(ev, verdict, by=_who())
    audit.log_action("sentinel.ml.verdict", target=ev.device,
                     detail=f"event={ev.id} policy={ev.policy} {ev.signature} -> {verdict}")
    msg = "Marked as an attack." if verdict == svc.ATTACK else "Marked as a false positive."
    if closed:
        msg += " Its incident had nothing else, so it was closed."
    if teach:
        job = svc.teach_job(current_app._get_current_object(), ev.id, value, by=_who())
        msg += f" Job {job['id']} is adding the value to the FortiWeb."
    flash(msg, "success")
    return redirect(url_for("sentinel.ml") + "#detections")


# --------------------------------------------------------------------------- #
#  Context — trust, windows, topology, mirror                                   #
# --------------------------------------------------------------------------- #
def context_context() -> dict:
    """Everything ``sentinel/_context_section.html`` needs — for BOTH surfaces.

    Same argument as :func:`console_context` and :func:`docs_context`: the
    section is drawn on its own page and inside the Admin Console pane
    Settings → Sentinel → Context, from one file, so its context is built in
    one place. Two builders would let the pane and the page disagree about the
    trust list — the single largest weight in the scoring table — and neither
    would fail.
    """
    s = _svc()
    from ..services import hypervisors
    return dict(
        trusted=[t.to_dict() for t in
                 SentinelTrustedSource.query.order_by(
                     SentinelTrustedSource.cidr).all()],
        kinds=SentinelTrustedSource.KINDS,
        windows=[w.to_dict() for w in
                 SentinelMaintenanceWindow.query.order_by(
                     SentinelMaintenanceWindow.starts_at.desc()).all()],
        appliances=visible_appliances().all(),
        topology={t.appliance_id: t.to_dict()
                  for t in SentinelTopology.query.all()
                  if t.appliance_id in _visible_ids()},
        sentinel_list=s["transports"].SENTINEL_LIST,
        hypervisors=hypervisors.configured_targets(),
        edge_maps={e.appliance_id: e.to_dict()
                   for e in SentinelEdgeMap.query.all()
                   if e.appliance_id in _visible_ids()},
        analyzers=[a for a in visible_appliances().all()
                   if a.kind == "fortianalyzer"],
        edge_logtypes=SentinelEdgeMap.LOGTYPES,
        edge_enabled=bool(s["config"].get("edge_enabled")),
        edge_require=bool(s["config"].get("edge_require")),
        edge_mechanism=_edge().MECHANISM,
        edge_probe=_EDGE_PROBE_RESULT.pop("result", None))


@bp.route("/context")
@login_required
@require_permission('monitoring.view')
def context():
    return render_template("sentinel/context.html", **context_context())


@bp.route("/context/trusted", methods=["POST"])
@login_required
@require_permission("config_write")
def trusted_add():
    import ipaddress
    cidr = (request.form.get("cidr") or "").strip()
    try:
        ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        flash(f"{cidr!r} is not a valid CIDR.", "danger")
        return _back_to_context()
    expires = (request.form.get("expires_at") or "").strip()
    when = None
    if expires:
        try:
            when = datetime.fromisoformat(expires)
        except ValueError:
            flash("Expiry must be an ISO date/time.", "danger")
            return _back_to_context()
    if when is None:
        # Not a silent default: an authorisation with no end date is a blind
        # spot nobody remembers creating, so the form supplies one and says so.
        when = datetime.utcnow() + timedelta(days=30)
        flash("No expiry given — defaulted to 30 days. A trust entry without "
              "an end date is a permanent blind spot.", "warning")
    db.session.add(SentinelTrustedSource(
        cidr=cidr, kind=request.form.get("kind", "scanner"),
        label=request.form.get("label", "")[:120],
        note=request.form.get("note", "")[:300],
        suppress_actions=True, expires_at=when, created_by=_who()))
    db.session.commit()
    flash(f"{cidr} trusted until {when:%Y-%m-%d %H:%M} UTC.", "success")
    return _back_to_context()


@bp.route("/context/trusted/<int:tid>/delete", methods=["POST"])
@login_required
@require_permission("config_write")
def trusted_delete(tid):
    row = SentinelTrustedSource.query.get_or_404(tid)
    db.session.delete(row)
    db.session.commit()
    flash("Trusted source removed.", "success")
    return _back_to_context()


@bp.route("/context/window", methods=["POST"])
@login_required
@require_permission("config_write")
def window_add():
    try:
        starts = datetime.fromisoformat(request.form["starts_at"])
        ends = datetime.fromisoformat(request.form["ends_at"])
    except (KeyError, ValueError):
        flash("Both start and end must be ISO date/times.", "danger")
        return _back_to_context()
    if ends <= starts:
        flash("A maintenance window must end after it starts.", "danger")
        return _back_to_context()
    db.session.add(SentinelMaintenanceWindow(
        label=request.form.get("label", "")[:120],
        scope_device=request.form.get("scope_device", "")[:120],
        starts_at=starts, ends_at=ends,
        suppress_actions=bool(request.form.get("suppress_actions")),
        freeze_baseline=bool(request.form.get("freeze_baseline")),
        note=request.form.get("note", "")[:300], created_by=_who()))
    db.session.commit()
    flash("Maintenance window saved. Detection continues inside it — only "
          "actions and baseline learning are affected.", "success")
    return _back_to_context()


@bp.route("/context/window/<int:wid>/delete", methods=["POST"])
@login_required
@require_permission("config_write")
def window_delete(wid):
    row = SentinelMaintenanceWindow.query.get_or_404(wid)
    db.session.delete(row)
    db.session.commit()
    flash("Maintenance window removed.", "success")
    return _back_to_context()


@bp.route("/context/topology", methods=["POST"])
@login_required
@require_permission("config_write")
def topology_save():
    """Map an appliance to its VM and hypervisor node.

    Without this row the VM and host layers are structurally unavailable and
    every incident on that device reports them as *unknown*. That is the
    honest state, and it is also why this form exists.
    """
    appliance_id = int(request.form.get("appliance_id") or 0)
    if appliance_id not in _visible_ids():
        abort(404)
    row = SentinelTopology.query.filter_by(appliance_id=appliance_id).first()
    if row is None:
        row = SentinelTopology(appliance_id=appliance_id)
        db.session.add(row)
    target = request.form.get("hypervisor_target_id") or ""
    row.hypervisor_target_id = int(target) if target.isdigit() else None
    row.vm_id = (request.form.get("vm_id") or "").strip()[:40]
    row.node = (request.form.get("node") or "").strip()[:120]
    backends = []
    for line in (request.form.get("backends") or "").splitlines():
        line = line.strip()
        if not line:
            continue
        # "name|cpe" — the CPE is what lets the CVE cross-check answer
        # "does this exploit affect what this target actually runs".
        name, _, cpe = line.partition("|")
        backends.append({"name": name.strip(), "cpe": cpe.strip()})
    row.backends = backends
    db.session.commit()
    flash("Topology saved." if row.complete else
          "Topology saved but INCOMPLETE — the VM and host layers stay "
          "unknown until hypervisor, VM id and node are all set.",
          "success" if row.complete else "warning")
    return _back_to_context()


# --------------------------------------------------------------------------- #
#  Border map — appliance -> FortiAnalyzer / FortiGate / VDOM                   #
# --------------------------------------------------------------------------- #
def _edge():
    from ..services.sentinel import edge
    return edge


#: Where a Test lookup result waits for the redirect that follows it.
#:
#: A probe is a READ against a live collector and its result is a page of
#: evidence, not a flash message — but the POST must still redirect, because a
#: rendered POST turns every browser refresh into another call against a
#: production FortiAnalyzer. Flask's session cookie is the wrong carrier: the
#: row sample can carry customer traffic (source, destination, service), and a
#: cookie is client-side storage that leaves the server. So it is held here,
#: in-process, for exactly one render.
#:
#: The cost, stated rather than hidden: with more than one gunicorn worker the
#: redirect can land on a worker that never ran the probe, and the operator
#: sees the page without the result. That is a visible, retryable nuisance;
#: putting attack traffic in a cookie is not.
_EDGE_PROBE_RESULT: dict = {}


@bp.route("/context/edge", methods=["POST"])
@login_required
@require_permission("config_write")
def edge_save():
    """Map a protected appliance to the collector that sees its border.

    Every field is typed by the operator and none is inferred. A guessed ADOM
    or device name does not fail — it points the lookup at somebody else's
    traffic and the answer still looks like an answer.
    """
    appliance_id = int(request.form.get("appliance_id") or 0)
    if appliance_id not in {a.id for a in visible_appliances().all()}:
        abort(404)
    row = SentinelEdgeMap.query.filter_by(appliance_id=appliance_id).first()
    if row is None:
        row = SentinelEdgeMap(appliance_id=appliance_id)
        db.session.add(row)
    analyzer = (request.form.get("analyzer_id") or "").strip()
    row.analyzer_id = int(analyzer) if analyzer.isdigit() else None
    row.adom = (request.form.get("adom") or "").strip()[:120]
    row.fortigate = (request.form.get("fortigate") or "").strip()[:120]
    row.vdom = (request.form.get("vdom") or "").strip()[:120]
    logtype = (request.form.get("logtype") or "traffic").strip()
    row.logtype = logtype if logtype in SentinelEdgeMap.LOGTYPES else "traffic"
    row.note = (request.form.get("note") or "").strip()[:300]
    db.session.commit()
    flash("Border map saved." if row.complete else
          "Border map saved but INCOMPLETE — the border layer stays "
          "unevaluated until an analyzer and an ADOM are both set.",
          "success" if row.complete else "warning")
    return _back_to_context()


@bp.route("/context/edge/<int:mid>/delete", methods=["POST"])
@login_required
@require_permission("config_write")
def edge_delete(mid):
    row = _device_row_or_404(SentinelEdgeMap.query.get_or_404(mid))
    db.session.delete(row)
    db.session.commit()
    flash("Border map removed — that appliance's border layer is now "
          "unevaluated, which also means no address from it can be listed "
          "while corroboration is required.", "success")
    return _back_to_context()


@bp.route("/context/edge/<int:mid>/test", methods=["POST"])
@login_required
@require_permission("config_write")
def edge_test(mid):
    """Run one live lookup and keep the RAW device answer.

    Read-only, and the only route in this module that reaches the collector.
    """
    row = _device_row_or_404(SentinelEdgeMap.query.get_or_404(mid))
    ip = (request.form.get("test_ip") or "").strip()
    hours = request.form.get("test_hours") or "24"
    result = _edge().probe(row.appliance_id, ip,
                           int(hours) if hours.isdigit() else 24)
    result["tested_ip"] = ip
    result["tested_appliance_id"] = row.appliance_id
    _EDGE_PROBE_RESULT["result"] = result
    if result.get("error"):
        row.last_error = str(result["error"])[:300]
        flash(f"Border lookup FAILED: {result['error']}", "danger")
    elif result.get("checked"):
        row.last_ok_at = datetime.utcnow()
        row.last_error = ""
        flash(f"Border lookup reached {result.get('analyzer')} and returned "
              f"{result.get('hits')} matching row(s).",
              "success" if result.get("hits") else "warning")
    else:
        flash(result.get("reason") or "Border lookup was not attempted.",
              "warning")
    db.session.commit()
    return _back_to_context()


@bp.route("/vuln/sync", methods=["POST"])
@login_required
@require_permission("config_write")
def vuln_sync():
    """The only outbound call in the whole module, and it is gated twice."""
    s = _svc()
    result = s["vuln"].sync()
    flash(result.get("detail") or result.get("reason", ""),
          "success" if result.get("ok") else "warning")
    return _back_to_overview()


@bp.route("/vuln/manual", methods=["POST"])
@login_required
@require_permission("config_write")
def vuln_manual():
    """Enter a CVE by hand — the path that works with no internet at all."""
    s = _svc()
    try:
        row = s["vuln"].upsert(
            request.form.get("cve", ""),
            cvss=float(request.form["cvss"]) if request.form.get("cvss") else None,
            epss=float(request.form["epss"]) if request.form.get("epss") else None,
            in_kev=bool(request.form.get("in_kev")),
            summary=request.form.get("summary", "")[:4000],
            affected_cpe=[c.strip() for c in
                          (request.form.get("affected_cpe") or "").splitlines()
                          if c.strip()],
            source="manual")
    except ValueError as exc:
        flash(str(exc), "danger")
        return _back_to_overview()
    db.session.commit()
    flash(f"{row.cve} stored in the local mirror.", "success")
    return _back_to_overview()


# --------------------------------------------------------------------------- #
#  Response policy                                                              #
# --------------------------------------------------------------------------- #
def policies_context() -> dict:
    """Everything ``sentinel/_policy_section.html`` needs — for BOTH surfaces.

    ``modes`` and ``mode_current`` are computed here, and both come from
    :mod:`app.services.sentinel.modes`, which derives them from the live
    values on every call. A cached or stored mode would be a claim that
    outlives the configuration it describes.
    """
    s = _svc()
    from ..services.sentinel import modes as sn_modes
    return dict(policies=s["actions"].policy_rows(),
                catalog=s["actions"].catalog_rows(),
                levels=[(0, "0 — Observe"), (1, "1 — Recommend"),
                        (2, "2 — Semi-automatic"),
                        (3, "3 — Autonomous")],
                armed=bool(s["config"].get("response_enabled")),
                verified=s["actions"].verified_count(),
                handoffs=s["actions"].handoff_keys(),
                modes=sn_modes.rows(),
                mode_current=sn_modes.current())


@bp.route("/policies")
@login_required
@require_permission("config_write")
def policies():
    return render_template("sentinel/policies.html", **policies_context())


@bp.route("/policies/mode", methods=["POST"])
@login_required
@require_permission("config_write")
def mode_apply():
    """Apply one named operating mode.

    The mode is not stored anywhere: this route writes the preset's VALUES,
    and the posture is re-derived from those values on the next render. That
    is what keeps the label honest — a knob edited by hand afterwards moves
    the page to Custom without anything having to notice.

    Audited with the full before → after list rather than the mode name.
    "Someone selected Ultra high" is not an answer to "why did this appliance
    start blocking on its own"; the eleven values that changed are.
    """
    from ..services import audit
    from ..services.sentinel import modes as sn_modes
    try:
        result = sn_modes.apply(request.form.get("mode", ""))
    except KeyError:
        abort(400)
    detail = "; ".join(f"{c['key']}: {c['before']} -> {c['after']}"
                       for c in result["changed"]) or "no change"
    audit.log_action("sentinel.mode", target="sentinel",
                     detail=f"{result['mode']} :: {detail}")
    if result["changed"]:
        flash(f"Operating mode {result['label']}: {len(result['changed'])} "
              f"value(s) changed. They are ordinary settings from now on — "
              f"edit any of them and the mode reads Custom.", "success")
    else:
        flash(f"Already configured exactly as {result['label']}; nothing "
              f"changed.", "info")
    return _back_to_policies()


@bp.route("/policies/<action_type>", methods=["POST"])
@login_required
@require_permission("config_write")
def policy_save(action_type):
    s = _svc()
    spec = s["actions"].CATALOG.get(action_type)
    if spec is None:
        abort(404)
    row = SentinelPolicy.query.filter_by(action_type=action_type).first_or_404()
    want = int(request.form.get("level") or 0)
    # The catalog's ceiling is enforced HERE as well as in evaluate(): a form
    # that silently accepts level 3 for block_country and is only stopped at
    # execution time teaches the operator a permission they do not have.
    row.level = min(want, spec.max_level)
    row.enabled = bool(request.form.get("enabled"))
    row.min_confidence = max(0, min(100, int(request.form.get("min_confidence") or 85)))
    row.ttl_minutes = max(0, int(request.form.get("ttl_minutes") or 0))
    row.max_ttl_minutes = max(row.ttl_minutes,
                              int(request.form.get("max_ttl_minutes") or 240))
    db.session.commit()
    if want > spec.max_level:
        flash(f"{action_type} is capped at level {spec.max_level}: "
              f"{spec.blast}", "warning")
    else:
        flash(f"{action_type} policy saved.", "success")
    return _back_to_policies()


# --------------------------------------------------------------------------- #
#  IP blocking — the blocks, where each is enforced, and their release         #
# --------------------------------------------------------------------------- #
def _bl():
    from ..services.sentinel import blocklist
    return blocklist


def _enforce():
    from ..services.sentinel import enforce
    return enforce


def block_form_context() -> dict:
    """What the "block an address" form offers: VIPs of this user's appliances
    and the places that can enforce for each. Page and incident share it."""
    enf = _enforce()
    return dict(vip_rows=enf.vip_choices(_visible_ids()), places=enf.PLACES,
                blocking=enf.state())


def _block_args() -> dict:
    """The fields the page's form and the incident's form have in common."""
    hours = request.form.get("hours") or ""
    return dict(vip=(request.form.get("vip") or "").strip(),
                place=(request.form.get("place") or "").strip(),
                hours=int(hours) if hours.isdigit() else 0, actor=_who(),
                override=request.form.get("override") == "1",
                override_reason=(request.form.get("override_reason") or "").strip(),
                visible=_visible_ids())


def blocklist_context() -> dict:
    """Everything ``sentinel/_blocklist_section.html`` needs — BOTH surfaces.

    ``entries`` deliberately carries released and expired rows alongside live
    ones. A page that shows only what is currently blocked cannot answer "why
    was this customer blocked last Tuesday", which is the question that
    actually gets asked, and it hides the release history that is the only
    evidence of how often this list is wrong.
    """
    bl = _bl()
    _vis = _visible_ids()
    rows = [e.to_dict() for e in bl.all_entries()
            if not getattr(e, "appliance_id", None) or e.appliance_id in _vis]
    return dict(
        entries=rows,
        live=[r for r in rows if r["live"]],
        feed=bl.feed_state(),
        feed_path=(f"/sentinel/feed/{bl.current_token()}/blocklist.txt"
                   if bl.current_token() else ""),
        max_ttl=bl.MAX_TTL_HOURS,
        preview=bl.render(),
        **block_form_context(),
    )


@bp.route("/blocklist")
@login_required
@require_permission("config_write")
def blocklist():
    return render_template("sentinel/blocklist.html", **blocklist_context())


@bp.route("/blocklist/add", methods=["POST"])
@login_required
@require_permission("config_write")
def blocklist_add():
    """Block one address by hand, for one VIP, at one place.

    Every condition runs here exactly as it does from an incident or the API
    (``enforce.block``): the VIP, the place, the armed engine and the border
    veto. A person typing an address is not more informed about whether it is a
    shared egress than the correlation was.
    """
    from ..services import audit
    ip = (request.form.get("ip") or "").strip()
    out = _enforce().block(ip, reason=(request.form.get("reason") or "").strip(),
                           source="manual", **_block_args())
    if out["ok"]:
        audit.log_action("sentinel.blocklist.add",
                         f"{ip} ({out['status']}) by {_who()}: "
                         f"{out.get('reason', '')[:200]}")
        flash(f"{ip} — {out['status']}. {out.get('reason', '')}", "success")
    else:
        flash(f"{ip} NOT blocked: {out.get('reason', '')}"
              + (" Tick 'accept the risk' and give a reason to block it anyway."
                 if out.get("overridable") else ""), "danger")
    return _back_to_blocklist()


@bp.route("/blocklist/<int:eid>/retry", methods=["POST"])
@login_required
@require_permission("config_write")
def blocklist_retry(eid):
    """Queue again the places where this block failed."""
    from ..services import audit
    row = SentinelBlockEntry.query.get_or_404(eid)
    _device_row_or_404(row)
    n = _enforce().retry(row)
    audit.log_action("sentinel.blocklist.retry", f"{row.ip}: {n} place(s) by {_who()}")
    flash(f"{row.ip}: {n} place(s) queued again.", "success" if n else "warning")
    return _back_to_blocklist()


@bp.route("/blocklist/<int:eid>/release", methods=["POST"])
@login_required
@require_permission("config_write")
def blocklist_release(eid):
    """The release point. One click, immediate, and it leaves a record.

    Reachable whether or not the feed is enabled, whether or not the mirror
    works, and whether or not the border is currently answering: an operator
    who has found a false positive must never be blocked from lifting it by a
    component that is unrelated to it.
    """
    from ..services import audit
    _device_row_or_404(SentinelBlockEntry.query.get_or_404(eid))
    out = _bl().release(eid, actor=_who(),
                        reason=(request.form.get("reason") or "").strip())
    audit.log_action("sentinel.blocklist.release",
                     f"entry {eid} by {_who()}: {out.get('reason', '')[:200]}")
    flash(out.get("reason", ""), "success" if out["ok"] else "warning")
    return _back_to_blocklist()


@bp.route("/blocklist/publish", methods=["POST"])
@login_required
@require_permission("config_write")
def blocklist_publish():
    """Expire what is due and push the audit mirror now.

    Explicitly NOT what makes the feed current — the feed is rendered from the
    database on every fetch. This button writes the history copy.
    """
    out = _bl().publish(actor=_who(), force=True)
    if out.get("mirrored"):
        flash(f"Mirror pushed — {out['entries']} live entr(y/ies), "
              f"{len(out['expired'])} expired.", "success")
    elif out.get("log"):
        flash(f"Mirror push FAILED. {out['log'][-400:]}", "danger")
    else:
        flash(f"{len(out['expired'])} entr(y/ies) expired. No mirror "
              f"repository is configured, so nothing was committed — the feed "
              f"itself is unaffected, it is served from the database.",
              "warning")
    return _back_to_blocklist()


@bp.route("/blocklist/token", methods=["POST"])
@login_required
@require_permission("config_write")
def blocklist_rotate_token():
    """New feed token. Every connector already configured stops working."""
    from ..services import audit
    _bl().rotate_token()
    audit.log_action("sentinel.blocklist.token",
                     f"feed token rotated by {_who()}")
    flash("Feed token rotated. Every FortiGate connector still holding the "
          "old URL now fails its fetch — which means it keeps serving its "
          "last successful copy, frozen, until you paste the new one in.",
          "warning")
    return _back_to_blocklist()


@bp.route("/incident/<int:iid>/blocklist", methods=["POST"])
@login_required
@require_permission("config_write")
def incident_blocklist(iid):
    """List an incident's source, from the incident, with its evidence.

    Uses the border verdict ALREADY on the incident rather than running a
    second lookup: the entry must rest on the same answer that scored it. A
    fresh query seconds later can disagree, and the disagreeing one would be
    the one nobody saw.
    """
    from ..services import audit
    s = _svc()
    inc = _incident_or_404(iid)
    stored = {}
    ev = (SentinelEvidence.query
          .filter_by(incident_id=inc.id, layer="edge")
          .order_by(SentinelEvidence.id.desc()).first())
    if ev is not None:
        stored = ev.detail or {}
    out = _enforce().block(inc.src_ip, reason=f"incident {inc.ref}: {inc.title}"[:600],
                           incident_id=inc.id, source="incident",
                           stored_edge=stored, **_block_args())
    msg = (f"{inc.src_ip} — {out['status']}. {out.get('reason', '')}"
           if out["ok"] else
           f"{inc.src_ip} NOT blocked: {out.get('reason', '')}")
    s["incident"].timeline_add(inc, "action", f"{msg} (by {_who()})")
    db.session.commit()
    audit.log_action("sentinel.blocklist.add", f"{inc.src_ip} from {inc.ref} "
                                               f"by {_who()}: {out['ok']}")
    flash(msg, "success" if out["ok"] else "danger")
    return redirect(url_for("sentinel.incident_view", iid=iid))


# --------------------------------------------------------------------------- #
#  The feed itself — unauthenticated by necessity, token-gated in consequence   #
# --------------------------------------------------------------------------- #
@bp.route("/feed/<token>/blocklist.txt")
def blocklist_feed(token):
    """Serve the live list as plain text. NO login: a firewall cannot log in.

    Deliberate choices, each one load-bearing:

    * **Rendered from the database on this request.** There is no file in
      this path, so there is nothing that can be stale. A publisher that
      stopped running cannot cause an expired address to be served.
    * **404, not 403, on a bad or missing token.** An unauthenticated endpoint
      that distinguishes "wrong token" from "no such feed" tells a scanner it
      found something. The operator's diagnostic is the Blocklist page, which
      shows the exact URL.
    * **``no-store``.** A blocklist cached by an intermediary is a blocklist
      that outlives its entries' TTLs, which is the precise failure this whole
      design exists to avoid.
    * **The token is in the path, not a header.** A threat-feed connector
      configures a URL; requiring a custom header would make this unusable by
      the only consumer it has.
    """
    bl = _bl()
    if not bl.current_token() or not config_enabled():
        abort(404)
    if not bl.token_matches(token):
        abort(404)
    body = bl.render()
    resp = current_app.response_class(body, mimetype="text/plain")
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def config_enabled() -> bool:
    from ..services.sentinel import config as sn_config
    return bool(sn_config.get("feed_enabled"))


# --------------------------------------------------------------------------- #
#  Overview — what is not configuration (Operations › Sentinel)                 #
# --------------------------------------------------------------------------- #
def overview_context() -> dict:
    """Everything ``sentinel/_overview_section.html`` needs.

    Operator rule (2026-11-01): what is configured stays in Settings, the rest
    goes to Operations. These parts used to sit in the Settings panes — health,
    the pipeline drawn, the live weight table and the demo lab (Settings
    pane), the CVE mirror (Context) and the decision log (Response policy) —
    and none of them sets anything.

    The decision log keeps the audience it had under Response policy
    (``config_write``); the mirror's two buttons keep theirs (the routes say
    ``config_write`` either way).
    """
    s = _svc()
    from ..services.sentinel import demo as sn_demo
    can_write = bool(current_user.can("config_write"))
    return dict(
        health=_health(),
        scenarios=sn_demo.catalog(),
        weights=s["scoring"].explain(),
        gate_order=s["actions"].GATE_ORDER,
        bands={"observe": SentinelIncident.BAND_OBSERVE,
               "recommend": SentinelIncident.BAND_RECOMMEND,
               "semi_auto": SentinelIncident.BAND_SEMI_AUTO},
        mirror=s["vuln"].mirror_health(),
        recent_cves=[v.to_dict() for v in
                     SentinelVuln.query.order_by(
                         SentinelVuln.fetched_at.desc()).limit(25).all()],
        can_write=can_write,
        recent=([a.to_dict() for a in
                 SentinelAction.query.order_by(
                     SentinelAction.created_at.desc()).limit(50).all()]
                if can_write else []))


@bp.route("/overview")
@login_required
@require_permission('monitoring.view')
def overview():
    return render_template("sentinel/overview.html", **overview_context())


# --------------------------------------------------------------------------- #
#  Documentation                                                                #
# --------------------------------------------------------------------------- #
@bp.route("/docs")
@login_required
@require_permission('monitoring.view')
def docs():
    """The architecture, rendered from the LIVE tables it describes.

    Weights, action catalog and settings spec are read from the running code,
    not transcribed. A hand-written copy is how ``Version: 1.0`` survived four
    releases in this repo: nothing fails when a document goes stale, the
    sentence simply stops being true.
    """
    return render_template("sentinel/docs.html", **docs_context())


def docs_context(health: dict = None) -> dict:
    """Everything ``sentinel/_docs_section.html`` needs — for BOTH surfaces.

    Same argument as :func:`console_context`: the document is drawn on its own
    page and inside the Admin Console pane, from one file, so its context is
    built in one place. Everything below is read from the LIVE tables the
    document describes, never transcribed.
    """
    s = _svc()
    return dict(
        weights=s["scoring"].explain(),
        catalog=s["actions"].catalog_rows(),
        settings=s["config"].form_groups(),
        layers=s["correlate"].LAYER_SERIES,
        families=[f for f, _ in
                  __import__("app.services.sentinel.normalize",
                             fromlist=["x"])._FAMILY_PATTERNS],
        fp_reasons=s["incident"].FP_REASONS,
        assessments=s["ai"].ALLOWED_ASSESSMENTS,
        recommendations=s["ai"].ALLOWED_RECOMMENDATIONS,
        bands={"observe": SentinelIncident.BAND_OBSERVE,
               "recommend": SentinelIncident.BAND_RECOMMEND,
               "semi_auto": SentinelIncident.BAND_SEMI_AUTO},
        verified=s["actions"].verified_count(),
        # The decision diagram iterates this rather than restating it. A
        # picture drawn NEXT TO a decision chain is the easiest thing here to
        # leave behind: nothing fails when the two disagree.
        gate_order=s["actions"].GATE_ORDER,
        handoffs=s["actions"].handoff_keys(),
        ops=ops_context(),
        health=_health() if health is None else health)


def ops_context() -> dict:
    """Scout and Path Diagnostics, as the architecture document draws them.

    Operator, 2026-10-29 (FA-0012): "Scout, which helps operations, and Path
    Diagnostics -- in Sentinel I do not see how they work, their architecture
    or how they decide; this must be there." Same rule as the rest of this
    document: every rung, verdict, tool, source, status, budget and gate below
    is read from the module that ENFORCES it (scout_ladder, scout_config,
    scout_metrics, scout_sources, advisor, views.advisor.APPLY_GATE), never
    transcribed -- a card that restates a budget is one more place for it to
    be wrong while the code is right.

    Live switches (Scout on, tools on, external providers, the default
    provider) are shown as they ARE on this node, because "how it decides"
    depends on them. The provider's base URL is deliberately left out: it is
    an endpoint, not an explanation.
    """
    from ..models_advisor import AdvisorProposal
    from ..services import advisor as adv
    from ..services import log_sources
    from ..services import scout_config
    from ..services import scout_ladder as sl
    from ..services import scout_metrics
    from ..services import scout_sources
    from .advisor import APPLY_GATE

    prov = adv.get_provider(adv.default_provider_key())
    provider = None
    if prov:
        provider = {"label": prov.get("label") or prov.get("key"),
                    "kind": prov.get("kind", ""), "model": prov.get("model", ""),
                    "enabled": prov.get("enabled") is not False,
                    "leaves_lan": adv.leaves_lan(prov)}
    externals = [{"key": "external:" + x["key"],
                  "label": "%s (%s)" % (x.get("label") or x["key"], x.get("kind", "")),
                  "enabled": x.get("enabled") is not False}
                 for x in log_sources.list_sources()]
    return dict(
        ladder=[{"key": r.key, "title": r.title, "question": r.question,
                 "vantage": sl.VANTAGE_LABEL.get(r.vantage, r.vantage)}
                for r in sl.LADDER],
        path_verdicts=[{"mode": k, "verdict": v, "text": t}
                       for k, (v, t) in sl.PATH_VERDICT.items()],
        criteria=scout_config.criteria(),
        pd_enabled=scout_config.enabled(),
        nouns=sl.OBJECT_NOUN,
        safe_methods=", ".join(sl.SAFE_METHODS),
        deviation=scout_metrics.DEVIATION_FACTOR,
        baseline=scout_metrics.BASELINE,
        box_metrics=[m[1] for m in scout_metrics.BOX_METRICS],
        policy_metrics=[m[1] for m in scout_metrics.POLICY_METRICS],
        scout_on=adv.enabled(),
        scout_ready=adv.configured(),
        tools_on=adv.tools_enabled(),
        external_allowed=adv.external_allowed(),
        provider=provider,
        rounds={"now": adv.tool_rounds(), "default": adv.DEFAULT_TOOL_ROUNDS,
                "min": adv.MIN_TOOL_ROUNDS, "max": adv.MAX_TOOL_ROUNDS,
                "calls": adv.MAX_CALLS_PER_BLOCK,
                "result_bytes": adv.MAX_TOOL_RESULT_BYTES},
        tools=adv.tools_catalog(),
        sources=[{"key": k, "label": lbl, "enabled": True}
                 for k, lbl in scout_sources.BUILTIN_SOURCES] + externals,
        statuses=scout_sources.SOURCE_STATUSES,
        proposals=[{"kind": k, "effect": adv.PROPOSAL_EFFECT[k],
                    "gate": APPLY_GATE[k]} for k in AdvisorProposal.KINDS])
