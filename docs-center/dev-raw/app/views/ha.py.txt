"""High Availability admin page — the cluster's own view: the node architecture
graph, the deployment mode (HA/standalone), the HA node registry (add / update /
remove nodes), live Postgres streaming-replication state, and the guarded manual
failover.

Split out of the Software Update page (2026-07-12) so the two concerns each get
their own nav entry: *Software Update* (check/apply the manager's code) and
*High Availability* (the cluster topology and how the nodes are kept in sync).

Admin-only (``user_manage``). All reads are local (the app's own Postgres) plus
best-effort HTTP probes of the peer — a page load never touches a FortiWeb. The
mutating actions (mode, node registry, promote) live in the ``self_update``
blueprint and redirect back here; this view renders the graph, the failover
drill (services.ha_drill) and the guide for a real switch.
"""
from __future__ import annotations

from flask import (Blueprint, current_app, flash, jsonify, redirect, render_template, request,
                   url_for)
from flask_babel import gettext as _
from flask_login import current_user, login_required

from .. import runtime
from ..auth.decorators import require_permission
from ..extensions import csrf
from ..services import cluster, ha_auto, ha_drill, ha_perf, reconciler
from ..services import self_update as su
from ..services import settings_store as ss
from ..services.audit import log_action

bp = Blueprint("ha", __name__, url_prefix="/high-availability")


@bp.route("/")
@login_required
@require_permission("user_manage")
def index():
    su.self_report()  # refresh this node's entry in the shared (replicated) state
    # full_state() live-probes the peer over HTTP, so the secondary node card
    # shows its real role/revision/health even though a read-only standby cannot
    # self-report into the replicated settings store. Feed the same probed list
    # to the cards (nodes=) and to the rest of the page (ha=).
    ha = cluster.full_state()
    return render_template(
        "high_availability/index.html",
        nodes=ha["nodes"],
        this_node=su.this_node_name(),
        this_role=su.node_role(),
        validated=su.validated_state(),
        branch=su.BRANCH,
        ha=ha,
        deploy_mode=reconciler.deploy_mode_orm(),
        reconcile=reconciler.last_status_orm(),
        watch_promote=request.args.get("watch_promote", ""),
        proven=ha_drill.last_proven(), drill_refusal=ha_drill.refusal(),
        auto=ha_auto.view(), perf=ha_perf.state(), watch_move=request.args.get("watch_move", ""),
    )


@bp.route("/database/check", methods=["POST"])
@login_required
@require_permission("user_manage")
def database_check():
    """Is this database good for High performance? Reads only."""
    try:
        return jsonify({"rows": ha_perf.check(ha_perf.parse(request.form))})
    except ha_perf.Refused as exc:
        return jsonify({"rows": [{"level": "error", "text": str(exc)}]})


@bp.route("/database/move", methods=["POST"])
@login_required
@require_permission("user_manage")
def database_move():
    """Start High performance (``out``) or return to two servers (``back``)."""
    way = request.form.get("way", "")
    target = None
    refuse = ha_perf.refusal(way) if way in ("out", "back") else "Unknown request."
    if not refuse and way == "out":
        try:
            target = ha_perf.parse(request.form)
            refuse = " ".join(r["text"] for r in ha_perf.check(target) if r["level"] == "error")
        except ha_perf.Refused as exc:
            refuse = str(exc)
    if refuse:
        flash(_(refuse), "warning")
        return redirect(url_for("ha.index", _anchor="deployment-mode"))
    uid = ha_perf.request_move(way, current_user.username, target)
    log_action("ha.db_move", way, detail="to %s" % target["host"] if target else "to the local database")
    return redirect(url_for("ha.index", watch_move=uid, _anchor="live-panel"))


@bp.route("/hand-over", methods=["POST"])
@login_required
@require_permission("user_manage")
def hand_over():
    """High performance: the other server becomes the active one."""
    try:
        name = ha_perf.hand_over()
    except ha_perf.Refused as exc:
        flash(_(str(exc)), "warning")
    else:
        log_action("ha.hand_over", name)
        flash(_("%(name)s becomes the active server in less than a minute.", name=name), "success")
    return redirect(url_for("ha.index", _anchor="deployment-mode"))


@bp.route("/takeover", methods=["POST"])
@login_required
@require_permission("user_manage")
def takeover():
    """Automatic takeover of a pair: ``on`` (with its addresses), ``off``, or ``switch`` now."""
    what, came_by = request.form.get("do", ""), request.host.rsplit(":", 1)[0]
    try:
        if what == "on":
            cfg = ha_auto.turn_on(request.form, came_by)
            log_action("ha.takeover", "on", detail="shared address %s, %d s" % (cfg["vip"], cfg["dead"]))
            flash(_("Automatic takeover is on. The shared address is ready in a few seconds."), "success")
        elif what == "off":
            ha_auto.turn_off(came_by)
            log_action("ha.takeover", "off")
            flash(_("Automatic takeover is off. The shared address does not answer any more."), "success")
        elif what == "switch":
            name = ha_auto.switch()
            log_action("ha.takeover", "switch", detail="to %s" % name)
            flash(_("%(name)s becomes the active server in a few seconds. Load the page again then.", name=name), "success")
    except ha_auto.Refused as exc:
        flash(_(exc.args[0]) % tuple(_(x) for x in exc.args[1:]), "warning")
    return redirect(url_for("ha.index", _anchor="takeover"))


@bp.route("/drill")
@login_required
@require_permission("user_manage")
def drill():
    rows = ha_drill.history()
    drills = [r for r in rows if r.kind == "drill"]
    row = next((r for r in rows if r.id == request.args.get("id", type=int)), None) \
        or (drills[0] if drills else None)
    return render_template(
        "high_availability/drill.html", rows=rows, row=row, checks=ha_drill.shown(row),
        proven=ha_drill.last_proven(), refusal=ha_drill.refusal(), limit=ha_drill.limit_days(),
        schedule=ha_drill.schedule_row(), writable=su.node_role() != "standby")


@bp.route("/drill/run", methods=["POST"])
@login_required
@require_permission("user_manage")
def drill_run():
    try:
        ha_drill.start_job(current_user.username, current_app._get_current_object())
    except ha_drill.Refused as exc:
        flash(_(str(exc)), "warning")
    else:
        log_action("ha.drill", "failover drill")
        flash(_("The drill is running. The result appears on this page."), "success")
    return redirect(url_for("ha.drill"))


@bp.route("/drill/schedule", methods=["POST"])
@login_required
@require_permission("user_manage")
def drill_schedule():
    on, days = bool(request.form.get("on")), request.form.get("days", type=int) or 0
    try:
        ha_drill.set_schedule(on, days)
    except ValueError as exc:
        flash(_(str(exc)), "warning")
    else:
        log_action("ha.drill_schedule", "on" if on else "off", detail="limit %d days" % days)
        flash(_("Saved."), "success")
    return redirect(url_for("ha.drill"))


@bp.route("/switch", methods=["GET", "POST"])
@login_required
@require_permission("user_manage")
def switch():
    """The guide for the real switch. SATOM starts nothing here: the POST only
    stores what the people who did it write down."""
    f = request.form
    if request.method == "POST":
        try:
            row = ha_drill.record_switch(
                f.get("old", ""), f.get("new", ""), ss.parse_local(f.get("when")),
                f.get("minutes", ""), f.get("good") == "yes", f.get("note", ""), current_user.username)
        except ValueError as exc:
            flash(_(str(exc)), "warning")
        else:
            log_action("ha.switch_result", "%s to %s" % (row.node, row.peer), detail=row.state)
            flash(_("The result is stored."), "success")
            return redirect(url_for("ha.drill"))
    this = su.this_node_name()
    names = [this] + [n["name"] for n in su.peer_nodes()]
    role = su.node_role()
    return render_template(
        "high_availability/switch.html", names=names, form=f, container=runtime.is_container_runtime(),
        writable=role != "standby", tz=ss.tz_name(), proven=ha_drill.last_proven())


@bp.route("/peer/drill", methods=["POST"])
@csrf.exempt
def peer_drill():
    """The other node's drill asks this one (services.ha_drill). No session:
    the signature of the pair is the only way in, checked before anything is
    read from the body."""
    from ..services import node_security as nsec
    if (request.content_length or 0) > ha_drill.MAX_REQUEST:
        return jsonify({"error": "too large"}), 413
    verdict = nsec.verify_request(request)
    if verdict is None:
        return jsonify({"error": "node identity key not configured"}), 503
    if not verdict:
        return jsonify({"error": "bad node key"}), 403
    try:
        return jsonify(ha_drill.answer(request.get_data()))
    except ha_drill.BadRequest as exc:
        return jsonify({"error": str(exc)}), 400
