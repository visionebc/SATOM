"""Self-update admin page — update the manager's own code + Python deps,
staged across the HA nodes (standby first, primary after validation).

Admin-only (``user_manage``). The write path is an ENQUEUE only: the actual
privileged update runs in ``satom-updater.service`` (root), so the
web worker is never the thing restarting itself.
"""
from __future__ import annotations

import os

from flask import (Blueprint, render_template, request, redirect, url_for,
                   flash, jsonify, current_app)
from flask_login import login_required, current_user

from .. import runtime
from ..auth.decorators import require_permission
from ..services import self_update as su
from ..services import cluster
from ..services import ha_perf
from ..services import reconciler
from ..services import update_package_service as upkg
from ..services import update_methods as um
from ..services.audit import log_action

bp = Blueprint("self_update", __name__, url_prefix="/self-update")


def _active_update(history, max_age_s=7200):
    """The update still in flight, if any, so the page resumes watching it.

    The live panel used to appear only behind ``?watch=<uid>``: reloading the
    page, or coming back to it from another one, dropped the operator into the
    history table with no sign that an update was still running. Requests
    older than ``max_age_s`` are left out so an orphaned "queued" file cannot
    pin the panel open for ever (it still shows in the history).
    """
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    for h in history or []:
        if h.get("state") not in ("queued", "running"):
            continue
        try:
            at = datetime.fromisoformat(
                str(h.get("updated_at") or "").replace("Z", "+00:00"))
            if at.tzinfo is None:
                at = at.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if (now - at).total_seconds() <= max_age_s:
            return h.get("id") or ""
    return ""


@bp.route("/")
@login_required
@require_permission("user_manage")
def index():
    su.self_report()  # refresh this node's entry in the shared (replicated) state
    check = su.check_remote(fetch=False)  # cheap: no network on page load
    history = su.recent_updates()
    hl = _ha_link_state()
    from ..services import git_service
    method = um.effective()
    watch = request.args.get("watch", "") or _active_update(history)
    return render_template(
        "self_update/index.html",
        # [SATOM-UPDATE-METHODS] one page for both ways (2026-11-24): the
        # repository pane left Settings > System and lives here now.
        update_method=method,
        update_method_set=bool(um.configured()),
        update_method_labels=um.LABELS,
        allows_git=um.allows_git(method),
        allows_packages=um.allows_packages(method),
        git_configured=git_service.remote_configured(),
        running_version=um.running_version(),
        current=check["current"],
        nodes=su.node_reports(),
        this_node=su.this_node_name(),
        this_role=su.node_role(),
        validated=su.validated_state(),
        history=history,
        branch=su.BRANCH,
        ha=cluster.full_state(),
        deploy_mode=reconciler.deploy_mode_orm(),
        reconcile=reconciler.last_status_orm(),
        # THIS node's own tick (node-local state/, never replicated): on the
        # standby the replicated record above is the PRIMARY's.
        reconcile_local=reconciler.local_status(),
        watch_promote=request.args.get("watch_promote", ""),
        watch=watch,
        # A package's progress is drawn in the package card, where Apply is.
        watch_pkg=um.allows_packages(method) and any(
            h.get("id") == watch and h.get("kind") == "package" for h in history),
        uploads=upkg.list_uploads(),
        trust=upkg.trust_state(),
        api_packs=_api_pack_state(),
        knowledge=_knowledge_state(),
        ha_link=hl,
        ha_link_shown=ha_link_shown(hl),
        ha_pair=ha_pair_present(hl),
        deploy_automation_shown=deploy_automation_shown(
            hl, reconciler.deploy_mode_orm()),
    )


def ha_pair_present(hl: dict) -> bool:
    """There is an HA pair: an HA-mode node that is the standby, or a primary
    with a standby registered. A standalone node, or an HA-mode primary with
    no peer, is not a pair."""
    return hl.get("mode") == "ha" and (hl.get("role") == "standby"
                                       or bool(hl.get("standby")))


def ha_link_shown(hl: dict) -> bool:
    """The HA link card is drawn only where there is an HA pair to link; with
    no pair it would only say "not applicable". A check that failed is shown."""
    if hl.get("error"):
        return True
    return ha_pair_present(hl)


def deploy_automation_shown(hl: dict, deploy_mode: str) -> bool:
    """The Deploy automation card is drawn only where there is an HA pair
    (2026-12-14): its staged rollout is standby first, then primary. Two
    exceptions keep it: a failed HA check (the pair is unknown), and AUTO on
    a node with no pair -- there the reconciler still applies every new
    commit by itself, so hiding the switch would hide a live auto-deploy."""
    if hl.get("error") or deploy_mode == "auto":
        return True
    return ha_pair_present(hl)


def _ha_link_state() -> dict:
    """The HA link card. Reads only (loginctl, a banner, the peer probe) --
    bounded by their own timeouts, and never raises into the page."""
    from ..services import ha_link
    try:
        return dict(ha_link.check(), error="")
    except Exception as exc:  # noqa: BLE001 — shown in the card, not a 500
        return {"error": "%s: %s" % (type(exc).__name__, exc), "verdict": "n/a",
                "problems": [], "standby": [], "applicable": False,
                "repair": {"allowed": False, "refusal": str(exc),
                           "recommended": False, "does": [], "does_not": []}}


# ---------------------------------------------------------------------------
# HA link: "can the standby fetch from me?"   [SATOM-HA-LINK-VIEWS]
# ---------------------------------------------------------------------------
# Same split as every other privileged action on this page: the web worker
# reads and ENQUEUES; the root runner restarts the unit. The preview is the
# default -- a POST without confirm=1 returns the plan and changes nothing.

@bp.route("/ha-link")
@login_required
@require_permission("user_manage")
def ha_link_check():
    """Re-run the HA link check (the card's Re-check button)."""
    from ..services import ha_link
    return jsonify(ha_link.check())


@bp.route("/ha-link/repair", methods=["POST"])
@login_required
@require_permission("user_manage")
def ha_link_repair():
    """Preview, or with ``confirm=1`` enqueue, the logind restart.

    Role-guarded in ``ha_link.request_repair`` (primary in HA mode only) and
    again by the root runner; CSRF-protected like every POST here (the global
    CSRFProtect; the page sends X-CSRFToken). A refusal answers 409 with the
    reason, so the button can say why instead of failing generically.
    """
    from ..services import ha_link
    payload = request.get_json(silent=True) or request.form
    confirm = str(payload.get("confirm") or "") in ("1", "true", "yes")
    who = getattr(current_user, "username", "?")
    try:
        res = ha_link.request_repair(who, origin="ha-link-gui",
                                     dry_run=not confirm)
    except runtime.CapabilityUnavailable as exc:
        return jsonify({"ok": False, "refused": exc.reason}), 409
    except ValueError as exc:
        return jsonify({"ok": False, "refused": str(exc)}), 400
    before = res.get("before") or {}
    if res.get("refused"):
        if confirm:
            log_action("ha.link.repair.refused", target=res.get("node") or "",
                       extra={"reason": res["refused"][:200],
                              "role": before.get("role")})
        return jsonify(res), 409
    if confirm:
        log_action("ha.link.repair", target=res.get("node") or "",
                   extra={"request": res.get("uid"), "unit": res.get("unit"),
                          "verdict_before": before.get("verdict"),
                          "problems_before": [p.get("code") for p in
                                              before.get("problems") or []],
                          "already_queued": bool(res.get("already_queued"))})
    return jsonify(res)


@bp.route("/ha-link/repair/<uid>")
@login_required
@require_permission("user_manage")
def ha_link_repair_status(uid):
    """The queued repair's progress; once it is done, a fresh check (after)."""
    from ..services import ha_link
    out = ha_link.repair_outcome(uid)
    return jsonify(out), (404 if out.get("state") == "unknown" else 200)


def _knowledge_state() -> dict:
    """The Knowledge packs block. Network-free; never raises."""
    from ..services import knowledge_fetch as kf
    try:
        return dict(kf.state(), error="")
    except Exception as exc:  # noqa: BLE001 — shown in the card, not a 500
        return {"error": "%s: %s" % (type(exc).__name__, exc), "installed": {},
                "modes": [], "mode": "", "feed_url": "", "last": {},
                "lane_labels": {}, "stale_days": 30, "role": "", "refusal": "",
                "default_feed_url": ""}


def _api_pack_state() -> dict:
    """What the API library packs section needs. Never raises: a broken pack
    directory must not take the whole update page down with it."""
    from ..services import api_pack
    try:
        packs = api_pack.list_packs()
        return {"packs": packs, "history": api_pack.import_history(),
                "pending": api_pack.pending_shipped(packs),
                "purgeable": api_pack.superseded_uploads(packs),
                "role": su.node_role(), "error": ""}
    except Exception as exc:  # noqa: BLE001 — shown in the card, not a 500
        return {"packs": [], "history": [], "pending": [], "purgeable": [],
                "role": su.node_role(),
                "error": "%s: %s" % (type(exc).__name__, exc)}


@bp.route("/check", methods=["POST"])
@login_required
@require_permission("user_manage")
def check():
    info = su.check_remote(fetch=True)
    # The version the remote offers next to the running one, so the page can
    # ask for the downgrade confirmation before the apply refuses it.
    info["version"] = um.git_target(info["target_sha"]) if info.get("behind") else {}
    return jsonify(info)


@bp.route("/apply", methods=["POST"])
@login_required
@require_permission("user_manage")
def apply():
    info = su.check_remote(fetch=True)
    target = request.form.get("target") or info["target_sha"]
    role = su.node_role()

    # ---- the staged-rollout SEGURO ------------------------------------
    others = [n for n in su.load_nodes() if n.get("name") != su.this_node_name()]
    if role == "primary" and others and not su.can_apply_to_primary(target):
        flash("Blocked by the staged-rollout safeguard: update the STANDBY to "
              "this revision and let it pass its health check first, then the "
              "PRIMARY unlocks.", "warning")
        return redirect(url_for("self_update.index", _anchor="git"))

    if info["behind"] == 0 and target == info["current"]["sha"]:
        flash("Already up to date — nothing to apply.", "info")
        return redirect(url_for("self_update.index", _anchor="git"))

    try:
        uid = su.request_update(
            target,
            by=getattr(current_user, "username", "?"),
            do_pip="do_pip" in request.form,
            do_migrate="do_migrate" in request.form,
            allow_downgrade="allow_downgrade" in request.form,
        )
    except runtime.CapabilityUnavailable as exc:
        flash(exc.reason, "warning")
        return redirect(url_for("self_update.index", _anchor="git"))
    except (um.MethodDisabled, um.DowngradeRefused) as exc:
        flash(str(exc), "warning")
        return redirect(url_for("self_update.index", _anchor="git"))
    log_action("self_update.apply", target=target,
               extra={"request": uid, "role": role,
                      "from": (info.get("current") or {}).get("sha", "")[:12],
                      "pip": "do_pip" in request.form,
                      "migrate": "do_migrate" in request.form})
    flash("Update queued (%s). The privileged runner is applying it — watch the "
          "live status below. The service will restart mid-update." % uid,
          "success")
    return redirect(url_for("self_update.index", watch=uid, _anchor="live-panel"))


@bp.route("/status/<uid>")
@login_required
@require_permission("user_manage")
def status(uid):
    st = su.update_status(uid)
    if st:
        su.reconcile_interlock(st)  # unlock the primary once the standby validated
    return jsonify(st or {"state": "unknown"})


@bp.route("/ha-mode", methods=["POST"])
@login_required
@require_permission("user_manage")
def set_mode():
    """Switch the deployment mode standalone <-> ha. The setting lives in
    the replicated app_settings table, so it can only be WRITTEN where
    Postgres is read-write: the primary."""
    mode = (request.form.get("mode") or "").strip().lower()
    if mode not in ("ha", "standalone"):
        flash("Invalid deployment mode.", "danger")
        return redirect(url_for("ha.index"))
    if su.node_role() != "primary":
        flash("The deployment mode is stored in the replicated settings — "
              "change it on the PRIMARY node (this node's database is "
              "read-only).", "warning")
        return redirect(url_for("ha.index"))
    if ha_perf.on():
        flash("The database is on another machine. Bring it back first.", "warning")
        return redirect(url_for("ha.index"))
    su.set_ha_mode(mode)
    log_action("ha.mode", target=mode)
    flash("Deployment mode set to %s." % mode.upper(), "success")
    return redirect(url_for("ha.index"))


@bp.route("/deploy-mode", methods=["POST"])
@login_required
@require_permission("user_manage")
def set_deploy_mode():
    """Toggle deploy AUTOMATION: 'auto' (reconciler drives the staged rollout)
    or 'manual' (reconciler only observes; operator applies). Replicated
    setting -> writable on the PRIMARY only."""
    mode = (request.form.get("mode") or "").strip().lower()
    if mode not in ("auto", "manual"):
        flash("Invalid deploy mode.", "danger")
        return redirect(url_for("self_update.index", _anchor="deploy-automation-card"))
    if su.node_role() != "primary":
        flash("Deploy automation is a replicated setting \u2014 change it on the "
              "PRIMARY node (this node's database is read-only).", "warning")
        return redirect(url_for("self_update.index", _anchor="deploy-automation-card"))
    reconciler.set_deploy_mode(mode)
    log_action("self_update.deploy_mode", target=mode)
    flash("Deploy automation set to %s. In AUTO the reconciler drives the staged "
          "rollout (standby first, health-gated, then primary); in MANUAL it "
          "only observes and you apply by hand." % mode.upper(), "success")
    return redirect(url_for("self_update.index", _anchor="deploy-automation-card"))


@bp.route("/methods", methods=["POST"])
@login_required
@require_permission("user_manage")
def set_methods():
    """Which ways this installation takes updates: the git repository, signed
    packages, or both (app/services/update_methods.py). Replicated setting ->
    writable on the PRIMARY only, like the deploy mode."""
    value = (request.form.get("method") or "").strip().lower()
    if value not in um.CHOICES:
        flash("Invalid update method.", "danger")
        return redirect(url_for("self_update.index", _anchor="update-methods"))
    if su.node_role() != "primary":
        flash("Update methods is a replicated setting \u2014 change it on the "
              "PRIMARY node (this node's database is read-only).", "warning")
        return redirect(url_for("self_update.index", _anchor="update-methods"))
    before = um.effective()
    um.set_method(value)
    log_action("self_update.methods", target=value, extra={"from": before})
    flash("Update methods set to: %s." % um.LABELS[value], "success")
    return redirect(url_for("self_update.index", _anchor="update-methods"))


@bp.route("/promote", methods=["POST"])
@login_required
@require_permission("user_manage")
def promote():
    """Guarded MANUAL failover: promote THIS node's Postgres to primary. Enqueue
    only — the privileged runner runs satom-promote.sh. Requires typing the node's
    hostname to confirm; only valid on a standby."""
    confirm = (request.form.get("confirm_host") or "").strip()
    this_node = su.this_node_name()
    if not cluster.promote_eligible():
        flash("This node is not a standby — promotion is only valid on the node "
              "currently in recovery.", "warning")
        return redirect(url_for("ha.index"))
    if confirm != this_node:
        flash("Confirmation failed: type this node's hostname (%s) exactly to "
              "promote it." % this_node, "danger")
        return redirect(url_for("ha.index"))
    try:
        uid = cluster.request_promote(by=getattr(current_user, "username", "?"))
    except runtime.CapabilityUnavailable as exc:
        flash(exc.reason, "warning")
        return redirect(url_for("ha.index"))
    log_action("ha.promote", target=this_node, extra={"request": uid})
    flash("Failover queued (%s). The privileged runner is promoting this node to "
          "PRIMARY and starting the app — watch the status below. Only promote "
          "when the old primary is confirmed DOWN." % uid, "success")
    return redirect(url_for("ha.index", watch_promote=uid))


@bp.route("/promote-status/<uid>")
@login_required
@require_permission("user_manage")
def promote_status(uid):
    return jsonify(cluster.promote_status(uid) or {"state": "unknown"})


@bp.route("/nodes", methods=["POST"])
@login_required
@require_permission("user_manage")
def save_node():
    """Register / update the secondary HA node from the admin console (writes
    data/ha_nodes.json; rsync carries it to the peer on the next data sync)."""
    name = (request.form.get("name") or "").strip()
    host = (request.form.get("host") or "").strip()
    desc = (request.form.get("desc") or "").strip()
    if not name or not host:
        flash("Both a node name (hostname) and a host/IP are required.", "danger")
    else:
        su.upsert_node(name, host, desc)
        log_action("ha.node.save", target=name, extra={"host": host})
        flash("HA node '%s' (%s) saved. It propagates to the peer on the next "
              "data sync; its live state is probed on this page." % (name, host),
              "success")
    return redirect(url_for("ha.index"))


@bp.route("/nodes/delete", methods=["POST"])
@login_required
@require_permission("user_manage")
def delete_node():
    name = (request.form.get("name") or "").strip()
    if name == su.this_node_name():
        flash("Cannot remove this node (self) from the HA registry.", "warning")
    else:
        su.remove_node(name)
        log_action("ha.node.delete", target=name)
        flash("HA node '%s' removed from the registry." % name, "info")
    return redirect(url_for("ha.index"))

# ---------------------------------------------------------------------------
# offline update packages
# ---------------------------------------------------------------------------
@bp.route("/package/upload", methods=["POST"])
@login_required
@require_permission("user_manage")
def package_upload():
    """Stage a signed update package. Staging is NOT applying: nothing is
    trusted until the operator has read the preflight and pressed Apply, and
    even then the privileged runner re-verifies everything from scratch."""
    if not um.allows_packages():
        flash(upkg.PACKAGES_OFF, "warning")
        return redirect(url_for("self_update.index", _anchor="upload"))
    f = request.files.get("package")
    if not f or not f.filename:
        flash("Choose a package file to upload.", "danger")
        return redirect(url_for("self_update.index", _anchor="upload"))
    try:
        info = upkg.save_upload(f.stream, f.filename)
    except upkg.PackageError as exc:
        flash("Upload rejected: %s" % exc, "danger")
        return redirect(url_for("self_update.index", _anchor="upload"))
    except OSError as exc:
        flash("Upload failed: %s" % exc, "danger")
        return redirect(url_for("self_update.index", _anchor="upload"))
    log_action("update_package.upload", target=info["name"],
               extra={"size": info["size"]})
    flash("Staged %s. Review the preflight below before applying."
          % info["name"], "success")
    return redirect(url_for("self_update.index", pkg=info["name"],
                            _anchor="offline-package"))


#: The three files the page takes, by name (the single Upload card).
UPLOAD_KINDS = ("satom-update-<version>.tar.gz", "satom-apipack-<version>.tar.gz",
                "satom-kbpack-<date>.tar.gz")


@bp.route("/upload", methods=["POST"])
@login_required
@require_permission("user_manage")
def upload_any():
    """One upload for the three files: an update package goes to staging and
    its preflight, an API pack or a kbpack to the pack list (each still
    verified on import). Routed by the file name, never by its content."""
    from ..services import api_pack
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Choose a file to upload.", "danger")
        return redirect(url_for("self_update.index", _anchor="upload"))
    base = os.path.basename(f.filename.replace("\\", "/"))
    if base.startswith(upkg.INSTALLER_PREFIXES):
        flash(upkg.installer_bundle_message(base), "danger")
        return redirect(url_for("self_update.index", _anchor="upload"))
    if base.startswith("satom-update-"):
        if not um.allows_packages():
            flash(upkg.PACKAGES_OFF, "warning")
            return redirect(url_for("self_update.index", _anchor="update-methods"))
        try:
            info = upkg.save_upload(f.stream, f.filename)
        except upkg.PackageError as exc:
            flash("Upload rejected: %s" % exc, "danger")
            return redirect(url_for("self_update.index", _anchor="upload"))
        except OSError as exc:
            flash("Upload failed: %s" % exc, "danger")
            return redirect(url_for("self_update.index", _anchor="upload"))
        log_action("update_package.upload", target=info["name"],
                   extra={"size": info["size"]})
        flash("Staged %s. Review the preflight below before applying."
              % info["name"], "success")
        return redirect(url_for("self_update.index", pkg=info["name"],
                                _anchor="offline-package"))
    if api_pack.PACK_NAME_RE.match(base):
        try:
            info = api_pack.save_upload(f.stream, f.filename)
        except (api_pack.PackError, OSError) as exc:
            flash("Pack upload rejected: %s" % exc, "danger")
            return redirect(url_for("self_update.index", _anchor="upload"))
        log_action("apipack.upload", target=info["name"], extra={"size": info["size"]})
        flash("Staged %s. Pick the items to import below." % info["name"], "success")
        return redirect(url_for("self_update.index", apipack="uploaded:" + info["name"],
                                _anchor="api-packs"))
    flash("%r is none of the files this page takes: %s." % (base[:120], ", ".join(UPLOAD_KINDS)),
          "danger")
    return redirect(url_for("self_update.index", _anchor="upload"))


@bp.route("/package/preflight/<name>")
@login_required
@require_permission("user_manage")
def package_preflight(name):
    try:
        return jsonify(upkg.preflight(name))
    except upkg.PackageError as exc:
        return jsonify({"name": name, "checks": [
            {"id": "package", "label": "Package", "status": "fail",
             "detail": str(exc)}], "can_apply": False,
            "blocking": ["package"]}), 400


@bp.route("/package/delete", methods=["POST"])
@login_required
@require_permission("user_manage")
def package_delete():
    name = request.form.get("name") or ""
    try:
        upkg.delete_upload(name)
        log_action("update_package.delete", target=name)
        flash("Removed %s from the staging area." % name, "info")
    except upkg.PackageError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("self_update.index", _anchor="offline-package"))


@bp.route("/package/apply", methods=["POST"])
@login_required
@require_permission("user_manage")
def package_apply():
    """Queue an offline package apply.

    Re-runs preflight server-side. The page the operator saw could be minutes
    old, and 'the button was enabled' is not a safety property — the decision
    has to be made against the state that exists now.
    """
    name = request.form.get("name") or ""
    allow_downgrade = "allow_downgrade" in request.form
    try:
        pre = upkg.preflight(name)
    except upkg.PackageError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("self_update.index", _anchor="offline-package"))

    if not pre.get("can_apply"):
        flash("Refused: this package still fails preflight (%s). Nothing was "
              "applied." % ", ".join(pre.get("blocking") or ["unknown"]),
              "danger")
        return redirect(url_for("self_update.index", pkg=name,
                                _anchor="offline-package"))
    if pre.get("is_downgrade") and not allow_downgrade:
        flash("This package is OLDER than the running version. Tick the "
              "downgrade confirmation to proceed — migrations are not "
              "reversed, so keep the database backup.", "warning")
        return redirect(url_for("self_update.index", pkg=name,
                                _anchor="offline-package"))

    try:
        uid = upkg.request_package_apply(
            name, by=getattr(current_user, "username", "?"),
            allow_downgrade=allow_downgrade,
            do_backup="skip_backup" not in request.form)
    except upkg.PackageError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("self_update.index", _anchor="offline-package"))
    except runtime.CapabilityUnavailable as exc:
        flash(exc.reason, "warning")
        return redirect(url_for("self_update.index", _anchor="offline-package"))

    log_action("update_package.apply", target=name,
               extra={"from": pre.get("current_version"),
                      "to": (pre.get("manifest") or {}).get("version"),
                      "downgrade": bool(pre.get("is_downgrade")),
                      "queued": uid})
    flash("Package apply queued (%s). The privileged runner is verifying the "
          "signature again and applying it — watch the live status below. The "
          "service restarts mid-update." % uid, "success")
    return redirect(url_for("self_update.index", watch=uid,
                            _anchor="offline-package"))


@bp.route("/package/feed")
@login_required
@require_permission("user_manage")
def package_feed():
    """What satom-system-upgrades/latest.json offers. Asked by the page AFTER
    it renders, so a node with no internet never waits on it to load."""
    return jsonify(upkg.check_feed())


def _feed_worker(full=False):
    def work(app, jid):
        from ..services import jobs as jobsvc

        def progress(done, total):
            jobsvc.set_progress(jid, int(done * 100 / total) if total else 100,
                                "Downloaded %d of %d MB" % (done >> 20, total >> 20))

        with app.app_context():
            res = upkg.download_from_feed(progress=progress, full=full)
        jobsvc.finish_success(jid, result=res, message="Downloaded and staged %s"
                              % res["name"])
        return res
    return work


@bp.route("/package/fetch", methods=["POST"])
@login_required
@require_permission("user_manage")
def package_fetch():
    """Download the feed's package into staging as a background job. It is
    staged, not applied: the operator still reads the preflight first."""
    from ..services import jobs as jobsvc
    if not um.allows_packages():
        return jsonify({"error": upkg.PACKAGES_OFF}), 409
    actor = getattr(current_user, "username", "") or ""
    # ?full=1: the full package even when the feed has a delta for this node.
    full = (request.args.get("full") or request.form.get("full") or "") == "1"
    job = jobsvc.create_job("update_package_download", "Downloading the update package",
                            by=actor, cancelable=False, meta={"full": full})
    jobsvc.run_async(current_app._get_current_object(), job["id"], _feed_worker(full))
    log_action("update_package.download", target="feed",
               extra={"feed": upkg.feed.feed_url(), "job": job["id"], "full": full})
    return jsonify({"job_id": job["id"]}), 202


# ---------------------------------------------------------------------------
# API library packs (docs/api-library.md §11)
# ---------------------------------------------------------------------------
def _standby_refusal():
    """A standby's Postgres is read-only: an import there could only fail half
    way. Its library arrives by replication and its files by the data sync."""
    if su.node_role() == "standby":
        return ("This node is the STANDBY — its database is read-only. Import the "
                "pack on the PRIMARY: the library replicates here, and the data "
                "sync copies the release notes and field schemas.")
    return ""


@bp.route("/apipack/inspect")
@login_required
@require_permission("user_manage")
def apipack_inspect():
    from ..services import api_pack
    source = request.args.get("source") or ""
    name = request.args.get("name") or ""
    try:
        res = api_pack.inspect_pack(api_pack.resolve_pack(source, name))
    except api_pack.PackError as exc:
        return jsonify({"source": source, "name": name, "error": str(exc)}), 400
    res.update(source=source, name=name, refusal=_standby_refusal())
    return jsonify(res)


@bp.route("/apipack/upload", methods=["POST"])
@login_required
@require_permission("user_manage")
def apipack_upload():
    from ..services import api_pack
    f = request.files.get("apipack")
    if not f or not f.filename:
        flash("Choose an API pack file to upload.", "danger")
        return redirect(url_for("self_update.index", _anchor="api-packs"))
    try:
        info = api_pack.save_upload(f.stream, f.filename)
    except (api_pack.PackError, OSError) as exc:
        flash("API pack upload rejected: %s" % exc, "danger")
        return redirect(url_for("self_update.index", _anchor="api-packs"))
    log_action("apipack.upload", target=info["name"], extra={"size": info["size"]})
    flash("Staged %s. Pick the items to import below." % info["name"], "success")
    return redirect(url_for("self_update.index", apipack="uploaded:" + info["name"],
                            _anchor="api-packs"))


@bp.route("/apipack/delete", methods=["POST"])
@login_required
@require_permission("user_manage")
def apipack_delete():
    from ..services import api_pack
    name = request.form.get("name") or ""
    try:
        api_pack.delete_upload(name)
        log_action("apipack.delete", target=name)
        flash("Removed %s." % name, "info")
    except (api_pack.PackError, OSError) as exc:
        flash(str(exc), "danger")
    return redirect(url_for("self_update.index", _anchor="api-packs"))


@bp.route("/apipack/purge", methods=["POST"])
@login_required
@require_permission("user_manage")
def apipack_purge():
    """Remove every uploaded pack a newer one of its lineage carries."""
    from ..services import api_pack
    try:
        removed = api_pack.purge_superseded_uploads()
    except (api_pack.PackError, OSError) as exc:
        flash(str(exc), "danger")
        return redirect(url_for("self_update.index", _anchor="api-packs"))
    for name in removed:
        log_action("apipack.delete", target=name, extra={"via": "purge"})
    flash("Removed %d old pack(s)." % len(removed) if removed
          else "No old pack to remove.", "info")
    return redirect(url_for("self_update.index", _anchor="api-packs"))


def _apipack_worker(path: str, ids: list, actor: str):
    def work(app, jid):
        from ..services import api_pack
        from ..services import jobs as jobsvc

        def progress(done, total, item_id):
            pct = int(done * 100 / total) if total else 100
            jobsvc.set_progress(jid, pct, ("Importing %s (%d of %d)" % (item_id, done + 1, total))
                                if item_id else "Imported %d item(s)" % total)

        with app.app_context():
            res = api_pack.import_pack(path, ids=ids, actor=actor, progress=progress)
        # Recorded before the verdict, so a red job still shows item by item
        # what went in and what did not.
        jobsvc.update_job(jid, result=res)
        if res["errors"]:
            # Partial imports are kept (each item is independent); the job
            # still ends red so nobody reads "some failed" as "done".
            failed = [r["id"] for r in res["items"] if r.get("error")]
            raise RuntimeError("%d of %d item(s) failed: %s — the other %d were imported"
                               % (res["errors"], len(res["items"]), ", ".join(failed[:5]),
                                  res["imported"]))
        jobsvc.finish_success(jid, result=res, message="Imported %d item(s) from pack %s"
                              % (res["imported"], res["version"]))
        return res
    return work


@bp.route("/apipack/import", methods=["POST"])
@login_required
@require_permission("user_manage")
def apipack_import():
    """Import the ticked items as a background job; the page follows it."""
    from ..services import api_pack
    from ..services import jobs as jobsvc
    refusal = _standby_refusal()
    if refusal:
        return jsonify({"error": refusal}), 409
    source = request.form.get("source") or ""
    name = request.form.get("name") or ""
    ids = [i for i in request.form.getlist("ids") if i]
    if not ids:
        return jsonify({"error": "Tick at least one item to import."}), 400
    try:
        path = api_pack.resolve_pack(source, name)
    except api_pack.PackError as exc:
        return jsonify({"error": str(exc)}), 400
    actor = getattr(current_user, "username", "") or ""
    job = jobsvc.create_job("apipack_import", "Importing API pack %s" % name,
                            by=actor, cancelable=False,
                            meta={"pack": name, "source": source, "items": len(ids)})
    jobsvc.run_async(current_app._get_current_object(), job["id"],
                     _apipack_worker(str(path), ids, actor))
    log_action("apipack.import", target=name, extra={"source": source, "items": len(ids),
                                                     "job": job["id"]})
    return jsonify({"job_id": job["id"]}), 202


# ---------------------------------------------------------------------------
# Knowledge packs from the online feed (services/knowledge_fetch.py)
# ---------------------------------------------------------------------------
@bp.route("/knowledge/check", methods=["POST"])
@login_required
@require_permission("user_manage")
def knowledge_check():
    """What the knowledge feed offers against what this node imported. Asked
    by the page AFTER it renders, so an offline node never waits on it."""
    from ..services import knowledge_fetch as kf
    res = kf.check()
    res["refusal"] = kf.standby_reason()
    return jsonify(res)


def _knowledge_worker(do_import: bool, actor: str):
    def work(app, jid):
        from ..services import jobs as jobsvc
        from ..services import knowledge_fetch as kf

        def progress(done, total, *_):
            jobsvc.set_progress(jid, int(done * 100 / total) if total else 100,
                                "%d of %d" % (done, total))

        with app.app_context():
            res = kf.run(do_download=True, do_import=do_import, actor=actor,
                         trigger="console", progress=progress)
        jobsvc.update_job(jid, result=res)
        if res["status"] in (kf.ST_ERROR, kf.ST_FAILED, kf.ST_STANDBY):
            raise RuntimeError(res["message"])
        jobsvc.finish_success(jid, result=res, message=res["message"])
        return res
    return work


def _knowledge_job(do_import: bool):
    from ..services import jobs as jobsvc
    from ..services import knowledge_fetch as kf
    refusal = kf.standby_reason()
    if refusal:
        return jsonify({"error": refusal}), 409
    actor = getattr(current_user, "username", "") or ""
    verb = "Importing" if do_import else "Downloading"
    job = jobsvc.create_job("knowledge_fetch", "%s the knowledge pack" % verb,
                            by=actor, cancelable=False, meta={"import": do_import})
    jobsvc.run_async(current_app._get_current_object(), job["id"],
                     _knowledge_worker(do_import, actor))
    log_action("knowledge.import" if do_import else "knowledge.download",
               target="feed", extra={"feed": kf.feed_url(), "job": job["id"]})
    return jsonify({"job_id": job["id"]}), 202


@bp.route("/knowledge/download", methods=["POST"])
@login_required
@require_permission("user_manage")
def knowledge_download():
    """Download the feed's pack into the API-pack upload area (sha256-checked)."""
    return _knowledge_job(do_import=False)


@bp.route("/knowledge/import", methods=["POST"])
@login_required
@require_permission("user_manage")
def knowledge_import():
    """Download (if needed) and import the feed's pack; signature verified by
    the import. Primary only."""
    return _knowledge_job(do_import=True)


@bp.route("/knowledge/settings", methods=["POST"])
@login_required
@require_permission("user_manage")
def knowledge_settings():
    """Mode + feed URL. Replicated settings: written on the PRIMARY only."""
    from ..services import knowledge_fetch as kf
    if su.node_role() == "standby":
        flash("Knowledge settings are replicated — change them on the PRIMARY "
              "node (this node's database is read-only).", "warning")
        return redirect(url_for("self_update.index", _anchor="knowledge-packs"))
    mode = (request.form.get("mode") or "").strip()
    feed = (request.form.get("feed_url") or "").strip()
    try:
        kf.save_settings(mode, feed)
    except ValueError as exc:
        flash("Knowledge settings not saved: %s" % exc, "danger")
        return redirect(url_for("self_update.index", _anchor="knowledge-packs"))
    log_action("knowledge.settings", target=mode, extra={"feed_url": kf.feed_url()})
    flash("Knowledge fetch mode set to %s." % mode, "success")
    return redirect(url_for("self_update.index", _anchor="knowledge-packs"))
