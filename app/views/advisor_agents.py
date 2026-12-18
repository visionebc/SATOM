"""Scout -> other agents: the review pages and the registry API.

Routes hang off the ``advisor`` blueprint (imported at the end of
:mod:`app.views.advisor`) so they sit wherever Scout sits -- every ADOM's
sidebar renders that blueprint, and a second blueprint would have to be added
to every ADOM's allow-list to be reachable at all.

GET  /advisor/agents/conversations              consultations this user may read
GET  /advisor/agents/conversations/<id>         one transcript, turn by turn
GET  /advisor/agents/conversations/<id>.json    the same, for API callers
GET  /advisor/agents/registry                   the registered agents (no secrets)
POST /advisor/agents/registry/save              create / replace one agent
POST /advisor/agents/registry/<key>/delete
POST /advisor/agents/registry/<key>/test        one short question, nothing filed

Reading a transcript needs ``advisor.use`` and is limited to the operator's
own consultations, or every one for a user who manages users -- the rule the
conversations already follow. The registry needs ``advisor.configure``.
"""
from __future__ import annotations

from flask import abort, jsonify, render_template, request
from flask_login import current_user, login_required

from ..auth.decorators import require_permission
from ..models import Permission
from ..services import scout_agents as SA
from ..services.audit import log_action
from .advisor import bp


@bp.route("/agents/conversations")
@login_required
@require_permission("advisor.use")
def agent_conversations():
    try:
        conv = int(request.args.get("conversation") or 0) or None
    except (TypeError, ValueError):
        conv = None
    rows = SA.visible_consults(current_user, conversation_id=conv)
    if request.args.get("format") == "json":
        return jsonify({"consultations": [r.summary() for r in rows]})
    return render_template("advisor/agent_conversations.html", rows=rows,
                           conversation=conv,
                           sees_all=current_user.can(Permission.USER_MANAGE))


def _visible_or_404(cid: int):
    row = SA.visible_consult(current_user, cid)
    if row is None:
        # Same answer as a consultation that does not exist, so an id cannot
        # be probed for another operator's conversations.
        abort(404)
    return row


@bp.route("/agents/conversations/<int:cid>")
@login_required
@require_permission("advisor.use")
def agent_conversation(cid: int):
    row = _visible_or_404(cid)
    return render_template("advisor/agent_conversation.html", row=row,
                           turns=row.transcript())


@bp.route("/agents/conversations/<int:cid>.json")
@login_required
@require_permission("advisor.use")
def agent_conversation_json(cid: int):
    row = _visible_or_404(cid)
    return jsonify({"consultation": row.summary() | {"transcript": row.transcript()}})


# ---------------------------------------------------------------------------
# registry (Settings -> AI -> Scout -> Agents)
# ---------------------------------------------------------------------------

def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@bp.route("/agents/registry")
@login_required
@require_permission("advisor.configure")
def agent_registry():
    from ..services import advisor as adv
    return jsonify({
        "agents": [SA.public(a) for a in SA.list_agents()],
        "kinds": list(SA.KINDS),
        "connections": adv.connection_choices(),
        "tools_enabled": adv.tools_enabled(),
        "external_allowed": adv.external_allowed(),
        "limits": {"max_turns": [SA.MIN_TURNS, SA.MAX_TURNS, SA.DEFAULT_MAX_TURNS],
                   "timeout_s": [SA.MIN_TIMEOUT_S, SA.MAX_TIMEOUT_S, SA.DEFAULT_TIMEOUT_S]},
        "default_persona": SA.DEFAULT_PERSONA,
    })


def _agent_from(d: dict) -> dict:
    return {
        "key": str(d.get("key") or "").strip().lower(),
        "label": str(d.get("label") or ""), "specialty": str(d.get("specialty") or ""),
        "kind": str(d.get("kind") or ""), "base_url": str(d.get("base_url") or ""),
        "model": str(d.get("model") or ""), "persona": str(d.get("persona") or ""),
        "connection": str(d.get("connection") or ""),
        "auth": str(d.get("auth") or "") or None,
        "auth_config": d.get("auth_config") if isinstance(d.get("auth_config"), dict) else None,
        "enabled": bool(d.get("enabled", True)),
        "max_turns": d.get("max_turns"), "timeout_s": d.get("timeout_s"),
    }


@bp.route("/agents/registry/save", methods=["POST"])
@login_required
@require_permission("advisor.configure")
def agent_registry_save():
    d = _body()
    fields = _agent_from(d)
    existed = SA.get_agent(fields["key"]) is not None
    try:
        saved = SA.save_agent(**fields, api_key=(d.get("api_key") or None))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    log_action("settings.scout_agent_save", saved["key"], {
        "kind": saved["kind"], "base_url": saved["base_url"], "model": saved["model"],
        "enabled": saved["enabled"], "external": saved["external"],
        "connection": saved.get("connection") or "", "auth": saved.get("auth") or "api_key",
        "token_url": (saved.get("auth_config") or {}).get("token_url") or "",
        "created": not existed,
        "secret_changed": bool(d.get("api_key"))})
    return jsonify({"ok": True, "agent": SA.public(saved)})


@bp.route("/agents/registry/<key>/delete", methods=["POST"])
@login_required
@require_permission("advisor.configure")
def agent_registry_delete(key: str):
    gone = SA.delete_agent(key)
    log_action("settings.scout_agent_delete", key, {"existed": gone})
    return jsonify({"ok": gone, **({} if gone else {"error": f"no agent {key!r}"})})


@bp.route("/agents/registry/<key>/test", methods=["POST"])
@login_required
@require_permission("advisor.configure")
def agent_registry_test(key: str):
    agent = SA.get_agent(key)
    if agent is None:
        return jsonify({"ok": False, "error": f"no agent {key!r} -- save it first"}), 404
    ok, text = SA.test_agent(agent)
    log_action("settings.scout_agent_test", key, {"ok": ok, "external": agent["external"],
                                                    "detail": text[:200]})
    return jsonify({"ok": ok, "reply" if ok else "error": text})
