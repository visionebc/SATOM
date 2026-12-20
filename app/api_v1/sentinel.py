"""/api/v1/sentinel/coordination — response delegation to a peer responder.

When SATOM and VEYRS manage the same appliances, ONE of them may write to
them. The owner's decision (2026-11-29): with both connected, VEYRS responds
and SATOM's Sentinel must not; going back to SATOM is a manual, audited act,
never an automatic failover.

* ``GET  /api/v1/sentinel/coordination`` — read scope, global token: is this
  SATOM's responder active? (``responder_active`` = armed AND not delegated).
* ``PUT  /api/v1/sentinel/coordination`` ``{"delegate": true, "peer": "...",
  "reason": "..."}`` — admin scope, global token, the explicit
  ``sentinel_delegation`` capability: turns ``sentinel.response_enabled`` off
  and sets ``sentinel.response_delegated``, recording peer, time and token.
  The kill-switch gate and the response runner both honour the delegation, so
  re-arming the engine or applying a mode does not undo it. Idempotent: a
  delegation already in place keeps its original "since".
* ``"delegate": false`` is REFUSED (409 ``release_is_manual``): a user
  administrator takes response back in Settings -> Sentinel, where the save is
  audited. A peer that goes away therefore leaves this SATOM alert-only, the
  safe direction.

``sentinel_delegation`` is CONFINED (models_api_token.CONFINED_CAPABILITIES):
the peer's token reaches these two routes and nothing else of the API.
"""
from __future__ import annotations

from flask import g, jsonify, request

from ..extensions import limiter
from ..services.audit import log_action
from . import bp
from .auth import _err, audit_extra, declares_capability, token_required


def _doc() -> dict:
    from ..services.sentinel import config, modes
    enabled = bool(config.get("response_enabled"))
    dlg = config.delegation()
    return {"response_enabled": enabled, "delegated": dlg["delegated"],
            "delegated_to": dlg["to"], "delegated_since": dlg["since"],
            "responder_active": enabled and not dlg["delegated"],
            "mode": modes.current()["key"]}


def _global_only():
    if (g.api_token.product or "global") != "global":
        return _err(403, "wrong_product",
                    "Sentinel coordination concerns the whole installation; it "
                    "needs a token bound to the 'global' ADOM.")
    return None


@bp.route("/sentinel/coordination", methods=["GET"])
@limiter.limit("120 per minute")
@token_required("read")
@declares_capability("sentinel_delegation")
def sentinel_coordination():
    """Whether this SATOM's Sentinel responder is active or delegated (global token only).

    Any global read token may ask; the confined ``sentinel_delegation`` token
    of the peer reaches it too, so the peer reads back with the token it
    delegated with.
    """
    denied = _global_only()
    if denied is not None:
        return denied
    return jsonify(_doc())


@bp.route("/sentinel/coordination", methods=["PUT"])
@limiter.limit("30 per minute")
@token_required("admin")
@declares_capability("sentinel_delegation")
def sentinel_delegate():
    """Delegate response to a peer responder: this SATOM's Sentinel goes alert only."""
    denied = _global_only()
    if denied is not None:
        return denied
    ok, code, msg = g.api_token.authorize_object("sentinel_delegation")
    if not ok:
        return _err(403, code, msg)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _err(400, "bad_request", "The body must be a JSON object.")
    if body.get("delegate") is not True:
        return _err(409, "release_is_manual",
                    "Taking response back is a manual act: a user administrator "
                    "unticks 'Response delegated to a peer responder' in "
                    "Settings -> Sentinel, then arms the engine. The API only "
                    "delegates.")
    from ..services.sentinel import config
    peer = " ".join(str(body.get("peer") or "peer responder").split())[:120]
    reason = " ".join(str(body.get("reason") or "").split())[:300]
    tok = g.api_token
    owner = getattr(tok.owner, "username", None) or "?"
    by = f"API token '{tok.name}' (owner {owner})"
    before = _doc()
    changed = config.delegate(to=peer, by=by, reason=reason)
    after = _doc()
    if changed:
        log_action("api.sentinel_delegated", target="sentinel",
                   extra=audit_extra(detail=f"response delegated to {peer}",
                                     peer=peer, reason=reason,
                                     before=before, after=after))
    return jsonify(after)
