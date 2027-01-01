"""/api/v1/security — IP blocking and its Cloudflare connection.

The API of Administrator > Security > IP blocking and of the Cloudflare card in
Settings > Integrations. A block goes through the same door as the page
(``sentinel.enforce.block``): the attacked address must be a VIP SATOM knows,
the place must be able to enforce for it, the response engine must be armed.
The call writes the block and answers; the response runner puts it in force
within a minute, and ``enforcement`` says what was read back.

Every route needs a token bound to the ``global`` ADOM. Blocking, releasing and
the Cloudflare settings need the explicit ``ip_block`` capability; the Cloudflare
settings also need the ``admin`` scope. The Cloudflare token is write-only.
"""
from __future__ import annotations

from flask import g, jsonify, request

from ..extensions import db, limiter
from ..models import visible_appliances
from ..models_sentinel import SentinelBlockEntry
from ..services import cloudflare_client as cloudflare
from ..services.audit import log_action
from . import bp
from .auth import _err, audit_extra, declares_capability, token_required

CAP = "ip_block"


def _denied(write: bool = False):
    if (g.api_token.product or "global") != "global":
        return _err(403, "wrong_product", "IP blocking concerns the whole installation; "
                                          "it needs a token bound to the 'global' ADOM.")
    if write:
        ok, code, msg = g.api_token.authorize_object(CAP)
        if not ok:
            return _err(403, code, msg)
    return None


def _body():
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else None


def _visible() -> set:
    return {a.id for a in visible_appliances().all()}


def _entry(eid: int):
    row = db.session.get(SentinelBlockEntry, eid)
    if row is None or (row.appliance_id and row.appliance_id not in _visible()):
        return None
    return row


def _by() -> str:
    return f"API token '{g.api_token.name}'"[:80]


@bp.route("/security/places", methods=["GET"])
@token_required("read")
def security_places():
    """Where blocks can be enforced now, the default place, and why nothing can if so."""
    from ..services.sentinel import enforce
    return _denied() or jsonify(dict(enforce.state(), places=enforce.PLACES))


@bp.route("/security/vips", methods=["GET"])
@token_required("read")
def security_vips():
    """The VIPs a block can protect, each with the places that can enforce for it."""
    from ..services.sentinel import enforce
    return _denied() or jsonify({"vips": enforce.vip_choices(_visible())})


@bp.route("/security/blocks", methods=["GET"])
@token_required("read")
def security_blocks():
    """The live blocks and where each is enforced; ``?status=all`` adds the ended ones."""
    denied = _denied()
    if denied is not None:
        return denied
    seen = _visible()
    rows = [r for r in SentinelBlockEntry.query.order_by(SentinelBlockEntry.id.desc())
            .limit(1000).all() if not r.appliance_id or r.appliance_id in seen]
    if request.args.get("status") != "all":
        rows = [r for r in rows if r.live]
    return jsonify({"blocks": [r.to_dict() for r in rows]})


@bp.route("/security/blocks/<int:eid>", methods=["GET"])
@token_required("read")
def security_block(eid):
    """One block, with what was read back from each place."""
    denied = _denied()
    if denied is not None:
        return denied
    row = _entry(eid)
    return jsonify(row.to_dict()) if row else _err(404, "not_found", "No such block.")


@bp.route("/security/blocks", methods=["POST"])
@limiter.limit("60 per minute")
@token_required("write")
@declares_capability(CAP)
def security_block_create():
    """Block one address for traffic to one VIP.

    Body: ``ip``, ``vip``, and optionally ``place`` (``fortigate``, ``cloudflare``
    or ``both``), ``hours``, ``reason``, ``override`` with ``override_reason``.

    Responses:
        201: a new block, queued for the response runner
        200: the address was already blocked; its expiry is extended, never cut
        409: refused, with the reason; ``overridable`` says whether ``override`` helps
    """
    denied = _denied(write=True)
    if denied is not None:
        return denied
    body = _body()
    if body is None:
        return _err(400, "bad_request", "The body must be a JSON object.")
    hours = body.get("hours") or 0
    if not isinstance(hours, int) or isinstance(hours, bool) or hours < 0:
        return _err(400, "bad_request", "'hours' must be a whole number.")
    from ..services.sentinel import blocklist, enforce
    ip = str(body.get("ip") or "").strip()
    out = enforce.block(ip, vip=str(body.get("vip") or "").strip(),
                        place=str(body.get("place") or "").strip(), hours=hours,
                        reason=str(body.get("reason") or "").strip(), actor=_by(),
                        source="api", override=body.get("override") is True,
                        override_reason=str(body.get("override_reason") or "").strip(),
                        visible=_visible())
    if not out["ok"]:
        resp = jsonify({"error": "refused", "message": out["reason"],
                        "overridable": bool(out.get("overridable"))})
        return resp, 409
    log_action("api.ip_block", target=out["entry"].ip,
               extra=audit_extra(detail=out["reason"], block=out["entry"].id,
                                 place=out["entry"].place, vip=out["entry"].vip))
    return (jsonify(dict(out["entry"].to_dict(), message=out["reason"])),
            200 if out["status"] == blocklist.EXTENDED else 201)


@bp.route("/security/blocks/<int:eid>", methods=["DELETE"])
@token_required("write")
@declares_capability(CAP)
def security_block_release(eid):
    """Release a block now (``?reason=``). The record stays; every place lifts it."""
    denied = _denied(write=True)
    if denied is not None:
        return denied
    if _entry(eid) is None:
        return _err(404, "not_found", "No such block.")
    from ..services.sentinel import blocklist
    out = blocklist.release(eid, actor=_by(), reason=(request.args.get("reason") or "").strip())
    if not out["ok"]:
        return _err(409, "not_live", out["reason"])
    log_action("api.ip_block_release", target=out["entry"].ip,
               extra=audit_extra(detail=out["reason"], block=eid))
    return jsonify(dict(out["entry"].to_dict(), message=out["reason"]))


@bp.route("/security/blocks/<int:eid>/retry", methods=["POST"])
@token_required("write")
@declares_capability(CAP)
def security_block_retry(eid):
    """Queue again the places where this block failed."""
    denied = _denied(write=True)
    if denied is not None:
        return denied
    row = _entry(eid)
    if row is None:
        return _err(404, "not_found", "No such block.")
    from ..services.sentinel import enforce
    n = enforce.retry(row)
    log_action("api.ip_block_retry", target=row.ip,
               extra=audit_extra(detail=f"{n} place(s) queued again", block=eid))
    return jsonify(dict(row.to_dict(), queued=n))


# --------------------------------------------------------------------------- #
#  The Cloudflare connection (Settings > Integrations > Cloudflare)             #
# --------------------------------------------------------------------------- #
@bp.route("/security/cloudflare", methods=["GET"])
@token_required("admin")
@declares_capability(CAP)
def security_cloudflare():
    """The Cloudflare settings and what the last read of the account found. Never the token."""
    return _denied(write=True) or jsonify(cloudflare.config())


@bp.route("/security/cloudflare", methods=["PUT"])
@token_required("admin")
@declares_capability(CAP)
def security_cloudflare_save():
    """Change the Cloudflare settings; a key left out keeps its value.

    Body: ``enabled``, ``token`` (write-only), ``clear_token``, ``zones`` (the names
    or ids of the zones SATOM may write to), ``names`` (``{"host": "VIP address"}``).
    """
    denied = _denied(write=True)
    if denied is not None:
        return denied
    body = _body()
    if body is None:
        return _err(400, "bad_request", "The body must be a JSON object.")
    form = {k: body[k] for k in ("enabled", "token", "clear_token") if k in body}
    if "names" in body:
        if not isinstance(body["names"], dict):
            return _err(400, "bad_request", "'names' must be an object: host -> VIP address.")
        form["names"] = "\n".join(f"{h} = {a}" for h, a in body["names"].items())
    if "zones" in body:
        known = {k: z["id"] for z in cloudflare.config()["zones"] for k in (z["id"], z["name"])}
        asked = [str(z) for z in (body["zones"] if isinstance(body["zones"], list)
                                  else [body["zones"]])]
        unknown = [z for z in asked if z not in known]
        if unknown:
            return _err(400, "unknown_zone", "Not in the last read of the account: "
                        + ", ".join(unknown)[:300] + ". POST /security/cloudflare/test reads it.")
        form["zones_on"] = [known[z] for z in asked]
    try:
        cloudflare.save_config(form)
    except ValueError as exc:
        return _err(400, "bad_request", str(exc))
    log_action("api.cloudflare_save", target="cloudflare",
               extra=audit_extra(detail="changed: " + ", ".join(sorted(form))))
    return jsonify(cloudflare.config())


@bp.route("/security/cloudflare/test", methods=["POST"])
@limiter.limit("10 per minute")
@token_required("admin")
@declares_capability(CAP)
def security_cloudflare_test():
    """Read the account now: the connection test, and how SATOM learns its zones.

    Responses:
        200: the settings, with the zones and names just read
        502: Cloudflare refused or did not answer, in its own words
    """
    denied = _denied(write=True)
    if denied is not None:
        return denied
    try:
        return jsonify(cloudflare.refresh())
    except cloudflare.CloudflareError as exc:
        return _err(502, "cloudflare_error", str(exc))
