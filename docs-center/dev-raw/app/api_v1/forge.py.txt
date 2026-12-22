"""/api/v1/forge — what this SATOM did with FORGE packages (read-only).

* ``GET /api/v1/forge/deployments`` — every FORGE signature imported here, per
  FortiWeb, with its state (imported / deployed / deploy-failed), the package
  sha256 and signing key it came from, and who deployed it when.

FORGE reads this with the read token it already holds for its SATOM pairing,
so it can show "deployed via SATOM" without any write path into SATOM. Gates:
the ``read`` scope, the ``forge`` read capability (an empty capability list
reads, like every read surface), and the token's ADOM (devices it cannot see
are not listed). ``?package_sha256=`` narrows to one package.

* ``GET /api/v1/forge/attack-log?import_id=&since=&marker=`` — what the FortiWeb
  that import runs on logged since ``since`` (epoch seconds, last 24 h): with
  ``marker`` the rows of FORGE's own PoC requests (marker in User-Agent / URL),
  without it the rows that import's rule caught. SATOM reads the device's
  attack log live (read-only GUI-session path, ``services.attack_log``); a log
  it cannot read is HTTP 502 with ``unavailable`` — never an empty answer.
  Each row also carries ``full`` (every field the device logged, secrets masked);
  the answer carries ``trace`` (every call SATOM made to the FortiWeb for it:
  method, URL, status, ms) and ``backend`` (where the rows' server policies
  forward, DERIVED from the device configuration, not observed).
"""
from __future__ import annotations

import time

from flask import jsonify, request

from ..models import visible_appliances
from . import bp
from .auth import declares_capability, read_gate, token_required
from .routes import _owner


@bp.route("/forge/deployments", methods=["GET"])
@token_required("read")
@declares_capability("forge")
def forge_deployments():
    """FORGE signatures imported / deployed on the FortiWebs this token can see."""
    denied = read_gate("forge")
    if denied is not None:
        return denied
    from ..models_forge import ForgeImport
    ids = [a.id for a in visible_appliances(user=_owner()).all()]
    q = ForgeImport.query.filter(ForgeImport.appliance_id.in_(ids or [-1]))
    sha = (request.args.get("package_sha256") or "").strip().lower()
    if sha:
        q = q.filter(ForgeImport.package_sha256 == sha)
    return jsonify({"items": [r.to_api() for r in q.order_by(ForgeImport.imported_at.desc()).limit(1000)]})


@bp.route("/forge/attack-log", methods=["GET"])
@token_required("read")
@declares_capability("forge")
def forge_attack_log():
    """Attack-log rows of the FortiWeb a FORGE signature runs on (FORGE's PoC verdict input)."""
    denied = read_gate("forge")
    if denied is not None:
        return denied
    from ..models_forge import ForgeImport
    from ..services import attack_log
    from ..services import forge_packages as fp
    try:
        import_id, since = int(request.args.get("import_id", "")), int(request.args.get("since", ""))
    except ValueError:
        return jsonify({"error": "import_id and since (epoch seconds) are required integers"}), 400
    now = int(time.time())
    if not now - 86400 <= since <= now + 60:
        return jsonify({"error": "since must be within the last 24 hours"}), 400
    ids = [a.id for a in visible_appliances(user=_owner()).all()]
    imp = ForgeImport.query.filter(ForgeImport.id == import_id, ForgeImport.appliance_id.in_(ids or [-1])).first()
    if imp is None:
        return jsonify({"error": f"no FORGE import #{import_id} on a FortiWeb this token can see"}), 404
    from ..services import call_trace
    started = time.monotonic()
    with call_trace.recording() as calls:
        try:
            rows = fp.attack_hits(imp, since, request.args.get("marker", ""))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except attack_log.AttackLogError as exc:
            return jsonify({"error": str(exc), "unavailable": isinstance(exc, attack_log.AttackLogUnavailable),
                            "trace": calls}), 502
        backend = fp.backend_paths(imp.appliance, [r.get("policy") for r in rows]) if rows else []
    return jsonify({"rows": rows, "import_id": imp.id, "appliance": getattr(imp.appliance, "name", ""),
                    "appliance_host": getattr(imp.appliance, "host", ""), "rule_name": imp.rule_name,
                    "since": since, "read_at": now, "satom_ms": int((time.monotonic() - started) * 1000),
                    "trace": calls, "backend": backend})
