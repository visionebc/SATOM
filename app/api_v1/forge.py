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

* ``GET /api/v1/forge/evidence?appliance_id=&since=&marker=[&policy=][&config=1]`` — for the ARES tests
  of FORGE: what this FortiWeb or FortiADC logged about the requests that carry ``marker``, and how the
  device was (firmware, policy, CPU, memory and, with ``config=1``, a fingerprint of the policy). Always
  200 for a device the token can see: a log that cannot be read is ``log_error``, with no rows.

* ``GET /api/v1/forge/ips[?appliance_id=]`` — the IPS of the FortiGates. Without a device: one line per
  unit (database version and date, licence, when SATOM read it, ``stale``, ``revision``). With one: also
  ``cves``, per CVE what the unit does today (``block`` / ``detect`` / ``unused``; a CVE that is not
  listed has no signature there), its signatures, ``next`` step and the networks it protects with what
  still gets past (``zones``, shared by index). From SATOM's hourly reading: it does not contact the unit.

* ``GET /api/v1/forge/signatures[?catalogue=]`` — Fortinet's own signatures, as SATOM read them from the
  FortiWebs, FortiGates and FortiADCs. Without a catalogue: one line per device with its versions, when it
  was read and the ``catalogue`` it has (devices with the same signatures share it). With one: every
  signature in it. A device that has no list is there with an empty ``catalogue`` and the reason.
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


@bp.route("/forge/evidence", methods=["GET"])
@token_required("read")
@declares_capability("forge")
def forge_evidence():
    """Attack-log rows of one ARES test and the state of the device it was sent to."""
    denied = read_gate("forge")
    if denied is not None:
        return denied
    from ..services import forge_packages as fp
    try:
        appliance_id, since = int(request.args.get("appliance_id", "")), int(request.args.get("since", ""))
    except ValueError:
        return jsonify({"error": "appliance_id and since (epoch seconds) are required integers"}), 400
    now = int(time.time())
    if not now - 86400 <= since <= now + 60:
        return jsonify({"error": "since must be within the last 24 hours"}), 400
    appliance = next((a for a in visible_appliances(user=_owner()).all() if a.id == appliance_id), None)
    if appliance is None:
        return jsonify({"error": f"no device #{appliance_id} this token can see"}), 404
    try:
        out = fp.ares_evidence(appliance, since, request.args.get("marker", ""),
                               policy=request.args.get("policy", "")[:128], config=request.args.get("config") == "1")
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({**out, "since": since, "read_at": now})


@bp.route("/forge/ips", methods=["GET"])
@token_required("read")
@declares_capability("forge")
def forge_ips():
    """IPS signatures of the FortiGates and what their policies do with each CVE."""
    denied = read_gate("forge")
    if denied is not None:
        return denied
    from ..models_ips import IpsDevice
    from ..services import ips_catalog as ips
    ids = [a.id for a in visible_appliances(user=_owner()).all() if a.kind == "fortigate"]
    rows = {r.appliance_id: r for r in IpsDevice.query.filter(IpsDevice.appliance_id.in_(ids or [-1]))}
    wanted = (request.args.get("appliance_id") or "").strip()
    if not wanted:
        return jsonify({"items": [ips.device_api(rows[i]) for i in ids if i in rows]})
    row = rows.get(int(wanted)) if wanted.isdigit() else None
    if row is None:
        return jsonify({"error": f"no IPS reading of a FortiGate #{wanted} this token can see"}), 404
    zones: list = []
    cves = {}
    for cve, item in ips.coverage(row).items():
        if item["zones"] and item["zones"] not in zones:
            zones.append(item["zones"])
        cves[cve] = {"state": item["state"], "next": ips.next_step(row, item), "policies": item["policies"],
                     "zones": zones.index(item["zones"]) if item["zones"] else None, "signatures": item["signatures"]}
    return jsonify({**ips.device_api(row), "cves": cves, "zones": zones})


def _signature_devices() -> list[dict]:
    """One line per device this token can see that has, or should have, Fortinet signatures."""
    from ..models_ips import IpsDevice
    from ..services import ips_catalog as ips, signature_freshness as fresh, signature_index as sidx
    devices = [a for a in visible_appliances(user=_owner()).all() if a.kind in ("fortiweb", "fortigate", "fortiadc")]
    read = {r.appliance_id: r for r in IpsDevice.query.filter(IpsDevice.appliance_id.in_([a.id for a in devices] or [-1]))}
    webs, last = fresh.load_state(), sidx.latest("fortiweb")
    out = []
    for a in devices:
        line = {"appliance_id": a.id, "name": a.name, "product": a.kind, "firmware": a.firmware or "", "catalogue": "", "versions": {},
                "db_date": None, "read_at": None, "licensed": None, "error": "SATOM has not read it yet"}
        if a.kind == "fortiweb" and str(a.id) in webs:
            e = webs[str(a.id)]
            same = last is not None and e.get("version") and e["version"] == last.db_version
            line.update(versions={"web": e.get("version") or ""}, db_date=e.get("device_last_update") or None, read_at=e.get("checked_at"),
                        licensed=e.get("licence_valid"), catalogue=last.content_hash if same else "",
                        error=e.get("error") or ("" if same else "SATOM keeps the signatures of another version: %s" % (last.db_version if last else "none")))
        elif a.id in read:
            r = read[a.id]
            versions = {"ips": r.db_version, "web": r.doc.get("web_version") or ""} if a.kind == "fortiadc" else {"ips": r.db_version}
            line.update(versions=versions, db_date=r.db_date.isoformat() + "Z" if r.db_date else None,
                        read_at=r.read_at.isoformat() + "Z" if r.read_at else None, licensed=ips.licensed(r), catalogue=r.catalogue, error=r.error)
        out.append(line)
    return out


@bp.route("/forge/signatures", methods=["GET"])
@token_required("read")
@declares_capability("forge")
def forge_signatures():
    """Fortinet's signatures on the FortiWebs, FortiGates and FortiADCs this token can see."""
    denied = read_gate("forge")
    if denied is not None:
        return denied
    devices = _signature_devices()
    wanted = (request.args.get("catalogue") or "").strip()
    if not wanted:
        return jsonify({"items": devices})
    owner = next((d for d in devices if d["catalogue"] == wanted), None)
    if owner is None:
        return jsonify({"error": "no device this token can see has that catalogue"}), 404
    if owner["product"] == "fortiweb":
        from ..models_signatures import SignatureEntry as E
        from ..services.adc_signatures import cves_in
        rows = [{"id": e.sig_id, "family": "web", "name": e.sub_name or e.main_name, "severity": "", "action": "", "enabled": True,
                 "category": e.main_name, "location": "server", "os": "", "application": "", "service": "HTTP", "date": None,
                 "description": e.description, "cves": cves_in(e.description)}
                for e in E.query.filter_by(product="fortiweb", removed_in_version=None).order_by(E.id)]
    else:
        from ..models_ips import IpsSignature as S
        rows = [{"id": str(s.rule_id), "family": s.family, "name": s.name, "severity": s.severity, "action": s.action, "enabled": s.enabled,
                 "category": s.category, "location": s.location, "os": s.os, "application": s.application, "service": s.service,
                 "date": s.date.isoformat() if s.date else None, "description": s.description, "cves": s.cve_list}
                for s in S.query.filter_by(catalogue=wanted).order_by(S.rule_id)]
    return jsonify({"catalogue": wanted, "signatures": rows})
