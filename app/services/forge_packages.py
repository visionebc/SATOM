"""FORGE packages → this SATOM's FortiWebs, FortiGates and FortiADCs (pull, verify, import, push).

FORGE (Vision EBC's WAF signature platform) publishes signed protection packages
(``forge.package/1``: canonical-JSON manifest, sha256, ed25519 signature). SATOM
PULLS them — FORGE never writes into SATOM and needs no SATOM write credential:

1. **Connect** (Settings › Connected products): FORGE URL + a FORGE API key for a
   service account with NO permissions (read scope is all this needs). SATOM
   fetches FORGE's signing public keys and PINS them; the operator compares the
   key ids with FORGE › Settings › Package signing. Packages are verified
   against the pinned keys only — the key inside an envelope proves nothing.
2. **Import** (Exceptions › <FortiWeb> › FORGE packages): a signature is offered
   only when the package carries a FortiWeb rendering for EXACTLY this device's
   firmware string — ``basis`` ``measured`` (FORGE's lab probe) or ``candidate``
   (a build FORGE saw in this SATOM's inventory, limits unknown). Owner rule
   (2026-12-21): **no verified deploy on that build => not released**. A
   FortiWeb tagged ``lab`` takes any rendering (that deploy IS the
   verification); every other FortiWeb only what FORGE released
   (``GET /api/v1/packages/releases``, ``forge.release/1``, signed with the same
   pinned keys). The rendering becomes desired state: one
   ``custom_signature_item`` carve-out and one ``custom_signature_condition_item``
   per condition.
3. **Deploy**: the normal ``exception_inject`` writes, dry-run first — rule,
   conditions (target = the rule), optional group membership (target = the
   group, created if missing) and optional binding of the group to a signature
   policy. Every real write goes through ``FortiWebOps`` (ChangeHistory + audit)
   and must re-read ``verified`` (``unverified`` fails too); the first failure
   undoes what this attempt created. The verdict + steps are what FORGE reads
   back (``/api/v1/forge/deployments``): verified = released, a truncated
   expression = the build's expression limit learned.

A rendering made of ``objects`` (any other FortiWeb control, and everything for a
FortiGate or a FortiADC) goes through :mod:`forge_controls` instead of carve-outs:
same advice, same preview, same verdict read back by FORGE.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone

from . import forge_controls as fc
from . import settings_store as store

K_PKG = "connected_products.forge.packages"  # {url, key_enc, pinned:[{key_id, public_key_b64}], pinned_at, pinned_by}
SCHEMA = "forge.package/1"
RELEASE_SCHEMA = "forge.release/1"
LAB_TAG = "lab"
_KEY_RE = re.compile(r"^forge_[0-9a-f]{12}_[0-9a-f]{40}$")
_GROUP_RE = re.compile(r"^[A-Za-z0-9._-]{1,63}$")

READY, NO_FIRMWARE, NO_PROFILE, NOT_EXPORTABLE, INVALID, OTHER_PRODUCT, NOT_RELEASED = (
    "ready", "no-firmware", "no-profile", "not-exportable", "invalid", "other-product", "not-released")


def is_lab(appliance) -> bool:
    """Tagged ``lab`` (tags are a JSON list or a comma list, both live)."""
    raw = (getattr(appliance, "tags", "") or "").strip()
    try:
        tags = json.loads(raw) if raw.startswith("[") else raw.split(",")
    except ValueError:
        tags = []
    return any(str(t).strip().lower() == LAB_TAG for t in tags)


# --------------------------------------------------------------------------- #
#  Connection                                                                  #
# --------------------------------------------------------------------------- #
def config(reveal_secret: bool = False) -> dict:
    raw = store.get_json(K_PKG, {}) or {}
    raw = raw if isinstance(raw, dict) else {}
    pinned = [p for p in (raw.get("pinned") or []) if isinstance(p, dict) and p.get("key_id")]
    out = {"url": (raw.get("url") or "").strip(), "has_key": bool(raw.get("key_enc")),
           "pinned": pinned, "pinned_at": raw.get("pinned_at", ""), "pinned_by": raw.get("pinned_by", "")}
    out["configured"] = bool(out["url"] and out["has_key"] and pinned)
    if reveal_secret:
        out["key"] = store._certmgr_decrypt(raw["key_enc"]) if raw.get("key_enc") else ""
    return out


def _client():
    import httpx
    from . import outbound_proxy, trust_store
    return httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0),
                        **outbound_proxy.client_kwargs(trust_store.verify_param()))


def _get(url: str, key: str, path: str):
    """``(status, json)``. Raises ``RuntimeError`` with an operator-readable reason."""
    try:
        with _client() as c:
            r = c.get(url + path, headers={"Authorization": f"Bearer {key}"})
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"cannot reach FORGE at {url}: {exc}") from exc
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code in (401, 403):
        raise RuntimeError(f"FORGE refused the key (HTTP {r.status_code}): {body.get('error', '')}".rstrip(": "))
    if r.status_code != 200:
        raise RuntimeError(f"FORGE answered HTTP {r.status_code} on {path}: {body.get('error', '')}".rstrip(": "))
    return r.status_code, body


def _key_id(pub: bytes) -> str:
    return hashlib.sha256(pub).hexdigest()[:16]


def fetch_keys(url: str, key: str) -> list[dict]:
    """FORGE's package-signing public keys, each checked for self-consistency."""
    _, body = _get(url, key, "/api/v1/packages/keys")
    out = []
    for k in body.get("items") or []:
        try:
            pub = base64.b64decode(k.get("public_key_b64") or "", validate=True)
        except (ValueError, TypeError):
            continue
        if len(pub) == 32 and _key_id(pub) == k.get("key_id"):
            out.append({"key_id": k["key_id"], "public_key_b64": k["public_key_b64"],
                        "active": bool(k.get("active"))})
    if not out:
        raise RuntimeError("FORGE returned no usable package-signing key (has it built a package yet?)")
    return out


def connect(form, by: str = "") -> dict:
    """Save URL + key and (re)pin FORGE's signing keys. Blank key = keep the stored one."""
    from .product_backup import normalise_url
    url = normalise_url((form.get("url") or "").strip())
    cur = store.get_json(K_PKG, {}) or {}
    cur = cur if isinstance(cur, dict) else {}
    key = (form.get("api_key") or "").strip()
    if key and not _KEY_RE.match(key):
        raise ValueError("that is not a FORGE API key (forge_<id>_<secret>)")
    if not key:
        if not cur.get("key_enc"):
            raise ValueError("a FORGE API key is required")
        key = store._certmgr_decrypt(cur["key_enc"])
    try:
        pinned = fetch_keys(url, key)
    except RuntimeError as exc:
        raise ValueError(str(exc)) from exc
    store.set_json(K_PKG, {"url": url, "key_enc": store._certmgr_encrypt(key), "pinned": pinned,
                           "pinned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                           "pinned_by": by})
    return config()


def disconnect() -> None:
    store.set_json(K_PKG, {})


# --------------------------------------------------------------------------- #
#  Verification (must match FORGE's forge_core::package byte for byte)         #
# --------------------------------------------------------------------------- #
def canonical_bytes(manifest) -> bytes:
    """serde_json's compact output of a BTreeMap-backed value: sorted keys, no
    spaces, UTF-8 unescaped. shortcut: floats are re-printed by Python and can
    differ from Rust's (e.g. 1e-07 vs 1e-7) -> verification fails CLOSED;
    FORGE manifests carry no floats today, revisit if one ever does."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify(envelope, pinned: list[dict], schema: str = SCHEMA) -> tuple[bool, str, str]:
    """``(ok, reason, key_id)`` against the PINNED keys only."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(envelope, dict) or not isinstance(envelope.get("manifest"), dict):
        return False, "not a FORGE package envelope", ""
    manifest = envelope["manifest"]
    if manifest.get("schema") != schema:
        return False, "unknown package schema %r" % manifest.get("schema"), ""
    raw = canonical_bytes(manifest)
    if envelope.get("sha256") != hashlib.sha256(raw).hexdigest():
        return False, "sha256 mismatch: the manifest was modified", ""
    sig = envelope.get("signature") or {}
    kid = str(sig.get("key_id") or "")
    trusted = {p["key_id"]: p["public_key_b64"] for p in pinned or []}
    if sig.get("alg") != "ed25519" or kid not in trusted:
        return False, f"signing key {kid or '?'} is not pinned in this SATOM", kid
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(trusted[kid])).verify(
            base64.b64decode(sig.get("value_b64") or "", validate=True), raw)
    except (InvalidSignature, ValueError, TypeError):
        return False, "signature does not verify", kid
    exp = manifest.get("expires_at")
    if exp:
        try:
            if datetime.fromisoformat(str(exp).replace("Z", "+00:00")) < datetime.now(timezone.utc):
                return False, f"package expired at {exp}", kid
        except ValueError:
            return False, f"unreadable expiry {exp!r}", kid
    return True, "", kid


# --------------------------------------------------------------------------- #
#  Packages                                                                    #
# --------------------------------------------------------------------------- #
def list_packages() -> dict:
    cfg = config(reveal_secret=True)
    if not cfg["configured"]:
        return {"ok": False, "error": "FORGE packages are not connected (Settings › Source of Truth & Backup › Connected products)", "items": []}
    try:
        _, body = _get(cfg["url"], cfg["key"], "/api/v1/packages")
    except RuntimeError as exc:
        return {"ok": False, "error": str(exc), "items": []}
    return {"ok": True, "error": "", "items": [i for i in body.get("items") or [] if isinstance(i, dict)]}


def load(package_id: str) -> dict:
    """Fetch + verify one package. ``{ok, error, manifest, sha256, key_id, package_id}``."""
    try:
        package_id = str(uuid.UUID(str(package_id)))
    except ValueError:
        return {"ok": False, "error": "not a package id"}
    listed = list_packages()
    if not listed["ok"]:
        return {"ok": False, "error": listed["error"]}
    cfg = config(reveal_secret=True)
    try:
        _, env = _get(cfg["url"], cfg["key"], f"/api/v1/packages/{package_id}")
    except RuntimeError as exc:
        return {"ok": False, "error": str(exc)}
    ok, why, kid = verify(env, cfg["pinned"])
    if not ok:
        return {"ok": False, "error": f"package refused: {why}"}
    row = next((i for i in listed["items"] if i.get("sha256") == env["sha256"]), None)
    if row is None:
        return {"ok": False, "error": "package is not listed by FORGE (deleted?)"}
    if row.get("revoked_at"):
        return {"ok": False, "error": f"package is REVOKED in FORGE: {row.get('revoked_reason') or ''}".rstrip(": ")}
    return {"ok": True, "error": "", "manifest": env["manifest"], "sha256": env["sha256"],
            "key_id": kid, "package_id": package_id}


def released() -> dict:
    """What FORGE releases (deployable without an override): ``{ok, error, items: {(sha256, slug, firmware)}}``.
    Signed ``forge.release/1`` verified against the pinned keys; anything else = nothing released."""
    cfg = config(reveal_secret=True)
    if not cfg["configured"]:
        return {"ok": False, "error": "FORGE packages are not connected", "items": set()}
    try:
        _, env = _get(cfg["url"], cfg["key"], "/api/v1/packages/releases")
    except RuntimeError as exc:
        return {"ok": False, "error": f"cannot read FORGE releases (FORGE 0.9.0 or later): {exc}", "items": set()}
    ok, why, _ = verify(env, cfg["pinned"], schema=RELEASE_SCHEMA)
    if not ok:
        return {"ok": False, "error": f"FORGE releases refused: {why}", "items": set()}
    items = {(str(i.get("package_sha256", "")), str(i.get("signature", "")), str(i.get("firmware", "")).strip())
             for i in env["manifest"].get("items") or [] if isinstance(i, dict)}
    return {"ok": True, "error": "", "items": items}


def proven(devices) -> dict:
    """The last conclusive ARES test of each check on ``devices``: ``{ok, error, rows: [(appliance, row)]}``.
    FORGE knows a device by its id here; the name must match too, because FORGE can serve several SATOMs."""
    cfg = config(reveal_secret=True)
    if not cfg["configured"]:
        return {"ok": False, "error": "", "rows": []}
    try:
        _, body = _get(cfg["url"], cfg["key"], "/api/v1/range/coverage")
    except RuntimeError as exc:
        return {"ok": False, "error": f"cannot read the ARES results (FORGE 0.32.0 or later): {exc}", "rows": []}
    known = {(str(a.id), a.name): a for a in devices}
    rows = [(known[k], i) for i in body.get("items") or [] if isinstance(i, dict)
            and (k := (str(i.get("appliance") or ""), str(i.get("device") or ""))) in known]
    return {"ok": True, "error": "", "rows": sorted(rows, key=lambda x: (x[0].name, str(x[1].get("asset")), str(x[1].get("check"))))}


def _shape_errors(payload, kind: str = "fortiweb") -> list[str]:
    from . import wpp_exceptions as cat
    if isinstance(payload, dict) and "objects" in payload:
        return fc.shape_errors(payload, kind)
    if not isinstance(payload, dict) or not isinstance(payload.get("rule"), dict):
        return ["rendering has no rule"]
    rule, conds = payload["rule"], payload.get("meet_conditions")
    errs = [f"rule.{k} missing" for k in ("name", "type", "action") if not rule.get(k)]
    if not isinstance(conds, list) or not conds or not all(isinstance(c, dict) for c in conds):
        return errs + ["rendering has no conditions"]
    errs += cat.validate_for_wire("custom_signature_item", rule)
    for i, c in enumerate(conds):
        errs += [f"condition {i + 1}: {e}" for e in cat.validate_for_wire("custom_signature_condition_item", c)]
    return errs


def _nearest(renders: list, fw: str):
    """The rendering to use when the user overrides a missing exact build: an exportable
    one, measured before candidate, then the longest common firmware prefix."""
    usable = [r for r in renders if r.get("exportable") and r.get("payload")]
    def score(r):
        f = (r.get("firmware") or "").strip()
        common = next((i for i, (a, b) in enumerate(zip(f, fw)) if a != b), min(len(f), len(fw)))
        return ((r.get("basis") or "measured") == "measured", common)
    return max(usable, key=score) if usable else None


def plan(manifest: dict, appliance, *, sha256: str = "", releases: dict | None = None,
         override: bool = False, engine: str = "") -> list[dict]:
    """Every signature in the package with a verdict for THIS appliance (never skipped silently).

    Owner decision 2026-12-21: WHERE a signature goes is the user's call, not a tag. Two checks
    are advice the user may OVERRIDE (explicitly, audited): no rendering for this exact build
    (the nearest one is used and named) and not released by FORGE for this build. Real
    refusals stay refusals: nothing for this product, unknown firmware, not exportable, wire-invalid.
    A FortiGate can take the same signature as an IPS signature or in its WAF profile: ``variants``
    lists what the package carries and ``engine`` picks one (default: the first exportable).
    ``releases`` = :func:`released` (fetched here when needed)."""
    fw = (getattr(appliance, "firmware", "") or "").strip()
    lab = is_lab(appliance)
    kind = getattr(appliance, "kind", "") or "fortiweb"
    engines = fc.ENGINES.get(kind, ())
    out = []
    for e in manifest.get("signatures") or []:
        item = {"slug": e.get("slug", ""), "version": e.get("version", 0), "status": READY,
                "reasons": [], "payload": None, "rule_name": "", "basis": "", "lab": lab,
                "override": [], "rendered_for": "", "engine": "", "variants": []}
        mine = [r for r in e.get("renderings") or [] if isinstance(r, dict) and r.get("engine") in engines]
        item["variants"] = [g for g in engines if any(r["engine"] == g and r.get("exportable") for r in mine)]
        item["engine"] = engine if engine in item["variants"] else next(iter(item["variants"] or [r["engine"] for r in mine]), "")
        renders = [r for r in mine if r["engine"] == item["engine"]]
        match = next((r for r in renders if fw and (r.get("firmware") or "").strip() == fw), None)
        if not renders:
            item.update(status=OTHER_PRODUCT, reasons=[f"this package has nothing for a {fc.PRODUCT.get(kind, kind)}"])
            out.append(item)
            continue
        if not fw:
            item.update(status=NO_FIRMWARE, reasons=["SATOM has not read this device's firmware yet (refresh it from Appliances)"])
            out.append(item)
            continue
        if match is None:
            have = sorted({r.get("firmware", "") for r in renders}) or ["none"]
            near = _nearest(renders, fw) if override else None
            if near is None:
                item.update(status=NO_PROFILE, reasons=[f"FORGE has no rendering for {fw} (FORGE renders the builds it measured "
                                                        f"or saw in this SATOM's inventory: sync the SATOM pairing in FORGE and "
                                                        f"build a new package, or override to use the nearest build); "
                                                        f"this package has: {', '.join(have)}"])
                out.append(item)
                continue
            match = near
            item["override"].append(f"no rendering for {fw}: using the one made for {(near.get('firmware') or '').strip()}")
        item["rendered_for"] = (match.get("firmware") or "").strip()
        if not match.get("exportable") or not match.get("payload"):
            item.update(status=NOT_EXPORTABLE, reasons=list(match.get("unsupported") or ["not exportable"]))
            out.append(item)
            continue
        item["basis"] = match.get("basis") or "measured"  # packages before FORGE 0.9.0 only carried measured builds
        errs = _shape_errors(match["payload"], kind)
        if errs:
            item.update(status=INVALID, reasons=errs)
            out.append(item)
            continue
        releases = releases if releases is not None else released()
        if (sha256, item["slug"], fw) not in releases["items"]:
            why = (f"not released by FORGE for {fw}: no SATOM-verified deploy on this build yet"
                   + (f" — {releases['error']}" if releases.get("error") else ""))
            if not override:
                item.update(status=NOT_RELEASED, reasons=[why + " (override to deploy it here anyway: this deploy "
                                                          "then becomes the verification FORGE reads back)"])
                out.append(item)
                continue
            item["override"].append(why)
        item.update(payload=match["payload"], rule_name=str((match["payload"].get("rule") or match["payload"])["name"]),
                    reasons=item["override"] + list(match.get("warnings") or []))
        out.append(item)
    return out


# --------------------------------------------------------------------------- #
#  Import (desired state only — nothing touches the device)                    #
# --------------------------------------------------------------------------- #
def imports_for(appliance_id: int | None = None):
    from ..models_forge import ForgeImport
    q = ForgeImport.query
    if appliance_id is not None:
        q = q.filter_by(appliance_id=appliance_id)
    return q.order_by(ForgeImport.imported_at.desc()).all()


def import_signature(package_id: str, slug: str, appliance, author: str = "", override: bool = False, engine: str = ""):
    """``(ForgeImport, created)``. Raises ``ValueError`` with the reason it was refused.
    ``override`` = the user accepts the plan's advice (no exact build / not released); recorded
    on the import (``detail.override``) and honoured by :func:`deploy`."""
    from ..extensions import db
    from ..models_forge import ForgeImport
    from . import wpp_exceptions as cat
    got = load(package_id)
    if not got["ok"]:
        raise ValueError(got["error"])
    entry = next((p for p in plan(got["manifest"], appliance, sha256=got["sha256"], override=override, engine=engine)
                  if p["slug"] == slug), None)
    if entry is None:
        raise ValueError(f"signature {slug!r} is not in this package")
    if entry["status"] != READY:
        raise ValueError(f"{slug}: {entry['status']} — {'; '.join(entry['reasons'])}")
    prev = ForgeImport.query.filter_by(appliance_id=appliance.id, package_sha256=got["sha256"],
                                       signature_slug=slug).first()
    objects = "objects" in entry["payload"]
    made_for = next((s.get("cves") or [] for s in got["manifest"].get("signatures") or [] if s.get("slug") == slug), [])
    control = json.dumps({"engine": entry["engine"], "payload": entry["payload"], "cves": made_for}) if objects else None
    if prev is not None:
        if prev.control and not prev.deploy_ok and engine and prev.control_doc["engine"] != entry["engine"]:
            prev.control, prev.rule_name = control, entry["rule_name"][:128]  # the other form of the same signature
            db.session.commit()
            return prev, True
        return prev, False
    m = got["manifest"]
    why = (f"FORGE package {m.get('name')} {m.get('version')} (sha256 {got['sha256'][:16]}…, key {got['key_id']}) "
           f"· signature {slug} v{entry['version']}")
    rule = None if objects else cat.add(appliance.id, wpp_mkey="", exc_type="custom_signature_item",
                                        payload=entry["payload"]["rule"], name=entry["rule_name"], reason=why, author=author,
                                        version_note="imported from FORGE")
    conds = [] if objects else [cat.add(appliance.id, wpp_mkey="", exc_type="custom_signature_condition_item", payload=c,
                     name=entry["rule_name"], reason=why, author=author, version_note="imported from FORGE").id
             for c in entry["payload"]["meet_conditions"]]
    imp = ForgeImport(appliance_id=appliance.id, package_id=got["package_id"], package_name=str(m.get("name", ""))[:128],
                      package_version=str(m.get("version", ""))[:64], package_sha256=got["sha256"],
                      key_id=got["key_id"], signature_slug=slug, signature_version=int(entry["version"] or 0),
                      rule_name=entry["rule_name"], firmware=(appliance.firmware or "").strip(),
                      rule_exc_id=rule.id if rule else None, control=control, condition_exc_ids=json.dumps(conds), imported_by=author,
                      deploy_detail=json.dumps({"steps": [], "verdict": "", "lab": entry["lab"], "rolled_back": [],
                                                "override": ({"by": author, "reasons": entry["override"],
                                                              "rendered_for": entry["rendered_for"]}
                                                             if entry["override"] else None)}))
    db.session.add(imp)
    db.session.commit()
    return imp, True


# --------------------------------------------------------------------------- #
#  Deploy (exception_inject writes, dry-run unless apply)                      #
# --------------------------------------------------------------------------- #
def _read_one(ops, coll: str, mkey: str):
    """The named object as the device returns it, ``{}`` if absent. Raises on an unreadable box."""
    from urllib.parse import quote
    from . import objform
    rows = ops.client.get(objform.rest_path(coll) + "?mkey=" + quote(mkey, safe="")).json()
    res = rows.get("results") if isinstance(rows, dict) else None
    if isinstance(res, dict):
        return {} if res.get("errcode") not in (None, 0) else res
    if isinstance(res, list):
        return next((r for r in res if isinstance(r, dict) and str(r.get("name", "")) == mkey), {})
    raise RuntimeError("unexpected answer from the device")


def deploy(imp, appliance, ops, *, apply: bool = False, group: str = "", policy: str = "",
           author: str = "", releases: dict | None = None, target: str = "", answers: dict | None = None,
           replace: bool = False) -> dict:
    """Push one import. A control (``objects``) goes through :func:`forge_controls.deploy`
    (``target``, ``answers``, ``replace``; ``ops`` = the engine of its product or None). Stops at the first refused write — and on a real apply
    undoes what THIS attempt created (newest first). Every applied write must
    re-read ``verified``. Another version of the same signature on this device is
    taken off first and put back if this one fails. Never raises."""
    res = {"ok": False, "dry_run": not apply, "steps": [], "error": "", "verdict": "", "rolled_back": [],
           "lab": is_lab(appliance)}
    group, policy = (group or "").strip(), (policy or "").strip()
    fw = (appliance.firmware or "").strip()
    if fw != imp.firmware:
        res["error"] = (f"the device now runs {fw or 'an unknown build'}, the import was measured for {imp.firmware}: "
                        "import the signature again")
        return res
    override = imp.detail.get("override")
    res["override"] = override
    if not override:
        releases = releases if releases is not None else released()
        if (imp.package_sha256, imp.signature_slug, fw) not in releases["items"]:
            res["error"] = (f"not released by FORGE for {fw}: import it again with Override to deploy it here anyway"
                            + (f" — {releases['error']}" if releases.get("error") else ""))
            return res
    old = None if imp.deploy_ok else replaces(imp)
    if old is None:
        return _push(imp, appliance, ops, apply=apply, group=group, policy=policy, target=target, answers=answers,
                     replace=replace, author=author)
    name = f"{old.package_name} {old.package_version}"
    if old.control and old.control_doc["payload"].get("needs"):
        res["error"] = (f"{name} is on the device with values SATOM did not keep, so it could not be put back if this "
                        "deploy failed: remove it from the device first")
        return res
    before = {"group": old.group_name or "", "policy": old.signature_policy or "", "target": old.signature_policy or "",
              "replace": bool(old.detail.get("replace"))}
    new = {"group": group or before["group"], "policy": policy or before["policy"],
           "target": target or policy or before["target"], "replace": replace or before["replace"]}
    gone = []
    if apply:
        # the new one is tried on paper first: a refusal must not cost the version that is protecting now
        dry = _push(imp, appliance, ops, answers=answers, author=author, replacing=True, **new)
        if not dry["ok"]:
            return dict(dry, dry_run=False)
        out = remove(old, fc.device(appliance, ops))
        gone = [{"step": f"{name}: {x['label']}", "ok": x["ok"], "error": x["error"]} for x in out["rolled_back"]]
        if not out["ok"]:
            res.update(steps=gone, error=f"{name} could not be removed: {out['error']}")
            return res
    got = _push(imp, appliance, ops, apply=apply, answers=answers, author=author, replacing=not apply, **new)
    if apply and not got["ok"]:
        back = _push(old, appliance, ops, apply=True, author=author, **before)
        got["error"] = "; ".join(filter(None, [got["error"], f"{name} is back on the device" if back["ok"] else
                                               f"{name} could NOT be put back, deploy it again: {back['error']}"]))
    got["steps"] = gone + got["steps"]
    got["replaces"] = name
    return got


def replaces(imp):
    """The other version of the same signature that is on ``imp``'s device now, or None."""
    from ..models_forge import ForgeImport
    return ForgeImport.query.filter(ForgeImport.appliance_id == imp.appliance_id, ForgeImport.id != imp.id,
                                    ForgeImport.signature_slug == imp.signature_slug,
                                    ForgeImport.deploy_ok.is_(True)).first()


def remove(imp, dev) -> dict:
    """:func:`forge_controls.remove` for any import. A group other rules use stays, with its binding."""
    from ..registry import loader
    from . import wpp_exceptions as cat
    if not imp.control and imp.deploy_ok:
        try:
            colls = _colls(loader.version_of(imp.appliance))
            undo, row = [{"op": "delete", "coll": colls["rule"], "name": imp.rule_name}], _row_undo(colls, imp)
            if imp.group_name:
                shared = any(r.get("custom-protection-rule") != imp.rule_name
                             for r in dev.rows(row["coll"], row["name"], row["sub"]))
                known = imp.detail.get("undo")  # absent on rows older than 2026-12-28
                undo = known if known and not shared else [*undo, row]
        except Exception as exc:  # noqa: BLE001 — a dead device is an answer
            return {"ok": False, "dry_run": False, "steps": [], "verdict": "", "rolled_back": [],
                    "error": f"cannot read the device: {exc}"}
        imp.deploy_detail = json.dumps({**imp.detail, "undo": undo}, default=str)
    res = fc.remove(imp, dev)
    if res["ok"] and imp.group_name:
        for e in cat.list_exceptions(imp.appliance_id):
            if (e.exc_type, e.name) == ("custom_signature_group_item", imp.group_name) \
                    and e.payload_dict.get("custom-protection-rule") == imp.rule_name:
                cat.delete(e.id, note="FORGE remove")
    return res


def _colls(version: str) -> dict:
    from . import exception_inject as ei
    return {k: ei.resolve_collection(v, version) for k, v in (
        ("policy", "signature"), ("rule", "signature_group_rule"), ("condition", "signature_group_rule_condition"),
        ("group", "signature_group"), ("member", "signature_group_type_item"))}


def _row_undo(colls: dict, imp, group: str = "") -> dict:
    coll, sub = colls["member"].rsplit("/", 1)
    return {"op": "delete-row", "coll": coll, "name": group or imp.group_name, "sub": sub,
            "row": {"custom-protection-rule": imp.rule_name}}


def _push(imp, appliance, ops, *, apply: bool = False, group: str = "", policy: str = "", target: str = "",
          answers: dict | None = None, replace: bool = False, author: str = "", replacing: bool = False) -> dict:
    """The writes of :func:`deploy`, once it is allowed. ``replacing`` (previews only): the names
    already on the device belong to the version this one takes off first."""
    from ..extensions import db
    from ..registry import loader
    from . import exception_inject as ei, objform
    from . import wpp_exceptions as cat
    if imp.control:
        return fc.deploy(imp, appliance, fc.device(appliance, ops), apply=apply, target=target or policy, answers=answers,
                         replace=replace, author=author, replacing=replacing)
    override = imp.detail.get("override")
    res = {"ok": False, "dry_run": not apply, "steps": [], "error": "", "verdict": "", "rolled_back": [],
           "lab": is_lab(appliance), "override": override}
    if group and not _GROUP_RE.match(group):
        res["error"] = "group name: letters, digits, '.', '_' or '-', up to 63"
        return res
    if policy and not group:
        res["error"] = "binding to a signature policy needs a group"
        return res
    if apply and imp.deploy_ok:
        res["error"] = "already deployed; remove it from the device (or import a newer package) to deploy again"
        return res
    rule = cat.get(imp.rule_exc_id) if imp.rule_exc_id else None
    conds = [c for c in (cat.get(i) for i in imp.condition_ids) if c is not None]
    if rule is None or not conds:
        res["error"] = "the imported carve-outs were deleted in SATOM: import the signature again"
        return res
    colls = _colls(loader.version_of(appliance))
    sig_coll, rule_coll = colls["policy"], colls["rule"]
    current_group = ""
    try:
        if not replacing and _read_one(ops, rule_coll, imp.rule_name):
            res["error"] = (f"a custom signature named {imp.rule_name!r} already exists on the device; "
                            "SATOM will not merge conditions into a rule it did not create")
            return res
        if policy:
            pol = _read_one(ops, sig_coll, policy)
            if not pol:
                res["error"] = f"signature policy {policy!r} does not exist on the device"
                return res
            current_group = str(pol.get("custom-protection-group") or "")
            if current_group and current_group != group:
                res["error"] = (f"signature policy {policy!r} already binds group {current_group!r}: "
                                f"use {current_group!r} as the group (the rule is added to it) or pick another policy")
                return res
    except Exception as exc:  # noqa: BLE001
        res["error"] = f"cannot read the device: {exc}"
        return res

    undo = []

    def run(name, out):
        out = dict(out, step=name)
        res["steps"].append(out)
        return out.get("ok")

    def checked(ok, err, verdict):
        """Accepted is not applied: a real write counts only when the re-read says ``verified``."""
        if apply and ok and verdict != "verified":
            return False, (f"the device accepted the write but SATOM could not confirm it on re-read "
                           f"({verdict or 'no re-read'})")
        return ok, err

    def inj(name, exc_type, payload, target, create_container=False):
        r = ei.apply_injection(ops, exc_type=exc_type, payload=payload, target=target,
                               dry_run=not apply, create_container=create_container)
        err = r["plan"].get("error") if r["plan"].get("status") != "ready" else \
            "; ".join(s.get("error", "") for s in r["steps"] if not s.get("ok"))
        ok, err = checked(r["ok"], err, r.get("verify", ""))
        last = r["steps"][-1] if r["steps"] else {}
        run(name, {"ok": ok, "request": last.get("request"), "error": err or "", "verify": r.get("verify", ""),
                   "mismatch": last.get("mismatch") or {}})
        return ok, r

    def accepted(step) -> bool:
        """The device took the write (a re-read verdict exists only then), even if it holds something else."""
        return bool(apply and step.get("verify") and not step.get("duplicate"))

    ok, r = inj("rule", "custom_signature_item", rule.payload_dict, "")
    if r["steps"] and accepted(r["steps"][-1]):
        # deleting the rule takes its meet-conditions with it
        undo.append({"op": "delete", "coll": rule_coll, "name": imp.rule_name})
    for i, c in enumerate(conds):
        if ok:
            ok, _ = inj(f"condition {i + 1}", "custom_signature_condition_item", c.payload_dict, imp.rule_name)
            step = res["steps"][-1]
            if apply and not ok and "(row)" in step["mismatch"]:
                kept = _kept_expression(ops, colls["condition"], imp.rule_name, c.payload_dict)
                if kept is not None:
                    sent = c.payload_dict.get("expression") or ""
                    step["mismatch"] = {"expression": {"sent": sent, "device": kept}}
                    step["error"] = (f"the device silently truncated the expression: it kept {len(kept)} of "
                                     f"{len(sent)} characters")
    if ok and group:
        ok, r = inj(f"group {group}", "custom_signature_group_item", {"custom-protection-rule": imp.rule_name},
                    group, create_container=True)
        container = next((s for s in r["steps"] if s.get("step") == "container"), None)
        entry = next((s for s in r["steps"] if s.get("step") == "entry"), {})
        if container and accepted(container) and container.get("note") != "already-present":
            undo.append({"op": "delete", "coll": colls["group"], "name": group})
        elif accepted(entry):
            undo.append(_row_undo(colls, imp, group))
    if ok and policy and current_group != group:
        w = ops.update(objform.rest_path(sig_coll), policy, {"data": {"custom-protection-group": group}},
                       dry_run=not apply, expect={"custom-protection-group": current_group})
        from . import object_refresh
        verdict = object_refresh.verdict_of(w) if w.ok else ""
        if apply and verdict:
            undo.append({"op": "set", "coll": sig_coll, "name": policy, "fields": {"custom-protection-group": current_group},
                         "ours": {"custom-protection-group": group}})
        bok, berr = checked(w.ok, w.get("error", ""), verdict)
        ok = run(f"bind {group} → {policy}", {"ok": bok, "request": w.get("request"), "error": berr or "",
                                               "verify": verdict})
    res["ok"] = bool(ok)
    if apply:
        res["verdict"] = "verified" if ok else "failed"
        if not ok and undo:
            res["rolled_back"], undo = fc._roll(fc.device(appliance, ops), undo, force=True), []
            if not all(x["ok"] for x in res["rolled_back"]):
                res["error"] = ("rollback incomplete — check the device by hand: " + "; ".join(
                    f"{x['label']}: {x['error']}" for x in res["rolled_back"] if not x["ok"]))
        if ok and group:
            cat.add(appliance.id, wpp_mkey="", exc_type="custom_signature_group_item",
                    payload={"custom-protection-rule": imp.rule_name}, name=group, reason=rule.reason,
                    author=author, version_note="FORGE deploy")
        imp.group_name, imp.signature_policy = group or None, policy or None
        imp.deployed_at, imp.deployed_by, imp.deploy_ok = datetime.utcnow(), author, bool(ok)
        imp.deploy_detail = json.dumps({"steps": res["steps"], "verdict": res["verdict"], "lab": res["lab"], "undo": undo,
                                        "rolled_back": res["rolled_back"], "override": override}, default=str)
        db.session.commit()
    return res


def _kept_expression(ops, cond_coll: str, rule_name: str, sent: dict) -> str | None:
    """The expression the device holds when it kept only the start of the one sent.

    A meet-condition row is matched by content on re-read, so a truncated row
    shows up as ``(row): no row matches`` with no value. FortiWeb 7.6.8 accepts
    a 3000-char expression with HTTP 200 and stores 2071 (fortiweb23,
    2026-12-21); its targets come back with a trailing space."""
    from . import objform
    try:
        rows = (ops.client.get(objform.scoped_path(cond_coll, rule_name)).json() or {}).get("results")
    except Exception:  # noqa: BLE001 — nothing learned, the failure itself stands
        return None
    rows = rows if isinstance(rows, list) else [rows]
    expr, tgt = str(sent.get("expression") or ""), str(sent.get("request-target") or sent.get("response-target") or "")
    for r in rows:
        if not isinstance(r, dict):
            continue
        kept = str(r.get("expression") or "")
        rtgt = str(r.get("request-target") or r.get("response-target") or "").strip()
        if kept and len(kept) < len(expr) and expr.startswith(kept) and rtgt == tgt.strip():
            return kept
    return None


# --------------------------------------------------------------------------- #
#  Attack log of the FortiWeb a FORGE signature runs on (read-only)            #
# --------------------------------------------------------------------------- #
HIT_FIELDS = ("rel_time", "msg_id", "main_type", "sub_type", "policy", "action", "http_host", "http_method",
              "http_url", "http_agent", "src", "signature_id", "msg")
_MARKER_RE = re.compile(r"^[A-Za-z0-9._-]{0,64}$")


def mentions(msg: str, rule: str) -> bool:
    """``rule`` as a whole token of the log message ("... custom signature rule <rule>")."""
    return bool(rule) and rule in re.split(r"[^A-Za-z0-9._-]+", msg or "")


def attack_hits(imp, since: int, marker: str = "") -> list[dict]:
    """What FORGE needs from the attack log of ``imp``'s FortiWeb since ``since`` (epoch s):
    with ``marker``, the rows of FORGE's own PoC requests (marker in the User-Agent or the URL,
    whichever rule fired — FORGE judges); without, the rows this import's rule caught.
    Raises :class:`attack_log.AttackLogError` when the log cannot be read (never "no rows")."""
    from . import attack_log
    if not _MARKER_RE.match(marker or ""):
        raise ValueError("marker: letters, digits, '.', '_' or '-', up to 64")
    keep = []
    for r in attack_log.rows_since(imp.appliance, int(since)):
        if marker:
            hit = marker in str(r.get("http_agent") or "") or marker in str(r.get("http_url") or "")
        else:
            hit = mentions(str(r.get("msg") or ""), imp.rule_name)
        if hit:
            keep.append({**{k: r.get(k) for k in HIT_FIELDS}, "full": full_row(r)})
    return keep


def ares_evidence(appliance, since: int, marker: str, policy: str = "", config: bool = False) -> dict:
    """What an ARES test of FORGE needs from one device: the log rows of its own requests (``marker`` in
    the URL or the User-Agent) and how the device was. ``{rows, log_error, device}``. A log that cannot be
    read is ``log_error``, never "no rows"; a reading the device did not give is left out, never 0.
    ``config`` adds ``config_rev``, a fingerprint of the policy and everything it refers to: it tells
    FORGE that a proof was made with another configuration."""
    from . import adc_attack_log, attack_log, ssh_ops
    from . import deep_monitor as dm
    if not marker or not _MARKER_RE.match(marker):
        raise ValueError("marker is required: letters, digits, ., _ or -, up to 64")
    adc = appliance.kind == "fortiadc"
    if not adc and appliance.kind != "fortiweb":
        raise ValueError(f"{appliance.kind}: SATOM reads the attack log of FortiWeb and FortiADC")
    device = {"name": appliance.name, "kind": appliance.kind, "firmware": appliance.firmware or ""}
    rows, error = [], ""
    # The load first: reading the configuration costs the device more than the test did.
    try:
        if adc:
            perf = dm.parse_performance(ssh_ops.run_command(appliance, dm.PERF_CMD, timeout=8.0))
            device.update(cpu=perf.get("cpu_busy"), memory=perf.get("mem_used_pct"))
        else:
            from ..clients.fortiweb import FortiWebClient
            box = FortiWebClient(appliance).system_resource()[0] or {}
            device.update(cpu=box.get("cpu"), memory=box.get("mem"))
    except Exception:  # noqa: BLE001 — context, not evidence: absent is the answer
        pass
    try:
        found = (adc_attack_log.recent(appliance, limit=1000) if adc
                 else attack_log.rows_since(appliance, int(since), max_pages=10))
        for r in found:
            if int(str(r.get("rel_time") or 0) or 0) >= since and any(
                    marker in str(r.get(k) or "") for k in ("http_url", "http_agent", "url", "uri", "msg")):
                rows.append({**{k: r.get(k) for k in HIT_FIELDS}, "full": full_row(r)})
    except (attack_log.AttackLogError, adc_attack_log.AdcAttackLogError) as exc:
        error = str(exc)
    names = {str(r.get("policy") or "") for r in rows} - {""}
    policy = policy or (names.pop() if len(names) == 1 else "")
    if policy:
        device["policy"] = policy
        if config:
            device["config_rev"] = policy_revision(appliance, policy)
    return {"rows": rows, "log_error": error, "device": {k: v for k, v in device.items() if v is not None}}


def policy_revision(appliance, policy: str) -> str:
    """Fingerprint of a server policy (FortiWeb) or virtual server (FortiADC) with every object it refers
    to, read from the device; "" when it cannot be read whole."""
    from . import adc_ops, clone, config_compare
    try:
        if appliance.kind == "fortiadc":
            got = adc_ops.inspect_vs(appliance.build_client(timeout=20.0), policy)
            return config_compare._fingerprint([got["full"], got["node"]])
        from ..clients.fortiweb import FortiWebClient
        tree, err = config_compare.collect_tree(clone.ClientReader(FortiWebClient(appliance)), policy)
        if err or not tree:
            return ""
        return config_compare._fingerprint([config_compare._fields(tree["item"].payload), config_compare._flatten(tree)])
    except Exception:  # noqa: BLE001 — half a configuration must not look like another one
        return ""


# Secret-looking fields of an attack-log row (FortiWeb's http_session_id…): masked in ``full``.
_SECRET_KEY = re.compile(r"session|cookie|auth|passw|token|secret", re.IGNORECASE)
_SECRET_KV = re.compile(r'\b([\w-]*(?:session|cookie|auth|passw|token|secret)[\w-]*)=("[^"]*"|\S+)', re.IGNORECASE)


def full_row(r: dict) -> dict:
    """Every field the FortiWeb logged for this request (``detail`` = the raw log line,
    ``match_location``, ``signature``, ``server_pool_name``, ``pcap_id``…), minus the GUI's own
    action links (``*_url`` other than ``http_url``) and with secret-looking values masked."""
    out = {}
    for k, v in r.items():
        if k.endswith("_url") and k != "http_url":
            continue
        out[k] = "***" if _SECRET_KEY.search(k) and v not in (None, "", "0", "N/A") else v
    if isinstance(out.get("detail"), str):
        out["detail"] = _SECRET_KV.sub(lambda m: f"{m.group(1)}=***", out["detail"])
    return out


def backend_paths(appliance, policies) -> list[dict]:
    """Where each server policy sends traffic, DERIVED from the FortiWeb's configuration (not
    observed): virtual server + VIPs → policy → web protection profile → server pool → back-end
    servers + health check. One entry per policy (max 3); a policy that cannot be read says so
    instead of failing the answer — the attack-log rows are the evidence, this is context."""
    from ..clients.fortiweb import FortiWebClient
    out = []
    for name in list(dict.fromkeys(p for p in policies if p))[:3]:
        try:
            pf = FortiWebClient(appliance).policy_full(name)
        except Exception as exc:  # noqa: BLE001
            out.append({"policy": name, "derived": True, "error": f"{type(exc).__name__}: {exc}"[:300]})
            continue
        pool = pf.get("pool") or {}
        out.append({"policy": name, "derived": True,
                    "vserver": (pf.get("vserver") or {}).get("name") or (pf.get("policy") or {}).get("vserver"),
                    "vips": pf.get("vips") or [],
                    "web_protection_profile": (pf.get("policy") or {}).get("web-protection-profile"),
                    "server_pool": pool.get("name") or (pf.get("policy") or {}).get("server-pool"),
                    "health_check": pool.get("health"),
                    "backends": [{k: b.get(k) for k in ("id", "server-type", "ip", "domain", "port", "status", "weight", "ssl") if k in b}
                                 for b in (pf.get("backends") or []) if isinstance(b, dict)]})
    return out
