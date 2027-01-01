"""FORGE signature imports (services.forge_packages).

One row = one signature or control of one signed FORGE package imported for ONE
device (FortiWeb, FortiGate, FortiADC). A control (``control``: the exact objects,
services.forge_controls) produces no carve-outs.
The carve-outs it produced (the custom rule and its conditions) are ordinary
``WppException`` rows; this row keeps what ties them back to FORGE (package,
sha256, signing key, signature version, the firmware the rendering was measured
on) and what the deploy did, so FORGE can read it back (/api/v1/forge/...).
Created by ``db.create_all()`` like every other additive table here.
"""
from __future__ import annotations

import json
from datetime import datetime

from .extensions import db


class ForgeImport(db.Model):
    __tablename__ = "forge_imports"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    package_id = db.Column(db.String(36), nullable=False, index=True)
    package_name = db.Column(db.String(128), nullable=False, default="")
    package_version = db.Column(db.String(64), nullable=False, default="")
    package_sha256 = db.Column(db.String(64), nullable=False, index=True)
    key_id = db.Column(db.String(16), nullable=False, default="")
    signature_slug = db.Column(db.String(128), nullable=False)
    signature_version = db.Column(db.Integer, nullable=False, default=0)
    rule_name = db.Column(db.String(128), nullable=False)
    firmware = db.Column(db.String(128), nullable=False, default="")
    rule_exc_id = db.Column(db.Integer, nullable=True)
    condition_exc_ids = db.Column(db.Text, nullable=False, default="[]")
    imported_by = db.Column(db.String(64), nullable=False, default="")
    imported_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    group_name = db.Column(db.String(64), nullable=True)
    signature_policy = db.Column(db.String(128), nullable=True)
    deployed_at = db.Column(db.DateTime, nullable=True)
    deployed_by = db.Column(db.String(64), nullable=True)
    deploy_ok = db.Column(db.Boolean, nullable=True)       # NULL = never applied
    deploy_detail = db.Column(db.Text, nullable=True)       # JSON: steps of the last real apply
    control = db.Column(db.Text, nullable=True)             # JSON {engine, payload}; NULL = rule + conditions

    __table_args__ = (db.UniqueConstraint("appliance_id", "package_sha256", "signature_slug",
                                          name="uq_forge_import"),)

    @property
    def condition_ids(self) -> list[int]:
        try:
            v = json.loads(self.condition_exc_ids or "[]")
            return [int(i) for i in v] if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @property
    def control_doc(self) -> dict | None:
        """``{engine, payload}`` of an imported control, None for a rule + conditions."""
        return json.loads(self.control) if self.control else None

    @property
    def detail(self) -> dict:
        """The last real apply: ``{steps, verdict, lab, rolled_back}``. Rows written before
        SATOM 4.20 hold a bare step list and no verdict (they did not require ``verified``)."""
        try:
            v = json.loads(self.deploy_detail or "null")
        except (ValueError, TypeError):
            v = None
        if isinstance(v, list):
            return {"steps": v, "verdict": "", "lab": None, "rolled_back": []}
        return v if isinstance(v, dict) else {"steps": [], "verdict": "", "lab": None, "rolled_back": []}

    def to_api(self) -> dict:
        d = self.detail
        return {
            # FORGE reads these back: verified = released for this build; a failed step's
            # ``mismatch.expression`` {sent, device} teaches it the build's expression limit.
            "verdict": d.get("verdict") or "", "lab": d.get("lab"), "rolled_back": bool(d.get("rolled_back")),
            # the user deployed it despite FORGE's advice (no exact build / not released): {by, reasons, rendered_for}
            "override": d.get("override"),
            "steps": [{k: s.get(k) for k in ("step", "ok", "verify", "error", "mismatch")}
                      for s in d.get("steps") or [] if isinstance(s, dict)],
            "id": self.id, "appliance_id": self.appliance_id,
            "appliance": getattr(self.appliance, "name", ""),
            "package_id": self.package_id, "package_name": self.package_name,
            "package_version": self.package_version, "package_sha256": self.package_sha256,
            "key_id": self.key_id, "signature": self.signature_slug,
            "signature_version": self.signature_version, "rule_name": self.rule_name,
            "firmware": self.firmware, "imported_by": self.imported_by,
            "imported_at": self.imported_at.isoformat() + "Z" if self.imported_at else None,
            "group": self.group_name or "", "signature_policy": self.signature_policy or "",
            "state": ("deployed" if self.deploy_ok else "deploy-failed" if self.deploy_ok is False
                      else "imported"),
            "deployed_at": self.deployed_at.isoformat() + "Z" if self.deployed_at else None,
            "deployed_by": self.deployed_by or "",
        }

    appliance = db.relationship("Appliance", lazy="joined")
