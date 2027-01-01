"""Fortinet's signatures: the catalogue of each FortiGate and FortiADC, and what the policies of a FortiGate do with it.

``ips_devices`` holds one reading per unit; ``ips_signatures`` holds the catalogues,
shared by every unit whose database is identical (``catalogue`` = hash of the content).
Written only by services.ips_catalog and services.adc_signatures. Created by ``db.create_all()``.
"""
from __future__ import annotations

import json
from datetime import datetime

from .extensions import db


class IpsDevice(db.Model):
    __tablename__ = "ips_devices"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=False, unique=True)
    catalogue = db.Column(db.String(64), nullable=False, default="", index=True)
    catalogue_at = db.Column(db.DateTime, nullable=True)      # last full read of the signatures
    db_version = db.Column(db.String(32), nullable=False, default="")
    db_date = db.Column(db.DateTime, nullable=True)
    licence = db.Column(db.String(32), nullable=False, default="")
    engine = db.Column(db.String(32), nullable=False, default="")
    posture = db.Column(db.Text, nullable=False, default="{}")  # JSON: sensors, policies, sniffers (FortiGate); web database (FortiADC)
    read_at = db.Column(db.DateTime, nullable=True)            # last reading that succeeded
    tried_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    error = db.Column(db.Text, nullable=False, default="")    # why the last attempt failed; "" = it did not

    appliance = db.relationship("Appliance", lazy="joined")

    @property
    def doc(self) -> dict:
        return json.loads(self.posture or "{}")


class IpsSignature(db.Model):
    __tablename__ = "ips_signatures"

    id = db.Column(db.Integer, primary_key=True)
    catalogue = db.Column(db.String(64), nullable=False, index=True)
    rule_id = db.Column(db.Integer, nullable=False)
    family = db.Column(db.String(8), nullable=False, default="ips", server_default="ips")   # ips | web (FortiADC)
    name = db.Column(db.String(255), nullable=False, default="")
    severity = db.Column(db.String(16), nullable=False, default="")
    action = db.Column(db.String(16), nullable=False, default="")     # Fortinet's default action
    enabled = db.Column(db.Boolean, nullable=False, default=True)     # Fortinet's default status
    location = db.Column(db.String(32), nullable=False, default="")
    os = db.Column(db.String(128), nullable=False, default="")
    application = db.Column(db.String(255), nullable=False, default="")
    service = db.Column(db.String(255), nullable=False, default="")
    category = db.Column(db.String(255), nullable=False, default="", server_default="")
    description = db.Column(db.Text, nullable=False, default="", server_default="")
    date = db.Column(db.Date, nullable=True)
    cves = db.Column(db.Text, nullable=False, default="")             # " CVE-2014-6271 CVE-2014-7169 "

    __table_args__ = (db.UniqueConstraint("catalogue", "rule_id", name="uq_ips_signature"),)

    @property
    def cve_list(self) -> list[str]:
        return self.cves.split()
