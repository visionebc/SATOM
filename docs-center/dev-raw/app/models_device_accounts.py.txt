"""Device accounts (services/device_accounts.py): the logins SATOM keeps on the
devices, who received a password, and the administrators each device has.

No password is ever in these tables. The passwords of one account are one
secret of the installation's store (``services.prefixed_secret``), named by
the account's id.
"""
from __future__ import annotations

import json
from datetime import datetime

from .extensions import db


class DeviceAccount(db.Model):
    """One login SATOM created on one device."""
    __tablename__ = "device_accounts"

    KIND_SATOM, KIND_EMERGENCY, KIND_TEMPORARY = "satom", "emergency", "temporary"
    CREATING, ACTIVE, UNKNOWN, REMOVED = "creating", "active", "unknown", "removed"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    kind = db.Column(db.String(16), nullable=False)
    username = db.Column(db.String(64), nullable=False)
    rights = db.Column(db.String(8), nullable=False, default="full")     # full | read
    state = db.Column(db.String(16), nullable=False, default=CREATING, index=True)
    person = db.Column(db.String(128), nullable=False, default="")       # temporary: for whom
    reason = db.Column(db.String(500), nullable=False, default="")
    created_by = db.Column(db.String(128), nullable=False, default="")
    created_by_id = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    changed_at = db.Column(db.DateTime, nullable=True)                   # last password change
    expires_at = db.Column(db.DateTime, nullable=True)                   # temporary: end; emergency: out until
    shown_at = db.Column(db.DateTime, nullable=True)                     # temporary: password was shown
    removed_at = db.Column(db.DateTime, nullable=True)
    pending = db.Column(db.Boolean, nullable=False, default=False)       # a password change is not settled yet
    last_error = db.Column(db.Text, nullable=True)
    next_try_at = db.Column(db.DateTime, nullable=True)                  # after a failure: not before

    appliance = db.relationship("Appliance")

    @property
    def is_out(self) -> bool:
        """An emergency password somebody holds right now."""
        return self.kind == self.KIND_EMERGENCY and self.expires_at is not None


class DeviceAccountEvent(db.Model):
    """One person received one password. Kept after the account is gone."""
    __tablename__ = "device_account_events"

    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, nullable=True, index=True)        # NULL: the sealed copy
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=True, index=True)
    what = db.Column(db.String(16), nullable=False)                      # emergency | temporary | sealed
    account = db.Column(db.String(64), nullable=False, default="")
    user_id = db.Column(db.Integer, nullable=True, index=True)
    username = db.Column(db.String(128), nullable=False, default="")
    reason = db.Column(db.String(500), nullable=False, default="")
    at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    returned_at = db.Column(db.DateTime, nullable=True)                  # the password was changed afterwards


class DeviceAccountUnit(db.Model):
    """One device: when its administrators were read, and who is working on it."""
    __tablename__ = "device_account_units"

    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             primary_key=True)
    tried_at = db.Column(db.DateTime, nullable=True)
    read_at = db.Column(db.DateTime, nullable=True)                      # NULL: no baseline yet
    error = db.Column(db.Text, nullable=True)
    facts_json = db.Column(db.Text, nullable=False, default="{}")        # lock-out, password policy
    busy_until = db.Column(db.DateTime, nullable=True)
    busy_token = db.Column(db.String(32), nullable=True)

    @property
    def facts(self) -> dict:
        return json.loads(self.facts_json or "{}")


class DeviceAdmin(db.Model):
    """One administrator found on one device, and what a person accepted."""
    __tablename__ = "device_admins"
    __table_args__ = (db.UniqueConstraint("appliance_id", "name", name="uq_device_admins_name"),)

    ACCEPTED, NEW, CHANGED, GONE, REFUSED = "accepted", "new", "changed", "removed", "refused"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = db.Column(db.String(190), nullable=False)
    data_json = db.Column(db.Text, nullable=False, default="{}")
    accepted_json = db.Column(db.Text, nullable=True)
    state = db.Column(db.String(16), nullable=False, default=ACCEPTED, index=True)
    first_seen = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    state_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    decided_by = db.Column(db.String(128), nullable=False, default="")

    appliance = db.relationship("Appliance")

    @property
    def data(self) -> dict:
        return json.loads(self.data_json or "{}")

    @property
    def accepted(self) -> dict:
        return json.loads(self.accepted_json or "{}")
