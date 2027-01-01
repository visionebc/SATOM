"""Daily work: the shift handover (services/shift_handover.py), taking a device
out of service (services/device_retire.py) and the failover drill of SATOM
itself (services/ha_drill.py)."""
from __future__ import annotations

import json
from datetime import datetime

from .extensions import db


class ShiftHandover(db.Model):
    """One shift given to the next person: the frozen lines and the notes.

    A line keeps the device and the page it came from: who reads it later sees
    only the lines he may see at that moment."""
    __tablename__ = "shift_handover"

    id = db.Column(db.Integer, primary_key=True)
    since = db.Column(db.DateTime, nullable=False)
    until = db.Column(db.DateTime, nullable=False)
    lines_json = db.Column(db.Text, nullable=False, default="[]")
    #: Devices the writer could see: the notes may name any of them. NULL = all.
    scope_json = db.Column(db.Text, nullable=True)
    notes = db.Column(db.Text, nullable=False, default="")
    given_by = db.Column(db.String(128), nullable=False, default="")
    given_by_id = db.Column(db.Integer, nullable=True)
    given_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    taken_by = db.Column(db.String(128), nullable=False, default="")
    taken_by_id = db.Column(db.Integer, nullable=True)
    taken_at = db.Column(db.DateTime, nullable=True)
    #: What the person who took over was not allowed to see at that moment.
    taken_hidden = db.Column(db.Integer, nullable=False, default=0)
    taken_no_notes = db.Column(db.Boolean, nullable=False, default=False)

    @property
    def lines(self) -> list:
        return json.loads(self.lines_json or "[]")

    @property
    def scope(self):
        return json.loads(self.scope_json) if self.scope_json else None


class DeviceRetirement(db.Model):
    """One device on its way out of SATOM. Kept after the device is gone: the
    report is the proof of what was done."""
    __tablename__ = "device_retirement"

    #: "ending": one person has it; ``ended_at`` is when that was.
    OPEN, ENDING, DONE, CANCELLED = "open", "ending", "done", "cancelled"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="SET NULL"),
                             nullable=True, index=True)
    device_name = db.Column(db.String(120), nullable=False, default="")
    #: product, address, serial, build; and who was in maintenance before the start
    facts_json = db.Column(db.Text, nullable=False, default="{}")
    state = db.Column(db.String(16), nullable=False, default=OPEN, index=True)
    #: "<appliance id>" while open, NULL afterwards: the database itself
    #: refuses a second retirement of the same device.
    open_key = db.Column(db.String(32), nullable=True, unique=True)
    reason = db.Column(db.String(500), nullable=False, default="")
    steps_json = db.Column(db.Text, nullable=False, default="{}")    # {step: {state, by, at, note, …}}
    backup_json = db.Column(db.Text, nullable=False, default="{}")   # file, size, sha256, proven_at
    keep_until = db.Column(db.DateTime, nullable=True)
    started_by = db.Column(db.String(128), nullable=False, default="")
    started_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    ended_by = db.Column(db.String(128), nullable=False, default="")
    ended_at = db.Column(db.DateTime, nullable=True)
    report_json = db.Column(db.Text, nullable=False, default="{}")

    @property
    def facts(self) -> dict:
        return json.loads(self.facts_json or "{}")

    @property
    def steps(self) -> dict:
        return json.loads(self.steps_json or "{}")

    @property
    def backup(self) -> dict:
        return json.loads(self.backup_json or "{}")

    @property
    def report(self) -> dict:
        return json.loads(self.report_json or "{}")


class HaDrill(db.Model):
    """One proof that the standby could take over (kind ``drill``), or the
    stored result of a real switch done by people (kind ``switch``).

    The row is also the test value: it is written on the primary, and the
    standby is asked whether it has the row with this token."""
    __tablename__ = "ha_drill"

    DRILL, SWITCH = "drill", "switch"

    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(8), nullable=False, default=DRILL, index=True)
    #: running | ok | warn | failed | unproven (a check it needs could not be done)
    state = db.Column(db.String(8), nullable=False, default="running")
    token = db.Column(db.String(64), nullable=False, default="")
    node = db.Column(db.String(128), nullable=False, default="")     # where it ran
    peer = db.Column(db.String(128), nullable=False, default="")
    started_by = db.Column(db.String(128), nullable=False, default="")
    started_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    ended_at = db.Column(db.DateTime, nullable=True)
    checks_json = db.Column(db.Text, nullable=False, default="[]")   # [{key, state, text, …}]
    note = db.Column(db.Text, nullable=False, default="")

    @property
    def checks(self) -> list:
        return json.loads(self.checks_json or "[]")
