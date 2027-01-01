"""On call: the services that only log attacks for a while, and the changes a
configuration snapshot brought (``services/monitor_window.py``,
``services/change_undo.py``)."""
from __future__ import annotations

from datetime import datetime

from .models import db


class MonitorWindow(db.Model):
    """A temporary change of one service, with the time it must be undone.
    The row is stored BEFORE the device is changed."""

    __tablename__ = "monitor_window"

    #: ``state``: opening (stored, not yet on the device) | open | returned |
    #: changed (somebody changed the mode by hand) | gone (the service or its
    #: device is no longer there) | failed (it never started) | done (a traffic
    #: shift reached its last step: the new values stay)
    ACTIVE = ("opening", "open")

    id = db.Column(db.Integer, primary_key=True)
    #: monitor (the service only logs attacks) | backend (one server of the
    #: service is out of its pool, ``services/backend_window.py``) | shift (its
    #: traffic moves to other servers step by step, ``services/traffic_shift.py``)
    kind = db.Column(db.String(16), nullable=False, default="monitor", server_default="monitor")
    #: backend: "<pool>|<member id>|<address>"; shift: the pool
    target = db.Column(db.String(300), nullable=False, default="", server_default="")
    #: shift: steps, weights before and now, measurements (JSON)
    detail = db.Column(db.Text, nullable=False, default="", server_default="")
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="SET NULL"),
                             nullable=True, index=True)
    device_name = db.Column(db.String(120), nullable=False, default="")
    product = db.Column(db.String(32), nullable=False, default="")
    service = db.Column(db.String(256), nullable=False)
    field = db.Column(db.String(64), nullable=False)
    former = db.Column(db.String(256), nullable=False)
    temp = db.Column(db.String(256), nullable=False)
    reason = db.Column(db.String(300), nullable=False, default="")
    started_by = db.Column(db.String(64), nullable=False, default="")
    user_id = db.Column(db.Integer, nullable=True)
    started_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    ends_at = db.Column(db.DateTime, nullable=False)
    state = db.Column(db.String(16), nullable=False, default="opening", index=True)
    #: "<appliance id>:<service>" while active, NULL once closed: the database
    #: itself refuses a second window on the same service.
    open_key = db.Column(db.String(300), nullable=True, unique=True)
    closed_at = db.Column(db.DateTime, nullable=True)
    closed_by = db.Column(db.String(64), nullable=False, default="")
    note = db.Column(db.Text, nullable=False, default="")
    tries = db.Column(db.Integer, nullable=False, default=0)
    last_error = db.Column(db.Text, nullable=False, default="")
    last_try_at = db.Column(db.DateTime, nullable=True)
    #: Whoever writes to the device holds the row until then (two workers, or
    #: the task and a person, never write at the same time).
    busy_until = db.Column(db.DateTime, nullable=True)


class DeviceChange(db.Model):
    """One object that differs between two consecutive snapshots of a device.
    Written once, when the new version is stored (``sot_store.record``): the
    snapshots themselves leave this disk and are too large to compare on a
    page. Secrets are masked."""

    __tablename__ = "device_change"
    __table_args__ = (db.Index("ix_device_change_appliance_ts", "appliance_id", "ts"),)

    id = db.Column(db.Integer, primary_key=True)
    version_id = db.Column(db.Integer, nullable=False, index=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="SET NULL"),
                             nullable=True)
    #: Seen at ``ts``; it happened after ``since``.
    ts = db.Column(db.DateTime, nullable=False, index=True)
    since = db.Column(db.DateTime, nullable=True)
    section = db.Column(db.String(120), nullable=False, default="")
    endpoint = db.Column(db.String(160), nullable=False, default="")
    mkey = db.Column(db.String(256), nullable=False, default="")
    action = db.Column(db.String(16), nullable=False)          # create|update|delete
    before = db.Column(db.Text, nullable=False, default="")
    after = db.Column(db.Text, nullable=False, default="")
    #: outside | satom | unsure (SATOM wrote to the device in that time, but
    #: no record names this object)
    origin = db.Column(db.String(8), nullable=False, default="outside")
