"""Prevention: proven restores, the picture before and after a change, days
without changes, coming expiries, and the clock and log habit of each device.
Written by the services of the same names (``services/restore_drill.py``,
``change_check.py``, ``change_freeze.py``, ``expiries.py``, ``device_watch.py``)."""
from __future__ import annotations

from datetime import datetime

from .models import db


class RestoreDrill(db.Model):
    """One try-out of the last stored copy of one device."""

    __tablename__ = "restore_drill"

    id = db.Column(db.Integer, primary_key=True)
    #: No foreign key: the history outlives the device.
    appliance_id = db.Column(db.Integer, nullable=True, index=True)
    device_name = db.Column(db.String(120), nullable=False, default="")
    product = db.Column(db.String(32), nullable=False, default="")
    started_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    by = db.Column(db.String(64), nullable=False, default="")
    #: 1 = the copy was read, opened and compared; 2 = it was also restored.
    level = db.Column(db.Integer, nullable=False, default=1)
    #: running | proven | partial (nothing wrong, but not everything can be checked) | failed
    state = db.Column(db.String(16), nullable=False, default="running", index=True)
    file = db.Column(db.String(300), nullable=False, default="")
    size = db.Column(db.Integer, nullable=False, default=0)
    copy_at = db.Column(db.DateTime, nullable=True)
    #: [{"name", "ok": true|false|null, "detail"}]; null = could not be checked.
    checks = db.Column(db.JSON, nullable=False, default=list)
    reason = db.Column(db.Text, nullable=False, default="")
    target_id = db.Column(db.Integer, nullable=True)
    target_name = db.Column(db.String(120), nullable=False, default="")


class ChangeCheck(db.Model):
    """The services of a change, just before it and just after it."""

    __tablename__ = "change_check"

    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    source = db.Column(db.String(40), nullable=False, default="")
    title = db.Column(db.String(300), nullable=False, default="")
    job_id = db.Column(db.String(64), nullable=True, index=True)
    change_request_id = db.Column(db.Integer, nullable=True, index=True)
    by = db.Column(db.String(64), nullable=False, default="")
    appliance_ids = db.Column(db.JSON, nullable=False, default=list)
    #: {"<appliance id>:<service>": {...}}
    before = db.Column(db.JSON, nullable=False, default=dict)
    after = db.Column(db.JSON, nullable=False, default=dict)
    #: [{"appliance_id", "device", "service", "what", "before", "after"}]
    worse = db.Column(db.JSON, nullable=False, default=list)
    #: running | same | worse | unknown (nothing could be compared)
    state = db.Column(db.String(16), nullable=False, default="running", index=True)
    note = db.Column(db.Text, nullable=False, default="")


class ChangeFreeze(db.Model):
    """Days without changes: from - to, why, and for which devices."""

    __tablename__ = "change_freeze"

    id = db.Column(db.Integer, primary_key=True)
    starts_at = db.Column(db.DateTime, nullable=False, index=True)
    ends_at = db.Column(db.DateTime, nullable=False, index=True)
    reason = db.Column(db.String(300), nullable=False)
    #: {"all": true} or {"kinds": [...], "zones": [...], "devices": [ids]}
    scope = db.Column(db.JSON, nullable=False, default=dict)
    created_by = db.Column(db.String(64), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    cancelled_at = db.Column(db.DateTime, nullable=True)
    cancelled_by = db.Column(db.String(64), nullable=False, default="")


class FreezeOverride(db.Model):
    """One person may write during one freeze, for a short time, for a reason."""

    __tablename__ = "freeze_override"

    id = db.Column(db.Integer, primary_key=True)
    freeze_id = db.Column(db.Integer, db.ForeignKey("change_freeze.id", ondelete="CASCADE"),
                          nullable=False, index=True)
    user_id = db.Column(db.Integer, nullable=False, index=True)
    username = db.Column(db.String(64), nullable=False, default="")
    reason = db.Column(db.String(300), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    ends_at = db.Column(db.DateTime, nullable=False)


class Expiry(db.Model):
    """A date read from a device (licence, support contract), and for every
    expiry SATOM knows, the last notice that was sent for it."""

    __tablename__ = "expiry"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(200), nullable=False, unique=True)
    #: licence = a date a device gave; read = when a device was asked (and what went
    #: wrong); notice = exists only for ``notified``.
    kind = db.Column(db.String(24), nullable=False, default="", index=True)
    label = db.Column(db.String(200), nullable=False, default="")
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=True, index=True)
    due = db.Column(db.Date, nullable=True)
    note = db.Column(db.String(300), nullable=False, default="")
    read_at = db.Column(db.DateTime, nullable=True)
    #: Smallest of 60/30/14/7/1 already announced, for the date in ``notified_due``.
    notified = db.Column(db.Integer, nullable=True)
    notified_due = db.Column(db.Date, nullable=True)


class DeviceWatch(db.Model):
    """Clock and log habit of one device, last reading."""

    __tablename__ = "device_watch"

    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             primary_key=True)
    clock_at = db.Column(db.DateTime, nullable=True)
    #: Device minus SATOM, in seconds; ``clock_margin`` is how sure that is.
    clock_offset = db.Column(db.Float, nullable=True)
    clock_margin = db.Column(db.Float, nullable=True)
    clock_source = db.Column(db.String(80), nullable=False, default="")
    clock_error = db.Column(db.String(300), nullable=False, default="")
    log_at = db.Column(db.DateTime, nullable=True)
    #: Since when SATOM knows logs of this device.
    log_since = db.Column(db.DateTime, nullable=True)
    log_source = db.Column(db.String(40), nullable=False, default="")
    #: The longest silence that is normal for this device, in seconds.
    log_habit = db.Column(db.Integer, nullable=True)
    #: never | learning | ok | silent
    log_state = db.Column(db.String(12), nullable=False, default="never")
    checked_at = db.Column(db.DateTime, nullable=True)
