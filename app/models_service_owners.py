"""Whose service is it (``services/service_owners.py``) and what the owners ask
for (``services/service_requests.py``). "Service" = a FortiWeb server policy or
a FortiADC virtual server, named as on its device."""
from __future__ import annotations

import json
from datetime import datetime

from .extensions import db


def _obj(raw) -> dict:
    try:
        v = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}


class ServiceOwner(db.Model):
    """One owner of one service, or of every service of one AppID. Exactly one
    of (``appliance_id`` + ``service``) / ``app_id_id`` and exactly one of
    ``user_id`` / ``group_id`` / (``connection_id`` + ``directory_group``).
    Ending an assignment deletes the row (the audit log keeps it)."""

    __tablename__ = "service_owner"

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=True, index=True)
    service = db.Column(db.String(256), nullable=False, default="")
    app_id_id = db.Column(db.Integer, db.ForeignKey("app_ids.id", ondelete="CASCADE"),
                          nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"),
                        nullable=True, index=True)
    group_id = db.Column(db.Integer, db.ForeignKey("user_groups.id", ondelete="CASCADE"),
                         nullable=True, index=True)
    connection_id = db.Column(db.Integer,
                              db.ForeignKey("directory_connections.id", ondelete="CASCADE"),
                              nullable=True, index=True)
    #: AD / LDAP: the group's DN. RADIUS: the group name the server answers.
    directory_group = db.Column(db.String(512), nullable=False, default="")
    #: Where the monthly report and the answers to requests go ("" = nobody).
    email = db.Column(db.String(255), nullable=False, default="")
    created_by = db.Column(db.String(64), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class DirectoryMembership(db.Model):
    """The assigned directory groups a person was in at their LAST sign-in
    through that directory (``service_owners.remember_groups``)."""

    __tablename__ = "directory_membership"

    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"),
                        primary_key=True)
    connection_id = db.Column(db.Integer,
                              db.ForeignKey("directory_connections.id", ondelete="CASCADE"),
                              primary_key=True)
    #: lower case: directories compare group names without case
    group_name = db.Column(db.String(512), primary_key=True)
    seen_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class ServiceAnswer(db.Model):
    """The last answer a device gave about one service. Owners read this row;
    the device is asked at most once a minute, whoever refreshes."""

    __tablename__ = "service_answer"
    __table_args__ = (db.UniqueConstraint("appliance_id", "service", name="uq_service_answer"),)

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=False)
    service = db.Column(db.String(256), nullable=False)
    #: Set when the question is SENT, so two workers never ask twice.
    asked_at = db.Column(db.DateTime, nullable=True)
    answered_at = db.Column(db.DateTime, nullable=True)
    #: The device's attack log was read for this service (``service_blocks``).
    log_read_at = db.Column(db.DateTime, nullable=True)
    payload_json = db.Column(db.Text, nullable=False, default="{}")

    @property
    def payload(self) -> dict:
        return _obj(self.payload_json)


class ServiceTreeCopy(db.Model):
    """The last full tree read of one service (``services/service_tree.py``),
    without passwords or keys. The page draws this; the device is read on request."""

    __tablename__ = "service_tree_copy"
    __table_args__ = (db.UniqueConstraint("appliance_id", "service", name="uq_service_tree_copy"),)

    id = db.Column(db.Integer, primary_key=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="CASCADE"),
                             nullable=False)
    service = db.Column(db.String(256), nullable=False)
    #: When the read STARTED: a change made while it ran counts as later.
    read_at = db.Column(db.DateTime, nullable=False)
    payload_json = db.Column(db.Text, nullable=False, default="{}")

    @property
    def payload(self) -> dict:
        return _obj(self.payload_json)


class ServiceRequest(db.Model):
    """What an owner asks the WAF team for."""

    __tablename__ = "service_request"

    #: exception | new_service | certificate
    KINDS = ("exception", "new_service", "certificate")
    STATES = ("open", "approved", "rejected")

    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(16), nullable=False)
    state = db.Column(db.String(16), nullable=False, default="open", index=True)
    appliance_id = db.Column(db.Integer, db.ForeignKey("appliances.id", ondelete="SET NULL"),
                             nullable=True)
    service = db.Column(db.String(256), nullable=False, default="")
    title = db.Column(db.String(300), nullable=False, default="")
    reason = db.Column(db.Text, nullable=False, default="")
    #: What the team needs to decide. Never sent back to the person.
    payload_json = db.Column(db.Text, nullable=False, default="{}")
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"),
                        nullable=True, index=True)
    username = db.Column(db.String(64), nullable=False, default="")
    email = db.Column(db.String(255), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    decided_by = db.Column(db.String(64), nullable=False, default="")
    decided_at = db.Column(db.DateTime, nullable=True)
    #: The answer the person reads.
    answer = db.Column(db.Text, nullable=False, default="")
    #: exception: the draft it became (``wpp_exceptions.id``)
    exception_id = db.Column(db.Integer, nullable=True)
    #: "<kind>:<appliance>:<service>:<what>" while open, NULL afterwards: the
    #: database itself refuses the same request twice.
    open_key = db.Column(db.String(400), nullable=True, unique=True)

    @property
    def payload(self) -> dict:
        return _obj(self.payload_json)
