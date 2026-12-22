"""Errors and session analysis: what an administrator needs to fix a problem.

``error_events``: one row per Error ID (the reference a user sees on the error
page), with the full traceback and the request around it. The log file keeps
it too, but only on the node that served the request; this row is what lets
Settings › System › Errors find the reference from the console, on either node.

``session_recordings`` / ``session_recording_events``: a session analysis an
administrator turned on for ONE user, for a limited time, with a reason. Its
events are the timeline (requests, pages, clicks, form submits, browser
errors) and, when screen replay is on, gzip-compressed rrweb chunks.
Rules: docs/product-rules.md "Errors and session analysis".
"""
from __future__ import annotations

from datetime import datetime

from .extensions import db


class ErrorEvent(db.Model):
    __tablename__ = "error_events"

    error_id = db.Column(db.String(16), primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    #: "server" (an exception in SATOM) or "browser" (a script error on a page).
    source = db.Column(db.String(16), nullable=False, default="server")
    node = db.Column(db.String(64), nullable=False, default="")
    version = db.Column(db.String(32), nullable=False, default="")
    user_id = db.Column(db.Integer, nullable=True)
    username = db.Column(db.String(64), nullable=False, default="")
    ip_address = db.Column(db.String(45), nullable=True)
    method = db.Column(db.String(8), nullable=False, default="")
    path = db.Column(db.String(512), nullable=False, default="")
    endpoint = db.Column(db.String(128), nullable=False, default="")
    where = db.Column(db.String(256), nullable=False, default="")
    exc_type = db.Column(db.String(128), nullable=False, default="")
    message = db.Column(db.Text, nullable=False, default="")
    traceback = db.Column(db.Text, nullable=False, default="")
    #: query/form (secrets dropped), referrer, user agent, ADOM.
    context = db.Column(db.JSON, nullable=False, default=dict)
    recording_id = db.Column(db.Integer, nullable=True, index=True)


class SessionRecording(db.Model):
    __tablename__ = "session_recordings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=False, index=True)
    username = db.Column(db.String(64), nullable=False, default="")
    started_by = db.Column(db.String(64), nullable=False, default="")
    reason = db.Column(db.String(256), nullable=False, default="")
    timeline = db.Column(db.Boolean, nullable=False, default=True)
    replay = db.Column(db.Boolean, nullable=False, default=False)
    started_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    ends_at = db.Column(db.DateTime, nullable=False)
    stopped_at = db.Column(db.DateTime, nullable=True)
    stopped_by = db.Column(db.String(64), nullable=True)
    #: why it ended early: "stopped", "size limit".
    stop_reason = db.Column(db.String(32), nullable=True)
    event_count = db.Column(db.Integer, nullable=False, default=0)
    bytes = db.Column(db.BigInteger, nullable=False, default=0)

    def active(self, now=None) -> bool:
        return self.stopped_at is None and self.ends_at > (now or datetime.utcnow())


class SessionRecordingEvent(db.Model):
    __tablename__ = "session_recording_events"

    id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True)
    recording_id = db.Column(
        db.Integer, db.ForeignKey("session_recordings.id", ondelete="CASCADE"),
        nullable=False, index=True)
    at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    #: request | page | click | submit | change | js_error | fetch_error | replay
    kind = db.Column(db.String(16), nullable=False)
    summary = db.Column(db.String(512), nullable=False, default="")
    data = db.Column(db.JSON, nullable=True)
    #: gzip(JSON list of rrweb events), kind == "replay" only.
    blob = db.Column(db.LargeBinary, nullable=True)


__all__ = ["ErrorEvent", "SessionRecording", "SessionRecordingEvent"]
