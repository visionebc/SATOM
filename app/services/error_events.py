"""Error IDs an administrator can look up: Settings › System › Errors.

The error page gives the user an 8-character reference. Until 2026-12-06 the
only place that reference led to was ``data/logs/satom.log`` on the node that
served the request -- an administrator without a shell had nothing to search,
and on the other node not even that. Every unexpected failure now also writes
one ``error_events`` row (app/models_support.py) with the traceback and the
request around it; the row is replicated to the standby with the rest of the
database.

What is stored is already safe to show an administrator: query and form values
pass :func:`privacy.scrub_fields` (secret-named fields lose their value, every
value is credential-redacted). Hiding user names, addresses and hosts is a
choice made when the report is viewed or exported, never at capture.

Best-effort throughout: recording an error must never raise, and on the
read-only standby the insert simply fails.
"""
from __future__ import annotations

import traceback as _tb
from datetime import datetime, timedelta

from . import privacy

#: Rows older than this are deleted when a new one is written.
KEEP_DAYS = 90
MAX_TRACEBACK = 64 * 1024


def _request_context() -> dict:
    from flask import g, has_request_context, request
    if not has_request_context():
        return {}
    ctx = {
        "query": privacy.scrub_fields(request.args.to_dict(flat=False)),
        "user_agent": (request.headers.get("User-Agent") or "")[:300],
        "referrer": (request.referrer or "")[:300],
    }
    if request.method not in ("GET", "HEAD") and request.form:
        ctx["form"] = privacy.scrub_fields(request.form.to_dict(flat=False))
    try:
        from .product_scope import stamp
        ctx["adom"] = stamp() or ""
    except Exception:  # noqa: BLE001
        pass
    rec = getattr(g, "session_rec", None)
    if rec:
        ctx["recording_id"] = rec["id"]
    return ctx


def record(error_id: str, exc: BaseException | None, where: str, *,
           source: str = "server", message: str | None = None,
           tb_text: str | None = None, extra: dict | None = None,
           user=None, ip: str | None = None) -> bool:
    """Insert one ``error_events`` row. Never raises; False when not written."""
    try:
        from flask import has_request_context, request
        from ..extensions import db
        from ..models_support import ErrorEvent
        from ..version import app_version
        from .self_update import this_node_name

        if tb_text is None and exc is not None:
            tb_text = "".join(_tb.format_exception(type(exc), exc, exc.__traceback__))
        ctx = _request_context()
        ctx.update(extra or {})
        method = path = endpoint = ""
        if has_request_context():
            method, path = request.method, request.path
            endpoint = request.endpoint or ""
        row = ErrorEvent(
            error_id=error_id, source=source, created_at=datetime.utcnow(),
            node=this_node_name()[:64], version=(app_version() or "")[:32],
            user_id=getattr(user, "id", None),
            username=(getattr(user, "username", "") or "")[:64],
            ip_address=ip, method=method[:8], path=path[:512],
            endpoint=endpoint[:128], where=(where or "")[:256],
            exc_type=(type(exc).__name__ if exc is not None else source)[:128],
            message=privacy.secret_scan.redact(
                message if message is not None else str(exc))[:4000],
            traceback=privacy.secret_scan.redact(tb_text or "")[-MAX_TRACEBACK:],
            context=ctx, recording_id=ctx.get("recording_id"))
        db.session.add(row)
        db.session.commit()
        try:
            cutoff = datetime.utcnow() - timedelta(days=KEEP_DAYS)
            ErrorEvent.query.filter(ErrorEvent.created_at < cutoff).delete()
            db.session.commit()
        except Exception:  # noqa: BLE001
            db.session.rollback()
        return True
    except Exception:  # noqa: BLE001 -- recording an error must never raise
        try:
            from ..extensions import db
            db.session.rollback()
        except Exception:  # noqa: BLE001
            pass
        return False


def get(error_id: str):
    from ..extensions import db
    from ..models_support import ErrorEvent
    return db.session.get(ErrorEvent, (error_id or "").strip().upper()[:16])


def search(q: str = "", source: str = "", limit: int = 200):
    from ..models_support import ErrorEvent
    query = ErrorEvent.query
    q = (q or "").strip()
    if q:
        like = "%%%s%%" % q.replace("%", r"\%")
        query = query.filter(
            ErrorEvent.error_id.ilike(like) | ErrorEvent.message.ilike(like)
            | ErrorEvent.path.ilike(like) | ErrorEvent.exc_type.ilike(like)
            | ErrorEvent.username.ilike(like))
    if source in ("server", "browser"):
        query = query.filter(ErrorEvent.source == source)
    return query.order_by(ErrorEvent.created_at.desc()).limit(limit).all()


def as_dict(ev, pz: "privacy.Pseudonymizer | None" = None) -> dict:
    pz = pz or privacy.Pseudonymizer(())
    out = {
        "error_id": ev.error_id, "source": ev.source,
        "time_utc": ev.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        "node": pz.text(ev.node), "version": ev.version,
        "user": pz.text(ev.username), "ip": pz.text(ev.ip_address or ""),
        "request": pz.text(("%s %s" % (ev.method, ev.path)).strip()),
        "endpoint": ev.endpoint, "where": pz.text(ev.where),
        "exception": ev.exc_type, "message": pz.text(ev.message),
        "traceback": pz.text(ev.traceback),
        "context": pz.walk(ev.context or {}),
        "recording_id": ev.recording_id,
    }
    return out


def report_text(ev, pz: "privacy.Pseudonymizer | None" = None) -> str:
    """The plain-text report an administrator downloads and sends to support."""
    import json
    d = as_dict(ev, pz)
    hidden = ", ".join(sorted(pz.hide)) if pz and pz.hide else "nothing"
    lines = [
        "SATOM error report",
        "==================",
        "Error ID:   %s" % d["error_id"],
        "Source:     %s" % d["source"],
        "Time (UTC): %s" % d["time_utc"],
        "Version:    %s" % d["version"],
        "Node:       %s" % d["node"],
        "User:       %s" % (d["user"] or "-"),
        "Client IP:  %s" % (d["ip"] or "-"),
        "Request:    %s" % (d["request"] or "-"),
        "Endpoint:   %s" % (d["endpoint"] or "-"),
        "Where:      %s" % (d["where"] or "-"),
        "Exception:  %s" % d["exception"],
        "Message:    %s" % d["message"],
        "Session analysis: %s" % (("#%s" % d["recording_id"]) if d["recording_id"] else "-"),
        "Private data hidden: %s" % hidden,
        "",
        "Request context",
        "---------------",
        json.dumps(d["context"], indent=2, ensure_ascii=False, sort_keys=True),
        "",
        "Traceback",
        "---------",
        d["traceback"] or "(none)",
        "",
    ]
    return "\n".join(lines)


__all__ = ["KEEP_DAYS", "as_dict", "get", "record", "report_text", "search"]
