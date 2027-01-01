"""Session analysis: record what ONE user does, to reproduce their problem.

An administrator turns it on in Settings › System › Session analysis for a
user, a reason and a duration (15 min, 1 h or 4 h at most). Two modes, either
or both:

* **Timeline** -- every request that user's browser makes (method, path,
  status, time, query and form with secrets dropped, the Error ID of a
  failure) written by the server, plus what only the browser sees: pages,
  clicks, form submits, changed fields, script errors and failed requests.
* **Screen replay** -- rrweb (app/static/vendor/rrweb) records the page itself
  and the console plays it back. Password fields and any field whose name says
  secret are masked IN THE BROWSER: their text never leaves it.

Rules (docs/product-rules.md "Errors and session analysis"): admin-only; one
user at a time; the recorded user sees a banner for as long as it runs;
start, stop, view, export and delete are in the audit log; nothing leaves the
node unless an administrator exports it; recordings are deleted 7 days after
they end. Hiding private data is chosen when viewing or exporting
(services/privacy.py).
"""
from __future__ import annotations

import gzip
import json
import threading
import time
from datetime import datetime, timedelta

from . import privacy

DURATIONS = (15, 60, 240)  # minutes
KEEP_DAYS = 7
#: A recording stops itself at this size (timeline + compressed replay).
MAX_BYTES = 200 * 1024 * 1024
#: One browser batch: larger is refused (a runaway page, not a session).
MAX_BATCH_BYTES = 8 * 1024 * 1024
BROWSER_KINDS = ("page", "click", "submit", "change", "js_error", "fetch_error")
#: Requests that are not the user's activity.
_SKIP_ENDPOINTS = ("static", "settings.session_ingest", "settings.error_client")
_CACHE_TTL = 5.0

_cache_lock = threading.Lock()
_cache: dict = {"at": 0.0, "by_user": {}}


def _now() -> datetime:
    return datetime.utcnow()


def invalidate() -> None:
    with _cache_lock:
        _cache["at"] = 0.0


def active_for(user_id) -> dict | None:
    """The running recording of ``user_id`` as a plain dict, or None.

    One query per worker every few seconds, never per request: the hook that
    calls this runs on every request of every user."""
    if not user_id:
        return None
    with _cache_lock:
        fresh = time.monotonic() - _cache["at"] < _CACHE_TTL
        if fresh:
            return _cache["by_user"].get(user_id)
    by_user = {}
    try:
        from ..models_support import SessionRecording
        now = _now()
        for r in SessionRecording.query.filter(
                SessionRecording.stopped_at.is_(None),
                SessionRecording.ends_at > now).all():
            by_user[r.user_id] = {
                "id": r.id, "timeline": bool(r.timeline), "replay": bool(r.replay),
                "started_by": r.started_by, "reason": r.reason,
                "ends_at": r.ends_at}
    except Exception:  # noqa: BLE001 -- never break a request over this
        by_user = {}
        try:  # a failed query must not leave the request's transaction aborted
            from ..extensions import db
            db.session.rollback()
        except Exception:  # noqa: BLE001
            pass
    with _cache_lock:
        _cache.update(at=time.monotonic(), by_user=by_user)
    return by_user.get(user_id)


def start(*, user, by: str, reason: str, minutes: int,
          timeline: bool, replay: bool):
    """Start a recording for ``user``. Raises ValueError with the reason a
    form would show."""
    from ..extensions import db
    from ..models_support import SessionRecording
    reason = (reason or "").strip()
    if user is None:
        raise ValueError("Choose the user to record.")
    if not reason:
        raise ValueError("Say why: the recorded user sees it.")
    if minutes not in DURATIONS:
        raise ValueError("Choose a duration of 15 minutes, 1 hour or 4 hours.")
    if not (timeline or replay):
        raise ValueError("Choose the timeline, the screen replay or both.")
    prune()
    if active_for(user.id) or SessionRecording.query.filter(
            SessionRecording.user_id == user.id,
            SessionRecording.stopped_at.is_(None),
            SessionRecording.ends_at > _now()).first():
        raise ValueError("A session analysis is already running for this user: "
                         "stop it first.")
    rec = SessionRecording(
        user_id=user.id, username=user.username, started_by=by or "",
        reason=reason[:256], timeline=bool(timeline), replay=bool(replay),
        started_at=_now(), ends_at=_now() + timedelta(minutes=minutes))
    db.session.add(rec)
    db.session.commit()
    invalidate()
    return rec


def stop(rec, *, by: str, why: str = "stopped") -> None:
    from ..extensions import db
    if rec.stopped_at is None:
        rec.stopped_at = min(_now(), rec.ends_at)
        rec.stopped_by = by
        rec.stop_reason = why
        db.session.commit()
    invalidate()


def prune() -> int:
    """Delete recordings that ended more than KEEP_DAYS ago."""
    from ..extensions import db
    from ..models_support import SessionRecording
    cutoff = _now() - timedelta(days=KEEP_DAYS)
    try:
        old = SessionRecording.query.filter(
            ((SessionRecording.stopped_at.isnot(None)) & (SessionRecording.stopped_at < cutoff))
            | (SessionRecording.ends_at < cutoff)).all()
        for r in old:
            _delete_events(r.id)
            db.session.delete(r)
        db.session.commit()
        return len(old)
    except Exception:  # noqa: BLE001
        db.session.rollback()
        return 0


def _delete_events(rec_id: int) -> None:
    # Explicit: SQLite (tests) does not enforce ON DELETE CASCADE.
    from ..models_support import SessionRecordingEvent
    SessionRecordingEvent.query.filter_by(recording_id=rec_id).delete()


def delete(rec) -> None:
    from ..extensions import db
    _delete_events(rec.id)
    db.session.delete(rec)
    db.session.commit()
    invalidate()


def _insert(rec_id: int, rows: list[dict], size: int) -> None:
    """Write events on a connection of their own: the request's session may
    be mid-transaction or poisoned by the failure being recorded."""
    from sqlalchemy import update
    from ..extensions import db
    from ..models_support import SessionRecording, SessionRecordingEvent
    with db.engine.begin() as conn:
        conn.execute(SessionRecordingEvent.__table__.insert(),
                     # every row carries every key: executemany binds one shape
                     [{"blob": None, **r, "recording_id": rec_id} for r in rows])
        conn.execute(update(SessionRecording.__table__)
                     .where(SessionRecording.__table__.c.id == rec_id)
                     .values(event_count=SessionRecording.__table__.c.event_count + len(rows),
                             bytes=SessionRecording.__table__.c.bytes + size))


def log_request(rec: dict, *, request, response, started: float | None, error_id=None) -> None:
    """The server half of the timeline: one row per request. Never raises."""
    try:
        if not rec or not rec.get("timeline"):
            return
        ep = request.endpoint or ""
        if ep in _SKIP_ENDPOINTS or request.path.startswith("/static/"):
            return
        ms = int((time.monotonic() - started) * 1000) if started else None
        data = {"method": request.method, "path": request.path, "endpoint": ep,
                "status": response.status_code, "ms": ms}
        q = privacy.scrub_fields(request.args.to_dict(flat=False))
        if q:
            data["query"] = q
        if request.method not in ("GET", "HEAD") and request.form:
            data["form"] = privacy.scrub_fields(request.form.to_dict(flat=False))
        if request.headers.get("X-Requested-With") or "json" in (
                request.headers.get("Accept") or ""):
            data["xhr"] = True
        if error_id:
            data["error_id"] = error_id
        summary = "%s %s → %s%s" % (request.method, request.path, response.status_code,
                                     " (%d ms)" % ms if ms is not None else "")
        body = json.dumps(data, default=str)
        _insert(rec["id"], [{"at": _now(), "kind": "request",
                             "summary": summary[:512], "data": data}], len(body))
    except Exception:  # noqa: BLE001 -- recording must never break the request
        pass


def _clean_browser_event(ev) -> dict | None:
    if not isinstance(ev, dict) or ev.get("k") not in BROWSER_KINDS:
        return None
    data = ev.get("d") if isinstance(ev.get("d"), dict) else {}
    name = str(data.get("name") or "")
    if "value" in data and privacy.SECRET_NAME.search(name):
        data["value"] = privacy.SECRET
    data = {str(k)[:40]: (privacy.secret_scan.redact(v)[:500] if isinstance(v, str) else v)
            for k, v in list(data.items())[:20]
            if isinstance(v, (str, int, float, bool)) or v is None}
    try:
        at = datetime.utcfromtimestamp(float(ev.get("t")) / 1000.0)
    except (TypeError, ValueError, OverflowError, OSError):
        at = _now()
    return {"at": at, "kind": ev["k"],
            "summary": privacy.secret_scan.redact(str(ev.get("s") or ""))[:512],
            "data": data}


def ingest(rec_id, user, payload: dict, raw_size: int) -> str:
    """Store one batch from the recorded user's browser.

    Returns ``ok``, or ``stopped`` (tells the page to stop recording):
    not this user's recording, not running any more, or the size limit hit."""
    from ..extensions import db
    from ..models_support import SessionRecording
    rec = db.session.get(SessionRecording, int(rec_id or 0))
    if rec is None or rec.user_id != getattr(user, "id", None) or not rec.active():
        return "stopped"
    if raw_size > MAX_BATCH_BYTES:
        return "ok"  # dropped; the next batch may fit
    rows = []
    if rec.timeline:
        for ev in (payload.get("events") or [])[:500]:
            row = _clean_browser_event(ev)
            if row:
                rows.append(row)
    size = 0
    replay = payload.get("replay")
    if rec.replay and isinstance(replay, list) and replay:
        blob = gzip.compress(json.dumps(replay, separators=(",", ":")).encode("utf-8"))
        size += len(blob)
        rows.append({"at": _now(), "kind": "replay",
                     "summary": "%d screen events" % len(replay),
                     "data": {"n": len(replay)}, "blob": blob})
    if not rows:
        return "ok"
    size += sum(len(json.dumps(r.get("data") or {}, default=str)) for r in rows)
    _insert(rec.id, rows, size)
    db.session.refresh(rec)
    if rec.bytes > MAX_BYTES:
        stop(rec, by="system", why="size limit")
        return "stopped"
    return "ok"


def timeline(rec, pz: "privacy.Pseudonymizer | None" = None) -> list[dict]:
    from ..models_support import SessionRecordingEvent
    pz = pz or privacy.Pseudonymizer(())
    out = []
    for ev in (SessionRecordingEvent.query
               .filter(SessionRecordingEvent.recording_id == rec.id,
                       SessionRecordingEvent.kind != "replay")
               .order_by(SessionRecordingEvent.at, SessionRecordingEvent.id).all()):
        out.append({"at": ev.at.strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z",
                    "kind": ev.kind, "summary": pz.text(ev.summary),
                    "data": pz.walk(ev.data or {})})
    return out


def replay_events(rec, pz: "privacy.Pseudonymizer | None" = None) -> list:
    """Every rrweb event of the recording, in order (chunks concatenated)."""
    from ..models_support import SessionRecordingEvent
    events: list = []
    for (blob,) in (SessionRecordingEvent.query
                    .with_entities(SessionRecordingEvent.blob)
                    .filter(SessionRecordingEvent.recording_id == rec.id,
                            SessionRecordingEvent.kind == "replay")
                    .order_by(SessionRecordingEvent.id).all()):
        try:
            events.extend(json.loads(gzip.decompress(blob)))
        except Exception:  # noqa: BLE001 -- one bad chunk must not hide the rest
            continue
    events.sort(key=lambda e: e.get("timestamp", 0) if isinstance(e, dict) else 0)
    if pz is not None and pz.hide:
        events = pz.walk(events)
    return events


def error_ids(rec) -> list[str]:
    """Error IDs raised during the recording (requests that failed with one,
    plus rows stamped with the recording)."""
    from ..models_support import ErrorEvent
    ids = {e["data"].get("error_id") for e in timeline(rec) if e["data"].get("error_id")}
    ids |= {e.error_id for e in ErrorEvent.query.filter_by(recording_id=rec.id).all()}
    return sorted(i for i in ids if i)


def meta(rec, pz: "privacy.Pseudonymizer | None" = None) -> dict:
    pz = pz or privacy.Pseudonymizer(())
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return {"id": rec.id, "user": pz.text(rec.username),
            "started_by": pz.text(rec.started_by), "reason": pz.text(rec.reason),
            "timeline": bool(rec.timeline), "replay": bool(rec.replay),
            "started_at": rec.started_at.strftime(fmt), "ends_at": rec.ends_at.strftime(fmt),
            "stopped_at": rec.stopped_at.strftime(fmt) if rec.stopped_at else None,
            "stopped_by": pz.text(rec.stopped_by or ""), "stop_reason": rec.stop_reason,
            "events": rec.event_count, "bytes": rec.bytes}


def export(rec, pz: "privacy.Pseudonymizer") -> dict:
    """One JSON document with everything support needs: the recording, its
    timeline, the full report of every error it hit, and the screen replay."""
    from . import error_events
    from ..version import app_version
    errors = []
    for eid in error_ids(rec):
        ev = error_events.get(eid)
        if ev is not None:
            errors.append(error_events.as_dict(ev, pz))
    return {"format": "satom.session-analysis/1", "satom_version": app_version(),
            "exported_at": _now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "private_data_hidden": sorted(pz.hide),
            "recording": meta(rec, pz), "timeline": timeline(rec, pz),
            "errors": errors,
            "replay": replay_events(rec, pz) if rec.replay else []}


def install_hooks(app) -> None:
    """Request hooks: find the user's running recording, log each request,
    and give templates ``session_rec`` (banner + recorder script)."""
    from flask import g, request
    from flask_login import current_user

    @app.before_request
    def _session_rec_lookup():
        g.session_rec = None
        try:
            if current_user.is_authenticated:
                g.session_rec = active_for(current_user.id)
                g._session_rec_t0 = time.monotonic()
        except Exception:  # noqa: BLE001
            g.session_rec = None

    @app.after_request
    def _session_rec_log(response):
        rec = getattr(g, "session_rec", None)
        if rec:
            log_request(rec, request=request, response=response,
                        started=getattr(g, "_session_rec_t0", None),
                        error_id=getattr(g, "error_id", None))
        return response

    @app.context_processor
    def _session_rec_ctx():
        return {"session_rec": getattr(g, "session_rec", None)}


__all__ = ["DURATIONS", "KEEP_DAYS", "MAX_BYTES", "active_for", "delete", "export",
           "install_hooks",
           "ingest", "invalidate", "log_request", "meta", "prune", "replay_events",
           "start", "stop", "timeline"]
