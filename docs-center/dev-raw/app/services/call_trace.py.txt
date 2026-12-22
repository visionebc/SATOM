"""Record every device call one request makes — for an API answer that shows its own path.

A :class:`Recorder` speaks the :mod:`job_progress` sink protocol (``before_call`` /
``after_call`` / ``note_probe`` / ``add_step`` / ``release``), so the device clients that
already report to a job's sink (``clients/base.py``, ``services/attack_log``) report to it
too, with no per-call code. Unlike a job's sink it keeps the query string (which page,
which filter), never takes a device lock and never checkpoints: it only listens.

    with call_trace.recording() as calls:
        ...                         # any device reads
    return jsonify(..., trace=calls)

Inside a device job (a sink already bound) it records nothing and leaves the job's
sink alone: the job's own step list is that trace.
"""
from __future__ import annotations

import time
from contextlib import contextmanager
from datetime import datetime, timezone

from . import job_progress


class Recorder:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self._target = ""

    def before_call(self, target: str) -> None:
        self._target = (target or "").rstrip("/")

    def after_call(self, method: str, path: str, status, started: float, error: BaseException | None = None) -> None:
        entry = {"at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                 "method": str(method).upper(), "url": self._target + "/" + str(path or "").lstrip("/"),
                 "status": status if isinstance(status, int) else None,
                 "ms": int((time.monotonic() - started) * 1000)}
        if error is not None:
            entry["error"] = f"{type(error).__name__}: {error}"[:300]
        self.calls.append(entry)

    def note_probe(self, target: str, label: str, outcome: str, secs, *, ok: bool, counts: bool = True) -> None:
        self.calls.append({"at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "method": "PROBE",
                           "url": target, "note": f"{label} · {outcome}"[:300], "ok": bool(ok),
                           "ms": None if secs is None else int(secs * 1000)})

    def add_step(self, label: str, percent: int | None = None, *, ok: bool = True) -> None:
        self.calls.append({"at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "method": "NOTE",
                           "note": str(label)[:300], "ok": bool(ok)})

    def release(self) -> None:
        pass


@contextmanager
def recording():
    """Yield the list the device calls of this block are appended to (empty inside a job)."""
    if job_progress.current() is not None:
        yield []
        return
    rec = Recorder()
    job_progress.bind(rec)
    try:
        yield rec.calls
    finally:
        job_progress.unbind()
