"""The API address of each plugin: what it gets and what it costs.

Every plugin answers at ``/api/v1/apps/<slug>/`` and nowhere else
(``api_v1.apps``), so three things can be told for each one:

* the **calls** that reached SATOM, also the refused ones, by the minute
  (:func:`count`, table ``plugin_api_minute``);
* the **runs** they started: who, from where, how long, how they ended
  (``studio_app_runs.via``). A device in front cannot see this: the call is
  answered at once and the work goes on behind it;
* what the **FortiWeb** stopped before SATOM (:func:`blocked`), read from its
  attack log when somebody asks for it.

Which plugins are open through the gateway, and their limits, are in
``services.api_gateway``. Settings > System > API Gateway > Plugins shows both.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

from ..extensions import db
from ..models_studio import PluginApiMinute, StudioApp, StudioAppRun
from . import api_gateway as gw

DAYS = (1, 7, 30)
COUNTS = ("requests", "outside", "refused", "limited", "failed", "bytes_in", "bytes_out")
#: Runs read for the times of one plugin.
MAX_RUNS = 5000


# ------------------------------------------------------------------ count --
def count(response) -> None:
    """One more call in the minute of its plugin. Never an error for the caller:
    a standby cannot write, and a number is not worth an answer."""
    from flask import request
    slug = gw.app_of(request.path)
    if not slug:
        return
    try:
        code = response.status_code
        add = {"requests": 1, "outside": int(gw.came_through_gateway()),
               "refused": int(400 <= code < 500 and code != 429), "limited": int(code == 429),
               "failed": int(code >= 500), "bytes_in": request.content_length or 0,
               "bytes_out": response.calculate_content_length() or 0}
        if db.engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            from sqlalchemy.dialects.sqlite import insert
        row = insert(PluginApiMinute).values(
            minute=datetime.utcnow().replace(second=0, microsecond=0), slug=slug, **add)
        t = PluginApiMinute.__table__.c
        row = row.on_conflict_do_update(index_elements=["minute", "slug"],
                                        set_={k: t[k] + v for k, v in add.items()})
        with db.engine.begin() as conn:         # its own transaction, not the one of the view
            # An invented name must not fill the table.
            if conn.execute(db.select(StudioApp.id).where(StudioApp.slug == slug)).first():
                conn.execute(row)
    except Exception:  # noqa: BLE001
        logging.getLogger(__name__).debug("a plugin call was not counted", exc_info=True)


# ------------------------------------------------------------------- read --
def plugins() -> list[StudioApp]:
    """What can have an address: the published flow apps."""
    return [a for a in StudioApp.query.filter_by(kind="flow", status="published").order_by(StudioApp.name)
            if a.published]


def writes(a: StudioApp) -> bool:
    from .studio_flow import step_writes
    return any(step_writes(n) for n in ((a.published or {}).get("graph") or {}).get("nodes") or [])


def _first(days: int) -> tuple[int, int]:
    """``(start, step)`` in Unix seconds: whole hours for one day, whole days from 7 on.
    Both pages use it, so the same period gives the same numbers."""
    step = 3600 if days == 1 else 86400
    now = int((datetime.utcnow() - datetime(1970, 1, 1)).total_seconds())
    return now // step * step - (days * 86400 // step - 1) * step, step


def _since(days: int) -> datetime:
    return datetime(1970, 1, 1) + timedelta(seconds=_first(days)[0])


def _times(runs: list) -> dict:
    """Of rows ``(status, started, finished)``."""
    took = sorted((e - s).total_seconds() for _st, s, e in runs if e)
    at = lambda p: took[min(len(took) - 1, int(len(took) * p))] if took else None  # noqa: E731
    return {"runs": len(runs), "bad": sum(r[0] == "failed" for r in runs),
            "running": sum(r[0] == "running" for r in runs),
            "p50": at(.5), "p95": at(.95), "max": took[-1] if took else None}


def overview(days: int) -> dict[str, dict]:
    """``{slug: numbers}`` of every plugin that was called."""
    sums = [db.func.sum(getattr(PluginApiMinute, k)) for k in COUNTS]
    out = {r[0]: {**dict(zip(COUNTS, map(int, r[1:-1]))), "peak": int(r[-1])}
           for r in db.session.query(PluginApiMinute.slug, *sums, db.func.max(PluginApiMinute.requests))
           .filter(PluginApiMinute.minute >= _since(days)).group_by(PluginApiMinute.slug)}
    runs: dict[str, list] = {}
    for slug, *r in (db.session.query(StudioApp.slug, StudioAppRun.status, StudioAppRun.started_at,
                                      StudioAppRun.finished_at)
                     .join(StudioApp, StudioApp.id == StudioAppRun.app_id)
                     .filter(StudioAppRun.via == "api", StudioAppRun.started_at >= _since(days))):
        runs.setdefault(slug, []).append(r)
    for slug in {*out, *runs}:
        out[slug] = {**dict.fromkeys((*COUNTS, "peak"), 0), **out.get(slug, {}), **_times(runs.get(slug, []))}
    return out


def detail(a: StudioApp, days: int) -> dict:
    """One plugin: totals, calls by hour (by day from 7 days on), its callers and its longest runs."""
    start, step = _first(days)
    points = {start + i * step: {"ok": 0, "bad": 0, "runs": 0} for i in range(days * 86400 // step)}
    # min: the clock of another node, or the hour itself, may be a moment ahead
    size = lambda t: min(int((t - datetime(1970, 1, 1)).total_seconds()) // step * step, max(points))  # noqa: E731
    since = datetime(1970, 1, 1) + timedelta(seconds=start)
    rows = PluginApiMinute.query.filter(PluginApiMinute.slug == a.slug, PluginApiMinute.minute >= since).all()
    total = {k: sum(getattr(r, k) for r in rows) for k in COUNTS}
    for r in rows:
        bad = r.refused + r.limited + r.failed
        points[size(r.minute)]["ok"] += r.requests - bad
        points[size(r.minute)]["bad"] += bad
    runs = (StudioAppRun.query.filter(StudioAppRun.app_id == a.id, StudioAppRun.via == "api",
                                      StudioAppRun.started_at >= since)
            .options(db.load_only(StudioAppRun.id, StudioAppRun.status, StudioAppRun.user, StudioAppRun.address,
                                  StudioAppRun.armed, StudioAppRun.started_at, StudioAppRun.finished_at))
            .order_by(StudioAppRun.id.desc()).limit(MAX_RUNS).all())
    who: dict[tuple, list] = {}
    for r in runs:
        points[size(r.started_at)]["runs"] += 1
        who.setdefault((r.user, r.address), []).append(r)
    row = lambda r: (r.status, r.started_at, r.finished_at)  # noqa: E731
    top = max(rows, key=lambda r: r.requests, default=None)
    return {**total, **_times([row(r) for r in runs]), "armed": sum(r.armed for r in runs),
            "cut": len(runs) == MAX_RUNS, "peak": top.requests if top else 0, "peak_at": top.minute if top else None,
            "points": [{"t": t, **p} for t, p in sorted(points.items())],
            "callers": sorted(({"user": u, "address": ip, "last": rs[0].started_at, **_times([row(r) for r in rs])}
                               for (u, ip), rs in who.items()), key=lambda c: -c["runs"]),
            "longest": sorted((r for r in runs if r.finished_at),
                              key=lambda r: r.started_at - r.finished_at)[:5]}


def blocked(appliance, slug: str, days: int) -> dict:
    """``{rows, cut}``: what one FortiWeb stopped for this plugin, newest first.
    Raises ``attack_log.AttackLogError`` when the log cannot be read: that is not "nothing"."""
    from . import attack_log
    pages = 10
    since = int((datetime.utcnow() - timedelta(days=days) - datetime(1970, 1, 1)).total_seconds())
    rows = attack_log.rows_since(appliance, since, max_pages=pages)
    return {"cut": len(rows) >= pages * 100, "rows": [
        {"time": attack_log.local_time(r), "source": r.get("original_srcip") or r.get("src") or "",
         "what": r.get("main_type") or "", "action": r.get("action") or "", "message": str(r.get("msg") or "")[:300]}
        for r in rows if gw.app_of(str(r.get("http_url") or "").split("?")[0]) == slug]}
