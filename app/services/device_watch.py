"""Two quiet faults of a device: its clock is wrong, or it stopped sending logs.

Clock: every product stamps its HTTP answers with ``Date`` (GMT, so no time zone
is involved; measured on the five lab products, 2026-12-29). The header has whole
seconds and the answer needs time to arrive, hence the margin.

Logs: a device is compared with its own habit. One that never sent anything is
listed as "never" and raises no alarm."""
from __future__ import annotations

import logging
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from ..extensions import db
from ..models_prevent import DeviceWatch
from . import settings_store as store

_log = logging.getLogger(__name__)

K_CLOCK = "watch.clock_max_seconds"
#: How long SATOM looks at a device's logs before it knows its habit.
LEARN = timedelta(days=3)
#: Never an alarm before this silence, and only at this many times the longest usual one.
SILENCE_MIN = 6 * 3600
SILENCE_TIMES = 3
HISTORY = timedelta(days=30)


def max_seconds() -> int:
    try:
        return max(5, min(86400, int(store.get_str(K_CLOCK) or 60)))
    except ValueError:
        return 60


# --------------------------------------------------------------------------- #
#  clock                                                                       #
# --------------------------------------------------------------------------- #
def measure(client, times: int = 3) -> tuple[float, float]:
    """``(offset, margin)`` in seconds, device minus SATOM, from the quickest of a
    few answers. Any answer will do, a refusal has a date too."""
    best = None
    for _n in range(times):
        start = time.time()
        resp = client._request("GET", "/")
        end = time.time()
        stamp = resp.headers.get("date")
        if not stamp:
            raise RuntimeError("the device's answer carries no time")
        there = parsedate_to_datetime(stamp).timestamp() + 0.5
        reading = (end - start, there - (start + end) / 2)
        best = min(best, reading) if best else reading
    return best[1], best[0] / 2 + 0.5


def check_clocks(rows) -> None:
    from . import backup_coverage
    boxes = backup_coverage.owners(rows)
    clients, results = {}, {}
    for r in boxes:
        try:
            clients[r.id] = r.build_client(timeout=8)
        except Exception as exc:  # noqa: BLE001
            results[r.id] = exc

    def one(rid):
        try:
            return measure(clients[rid])
        except Exception as exc:  # noqa: BLE001 -- shown on the page
            return exc
    with ThreadPoolExecutor(max_workers=8) as pool:
        results.update(zip(clients, pool.map(one, clients)))
    now = datetime.utcnow()
    for r in boxes:
        w = _row(r.id)
        w.checked_at = now
        got = results[r.id]
        if isinstance(got, Exception):
            w.clock_error = ("%s" % (str(got) or type(got).__name__))[:300]
        else:
            w.clock_offset, w.clock_margin = got
            w.clock_at, w.clock_source, w.clock_error = now, "HTTP Date", ""
    db.session.commit()


def _row(appliance_id: int) -> DeviceWatch:
    w = db.session.get(DeviceWatch, appliance_id)
    if w is None:
        w = DeviceWatch(appliance_id=appliance_id, clock_source="", clock_error="", log_source="",
                        log_state="never")
        db.session.add(w)
    return w


def clock_off(w) -> bool:
    """Off for certain: more than the limit even at the edge of the margin. A
    reading older than a day says nothing about now."""
    return bool(w and w.clock_offset is not None and w.clock_at
                and datetime.utcnow() - w.clock_at < timedelta(days=1)
                and abs(w.clock_offset) - (w.clock_margin or 0) > max_seconds())


# --------------------------------------------------------------------------- #
#  logs                                                                        #
# --------------------------------------------------------------------------- #
def _arrivals(rows, now) -> dict:
    """``{appliance id: (times newest last, source)}`` of the stored attack log,
    whatever brought it (the device, syslog, FortiAnalyzer). One time per hour."""
    from ..models_sentinel import SentinelEvent as E
    ids = [r.id for r in rows]
    out: dict = {}
    for aid, source, at in (db.session.query(E.appliance_id, E.source, E.received_at)
                            .filter(E.appliance_id.in_(ids), E.received_at >= now - HISTORY)
                            .order_by(E.received_at)):
        times, _source = out.setdefault(aid, ([], ""))
        if not times or at - times[-1] >= timedelta(minutes=10):
            times.append(at)
        else:
            times[-1] = max(times[-1], at)
        out[aid] = (times, source)
    return out


def _syslog() -> dict:
    """``{device name: last message}`` of the syslog receiver."""
    from . import syslog_receiver
    out = {}
    for name, d in (syslog_receiver.read_state().get("per_device") or {}).items():
        try:
            at = datetime.fromisoformat(d.get("last_at") or "")
            out[name] = at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo else at
        except ValueError:
            continue
    return out


SOURCE_NAMES = {"attack_log": "attack log", "syslog": "syslog", "faz": "FortiAnalyzer"}


def check_logs(rows, now: datetime | None = None) -> None:
    now = now or datetime.utcnow()
    stored, sent = _arrivals(rows, now), _syslog()
    for r in rows:
        w = _row(r.id)
        times, source = stored.get(r.id, ([], ""))
        habit = max((int((b - a).total_seconds()) for a, b in zip(times, times[1:])), default=0)
        last, source = (times[-1] if times else None), SOURCE_NAMES.get(source, source)
        if sent.get(r.name) and (last is None or sent[r.name] > last):
            last, source = sent[r.name], "syslog"
        if last is not None and (w.log_at is None or last > w.log_at):
            if w.log_at is not None:
                habit = max(habit, int((last - w.log_at).total_seconds()))
            w.log_since = w.log_since or (times[0] if times else last)
            w.log_at, w.log_source = last, source
            w.log_habit = max(habit, w.log_habit or 0)
        w.log_state = log_state(w, now)
        w.checked_at = now
    db.session.commit()


def log_state(w, now: datetime) -> str:
    if w.log_at is None:
        return "never"
    if w.log_at - w.log_since < LEARN:
        return "learning"
    quiet = (now - w.log_at).total_seconds()
    return "silent" if quiet > max(SILENCE_MIN, SILENCE_TIMES * (w.log_habit or 0)) else "ok"


# --------------------------------------------------------------------------- #
#  what to tell                                                                #
# --------------------------------------------------------------------------- #
def span(seconds: float) -> str:
    s = abs(int(seconds))
    return "%d s" % s if s < 120 else "%d min" % (s // 60) if s < 7200 else \
        "%d h" % (s // 3600) if s < 172800 else "%d days" % (s // 86400)


def own_clock_suspect(watches) -> float | None:
    """Three or more devices that are all off by about the same: then it is SATOM's
    clock. Returns that difference."""
    read = [w.clock_offset for w in watches if w.clock_offset is not None]
    if len(read) < 3:
        return None
    middle = statistics.median(read)
    agree = [o for o in read if abs(o - middle) <= 10]
    return middle if abs(middle) > max_seconds() and len(agree) >= max(3, 0.7 * len(read)) else None


def conditions() -> dict:
    """For ``told_once``."""
    from ..models import Appliance
    rows = {a.id: a for a in Appliance.query.filter_by(maintenance=False)}
    watches = [w for w in DeviceWatch.query if w.appliance_id in rows]
    out = {}
    suspect = own_clock_suspect(watches)
    if suspect is not None:
        out["own-clock"] = ("The clock of SATOM looks wrong", "Most devices differ from it by the same %s. Check the "
                            "time service of the SATOM host." % span(suspect), "/device-watch/", "global")
    talkers = [w for w in watches if w.log_state in ("ok", "silent")]
    collector = len(talkers) >= 3 and all(w.log_state == "silent" for w in talkers)
    if collector:
        out["no-logs"] = ("No device sends logs any more", "All %d devices that used to send logs are silent. The "
                          "collection in SATOM is the likely reason: look at Monitoring, Collection." % len(talkers),
                          "/device-watch/", "global")
    for w in watches:
        r = rows[w.appliance_id]
        if suspect is None and clock_off(w):
            out["clock:%s" % r.id] = (
                "The clock of %s is wrong" % r.name,
                "It is %s %s. Logs carry the wrong time, and certificates and one-time codes can fail. Check its "
                "NTP servers." % (span(w.clock_offset), "ahead" if w.clock_offset > 0 else "behind"),
                "/device-watch/", r.kind)
        if w.log_state == "silent" and not collector:
            out["logs:%s" % r.id] = (
                "%s stopped sending logs" % r.name,
                "The last one arrived %s UTC (%s). Its longest usual silence is %s." % (
                    w.log_at.strftime("%Y-%m-%d %H:%M"), w.log_source, span(w.log_habit or 0)),
                "/device-watch/", r.kind)
    return out


def run(rows=None) -> None:
    from ..models import Appliance
    rows = rows if rows is not None else Appliance.query.filter_by(maintenance=False).all()
    check_clocks(rows)
    check_logs(rows)
