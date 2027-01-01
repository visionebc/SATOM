"""Headless scheduler sidecar — the ONLY process that fires scheduled actions.

Runs as its own systemd unit (``satom-scheduler.service``), NOT inside
the gunicorn web workers (4 workers would otherwise fire every job up to 4×).
Single instance + a per-action DB-claim lease (``scheduled_action.running_at``)
guarantee each due action runs exactly once.

Ticks every ~45s: claims due actions and runs them through the shared
``scheduled_actions.execute_and_record`` path. Non-catch-up actions that are
badly overdue are rolled forward WITHOUT running (so a box that was off for a
week doesn't fire a week of backups at once).

Launch:  ``python -m app.scheduler_runtime`` (from /opt/satom).
"""
from __future__ import annotations

import signal
import threading
import time
from datetime import datetime

from sqlalchemy import text

from app import create_app
from app.models import db
from app.services import fleet_queue, ha_perf, library_jobs, scheduled_actions, scheduler

def _configured_tz() -> str:
    """Wall-clock schedules ("daily at 02:00") are LOCAL times. The sidecar runs
    in UTC, so it has to be told which clock the operator meant — otherwise a
    nightly job drifts an hour twice a year with nothing in any log to show it."""
    from app.services import settings_store
    try:
        return settings_store.tz_name()
    except Exception:  # noqa: BLE001 - never stop the loop over a settings read
        return "UTC"


TICK_SECONDS = 45
_stop = False
#: ``(action id, thread)`` of the fleet read that runs beside the tick, or None.
_fleet_read = None


#: A scheduler that restarts is back before this; the other server does not take its place.
RESTART_S = 15


def _help_read(app) -> None:
    try:
        print("fleet read: read %d devices for the other server"
              % fleet_queue.drain(app, scheduled_actions.clear_progress(app)), flush=True)
    except Exception as exc:  # noqa: BLE001 - its devices go back to the list
        print("fleet read: %s" % str(exc).splitlines()[0], flush=True)


def _wait_for_lead(app):
    """Return the connection of the lock that lets this scheduler run. While the other
    server of a High performance installation has it, read devices for it."""
    polite, helper = True, None
    while not _stop:
        try:
            with app.app_context():
                if db.engine.dialect.name != "postgresql":
                    return None
                conn = ha_perf.take_lead(polite)
                if conn:
                    print("this server leads", flush=True)
                    fleet_queue.clear(app)      # the round of the other one ended with it
                    return conn
                polite = conn is None
                if conn is False:               # free, but the leader may only be restarting
                    db.session.rollback()
                    time.sleep(RESTART_S)
                    continue
                scheduled_actions.reap_dead_owner_leases()
                db.session.commit()
            # Beside this loop: a long read must not delay the takeover.
            if not (helper and helper.is_alive()) and fleet_queue.waiting(app):
                helper = threading.Thread(target=_help_read, args=(app,), name="fleet-help", daemon=True)
                helper.start()
        except Exception as exc:  # noqa: BLE001 - the database may be away: ask again
            print("waiting for the lead: %s" % str(exc).splitlines()[0], flush=True)
        time.sleep(3)
    return None


def _guard_lead(conn) -> None:
    """Its own thread. Without the lock the other server may lead already: stop, and let
    systemd start this one again as a reader."""
    global _stop
    while not _stop:
        time.sleep(3)
        if not ha_perf.still_leads(conn):
            print("the lead is lost, or the other server was made the active one: this scheduler stops", flush=True)
            _stop = True


def _handle_stop(signum, frame):  # noqa: ANN001
    global _stop
    _stop = True


def _reading() -> list[int]:
    """The id of the fleet read that is running now, as a list."""
    return [_fleet_read[0]] if _fleet_read and _fleet_read[1].is_alive() else []


def _start_fleet_read(app, action_id: int, label: str) -> None:
    """Run a ``fleet_read`` action beside the tick: a round over the whole fleet
    must not hold the monitors, the alerts and every other action. One at a time;
    another one that is due waits for the next tick."""
    global _fleet_read
    if _reading():
        return

    def work():
        started = time.time()
        with app.app_context():
            try:
                action = db.session.get(scheduled_actions.ScheduledAction, action_id)
                scheduled_actions.execute_and_record(action, trigger="schedule")
            except Exception as exc:  # noqa: BLE001 - the next round tries again
                db.session.rollback()
                print("fleet read %s: %s" % (label, exc), flush=True)
        print("fleet read: %s took %d s beside the tick" % (label, time.time() - started), flush=True)

    thread = threading.Thread(target=work, name="fleet-read", daemon=True)
    _fleet_read = (action_id, thread)
    thread.start()


def tick(app) -> None:
    with app.app_context():
        now = datetime.utcnow()
        # Hand back any lease a dead fire is still holding, BEFORE asking what
        # is due - due_actions() filters leased actions out, so reaping after
        # it would delay every recovery by a full tick for no reason.
        try:
            reaped = scheduled_actions.reap_stale_leases(now, alive=_reading())
            for r in reaped:
                if r["kind"] == "lease":
                    print("reaped stale lease: #%s %s held %s min since %s; "
                          "next run %s"
                          % (r["id"], r["name"], r["held_minutes"],
                             r["held_since"], r["next_run"]), flush=True)
                else:
                    print("closed orphan run %s of #%s %s, open %s min "
                          "since %s" % (r["run_id"], r["id"], r["name"],
                                        r["held_minutes"], r["held_since"]),
                          flush=True)
        except Exception:  # noqa: BLE001 - a failed reap must not stop the tick
            db.session.rollback()
        # A lease whose process is gone (a restart killed the fire) does not
        # wait for the TTL: the claim marker names the owner.
        try:
            for r in scheduled_actions.reap_dead_owner_leases(now):
                print("released lease of ended pid %s: #%s %s held %s min since %s; "
                      "next run %s" % (r["pid"], r["id"], r["name"], r["held_minutes"],
                                       r["held_since"], r["next_run"]), flush=True)
        except Exception:  # noqa: BLE001 - a failed reap must not stop the tick
            db.session.rollback()
        # The receiver's drain runs BEFORE the actions as well as after them:
        # the actions execute one after another, and one that overruns (an
        # Observatory run of four dead sites took 464 s on 2026-10-21) must not
        # hold the syslog journal and its counters back for that long.
        _drain_syslog()
        tick_started = time.time()
        for action in scheduled_actions.due_actions(now):
            spec = action.schedule_dict
            if (not action.catch_up
                    and scheduler.is_missed_fire(action.schedule_kind, spec, action.next_run, now)):
                # Overdue + no catch-up → roll forward, do not run.
                action.next_run = scheduler.compute_next_run(
                    action.schedule_kind, spec, now, tz=_configured_tz())
                action.last_status = "missed"
                db.session.commit()
                continue
            label = "#%s %s" % (action.id, action.action)
            kind = scheduled_actions.get_spec(action.action)
            if kind is not None and kind.fleet_read:
                _start_fleet_read(app, action.id, label)
                continue
            started = time.time()
            try:
                scheduled_actions.execute_and_record(action, trigger="schedule")
            except Exception:  # noqa: BLE001 — one bad action must not kill the loop
                db.session.rollback()
            note_slow_action(label, time.time() - started)
        note_slow_tick(time.time() - tick_started)
        # Script Library saved runs (cron): they live on disk next to the
        # scripts, so they are fired here rather than through scheduled_action.
        try:
            from app.services import script_schedules
            for sid in script_schedules.fire_due(now):
                print("script schedule %s queued" % sid, flush=True)
        except Exception as exc:  # noqa: BLE001 - never stop the loop over this
            print("script schedules: %s" % exc, flush=True)
        # The syslog receiver lives in THIS process (one listener thread, never
        # in the gunicorn workers). The tick only starts/stops it to match the
        # setting and drains its counters into the store; it never waits on
        # the network. service_tick is total.
        try:
            _drain_syslog()
        finally:
            db.session.remove()


#: An action that runs longer than this is printed with its duration, so the
#: journal names what held the tick (every action runs serially inside it).
SLOW_ACTION_S = 60


def _drain_syslog() -> None:
    try:
        from app.services import syslog_receiver
        syslog_receiver.service_tick()
    except Exception as exc:  # noqa: BLE001 - never stop the loop over this
        print("syslog receiver: %s" % exc, flush=True)


def note_slow_action(label: str, took_s: float) -> bool:
    """Print and return True when one action overran :data:`SLOW_ACTION_S`."""
    if took_s < SLOW_ACTION_S:
        return False
    print("slow action: %s took %d s (the tick runs actions one after another; "
          "every later action and flush waited)" % (label, took_s), flush=True)
    return True


def note_slow_tick(took_s: float) -> bool:
    """Print and return True when the whole action pass overran the slow limit."""
    if took_s < SLOW_ACTION_S:
        return False
    print("slow tick: the due actions took %d s in total" % took_s, flush=True)
    return True


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)
    # Named here so a refusal says "scheduler"; create_app() checks it too.
    from app.config import enforce_startup_keys
    enforce_startup_keys("scheduler")
    app = create_app()
    # WAL keeps the sidecar's writes from blocking the web workers' reads —
    # but PRAGMA journal_mode is SQLite-only. On Postgres it is a syntax error,
    # so guard on the dialect; the rollback must stay INSIDE the app context
    # (it used to dedent out, raising "Working outside of application context"
    # the moment the prod DB became Postgres). (2026-06-30)
    with app.app_context():
        try:
            if db.engine.dialect.name == "sqlite":
                db.session.execute(text("PRAGMA journal_mode=WAL"))
                db.session.commit()
        except Exception:  # noqa: BLE001
            db.session.rollback()
        try:
            from app.services import system_automations
            for key in system_automations.ensure_added():
                print("scheduled action created: %s" % key, flush=True)
        except Exception as exc:  # noqa: BLE001 - a missing row must not stop the scheduler
            db.session.rollback()
            print("scheduled actions added by this release: %s" % exc, flush=True)
    lead = _wait_for_lead(app)
    if _stop:
        return
    if lead is not None:
        threading.Thread(target=_guard_lead, args=(lead,), name="lead", daemon=True).start()
        with app.app_context():
            scheduled_actions.reap_left_by_other_server()
            # The key the two servers of a pair sign their requests with.
            from app.services import node_security
            node_security.ensure_identity_key("scheduler")
    driver = threading.Thread(target=_drive_loop, args=(app,), name="library-jobs",
                              daemon=True)
    driver.start()
    threading.Thread(target=_shift_loop, args=(app,), name="traffic-shift", daemon=True).start()
    while not _stop:
        try:
            tick(app)
        except Exception:  # noqa: BLE001
            pass
        for _ in range(TICK_SECONDS):  # SIGTERM-responsive sleep
            if _stop:
                break
            time.sleep(1)
    driver.join(timeout=30)   # let a request to the peer finish
    if _reading():
        _fleet_read[1].join(timeout=45)   # systemd kills after 90 s; a cut round is freed at the next start
    # Close the syslog socket with the process, not after it: a listener left
    # to the interpreter's exit keeps the port busy for the restart.
    try:
        from app.services import syslog_receiver
        syslog_receiver.shutdown()
    except Exception:  # noqa: BLE001
        pass


def _drive_loop(app) -> None:
    """Its own thread: a scheduled action that takes minutes holds the tick, and
    a finished upgrade stayed "running" on the page until it ended."""
    while not _stop:
        drive_library_jobs(app)
        end_monitor_only(app)
        time.sleep(library_jobs.TICK_S)


def end_monitor_only(app) -> None:
    """Put back the services whose "Monitor only" time is over. Here and not
    only as an action: actions run one after another, and a slow one would
    leave a service without protection past its time."""
    try:
        with app.app_context():
            from app.services import alerts, monitor_window
            try:
                if not alerts._is_read_only_replica():
                    monitor_window.return_due()
            finally:
                db.session.remove()
    except Exception as exc:  # noqa: BLE001 - never stop the loop over this
        print("monitor only: %s" % exc, flush=True)


def _shift_loop(app) -> None:
    """Its own thread: one look at a traffic shift takes seconds, and the return
    of "Monitor only" must not wait for it."""
    while not _stop:
        try:
            with app.app_context():
                from app.services import alerts, traffic_shift
                try:
                    if not alerts._is_read_only_replica():
                        traffic_shift.tick()
                finally:
                    db.session.remove()
        except Exception as exc:  # noqa: BLE001 - never stop the loop over this
            print("traffic shift: %s" % exc, flush=True)
        time.sleep(library_jobs.TICK_S)


def drive_library_jobs(app) -> None:
    """Advance Libraries card jobs (this node, then the peer).

    Here and not in the web: the change restarts the web, and nobody may need
    to keep a browser open for the peer half to happen. Cheap when idle -- one
    listdir of the active-marker directory."""
    try:
        if not library_jobs.has_active():
            return
        with app.app_context():
            library_jobs.advance_all()
            db.session.remove()
    except Exception:  # noqa: BLE001 - never stop the loop over a job
        pass


if __name__ == "__main__":
    main()
