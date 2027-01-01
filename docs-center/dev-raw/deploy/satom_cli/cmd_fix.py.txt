"""Additional 'execute' verbs. STDLIB ONLY (see context.py). ALL require root.

Same two rules as cmd_execute.py: delegate to the app anything the app already
knows how to do (a second writer of a schema is a schema that drifts), and do
in this root process only what the service account deliberately cannot do —
never by widening its sudoers.

One rule of its own: anything that DELETES or REPLACES state prints the plan
and exits 2 unless it is given ``--yes``. The confirmation is not ceremony; it
is the difference between a recovery tool and a footgun on a node that is
already having a bad day.
"""
import getpass
import io
import json
import os
import re
import secrets
import shutil
import stat
import string
import tarfile
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path

from . import cmd_checks, cmd_ops
from .cmd_checks import (NGINX_VHOST_DIRS, add_api_limits, api_limits_conf_path, configured_peers,
                         api_limits_zones_text, satom_vhosts)
from .context import UNITS, app_cmd, app_env, run
from .cmd_execute import _app_call
from .render import Result

# Units an operator may enable/disable. Timers and paths only: these are the
# switches that silently strand automation when they are off, which is exactly
# the class of fault this CLI is for.
TOGGLEABLE = ("updater", "alerts", "cert-renew", "datasync", "responder")

SEED_PLAN = [
    ("device_sync", "Hourly fleet sync (source of truth)", "interval",
     {"every": 60, "unit": "minutes"}, {}, "fortiweb"),
    ("device_inspect", "Nightly SoT snapshot + off-box push (all devices)", "daily",
     {"time": "02:45"}, {}, "fortiweb"),
    ("system_backup", "Nightly system backup (Postgres + JSON -> server)", "daily",
     {"time": "01:30"}, {"push_server": True}, "fortiweb"),
    ("deep_monitor", "Deep monitors + Service Monitor — probe sweep", "interval",
     {"every": 3, "unit": "minutes"}, {}, "global"),
    ("metrics_scrape", "Fleet metrics — scrape to the local store", "interval",
     {"every": 3, "unit": "minutes"}, {}, "global"),
    # Without it Observability shows the last thing it read, for ever: its
    # collector used to start only when somebody opened the page.
    ("observability_collect", "Observability — read the devices", "interval",
     {"every": 5, "unit": "minutes"}, {}, "global"),
    ("device_accounts", "Device accounts — passwords and administrators", "interval",
     {"every": 5, "unit": "minutes"}, {}, "global"),
    ("monitor_return", "Monitor only — put services back to blocking", "interval",
     {"every": 2, "unit": "minutes"}, {}, "global"),
    ("prevention_check", "Prevention — backups, expiries, exceptions, clocks and logs", "interval",
     {"every": 1, "unit": "hours"}, {}, "global"),
    ("service_reports", "Service reports — e-mail them to the owners", "monthly",
     {"day": 1, "time": "06:30"}, {}, "global"),
    ("shift_handover", "Shift handover — e-mail at the shift times", "interval",
     {"every": 5, "unit": "minutes"}, {}, "global"),
    ("ha_drill", "Failover drill — could the standby take over", "monthly",
     {"day": 1, "time": "05:45"}, {}, "global"),
    # The Metrics page's daily inventory trend exists only if this runs once a
    # day. 23:50 records the day's closing counts. Local cache only, no device.
    ("inventory_snapshot", "Daily inventory snapshot (Metrics trend)", "daily",
     {"time": "23:50"}, {}, "global"),
    # Period summaries. Each fires AFTER its period has closed, so it describes
    # a COMPLETE window: a daily report fired at 23:00 would summarise a day
    # still an hour from finishing, and "throughput fell 80 %" would mean
    # nothing. `keep` bounds the stored history — without it a daily schedule
    # accumulates one row a day forever.
    ("monitor_report", "Daily monitoring report", "daily",
     {"time": "02:00"}, {"period": "daily", "email": True, "push_server": True, "keep": 90}, "global"),
    ("monitor_report", "Weekly monitoring report", "weekly",
     {"weekday": 0, "time": "02:10"},
     {"period": "weekly", "email": True, "push_server": True, "keep": 53}, "global"),
    ("monitor_report", "Monthly monitoring report", "monthly",
     {"day": 1, "time": "02:20"},
     {"period": "monthly", "email": True, "push_server": True, "keep": 36}, "global"),
    # Sentinel. The sweep is the hot path and shares the three-minute cadence of
    # the probe sweep on purpose: an incident whose evidence window is measured
    # in seconds cannot be assembled by a job that runs hourly. It is read-only
    # against the box and NEVER writes appliance configuration — enforcement is
    # a separate systemd unit (satom-responder.timer) with its own credentials.
    ("sentinel_sweep", "Sentinel — correlate and score", "interval",
     {"every": 3, "unit": "minutes"}, {}, "global"),
    # Baselines run at 03:10, AFTER the nightly SoT push (02:45) and the period
    # reports (02:00-02:20): they read the metrics store, and a rebuild racing
    # the backup window costs I/O for no reason. Touches no appliance.
    ("sentinel_baseline", "Sentinel — recompute behavioural baselines", "daily",
     {"time": "03:10"}, {}, "global"),
    # The CVE mirror is seeded ARMED but refuses to run while
    # sentinel.vuln_sync_enabled is off (it is the only outbound connection in
    # the module). Seeding it anyway is deliberate: without the row, an operator
    # who turns the switch on would get silence instead of a mirror.
    ("sentinel_vuln_sync", "Sentinel — refresh the local CVE mirror", "daily",
     {"time": "03:30"}, {}, "global"),
    # Knowledge packs (release notes, Scout, upgrade paths, signature metadata)
    # no longer come from a vendor crawler: without this row a node keeps the
    # knowledge it was installed with for ever. Its mode (off | notify |
    # download | download_import) is a setting, so seeding it never forces a
    # download on a node whose operator said no.
    ("knowledge_fetch", "Knowledge packs — check the feed, download, import", "daily",
     {"time": "04:20"}, {}, "global"),
    # One CLI read per FortiWeb; the alert engine turns a signature DB older
    # than 7 days (or unreadable) into a device finding.
    ("signature_check", "Signature DB freshness — read each FortiWeb's version", "daily",
     {"time": "06:15"}, {}, "fortiweb"),
    # Without this row the HTTP Observatory grades only when someone clicks:
    # a backend release that drops a header goes unseen until the next manual
    # look (2026-10-16: five scans ever, all manual). Every FortiWeb server
    # policy and FortiADC virtual server; GET/OPTIONS to their VIPs only,
    # never a write. A drop in grade is named first in the run summary.
    ("observatory_scan", "HTTP Observatory — grade published sites", "daily",
     {"time": "05:30"}, {}, "global"),
    # The preload list the Observatory's +5 depends on, refreshed BEFORE the
    # Monday grading. One HTTPS download; a failure keeps the stored list.
    ("hsts_preload_refresh", "HTTP Observatory — refresh the HSTS preload list", "weekly",
     {"weekday": 0, "time": "05:00"}, {}, "global"),
]

#: Seeded switched off, like OFF in app/services/system_automations.py.
SEED_OFF = ("ha_drill",)

# The plan as it stood in 2.11.0, the last 2.x release. `seed actions --upgrade`
# (run by deploy/upgrade-converge.sh after an update applied by an OLDER runner)
# creates only the rows OUTSIDE this set: those were introduced by 3.x, so a node
# coming from 2.x cannot have had them, and creating them cannot bring back an
# action the operator deleted on purpose. The full `seed actions` still fills
# every gap.
PRE_3X_ACTIONS = frozenset((
    "deep_monitor", "device_inspect", "device_sync", "inventory_snapshot",
    "metrics_scrape", "monitor_report", "sentinel_baseline", "sentinel_sweep",
    "sentinel_vuln_sync", "system_backup",
))


def _yes(args):
    return "--yes" in args


def _opt_int(args, flag, default):
    try:
        return int(args[args.index(flag) + 1])
    except (ValueError, IndexError):
        return default


def _app_stdin(ctx, code, payload, timeout=120):
    """Run a snippet in the app venv, handing it its argument on STDIN.

    Secrets and operator-supplied names never go in argv: argv lands in the
    shell history and is world-readable in /proc for the lifetime of the call.
    """
    venv = ctx.app_dir / "venv" / "bin" / "python3"
    if not venv.exists():
        return 127, "", "venv missing at %s" % venv
    return run(app_cmd(ctx, [str(venv), "-c", code]), timeout=timeout,
               cwd=str(ctx.app_dir), env=app_env(ctx, dotenv=True), input_=payload)


# -- unit switches ---------------------------------------------------------
def _toggle(ctx, args, action):
    if not args or args[0] not in TOGGLEABLE:
        r = Result("bad", "usage: execute %s <unit>" % action, exit_code=2)
        r.lines("toggleable units", sorted(TOGGLEABLE))
        r.note("Only timers and .path units. Services are start/stop/restart.")
        return r
    alias = args[0]
    if action == "disable" and alias == "updater":
        r = Result("bad", "refusing to disable the privileged runner", exit_code=1)
        r.lines("why", [
            "satom-updater.path is what turns an enqueued update into work.",
            "Disabled, every request sits at 'queued' forever and NOTHING",
            "reports an error — the exact failure this CLI exists to surface.",
            "If you really must, do it with systemctl and write down why.",
        ])
        return r
    unit = ctx.unit(alias)
    extra = ["--now"] if action == "enable" else []
    rc, out, err = run(["systemctl", action] + extra + [unit], timeout=60)
    st = ctx.unit_state(alias)
    r = Result("ok" if rc == 0 else "bad", "%s %s" % (action, unit))
    r.rows("", [("unit file state", st["enabled"]),
                ("active", "%s/%s" % (st["active"], st["sub"]))])
    if rc != 0:
        r.lines("error", (err or out).splitlines()[:8])
        return r
    if alias == "updater" and action == "enable":
        r.note("Enable it on BOTH nodes. A standby with this disabled accepts "
               "updates and never applies them.")
    return r


def enable(ctx, args):
    return _toggle(ctx, args, "enable")


def disable(ctx, args):
    return _toggle(ctx, args, "disable")


def stale_catalogues(app_dir):
    """Languages whose compiled catalogue (.mo) is missing or older than its .po.

    The .mo files are derived and live in neither git nor an update package, so
    a deploy by `git pull` replaces the .po and leaves the .mo of the previous
    revision: every string added since renders in English. The update runner
    compiles them (`compile_catalogues`); the manual deploy did not, and a1 kept
    catalogues two days older than its code (2026-10-13).
    """
    root = Path(app_dir) / "app" / "translations"
    out = []
    for po in sorted(root.glob("*/LC_MESSAGES/messages.po")):
        mo = po.with_suffix(".mo")
        if not mo.exists() or mo.stat().st_mtime < po.stat().st_mtime:
            out.append(po.parent.parent.name)
    return out


def migrate_schema(ctx, rows, r):
    """``flask db upgrade`` on a primary, as the app user, before the restart.

    The manual deploy (git pull + restart-all) never migrated: a1 sat at
    ``sigidx01`` under four newer revisions (2026-10-14, see
    ``schema_state``). A standby takes its schema from streaming replication
    and its database is read-only, so it is skipped there, as the update
    runner does. A failure is reported as bad; the restart still runs, because
    the new code is already on disk and leaving the old processes up does not
    make the schema any less behind.
    """
    from . import schema_state
    role = ctx.role
    if role == "standby":
        rows.append(("schema", "standby — follows the primary by replication"))
        return
    cur, err = schema_state.current(ctx)
    gap = schema_state.behind(ctx.app_dir, cur) if not err else None
    if gap == 0:
        rows.append(("schema", "at head (%s)" % cur))
        return
    flask = Path(ctx.app_dir) / "venv" / "bin" / "flask"
    env = app_env(ctx, dotenv=True)
    env["FLASK_APP"] = "wsgi.py"
    env["FORTINET_SKIP_DB_BOOTSTRAP"] = "1"  # alembic owns the schema here
    rc, out, err2 = run(app_cmd(ctx, [str(flask), "db", "upgrade"]), timeout=600,
                        cwd=str(ctx.app_dir), env=env)
    new, _ = schema_state.current(ctx)
    if rc == 0:
        rows.append(("schema", "migrated %s -> %s" % (cur or "(none)", new or "?")))
    else:
        rows.append(("schema", "flask db upgrade FAILED (still at %s)" % (cur or "?")))
        r.worst("bad")
        r.lines("flask db upgrade", (err2 or out).splitlines()[-8:])


def restart_all(ctx, args):
    """Restart the application stack in dependency order and verify."""
    from .cmd_execute import _systemctl
    from .context import VENV, _app_user
    r = Result("ok", "restart the application stack")
    rows = []
    migrate_schema(ctx, rows, r)
    stale = stale_catalogues(ctx.app_dir)
    if stale:
        # Before the web restarts: Flask-Babel reads the .mo once per process.
        rc, out, err = run(["runuser", "-u", _app_user(), "--", str(VENV / "pybabel"),
                            "compile", "-d", str(Path(ctx.app_dir) / "app" / "translations")],
                           timeout=300)
        if rc == 0:
            rows.append(("catalogues", "compiled (%s)" % ", ".join(stale)))
        else:
            rows.append(("catalogues", "compile FAILED -- previous catalogues kept"))
            r.worst("warn")
            r.lines("pybabel", (err or out).splitlines()[:6])
    for alias in ("web", "scheduler", "reconciler"):
        st = ctx.unit_state(alias)
        if st["enabled"] == "not-found":
            rows.append((alias, "not installed — skipped"))
            continue
        sub = _systemctl(ctx, "restart", alias)
        rows.append((alias, sub.status))
        r.worst(sub.status)
        for n in sub.notes:
            r.note("[%s] %s" % (alias, n))
    rc, out, err = run(["nginx", "-t"])
    if rc == 0:
        run(["systemctl", "reload", "nginx"])
        rows.append(("nginx", "reloaded"))
    elif rc != 127:
        rows.append(("nginx", "config INVALID — not reloaded"))
        r.worst("bad")
    r.rows("", rows)
    code_, _ = ctx.http("https://127.0.0.1/healthz", timeout=8)
    r.rows("verify", [("GET /healthz via nginx", code_ or "no answer")])
    if code_ != 200:
        r.worst("bad")
    return r


# -- arming a node ---------------------------------------------------------
_SEED_CODE = """
import json, sys
from app import create_app
from app.models import ScheduledAction
from app.extensions import db
from app.services.scheduler import compute_next_run
plan = json.loads(sys.stdin.read())
apply_ = plan.pop("apply")
off = plan.pop("off")
out = {"created": [], "existing": []}
app = create_app()
with app.app_context():
    # Identity is (action, schedule_kind), not the action alone: `monitor_report`
    # is seeded three times and its rows differ only by their schedule. Keying on
    # the action would arm one period and report the other two as already
    # present. A rename by the operator still matches, which the name would not.
    have = {(row.action, row.schedule_kind) for row in ScheduledAction.query.all()}
    for key, name, kind, sched, params, product in plan["rows"]:
        if (key, kind) in have:
            out["existing"].append(name)
            continue
        have.add((key, kind))
        out["created"].append(name)
        if not apply_:
            continue
        row = ScheduledAction(
            name=name, scope="admin", product=product, action=key,
            targets="[]", params=json.dumps(params), schedule_kind=kind,
            schedule=json.dumps(sched), enabled=key not in off, catch_up=True,
            created_by="cli")
        row.next_run = compute_next_run(kind, sched)
        db.session.add(row)
    if apply_:
        db.session.commit()
print(json.dumps(out))
"""


def seed_actions(ctx, args):
    """Create the minimum set of scheduled actions a node needs to defend itself.

    Nothing seeds these — not the installer, not create-db, not a boot hook —
    because ScheduledAction rows are DATA and operator edits win over code
    defaults in this product. The consequence is that a brand-new node has
    every capability and zero coverage, and looks perfectly healthy while it
    takes no backups at all.
    """
    if ctx.role == "standby":
        r = Result("bad", "refusing: this node is the standby", exit_code=1)
        r.note("Its Postgres is a read-only replica. Seed on the primary; "
               "streaming replication carries the rows here.")
        return r
    apply_ = _yes(args)
    rows = SEED_PLAN
    if "--upgrade" in args:
        rows = [p for p in SEED_PLAN if p[0] not in PRE_3X_ACTIONS]
    payload = json.dumps({"apply": apply_, "rows": rows, "off": SEED_OFF})
    rc, out, err = _app_stdin(ctx, _SEED_CODE, payload, timeout=180)
    if rc != 0:
        r = Result("bad", "could not read the action catalogue", exit_code=4)
        r.lines("error", (err or out).splitlines()[-12:])
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        r = Result("bad", "unexpected output from the app", exit_code=4)
        r.lines("output", (out or err).splitlines()[-12:])
        return r
    created, existing = res.get("created", []), res.get("existing", [])
    if not created:
        r = Result("ok", "already armed — all %d actions exist" % len(existing))
        r.lines("present", existing)
        return r
    if not apply_:
        r = Result("warn", "%d action(s) would be created" % len(created), exit_code=2)
        r.rows("plan", [(n, dict((p[1], "%s %s" % (p[2], p[3])) for p in SEED_PLAN)
                         .get(n, "")) for n in created])
        if existing:
            r.lines("already present", existing)
        r.lines("apply", ["  sudo satom execute seed actions --yes"])
        r.note("Nothing has been changed. Existing rows are never touched — "
               "your edits win, this only fills gaps.")
        return r
    r = Result("ok", "created %d scheduled action(s)" % len(created))
    r.lines("created", created)
    if existing:
        r.lines("left alone", existing)
    r.note("They fire from satom-scheduler on the PRIMARY. Confirm with "
           "'satom diagnose scheduler'.")
    return r


# -- backups and restore ---------------------------------------------------
def backup_git(ctx, args):
    """git bundle --all — includes the refs/backup/* the update runner parks."""
    code = ("from app import create_app\n"
            "from app.services import git_backup\n"
            "a=create_app()\n"
            "with a.app_context():\n"
            "    print(git_backup.create_bundle(label='cli'))\n")
    rc, out, err = _app_call(ctx, code, timeout=1800)
    r = Result("ok" if rc == 0 else "bad", "git repository bundle")
    r.lines("", (out or err).splitlines()[-14:])
    if rc != 0:
        return r
    if ctx.role == "standby":
        r.note("Bundle deletions are primary-only: the primary's rsync "
               "--delete would resurrect anything removed here.")
    return r


_RESTORE_CODE = """
import json, sys
from app import create_app
from app.services import system_backup as sb
arg = json.loads(sys.stdin.read())
app = create_app()
with app.app_context():
    print(json.dumps(sb.restore_backup(arg["name"], restore_reports=arg["reports"])))
"""


def restore_db(ctx, args):
    """Replace the application database from a bundle. Heavily gated.

    The extraction, the safety bundle and the pg_restore are the APP's
    (``system_backup.restore_backup``) — a second implementation of the bundle
    format is a format that drifts, and the app's version already takes its own
    safety copy first. What the CLI adds is the part a web request cannot do:
    stopping the writers around the restore and verifying the node afterwards.
    Restoring underneath a live gunicorn is how you get a half-migrated schema
    served to users.
    """
    if not args:
        r = Result("bad", "usage: execute restore db <bundle> --yes", exit_code=2)
        r.lines("available bundles", ["  satom get backup list"])
        return r
    if ctx.role == "standby":
        r = Result("bad", "refusing: this node is the standby", exit_code=1)
        r.note("Its Postgres is a read-only replica — a restore cannot be "
               "written here. Restore on the primary and let streaming "
               "replication carry it over.")
        return r
    name = Path(args[0]).name          # basename only: the app resolves it
    src = ctx.app_dir / "data" / "system_backups" / name
    if not name.startswith("fmw-backup-") or not src.is_file():
        r = Result("bad", "no such bundle: %s" % name, exit_code=2)
        r.lines("available bundles", ["  satom get backup list"])
        return r
    keep_reports = "--no-reports" not in args
    if not _yes(args):
        r = Result("warn", "restore requires explicit confirmation", exit_code=2)
        r.rows("would restore", [
            ("bundle", name),
            ("size", "%.1f MB" % (src.stat().st_size / 1e6)),
            ("node", "%s (%s)" % (ctx.host, ctx.role)),
            ("reports/", "restored too" if keep_reports else "left alone (--no-reports)"),
        ])
        r.lines("what happens", [
            "1. the app takes its own safety bundle of the CURRENT state",
            "2. stop web, scheduler, reconciler",
            "3. extract the bundle and pg_restore --clean",
            "4. start them again and verify /healthz",
            "",
            "Re-run:  sudo satom execute restore db %s --yes" % name,
        ])
        return r

    r = Result("ok", "restore %s" % name)
    steps = []
    stopped = []
    for alias in ("web", "scheduler", "reconciler"):
        if ctx.unit_state(alias)["active"] == "active":
            run(["systemctl", "stop", ctx.unit(alias)], timeout=120)
            stopped.append(alias)
    steps.append(("stopped", ", ".join(stopped) or "(none were running)"))

    rc, out, err = _app_stdin(ctx, _RESTORE_CODE,
                              json.dumps({"name": name, "reports": keep_reports}),
                              timeout=3600)
    res = {}
    if rc == 0:
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except Exception:  # noqa: BLE001
            res = {}
    restore_ok = bool(res.get("ok"))
    steps.append(("restore", res.get("detail", "") if res else "FAILED to run"))
    if res.get("safety"):
        steps.append(("safety bundle", res["safety"]))

    for alias in stopped:
        run(["systemctl", "start", ctx.unit(alias)], timeout=180)
    steps.append(("restarted", ", ".join(stopped) or "(none)"))

    code_ = 0
    deadline = time.time() + 45
    while time.time() < deadline:
        code_, _ = ctx.http("http://127.0.0.1:8000/healthz", timeout=4)
        if code_ == 200:
            break
        time.sleep(2)
    steps.append(("GET /healthz", str(code_ or "no answer within 45s")))
    r.rows("steps", steps)
    if not restore_ok:
        r.status = "bad"
        r.lines("output", ((res.get("stderr") or "") or (err or out)).splitlines()[-20:])
        r.note("The services were started again regardless — you are not left "
               "with a stopped node. Roll back with the safety bundle above.")
    elif code_ != 200:
        r.status = "bad"
        r.note("The data was restored but the app is not answering. "
               "'satom diagnose python' — a schema older than the code fails "
               "at import time, not at query time.")
    else:
        r.note("Rollback point if this restore was wrong: %s"
               % (res.get("safety") or "(the safety bundle the app just took)"))
    return r


# -- reclaiming space ------------------------------------------------------
def repair_nginx(ctx, args):
    """Bring an installed vhost to the shape the installer now emits.

    Exists because the vhost is NOT in git: a node updates its code and keeps
    serving whatever configuration its installer built. Without this verb the
    only fix is a hand edit, and a hand edit is erased by the next reinstall --
    which is exactly how this defect survived being diagnosed twice.
    """
    r = Result("ok", "execute repair nginx")
    targets = satom_vhosts()
    if not targets:
        r.worst("warn")
        r.rows("", [("vhost", "none found under " + ", ".join(NGINX_VHOST_DIRS))])
        return r

    rc, fqdn, _ = run(["hostname", "-f"])
    fqdn = (fqdn or "").strip().lower().rstrip(".")
    if rc != 0 or "." not in fqdn:
        fqdn = ""

    peers = configured_peers(ctx)
    plan, staged = [], []
    for path, txt in targets:
        new = re.sub(r"(proxy_set_header\s+Host\s+)\$host\s*;",
                     r"\1$http_host;", txt)
        if new != txt:
            plan.append((str(path), "Host $host -> $http_host"))
        if peers and not any(re.search(r"^\s*listen\s+(\S+:)?8443\b", t, re.M) for _p, t in targets):
            paired = re.sub(r"^([ \t]*)listen\s+\d+\s+ssl[^;]*;", r"\g<0>\n\1listen 8443 ssl http2;", new, count=1, flags=re.M)
            if paired != new:
                plan.append((str(path), "listen 8443: the port the two servers of a pair use"))
                new = paired
        limited = add_api_limits(new)
        if limited != new:
            plan.append((str(path), "/api/v1: connection and rate limits [SATOM-API-LIMITS]"))
            new = limited
        if fqdn:
            def _add(m, _path=path):
                indent, names = m.group(1), m.group(2)
                toks = [x.lower().rstrip(".") for x in names.split()]
                # `server_name _;` is the ACME catch-all. Adding a name there
                # would turn a deliberate catch-all into a named vhost and
                # change which server wins the port -- left alone on purpose.
                if toks == ["_"] or fqdn in toks:
                    return m.group(0)
                plan.append((str(_path), "server_name += " + fqdn))
                return "%sserver_name %s %s;" % (indent, names.strip(), fqdn)
            new = re.sub(r"^([ \t]*)server_name\s+([^;]+);", _add, new, flags=re.M)
        if new != txt:
            staged.append((path, txt, new))

    # One file can hold several server blocks; the operator wants to know
    # WHAT changes, not how many times.
    seen, uniq = set(), []
    for row in plan:
        if row not in seen:
            seen.add(row)
            uniq.append(row)
    plan = uniq

    zones = Path(api_limits_conf_path())
    need_zones = any("satom_api_total" in t for _p, t in targets) \
        or any("satom_api_total" in n for _p, _o, n in staged)
    if need_zones and not zones.exists():
        plan.append((str(zones), "create the /api/v1 limit zones [SATOM-API-LIMITS]"))

    if not plan:
        r.rows("", [("state", "already correct - nothing to repair")])
        return r
    if "--yes" not in args:
        out = Result("warn", "execute repair nginx", exit_code=2)
        out.rows("plan", plan)
        out.lines("apply", ["  sudo satom execute repair nginx --yes"])
        out.note("Nothing written.")
        return out
    r.rows("plan", plan)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    backups = []
    zones_written = False
    if need_zones and not zones.exists():
        zones.write_text(api_limits_zones_text())
        zones_written = True
    for path, old, new in staged:
        bak = Path("/root") / ("%s.pre-repair-nginx-%s" % (path.name, stamp))
        bak.write_text(old)
        backups.append((path, old, bak))
        path.write_text(new)
    rc, out_, err = run(["nginx", "-t"])
    if rc != 0:
        # ALWAYS restore before reporting: leaving an invalid config on disk
        # turns the next unrelated reload into an outage.
        for path, old, _bak in backups:
            path.write_text(old)
        if zones_written:
            zones.unlink()
        r.status = "bad"
        r.lines("nginx -t FAILED - every file restored",
                (err or out_).splitlines()[:10])
        return r
    r.rows("backups", [(str(b), "saved") for _p, _o, b in backups])
    rc, out_, err = run(["systemctl", "reload", "nginx"])
    r.rows("reload", [("systemctl reload nginx",
                       "ok" if rc == 0 else (err or "failed").strip())])
    if rc != 0:
        r.worst("warn")
    return r


def _narrow(entry):
    """chmod one entry from a data_exposure() plan, as root, in a tree the
    SERVICE ACCOUNT owns. Opened with O_NOFOLLOW and checked against the
    planned inode, so a name swapped for a symlink between the scan and the
    chmod is skipped instead of followed to wherever it points. Only removes
    bits. Returns True if the mode was changed."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if entry["is_dir"]:
        flags |= os.O_DIRECTORY
    fd = os.open(entry["path"], flags)
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (entry["dev"], entry["ino"]):
            return False
        mode = st.st_mode & 0o7777
        new = mode & entry["want"]
        if new == mode:
            return False
        os.fchmod(fd, new)
        return True
    finally:
        os.close(fd)


def repair_data(ctx, args):
    """Close data/ to every account but the service account.

    [SATOM-DATA-PERMS] data/ 0750; every directory under the private trees
    (device config vault, system bundles, ACME, recovery seal, shared PKI)
    0700 and every file 0600. Narrows only, never widens, never follows a
    link. Idempotent: a clean node prints "nothing to repair". The update
    runner calls this after every update so existing nodes converge on their
    own.
    """
    d = ctx.app_dir / "data"
    try:
        plan = cmd_checks.data_exposure(d)
    except OSError as exc:
        return Result("bad", "cannot read %s: %s" % (d, exc), exit_code=4)
    r = Result("ok", "execute repair data")
    if not plan:
        r.rows("", [("state", "already private - nothing to repair")])
        return r
    rows = [(e["path"], "%s -> %s" % (oct(e["mode"]), oct(e["want"])))
            for e in plan[:20]]
    if len(plan) > 20:
        rows.append(("...", "%d more" % (len(plan) - 20)))
    if not _yes(args):
        out = Result("warn", "execute repair data", exit_code=2)
        out.rows("plan (%d entries)" % len(plan), rows)
        out.lines("apply", ["  sudo satom execute repair data --yes"])
        out.note("Nothing written.")
        return out
    r.rows("plan (%d entries)" % len(plan), rows)
    changed, skipped, failed = 0, 0, []
    for e in plan:
        try:
            if _narrow(e):
                changed += 1
            else:
                skipped += 1
        except OSError as exc:
            failed.append((e["path"], str(exc)))
    r.rows("result", [("narrowed", changed), ("skipped (changed underneath)", skipped),
                      ("failed", len(failed))])
    if failed:
        r.worst("warn")
        r.rows("failures", failed[:10])
    try:
        left = cmd_checks.data_exposure(d)
    except OSError:
        left = []
    if left:
        r.worst("warn")
        r.note("%d entries are still too open; re-run to see them." % len(left))
    return r


def repair_tmp(ctx, args):
    """Delete aged scratch under data/tmp. Nothing else prunes it."""
    days = _opt_int(args, "--older-than", 7)
    d = ctx.app_dir / "data" / "tmp"
    if not d.is_dir():
        return Result("ok", "no data/tmp on this node")
    cutoff = time.time() - days * 86400
    victims, total = [], 0
    try:
        for p in d.iterdir():
            try:
                if p.stat().st_mtime >= cutoff:
                    continue
                size = 0
                if p.is_dir():
                    for q in p.rglob("*"):
                        if q.is_file():
                            size += q.stat().st_size
                else:
                    size = p.stat().st_size
                victims.append((p, size))
                total += size
            except OSError:
                continue
    except Exception as exc:  # noqa: BLE001
        return Result("bad", "cannot read %s: %s" % (d, exc), exit_code=4)
    if not victims:
        return Result("ok", "nothing under %s is older than %d days" % (d, days))
    if not _yes(args):
        r = Result("warn", "%d entries (%.1f MB) older than %d days"
                   % (len(victims), total / 1e6, days), exit_code=2)
        r.lines("oldest", [p.name for p, _ in sorted(
            victims, key=lambda x: x[0].stat().st_mtime)[:10]])
        r.lines("apply", ["  sudo satom execute repair tmp --older-than %d --yes" % days])
        return r
    removed, failed = 0, 0
    # Removed BY the service account: data/tmp is its scratch, and a root
    # rmtree there follows nothing but would delete through a data/tmp that
    # had been turned into a link.
    for p, _s in victims:
        rc, _o, _e = run(app_cmd(ctx, ["rm", "-rf", "--", str(p)]), timeout=300)
        if rc == 0 and not os.path.lexists(str(p)):
            removed += 1
        else:
            failed += 1
    r = Result("ok" if not failed else "warn", "reclaimed %.1f MB" % (total / 1e6))
    r.rows("", [("removed", removed), ("failed", failed), ("older than", "%d days" % days)])
    if ctx.role == "standby":
        r.note("The primary's rsync --delete will re-create anything it still "
               "holds. Prune the primary if you want it gone from both.")
    return r


def repair_jobs(ctx, args):
    """Sweep ghost jobs and prune the terminated ledger."""
    days = _opt_int(args, "--older-than", 7)
    before = cmd_ops.job_list(ctx, [])
    ghosts = before.data.get("ghosts", 0)
    total = before.data.get("total", 0)
    if not _yes(args):
        r = Result("warn", "ledger: %d records, %d ghost" % (total, ghosts), exit_code=2)
        r.lines("would", [
            "sweep ghost jobs (pending, no pid, older than 10 minutes)",
            "delete terminated job records older than %d days" % days,
            "",
            "  sudo satom execute repair jobs --older-than %d --yes" % days,
        ])
        r.note("A ghost keeps the dock's toast open with a Stop button that "
               "cannot work — which teaches the operator that the dock lies.")
        return r
    code = ("from app import create_app\n"
            "from app.services import jobs\n"
            "a=create_app()\n"
            "with a.app_context():\n"
            "    swept=jobs.sweep_orphans(no_pid_stale_after_s=600)\n"
            "    pruned=jobs.prune(older_than_days=%d)\n"
            "    print('%%d %%d' %% (len(swept), pruned))\n" % days)
    rc, out, err = _app_call(ctx, code, timeout=300)
    if rc != 0:
        r = Result("bad", "sweep failed", exit_code=4)
        r.lines("error", (err or out).splitlines()[-10:])
        return r
    swept, pruned = (out.strip().split() + ["?", "?"])[:2]
    r = Result("ok", "job ledger repaired")
    r.rows("", [("ghosts swept", swept), ("records pruned", pruned),
                ("before", "%d records" % total)])
    return r


# -- accounts --------------------------------------------------------------
_PW_CODE = """
import json, sys
from app import create_app
from app.auth.password_policy import password_problem
from app.models import AuditLog, User
from app.extensions import db
arg = json.loads(sys.stdin.read())
app = create_app()
with app.app_context():
    u = User.query.filter_by(username=arg["user"]).first()
    problem = password_problem(arg["password"]) if arg.get("password") else ""
    if not u:
        print(json.dumps({"error": "no such user"}))
    elif problem:
        print(json.dumps({"error": problem, "policy": True}))
    else:
        was_active = bool(u.is_active)
        if arg.get("password"):
            u.set_password(arg["password"])
            # A password reset is the recovery path: it re-enables the
            # account. A plain unlock only clears the lockout and leaves a
            # disabled or pending-approval account as it is.
            u.is_active = True
        u.failed_logins = 0
        u.locked_until = None
        # A root-shell account write is still an account write: it lands in
        # the same audit trail as the web console's, under "cli/root".
        db.session.add(AuditLog(
            username="cli/root",
            action="cli.reset_password" if arg.get("password") else "cli.unlock",
            target=u.username,
            extra=json.dumps({"reactivated": not was_active})))
        db.session.commit()
        print(json.dumps({"ok": True, "role": u.role,
                          "auth_source": u.auth_source or "local"}))
"""


def _account_write(ctx, username, password=None):
    payload = json.dumps({"user": username, "password": password})
    rc, out, err = _app_stdin(ctx, _PW_CODE, payload, timeout=120)
    if rc != 0:
        return None, (err or out)
    try:
        return json.loads(out.strip().splitlines()[-1]), ""
    except Exception:  # noqa: BLE001
        return None, (out or err)


def admin_reset_password(ctx, args):
    """Set a local account's password, clear its lockout, re-activate it."""
    if not args:
        r = Result("bad", "usage: execute admin reset-password <username>", exit_code=2)
        r.lines("accounts", ["  satom get user list"])
        return r
    username = args[0]
    if os.isatty(0):
        pw1 = getpass.getpass("New password for %s: " % username)
        pw2 = getpass.getpass("Repeat: ")
        if pw1 != pw2:
            return Result("bad", "the two entries differ — nothing changed", exit_code=2)
        generated = False  # the app applies the password policy (_PW_CODE)
    else:
        alphabet = string.ascii_letters + string.digits + "!@#%^*-_=+"
        pw1 = "".join(secrets.choice(alphabet) for _ in range(20))
        generated = True
    res, err = _account_write(ctx, username, pw1)
    if res is None:
        r = Result("bad", "could not update the account", exit_code=4)
        r.lines("error", err.splitlines()[-10:])
        return r
    if res.get("error"):
        return Result("bad", "%s: %s" % (username, res["error"]),
                      exit_code=2 if res.get("policy") else 1)
    r = Result("ok", "password reset for %s" % username)
    r.rows("", [("role", res.get("role", "?")),
                ("auth source", res.get("auth_source", "local")),
                ("lockout", "cleared"), ("active", "yes")])
    if generated:
        r.lines("generated password (shown once)", [pw1])
        r.note("No TTY, so a password was generated. It is printed here and "
               "nowhere else — it never went through argv, which would have "
               "landed it in your shell history and in /proc.")
    if (res.get("auth_source") or "local") != "local":
        r.worst("warn")
        r.note("This account authenticates against the external IdP, so the "
               "local password may not be what the login form checks.")
    return r


def admin_unlock(ctx, args):
    """Clear a lockout without touching the password or the enabled flag."""
    if not args:
        r = Result("bad", "usage: execute admin unlock <username>", exit_code=2)
        r.lines("accounts", ["  satom get user list"])
        return r
    res, err = _account_write(ctx, args[0], None)
    if res is None:
        r = Result("bad", "could not update the account", exit_code=4)
        r.lines("error", err.splitlines()[-10:])
        return r
    if res.get("error"):
        return Result("bad", "%s: %s" % (args[0], res["error"]), exit_code=1)
    r = Result("ok", "unlocked %s" % args[0])
    r.rows("", [("failed logins", "0"), ("locked until", "cleared")])
    r.note("A disabled account stays disabled; enable it in Users, or use "
           "reset-password, which also re-enables it.")
    return r


# -- scheduled actions and devices ----------------------------------------
_ACTION_CODE = """
import json, sys
from app import create_app
from app.models import ScheduledAction
from app.extensions import db
from app.services import scheduled_actions as sa
arg = json.loads(sys.stdin.read())
app = create_app()
with app.app_context():
    row = ScheduledAction.query.get(arg["id"])
    if not row:
        print(json.dumps({"error": "no action with id %s" % arg["id"]}))
    elif arg["op"] in ("enable", "disable"):
        row.enabled = (arg["op"] == "enable")
        db.session.commit()
        print(json.dumps({"ok": True, "name": row.name, "enabled": row.enabled}))
    else:
        run = sa.execute_and_record(row, trigger="manual")
        print(json.dumps({"ok": True, "name": row.name,
                          "status": getattr(run, "status", "?"),
                          "summary": (getattr(run, "summary", "") or "")[:400]}))
"""


def _action_op(ctx, args, op, verb):
    if not args or not args[0].isdigit():
        r = Result("bad", "usage: execute scheduler %s <action-id>" % verb, exit_code=2)
        r.lines("ids", ["  satom get scheduler status"])
        return r
    rc, out, err = _app_stdin(ctx, _ACTION_CODE,
                              json.dumps({"id": int(args[0]), "op": op}), timeout=1800)
    if rc != 0:
        r = Result("bad", "action %s failed" % verb, exit_code=4)
        r.lines("error", (err or out).splitlines()[-12:])
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        r = Result("bad", "unexpected output", exit_code=4)
        r.lines("output", (out or err).splitlines()[-12:])
        return r
    if res.get("error"):
        return Result("bad", res["error"], exit_code=1)
    if op in ("enable", "disable"):
        return Result("ok", "%s: %s" % (verb, res.get("name", "?")))
    status = res.get("status", "?")
    r = Result("ok" if status in ("ok", "skipped") else "bad",
               "ran %s — %s" % (res.get("name", "?"), status))
    r.lines("summary", [res.get("summary", "") or "(no summary)"])
    r.note("This was a MANUAL run: parked devices are included on purpose, and "
           "it does not prove the scheduled path works. If manual passes and "
           "scheduled fails, the sidecar is on older code — 'diagnose code'.")
    return r


def scheduler_run(ctx, args):
    return _action_op(ctx, args, "run", "run")


def scheduler_enable(ctx, args):
    return _action_op(ctx, args, "enable", "enable")


def scheduler_disable(ctx, args):
    return _action_op(ctx, args, "disable", "disable")


# -- appliance operations --------------------------------------------------
# These verbs deliberately add NO new privileged path to the device. They
# address, by device name, a scheduled action that ALREADY exists and is
# ALREADY bound to an approved change request, and hand it to the same
# execute_and_record() the scheduler uses. The authorization stays exactly
# where it was: the CR gate re-checks cr_runnable() when it fires, so the
# checks below can only ever REFUSE earlier - never permit something the gate
# would have stopped. A CLI that reimplemented the reboot call would be a
# second implementation of an authorization boundary, and two implementations
# of one boundary is how the weaker one becomes the real one.
_DEVICE_CODE = """
import json, sys
from app import create_app
from app.models import ScheduledAction
from app.services import device_ops
from app.services import scheduled_actions as sa

arg = json.loads(sys.stdin.read())
app = create_app()
with app.app_context():
    sel = device_ops.select_action(arg["device"], arg["op"])
    if "action_id" not in sel:
        print(json.dumps(sel))
    else:
        row = ScheduledAction.query.get(sel["action_id"])
        run = sa.execute_and_record(row, trigger="manual")
        sel["status"] = getattr(run, "status", "?")
        sel["summary"] = (getattr(run, "summary", "") or "")[:400]
        sel["ok"] = True
        print(json.dumps(sel))
"""


_DEVICE_EFFECT = {
    "reboot": ["The appliance STOPS SERVING until it comes back.",
               "A 2xx means the box accepted the reboot, not that it recovered."],
    "upgrade": ["Flashes firmware and reboots into the new partition.",
                "The headless executor is still a guarded stub: it flashes",
                "NOTHING and says so. It is gated anyway, because the gate has",
                "to be right before the runbook lands, not after."],
}


def _device_op(ctx, args, op):
    args = list(args)
    yes = "--yes" in args
    args = [a for a in args if a != "--yes"]
    if len(args) != 1:
        r = Result("bad", "usage: execute device %s <device> --yes" % op, exit_code=2)
        r.lines("devices", ["  satom get device status"])
        return r
    device = args[0]
    if not yes:
        r = Result("bad", "refusing to %s %s without --yes" % (op, device), exit_code=2)
        r.lines("what this does", _DEVICE_EFFECT.get(op, []))
        r.lines("re-run as", ["  satom execute device %s %s --yes" % (op, device)])
        return r

    rc, out, err = _app_stdin(ctx, _DEVICE_CODE,
                              json.dumps({"device": device, "op": op}), timeout=1800)
    if rc != 0:
        r = Result("bad", "could not reach the application", exit_code=4)
        r.lines("error", (err or out).splitlines()[-12:])
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        r = Result("bad", "unexpected output from the app", exit_code=4)
        r.lines("output", (out or err).splitlines()[-12:])
        return r
    if res.get("error"):
        r = Result("bad", res["error"], exit_code=1)
        r.lines("devices", ["  satom get device status"])
        return r

    if res.get("refused"):
        return _device_refusal(res, op, device)

    status = res.get("status", "?")
    r = Result("ok" if status == "ok" else "bad",
               "%s %s — %s" % (op, res.get("device", device), status),
               exit_code=None if status == "ok" else 1)
    r.rows("ran", [("action", "#%s %s" % (res.get("action_id"), res.get("action"))),
                   ("authorized by", "change request %s" % res.get("cr"))])
    r.lines("summary", [res.get("summary") or "(no summary)"])
    r.set(**{k: res.get(k) for k in ("device", "action_id", "cr", "status")})
    r.note("The change request was opened and closed by this run, exactly as if "
           "the scheduler had fired it. Watch recovery yourself — SATOM reports "
           "that the box ACCEPTED the command, never that it came back.")
    return r


def _device_refusal(res, op, device):
    """Refused. Say WHICH rule refused and what would satisfy it.

    A bare 'not authorized' during a maintenance window is worse than useless:
    the operator cannot tell a missing action from an unapproved CR from a
    window that closed twenty minutes ago, and the fastest way out of an
    undiagnosable refusal is to go around it.
    """
    runnable = res.get("runnable") or []
    rejected = res.get("rejected") or []
    if len(runnable) > 1:
        r = Result("bad", "%s: %d actions are runnable — refusing to choose"
                          % (device, len(runnable)), exit_code=1)
        r.rows("candidates", [("#%s %s" % (a[0], a[1]), "CR %s" % a[2])
                              for a in runnable], keys="plain")
        r.lines("pick one", ["  satom execute scheduler run <action-id>"])
        return r
    r = Result("bad", "%s: no approved %s is runnable right now" % (device, op),
               exit_code=1)
    if rejected:
        r.rows("why each candidate was rejected",
               [("#%s %s" % (a[0], a[1]), a[2]) for a in rejected], keys="plain")
    else:
        r.lines("why", ["No '%s' scheduled action targets %s at all." % (op, device)])
    r.lines("to authorize one", [
        "1. Web -> Change Requests: raise one for %s and get it APPROVED," % device,
        "   with a maintenance window that contains the moment you will run.",
        "2. Scheduling it from the CR creates the action already bound to it.",
        "3. Come back here, or let the window fire it on its own.",
    ])
    r.note("This CLI never creates the authorization it needs — a tool that can "
           "approve its own change request is not a gate.")
    return r


def device_reboot(ctx, args):
    """Reboot ONE appliance through its approved, CR-bound scheduled action."""
    return _device_op(ctx, args, "reboot")


def device_upgrade(ctx, args):
    """Firmware upgrade of ONE appliance through its approved, CR-bound action."""
    return _device_op(ctx, args, "upgrade")


_MAINT_CODE = """
import json, sys
from app import create_app
from app.models import Appliance
from app.extensions import db
arg = json.loads(sys.stdin.read())
app = create_app()
with app.app_context():
    row = Appliance.query.filter_by(name=arg["name"]).first()
    if not row:
        print(json.dumps({"error": "no appliance named %s" % arg["name"]}))
    else:
        row.maintenance = arg["on"]
        db.session.commit()
        print(json.dumps({"ok": True, "name": row.name, "maintenance": row.maintenance}))
"""


def maintenance(ctx, args):
    """Park or un-park an appliance."""
    if len(args) < 2 or args[1] not in ("on", "off"):
        r = Result("bad", "usage: execute maintenance <device> <on|off>", exit_code=2)
        r.lines("devices", ["  satom get device status"])
        return r
    rc, out, err = _app_stdin(ctx, _MAINT_CODE,
                              json.dumps({"name": args[0], "on": args[1] == "on"}))
    if rc != 0:
        r = Result("bad", "could not update the appliance", exit_code=4)
        r.lines("error", (err or out).splitlines()[-10:])
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return Result("bad", "unexpected output from the app", exit_code=4)
    if res.get("error"):
        return Result("bad", res["error"], exit_code=1)
    on = res.get("maintenance")
    r = Result("ok", "%s: maintenance %s" % (res.get("name"), "ON" if on else "OFF"))
    r.lines("effect", [
        "AUTOMATIC runs skip this device and its health alerts are suppressed.",
        "A MANUAL run still reaches it — parking a box is usually the prelude",
        "to working on it.",
    ] if on else ["It is back in the hourly sweep and can alert again."])
    return r


# -- support bundle --------------------------------------------------------
#: Journal lines per unit. 400 was enough to read a crash, not to see what led
#: to it; the console's support bundle (Settings › Diagnostics) is built here.
JOURNAL_LINES = 3000
#: Where the bundle is written: NOT the app tree (a bundle inside a directory
#: rsync'd to the peer, or inside git, replicates).
BUNDLE_DIR = "/var/tmp"
#: The tail kept of each log file (bytes).
LOG_TAIL = 4 * 1024 * 1024
LOG_FILES = (
    ("/var/log/satom-install.log", "satom-install.log"),
    ("/var/log/nginx/error.log", "nginx-error.log"),
    ("/etc/os-release", "os-release.txt"),
)
#: PostgreSQL logs to files on RHEL/SUSE; the newest file of each is kept.
PG_LOG_GLOBS = ("/var/lib/pgsql/data/log/*.log", "/var/lib/pgsql/*/data/log/*.log",
                "/var/log/postgresql/*.log")

_INVENTORY_CODE = """
import json
from app import create_app
from app.services import software_inventory as inv
app = create_app()
with app.app_context():
    local = inv.local_inventory(refresh=True)
    print(json.dumps({"inventory": local, "install_check": inv.install_check(local)},
                     default=str))
"""


def _tail(path, cap=LOG_TAIL):
    """Last ``cap`` bytes of a log as text; '' when absent. Never through a
    link: a root read of a name somebody else controls is a disclosure."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        if st.st_size > cap:
            os.lseek(fd, st.st_size - cap, os.SEEK_SET)
        return os.read(fd, cap).decode("utf-8", "replace")
    finally:
        os.close(fd)


def _redact_tree(root: Path) -> int:
    """Redact every file under ``root`` in place; returns values replaced.
    Undecodable files are left alone (there are none today: everything the
    bundle writes is text)."""
    from .redact import redact
    total = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        clean, n = redact(text)
        if n:
            p.write_text(clean, encoding="utf-8")
            total += n
    return total


def _create_private(path: Path):
    """Open a NEW file for writing, mode 0600 from the first byte.

    The bundle lives in world-writable /var/tmp under a predictable name.
    Creating it with the default umask and narrowing it afterwards leaves a
    window in which any local account can open it and keep the descriptor;
    writing through a name someone planted first puts a root-owned file
    wherever it points. O_EXCL|O_NOFOLLOW refuses both."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    return os.fdopen(fd, "wb")


def _bundle_probes():
    """(file name, check) pairs rendered as text into the bundle."""
    from . import cmd_diagnose, cmd_get, cmd_show
    return [
        ("system-status", cmd_get.system_status), ("health", cmd_get.system_health),
        ("performance", cmd_get.system_performance), ("interface", cmd_get.system_interface),
        ("node", cmd_get.node_status), ("database", cmd_get.database_status),
        ("certificate", cmd_get.certificate_status), ("disk", cmd_ops.system_disk),
        ("time", cmd_ops.system_time), ("timers", cmd_ops.timer_status),
        ("backups", cmd_ops.backup_status), ("scheduler-actions", cmd_ops.scheduler_status),
        ("devices", cmd_ops.device_status), ("monitors", cmd_ops.monitor_status),
        ("jobs", cmd_ops.job_list), ("git", cmd_ops.git_status),
        ("users", cmd_ops.user_list), ("alerts", cmd_ops.alerts_status),
        ("updates", cmd_ops.update_history), ("certificates", cmd_ops.certificate_list),
        ("diag-network", cmd_diagnose.network), ("diag-database", cmd_diagnose.database),
        ("diag-python", cmd_diagnose.python), ("diag-privilege", cmd_diagnose.privilege),
        ("diag-peer", cmd_diagnose.peer), ("diag-certificate", cmd_diagnose.certificate),
        ("diag-scheduler", cmd_checks.scheduler), ("diag-code", cmd_checks.code),
        ("diag-units", cmd_checks.units), ("diag-config", cmd_checks.config),
        ("diag-nginx", cmd_checks.nginx), ("diag-git", cmd_checks.git),
        ("diag-acme", cmd_checks.acme), ("diag-install", cmd_checks.install),
        ("show-config", cmd_show.config), ("show-units", cmd_show.units),
        ("show-version", cmd_show.version),
    ]


def support_bundle(ctx, args):
    """Collect everything a diagnosis needs into one file.

    Written where the app tree is not: a support bundle that lands inside a
    directory being rsync'd to the peer, or inside git, is a support bundle
    that replicates. Mode 0600 because it contains journals and configuration.
    """
    from . import cmd_diagnose
    ts = time.strftime("%Y%m%d-%H%M%S")
    dest = Path(BUNDLE_DIR) / ("satom-support-%s-%s.tar.gz" % (ctx.host, ts))
    probes = _bundle_probes()
    tmp = Path(tempfile.mkdtemp(prefix="satom-support-"))
    collected, failed = 0, []
    try:
        from .render import render
        plain = type("P", (), {"json_mode": False, "quiet": True})()
        for name, fn in probes:
            buf = io.StringIO()
            try:
                with redirect_stdout(buf):
                    render(fn(ctx, []), plain)
                (tmp / ("%s.txt" % name)).write_text(buf.getvalue())
                collected += 1
            except Exception as exc:  # noqa: BLE001
                failed.append("%s: %s" % (name, exc))
        # The machine-readable form of every check (what Settings › Diagnostics
        # renders): one 'diagnose all', with each check's full result.
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                render(cmd_diagnose.all_checks(ctx, []),
                       type("J", (), {"json_mode": True, "quiet": True})())
            (tmp / "diagnose-all.json").write_text(buf.getvalue())
            collected += 1
        except Exception as exc:  # noqa: BLE001
            failed.append("diagnose-all: %s" % exc)
        # Installed software and versions, measured by the app's own code AS
        # THE SERVICE ACCOUNT (app_cmd drops privilege): root never imports
        # the app tree.
        rc, out, err = _app_stdin(ctx, _INVENTORY_CODE, "", timeout=120)
        if rc == 0 and out.strip():
            (tmp / "software-inventory.json").write_text(out.strip().splitlines()[-1] + "\n")
            collected += 1
        else:
            failed.append("software-inventory: %s" % (err or out or "rc %s" % rc)[-200:])
        for alias in sorted(UNITS):
            (tmp / ("journal-%s.log" % alias)).write_text(ctx.journal(alias, JOURNAL_LINES))
        # Units the alias table names by their trigger (.path/.timer) or not
        # at all: the SERVICE is where the work, and the error, is logged.
        for unit, out_name in (("satom-updater.service", "journal-updater-runs.log"),
                               ("satom-alerts.service", "journal-alerts-runs.log"),
                               ("satom-cert-renew.service", "journal-cert-renew-runs.log"),
                               ("satom-ha-datasync.service", "journal-datasync-runs.log"),
                               ("satom-integrations.service", "journal-integrations.log"),
                               ("satom-scripts.service", "journal-scripts.log"),
                               ("satom-diagrams.service", "journal-diagrams.log"),
                               ("postgresql*", "journal-postgresql-all.log")):
            rc, out, err = run(["journalctl", "-u", unit, "-n", str(JOURNAL_LINES),
                                "--no-pager", "-o", "short-iso"], timeout=60)
            (tmp / out_name).write_text(out or err or "")
        for path, out_name in LOG_FILES:
            (tmp / out_name).write_text(_tail(path))
        for pattern in PG_LOG_GLOBS:
            for p in sorted(Path("/").glob(pattern.lstrip("/")),
                            key=lambda q: q.stat().st_mtime)[-1:]:
                (tmp / ("postgresql-%s" % p.name)).write_text(_tail(p))
        for cmd, out_name in (
                (["systemctl", "list-units", "--failed", "--no-pager"], "failed-units.txt"),
                (["systemctl", "list-timers", "--all", "--no-pager"], "timers.txt"),
                (["df", "-hP"], "df.txt"), (["free", "-m"], "free.txt"),
                (["ip", "-brief", "address"], "ip.txt"),
                (["ss", "-lntp"], "listening.txt"),
                (["nginx", "-T"], "nginx-full.txt"),
                (["uname", "-a"], "uname.txt")):
            rc, out, err = run(cmd, timeout=60)
            (tmp / out_name).write_text(out or err or "")
        rc, out, _ = run(app_cmd(ctx, [str(ctx.app_dir / "venv" / "bin" / "pip"), "freeze"]),
                         timeout=120, cwd=str(ctx.app_dir), env=app_env(ctx))
        (tmp / "pip-freeze.txt").write_text(out)
        rc, out, _ = run(app_cmd(ctx, ["git", "--no-optional-locks",
                                       "-c", "safe.directory=%s" % ctx.app_dir,
                                       "-C", str(ctx.app_dir), "log", "-30",
                                       "--format=%h %ci %s"]),
                         cwd=str(ctx.app_dir), env=app_env(ctx, git=True))
        (tmp / "git-log.txt").write_text(out)
        units_dir = tmp / "units"
        units_dir.mkdir()
        for p in Path("/etc/systemd/system").glob("satom*"):
            try:
                if p.is_file():
                    shutil.copy2(p, units_dir / p.name)
                elif p.is_dir():
                    shutil.copytree(p, units_dir / p.name, dirs_exist_ok=True)
            except Exception:  # noqa: BLE001
                pass
        redactions = _redact_tree(tmp)
        with _create_private(dest) as fh, \
                tarfile.open(fileobj=fh, mode="w:gz") as tar:
            tar.add(tmp, arcname="satom-support-%s-%s" % (ctx.host, ts))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    os.chmod(dest, 0o600)
    size = dest.stat().st_size
    r = Result("ok", "support bundle written")
    r.rows("", [("file", str(dest)),
                ("size", "%.1f MB" % (size / 1e6) if size >= 1e6
                 else "%.0f KB" % (size / 1e3)),
                ("sections", str(collected)), ("mode", "0600"),
                ("values redacted", str(redactions))])
    r.set(file=str(dest), size=size, sections=collected, failed=failed,
          redactions=redactions)
    if failed:
        r.worst("warn")
        r.lines("sections that failed to collect", failed[:10])
    r.note("It contains journals, listening sockets and the nginx config — "
           "hostnames, IPs and account names included. .env is NOT in it; "
           "passwords, tokens, keys and credentials in URLs are redacted in "
           "every file, but read before you send it out.")
    r.lines("retrieve", ["  scp root@%s:%s ." % (ctx.host, dest)])
    return r


_THEME_RESET_CODE = """
import json
from app import create_app
from app.services import theme_service as ts
app = create_app()
with app.app_context():
    before = ts.active_theme()["name"]
    after = ts.reset_to_builtin()
print(json.dumps({"before": before, "after": after}))
"""


def reset_theme(ctx, args):
    """Activate the built-in theme.

    Exists for one situation: an operator saved a palette that made the console
    hard or impossible to read, and the page that would fix it is inside that
    console. Everything else about theming is a web concern; this is the way
    back when the web is the thing that broke.

    Built-in themes cannot be edited or deleted, so the target of this command
    is always a known-good palette.
    """
    if ctx.role == "standby":
        r = Result("bad", "refusing: this node is the standby", exit_code=1)
        r.note("Its Postgres is a read-only replica. Run this on the primary; "
               "streaming replication carries the change here within seconds.")
        return r
    rc, out, err = _app_stdin(ctx, _THEME_RESET_CODE, "", timeout=120)
    if rc != 0:
        r = Result("bad", "could not reach the theme registry", exit_code=4)
        r.lines("error", (err or out).splitlines()[-12:])
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        r = Result("bad", "unexpected output from the app", exit_code=4)
        r.lines("output", (out or err).splitlines()[-12:])
        return r
    if res["before"] == res["after"]:
        return Result("ok", "already on the built-in theme (%s)" % res["after"])
    r = Result("ok", "theme reset to %s" % res["after"])
    r.rows("theme", [("was", res["before"]), ("now", res["after"])],
           keys="dim")
    r.note("Workers pick this up within 15 seconds; no restart needed.")
    return r


_SEAL_CODE = (
    "import json, os\n"
    "from app import create_app\n"
    "from app.services import recovery_seal as rs\n"
    "a=create_app()\n"
    "with a.app_context():\n"
    "    h = rs.seal(os.environ['SATOM_SEAL_PASSPHRASE'], by=%r)\n"
    "    print(json.dumps({'header': h, 'state': rs.seal_state()}))\n"
)

_UNSEAL_CODE = (
    "import json, os\n"
    "from app import create_app\n"
    "from app.services import recovery_seal as rs\n"
    "a=create_app()\n"
    "with a.app_context():\n"
    "    print(json.dumps({'material': rs.unseal(os.environ['SATOM_SEAL_PASSPHRASE']),\n"
    "                      'state': rs.seal_state()}))\n"
)

#: Env var an installer or automation uses to supply the passphrase. Read from
#: the environment rather than an argument because a --passphrase flag lands in
#: the shell history, in ps output and in the sudo log -- three copies of the
#: one secret whose whole purpose is to have exactly one.
SEAL_ENV = "SATOM_SEAL_PASSPHRASE"


def seal_recovery(ctx, args):
    """Seal FERNET_KEY and the internal CA into an envelope only a passphrase
    opens, and put that envelope where every copy mechanism already goes.

    ``execute export recovery-key`` hands the operator the raw secrets and asks
    them to keep a copy somewhere safe. That works exactly as well as the
    operator's filing, which is why ``diagnose recovery`` so often reports the
    export has never happened.

    This is the durable half. The envelope lands under ``data/`` -- the one
    directory the HA datasync AND the backup bundle both carry -- so it reaches
    the peer within five minutes and rides off-box in every bundle from then on.
    That is only safe because it is sealed: whoever steals a bundle holds
    ciphertext, while the operator holding a passphrase and nothing else can
    rebuild the installation from ANY copy.

    The passphrase is never stored, never logged, and never sent anywhere. If
    it is lost the envelope is scrap -- which is the property that makes the
    envelope safe to replicate in the first place.
    """
    supplied = os.environ.get(SEAL_ENV) or ""
    if not _yes(args):
        r = Result("warn", "seal recovery material", exit_code=2)
        r.lines("would", [
            "wrap FERNET_KEY and the internal CA key in an encrypted envelope",
            "write it to data/recovery/seal.json (0600)",
            "replicate it to the peer via satom-ha-datasync (<=5 min)",
            "include it in every backup bundle from now on",
            "",
            ("use the passphrase from $%s" % SEAL_ENV) if supplied
            else "GENERATE a passphrase and print it ONCE",
            "",
            "  sudo satom execute seal recovery --yes",
        ])
        r.note("Re-run this after rotating FERNET_KEY or re-issuing the CA: "
               "'diagnose recovery' reports an envelope holding an old key as "
               "stale, because restoring from it would not open this node.")
        return r

    generated = ""
    passphrase = supplied
    if not passphrase:
        rc0, out0, err0 = _app_call(
            ctx, "from app.services import recovery_seal as rs\n"
                 "print(rs.generate_passphrase())\n", timeout=60)
        if rc0 != 0:
            r = Result("bad", "could not generate a passphrase", exit_code=4)
            r.lines("error", (err0 or out0).splitlines()[-8:])
            return r
        generated = passphrase = (out0 or "").strip().splitlines()[-1].strip()

    who = ""
    try:
        who = os.environ.get("SUDO_USER") or getpass.getuser()
    except Exception:  # noqa: BLE001
        who = "unknown"

    # Environment, never argv: see _SEAL_CODE. Scoped to this process so it
    # is inherited by the child and by nothing else.
    os.environ[SEAL_ENV] = passphrase
    try:
        rc, out, err = _app_call(ctx, _SEAL_CODE % who, timeout=180)
    finally:
        os.environ.pop(SEAL_ENV, None)
    if rc != 0:
        r = Result("bad", "could not seal the recovery material", exit_code=4)
        r.lines("error", (err or out).splitlines()[-12:])
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        r = Result("bad", "unexpected output from the app", exit_code=4)
        r.lines("output", (out or err).splitlines()[-12:])
        return r

    st = res.get("state") or {}
    r = Result("ok", "recovery material sealed (%s)"
               % ", ".join(st.get("kinds") or []))
    r.rows("envelope", [("path", st.get("path", "")),
                        ("sealed at", st.get("at", "")),
                        ("by", st.get("by", ""))], keys="dim")
    fps = sorted((st.get("fingerprints") or {}).items())
    if fps:
        r.rows("fingerprints", fps, keys="dim")
    if generated:
        r.lines("PASSPHRASE -- shown once, never stored, not recoverable", [
            "", "    " + generated, "",
            "Write it down NOW and keep it where you keep break-glass",
            "credentials -- NOT beside the backups. Without it every copy of",
            "this envelope is scrap, and that is exactly why the envelope is",
            "safe to replicate to the peer and push off-box.",
        ])
    else:
        r.note("Sealed with the passphrase from $%s." % SEAL_ENV)
    r.note("The peer picks the envelope up on its next datasync (<=5 min).")
    return r


def unseal_recovery(ctx, args):
    """Open the sealed envelope and print what it holds.

    The disaster-recovery path: a rebuilt node whose ``.env`` has the wrong
    FERNET_KEY restores a bundle full of columns nothing can read. The envelope
    in that same bundle holds the right key; this is how it comes back out.

    Prints. Does not write. Choosing where a secret lands stays the operator's
    decision -- a default destination is how an uncontrolled second copy gets
    made.
    """
    passphrase = os.environ.get(SEAL_ENV) or ""
    if not _yes(args):
        r = Result("warn", "unseal recovery material", exit_code=2)
        r.lines("would", [
            "open data/recovery/seal.json with the passphrase",
            "print FERNET_KEY and the internal CA key it holds",
            "",
            "  %s='<passphrase>' sudo -E satom execute unseal recovery --yes"
            % SEAL_ENV,
        ])
        r.note("Treat the output like a root password.")
        return r
    if not passphrase:
        try:
            passphrase = getpass.getpass("Seal passphrase: ")
        except Exception:  # noqa: BLE001
            passphrase = ""
    if not passphrase:
        r = Result("bad", "no passphrase supplied", exit_code=2)
        r.note("Set $%s, or run this on a terminal so it can prompt."
               % SEAL_ENV)
        return r

    os.environ[SEAL_ENV] = passphrase
    try:
        rc, out, err = _app_call(ctx, _UNSEAL_CODE, timeout=180)
    finally:
        os.environ.pop(SEAL_ENV, None)
    if rc != 0:
        r = Result("bad", "could not open the sealed envelope", exit_code=1)
        r.lines("error", (err or out).splitlines()[-8:])
        r.note("Wrong passphrase, or the envelope has been altered. These are "
               "reported the same way on purpose.")
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        r = Result("bad", "unexpected output from the app", exit_code=4)
        r.lines("output", (out or err).splitlines()[-12:])
        return r
    material = res.get("material") or {}
    r = Result("ok", "envelope opened (%s)" % ", ".join(sorted(material)))
    for kind in sorted(material):
        r.lines(kind, str(material[kind]).splitlines() or [""])
    r.note("Nothing was written. Put FERNET_KEY into .env and restart, or "
           "place the CA under pki/internal-ca/, as the situation needs.")
    return r


_EXPORT_CODE = (
    "import json\n"
    "from app import create_app\n"
    "from app.services import recovery\n"
    "a=create_app()\n"
    "with a.app_context():\n"
    "    mat = recovery.export_material()\n"
    "    recs = {k: recovery.record_escrow(k, by=%r) for k in mat}\n"
    "    print(json.dumps({'material': mat, 'recorded': recs,\n"
    "                      'fpr': recovery.current_fingerprints()}))\n"
)


def export_recovery_key(ctx, args):
    """Print the two secrets no backup carries, so somebody can hold a copy.

    FERNET_KEY opens every encrypted column in the database; the internal CA
    key is the sole issuer for replication mTLS. Both are deliberately absent
    from backup bundles -- a bundle is retained, mirrored to the peer and
    pushed off-box over SFTP, and one carrying the key that opens the SFTP
    password would turn every bundle into a total compromise.

    The cost of that decision is that a bundle restored onto a rebuilt node is
    a database of unreadable secrets unless somebody kept the key. This is how
    they keep it.

    Prints by default rather than writing a file: the fewest copies that can
    accomplish the job is one, and choosing where a secret lands is the
    operator's decision, not a default. ``--out PATH`` is available when the
    operator wants that second copy, and creates it 0600.
    """
    if not _yes(args):
        r = Result("warn", "recovery material export", exit_code=2)
        r.lines("would", [
            "print FERNET_KEY (opens every encrypted column in the database)",
            "print the internal CA private key, if this node holds it",
            "record the export in app_settings (fingerprint + time only)",
            "",
            "  sudo satom execute export recovery-key --yes",
        ])
        r.note("Treat the output like a root password. Store it where you "
               "store break-glass credentials, NOT beside the backups — the "
               "whole point is that it is not in the bundle.")
        return r
    dest = None
    if "--out" in args:
        try:
            dest = Path(args[args.index("--out") + 1])
        except IndexError:
            return Result("bad", "--out needs a path", exit_code=2)
    who = ""
    try:
        who = os.environ.get("SUDO_USER") or getpass.getuser()
    except Exception:  # noqa: BLE001
        who = "unknown"
    rc, out, err = _app_call(ctx, _EXPORT_CODE % who, timeout=120)
    if rc != 0:
        r = Result("bad", "could not read the recovery material", exit_code=4)
        r.lines("error", (err or out).splitlines()[-12:])
        return r
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        r = Result("bad", "unexpected output from the app", exit_code=4)
        r.lines("output", (out or err).splitlines()[-12:])
        return r
    material = res.get("material") or {}
    if not material:
        r = Result("bad", "this node holds no recovery material", exit_code=1)
        r.note("No FERNET_KEY in the environment and no internal CA key on "
               "disk. On a standby the CA key is absent BY DESIGN, but a "
               "missing FERNET_KEY means the app could not have started.")
        return r
    fpr = res.get("fpr") or {}
    blob = []
    if "fernet" in material:
        blob.append("FERNET_KEY=%s" % material["fernet"])
    if "ca" in material:
        blob.append(material["ca"].rstrip("\n"))
    text = "\n".join(blob) + "\n"

    if dest is not None:
        # Create 0600 BEFORE any bytes land: opening 0644 and chmod-ing after
        # leaves a window where the key is world-readable.
        fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        r = Result("ok", "recovery material written to %s" % dest)
        r.rows("fingerprints", [(k, v) for k, v in sorted(fpr.items()) if v],
               keys="dim")
        r.note("Mode 0600, owner root. This is now a SECOND uncontrolled copy "
               "— move it off this host and shred the original.")
        return r

    r = Result("ok", "recovery material (%d item(s))" % len(material))
    r.lines("material", text.splitlines())
    r.rows("fingerprints", [(k, v) for k, v in sorted(fpr.items()) if v],
           keys="dim")
    r.note("Store this where you store break-glass credentials, NOT beside "
           "the backups. Verify later with: satom diagnose recovery")
    return r
