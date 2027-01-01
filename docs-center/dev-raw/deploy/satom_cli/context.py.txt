"""Execution context for the SATOM operator CLI.

STDLIB ONLY. This module — and every module in this package — must import
cleanly on a node whose venv is corrupt, whose database is down and whose web
service will not start. That is the entire reason the CLI exists, so a
module-level ``import flask`` here would defeat it. ``tests/test_cli.py``
enforces this with an AST check, not with good intentions.
"""
import os
import stat
import pwd
import re
import shutil
import socket
import subprocess
from pathlib import Path

APP_DIR = Path(os.environ.get("FM_APP_DIR", "/opt/satom"))
ENV_FILE = APP_DIR / ".env"
VENV = APP_DIR / "venv" / "bin"
LOG_DIR = Path("/var/log/satom")

# Units the CLI knows about. Short alias -> unit name. The alias is what the
# operator types; the unit name is what systemd knows. Keeping the alias table
# here (and not in the command tree) means `get service status` and
# `execute restart` can never disagree about what "web" means.
UNITS = {
    "web": "satom.service",
    "scheduler": "satom-scheduler.service",
    "reconciler": "satom-reconciler.service",
    "updater": "satom-updater.path",
    "alerts": "satom-alerts.timer",
    "cert-renew": "satom-cert-renew.timer",
    # satom-git-publish retired 2026-08-05 (the SoT left git). It is NOT
    # listed here on purpose: a retired unit reported "inactive/dead" on
    # every healthy node is the same permanent-warning pattern already
    # removed twice from this output.
    "metrics": "satom-metrics.service",
    # The response runner. Listed because TTL expiry happens in its tick: a
    # node without it can hold a live block that nothing will ever lift, and
    # the health output must not be silent about that.
    "responder": "satom-responder.timer",
    "datasync": "satom-ha-datasync.timer",
    "nginx": "nginx.service",
    "postgres": "postgresql.service",
}

# Units an operator may start/stop/restart from the CLI. `satom-updater` is
# deliberately ABSENT: it is the privileged root runner, and a CLI verb that
# restarts it is a CLI verb that re-enters the privilege boundary sideways.
RESTARTABLE = ("web", "scheduler", "reconciler", "alerts", "cert-renew",
               "metrics", "datasync", "nginx")


#: The same text as app/services/ha_perf.py: a server of a High performance
#: installation that does not lead is a standby too.
STANDBY_SQL = (
    "SELECT pg_is_in_recovery() OR EXISTS (SELECT 1 FROM app_settings m, app_settings l "
    "WHERE m.key='ha.mode' AND m.value='performance' AND l.key='ha.leader' AND l.value<>'%s')")


def run(cmd, timeout=60, env=None, cwd=None, input_=None):
    """Run a command. Never raises: returns (rc, stdout, stderr).

    A CLI whose job is to diagnose a broken box must not itself explode when a
    binary is missing — a traceback tells the operator nothing they can act on.
    """
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env=env, cwd=cwd, input=input_)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", "not found: %s" % (cmd[0] if cmd else "?")
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout
    except Exception as exc:  # noqa: BLE001
        return 1, "", "%s: %s" % (type(exc).__name__, exc)


def _app_user():
    """Service account = owner of the app tree. Same single source of truth the
    privileged runner uses (`_app_user_from_tree`): an env var is forgotten when
    a new node is installed, the directory owner is not."""
    try:
        return pwd.getpwuid(APP_DIR.stat().st_uid).pw_name
    except Exception:  # noqa: BLE001
        return "root"


# ---------------------------------------------------------------------------
# The satom -> root boundary
#
# Everything under the app tree is writable by the service account: venv/,
# .git/config, requirements.txt, app/. Executing any of it as root -- a venv
# python, `flask`, `pip`, or a `git` that reads .git/config (core.fsmonitor,
# filters, diff drivers...) -- hands root to whoever already runs as the
# service account. So the CLI never executes the tree as root: every such call
# goes through app_cmd(), and tests/test_cli_privdrop.py fails on a run() of a
# venv/git/pip command that does not.
# ---------------------------------------------------------------------------
def app_cmd(ctx, cmd):
    """``cmd`` prefixed so it runs as the owner of the app tree when we are root.

    ``runuser -m`` keeps the environment the caller built (app_env); without it
    HOME would reset to /root, which the service account cannot read. A tree
    owned by a uid with no passwd entry still drops (numerically, via setpriv)
    instead of falling back to root."""
    cmd = list(cmd)
    if os.geteuid() != 0:
        return cmd
    user = getattr(ctx, "app_user", None) or "root"
    if user != "root":
        return ["runuser", "-m", "-u", user, "--"] + cmd
    try:
        st = Path(ctx.app_dir).stat()
    except OSError:
        return cmd
    if st.st_uid == 0:
        return cmd  # a root-owned install: there is no lower account to drop to
    return ["setpriv", "--reuid=%d" % st.st_uid, "--regid=%d" % st.st_gid,
            "--clear-groups", "--"] + cmd


def _app_home(ctx):
    try:
        return pwd.getpwnam(ctx.app_user).pw_dir
    except (KeyError, TypeError):
        return str(ctx.app_dir)


def app_env(ctx, dotenv=False, git=False, home=None):
    """Environment for a command run through app_cmd().

    ``dotenv`` merges the app's .env (the venv snippets need the database URI).
    ``git`` drops GIT_* from the caller and uses the service account's HOME, so
    its own git configuration applies to its own process."""
    env = dict(os.environ)
    if git:
        env = {k: v for k, v in env.items() if not k.startswith("GIT_")}
    if dotenv:
        for k, v in ctx.env.items():
            env.setdefault(k, v)
    if home:
        env["HOME"] = home
    elif not git:
        env["HOME"] = str(ctx.app_dir)
    elif os.geteuid() == 0:
        env["HOME"] = _app_home(ctx)
    return env


def app_ids(ctx):
    """(uid, gid) of the service account, or None when that is root."""
    if getattr(ctx, "app_user", "root") != "root":
        try:
            e = pwd.getpwnam(ctx.app_user)
            return e.pw_uid, e.pw_gid
        except KeyError:
            pass
    try:
        st = Path(ctx.app_dir).stat()
    except OSError:
        return None
    return None if st.st_uid == 0 else (st.st_uid, st.st_gid)


def chown_app(ctx, path):
    """Hand a path root just created to the service account -- never through a
    symlink. The directories it lives in are the account's, so the name can be
    swapped for a link to /etc/shadow between our write and this chown."""
    ids = app_ids(ctx) if os.geteuid() == 0 else None
    if not ids:
        return False
    try:
        os.chown(path, ids[0], ids[1], follow_symlinks=False)
        return True
    except OSError:
        return False


def app_copy(ctx, src, dest):
    """Copy ``src`` to ``dest`` inside the app tree. (ok, error).

    As root the WRITE happens in a child that has already dropped to the service
    account: ``dest`` and every directory above it are that account's, so any
    path check done as root is a race it can win (swap a directory for a symlink
    and root writes wherever it points). Root only opens ``src`` -- an
    operator's file the account may not be able to read -- and hands the fd
    over."""
    src, dest = Path(src), Path(dest)
    ids = app_ids(ctx) if os.geteuid() == 0 else None
    if not ids:
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            return True, ""
        except OSError as exc:
            return False, str(exc)
    try:
        # NOFOLLOW: src may sit in a dir the account writes (clone import) -- a link
        # swapped in there would make root copy e.g. /etc/shadow into the app tree.
        src_fd = os.open(src, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as exc:
        return False, str(exc)
    rd, wr = os.pipe()
    pid = os.fork()
    if pid == 0:  # child: drop, then write
        code = 1
        try:
            os.close(rd)
            os.setgroups([])
            os.setgid(ids[1])
            os.setuid(ids[0])
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.parent / (".%s.%d.tmp" % (dest.name, os.getpid()))
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o640)
            try:
                while True:
                    chunk = os.read(src_fd, 1 << 20)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, dest)
            code = 0
        except BaseException as exc:  # noqa: BLE001
            try:
                os.write(wr, ("%s: %s" % (type(exc).__name__, exc)).encode()[:500])
            except Exception:  # noqa: BLE001
                pass
        finally:
            os._exit(code)
    os.close(wr)
    os.close(src_fd)
    msg = b""
    while True:
        b = os.read(rd, 4096)
        if not b:
            break
        msg += b
    os.close(rd)
    _, status = os.waitpid(pid, 0)
    ok = os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    return ok, ("" if ok else (msg.decode("utf-8", "replace") or "copy failed"))


class Ctx:
    """Everything a command handler needs, resolved once and cached."""

    def __init__(self, json_mode=False, quiet=False):
        self.json_mode = json_mode
        self.quiet = quiet
        self.uid = os.geteuid()
        self.is_root = (self.uid == 0)
        try:
            self.user = pwd.getpwuid(self.uid).pw_name
        except Exception:  # noqa: BLE001
            self.user = str(self.uid)
        self.host = socket.gethostname()
        self.app_dir = APP_DIR
        self.app_user = _app_user()
        # Output policy, set by main() once flags are parsed.
        self.style = None
        self._env = None
        self._role = None

    # -- environment ------------------------------------------------------
    @property
    def env(self):
        """Parsed .env, or {} when unreadable.

        `.env` is 640 root:<service account> ON PURPOSE (the app only reads it,
        so a write primitive cannot rewrite its own secrets). An operator who is
        neither root nor in that group gets {} — which must DEGRADE the affected
        commands, never crash them.
        """
        if self._env is None:
            self._env = {}
            try:
                # No link, a regular file root owns and nobody else can write:
                # .env sits in the service account's directory, which could
                # otherwise point it at any KEY=value file root can read -- and
                # these values reach processes run AS that account (app_env).
                fd = os.open(str(ENV_FILE), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as fh:
                    st_ = os.fstat(fh.fileno())
                    if (not stat.S_ISREG(st_.st_mode) or st_.st_uid != 0
                            or st_.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
                        raise OSError("%s is not root's regular file" % ENV_FILE)
                    text = fh.read(1024 * 1024).decode("utf-8", "replace")
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    self._env[k.strip()] = v.strip().strip('"').strip("'")
            except Exception:  # noqa: BLE001
                self._env = {}
        return self._env

    @property
    def env_readable(self):
        return bool(self.env)

    def db_uri(self):
        return self.env.get("SQLALCHEMY_DATABASE_URI", "")

    def db_parts(self):
        """(user, password, host, port, dbname) from the app's own URI, or None.

        Derived, never hardcoded: a fresh install uses role `satom` and whatever
        database name the URI says, while 248/249 adopted the pre-existing
        `satom` (and `fortinet` / `fortinet_mgr` on installs predating the
        2026-08 rename). A hardcoded name is how
        `scheduler_guard.sh` silently broke.
        """
        uri = self.db_uri()
        if "://" not in uri:
            return None
        try:
            tail = uri.split("://", 1)[1]
            creds, hostpart = tail.rsplit("@", 1)
            user, _, pw = creds.partition(":")
            hostport, _, dbname = hostpart.partition("/")
            host, _, port = hostport.partition(":")
            dbname = dbname.split("?")[0]
            from urllib.parse import unquote
            return (unquote(user), unquote(pw), host or "127.0.0.1",
                    port or "5432", dbname)
        except Exception:  # noqa: BLE001
            return None

    def psql(self, sql, timeout=15):
        """(rc, out, err) for a one-shot query using the APP's credentials.

        Not `runuser -u postgres`: that only works as root, which is exactly the
        bug that killed `scheduler_guard.sh` and `satom-git-publish.sh` when the
        units dropped to the service account on 2026-07-26. TCP + password works
        at every privilege level.
        """
        parts = self.db_parts()
        if not parts:
            return 1, "", "database credentials unavailable (.env unreadable as %s)" % self.user
        user, pw, host, port, dbname = parts
        env = dict(os.environ, PGPASSWORD=pw)
        return run(["psql", "-h", host, "-p", port, "-U", user, "-d", dbname,
                    "-tAc", sql], timeout=timeout, env=env)

    # -- HA role ----------------------------------------------------------
    @property
    def role(self):
        """primary | standby | unknown.

        NOT "standalone": this is derived purely from pg_is_in_recovery(), and
        a standalone node's database is not in recovery, so it reports
        "primary". There is no signal here that distinguishes a lone node from
        a cluster primary -- for that, ask whether a PEER is configured
        (cmd_checks.configured_peers). Callers that write
        `role in ("primary", "standalone")` are carrying a dead branch; they
        happen to be correct because "primary" already covers the lone node.
        """
        if self._role is None:
            rc, out, _ = self.psql(STANDBY_SQL % re.sub(
                r"[^A-Za-z0-9_.-]", "", os.environ.get("FM_NODE_NAME") or socket.gethostname()))
            if rc != 0:
                self._role = "unknown"
            elif out.strip() == "t":
                self._role = "standby"
            elif out.strip() == "f":
                self._role = "primary"
            else:
                self._role = "unknown"
        return self._role

    # -- systemd ----------------------------------------------------------
    def unit(self, alias):
        return UNITS.get(alias, alias)

    def unit_state(self, alias):
        u = self.unit(alias)
        rc, out, _ = run(["systemctl", "show", u, "--no-pager",
                          "--property=ActiveState,SubState,UnitFileState,"
                          "ExecMainStartTimestamp,NRestarts,Result"])
        d = {}
        for line in out.splitlines():
            k, _, v = line.partition("=")
            d[k] = v
        return {
            "unit": u,
            "active": d.get("ActiveState", "?"),
            "sub": d.get("SubState", "?"),
            "enabled": d.get("UnitFileState", "?"),
            "since": d.get("ExecMainStartTimestamp", "") or "-",
            "restarts": d.get("NRestarts", "0"),
            "result": d.get("Result", "-"),
        }

    def journal(self, alias, lines=30):
        rc, out, err = run(["journalctl", "-u", self.unit(alias), "-n", str(int(lines)),
                            "--no-pager", "-o", "short-iso"], timeout=30)
        return out or err

    # -- misc probes ------------------------------------------------------
    def http(self, url, timeout=6, insecure=True):
        """(code, body) using stdlib only — curl may not exist on a minimal image."""
        import ssl
        import urllib.error
        import urllib.request
        c = ssl.create_default_context()
        if insecure:
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(url, timeout=timeout, context=c) as r:
                return r.getcode(), r.read(4096).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, ""
        except Exception as exc:  # noqa: BLE001
            return 0, "%s: %s" % (type(exc).__name__, exc)

    def version(self):
        try:
            return (self.app_dir / "VERSION").read_text().strip()
        except Exception:  # noqa: BLE001
            return "unknown"

    def git_head(self):
        rc, out, _ = run(app_cmd(self, ["git", "-C", str(self.app_dir), "rev-parse",
                                        "--short", "HEAD"]),
                         env=app_env(self, git=True), cwd="/")
        return out if rc == 0 else "unknown"

    def have(self, binary):
        return shutil.which(binary) is not None
