"""High performance: two SATOM servers that share one database on a third machine.

Each server runs the same code against the same database, so "who is the primary" cannot
come from PostgreSQL as it does in an HA pair (``pg_is_in_recovery``). Here the scheduler
that holds an advisory lock in the database LEADS and writes its node name in
``ha.leader``. The other one is a standby for every rule that already exists (alerts,
updates, file copy, load balancer probe), and it reads devices while it waits
(:mod:`fleet_queue`). When the leader ends, PostgreSQL frees the lock and the other server
takes it. One database gives one lock: two leaders cannot exist.
"""
from __future__ import annotations

import os
import re
import socket

MODE = "performance"
MODES = ("standalone", "ha", MODE)
K_LEADER = "ha.leader"
#: AppSetting with the address of the next database, encrypted: the other server reads it.
K_NEXT = "ha.db_next"
#: The server that moved the database out: the local PostgreSQL of the other is a replica.
K_HOME = "ha.db_home"
LOCK_KEY = 5341544

#: True on a server that must not lead: a read-only replica, or the one that is not the
#: leader. The scripts of deploy/ carry this same text (tests/test_ha_performance.py).
STANDBY_SQL = (
    "SELECT pg_is_in_recovery() OR EXISTS (SELECT 1 FROM app_settings m, app_settings l "
    "WHERE m.key='ha.mode' AND m.value='performance' AND l.key='ha.leader' AND l.value<>'%s')")


def node_name() -> str:
    name = os.environ.get("FM_NODE_NAME") or socket.gethostname()
    return re.sub(r"[^A-Za-z0-9_.-]", "", name)


def standby_sql() -> str:
    return STANDBY_SQL % node_name()


def on() -> bool:
    from . import self_update as su
    return su.ha_mode() == MODE


def take_lead(polite: bool = False):
    """The open connection that holds the lock, or None when another scheduler has it.
    *polite*: False when the lock is free but ``ha.leader`` names the other server,
    which may only be restarting.

    The lock lives as long as the connection. PostgreSQL notices a server that lost its
    power in about 20 s (the keepalives below), not in the two hours of the default."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import NullPool
    from ..models import AppSetting, db
    conn = create_engine(
        db.engine.url, poolclass=NullPool, isolation_level="AUTOCOMMIT",
        connect_args={"connect_timeout": 5, "application_name": "satom-leader " + node_name(),
                      "keepalives_idle": 5, "keepalives_interval": 5, "keepalives_count": 3,
                      "tcp_user_timeout": 20000}).connect()
    try:
        for name, value in (("idle", 5), ("interval", 5), ("count", 3)):
            conn.execute(text("SET tcp_keepalives_%s = %d" % (name, value)))
        conn.execute(text("SET tcp_user_timeout = 20000"))
        if not conn.execute(text("SELECT pg_try_advisory_lock(%d)" % LOCK_KEY)).scalar():
            conn.close()
            return None
        # A database that another server is leaving is closed for writing (db_move): nobody
        # leads there. If the move was cut by a power loss, its own leader opens it again.
        if conn.execute(text("SHOW transaction_read_only")).scalar() == "on":
            if AppSetting.get(K_LEADER) == node_name() and not AppSetting.get(K_NEXT):
                conn.execute(text("SET default_transaction_read_only = off"))
                conn.execute(text('ALTER DATABASE "%s" RESET default_transaction_read_only' % conn.engine.url.database))
            conn.close()
            return None
        if polite and on() and AppSetting.get(K_LEADER) not in (None, "", node_name()):
            conn.close()
            return False
        if on() and AppSetting.get(K_LEADER) != node_name():
            AppSetting.set(K_LEADER, node_name())
            db.session.commit()
    except Exception:
        conn.close()
        raise
    return conn


def still_leads(conn) -> bool:
    """False without the lock, and when an administrator gave the lead to the other server."""
    from sqlalchemy import text
    try:
        return conn.execute(text(standby_sql())).scalar() is False
    except Exception:  # noqa: BLE001 - no database, no lock
        return False


def database() -> dict:
    """Where the database of this server is: ``{host, port, name, user, remote}``."""
    from ..models import db
    u = db.engine.url
    host = u.host or ""
    return {"host": host, "port": u.port or 5432, "name": u.database or "", "user": u.username or "",
            "remote": host not in ("", "localhost", "127.0.0.1", "::1")}


# -- the database on another machine -------------------------------------------

#: The characters every reader of .env agrees on (shell scripts, updater, CLI): none of
#: them has to be escaped in an address.
_SAFE = {"host": r"[A-Za-z0-9.-]{1,253}", "name": r"[A-Za-z0-9_]{1,63}", "user": r"[A-Za-z0-9_-]{1,63}",
         "password": r"[A-Za-z0-9_.~-]{12,200}"}


class Refused(ValueError):
    """Why the database cannot move, in words for the page."""


def parse(form) -> dict:
    """The form as ``{host, port, name, user, password, ca}``, checked."""
    db_ = {k: (form.get("db_" + k) or "").strip() for k in ("host", "name", "user", "password", "ca")}
    for key, what in (("host", "address"), ("name", "database name"), ("user", "user")):
        if not re.fullmatch(_SAFE[key], db_[key]):
            raise Refused("The %s is empty or has a character that is not allowed." % what)
    if not re.fullmatch(_SAFE["password"], db_["password"]):
        raise Refused("The password needs 12 characters or more: letters, digits and - _ . ~ only.")
    port = (form.get("db_port") or "5432").strip()
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise Refused("The port must be a number from 1 to 65535.")
    if db_["ca"] and "-----BEGIN CERTIFICATE-----" not in db_["ca"]:
        raise Refused("The certificate must be a PEM text (BEGIN CERTIFICATE).")
    if db_["host"].lower() in ("localhost", "127.0.0.1"):
        raise Refused("High performance needs the database on another machine.")
    return dict(db_, port=int(port))


def uri(d: dict) -> str:
    return "postgresql+psycopg://%(user)s:%(password)s@%(host)s:%(port)d/%(name)s" % d


def check(d: dict) -> list[dict]:
    """``[{level: ok|warning|error, text}]`` about a database SATOM could move to.
    Reads only."""
    import subprocess
    import tempfile
    import time
    import psycopg
    out = []

    def say(level, text_):
        out.append({"level": level, "text": text_})
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as ca:
        ca.write(d["ca"])
        ca.flush()
        tls = {"sslmode": "verify-ca", "sslrootcert": ca.name} if d["ca"] else {"sslmode": "require"}
        try:
            conn = psycopg.connect(host=d["host"], port=d["port"], dbname=d["name"], user=d["user"],
                                   password=d["password"], connect_timeout=5, autocommit=True, **tls)
        except psycopg.OperationalError as exc:
            say("error", "No connection: " + str(exc).strip().splitlines()[-1][:300])
            return out
    with conn:
        def ask(sql):
            return conn.execute(sql).fetchone()[0]
        say("ok", "Connected with TLS" + (", and its certificate is the one you gave." if d["ca"] else "."))
        if not d["ca"]:
            say("warning", "Without its certificate SATOM cannot tell this server from another one with the same address.")
        server = ask("SHOW server_version_num")
        major = int(server) // 10000
        try:
            client = int(re.search(r"(\d+)\.", subprocess.run(
                ["pg_dump", "--version"], capture_output=True, text=True, timeout=10).stdout).group(1))
        except (OSError, AttributeError, subprocess.SubprocessError):
            client = 0
        if major < 13:
            say("error", "PostgreSQL %d is too old: 13 or later." % major)
        elif client < major:
            say("error", "PostgreSQL %d there, and the backup program here is version %d: backups would fail. "
                         "Use version %d there." % (major, client, client))
        else:
            say("ok", "PostgreSQL %d." % major)
        if ask("SHOW server_encoding") != "UTF8":
            say("error", "The database does not store text as UTF8. Create it again with ENCODING 'UTF8' TEMPLATE template0.")
        if ask("SELECT pg_is_in_recovery()"):
            say("error", "It is a read-only copy of another database.")
        if ask("SELECT count(*) FROM pg_tables WHERE schemaname='public'"):
            say("error", "The database is not empty: SATOM only moves into an empty one.")
        if not ask("SELECT has_schema_privilege('public', 'CREATE')"):
            say("error", "The user may not create tables. Make it the owner of the database.")
        limit = int(ask("SHOW max_connections"))
        say("ok" if limit >= 200 else "warning", "It accepts %d connections%s." % (
            limit, "" if limit >= 200 else "; 200 or more is recommended"))
        start = time.monotonic()
        for _ in range(20):
            ask("SELECT 1")
        ms = (time.monotonic() - start) * 50
        say("ok" if ms < 5 else "warning", "It answers in %.1f ms%s." % (
            ms, "" if ms < 5 else ": pages will be slow, put it in the same network"))
    return out


def refusal(way: str) -> str:
    """Why the move cannot start on this server now, or ''."""
    from . import cluster
    from . import self_update as su
    from .. import runtime
    from ..models import AppSetting
    try:
        runtime.require("ha_promote")
    except runtime.CapabilityUnavailable:
        return "Not available in containers: point the stack at another database in its settings."
    if su.node_role() != "primary":
        return "Start it on the active server."
    if any(r.get("kind") == "db_move" and r.get("state") in ("queued", "running") for r in su.recent_updates(5)):
        return "A move is already running."
    if way == "back":
        if not on():
            return "The database is on this server already."
        home = AppSetting.get(K_HOME)
        return "" if home in (None, node_name()) else (
            "Make %s the active server first: its PostgreSQL is the one that can take the database back." % home)
    if on():
        return "The database is on another machine already."
    peers = su.peer_nodes()
    if len(peers) != 1:
        return "It needs two SATOM servers. Install the second one and add it below."
    if not cluster._probe_peer(peers[0]["host"]).get("reachable"):
        return "The second server (%s) does not answer." % peers[0]["name"]
    return ""


def request_move(way: str, by: str, target: dict | None = None, role: str | None = None) -> str:
    """Queue the move for the privileged updater; the id of the request."""
    import json
    import uuid
    from datetime import datetime
    from . import self_update as su
    from .encryption import encrypt
    uid = "dbmove-%s-%s" % (datetime.utcnow().strftime("%Y%m%d-%H%M%S"), uuid.uuid4().hex[:6])
    req = {"kind": "db_move", "id": uid, "direction": way, "requested_by": by,
           "node": su.this_node_name(), "role": role or su.node_role()}
    if target:
        req.update(uri=uri(target), ca=target["ca"])
        req["next"] = encrypt(json.dumps({"uri": req["uri"], "ca": req["ca"]}))
    su.REQ_DIR.mkdir(parents=True, exist_ok=True)
    su.STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (su.STATUS_DIR / (uid + ".json")).write_text(json.dumps({
        "id": uid, "kind": "db_move", "state": "queued", "steps": [], "requested_by": by,
        "updated_at": datetime.utcnow().isoformat() + "Z"}))
    # 0600 from the first byte: it carries the password of the database.
    tmp = su.REQ_DIR / ("." + uid + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(req))
    tmp.rename(su.REQ_DIR / (uid + ".json"))
    return uid


def follow(ask, role: str) -> str:
    """The other server moved the database: this one follows. Called on every tick of the
    reconciler; ``ask(key)`` reads a setting without the ORM. Returns the request id."""
    import json
    from . import self_update as su
    from .encryption import decrypt
    nxt = ask(K_NEXT)
    now = os.environ.get("SQLALCHEMY_DATABASE_URI", "")
    if not nxt or any(r.get("kind") == "db_move" and r.get("state") in ("queued", "running")
                      for r in su.recent_updates(5)):
        return ""
    if nxt == "local":
        return "" if "@127.0.0.1" in now or "@localhost" in now else request_move("follow", "reconciler", role=role)
    target = json.loads(decrypt(nxt))
    if target["uri"] == now or role != "standby":
        return ""
    m = re.fullmatch(r"postgresql\+psycopg://([^:]+):([^@]+)@([^:/]+):(\d+)/(\w+)", target["uri"])
    return request_move("follow", "reconciler", {
        "user": m[1], "password": m[2], "host": m[3], "port": int(m[4]), "name": m[5], "ca": target["ca"]}, role=role)


def hand_over() -> str:
    """Make the other server the active one; its name. The scheduler here sees that it
    is not the leader any more, ends, and frees the lock."""
    from . import cluster
    from . import self_update as su
    from ..models import AppSetting
    peers = su.peer_nodes()
    if not on() or su.node_role() != "primary":
        raise Refused("Start it on the active server.")
    if len(peers) != 1 or cluster._probe_peer(peers[0]["host"]).get("role") != "standby":
        raise Refused("The other server does not answer.")
    AppSetting.set(K_LEADER, peers[0]["name"])
    return peers[0]["name"]


def state() -> dict:
    """What the page shows about the database and the shared reading."""
    import json
    from ..models import AppSetting
    try:
        split = json.loads(AppSetting.get("fleet.last_split") or "{}")
    except ValueError:
        split = {}
    return {"on": on(), "db": database(), "leader": AppSetting.get(K_LEADER) or "", "split": split,
            "refuse_out": refusal("out"), "refuse_back": refusal("back")}
