#!/usr/bin/env python3
"""Automatic takeover for two SATOM servers, active and standby.   [SATOM-HA-AGENT]

Root, on both servers, standard library only. It does nothing until an administrator turns
*Automatic takeover* on (AppSetting ``ha.auto``, replicated with the database).

* The SHARED ADDRESS is always on the active server: people open one address.
* Up to three networks, each with one address per server: ``main`` (administration and the
  devices), ``ha`` (only the two servers: beats and the copy of the database) and ``users``
  (people; the shared address lives there). Only ``main`` is required.
* The servers send each other a signed beat every second, over every network they share.
* The active server that loses the main or the users network hands over when the other one
  still has it. The copy of the database uses ``ha``, then ``main``, then ``users``.
* The standby takes over when the active server is silent on all networks, answers no ping
  and no PostgreSQL connection, nobody holds the shared address, and the gateway answers
  (so it is not this server that lost the network).
* The active server that loses the other one AND the gateway stops by itself, before the
  standby starts: two active servers would each write their own database.
* A server that comes back never starts its old database: it copies the one of the active
  server and becomes the standby. PostgreSQL asks ``guard`` before it starts.

There are two servers and no third vote. If every network between them is cut while both
still reach the gateway, both could be active; the one that took over last keeps the work,
and the database of the other is saved first (``stand_down``). Hence the second network.

The web account is not trusted here. It owns SATOM's database, so the superuser never works in
it; files of PostgreSQL are written as ``postgres``, never as root; and the servers know each
other by a random key that only root and the superuser can read.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

APP = Path(os.environ.get("FM_APP_DIR", "/opt/satom"))
STATE = Path("/var/lib/satom-ha")
RUN = Path("/run/satom-ha")
ACTIVE = RUN / "active"          # gone after a reboot: then the agent decides who starts
PORT = 8444
REPL = "satom_ha"
BOOT_STANDBY, BOOT_ACTIVE, GIVE_UP = 60, 120, 90
#: Beats and gateway answers come every 1 to 2 s. To become active a server needs news this
#: new: the last news before a cut looks like a healthy network until ``dead`` has passed.
FRESH = 4
NETS = ("main", "ha", "users")
COPY_BY = ("ha", "main", "users")
TABLE = "8444"                  # routing table and rule priority of the users network
ASKED = "an administrator asked"
WORKERS = ("satom-scheduler.service", "satom-reconciler.service")


# -- the decision: no input or output, so every case has a test ------------------------

def decide(v):
    """What this server does now: take | release | fence | join | stand_down | start | hold
    | None. ``v``: role, tl, dead, peer (last beat or None), peer_age, gw_age, up, synced,
    down_for, since (seconds in this role), switch, name, newest (history number of the other
    server when it was last active), users_age (last answer of the gateway of the users)."""
    dead = v["dead"]
    peer = v["peer"] if v["peer"] and v["peer_age"] < dead else None
    gw = v["gw_age"] < FRESH
    role = v["role"]
    able = bool(peer and v["peer_age"] < FRESH and peer["role"] == "standby" and peer["synced"] and peer["gw"])
    # Never to a server that people cannot reach, unless they cannot reach this one either.
    unseen = v["users_age"] >= dead
    good = able and (peer["users"] or unseen)
    if role == "active":
        if peer and peer["role"] == "active":
            return "stand_down" if peer["tl"] > v["tl"] else None
        if good and (v["gw_age"] >= dead or v["switch"] and peer["ready"] == v["switch"]):
            return "release"
        if able and (v["down_for"] >= dead or unseen and peer["users"]):
            return "release"
        limit = dead * 0.6
        # A standby that was off already when this network failed is no danger. One that was
        # there until later is, however long ago the network failed.
        if (v["peer"] and v["peer_age"] > limit and v["gw_age"] > limit
                and v["peer_age"] - v["gw_age"] < 60):
            return "fence"
        return None
    if role == "standby":
        if peer:
            # An offer ends before its owner continues by itself (GIVE_UP): never both.
            return "take" if peer["role"] == "released" and peer["since"] < GIVE_UP - 30 else None
        seen = v["peer"] is not None or v["up"] >= BOOT_STANDBY
        return "take" if seen and gw and v["synced"] else None
    if role in ("stopped", "released", "fenced"):
        if peer and v["peer_age"] >= FRESH:
            return None
        # The other server was active after this one: its data is newer. Starting here would
        # throw that work away, and only a person may decide it.
        gw = gw and v["tl"] >= v["newest"]
        if peer:
            if peer["role"] == "active":
                return "join" if peer["tl"] >= v["tl"] else "hold" if v["since"] >= 5 else None
            if peer["role"] == "standby":
                # A standby that does not take what was released: this server continues.
                return "start" if gw and (role != "released" or v["since"] >= GIVE_UP) else None
            if peer["role"] in ("stopped", "released", "fenced"):
                mine, other = (v["tl"], v["name"]), (peer["tl"], peer["name"])
                return "start" if gw and v["since"] >= 5 and mine > other else None
            return None
        wait = {"stopped": BOOT_ACTIVE, "released": GIVE_UP, "fenced": dead}[role]
        return "start" if gw and v["since"] >= wait else None
    return None


# -- small tools -----------------------------------------------------------------------

def log(text):
    print(text, flush=True)


#: Not runuser: it writes three lines in the journal for every call, one call per second.
AS_POSTGRES = {"user": "postgres", "group": "postgres", "extra_groups": []}
#: For the login of the web account, which writes the address of that login: as ``postgres`` a
#: local socket would make it the superuser.
AS_NOBODY = {"user": "nobody", "group": pwd.getpwnam("nobody").pw_gid, "extra_groups": []}


def run(argv, timeout=30, **kw):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd="/", **kw)


def env():
    out = {}
    for line in (APP / ".env").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, val = line.split("=", 1)
            out[k.strip()] = val.strip().strip("\"'")
    return out


def derive(key, what):
    return hmac.new(key.encode(), b"satom-ha:" + what, hashlib.sha256).hexdigest()


def read_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return default


def write_json(path, data, mode):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(data))
    tmp.chmod(mode)
    tmp.replace(path)


_ADDR = [0.0, []]


def local_addresses():
    """[(interface, IPv4Interface)], read again after 2 s or when this program changed one"""
    if time.monotonic() - _ADDR[0] < 2:
        return _ADDR[1]
    out = []
    for line in run(["ip", "-o", "-4", "addr", "show"]).stdout.splitlines():
        part = line.split()
        out.append((part[1].split("@")[0], ipaddress.ip_interface(part[3])))
    _ADDR[:] = [time.monotonic(), out]
    return out


def gateway():
    m = re.search(r"default via (\S+) dev (\S+)", run(["ip", "-4", "route", "show", "default"]).stdout)
    return (m[1], m[2]) if m else (None, None)


def arp(dev, ip, announce=False, wait=1.0):
    """The MAC that has ``ip`` on this network, or None. ``announce``: tell everybody that
    it is here now. ARP and not ping: a gateway may refuse ping, never ARP."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as s:
        s.bind((dev, 0x0806))
        mac = s.getsockname()[4]
        target = socket.inet_aton(ip)
        if announce:
            source = target
        else:
            source = next((i.ip.packed for d, i in local_addresses() if d == dev), b"\0\0\0\0")
        frame = (b"\xff" * 6 + mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
                 + mac + source + b"\0" * 6 + target)
        for _ in range(3 if announce else 2):
            s.send(frame)
            end = time.monotonic() + wait / 2
            while not announce and time.monotonic() < end:
                s.settimeout(max(0.01, end - time.monotonic()))
                try:
                    got = s.recv(128)
                except OSError:
                    break
                if got[20:22] == b"\0\2" and got[28:32] == target and got[22:28] != mac:
                    return got[22:28].hex(":")
    return None


def taken(dev, ip):
    """Another machine has ``ip``. A card without a cable cannot tell: the beats, ping and
    PostgreSQL over the other networks decide."""
    try:
        return arp(dev, ip)
    except OSError:
        return None


def host_answers(ip):
    """True when the machine is alive, whatever its programs do. Without an answer about the
    answer (no ping program) it counts as alive: a takeover needs proof."""
    try:
        if run(["ping", "-c", "1", "-W", "1", ip], 5).returncode == 0:
            return True
    except (OSError, subprocess.SubprocessError):
        return True
    try:
        socket.create_connection((ip, 5432), 1).close()
        return True
    except OSError:
        return False


# -- PostgreSQL ------------------------------------------------------------------------

#: PostgreSQL refuses to follow a server whose value is higher than its own.
LIMITS = ("max_connections", "max_worker_processes", "max_wal_senders", "max_prepared_transactions",
          "max_locks_per_transaction")
#: The defaults notice a dead network after a minute; until then nothing is copied.
RECEIVER = {"wal_receiver_timeout": "5s", "wal_receiver_status_interval": "1s"}


class Postgres:
    SQL = """SELECT json_build_object(
 'recovery', r, 'lsn', (CASE WHEN r THEN coalesce(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())
                        ELSE pg_current_wal_lsn() END)::text,
 'tl', CASE WHEN r THEN greatest((SELECT timeline_id FROM pg_control_checkpoint()),
                                 (SELECT received_tli FROM pg_stat_wal_receiver))
       ELSE ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::int END,
 'receiving', coalesce((SELECT status = 'streaming' FROM pg_stat_wal_receiver), false),
 'limits', (SELECT json_object_agg(name, setting::int) FROM pg_settings WHERE name IN ('max_connections',
   'max_worker_processes', 'max_wal_senders', 'max_prepared_transactions', 'max_locks_per_transaction')),
 'dir', current_setting('data_directory'), 'hba', current_setting('hba_file'))
FROM pg_is_in_recovery() r"""
    #: No password in the log, and no function of somebody else in place of a built-in one.
    QUIET = "-c search_path=pg_catalog -c log_statement=none -c log_min_duration_statement=-1 -c log_min_error_statement=panic"
    key = ""

    def __init__(self, layout):
        etc = sorted(Path("/etc/postgresql").glob("*/main")) if Path("/etc/postgresql").is_dir() else []
        self.version = etc[-1].parent.name if etc else ""
        self.unit = "postgresql@%s-main.service" % self.version if etc else "postgresql.service"
        self.bin = "/usr/lib/postgresql/%s/bin/" % self.version if etc else ""
        self.dir = layout.get("dir") or ("/var/lib/postgresql/%s/main" % self.version if etc else "")
        self.hba = layout.get("hba") or ""
        self.saved_limits = layout.get("limits") or {}

    @staticmethod
    def app_login():
        u = urlsplit(env()["SQLALCHEMY_DATABASE_URI"])
        return dict(os.environ, PGHOST=u.hostname or "", PGPORT=str(u.port or 5432), PGUSER=unquote(u.username or ""),
                    PGPASSWORD=unquote(u.password or ""), PGDATABASE=u.path.strip("/"))

    def psql(self, sql, timeout=5, app=False):
        """The superuser works in the database ``postgres``. In SATOM's own one the web account
        can put a function behind any table, so there the login is the one of the web account."""
        login = self.app_login() if app else dict(os.environ, PGDATABASE="postgres", PGOPTIONS=self.QUIET)
        # On standard input: everybody on this server can read the arguments of a program.
        r = run(["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-f", "-"], timeout, input=sql + ";", env=login,
                **(AS_NOBODY if app else AS_POSTGRES))
        if r.returncode:
            raise RuntimeError((r.stderr or "psql failed").strip()[-300:])
        return r.stdout.strip()

    def files(self, script, *args, timeout=60, **kw):
        """File work in the directories of PostgreSQL. Not as root: their owner could have put a
        link there."""
        r = run(["sh", "-euc", script, "sh", *map(str, args)], timeout, **kw, **AS_POSTGRES)
        if r.returncode:
            raise RuntimeError((r.stderr or "no access to the files of PostgreSQL").strip()[-300:])
        return r.stdout

    def read_key(self, make):
        """The key of the pair. The active server makes it, the copy of the database carries it."""
        if self.psql("SELECT to_regclass('satom_ha.key') IS NULL") == "t":
            if not make:
                return ""
            self.psql("BEGIN; CREATE SCHEMA satom_ha; CREATE TABLE satom_ha.key (k text); "
                      "INSERT INTO satom_ha.key VALUES ('%s'); COMMIT" % secrets.token_hex(32))
        return self.psql("SELECT k FROM satom_ha.key")

    def state(self):
        """The row above, or None when PostgreSQL does not answer."""
        try:
            d = json.loads(self.psql(self.SQL))
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            return None
        self.dir, self.hba, self.saved_limits = d["dir"], d["hba"], d["limits"]
        try:
            d["setting"] = json.loads(self.psql("SELECT coalesce(json_object_agg(key, left(value, 2000)), '{}') FROM "
                                                "app_settings WHERE key IN ('ha.auto', 'ha.mode', 'ha.switch')", app=True))
            if not isinstance(d["setting"], dict):
                raise ValueError
        except (RuntimeError, ValueError, OSError, KeyError, subprocess.SubprocessError):
            d["setting"] = None         # not the same as "off": what was known stays
        return d

    def control(self, field):
        out = run([self.bin + "pg_controldata", self.dir], env=dict(os.environ, LC_ALL="C"), **AS_POSTGRES).stdout
        m = re.search("^" + re.escape(field) + r":\s+(.+)$", out, re.M)
        return m[1].strip() if m else ""

    def timeline(self):
        return int(self.control("Latest checkpoint's TimeLineID") or 0)

    def is_replica(self):
        return os.path.exists(os.path.join(self.dir, "standby.signal"))

    def start(self):
        run(["systemctl", "reset-failed", self.unit])
        run(["systemctl", "start", self.unit], 300)

    def stop(self, at_once=False):
        """*at_once*: without the network a normal stop waits a minute for the standby, and
        the standby does not wait for us. PostgreSQL repairs itself at the next start."""
        if at_once:
            run([self.bin + "pg_ctl", "-D", self.dir, "-m", "immediate", "-w", "-t", "4", "stop"], 10, **AS_POSTGRES)
        run(["systemctl", "stop", self.unit], 300)
        if run(["systemctl", "is-active", self.unit]).stdout.strip() in ("active", "deactivating"):
            raise RuntimeError("PostgreSQL did not stop")

    def prepare(self, peers):
        """Let the other server copy from this one. Every step only adds what is missing."""
        if not self.hba:
            return
        text = self.files('cat "$1"', self.hba)
        want = ["hostssl replication %s %s/32 scram-sha-256" % (REPL, ip) for ip in peers]
        kept = [x for x in text.splitlines() if not x.startswith("hostssl replication %s " % REPL)]
        if [x for x in text.splitlines() if x not in kept] != want:
            self.files('cat > "$1"', self.hba, input="\n".join(kept + want) + "\n")
            self.psql("SELECT pg_reload_conf()")

    def prepare_active(self):
        self.psql("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='%s') "
                  "THEN CREATE ROLE %s; END IF; END $$; ALTER ROLE %s REPLICATION LOGIN PASSWORD '%s'"
                  % (REPL, REPL, REPL, derive(self.key, b"replication")))
        # No slot: one for a server that stays off fills the disk. A standby that falls
        # further behind than this copies the database again.
        if self.psql("SELECT setting::int >= 1024 FROM pg_settings WHERE name='wal_keep_size'") != "t":
            self.psql("ALTER SYSTEM SET wal_keep_size = '1GB'")
            self.psql("SELECT pg_reload_conf()")

    def point(self, sources):
        """A standby that runs: copy over the networks of the setting, in their order."""
        want = self.conninfo(sources)
        if self.psql("SELECT current_setting('primary_conninfo')") == want:
            return
        for k, val in dict(RECEIVER, primary_conninfo=want).items():
            self.psql("ALTER SYSTEM SET %s = '%s'" % (k, val))
        self.psql("SELECT pg_reload_conf()")

    def copies(self, wanted, wait=12):
        """The other server receives our data now. A connection that died with its network is
        ended: PostgreSQL would wait a minute for it before it stops."""
        seen, end = {}, time.monotonic() + wait
        while time.monotonic() < end and wanted():
            try:
                now = json.loads(self.psql("SELECT coalesce(json_object_agg(pid, reply_time), '{}') "
                                           "FROM pg_stat_replication WHERE state = 'streaming'"))
                alive = [p for p, at in now.items() if seen.setdefault(p, at) != at]
                if alive:
                    self.psql("SELECT pg_terminate_backend(pid) FROM pg_stat_replication WHERE pid NOT IN (%s)"
                              % ",".join(str(int(p)) for p in alive))
                    return True
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                return False
            time.sleep(0.4)
        return False

    def follow(self, sources, limits, where=None):
        """Settings that make this data directory a copy of the other server."""
        d = where or self.dir
        lines = [x for x in self.files('cat "$1/postgresql.auto.conf"', d).splitlines()
                 if not re.match(r"\s*(primary_conninfo|primary_slot_name|%s)\b" % "|".join((*LIMITS, *RECEIVER)), x)]
        mine = self.saved_limits
        lines += ["%s = %d" % (k, max(int(limits[k]), int(mine.get(k, 0)))) for k in LIMITS if k in limits]
        lines += ["%s = '%s'" % x for x in dict(RECEIVER, primary_conninfo=self.conninfo(sources)).items()]
        self.files('umask 077; cat > "$1/postgresql.auto.conf"; touch "$1/standby.signal"', d, input="\n".join(lines) + "\n")

    def conninfo(self, sources):
        """The password goes in a file: PostgreSQL writes this line in its log when it changes."""
        secret = self.dir + ".pass"
        self.files('umask 077; cat > "$1.new"; mv "$1.new" "$1"', secret,
                   input="*:*:*:%s:%s\n" % (REPL, derive(self.key, b"replication")))
        # channel_binding: the other side proves that it knows the password too, so no
        # certificate has to be exchanged to trust it.
        return ("host=%s port=5432 connect_timeout=3 user=%s sslmode=require channel_binding=require "
                "application_name=%s passfile=%s") % (",".join(sources), REPL, re.sub(
                    r"[^A-Za-z0-9_.-]", "", socket.gethostname()), secret)

    def copy_from(self, sources, limits):
        """A new copy of the database of the other server in place of the local one.
        shortcut: always a full copy, pg_rewind when databases of many GB make it slow."""
        old, new = Path(self.dir), Path(self.dir + ".join")
        if old.is_symlink() or os.path.ismount(old):
            raise RuntimeError("%s is a mount point: copy the database by hand" % old)
        self.files('rm -rf "$1"', new, timeout=600)
        size = int(self.files('du -sk "$1"', old, timeout=600).split()[0]) * 1024
        if shutil.disk_usage(old.parent).free < size * 1.3 + (1 << 30):
            raise RuntimeError("not enough free disk for a copy of the database")
        r = run([self.bin + "pg_basebackup", "-D", str(new), "-X", "stream", "-c", "fast",
                 "-d", self.conninfo(sources)], 6 * 3600, **AS_POSTGRES)
        if r.returncode:
            self.files('rm -rf "$1"', new, timeout=600)
            raise RuntimeError("pg_basebackup: " + r.stderr.strip()[-300:])
        # The settings stay the ones of this server: some of them are commands. (SUSE and Red
        # Hat keep all of them in this directory, with the TLS key; Debian only postgresql.auto.conf.)
        self.files('cp "$1"/*.conf "$2"/; for d in conf.d satomssl; do if [ -d "$1/$d" ]; then '
                   'rm -rf "$2/$d"; cp -a "$1/$d" "$2/$d"; fi; done', old, new)
        self.follow(sources, limits, str(new))
        self.files('rm -rf "$1.old"; mv "$1" "$1.old"; mv "$2" "$1"', old, new, timeout=600)
        if shutil.which("restorecon"):
            run(["restorecon", "-R", self.dir], 600)
        self.files('rm -rf "$1.old"', old, timeout=600)


# -- the agent -------------------------------------------------------------------------

def parse(raw):
    """The setting as ``{on, vip, links: {server: {network: address}}, gateway, dead}``, or
    None. The web account can write it: every value is checked again before root uses it."""
    try:
        d = json.loads(raw or "")
        links = {str(n): {k: str(ipaddress.IPv4Address(ips[k])) for k in NETS if ips.get(k)}
                 for n, ips in d["links"].items()}
        a, b = links.values()
        vip = str(ipaddress.IPv4Address(d["vip"]))
        gate = str(ipaddress.IPv4Address(d["gateway"])) if d.get("gateway") else ""
        every = [*a.values(), *b.values(), vip, gate]
        ok = (all(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", n) for n in links) and len(set(every)) == len(every)
              and a.keys() == b.keys() and "main" in a and ("users" in a) == bool(gate))
        return {"on": bool(d["on"]), "vip": vip, "links": links, "gateway": gate,
                "dead": min(60, max(5, int(d["dead"])))} if ok else None
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return None


class Agent:
    def __init__(self):
        for d, mode in ((STATE, 0o700), (RUN, 0o755)):
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(mode)
        self.saved = read_json(STATE / "state.json", {})
        self.pg = Postgres(self.saved.get("layout", {}))
        self.pg.key = self.saved.get("key", "")
        self.cfg = parse(json.dumps(self.saved.get("cfg")))
        self.role, self.role_at = "starting", time.monotonic()
        self.tl, self.synced, self.ready, self.switch = 0, False, "", ""
        self.peer, self.peer_at, self.link_at = None, None, {}
        self.gw_at = self.users_at = self.started = time.monotonic()
        self.net_done, self.net_at, self.guarded, self.pointed = None, 0.0, True, None
        self.pg_at = time.monotonic()
        self.clean, self.fault, self.prepared, self.retry = False, "", 0.0, 0.0
        self.broken_since = None
        self.sent = int(time.time() * 1000)
        self.sock = None

    # which server am I, and where is the other
    def sides(self):
        mine = {str(i.ip) for _, i in local_addresses()}
        for name, ips in self.cfg["links"].items():
            if mine & set(ips.values()):
                other = next(n for n in self.cfg["links"] if n != name)
                return name, ips, other, self.cfg["links"][other]
        raise RuntimeError("none of the addresses of the setting is on this server")

    def set_role(self, role):
        if role != self.role:
            log("role: %s -> %s" % (self.role, role))
            self.role, self.role_at = role, time.monotonic()
            self.beat()

    # -- beats
    def open(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", PORT))
        for loop in (self.send_loop, self.receive_loop, self.gateway_loop, self.users_loop, self.status_loop):
            threading.Thread(target=loop, daemon=True).start()

    def beat(self):
        if not (self.cfg and self.cfg["on"] and self.sock and self.pg.key):
            return
        try:
            self.sent = max(self.sent + 1, int(time.time() * 1000))
            body = json.dumps({"name": self.me, "t": self.sent, "role": self.role, "tl": self.tl, "ready": self.ready,
                               "since": time.monotonic() - self.role_at, "heard": self.saved.get("last", 0),
                               "synced": self.synced, "gw": time.monotonic() - self.gw_at < FRESH,
                               "users": time.monotonic() - self.users_at < FRESH,
                               "lsn": getattr(self, "lsn", ""), "limits": self.pg.saved_limits}).encode()
            data = self.sign(body) + body
            for ip in self.theirs.values():
                try:
                    self.sock.sendto(data, (ip, PORT))
                except OSError:
                    pass            # that network is down: the other one carries the beat
        except AttributeError:
            pass                    # before sides() ran once

    def send_loop(self):
        while True:
            self.beat()
            time.sleep(1)

    def sign(self, body):
        return hmac.new(derive(self.pg.key, b"beat").encode(), body, hashlib.sha256).hexdigest().encode()

    def receive_loop(self):
        while True:
            try:
                data, (ip, _) = self.sock.recvfrom(4096)
                good = self.pg.key and hmac.compare_digest(data[:64], self.sign(data[64:]))
                b = json.loads(data[64:]) if good else None
                last = self.saved.get("last", 0)
                # The same beat comes over every network. An older one is a replay, and so is a
                # second copy of the last one: it must not keep a dead server alive.
                if not b or b["name"] == self.me or b["t"] < last or abs(b["t"] / 1000 - time.time()) > 600:
                    continue
                # "Released" opens the takeover without more questions: it counts only from a
                # server that heard this one just now, not when somebody held the beat back.
                if b["role"] == "released" and self.sent - int(b["heard"]) > FRESH * 1000:
                    continue
                self.link_at[ip] = time.monotonic()
                if b["t"] == last:
                    continue
                self.saved["last"], self.peer_at = b["t"], time.monotonic()
                if b["role"] == "active":
                    self.saved["newest"] = max(self.saved.get("newest", 0), int(b["tl"]))
                self.peer = b
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                time.sleep(0.05)

    def gateway_loop(self):
        while True:
            try:
                ip, dev = gateway()
                if ip and arp(dev, ip):
                    self.gw_at = time.monotonic()
            except OSError:
                pass
            time.sleep(1)

    def users_loop(self):
        while True:
            try:
                ours = self.mine.get("users")
                if not ours or arp(self.dev_of(ours), self.cfg["gateway"]):
                    self.users_at = time.monotonic()
            except (OSError, AttributeError, TypeError):
                pass                # no cable, or before the setting was read
            time.sleep(1)

    @staticmethod
    def dev_of(ip):
        return next((d for d, i in local_addresses() if str(i.ip) == ip), None)

    def users_net(self, on):
        """Answers to people leave by the network they came from (the default route belongs to
        ``main``). Only the other server reaches the beats, and the database in that network."""
        ours = self.mine.get("users") if on else None
        dev = self.dev_of(ours) if ours else None
        want = {ours, self.cfg["vip"]} if dev else set()
        have = set(re.findall(r"^%s:\s+from (\S+) lookup" % TABLE, run(["ip", "-4", "rule", "show"]).stdout, re.M))
        for verb, ips in (("del", have - want), ("add", want - have)):
            for ip in ips:
                run(["ip", "-4", "rule", verb, "from", ip, "table", TABLE, "priority", TABLE])
        if dev:
            net = next(i.network for _, i in local_addresses() if str(i.ip) == ours)
            run(["ip", "-4", "route", "replace", str(net), "dev", dev, "src", ours, "table", TABLE])
            run(["ip", "-4", "route", "replace", "default", "via", self.cfg["gateway"], "dev", dev, "table", TABLE])
        rules = "table inet satom_ha\ndelete table inet satom_ha\n"
        if on:
            rules += ('table inet satom_ha {\nchain input {\ntype filter hook input priority -10;\n'
                      'ip saddr { %s } accept\nudp dport %d drop\n' % (", ".join(self.theirs.values()), PORT))
            rules += 'iifname "%s" tcp dport 5432 drop\n' % dev if dev else ""
            rules += "}\n}\n"
        try:
            there = not on or run(["nft", "list", "table", "inet", "satom_ha"]).returncode == 0
            if rules != self.net_done or not there:
                r = run(["nft", "-f", "-"], input=rules)
                self.guarded = r.returncode == 0 or not on
                if not self.guarded:
                    log("its ports stay open: %s" % r.stderr.strip()[:300])
                self.net_done = rules
        except FileNotFoundError:
            self.guarded, self.net_done = not on, rules

    # -- the shared address
    def vip_dev(self, held=False):
        vip = ipaddress.IPv4Address(self.cfg["vip"])
        for dev, i in local_addresses():
            if (i.ip == vip) if held else (vip in i.network and i.network.prefixlen < 32):
                return dev
        return None

    def take_vip(self):
        if self.vip_dev(held=True):
            return
        dev = self.vip_dev()
        if not dev:
            self.fault = "No network of this server contains the shared address %s." % self.cfg["vip"]
            return
        other = taken(dev, self.cfg["vip"])
        if other:
            self.fault = "Another machine (%s) has the shared address %s." % (other, self.cfg["vip"])
            return
        run(["ip", "addr", "add", self.cfg["vip"] + "/32", "dev", dev])
        _ADDR[0] = 0.0
        try:
            arp(dev, self.cfg["vip"], announce=True)
        except OSError as exc:
            log("the shared address is not announced: %s" % exc)
        log("shared address %s is here (%s)" % (self.cfg["vip"], dev))

    def drop_vip(self):
        dev = self.vip_dev(held=True) if self.cfg else None
        if dev:
            _ADDR[0] = 0.0
            # Tell the browsers now: a request on a connection that disappears waits for ever.
            run(["ss", "-K", "src", self.cfg["vip"]])
            run(["ip", "addr", "del", self.cfg["vip"] + "/32", "dev", dev])
            log("shared address released")

    # -- actions
    def note(self, kind, text):
        """The last changes, for the page; also in the database, where both servers see them."""
        row = {"at": int(time.time()), "node": self.me, "kind": kind, "text": text}
        log("%s: %s" % (kind, text))
        self.saved["events"] = (self.saved.get("events", []) + [row])[-20:]
        self.save()

    def save(self):
        write_json(STATE / "state.json", self.saved, 0o600)

    def units(self, verb):
        run(["systemctl", verb, *WORKERS], 300)

    def rest(self, seconds):
        """The workers stop. One that waits for a device of a dead network can need minutes, and
        the other server waits for us: after *seconds* it loses its database."""
        run(["systemctl", "stop", "--no-block", *WORKERS])
        end = time.monotonic() + seconds
        while time.monotonic() < end and {"active", "deactivating"} & set(
                run(["systemctl", "is-active", *WORKERS]).stdout.split()):
            time.sleep(0.3)

    def quiet(self, cut=False):
        """Nothing here writes or is served any more. The address and the database first.
        *cut*: the other server does not receive our last data."""
        self.set_role("stopping")
        self.drop_vip()
        ACTIVE.unlink(missing_ok=True)
        if not cut:
            self.rest(3)
        self.pg.stop(cut)
        if cut:
            self.rest(3)
        self.tl = self.pg.timeline() or self.tl
        # What the standby waits for before it starts: nothing more can reach it after a cut.
        self.lsn = "0/0" if cut else self.pg.control("Latest checkpoint location")
        self.clean = not cut

    def take(self, why):
        t = time.monotonic()
        released = self.peer and self.peer["role"] == "released"
        if released:            # everything the other one wrote, before the first write here
            end = time.monotonic() + 10
            while time.monotonic() < end and self.pg.psql(
                    "SELECT coalesce(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()) >= '%s'::pg_lsn"
                    % re.sub(r"[^0-9A-F/]", "", self.peer["lsn"])) != "t":
                time.sleep(0.3)
        else:
            dev = self.vip_dev()
            tests = [threading.Thread(target=lambda ip=ip: alive.append(ip) if host_answers(ip) else None)
                     for ip in self.theirs.values()]
            alive = [self.cfg["vip"]] if not dev or taken(dev, self.cfg["vip"]) else []
            for x in tests:
                x.start()
            for x in tests:
                x.join()
            if alive:
                self.fault = ("The other server sends no signal but %s still answers: SATOM does not take over by "
                              "itself. Look at the other server." % alive[0])
                return
            if time.monotonic() - self.peer_time() < self.cfg["dead"]:
                return          # it spoke while we looked
        self.set_role("promoting")
        ACTIVE.touch()
        if self.pg.psql("SELECT pg_promote(true, 60)", 70) != "t":
            ACTIVE.unlink(missing_ok=True)
            raise RuntimeError("PostgreSQL was not promoted in 60 s")
        self.tl = self.pg.state()["tl"]     # before the first beat as active: the other one compares it
        self.fault = ""
        self.take_vip()
        self.set_role("active")
        self.units("restart")
        run(["systemctl", "start", "satom.service"])
        self.pg.psql("UPDATE app_settings SET value='' WHERE key='ha.switch'", app=True)
        self.prepared = 0
        self.note("take", "%s is the active server (%s, %.0f s)." % (self.me, why, time.monotonic() - t))

    def start(self, why):
        """This database continues as the active one."""
        others = [] if self.fresh() else [ip for ip in self.theirs.values() if host_answers(ip)]
        dev = self.vip_dev()
        if others or not dev or taken(dev, self.cfg["vip"]):
            self.fault = "This server does not start as the active one: the other one may be active."
            return
        before = self.role
        self.set_role("promoting")          # said before it is done: the other one waits
        time.sleep(1.5)
        if self.fresh() and self.peer["role"] in ("active", "promoting"):
            self.set_role(before)
            return
        ACTIVE.touch()
        self.pg.start()
        s = self.pg.state()
        if not s:
            ACTIVE.unlink(missing_ok=True)
            self.fault = "PostgreSQL does not start on this server."
            self.set_role(before)
            return
        self.tl = s["tl"]
        self.fault = ""
        self.take_vip()
        self.set_role("active")
        self.units("restart")
        run(["systemctl", "restart", "satom.service"])
        self.note("start", "%s is the active server (%s)." % (self.me, why))

    def release(self, why):
        # People still work here while the jobs end and the copy finds a network that is alive.
        if why == ASKED:
            self.rest(30)
        copied = self.pg.copies(lambda: time.monotonic() - self.peer_time() < FRESH and self.peer["role"] == "standby")
        if not copied and why == ASKED:
            self.units("start")
            self.fault = "%s does not receive the data now: the switch waits." % self.other
            return
        self.fault = ""
        self.note("release", "%s hands over (%s)%s." % (
            self.me, why, "" if copied else "; its last seconds of data were not copied"))
        self.quiet(not copied)
        self.set_role("released")

    def fence(self, why):
        self.note("fence", "%s stops: %s." % (self.me, why))
        self.quiet(True)
        self.set_role("fenced")

    def stand_down(self, why):
        """Two active servers. This one is older: save its database, then follow the other."""
        self.drop_vip()
        dump = STATE / time.strftime("two-active-%Y%m%d-%H%M%S.dump")
        with open(os.open(dump, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
            r = subprocess.run([self.pg.bin + "pg_dump", "-Fc"], stdout=fh, stderr=subprocess.PIPE,
                               cwd="/", env=self.pg.app_login(), **AS_NOBODY)
        if r.returncode:
            dump.unlink()
        for old in sorted(STATE.glob("two-active-*.dump"))[:-2]:
            old.unlink(missing_ok=True)
        if r.returncode:
            self.hold("its database could not be saved: " + r.stderr.decode()[-200:])
            return
        self.note("stand_down", "Both servers were active. %s stops; its database is saved in %s." % (self.me, dump))
        self.quiet()
        self.join(why)

    def hold(self, why):
        self.quiet()
        self.saved["held"] = why
        self.set_role("held")
        self.fault = "%s is stopped: %s" % (self.me, why)
        self.note("hold", self.fault)

    def join(self, why):
        """Become the standby of the other server."""
        t = time.monotonic()
        self.set_role("joining")
        sources, limits = self.alive(), self.peer["limits"]
        clean, self.clean = self.clean, False
        self.drop_vip()
        self.units("stop")
        ACTIVE.unlink(missing_ok=True)
        self.pg.stop()
        how = "the whole database was copied"
        if clean or self.pg.is_replica():
            self.pg.follow(sources, limits)
            self.pg.start()
            if self.streams(25):
                how = "only the new data was copied"
            else:
                self.pg.stop()
                clean = None
        if not clean and how.startswith("the whole"):
            self.pg.copy_from(sources, limits)
            self.pg.start()
            if not self.streams(60):
                raise RuntimeError("the copy does not receive data from %s" % self.other)
        try:                     # slots of the time when this was the active server keep WAL for ever
            self.pg.psql("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE NOT active")
        except RuntimeError as exc:
            log(str(exc))
        self.fault = ""
        self.saved.pop("give_up", None)
        self.set_role("standby")
        self.units("restart")
        run(["systemctl", "restart", "satom.service"])
        run(["systemctl", "start", "--no-block", "satom-ha-datasync.service"])
        self.note("join", "%s is the standby (%s, %.0f s): %s." % (self.me, why, time.monotonic() - t, how))

    def streams(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            s = self.pg.state()
            if s and s["receiving"]:
                return True
            if not s and run(["systemctl", "is-active", self.pg.unit]).stdout.strip() == "failed":
                return False
            time.sleep(1)
        return False

    # -- one step
    def peer_time(self):
        return self.peer_at if self.peer_at is not None else self.started

    def fresh(self):
        return self.peer if self.peer and time.monotonic() - self.peer_time() < self.cfg["dead"] else None

    def alive(self):
        """Addresses of the other server to copy from: the networks that carry its beats now."""
        now = time.monotonic()
        return [ip for ip in self.sources if now - self.link_at.get(ip, -99) < FRESH] or self.sources

    def look(self):
        """PostgreSQL and the setting, into the fields above."""
        now = time.monotonic()
        s = self.pg.state()
        if s:
            self.pg_at = now
            self.lsn, self.tl = s["lsn"], s["tl"]
            # Only the pair mode: High performance has its own rule (ha_perf.py).
            known = s["setting"]
            cfg = self.cfg if known is None else parse(known.get("ha.auto")) if known.get("ha.mode") == "ha" else None
            if cfg != self.cfg:
                if self.cfg:
                    self.drop_vip()
                    self.users_net(False)
                log("setting: %s" % json.dumps(cfg))
                self.cfg, self.prepared, self.net_at, self.fault = cfg, 0, 0, ""
            self.saved.update(cfg=self.cfg, layout={
                "dir": self.pg.dir, "hba": self.pg.hba, "limits": self.pg.saved_limits})
            self.switch = str((known or {}).get("ha.switch") or "")[:64]
        if not (self.cfg and self.cfg["on"]):
            self.role = "off"
            if self.net_done is None:       # what an agent that was killed left behind
                self.users_net(False)
            return s
        self.me, self.mine, self.other, self.theirs = self.sides()
        self.sources = [self.theirs[k] for k in COPY_BY if k in self.theirs]
        if s:
            self.set_role("standby" if s["recovery"] else "active")
            if s["recovery"]:
                peer = self.fresh()
                if s["receiving"]:
                    self.saved["synced"] = time.time()
                if peer:
                    self.saved["peer"] = time.time()
                self.synced = self.saved.get("synced", 0) >= self.saved.get("peer", 0) - 30
            else:
                self.synced = False
                ACTIVE.touch()
        elif self.role in ("starting", "off", "active", "standby"):
            if self.pg.is_replica():
                self.set_role("standby")
            elif self.saved.get("held"):
                self.set_role("held")
                self.fault = "%s is stopped: %s" % (self.me, self.saved["held"])
            elif not ACTIVE.exists():
                # 0 = an administrator gave this copy up: any other one is better.
                self.tl = 0 if self.saved.get("give_up") else self.pg.timeline()
                self.set_role("stopped")
        return s

    def why(self, action):
        if action == "take" and self.fresh():
            return "the other one handed over"
        if action == "release":
            now, dead = time.monotonic(), self.cfg["dead"]
            return ("its database does not answer" if now - self.pg_at >= dead
                    else "it lost the main network" if now - self.gw_at >= dead
                    else "it lost the network of the users" if now - self.users_at >= dead else ASKED)
        return {"take": "%s does not answer" % self.other, "fence": "it lost the other server and the gateway",
                "start": "no other server is active"}.get(action, "%s is active" % self.other)

    def step(self):
        s = self.look()
        if self.role == "off":
            return
        now = time.monotonic()
        peer = self.fresh()
        if s and (now - self.prepared > 300 or not self.pg.key):
            self.pg.key = self.saved["key"] = self.pg.read_key(self.role == "active") or self.pg.key
        if s and self.pg.key and now - self.prepared > 300:
            self.pg.prepare(self.sources)
            if self.role == "active":
                self.pg.prepare_active()
                self.prepared = now
            else:
                self.prepared, self.pointed = now, None
        if s and self.role == "standby" and self.pg.key and peer and peer["role"] == "active":
            # PostgreSQL waits minutes for a dead network when it connects again; the beats
            # know in seconds which ones are alive.
            sources = self.alive()
            if sources != self.pointed:
                self.pg.point(sources)
                self.pointed = sources
        if now - self.net_at > 5:
            self.users_net(True)
            self.net_at = now
        if self.role == "active" and s:
            self.take_vip()
        elif self.role != "active":
            self.drop_vip()
        if self.role == "standby" and self.switch and self.switch != self.ready:
            # An administrator wants to change servers: fetch the newest files first.
            run(["systemctl", "start", "satom-ha-datasync.service"], 300)
            self.ready = self.switch
            self.beat()
        if not s and self.role in ("active", "standby") and now - self.retry > 20:
            self.retry = now
            self.pg.start()
        # A standby that lost its source for good (too far behind, another history) or that
        # does not start: after a minute it gets a new copy.
        bad = bool(self.role == "standby" and not (s and s["receiving"]) and peer and peer["role"] == "active")
        self.broken_since = (self.broken_since or now) if bad else None
        if self.role == "standby" and s and s["receiving"] and self.fault:
            self.fault = ""             # an attempt that failed halfway; PostgreSQL made it
            self.units("start")
            self.note("join", "%s is the standby again." % self.me)
        action = decide({"role": self.role, "tl": self.tl, "dead": self.cfg["dead"], "peer": self.peer,
                         "peer_age": now - self.peer_time(), "gw_age": now - self.gw_at, "up": now - self.started,
                         "synced": self.synced, "down_for": now - self.pg_at, "since": now - self.role_at,
                         "users_age": now - self.users_at, "switch": self.switch, "name": self.me, "newest": self.saved.get("newest", 0)})
        if (not action and self.role in ("stopped", "fenced", "released") and not peer
                and self.tl < self.saved.get("newest", 0)):
            self.fault = ("%s does not start: %s was active later and has newer data. Turn it on, or decide on this "
                          "server with: satom-ha-agent use-this-database" % (self.me, self.other))
        if not action and bad and now - self.broken_since > 60:
            action, self.broken_since = "join", None
        if action == "hold":
            self.hold("its database is newer than the one of %s, which is active. Decide which one stays." % self.other)
        elif action:
            getattr(self, action)(self.why(action))
        elif peer and self.fault.startswith("The other server sends no signal"):
            self.fault = ""
        elif self.role == "active" and peer and peer["role"] == "active":
            self.fault = "Both servers are active with the same history. Stop one of them by hand."

    def status_loop(self):
        while True:
            try:
                self.status()
            except Exception as exc:  # noqa: BLE001 - only the page reads it
                log("status: %s" % exc)
            time.sleep(1)

    def status(self):
        now = time.monotonic()
        on = bool(self.cfg and self.cfg["on"])
        d = {"at": int(time.time()), "on": on, "role": self.role, "fault": self.fault,
             "events": self.saved.get("events", [])}
        if on and hasattr(self, "me"):
            d.update(node=self.me, other=self.other, vip=self.cfg["vip"], dead=self.cfg["dead"],
                     vip_here=bool(self.vip_dev(held=True)), gateway=now - self.gw_at < self.cfg["dead"],
                     peer_role=self.peer["role"] if self.fresh() else None, synced=self.synced or bool(
                         self.fresh() and self.peer["synced"]),
                     users=now - self.users_at < self.cfg["dead"], guarded=self.guarded,
                     peer_users=bool(self.fresh() and self.peer["users"]),
                     links=[{"net": k, "mine": a, "other": self.theirs[k],
                             "ok": now - self.link_at.get(self.theirs[k], -99) < 5} for k, a in self.mine.items()])
        write_json(RUN / "status.json", d, 0o644)

    def main(self):
        self.open()
        saved_at = 0.0
        while True:
            begin = time.monotonic()
            try:
                self.step()
            except Exception as exc:  # noqa: BLE001 - the agent must go on watching
                self.fault = str(exc)[:300]
                log("error in %s: %s: %s" % (self.role, type(exc).__name__, exc))
                if self.role in ("joining", "promoting", "stopping"):
                    self.role = "starting"          # look() finds out what is there; tried again
                    time.sleep(20)
            if time.monotonic() - saved_at > 10:
                try:
                    self.save()
                except OSError as exc:
                    log("state: %s" % exc)
                saved_at = time.monotonic()
            idle = self.role == "off"
            time.sleep(max(0.2, (5 if idle else 1) - (time.monotonic() - begin)))


def guard():
    """Before PostgreSQL starts. 1 = not now: with automatic takeover on, a database that was
    active starts only after the agent has asked the other server."""
    saved = read_json(STATE / "state.json", {})
    cfg = parse(json.dumps(saved.get("cfg")))
    if not (cfg and cfg["on"]) or ACTIVE.exists() or Postgres(saved.get("layout", {})).is_replica():
        return 0
    log("satom-ha: the agent starts this database when the other server is not active")
    return 1


if __name__ == "__main__":
    pwd.getpwnam("postgres")
    if sys.argv[1:] == ["guard"]:
        sys.exit(guard())
    if sys.argv[1:] in (["give-up-database"], ["use-this-database"]):       # a person decided
        run(["systemctl", "stop", "satom-ha-agent.service"])
        state = read_json(STATE / "state.json", {})
        state.pop("held", None)
        if sys.argv[1] == "give-up-database":
            state["give_up"] = True
        else:
            state["newest"] = 0
        write_json(STATE / "state.json", state, 0o600)
        sys.exit(run(["systemctl", "start", "satom-ha-agent.service"]).returncode)
    Agent().main()
