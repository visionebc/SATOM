"""The list of devices that two SATOM servers read together (mode High performance).

The leader writes one row per device address, and the readers of both servers take the
next free row, so the server with less load reads more. A row whose reader gave no sign
for :data:`LOST_S` goes back to the list. The files a read writes (the JSON copy and the
versions of the configuration) travel in the row: the leader is the one that keeps them.
"""
from __future__ import annotations

import base64
import gzip
import json
import threading
import time
from pathlib import Path

from sqlalchemy import text

from ..extensions import db
from . import fleet_pool
from .ha_perf import node_name

BEAT_S = 10
LOST_S = 45
_FILES = threading.local()


# -- files written while a device is read --------------------------------------

def wrote(path) -> None:
    """A writer of data/reports or data/sot names the file it has just written. It is read
    now: the file copy of the pair (rsync --delete) may remove it here before the row ends."""
    seen = getattr(_FILES, "seen", None)
    if seen is not None:
        seen[str(path)] = Path(path).read_bytes()


def _roots() -> dict:
    from . import device_sync, sot_store
    return {"reports": Path(device_sync._reports_dir()).resolve(), "sot": sot_store.store_dir().resolve()}


def _pack(files: dict) -> dict:
    out = {}
    for p, body in ((Path(name), body) for name, body in files.items()):
        for name, root in _roots().items():
            if p.resolve().is_relative_to(root):
                out["%s/%s" % (name, p.resolve().relative_to(root))] = base64.b64encode(body).decode()
    return out


def _unpack(files: dict) -> None:
    import os
    roots = _roots()
    for rel, body in files.items():
        name, _, rest = rel.partition("/")
        root = roots[name]
        path = (root / rest).resolve()
        if not path.is_relative_to(root):
            raise ValueError("a file outside %s: %s" % (name, rel))
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".in")
        tmp.write_bytes(base64.b64decode(body))
        os.replace(tmp, path)


def read_box(app, key, params, run_id, planned, box) -> dict:
    """:func:`scheduled_actions.read_box` plus the files it wrote."""
    from .scheduled_actions import read_box as read
    _FILES.seen = {}
    try:
        got = read(app, key, params, run_id, planned, box)
        with app.app_context():
            return {"got": got, "files": _pack(_FILES.seen)}
    finally:
        _FILES.seen = None


# -- the list ------------------------------------------------------------------

def _sql(app, sql: str, **kw):
    with app.app_context():
        rows = db.session.execute(text(sql), kw)
        out = rows.fetchall() if rows.returns_rows else rows.rowcount
        db.session.commit()
        return out


def clear(app) -> None:
    _sql(app, "DELETE FROM fleet_job")


def put(app, jobs: list[tuple]) -> list[int]:
    """A new round; the ids of its rows. Rows of a round that nobody waits for go away."""
    clear(app)
    return [_sql(app, "INSERT INTO fleet_job(job) VALUES (:j) RETURNING id",
                 j=json.dumps(job, default=str))[0][0]
            for job in jobs]


def waiting(app) -> int:
    return _sql(app, "SELECT count(*) FROM fleet_job WHERE node IS NULL")[0][0]


def _take(app, mine: set):
    rows = _sql(app, "UPDATE fleet_job SET node=:n, beat=now() WHERE id = (SELECT id FROM fleet_job "
                     "WHERE node IS NULL ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id, job",
                n=node_name())
    if not rows:
        return None
    mine.add(rows[0][0])
    return rows[0][0], tuple(json.loads(rows[0][1]))


def _give(app, mine: set, jid: int, out: dict) -> None:
    body = gzip.compress(json.dumps(out, default=str).encode())
    # A row that went back to the list meanwhile belongs to its new reader.
    _sql(app, "UPDATE fleet_job SET result=:r WHERE id=:i AND node=:n AND result IS NULL",
         r=body, i=jid, n=node_name())
    mine.discard(jid)


def drain(app, lost, part: int = 1) -> int:
    """Read devices from the list until it is empty; the number of rows read here.
    The readers are for 1/*part* of the list."""
    with app.app_context():
        processes, readers = fleet_pool.host_plan(max(1, -(-waiting(app) // part)))
        db.session.commit()
    mine: set = set()
    end = threading.Event()

    def beat():
        while not end.wait(BEAT_S):
            if mine:
                try:
                    _sql(app, "UPDATE fleet_job SET beat=now() WHERE id = ANY(:ids) AND node=:n",
                         ids=list(mine), n=node_name())
                except Exception as exc:  # noqa: BLE001 - the next beat tries again
                    print("fleet read: beat: %s" % exc, flush=True)
    threading.Thread(target=beat, daemon=True).start()
    try:
        return fleet_pool.drain(lambda: _take(app, mine), lambda jid, out: _give(app, mine, jid, out),
                                processes, readers, lambda *job: read_box(app, *job), lost, reader="queue")
    finally:
        end.set()


def round_(app, jobs: list[tuple], lost) -> list:
    """The leader's side of a round: ``[outcome of each device]``."""
    ids = put(app, jobs)
    # Half: with few devices this server would take them all before the other one looks.
    drain(app, lost, part=2)
    while True:
        back = _sql(app, "UPDATE fleet_job SET node=NULL WHERE result IS NULL AND node IS NOT NULL "
                         "AND beat < now() - make_interval(secs => :s) RETURNING job", s=LOST_S)
        for (job,) in back:
            print("fleet read: the other server stopped; its device goes back to the list", flush=True)
            lost(*json.loads(job))
        if waiting(app):
            drain(app, lost)
        if not _sql(app, "SELECT count(*) FROM fleet_job WHERE result IS NULL AND id = ANY(:ids)", ids=ids)[0][0]:
            break
        time.sleep(1)
    done, nodes = [], {}
    rows = _sql(app, "SELECT node, result FROM fleet_job WHERE id = ANY(:ids) ORDER BY id", ids=ids)
    if len(rows) != len(ids):
        raise RuntimeError("the other server became the active one during this read")
    for node, body in rows:
        out = json.loads(gzip.decompress(body))
        nodes[node] = nodes.get(node, 0) + 1
        if node != node_name():
            with app.app_context():
                _unpack(out["files"])
        done.extend(tuple(row) for row in out["got"])
    _sql(app, "DELETE FROM fleet_job WHERE id = ANY(:ids)", ids=ids)
    with app.app_context():
        from datetime import datetime
        from ..models import AppSetting
        AppSetting.set("fleet.last_split", json.dumps({"at": datetime.utcnow().isoformat(), "nodes": nodes}))
        db.session.commit()
    print("fleet read: " + ", ".join("%s read %d" % kv for kv in sorted(nodes.items())), flush=True)
    return done
