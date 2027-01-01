"""Read many devices on several CPU cores.

Threads of one Python process share ONE core. The answer of a full FortiWeb (about
116,000 rows) costs 16 s of it, so a round over a big fleet had a queue in front of that
core however many vCPUs the node has. Here the devices are read by separate processes,
each with a few reader threads (most of a read is waiting for the device).

The parent keeps the list and hands out one box at a time over a pipe per reader. No lock
is shared, so a process that ends (out of memory) costs nothing but time: its box is read
again in the parent, which then goes on by itself.
"""
from __future__ import annotations

import os
import signal
import threading
from concurrent.futures import ThreadPoolExecutor
from multiprocessing import get_context

#: Devices read at the same time on a small node. A FortiWeb needs about 50 s, so one
#: after another 300 of them took over four hours; with 8 it is about half an hour.
#: Each reader holds a database connection: keep it well under the pool (15).
READERS = 8
READERS_PER_PROCESS = 3
MAX_PROCESSES = 8
#: Measured 2026-12-31: an idle SATOM process, and what one full FortiWeb adds to it.
PROCESS_MB = 200
DEVICE_MB = 400


def plan(boxes: int, cpus: int, free_mb: int, connections: int) -> tuple[int, int]:
    """``(processes, readers)``. 0 processes = threads of this process, as on a node with
    two vCPUs or a fleet of three. One vCPU and half of the free memory stay free."""
    half = free_mb // 2
    processes = min(MAX_PROCESSES, cpus - 1, half // PROCESS_MB, boxes // 2)
    if processes < 2:
        return 0, min(READERS, boxes)
    more = min(processes * READERS_PER_PROCESS, half // DEVICE_MB, connections)
    return processes, min(boxes, max(READERS, more))


def host_plan(boxes: int) -> tuple[int, int]:
    """:func:`plan` for this node, now."""
    from sqlalchemy import text
    from ..extensions import db
    from .load_budget import PG_RESERVE
    if db.engine.dialect.name != "postgresql":
        return plan(boxes, 1, 0, 0)
    with open("/proc/meminfo") as fh:
        free_mb = next(int(ln.split()[1]) // 1024 for ln in fh if ln.startswith("MemAvailable"))
    free_conn = db.session.execute(text(
        "SELECT current_setting('max_connections')::int - (SELECT count(*) FROM pg_stat_activity)")).scalar()
    return plan(boxes, os.cpu_count() or 1, free_mb, free_conn - PG_RESERVE)


def _serve(pipes: list, reader: str) -> None:
    """A reading process: one thread per pipe, until the parent closes it."""
    # systemd stops the whole group at once: the first SIGTERM lets the devices in hand
    # finish, the second one (the parent's own exit) ends the process.
    signal.signal(signal.SIGTERM, lambda *_: signal.signal(signal.SIGTERM, signal.SIG_DFL))
    from app import create_app
    from app.services import fleet_queue, scheduled_actions
    read_box = (fleet_queue if reader == "queue" else scheduled_actions).read_box
    app = create_app()

    def loop(pipe):
        with pipe:      # closed on any way out: the parent must never wait for a dead reader
            while True:
                try:
                    job = pipe.recv()
                except EOFError:
                    return
                pipe.send(read_box(app, *job))
    threads = [threading.Thread(target=loop, args=(p,), daemon=True) for p in pipes]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def read(jobs: list[tuple], processes: int, readers: int, here, lost) -> list:
    """``[outcome of each job]`` in order."""
    todo, done = iter(enumerate(jobs)), {}
    lock = threading.Lock()

    def take():
        with lock:
            return next(todo, None)
    drain(take, done.__setitem__, processes, readers, here, lost)
    return [done[n] for n in range(len(jobs))]


def drain(take, give, processes: int, readers: int, here, lost, reader: str = "local") -> int:
    """Read until ``take()`` has no more ``(id, job)``; each outcome goes to
    ``give(id, outcome)``. ``here(*job)`` reads in this process; ``lost(*job)`` clears
    what a process that ended had begun. Returns how many were read."""
    ctx, kids, pipes = get_context("spawn"), [], []

    def loop(pipe) -> int:
        count = 0
        while (item := take()) is not None:
            jid, job = item
            out = None
            if pipe is not None:
                try:
                    pipe.send(job)
                    out = pipe.recv()
                except (EOFError, OSError):
                    pipe = None
                    print("fleet read: a reading process ended; its device is read again "
                          "by the scheduler", flush=True)
                    lost(*job)
            give(jid, here(*job) if out is None else out)
            count += 1
        return count
    try:
        for n in range(processes):
            pairs = [ctx.Pipe() for _ in range(n, readers, processes)]
            pipes += [mine for mine, _ in pairs]
            kid = ctx.Process(target=_serve, args=([theirs for _, theirs in pairs], reader),
                              name="fleet-read-%d" % (n + 1), daemon=True)
            kid.start()
            kids.append(kid)
            for _, theirs in pairs:
                theirs.close()      # or its end would never be noticed
        with ThreadPoolExecutor(max_workers=readers) as pool:
            return sum(pool.map(loop, pipes + [None] * (readers - len(pipes))))
    finally:
        for pipe in pipes:
            pipe.close()
        for kid in kids:
            kid.join(10)
