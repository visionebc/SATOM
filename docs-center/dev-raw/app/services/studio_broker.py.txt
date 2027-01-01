"""The connection broker — how a sandboxed script calls a Connection without
ever holding its credential.

One per Script Library run, started by ``script_runner`` before the jail and
closed after it, on a unix socket in the run's work directory (the same place
and the same lifetime as the egress proxy, ``sandbox.EgressProxy``). Inside
the jail ``satom_script.connection("crm")`` writes ONE JSON line per call and
reads one JSON line back; the broker, outside the jail, makes the call with
``studio_http`` and the secret it unwrapped at the start of the run.

So:
* the token, password or client secret never enters the jail — not in the
  environment, not on stdin, not in a file;
* a script reaches ONLY the connections it declares, and on each of them only
  what an app step reaches — the same core (``studio_http``): base-URL lock,
  no redirects, no step-set credential header, the destination check —
  whatever its network mode says: a script with ``network: none`` can still
  use its declared connections, and nothing else;
* every call is one line in the run record (``connection METHOD path →
  status``), next to the egress log;
* on a connection pinned to an API Catalog version (``definition["catalog"]``)
  a request must be an endpoint of that version: by id
  (``connection("inv").op("getHost", path_params={...})``) or as a method and
  path the version lists. Anything else is refused before the network.

SATOM DATA (``satom.<op>()``, ``script_data``): a request ``{"satom": op,
"args": {...}}`` is answered by the web side, over the loopback, with the
run's grant (``satom=`` here: ``{"url", "token", "ops"}`` from the queued
request). The grant stays in this process; an operation the script does not
declare is refused here, before anything is asked.

DATABASE-FREE, like the runner that imports it.
"""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from typing import Any

from . import studio_api_spec as SP
from . import studio_http as H

SOCK_NAME = ".satom-conn.sock"
#: Header the grant travels in (``script_data.HEADER``; not imported: that
#: module is the web side's).
GRANT_HEADER = "X-Satom-Script-Grant"
#: Largest SATOM data answer read back.
MAX_DATA_ANSWER = 8 * 1024 * 1024
MAX_REQUEST = 3 * 1024 * 1024
MAX_CALLS = 500
#: Calls served at the same time. The broker runs in the runner process,
#: outside the jail: a script that opens sockets in a loop must not make it
#: start a thread (and hold a buffer) per socket.
MAX_CONCURRENT = 8


def _bind_unix(srv: socket.socket, path: str) -> None:
    fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        srv.bind("/proc/self/fd/%d/%s" % (fd, os.path.basename(path)))
    finally:
        os.close(fd)


class ConnectionBroker:
    def __init__(self, sock_path: str, connections: dict[str, tuple[dict, str]], *,
                 verify=True, transport=None, satom: dict | None = None,
                 deadline_at: float | None = None, rehearsal: bool = False):
        self.sock_path = sock_path
        #: The script runs inside a rehearsal: it may read, nothing it sends
        #: changes anything (the same rule as the steps of an app).
        self.rehearsal = rehearsal
        self._would: dict[str, int] = {}    # store op -> rows it would have written
        #: time.monotonic() when the script's own time limit ends: a call with
        #: max_mb may read until then (the connection's timeout is per piece).
        self.deadline_at = deadline_at
        #: ``{"url", "token", "ops"}``: the run's SATOM data grant, or None.
        self.satom = satom if isinstance(satom, dict) else None
        #: Test seam (an httpx.MockTransport); None = the network, checked.
        self.transport = transport
        self.connections = connections
        #: The trust bundle path (or True = public roots), for HTTPS and for a
        #: verified PostgreSQL connection.
        self.verify = verify
        self.tokens: dict = {}          # OAuth2 tokens, this run only
        self.log: list[str] = []
        self.calls = 0
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        self._accepted = 0
        self._srv: socket.socket | None = None
        self._closed = False

    def secrets(self) -> dict[str, str]:
        return {"connection %s" % k: s for k, (_d, s) in self.connections.items() if s}

    # -- lifecycle -----------------------------------------------------------
    def start(self) -> "ConnectionBroker":
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        _bind_unix(srv, self.sock_path)
        os.chmod(self.sock_path, 0o600)
        srv.listen(16)
        self._srv = srv
        threading.Thread(target=self._accept, daemon=True, name="satom-conn").start()
        return self

    def close(self) -> None:
        self._closed = True
        if self._srv is not None:
            for fn in (lambda: self._srv.shutdown(socket.SHUT_RDWR), self._srv.close):
                try:
                    fn()
                except OSError:
                    pass
        try:
            os.unlink(self.sock_path)
        except OSError:
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()

    def _note(self, line: str) -> None:
        with self._lock:
            if len(self.log) < 300:
                self.log.append(line)

    def _accept(self) -> None:
        while not self._closed:
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            self._accepted += 1
            if self._accepted > MAX_CALLS + MAX_CONCURRENT:
                # Counted at accept, not after parsing: connections that never
                # send a request line are calls too.
                self._drop(conn, "more than %d connection calls in one run" % MAX_CALLS)
                continue
            if not self._slots.acquire(blocking=False):
                self._drop(conn, "more than %d connection calls at the same time"
                           % MAX_CONCURRENT)
                continue
            threading.Thread(target=self._serve_slot, args=(conn,), daemon=True).start()

    def _drop(self, conn, why: str) -> None:
        try:
            conn.settimeout(2)
            self._reply(conn, {"error": why})
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve_slot(self, conn) -> None:
        try:
            self._serve(conn)
        finally:
            self._slots.release()

    # -- one call ------------------------------------------------------------
    def _serve(self, client: socket.socket) -> None:
        try:
            client.settimeout(30)
            buf = bytearray()
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if b"\n" in chunk:
                    break
                if len(buf) > MAX_REQUEST:
                    self._reply(client, {"error": "request larger than %d KB"
                                         % (MAX_REQUEST // 1024)})
                    return
            try:
                req = json.loads(bytes(buf).split(b"\n", 1)[0].decode("utf-8"))
            except ValueError:
                self._reply(client, {"error": "malformed request"})
                return
            client.settimeout(None)
            self._reply(client, self.handle(req))
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def _satom(self, req: dict) -> dict:
        op = str(req.get("satom") or "")
        ops = (self.satom or {}).get("ops") or []
        if op not in ops:
            self._note("satom.%s refused: not declared by this script" % op[:40])
            return {"error": "SATOM data %r is not declared by this script (SATOM['satom'] "
                             "in main.py, or the script's settings)" % op}
        args = req.get("args") if isinstance(req.get("args"), dict) else {}
        if self.rehearsal and op.startswith("store:"):
            return {"data": self._rehearsed_store(op, args)}
        try:
            data, summary = satom_call(self.satom, op, args)
        except ValueError as exc:
            self._note("satom.%s failed: %s" % (op, str(exc)[:200]))
            return {"error": str(exc)}
        self._note("satom.%s → %s" % (op, summary))
        return {"data": data}

    def _rehearsed_store(self, op: str, args: dict) -> dict:
        action, n = args.get("action"), len(args.get("rows") or [])
        with self._lock:
            if action != "rows" or args.get("first"):
                would = self._would.pop(op, 0)
            if action == "rows":
                self._would[op] = self._would.get(op, 0) + n
                return {"staged": n}
        if action == "abort":
            return {"aborted": True}
        self._note("satom.%s rehearsal: %d row(s) not written" % (op, would))
        return {"rehearsal": True, "deleted": 0, "inserted": 0, "would_insert": would}

    def _not_rehearsed(self, key: str, what: str) -> dict:
        self._note("connection %s %s not sent: rehearsal" % (key, what))
        return {"error": "this is a rehearsal: %s on connection %s may change something, "
                         "so it was not sent" % (what, key)}

    @staticmethod
    def _reply(client, obj) -> None:
        client.sendall(json.dumps(obj, default=str).encode("utf-8") + b"\n")

    def handle(self, req: Any) -> dict:
        """One call. Returns the answer, or ``{"error": ...}``. Never raises."""
        if not isinstance(req, dict):
            return {"error": "malformed request"}
        key = str(req.get("connection") or "")
        with self._lock:
            self.calls += 1
            over = self.calls > MAX_CALLS
        if over:
            return {"error": "more than %d connection calls in one run" % MAX_CALLS}
        if "satom" in req:
            return self._satom(req)
        if key not in self.connections:
            self._note("connection %s refused: not declared by this script" % key)
            return {"error": "connection %r is not declared by this script (or does "
                             "not exist)" % key}
        definition, secret = self.connections[key]
        if definition.get("unavailable"):
            self._note("connection %s refused: not available to this run" % key)
            return {"error": "connection %s is not available to this run: %s"
                             % (key, definition["unavailable"])}
        if definition.get("kind") == "server":
            # satom-webctl over SSH (services/studio_server.py): the private key
            # stays here, outside the jail; the answer passes the ingestion gate.
            op = str(req.get("server_op") or "")
            args = req.get("args") if req.get("args") is not None else {}
            if not op:
                return {"error": "connection %s is a server: call .server(operation, **args)"
                                 % key}
            from . import studio_server as SV
            if self.rehearsal and SV.OPERATIONS.get(op, True):
                return self._not_rehearsed(key, "server " + op[:80])
            try:
                res = SV.call(definition, secret, op, args)
            except (SV.ConnectionError_, ValueError) as exc:
                self._note("connection %s server %s failed: %s" % (key, op, exc))
                return {"error": str(exc)}
            self._note("connection %s server %s → ok" % (key, op))
            return {"result": res}
        if "server_op" in req:
            return {"error": "connection %s is not a server connection" % key}
        if "sql" in req:
            params = req.get("params")
            if params is not None and not isinstance(params, (dict, list)):
                return {"error": "params must be a JSON object or list"}
            if self.rehearsal and req.get("write"):
                return self._not_rehearsed(key, "sql write")
            try:
                res = H.pg_request(definition, secret, str(req.get("sql") or ""), params,
                                   write=bool(req.get("write")),
                                   limit=int(req.get("max_rows") or 1000),
                                   ca=self.verify if isinstance(self.verify, str) else "")
            except (H.ConnectionError_, ValueError) as exc:
                self._note("connection %s sql failed: %s" % (key, exc))
                return {"error": str(exc)}
            self._note("connection %s sql %s → %s rows" % (
                key, "write" if req.get("write") else "read", len(res["rows"])))
            return res
        cat = definition.get("catalog") if isinstance(definition.get("catalog"), dict) else None
        if req.get("list_operations"):
            if cat is None:
                return {"error": "connection %s is not pinned to an API Catalog version" % key}
            return {"api": cat.get("api"), "version": cat.get("version"),
                    "status": cat.get("status"), "operations": cat.get("operations") or []}
        method = str(req.get("method") or "GET").upper()
        path = str(req.get("path") or "")
        if cat is not None:
            where = "API %s %s (connection %s)" % (cat.get("api"), cat.get("version"), key)
            oid = str(req.get("operation") or "")
            if oid:
                op = SP.by_id(cat.get("operations"), oid)
                if op is None:
                    self._note("connection %s endpoint %s refused: not in %s" % (key, oid[:80], where))
                    return {"error": "endpoint %s is not in %s" % (oid, where)}
                try:
                    method, path = op["method"], SP.fill_path(op, req.get("path_params"))
                except SP.SpecError as exc:
                    return {"error": str(exc)}
            elif SP.find(cat.get("operations"), method, path) is None:
                self._note("connection %s %s %s refused: not in %s" % (key, method, path[:120], where))
                return {"error": "%s %s is not an endpoint of %s" % (method, path or "/", where)}
        elif req.get("operation"):
            return {"error": "connection %s is not pinned to an API Catalog version, so it "
                             "has no endpoint %s" % (key, req.get("operation"))}
        body = req.get("json") if req.get("json") is not None else req.get("data")
        if cat is not None:
            miss = SP.rpc_problem(SP.find(cat.get("operations"), method, path), body)
            if miss:
                self._note("connection %s %s %s refused: %s" % (key, method, path[:120], miss[:160]))
                return {"error": "%s in API %s %s (connection %s)"
                                 % (miss, cat.get("api"), cat.get("version"), key)}
        if self.rehearsal and method != "GET":
            return self._not_rehearsed(key, "%s %s" % (method, path[:120]))
        verify = self.verify if definition.get("verify_tls", True) else False
        max_body, deadline = None, None
        if req.get("max_mb") not in (None, ""):
            try:
                mb = int(req.get("max_mb"))
            except (TypeError, ValueError):
                return {"error": "max_mb is a number of MiB"}
            limit = H.MAX_BODY_LARGE // 1024 // 1024
            if not 1 <= mb <= limit:
                return {"error": "max_mb is 1 to %d" % limit}
            max_body = mb * 1024 * 1024
            if self.deadline_at is not None:
                deadline = max(5, int(self.deadline_at - time.monotonic()) - 5)
        try:
            res = H.http_request(
                definition, secret, method, path,
                query=req.get("params") if isinstance(req.get("params"), dict) else None,
                body=body,
                headers=req.get("headers") if isinstance(req.get("headers"), dict) else None,
                verify=verify, tokens=self.tokens, transport=self.transport,
                max_body=max_body, deadline=deadline)
        except H.ConnectionError_ as exc:
            self._note("connection %s %s %s failed: %s" % (key, method, path[:120], exc))
            return {"error": str(exc)}
        self._note("connection %s %s %s → %s" % (key, method, path[:120], res["status"]))
        text = res.get("text")
        if text is None:
            text = json.dumps(res.get("json")) if res.get("json") is not None else ""
        return {"status": res["status"], "headers": {"content-type": res.get("content_type", "")},
                "text": text, "elapsed_ms": res.get("ms")}


def satom_call(grant: dict, op: str, args: dict) -> tuple:
    """``(data, one-line summary)`` of one SATOM data call, asked to the web
    side (``/studio/scripts/_data/<op>``) with the run's grant. Raises
    ValueError with what to tell the script. A seam: the SATOM Builder answers
    from its test data instead."""
    import urllib.error
    import urllib.request
    url = str(grant.get("url") or "").rstrip("/")
    if not url.startswith(("http://127.", "http://[::1]", "http://localhost")):
        # The grant goes only to this node's own web process.
        raise ValueError("SATOM data: the run's grant names no loopback address")
    req = urllib.request.Request(url + "/studio/scripts/_data/" + op, method="POST",
                                 data=json.dumps(args).encode("utf-8"))
    req.add_header("Content-Type", "application/json")
    req.add_header(GRANT_HEADER, str(grant.get("token") or ""))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=60) as resp:
            raw = resp.read(MAX_DATA_ANSWER + 1)
    except urllib.error.HTTPError as exc:
        try:
            msg = json.loads(exc.read(65536) or b"{}").get("error")
        except ValueError:
            msg = None
        raise ValueError(msg or "SATOM data: HTTP %s" % exc.code) from None
    except (OSError, urllib.error.URLError) as exc:
        raise ValueError("SATOM data: the web side did not answer (%s)" % exc) from None
    if len(raw) > MAX_DATA_ANSWER:
        raise ValueError("SATOM data: the answer is larger than %d MiB; narrow the call"
                         % (MAX_DATA_ANSWER // (1024 * 1024)))
    try:
        body = json.loads(raw)
    except ValueError:
        raise ValueError("SATOM data: the web side answered no JSON") from None
    return body.get("data"), str(body.get("summary") or "ok")[:200]
