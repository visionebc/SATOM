"""Known firmware defects, and reading an object over the CLI when REST breaks.

An appliance that answers a REST read with HTTP 5xx and no FortiWeb error code
has a REST service that failed on that path. On 2026-12-14 a FortiWeb 7.6.7
(build 1111), with every licence active, answered HTTP 500 on three paths that
the same firmware serves without trouble on its CLI. Until then the sweep
reported those objects as missing on every run, told the operator the usual
cause was a missing licence, and promised that Vision EBC would "mark the
path" -- with nothing in the product able to mark it.

Two answers, both here:

* **CLI fallback.** After the REST pass, each object that failed with HTTP 5xx
  and has a CLI spelling is read with ``show full-configuration <path>`` over
  ONE read-only SSH session (:class:`ssh_ops.FortiWebReadonlySSH`, which
  refuses anything but get/show/diagnose). The rows go to the snapshot under
  ``cli_read``, NEVER into ``sections``: ``sections`` is REST evidence that
  the API library and the API matrix file as "measured on this build", and a
  CLI row is not a REST measurement. The REST verdict in the ledger stays
  ``error`` for the same reason, with ``cli: read`` beside it.
* **Known defects.** ``app/registry/data/device_faults.json`` lists the paths
  whose REST failure on a firmware line is already known and reported. A
  failure on a listed path that the CLI could not cover either is reported as
  a known defect of the firmware, apart from the sweep errors. Every sweep
  still asks REST first, so the day a build fixes it the sweep reads it again
  without anyone editing the list.

FortiWeb only: it is the product whose REST URN maps 1:1 onto a CLI path
(``cli_schema.rest_path``). Only the top-level form is inverted -- the sweep
plan holds no by-parent child tables.
"""
from __future__ import annotations

import contextlib
import json
import re
import time
from functools import lru_cache
from pathlib import Path

from . import firmware_versions
from .cli_schema import _SET_LINE as _SET, _UNSET_LINE as _UNSET, _odd_quotes

REGISTRY = Path(__file__).resolve().parents[1] / "registry" / "data" / "device_faults.json"
FWB_PREFIX = "/api/v2.0/cmdb/"
#: One SSH session per sweep; past these the rest stays an error with a reason.
MAX_READS = 40
BUDGET_S = 180.0

_HTTP_5XX = re.compile(r"^HTTP (5\d\d)\b")
_CLI_FAIL = re.compile(r"Command fail|Parsing error|parse error|Unknown action|"
                       r"command not found|Permission denied", re.I)


@lru_cache(maxsize=1)
def _registry() -> tuple:
    try:
        doc = json.loads(REGISTRY.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    return tuple(f for f in (doc.get("faults") or []) if isinstance(f, dict))


def known_fault(product: str, firmware: str, urn: str) -> dict | None:
    """The registry entry for this path on this firmware line, or None.

    Matched on the normalized X.Y.Z line (the sweep measures no build); the
    entry keeps the build it was reported on as evidence."""
    line = firmware_versions.normalize(firmware)
    if not line or not urn:
        return None
    for f in _registry():
        if (f.get("product") == product and f.get("urn") == urn
                and firmware_versions.normalize(f.get("firmware")) == line):
            return f
    return None


def http_5xx(detail: str) -> int | None:
    """The status of a sweep error that is the device REST service failing
    (``HTTP 5xx`` with no FortiWeb error code), else None."""
    m = _HTTP_5XX.match((detail or "").strip())
    return int(m.group(1)) if m else None


def cli_path_for(urn: str) -> str | None:
    """The FortiWeb CLI path of a top-level CMDB URN, or None.

    Inverse of ``cli_schema.rest_path`` for the no-ancestor case:
    ``server-policy/pattern.threat-weight`` -> ``server-policy pattern
    threat-weight``. A key with a second ``/`` is a child of an object and
    needs its mkey, so it has no fixed CLI path."""
    if not urn or not urn.startswith(FWB_PREFIX):
        return None
    key = urn[len(FWB_PREFIX):].strip("/")
    if key.count("/") != 1:
        return None
    head, tail = key.split("/")
    words = [head] + [w for w in tail.split(".") if w]
    if not all(re.fullmatch(r"[a-z0-9][a-z0-9_+-]*", w) for w in words):
        return None
    return " ".join(words)


def parse_cli_object(text: str, cli_path: str) -> list | None:
    """Rows of ``show full-configuration <cli_path>``, or None when the CLI
    did not print that object.

    A singleton is one row ``{field: value}``; a table is one row per ``edit``
    with its key under ``mkey``. ``unset`` -> ``""``; a multi-line quoted value
    -> ``None``; nested ``config`` blocks (child tables) are not flattened
    into the row. Values are strings: the CLI has no types."""
    lines = (text or "").splitlines()
    want = "config " + cli_path
    try:
        start = next(i for i, l in enumerate(lines) if l.strip() == want)
    except StopIteration:
        return None
    rows: list = []
    row = None
    depth = 0
    in_quote = False
    for raw in lines[start + 1:]:
        if in_quote:
            if _odd_quotes(raw):
                in_quote = False
            continue
        line = raw.strip()
        if line.startswith("config "):
            depth += 1
            continue
        if line == "end":
            if depth == 0:
                break
            depth -= 1
            continue
        if depth:
            if _odd_quotes(line):
                in_quote = True
            continue
        if line.startswith("edit "):
            key = line[5:].strip()
            if len(key) >= 2 and key[0] == "\"" and key[-1] == "\"":
                key = key[1:-1]
            row = {"mkey": key}
            rows.append(row)
            continue
        if line == "next":
            row = None
            continue
        m = _SET.match(raw)
        u = None if m else _UNSET.match(raw)
        if not (m or u):
            continue
        if row is None:
            row = {}
            rows.append(row)
        if u is not None:
            row.setdefault(u.group("name"), "")
            continue
        value = (m.group("value") or "").strip()
        if _odd_quotes(value):
            in_quote = True
            row.setdefault(m.group("name"), None)
            continue
        if len(value) >= 2 and value[0] == "\"" and value[-1] == "\"" and value.count("\"") == 2:
            value = value[1:-1]
        row.setdefault(m.group("name"), value)
    return rows


def cli_failure(text: str) -> str:
    """Why the CLI printed no object: its own error line, or a fixed phrase."""
    for line in (text or "").splitlines():
        if _CLI_FAIL.search(line):
            return line.strip()[:160]
    return "the CLI printed no such object"


def _top_level_refused(text: str, path: str) -> bool:
    """The top level did not know the path's first word: a FortiWeb with ADOMs,
    whose top level offers only ``global`` and ``vdom`` (SI-0031, 8.0.6)."""
    first = re.escape(path.split()[0])
    return bool(re.search(r"Parsing error at ['\"]?%s(?![\w-])" % first, text or ""))


def _read_in_scopes(ssh, cmd: str, path: str, vdom: str):
    """``(rows, scope, text)`` of the read inside ``config global`` and the
    appliance's vdom, ``system`` paths trying global first; rows None when
    neither printed the object (text is then the last answer)."""
    scopes = ("global", "vdom") if path.startswith("system ") else ("vdom", "global")
    text = ""
    for scope in scopes:
        text = ssh.run_readonly_in(scope, cmd, vdom=vdom, quiet=1.0, maxt=20.0)
        rows = parse_cli_object(text, path)
        if rows is not None:
            return rows, scope, text
    return None, "", text


@contextlib.contextmanager
def _open_session(appliance_id: int):
    """One read-only SSH session to the appliance, inside an app context.

    Yields ``(session, None)``, or ``(None, reason)`` when the CLI must not or
    cannot be used. Separate so tests replace the transport and nothing else."""
    from ..extensions import db
    from ..models import Appliance
    from .ssh_ops import FortiWebReadonlySSH
    from .rediscovery import _get_flask_app

    with _get_flask_app().app_context():
        row = db.session.get(Appliance, appliance_id)
        if row is None:
            yield None, "the appliance row disappeared mid-sweep"
            return
        if bool(getattr(row, "maintenance", False)):
            yield None, "the appliance is in maintenance mode"
            return
        try:
            ssh = FortiWebReadonlySSH(row, timeout=15.0).connect()
        except Exception as exc:  # noqa: BLE001 -- reported, never raised
            yield None, ("SSH connection failed: %s: %s" % (type(exc).__name__, exc))[:200]
            return
        try:
            yield ssh, None
        finally:
            ssh.close()


def _audit(appliance_snap, paths: list, read: int, by: str) -> None:
    """Every CLI session leaves a trail, read or not. Best-effort."""
    try:
        from .audit import log_action
        from .rediscovery import _get_flask_app
        with _get_flask_app().app_context():
            log_action("appliance.cli_read_fallback", target=appliance_snap.name or "",
                       extra={"paths": paths[:MAX_READS], "read": read,
                              "by": (by or "rediscovery sweep")[:64]})
    except Exception:  # noqa: BLE001
        pass


def recover(appliance_snap, firmware: str, errors: list, ledger: dict, *,
            by: str = "", product: str = "fortiweb") -> dict:
    """Re-read over the CLI what REST failed to serve; sort the rest.

    Returns ``{"errors", "recovered", "known", "cli_read", "note"}``:
    ``errors`` is what is still unexplained, ``recovered`` what the CLI read,
    ``known`` what the registry lists for this firmware and the CLI could not
    cover. ``ledger`` is annotated in place. Never raises."""
    out = {"errors": list(errors), "recovered": [], "known": [], "cli_read": {}, "note": ""}
    if product != "fortiweb" or not errors:
        return out
    todo = [e for e in errors
            if http_5xx(e.get("error")) and cli_path_for(e.get("urn") or "")]
    left = {id(e) for e in errors}
    if todo:
        paths = [cli_path_for(e["urn"]) for e in todo]
        vdom = str(getattr(appliance_snap, "vdom", "") or "").strip()
        read = 0
        try:
            with _open_session(appliance_snap.id) as (ssh, why):
                if ssh is None:
                    out["note"] = "CLI read not possible: " + why
                else:
                    started = time.monotonic()
                    for n, e in enumerate(todo):
                        path = paths[n]
                        if n >= MAX_READS or time.monotonic() - started > BUDGET_S:
                            e["cli"] = "not tried: the CLI read budget of this sweep ran out"
                            continue
                        cmd = "show full-configuration " + path
                        try:
                            text = ssh.run_readonly(cmd, quiet=1.0, maxt=20.0)
                        except Exception as exc:  # noqa: BLE001
                            e["cli"] = ("CLI read failed: %s: %s" % (type(exc).__name__, exc))[:200]
                            continue
                        rows = parse_cli_object(text, path)
                        scope = ""
                        if rows is None and _top_level_refused(text, path):
                            try:
                                rows, scope, text = _read_in_scopes(ssh, cmd, path, vdom)
                            except Exception as exc:  # noqa: BLE001
                                e["cli"] = ("CLI read failed: %s: %s" % (type(exc).__name__, exc))[:200]
                                continue
                            if rows is None:
                                e["cli"] = ("CLI read failed: %s (tried the top level, "
                                            "config global and vdom %s)"
                                            % (cli_failure(text), vdom or "root"))[:240]
                                continue
                        if rows is None:
                            e["cli"] = "CLI read failed: " + cli_failure(text)
                            continue
                        read += 1
                        left.discard(id(e))
                        name = e.get("endpoint") or path
                        fault = known_fault(product, firmware, e.get("urn"))
                        out["cli_read"][name] = {"urn": e.get("urn"), "section": e.get("section"),
                                                 "cli_path": path, "command": cmd, "rows": rows,
                                                 "scope": scope or "top"}
                        out["recovered"].append({
                            "endpoint": name, "urn": e.get("urn"), "section": e.get("section"),
                            "cli_path": path, "rows": len(rows), "rest_error": e.get("error"),
                            "known": bool(fault)})
                        if name in ledger:
                            ledger[name]["cli"] = "read"
                            ledger[name]["cli_rows"] = len(rows)
        except Exception as exc:  # noqa: BLE001 -- the REST snapshot stands as is
            out["note"] = ("CLI read failed: %s: %s" % (type(exc).__name__, exc))[:200]
        _audit(appliance_snap, paths, read, by)
    remaining = []
    for e in errors:
        if id(e) not in left:
            continue
        fault = known_fault(product, firmware, e.get("urn"))
        if fault and http_5xx(e.get("error")):
            out["known"].append({
                "endpoint": e.get("endpoint"), "urn": e.get("urn"), "section": e.get("section"),
                "error": e.get("error"), "cli": e.get("cli") or out["note"] or "",
                "firmware": fault.get("firmware"), "build": fault.get("build") or "",
                "reported": fault.get("reported") or "", "note": fault.get("note") or ""})
            continue
        if e.get("cli") or (out["note"] and http_5xx(e.get("error"))):
            e = dict(e, cli=e.get("cli") or out["note"])
        remaining.append(e)
    out["errors"] = remaining
    return out


def summary_suffix(recovered: list, known: list) -> str:
    """The words the sweep summary adds for this pass."""
    s = ""
    if recovered:
        s += ", %d read over CLI (REST failed)" % len(recovered)
    if known:
        s += ", %d known firmware defect(s)" % len(known)
    return s
