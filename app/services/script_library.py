"""Script Library: operator-facing Python scripts an administrator writes.

An administrator keeps a small multi-file project per script (``main.py`` plus
modules and data files), defines a FORM (the fields an operator fills in) and
publishes frozen versions. Every run -- an administrator's test run of the
draft or an operator's run of a published version -- executes in the sandbox
of ``app.services.sandbox`` through ``satom-scripts.service``, which has no
database and no ``.env``.

ON DISK (``data/scripts/``; replicated to the standby by the HA data sync,
except the queue and the claims, which are each node's own work)::

    library/<slug>/meta.json              name, form, network, timeout, audience,
                                          version list, published version
    library/<slug>/draft/<files>          what the editor shows and saves
    library/<slug>/versions/<n>/files/    frozen tree of version n
    library/<slug>/versions/<n>/meta.json frozen form/network/timeout/entry
    library/<slug>/revisions/<n>/files/   draft history: every save, upload and
    library/<slug>/revisions/<n>/meta.json restore, recorded automatically
    queue/<request_id>.json               a run waiting for the runner
    claimed/                              runs the runner took (at-most-once)
    status/<request_id>.json              live and finished run records

Disk and not the database ON PURPOSE: the runner that executes these scripts
must not hold a database connection or ``FERNET_KEY``. It reads frozen files
and writes status files, and nothing else.

WHAT A SCRIPT RECEIVES
    stdin   one JSON object: ``{"inputs": {...}, "script": ..., "version": ...}``.
            ``satom_script.inputs`` reads it. Never environment variables: an
            operator-chosen ``PYTHONPATH`` or ``LD_PRELOAD`` is an escape.
    fd      a result channel: ``satom_script.result(data)`` writes one JSON
            document the run record shows as structured output.
    stdout  the log, captured, redacted and capped.

THE MANIFEST (``script_manifest``)
    ``main.py`` may describe its own form, connections, SATOM data, network
    and timeout in a ``SATOM = {...}`` block. When it does, saving the draft
    takes those settings FROM THE CODE (``save_draft``) and ``meta.json``
    records ``"manifest": true``; the editor shows them read-only. A block
    that cannot be used is an editor problem, which blocks a run and
    publishing like a syntax error.

SATOM DATA (``satom`` in the settings)
    Read-only SATOM data a script declares (``script_manifest.SATOM_OPS``).
    The queued request carries a short-lived grant for the person who runs it
    (``enqueue_run``, ``script_data.grant``); the runner's broker spends it on
    the web side, outside the jail. The script never holds it.
"""
from __future__ import annotations

import contextlib
import difflib
import fcntl
import hashlib
import io
import json
import keyword
import os
import re
import shutil
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from . import script_manifest as MF

APP_DIR = Path(os.environ.get("FM_APP_DIR", "/opt/satom"))
ROOT = APP_DIR / "data" / "scripts"
LIBRARY_DIR = ROOT / "library"
REQ_DIR = ROOT / "queue"
CLAIM_DIR = ROOT / "claimed"
STATUS_DIR = ROOT / "status"

ENTRY = "main.py"

# --- limits ----------------------------------------------------------------
MAX_FILES = 64
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 4
MAX_FIELDS = 40
MAX_INPUT_CHARS = 64 * 1024
MAX_OPTIONS = 100
MAX_VERSIONS = 50
# Draft history. A revision is recorded on every save that changes something;
# saves by the same person within COALESCE_SECONDS of the revision's first
# save extend it instead of adding one (the editor autosaves while typing).
MAX_REVISIONS = 100
COALESCE_SECONDS = 600
REVISION_KINDS = ("created", "save", "upload", "restore")
MAX_CREDENTIALS = 10
MAX_CONNECTIONS = 10
TIMEOUT_MIN, TIMEOUT_MAX, TIMEOUT_DEFAULT = 5, 900, 60
OUTPUT_CAP = 64 * 1024
#: What result() may hand back: as much as a Plugin Studio step keeps
#: (studio_flow.MAX_VALUE_BYTES), so an app step that runs a script can take a
#: data set from it (2026-11-11; was 256 KiB).
RESULT_CAP = 8 * 1024 * 1024
#: A field of type file carries the TEXT of the file the person chose (an
#: export, a JSON document), up to this many characters; a run record keeps
#: only its size (shown_inputs). 20 MiB since 2026-11-13 (operator: "los
#: archivos ... de max 20 megas"; was 64 MiB, which no run route took: the
#: app run route refused any body over 1 MiB). studio_apps uses the same.
MAX_FILE_CHARS = 20 * 1024 * 1024

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
# Relative POSIX paths, letters/digits/_-. per segment, a known text suffix.
_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
TEXT_SUFFIXES = (".py", ".txt", ".json", ".csv", ".yaml", ".yml", ".md",
                 ".cfg", ".ini", ".j2", ".tmpl", ".xml", ".sql")
_FIELD_RE = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
_CRED_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
CREDENTIAL_KINDS = ("userpass", "secret")
FIELD_TYPES = ("text", "textarea", "number", "select", "checkbox", "password", "file",
               # Database fields (services.db_lookup): a pick list, a multi-pick
               # list, or a whole result handed to the script.
               "lookup", "lookup_multi", "dataset")
DB_FIELD_TYPES = ("lookup", "lookup_multi", "dataset")
NETWORK_MODES = ("none", "egress")
AUDIENCES = ("admins", "operators")
# Names the SDK and the runner own inside the work directory.
RESERVED_FILES = ("satom_script.py", "satom_sdk.py", "_satom_boot.py")


class ScriptError(ValueError):
    """A request the library refuses; the message is shown to the admin."""


def _utcnow() -> str:
    return datetime.utcnow().isoformat() + "Z"


# ---------------------------------------------------------------------------
#  validation
# ---------------------------------------------------------------------------
def validate_slug(slug: str) -> str:
    slug = (slug or "").strip()
    if not _SLUG_RE.match(slug):
        raise ScriptError("the id must be 2-48 characters: lowercase letters, "
                          "digits, '-' or '_', starting with a letter or digit")
    return slug


def validate_path(path: str) -> str:
    """A relative file path inside the script's tree, or ScriptError."""
    if not isinstance(path, str):
        raise ScriptError("a file name must be text")
    p = path.strip().replace("\\", "/")
    if not p or p.startswith("/") or "//" in p:
        raise ScriptError("invalid file name %r" % path)
    segs = p.split("/")
    if len(segs) > MAX_DEPTH:
        raise ScriptError("%r is nested deeper than %d levels" % (path, MAX_DEPTH))
    for seg in segs:
        if seg in (".", "..") or not _PATH_SEG_RE.match(seg):
            raise ScriptError("invalid file name %r" % path)
    if not p.lower().endswith(TEXT_SUFFIXES):
        raise ScriptError("%r: only text files are kept (%s)"
                          % (path, ", ".join(TEXT_SUFFIXES)))
    if p in RESERVED_FILES or p.startswith("."):
        raise ScriptError("%r is reserved by SATOM" % path)
    return p


def validate_files(files: Any) -> dict[str, str]:
    if not isinstance(files, dict) or not files:
        raise ScriptError("a script needs at least %s" % ENTRY)
    if len(files) > MAX_FILES:
        raise ScriptError("at most %d files per script" % MAX_FILES)
    out: dict[str, str] = {}
    total = 0
    for raw, content in files.items():
        path = validate_path(raw)
        if path in out:
            raise ScriptError("%r appears twice" % path)
        if not isinstance(content, str):
            raise ScriptError("%r: content must be text" % path)
        size = len(content.encode("utf-8"))
        if size > MAX_FILE_BYTES:
            raise ScriptError("%r is larger than %d KiB" % (path, MAX_FILE_BYTES // 1024))
        total += size
        out[path] = content
    if total > MAX_TOTAL_BYTES:
        raise ScriptError("the script is larger than %d MiB in total"
                          % (MAX_TOTAL_BYTES // (1024 * 1024)))
    if ENTRY not in out:
        raise ScriptError("%s is required: it is what runs" % ENTRY)
    return out


def syntax_problems(files: dict[str, str]) -> list[dict]:
    """Every .py that does not compile, with file/line/message -- and a
    ``SATOM = {...}`` block in the entry file that cannot be used."""
    probs = []
    for path, src in sorted(files.items()):
        if not path.endswith(".py"):
            continue
        try:
            compile(src, path, "exec")
        except SyntaxError as exc:
            probs.append({"file": path, "line": exc.lineno or 0,
                          "col": exc.offset or 0, "message": exc.msg})
        except ValueError as exc:  # null bytes
            probs.append({"file": path, "line": 0, "col": 0, "message": str(exc)})
    if not probs:
        probs.extend(dict(p, col=0) for p in manifest_problems(files))
    return probs


def manifest_of(files: dict[str, str]) -> dict | None:
    """The entry file's ``SATOM = {...}`` block as settings, checked with this
    module's own rules; None when there is none. Raises ScriptError."""
    try:
        man = MF.parse((files or {}).get(ENTRY) or "")
    except MF.ManifestError as exc:
        raise ScriptError("%s line %s: %s" % (ENTRY, exc.line or 1, exc)) from None
    if man is None:
        return None
    out = MF.settings(man)
    try:
        # The same rules as the editor's form: a manifest is not a way around them.
        out["fields"] = clean_fields(out["fields"])
        out["connections"] = clean_connections(out["connections"])
        out["satom"] = clean_satom(out["satom"])
        out["credentials"] = clean_credentials(out["credentials"])
        if "network" in out and out["network"] not in NETWORK_MODES:
            raise ScriptError("network must be one of %s" % ", ".join(NETWORK_MODES))
        if "timeout" in out and not TIMEOUT_MIN <= out["timeout"] <= TIMEOUT_MAX:
            raise ScriptError("timeout must be %d to %d seconds" % (TIMEOUT_MIN, TIMEOUT_MAX))
    except ScriptError as exc:
        line = getattr(MF.find((files or {}).get(ENTRY) or ""), "lineno", 1)
        raise ScriptError("%s line %s: SATOM block: %s" % (ENTRY, line, exc)) from None
    if man.get("id"):
        out["id"] = man["id"]
    return out


def manifest_problems(files: dict[str, str]) -> list[dict]:
    try:
        manifest_of(files)
    except ScriptError as exc:
        m = re.match(r"^%s line (\d+): (.*)$" % re.escape(ENTRY), str(exc), re.S)
        return [{"file": ENTRY, "line": int(m.group(1)) if m else 1,
                 "message": m.group(2) if m else str(exc)}]
    return []


def clean_fields(fields: Any) -> list[dict]:
    """The form definition, normalised. Raises ScriptError on a bad field."""
    if fields in (None, ""):
        return []
    if not isinstance(fields, list):
        raise ScriptError("the form must be a list of fields")
    if len(fields) > MAX_FIELDS:
        raise ScriptError("at most %d form fields" % MAX_FIELDS)
    out, seen = [], set()
    for i, f in enumerate(fields, 1):
        if not isinstance(f, dict):
            raise ScriptError("field %d is not an object" % i)
        name = str(f.get("name") or "").strip()
        if not _FIELD_RE.match(name) or keyword.iskeyword(name):
            raise ScriptError("field %d: %r is not a valid variable name "
                              "(lowercase, digits, _)" % (i, name))
        if name in seen:
            raise ScriptError("field %r is defined twice" % name)
        seen.add(name)
        ftype = str(f.get("type") or "text")
        if ftype not in FIELD_TYPES:
            raise ScriptError("field %r: unknown type %r" % (name, ftype))
        label = str(f.get("label") or name).strip()[:120]
        clean = {"name": name, "type": ftype, "label": label,
                 "required": bool(f.get("required")),
                 "help": str(f.get("help") or "").strip()[:300]}
        if ftype == "select":
            opts = f.get("options") or []
            if isinstance(opts, str):
                opts = [o for o in opts.splitlines()]
            opts = [str(o).strip()[:200] for o in opts if str(o).strip()]
            if not opts:
                raise ScriptError("field %r: a select needs options" % name)
            if len(opts) > MAX_OPTIONS or len(set(opts)) != len(opts):
                raise ScriptError("field %r: up to %d distinct options" % (name, MAX_OPTIONS))
            clean["options"] = opts
        if ftype in DB_FIELD_TYPES:
            from . import db_lookup
            try:
                db_lookup.clean_field(clean, f)
            except db_lookup.LookupError_ as exc:
                raise ScriptError("field %r: %s" % (name, exc))
            if ftype == "dataset":
                clean["required"] = False   # nothing to fill in
        default = f.get("default")
        if ftype in DB_FIELD_TYPES:
            default = None            # the choices live in the database
        elif ftype in ("password", "file"):
            default = None            # a default secret would be stored in clear
        elif ftype == "checkbox":
            default = bool(default) if default not in (None, "") else False
        elif default in (None, ""):
            default = None
        if default is not None:
            try:
                default = coerce_value(clean, default)
            except ScriptError as exc:
                raise ScriptError("field %r: default: %s" % (name, exc))
        clean["default"] = default
        out.append(clean)
    return out


def coerce_value(field: dict, value: Any) -> Any:
    ftype = field["type"]
    if ftype in DB_FIELD_TYPES:
        from . import db_lookup
        try:
            return db_lookup.coerce(field, value)
        except db_lookup.LookupError_ as exc:
            raise ScriptError(str(exc))
    if ftype == "checkbox":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "on", "yes")
    if ftype == "number":
        if isinstance(value, bool):
            raise ScriptError("not a number")
        if isinstance(value, (int, float)):
            return value
        s = str(value).strip()
        try:
            return int(s)
        except ValueError:
            try:
                f = float(s)
            except ValueError:
                raise ScriptError("%r is not a number" % s)
            if f != f or f in (float("inf"), float("-inf")):
                raise ScriptError("not a finite number")
            return f
    s = "" if value is None else str(value)
    if ftype == "file":
        if len(s) > MAX_FILE_CHARS:
            raise ScriptError("a file is at most %d MiB" % (MAX_FILE_CHARS // 1024 // 1024))
        return s
    if len(s) > MAX_INPUT_CHARS:
        raise ScriptError("longer than %d characters" % MAX_INPUT_CHARS)
    if ftype == "select" and s not in field.get("options", []):
        raise ScriptError("%r is not one of the options" % s)
    return s


def resolve_inputs(fields: list[dict], raw: Any) -> dict[str, Any]:
    """Validate what a form submitted against ``fields``.

    Unknown names are dropped (only what the administrator defined reaches
    the script). Missing optional fields take their default."""
    raw = raw if isinstance(raw, dict) else {}
    out: dict[str, Any] = {}
    problems = []
    for f in fields:
        name = f["name"]
        val = raw.get(name)
        empty = val is None or (isinstance(val, str) and val.strip() == "") \
            or (isinstance(val, (list, tuple)) and not any(
                str(x).strip() for x in val if x is not None))
        if f["type"] == "dataset":
            continue                  # read from the database when queued
        if f["type"] == "checkbox":
            out[name] = coerce_value(f, val) if val is not None else bool(f.get("default"))
            continue
        if empty:
            if f["required"]:
                problems.append("%s is required" % (f["label"] or name))
                continue
            out[name] = f.get("default")
            continue
        try:
            out[name] = coerce_value(f, val)
        except ScriptError as exc:
            problems.append("%s: %s" % (f["label"] or name, exc))
    if problems:
        raise ScriptError("; ".join(problems))
    return out


def secret_inputs(fields: list[dict], inputs: dict[str, Any]) -> dict[str, str]:
    """{field: value} of the password fields that were filled in."""
    return {f["name"]: str(inputs[f["name"]]) for f in fields
            if f["type"] == "password" and inputs.get(f["name"])}


def shown_inputs(fields: list[dict], inputs: dict[str, Any]) -> dict[str, Any]:
    """The inputs as a run record may show them: passwords masked, a file
    as its size only."""
    out = {}
    for f in fields:
        if f["name"] not in inputs:
            continue
        v = inputs[f["name"]]
        if f["type"] == "password":
            v = "********" if v else ""
        elif f["type"] == "file":
            v = "(a file of %d characters)" % len(v) if v else ""
        out[f["name"]] = v
    return out


def clean_credentials(creds: Any) -> list[dict]:
    """Declared credentials: names only here; values live in the vault."""
    if creds in (None, ""):
        return []
    if not isinstance(creds, list):
        raise ScriptError("credentials must be a list")
    if len(creds) > MAX_CREDENTIALS:
        raise ScriptError("at most %d credentials" % MAX_CREDENTIALS)
    out, seen = [], set()
    for c in creds:
        if not isinstance(c, dict):
            raise ScriptError("a credential must be an object")
        name = str(c.get("name") or "").strip()
        if not _CRED_RE.match(name):
            raise ScriptError("credential %r: use UPPER_CASE letters, digits and _" % name)
        if name in seen:
            raise ScriptError("credential %r is declared twice" % name)
        seen.add(name)
        kind = str(c.get("kind") or "userpass")
        if kind not in CREDENTIAL_KINDS:
            raise ScriptError("credential %r: unknown kind %r" % (name, kind))
        out.append({"name": name, "kind": kind,
                    "label": str(c.get("label") or name).strip()[:120]})
    return out


def clean_settings(meta: dict) -> dict:
    name = str(meta.get("name") or "").strip()[:120]
    if not name:
        raise ScriptError("a name is required")
    network = str(meta.get("network") or "none")
    if network not in NETWORK_MODES:
        raise ScriptError("network must be one of %s" % ", ".join(NETWORK_MODES))
    audience = str(meta.get("audience") or "admins")
    if audience not in AUDIENCES:
        raise ScriptError("audience must be one of %s" % ", ".join(AUDIENCES))
    try:
        timeout = int(meta.get("timeout") or TIMEOUT_DEFAULT)
    except (TypeError, ValueError):
        raise ScriptError("timeout must be a number of seconds")
    timeout = max(TIMEOUT_MIN, min(TIMEOUT_MAX, timeout))
    return {"name": name,
            "description": str(meta.get("description") or "").strip()[:2000],
            "network": network, "audience": audience, "timeout": timeout,
            "fields": clean_fields(meta.get("fields")),
            "credentials": clean_credentials(meta.get("credentials")),
            "connections": clean_connections(meta.get("connections")),
            "satom": clean_satom(meta.get("satom"))}


def clean_satom(raw: Any) -> list[str]:
    """The read-only SATOM data a script declares (``satom.<op>()``)."""
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        raw = [x.strip() for x in raw.replace(",", "\n").splitlines()]
    if not isinstance(raw, list):
        raise ScriptError("satom must be a list of %s" % ", ".join(MF.SATOM_OPS))
    out: list[str] = []
    for k in raw:
        k = str(k or "").strip()
        if not k:
            continue
        if not MF.is_satom_op(k):
            raise ScriptError("unknown SATOM data %r (one of: %s, or store:<data store>)"
                              % (k, ", ".join(MF.SATOM_OPS)))
        if k not in out:
            out.append(k)
    return out


def clean_connections(raw: Any) -> list[str]:
    """Slugs of the Studio connections a script declares (it may call only
    these, through the runner's broker). Only the FORM is checked here: this
    module is imported by the database-free runner; the web side checks that
    each one exists when a run is queued."""
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        raw = [x.strip() for x in raw.replace(",", "\n").splitlines()]
    if not isinstance(raw, list):
        raise ScriptError("connections must be a list of connection ids")
    out: list[str] = []
    for k in raw:
        k = str(k or "").strip()
        if not k:
            continue
        if not _SLUG_RE.match(k):
            raise ScriptError("%r is not a connection id" % k)
        if k not in out:
            out.append(k)
    if len(out) > MAX_CONNECTIONS:
        raise ScriptError("at most %d connections" % MAX_CONNECTIONS)
    return out


# ---------------------------------------------------------------------------
#  file helpers
# ---------------------------------------------------------------------------
def _atomic_write(path: Path, data: str, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / ("." + path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _write_json(path: Path, obj: Any, mode: int = 0o640) -> None:
    _atomic_write(path, json.dumps(obj, indent=2, sort_keys=True, default=str), mode)


def _read_json(path: Path) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _read_tree(base: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not base.is_dir():
        return out
    for p in sorted(base.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(base).as_posix()
        try:
            validate_path(rel)
        except ScriptError:
            continue
        out[rel] = p.read_text(encoding="utf-8", errors="replace")
    return out


def _write_tree(base: Path, files: dict[str, str]) -> None:
    """Replace ``base`` with exactly ``files`` (built aside, then swapped)."""
    tmp = base.parent / ("." + base.name + ".new-" + uuid.uuid4().hex[:6])
    tmp.mkdir(parents=True)
    for rel, content in files.items():
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(dst, content)
    old = None
    if base.exists():
        old = base.parent / ("." + base.name + ".old-" + uuid.uuid4().hex[:6])
        os.replace(base, old)
    os.replace(tmp, base)
    if old is not None:
        shutil.rmtree(old, ignore_errors=True)


def _dir(slug: str) -> Path:
    return LIBRARY_DIR / validate_slug(slug)


@contextlib.contextmanager
def _locked(d: Path):
    """One writer per script: two admins saving at once must not hand out
    the same revision number or interleave meta.json writes."""
    d.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(d / ".lock"), os.O_CREAT | os.O_RDWR, 0o640)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
#  draft history (revisions)
# ---------------------------------------------------------------------------
# What a revision captures besides the files: everything the editor saves.
_SNAPSHOT_KEYS = ("name", "description", "network", "audience", "timeout",
                  "fields", "credentials")


def _snapshot_hash(files: dict[str, str], meta: dict) -> str:
    snap = {"files": files, **{k: meta.get(k) for k in _SNAPSHOT_KEYS}}
    # Declared connections (2026-10-20) join the hash only when there are
    # some: an empty list must not make every older script look changed.
    if meta.get("connections"):
        snap["connections"] = meta["connections"]
    if meta.get("satom"):
        snap["satom"] = meta["satom"]
    blob = json.dumps(snap, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _age_seconds(then: str | None, now: str) -> float:
    try:
        a = datetime.fromisoformat(str(then).rstrip("Z"))
        b = datetime.fromisoformat(now.rstrip("Z"))
    except ValueError:
        return float("inf")
    return (b - a).total_seconds()


def _record_revision(d: Path, meta: dict, files: dict[str, str], by: str,
                     kind: str, note: str = "") -> int | None:
    """Record ``files`` + the settings in ``meta`` as a revision. Returns its
    number, or None when nothing changed since the last one. Mutates
    ``meta["revisions"]``; the caller writes meta.json."""
    if kind not in REVISION_KINDS:
        raise ScriptError("unknown revision kind %r" % kind)
    revs = list(meta.get("revisions") or [])
    digest = _snapshot_hash(files, meta)
    last = revs[-1] if revs else None
    if last and last.get("hash") == digest:
        return None
    now = _utcnow()
    if (last and kind == "save" and last.get("kind") == "save" and last.get("by") == by
            and not last.get("published_as")
            and _age_seconds(last.get("started") or last.get("at"), now) < COALESCE_SECONDS):
        revs.pop()
        n, started, edits = last["n"], last.get("started") or last.get("at"), int(last.get("edits") or 1) + 1
    else:
        n, started, edits = max((r["n"] for r in revs), default=0) + 1, now, 1
    rdir = d / "revisions" / str(n)
    _write_tree(rdir / "files", files)
    frozen = {k: meta.get(k) for k in _SNAPSHOT_KEYS}
    frozen["connections"] = meta.get("connections") or []
    frozen["satom"] = meta.get("satom") or []
    frozen.update({"n": n, "at": now, "by": by, "kind": kind,
                   "note": str(note or "").strip()[:200], "entry": ENTRY})
    _write_json(rdir / "meta.json", frozen)
    revs.append({"n": n, "at": now, "started": started, "by": by, "kind": kind,
                 "note": frozen["note"], "files": len(files), "hash": digest, "edits": edits})
    meta["revisions"] = revs
    _prune_revisions(d, meta)
    return n


def _prune_revisions(d: Path, meta: dict) -> None:
    revs = meta.get("revisions") or []
    if len(revs) <= MAX_REVISIONS:
        return
    keep = revs[-MAX_REVISIONS:]
    live = meta.get("published")
    if live and live not in [r["n"] for r in keep]:
        # The version operators run stays listed, however old.
        keep = [r for r in revs if r["n"] == live] + keep[1:]
    kept = {r["n"] for r in keep}
    drop, meta["revisions"] = [r for r in revs if r["n"] not in kept], keep
    for r in drop:
        shutil.rmtree(d / "revisions" / str(int(r["n"])), ignore_errors=True)


def revision(slug: str, n: int) -> dict | None:
    rdir = _dir(slug) / "revisions" / str(int(n))
    frozen = _read_json(rdir / "meta.json")
    if not frozen:
        return None
    frozen["files"] = _read_tree(rdir / "files")
    return frozen


def restore_revision(slug: str, n: int, by: str) -> dict:
    r = revision(slug, n)
    if r is None:
        raise ScriptError("no revision %s" % n)
    meta = _read_json(_dir(slug) / "meta.json")
    keys = _SNAPSHOT_KEYS + tuple(k for k in ("connections", "satom") if k in r)
    return save_draft(slug, r["files"], {**meta, **{k: r.get(k) for k in keys}},
                      by, kind="restore", note="from r%d" % int(n))


def snapshot(slug: str, ref: str) -> dict | None:
    """``draft``, ``v<n>`` (published version) or ``r<n>`` (revision) ->
    ``{"files": ..., "settings": ...}``; None when it does not exist."""
    ref = str(ref or "")
    if ref == "draft":
        src = get(slug)
    elif re.fullmatch(r"v\d{1,6}", ref):
        src = version(slug, int(ref[1:]))
    elif re.fullmatch(r"r\d{1,6}", ref):
        src = revision(slug, int(ref[1:]))
    else:
        raise ScriptError("unknown reference %r" % ref)
    if src is None:
        return None
    return {"files": src.get("files") or {},
            "settings": {k: src.get(k) for k in _SNAPSHOT_KEYS if k in src}}


DIFF_CAP = 200 * 1024


def diff(slug: str, a: str, b: str) -> dict:
    """Unified diff from ``a`` to ``b`` per file, plus the settings/form that
    changed. Text only: the library holds no binary files."""
    sa, sb = snapshot(slug, a), snapshot(slug, b)
    if sa is None or sb is None:
        raise ScriptError("nothing to compare: %s does not exist" % (a if sa is None else b))
    out = []
    fa, fb = sa["files"], sb["files"]
    for name in sorted(set(fa) | set(fb)):
        old, new = fa.get(name), fb.get(name)
        if old == new:
            continue
        status = "added" if old is None else "removed" if new is None else "changed"
        text = "".join(difflib.unified_diff(
            (old or "").splitlines(keepends=True), (new or "").splitlines(keepends=True),
            fromfile="%s/%s" % (a, name), tofile="%s/%s" % (b, name), n=3))
        if len(text) > DIFF_CAP:
            text = text[:DIFF_CAP] + "\n... (diff truncated)\n"
        out.append({"file": name, "status": status, "diff": text})
    settings = [k for k in _SNAPSHOT_KEYS
                if k in sa["settings"] and k in sb["settings"]
                and sa["settings"][k] != sb["settings"][k]]
    return {"a": a, "b": b, "files": out, "settings_changed": settings}


# ---------------------------------------------------------------------------
#  scripts
# ---------------------------------------------------------------------------
STARTER = '''"""Starter script. Fill in the form fields under the Form tab; their values
arrive in `inputs`, keyed by the field name."""
from satom_script import inputs, result, log

name = inputs.get("name") or "world"
log("hello, %s" % name)
result({"greeting": "hello, %s" % name})
'''

STARTER_FIELDS = [{"name": "name", "type": "text", "label": "Name",
                   "required": False, "help": "Who to greet", "default": None}]


def exists(slug: str) -> bool:
    try:
        return (_dir(slug) / "meta.json").is_file()
    except ScriptError:
        return False


def get(slug: str) -> dict | None:
    d = _dir(slug)
    meta = _read_json(d / "meta.json")
    if not meta:
        return None
    meta["files"] = _read_tree(d / "draft")
    meta["problems"] = syntax_problems(meta["files"])
    return meta


def list_scripts() -> list[dict]:
    out = []
    if not LIBRARY_DIR.is_dir():
        return out
    for d in sorted(LIBRARY_DIR.iterdir()):
        if not d.is_dir() or not _SLUG_RE.match(d.name):
            continue
        meta = _read_json(d / "meta.json")
        if meta:
            out.append({k: meta.get(k) for k in (
                "slug", "name", "description", "audience", "network", "published",
                "updated_at", "updated_by", "draft_changed")}
                | {"fields": len(meta.get("fields") or []),
                   "versions": len(meta.get("versions") or []),
                   "revisions": len(meta.get("revisions") or []),
                   "latest": (meta.get("revisions") or [{}])[-1].get("n")})
    return out


def create(slug: str, name: str, by: str) -> dict:
    slug = validate_slug(slug)
    d = _dir(slug)
    if (d / "meta.json").exists():
        raise ScriptError("a script with the id %r already exists" % slug)
    settings = clean_settings({"name": name or slug, "fields": STARTER_FIELDS})
    now = _utcnow()
    # "revisions": [] marks a script born with the history. The starter
    # template is not a version: the first save is v1.
    meta = {"slug": slug, **settings, "entry": ENTRY, "versions": [], "revisions": [],
            "published": None, "draft_changed": True,
            "created_by": by, "created_at": now, "updated_by": by, "updated_at": now}
    with _locked(d):
        _write_tree(d / "draft", {ENTRY: STARTER})
        _write_json(d / "meta.json", meta)
    return get(slug)


def save_draft(slug: str, files: Any, settings: dict, by: str,
               kind: str = "save", note: str = "") -> dict:
    """Save the editor's tree and the settings/form, and record the result in
    the draft history. Syntax errors do not block a draft (an editor that
    refuses to save half-written code loses work); they block publishing."""
    d = _dir(slug)
    with _locked(d):
        meta = _read_json(d / "meta.json")
        if not meta:
            raise ScriptError("no script %r" % slug)
        files = validate_files(files)
        settings = dict(settings or {})
        try:
            man = manifest_of(files)
        except ScriptError:
            man = None                    # shown as a problem; the draft still saves
            settings.pop("manifest", None)
        if man is not None:
            # The code says it: what the editor's form sent for these keys is
            # replaced (the editor shows them read-only), never merged.
            man.pop("id", None)
            settings.update(man)
        clean = clean_settings({**meta, **settings})
        if "revisions" not in meta:
            # A script from before the history existed: keep what it held
            # as the first version before overwriting it.
            _record_revision(d, meta, _read_tree(d / "draft"),
                             meta.get("updated_by") or meta.get("created_by") or "?", "created")
        _write_tree(d / "draft", files)
        meta.update(clean)
        if man is not None:
            meta["manifest"] = True
        elif not manifest_problems(files):
            meta.pop("manifest", None)    # the block was removed: the form is the UI's again
        meta.update({"updated_by": by, "updated_at": _utcnow(), "draft_changed": True})
        _record_revision(d, meta, files, by, kind, note)
        _write_json(d / "meta.json", meta)
    return get(slug)


def publish(slug: str, note: str, by: str) -> dict:
    d = _dir(slug)
    with _locked(d):
        return _publish(d, slug, note, by)


def _publish(d: Path, slug: str, note: str, by: str) -> dict:
    meta = _read_json(d / "meta.json")
    if not meta:
        raise ScriptError("no script %r" % slug)
    files = _read_tree(d / "draft")
    validate_files(files)
    probs = syntax_problems(files)
    if probs:
        p = probs[0]
        raise ScriptError("cannot publish: %s line %s: %s" % (p["file"], p["line"], p["message"]))
    versions = meta.get("versions") or []
    # One numbering: every save is version N of the script (a revision), and
    # publishing approves THAT number -- what the editor showed as v7 is what
    # operators run as v7. A draft from before the history is recorded first.
    _record_revision(d, meta, files, by, "save")
    n = int(meta["revisions"][-1]["n"])
    if any(int(v["n"]) == n for v in versions):
        raise ScriptError("v%d is already published; edit the script to make a new version" % n)
    vdir = d / "versions" / str(n)
    _write_tree(vdir / "files", files)
    frozen = {k: meta.get(k) for k in ("name", "fields", "network", "timeout", "entry")}
    frozen["credentials"] = meta.get("credentials") or []
    frozen["connections"] = meta.get("connections") or []
    frozen["satom"] = meta.get("satom") or []
    frozen.update({"n": n, "published_by": by, "published_at": _utcnow(),
                   "note": str(note or "").strip()[:500]})
    _write_json(vdir / "meta.json", frozen)
    versions.append({"n": n, "at": frozen["published_at"], "by": by,
                     "note": frozen["note"], "files": len(files)})
    meta.update({"versions": versions, "published": n, "draft_changed": False,
                 "updated_by": by, "updated_at": _utcnow()})
    meta["revisions"][-1]["published_as"] = n
    _prune_versions(d, meta)
    _write_json(d / "meta.json", meta)
    return get(slug)


def _prune_versions(d: Path, meta: dict) -> None:
    versions = meta.get("versions") or []
    if len(versions) <= MAX_VERSIONS:
        return
    keep = versions[-MAX_VERSIONS:]
    if meta.get("published") and meta["published"] not in [v["n"] for v in keep]:
        keep = [v for v in versions if v["n"] == meta["published"]] + keep[1:]
    drop = {v["n"] for v in versions} - {v["n"] for v in keep}
    for n in drop:
        shutil.rmtree(d / "versions" / str(n), ignore_errors=True)
    meta["versions"] = keep


def version(slug: str, n: int) -> dict | None:
    vdir = _dir(slug) / "versions" / str(int(n))
    frozen = _read_json(vdir / "meta.json")
    if not frozen:
        return None
    frozen["files"] = _read_tree(vdir / "files")
    return frozen


def declared(slug: str, key: str) -> set[str]:
    """What the draft or the published version declares under *key*
    (``connections`` or ``satom``)."""
    meta = _read_json(_dir(slug) / "meta.json")
    pub = {}
    if meta.get("published"):
        pub = _read_json(_dir(slug) / "versions" / str(int(meta["published"])) / "meta.json")
    return {str(x) for m in (meta, pub) for x in m.get(key) or []}


def restore(slug: str, n: int, by: str) -> dict:
    v = version(slug, n)
    if v is None:
        raise ScriptError("no version %s" % n)
    meta = _read_json(_dir(slug) / "meta.json")
    return save_draft(slug, v["files"], {**meta, "fields": v["fields"],
                                         "network": v["network"],
                                         "timeout": v["timeout"],
                                         "credentials": v.get("credentials") or [],
                                         "connections": v.get("connections") or [],
                                         "satom": v.get("satom") or []},
                      by, kind="restore", note="from v%d" % int(n))


def delete(slug: str) -> None:
    d = _dir(slug)
    if not d.is_dir():
        raise ScriptError("no script %r" % slug)
    trash = d.parent / (".deleted-" + d.name + "-" + uuid.uuid4().hex[:6])
    os.replace(d, trash)
    shutil.rmtree(trash, ignore_errors=True)


# ---------------------------------------------------------------------------
#  upload / download
# ---------------------------------------------------------------------------
MAX_UPLOAD_BYTES = 4 * 1024 * 1024


def files_from_upload(filename: str, data: bytes) -> dict[str, str]:
    """A .py file -> {name: text}; a .zip -> its text files.

    The zip is read member by member with a hard cap per member and in total
    (a zip bomb stops at the cap), every name goes through validate_path, and
    symlinks and directories are skipped, never followed."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise ScriptError("upload larger than %d MiB" % (MAX_UPLOAD_BYTES // (1024 * 1024)))
    name = (filename or "").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if name.lower().endswith(".zip"):
        return _files_from_zip(data)
    path = validate_path(name)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ScriptError("%s is not UTF-8 text" % name)
    validate_files({path: text, **({} if path == ENTRY else {ENTRY: ""})})
    return {path: text}


def _files_from_zip(data: bytes) -> dict[str, str]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ScriptError("not a valid zip file")
    out: dict[str, str] = {}
    total = 0
    members = [m for m in zf.infolist() if not m.is_dir()]
    names = [m.filename for m in members]
    # A zip of a folder ("myscript/main.py") is unwrapped to its contents.
    prefix = ""
    tops = {n.split("/", 1)[0] for n in names}
    if len(tops) == 1 and all("/" in n for n in names):
        top = tops.pop()
        # Only a real folder name is unwrapped: "../x.py" or "/x.py" must be
        # refused by validate_path, not silently re-rooted.
        if top not in (".", "..") and _PATH_SEG_RE.match(top):
            prefix = top + "/"
    for m in members:
        mode = (m.external_attr >> 16) & 0o170000
        if mode == 0o120000:          # symlink
            continue
        rel = m.filename[len(prefix):] if prefix else m.filename
        if rel.startswith("__MACOSX/") or rel.split("/")[-1].startswith("."):
            continue
        if "__pycache__" in rel.split("/") or rel.endswith(".pyc"):
            continue
        path = validate_path(rel)
        if len(out) >= MAX_FILES:
            raise ScriptError("the zip has more than %d files" % MAX_FILES)
        with zf.open(m) as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise ScriptError("%s is larger than %d KiB" % (path, MAX_FILE_BYTES // 1024))
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            raise ScriptError("the zip expands past %d MiB" % (MAX_TOTAL_BYTES // (1024 * 1024)))
        try:
            out[path] = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ScriptError("%s is not UTF-8 text" % path)
    if not out:
        raise ScriptError("the zip contains no usable text files")
    return out


def zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, content in sorted(files.items()):
            zf.writestr(path, content)
    return buf.getvalue()


# ---------------------------------------------------------------------------
#  runs
# ---------------------------------------------------------------------------
def _slug_from(filename: str) -> str:
    stem = os.path.basename(str(filename or "")).rsplit(".", 1)[0].lower()
    stem = re.sub(r"[^a-z0-9_-]+", "-", stem).strip("-_")
    return stem[:48]


def import_new(filename: str, data: bytes, by: str, *, taken=None) -> tuple[str, str]:
    """A new script from an uploaded ``.py`` / ``.zip`` (``(slug, name)``).
    The SATOM block gives the id (``"id"``), the name and the settings;
    without a block the file name gives the id. ``taken(slug)`` says whether
    an app already uses the id (the caller's check: this module has no
    database)."""
    if str(filename or "").lower().endswith(".py"):
        # One file is main.py whatever it was called on the author's disk.
        files = files_from_upload(ENTRY, data)
    else:
        files = files_from_upload(filename, data)
    if ENTRY not in files:
        raise ScriptError("the upload has no %s" % ENTRY)
    man = manifest_of(files)          # a block that cannot be used refuses the import
    slug = (man or {}).get("id") or _slug_from(filename)
    try:
        slug = validate_slug(slug)
    except ScriptError:
        raise ScriptError("no usable id: put \"id\": \"my-script\" in SATOM = {...} "
                          "or name the file my-script.py") from None
    if exists(slug) or (taken is not None and taken(slug)):
        raise ScriptError("the id %r is already used: change \"id\" in SATOM = {...} "
                          "(or rename the file)" % slug)
    name = (man or {}).get("name") or slug
    create(slug, name, by)
    save_draft(slug, files, {}, by, kind="upload",
               note="imported from %s" % os.path.basename(str(filename))[:120])
    return slug, name


KIT_EXAMPLE = '''"""LB members and their owner.

For each name or address: which FortiWeb / FortiADC virtual servers answer for
it (SATOM's LB cache), their pool members, the members' host names (PTR), and
-- when the "cmdb" connection is declared -- what the CMDB says about each.
"""
SATOM = {
    "id": "lb-members-owner",
    "name": "LB members and their owner",
    "inputs": {
        "query": {"label": "Name or address", "type": "text", "required": True,
                  "help": "A host name, a virtual server address or a member address"},
        "ask_cmdb": {"label": "Ask the CMDB about each member", "type": "checkbox"},
    },
    "satom": ["lb_lookup", "dns_lookup"],
    "connections": ["cmdb"],
    "network": "none",
    "timeout": 120,
}

from satom_script import ConnectionError, connection, inputs, log, result, satom

lb = satom.lb_lookup(inputs["query"])
log("%d virtual server(s), %d member(s)" % (len(lb["rows"]), len(lb["members"])))

names = satom.dns_lookup(lb["members"]) if lb["members"] else {"ptr": [], "unresolved": []}
owners = []
if inputs.get("ask_cmdb"):
    cmdb = connection("cmdb")
    for m in names["ptr"]:
        try:
            r = cmdb.get("/hosts/" + m["hostname"])
            owners.append({**m, "status": r.status, "owner": (r.json() or {}).get("owner")
                           if r.ok else None})
        except ConnectionError as exc:
            owners.append({**m, "status": "error", "owner": None, "error": str(exc)})

result({
    "virtual_servers": [{k: v for k, v in row.items() if not k.startswith("_")}
                        for row in lb["rows"]],
    "members": [{"ip": ip, "hostname": next((p["hostname"] for p in names["ptr"]
                                             if p["ip"] == ip), "")}
                for ip in lb["members"]],
    "owners": owners,
    "not_found": lb["unmatched"],
})
'''

KIT_MOCKS = {
    "satom": {
        "lb_lookup": {"rows": [{"Entry": "www.example.com", "Policy": "web-www",
                                "Pool": "pool-www", "Path": "web-www > pool-www > ...",
                                "_members": [{"ip": "192.0.2.21", "port": "443", "status": "up"},
                                             {"ip": "192.0.2.22", "port": "443",
                                              "status": "up"}]}],
                      "members": ["192.0.2.21", "192.0.2.22"], "unmatched": [],
                      "gateways": [], "not_found": []},
        "dns_lookup": {"rows": [], "unresolved": ["192.0.2.22"],
                       "ptr": [{"ip": "192.0.2.21", "hostname": "web01.example.com"}]},
        "devices": {"rows": [{"id": 1, "name": "fwb-lab", "kind": "fortiweb",
                              "version": "7.6.4", "host": "192.0.2.10", "ip": "192.0.2.10"}]},
    },
    "connections": {
        "cmdb": {"GET /hosts/web01.example.com": {"status": 200,
                                                   "json": {"owner": "Web team"}},
                 "GET *": {"status": 404, "json": {"error": "not found"}}},
    },
}

KIT_README = '''# SATOM script developer kit (SATOM %(version)s)

Write and try a SATOM script on your own computer, then upload it.

    satom_script.py      the SDK a script imports (the same file SATOM runs)
    script_manifest.py   reads the SATOM = {...} block (never runs it)
    example/main.py      a complete script
    example/mocks.json   canned answers for it

## Try the example

    python3 satom_script.py form example/main.py
    python3 satom_script.py run example/main.py --input query=www.example.com \\
        --input ask_cmdb=yes --mocks example/mocks.json

## One file says everything

`main.py` starts with a `SATOM = {...}` block: the form (`inputs`), the
connections it calls, the SATOM data it reads (`satom`), the network mode and
the timeout. SATOM reads it (it never runs it); uploading the file
(Plugin Studio > Apps > Import a script) creates the app with that form.

    from satom_script import inputs, connection, satom, log, result

    inputs["query"]                      # a form field, typed
    satom.devices(product="fortiweb")    # SATOM's devices you may see
    satom.lb_lookup("www.example.com")   # LB cache: virtual servers, pools, members
    satom.dns_lookup(["192.0.2.21"])     # SATOM's resolvers, with PTR names
    connection("cmdb").get("/hosts/x")   # a connection (SATOM holds the secret)
    log("text"); result({...})           # the run's log and its output

## mocks.json

    {"satom": {"lb_lookup": {...}, "dns_lookup": {...}, "devices": {"rows": [...]}},
     "connections": {"cmdb": {"GET /hosts/web01": {"status": 200, "json": {...}},
                              "GET *": {"status": 404, "json": {}},
                              "sql": {"columns": [...], "rows": [...]}}}}

A connection answer is looked up as "METHOD path", then "METHOD *", then "*";
a server connection's `.server("files.list", ...)` answers from
`"server": {"files.list": {...}}`.
A call to a connection or SATOM data that main.py does not declare is
refused, as SATOM refuses it.

In SATOM the script runs in a jail with no network (unless it asks for it),
and `satom.*` answers for the person who runs it, in the ADOM they started it
from.
'''


def developer_kit() -> tuple[str, bytes]:
    """``(file name, zip bytes)`` of the developer kit."""
    here = Path(__file__).resolve().parent
    try:
        ver = (APP_DIR / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        ver = "dev"
    files = {"satom_script.py": (here / "script_sdk.py").read_text(encoding="utf-8"),
             "script_manifest.py": (here / "script_manifest.py").read_text(encoding="utf-8"),
             "README.md": KIT_README % {"version": ver},
             "example/main.py": KIT_EXAMPLE,
             "example/mocks.json": json.dumps(KIT_MOCKS, indent=2) + "\n"}
    return "satom-script-kit-%s.zip" % ver, zip_bytes(files)


_RID_RE = re.compile(r"^[0-9]{8}-[0-9]{6}-[a-z0-9_-]{1,48}-[0-9a-f]{6}$")


def _new_request_id(slug: str) -> str:
    return "%s-%s-%s" % (datetime.utcnow().strftime("%Y%m%d-%H%M%S"), slug,
                         uuid.uuid4().hex[:6])


_NO_USER = object()


def enqueue_run(slug: str, *, version_ref: str | int, raw_inputs: Any, by: str,
                trigger: str = "test", node: str = "", wrap=None,
                sealed: dict | None = None, user=_NO_USER, connect=None,
                grant_data=None, product: str | None = None,
                rehearsal: bool = False) -> dict:
    """Validate the inputs against the form OF THAT VERSION and queue a run.

    ``version_ref``: ``"draft"`` (administrators' test runs) or a published
    version number. The request carries the inputs, including password
    values, in a 0600 file the runner deletes as it claims it; the status
    record only ever holds the masked form.

    ``wrap(slug, credentials) -> (tokens, missing, vault_info)`` comes from
    the caller (``script_vault.wrap_for_run``): this module never talks to the
    vault, so the runner that imports it cannot either.

    ``sealed``: ``{"fields": [password field names], "wrap": callable ->
    (token, vault_info)}`` -- the saved password values of a schedule, kept
    in the vault and delivered wrapped like credentials.

    ``connect(slugs) -> (entries, missing)`` hands over the Studio
    connections the script declares (``studio_connections.for_runner``, the
    default): definitions plus single-use wrapped vault tokens for their
    secrets, which the runner unwraps OUTSIDE the jail (``studio_broker``).
    No secret of a connection is ever written into the request.

    ``grant_data(user, ops, product, ttl) -> {"url", "token"}`` hands over the
    SATOM data the script declares (``satom``; ``script_data.grant``, the
    default): a signed, short-lived, read-only grant for ``user`` in ADOM
    ``product`` (the caller's ADOM when not given). The runner's broker spends
    it; the script never sees it. A run without a person (``user`` None)
    cannot read SATOM data: there is nobody whose ADOMs would bound it.

    ``rehearsal``: the script really runs, but the runner's broker sends
    nothing that changes something (a store, an API, SQL, a server)."""
    slug = validate_slug(slug)
    _queue_has_room()
    if version_ref == "draft":
        meta = _read_json(_dir(slug) / "meta.json")
        if not meta:
            raise ScriptError("no script %r" % slug)
        files = _read_tree(_dir(slug) / "draft")
        validate_files(files)
        probs = syntax_problems(files)
        if probs:
            p = probs[0]
            raise ScriptError("%s line %s: %s" % (p["file"], p["line"], p["message"]))
        fields, network, timeout = meta["fields"], meta["network"], meta["timeout"]
        creds = meta.get("credentials") or []
        conns = meta.get("connections") or []
        ops = meta.get("satom") or []
    else:
        frozen = version(slug, int(version_ref))
        if frozen is None:
            raise ScriptError("no version %s of %r" % (version_ref, slug))
        fields, network, timeout = frozen["fields"], frozen["network"], frozen["timeout"]
        creds = frozen.get("credentials") or []
        conns = frozen.get("connections") or []
        ops = frozen.get("satom") or []
        version_ref = int(version_ref)
    sealed_fields = set((sealed or {}).get("fields") or [])
    pw_names = {f["name"] for f in fields if f["type"] == "password"}
    sealed_fields &= pw_names                      # only password fields are sealed
    relaxed = [dict(f, required=False) if f["name"] in sealed_fields else f for f in fields]
    inputs = resolve_inputs(relaxed, raw_inputs)
    for n in sealed_fields:
        inputs.pop(n, None)
    # Database fields: the stored keys become rows NOW, read with the ADOMs of
    # ``user`` (whoever queues the run: the operator, or a schedule's owner).
    # No caller may skip naming the user — an unnamed one would read unscoped.
    db_payload: dict[str, Any] = {}
    if any(f["type"] in DB_FIELD_TYPES for f in fields):
        if user is _NO_USER:
            raise ScriptError("internal: a run with database fields needs the "
                              "user it runs for")
        from . import db_lookup
        from .product_scope import adoms_of
        try:
            db_payload = db_lookup.expand(fields, inputs,
                                          adoms_of(user) if user is not None else None)
        except db_lookup.LookupError_ as exc:
            raise ScriptError(str(exc))
    conn_req: dict[str, Any] = {}
    if conns:
        if connect is None:
            # Imported here, like db_lookup above: only the web side queues
            # runs, and the runner that imports this module has no database.
            from .studio_connections import for_runner as connect
        conn_missing = []
        for cslug in conns:
            # One at a time (2026-11-12, FA-0016): a connection that cannot be
            # handed to the script (no secret saved, no vault, the vault
            # refused) no longer stops the run -- a script may only need it
            # on some paths (an import of a file next to a sync through an
            # API). The runner's broker answers every call to it with the
            # reason; nothing secret is in that entry.
            try:
                got, miss = connect([cslug])
            except ValueError as exc:
                conn_req[cslug] = {"unavailable": str(exc) or exc.__class__.__name__}
                continue
            conn_req.update(got)
            conn_missing.extend(miss)
        if conn_missing:
            raise ScriptError("this script declares connections that do not exist: %s"
                              % ", ".join(conn_missing))
    data_req: dict[str, Any] = {}
    if ops:
        if user is _NO_USER or user is None:
            raise ScriptError("this script reads SATOM data (%s), which is read for the "
                              "person who runs it; this run has no person (a schedule "
                              "without an owner?)" % ", ".join(ops))
        if grant_data is None:
            # Web side only, like db_lookup: the runner never queues runs.
            from .script_data import grant as grant_data
        try:
            data_req = dict(grant_data(user, list(ops), product, timeout + QUEUE_WAIT_S))
        except ValueError as exc:
            raise ScriptError(str(exc))
        data_req["ops"] = list(ops)
    tokens, missing, vault_info = {}, [], {}
    sealed_req = None
    if sealed_fields:
        token, info = sealed["wrap"]()
        if not token:
            raise ScriptError("the saved password values of this run are missing "
                              "from the vault")
        sealed_req = {"token": token, "fields": sorted(sealed_fields)}
        vault_info = info
    if creds:
        if wrap is None:
            raise ScriptError("this script uses credentials, which need a vault")
        tokens, missing, info = wrap(slug, creds)
        vault_info = info or vault_info
    rid = _new_request_id(slug)
    now = _utcnow()
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    REQ_DIR.mkdir(parents=True, exist_ok=True)
    status = {"request_id": rid, "slug": slug, "version": version_ref,
              "trigger": trigger, "requested_by": by, "queued_at": now,
              "status": "queued", "network": network, "timeout": timeout,
              "inputs": {**shown_inputs(fields, inputs),
                         **{n: "%d rows" % len(v.get("rows") or [])
                            for n, v in db_payload.items()
                            if isinstance(v, dict) and "rows" in v},
                         **{n: "********" for n in sealed_fields}}, "node": node,
              "credentials": [c["name"] for c in creds], "credentials_missing": missing,
              "connections": list(conns), "satom": list(ops)}
    _write_json(STATUS_DIR / (rid + ".json"), status)
    req = {"request_id": rid, "slug": slug, "version": version_ref,
           "inputs": {**inputs, **db_payload}, "requested_by": by, "trigger": trigger,
           "queued_at": now, "credentials": tokens, "vault": vault_info,
           "sealed_inputs": sealed_req, "connections": conn_req,
           "satom_data": data_req or None, "rehearsal": bool(rehearsal),
           "ca_bundle": _trust_bundle() if conn_req else ""}
    if conn_req or tokens or sealed_req:
        from . import outbound_proxy
        req["proxy"] = outbound_proxy.wire()
    _write_json(REQ_DIR / (rid + ".json"), req, mode=0o600)
    return status


def cancel_queued(rid: str, why: str) -> bool:
    """Take a run back that the runner has not claimed yet. False = too late,
    it is running (whoever removes the request file owns it)."""
    try:
        (REQ_DIR / (rid + ".json")).unlink()
    except OSError:
        return False
    f = STATUS_DIR / (rid + ".json")
    _write_json(f, {**(_read_json(f) or {}), "status": "failed", "error": why,
                    "finished_at": _utcnow()})
    return True


#: How long a queued run may wait before the runner takes it, for the lifetime
#: of its SATOM data grant (a run waits behind at most MAX_QUEUED others).
QUEUE_WAIT_S = 900

#: Runs waiting at most. The runner works MAX_PARALLEL at a time; a queue
#: that anyone allowed to run scripts can grow without end is a way to keep
#: everybody else's runs waiting for hours.
MAX_QUEUED = 50
#: Run records kept: younger than STATUS_KEEP_DAYS, and at most STATUS_KEEP.
STATUS_KEEP_DAYS = 30
STATUS_KEEP = 3000


def _queue_has_room() -> None:
    try:
        waiting = sum(1 for p in REQ_DIR.glob("*.json") if not p.name.startswith("."))
    except OSError:
        waiting = 0
    if waiting >= MAX_QUEUED:
        raise ScriptError("the scripts queue is full (%d runs waiting); try again when "
                          "some have finished" % waiting)


def prune_status(now: float | None = None) -> int:
    """Delete finished run records older than STATUS_KEEP_DAYS, and the
    oldest beyond STATUS_KEEP. A queued or running record is never touched.
    Returns how many were removed."""
    import time as _t
    if not STATUS_DIR.is_dir():
        return 0
    now = now if now is not None else _t.time()
    paths = sorted(STATUS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    gone = 0
    for i, p in enumerate(paths):
        try:
            old = now - p.stat().st_mtime > STATUS_KEEP_DAYS * 86400
        except OSError:
            continue
        if not old and i < STATUS_KEEP:
            continue
        if (_read_json(p) or {}).get("status") in ("queued", "running"):
            continue
        try:
            p.unlink()
            gone += 1
        except OSError:
            pass
    return gone


def _trust_bundle() -> str:
    """The node's TLS trust bundle path (Settings > Trust store) for the
    connection calls the runner makes; '' = the public roots."""
    try:
        from . import trust_store
        v = trust_store.verify_param()
    except Exception:  # noqa: BLE001
        return ""
    return v if isinstance(v, str) else ""


def run_status(rid: str) -> dict | None:
    if not rid or not _RID_RE.match(rid):
        return None
    d = _read_json(STATUS_DIR / (rid + ".json"))
    return d or None


def _slug_runs(slug: str) -> list[tuple[Path, dict]]:
    if not STATUS_DIR.is_dir():
        return []
    out = []
    for p in sorted(STATUS_DIR.glob("*-%s-*.json" % validate_slug(slug))):
        d = _read_json(p)
        if d and d.get("slug") == slug:
            out.append((p, d))
    return out


def runs_full(slug: str) -> list[dict]:
    """Every run record of *slug*, output and result included (the app's
    Download data)."""
    return [d for _p, d in _slug_runs(slug)]


def delete_runs(slug: str) -> int:
    """Delete the finished run records of *slug* (the app's Reset). A queued
    or running record is kept: the runner still writes it."""
    gone = 0
    for p, d in _slug_runs(slug):
        if d.get("status") in ("queued", "running"):
            continue
        try:
            p.unlink()
            gone += 1
        except OSError:
            pass
    return gone


def recent_runs(slug: str | None = None, limit: int = 30) -> list[dict]:
    if not STATUS_DIR.is_dir():
        return []
    paths = sorted(STATUS_DIR.glob("*.json"), reverse=True)
    out = []
    for p in paths:
        if slug and ("-%s-" % slug) not in p.name:
            continue
        d = _read_json(p)
        if d and (not slug or d.get("slug") == slug):
            d.pop("output", None)
            d.pop("result", None)
            out.append(d)
        if len(out) >= limit:
            break
    return out
