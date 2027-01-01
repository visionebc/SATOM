"""Before SATOM writes to a device, the device must hold what SATOM believes.

``BaseClient._request`` asks :func:`refused_response` before every REST write of the
five products, whoever makes it (a page, a job, a schedule, a script, the API). The
object is read from the device and compared, whole, with SATOM's copy of it
(``device_objects``); a row of a table is compared with the whole table:

* the same: the write goes on, and only the change is sent;
* different: nothing is sent. The answer names every field with both values, the
  difference goes to the audit log, and SATOM's copy takes the device's values, so
  whoever looks again sees the truth and may save again.

After a write the copy follows the device (:func:`follow`): without it SATOM would
stop at its own change.

* not read: nothing is sent either. A device that does not answer, or a comparison
  that fails, has proved nothing.

What SATOM has nothing to compare with never stops a write: an object it holds no copy
of, a new object, secrets, counters. What puts a protection back by itself
(``change_freeze.passing``) is written anyway, and the reason is recorded.
"""
from __future__ import annotations

import contextlib
import json
import logging
import shlex
from contextvars import ContextVar
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote

from . import change_freeze, secret_mask
from .change_undo import _NOISE
from .object_refresh import _ABSENT, _snorm

log = logging.getLogger(__name__)

ERRCODE = "device-differs"
UNREAD = "device-unread"
_FAILED = object()     # the device did not answer, or refused the read
_OPS = {"POST": "create", "PUT": "update", "PATCH": "update", "DELETE": "delete",
        "add": "create", "set": "update", "update": "update", "delete": "delete"}
#: The clock of the device: different at every read.
_CLOCKS = {"system_time_manual", "system_time"}
_CMDB = "/api/v2/cmdb/"
#: What the last refused write of this thread found (the page shows it as a table).
_FOUND: ContextVar = ContextVar("device_match_found", default=None)
#: The caller re-reads what it wrote and stores it itself (``FortiWebOps``).
_FOLLOWED: ContextVar = ContextVar("device_match_followed", default=False)


@contextlib.contextmanager
def followed():
    token = _FOLLOWED.set(True)
    try:
        yield
    finally:
        _FOLLOWED.reset(token)


@dataclass
class Target:
    """What one write touches: an object, or the table ``sub`` of object ``name``."""
    product: str
    op: str
    logical: str
    name: str = ""
    sub: str = ""
    path: str = ""          # what to read (FortiAnalyzer: the JSON-RPC url)
    params: dict | None = None
    cli: str = ""           # FortiGate: the same table in the copy taken from its command line

    @property
    def kept(self) -> str:
        """The name the copy gives to the table ``sub``."""
        from .gui_products import ADC_CHILD, ADC_INLINE
        return ADC_INLINE.get(self.logical + ADC_CHILD + self.sub, self.sub)

    @property
    def label(self) -> str:
        return " ".join(x for x in (self.logical or self.cli[4:], self.name, self.sub) if x)


# -- which object is it? ---------------------------------------------------- #
def _split_urn(product: str, version: str, path: str) -> tuple[str, list]:
    """``(logical, what follows it in the path)`` by the longest registered URN."""
    from ..registry import loader
    path = "/" + path.strip("/")
    best = ("", "")
    for logical, urn in (loader.registry_for(product, version) or {}).items():
        urn = "/" + (urn or "").split("?")[0].strip("/")
        if (path == urn or path.startswith(urn + "/")) and len(urn) > len(best[1]):
            best = (logical, urn)
    rest = path[len(best[1]):].strip("/") if best[0] else ""
    return best[0], [unquote(s) for s in rest.split("/")] if rest else []


def locate(client, method: str, path: str, body=None, params=None) -> Target | None:
    """The object of SATOM's copy this write touches; None when there is none."""
    appliance = client.appliance
    product = getattr(appliance, "kind", "") or "fortiweb"
    version = getattr(client, "fw_version", "")
    base, _, query = (path or "").partition("?")
    if product == "fortianalyzer":
        call = ((body or {}).get("params") or [{}])[0] if isinstance(body, dict) else {}
        op, url = _OPS.get((body or {}).get("method")), str(call.get("url") or "")
        logical, rest = _split_urn(product, version, url)
        return Target(product, op, logical, rest[0] if rest else "", path=url) \
            if op and logical else None
    op = _OPS.get(str(method).upper())
    q = {k: v[0] for k, v in parse_qs(query).items()}
    q.update({k: str(v) for k, v in (params or {}).items() if v not in (None, "")})
    if op is None:
        return None
    if product == "fortiweb":
        from .object_refresh import target_of
        kind, logical, sub = target_of(base, version)
        return Target(product, op, logical, q.get("mkey", ""), sub or "", base) if kind else None
    if product == "fortiadc":
        entity = base.strip("/").removeprefix("api/")
        parent, child, sub = entity.partition("_child_")
        keep = {"vdom": q["vdom"]} if q.get("vdom") else {}
        if child:
            return Target(product, op, parent, q.get("pkey", ""), sub, base,
                          {**keep, "pkey": q.get("pkey", "")})
        name = "" if q.get("mkey") == entity else q.get("mkey", "")   # a settings entity
        return Target(product, op, entity, name, path=base,
                      params={**keep, **({"mkey": name} if name else {})})
    if product == "fortigate":
        # /api/v2/cmdb/<a[.b]>/<table>[/<key>[/<table inside it>/...]]
        parts = base[len(_CMDB):].strip("/").split("/") if base.startswith(_CMDB) else []
        if len(parts) < 2:
            return None
        logical = _split_urn(product, version, _CMDB + "/".join(parts[:2]))[0]
        return Target(product, "update" if len(parts) > 3 else op, logical,
                      unquote(parts[2]) if len(parts) > 2 else "",
                      path=_CMDB + "/".join(parts[:3]),
                      params={"vdom": q["vdom"]} if q.get("vdom") else None,
                      cli="cli:" + " ".join([parts[0].replace(".", " "), parts[1]]))
    logical, rest = _split_urn(product, version, base)
    return Target(product, op, logical, rest[0] if rest else "", path=base) if logical else None


# -- the two sides ----------------------------------------------------------- #
def _get(client, t: Target, path: str, params, name: str):
    if t.product == "fortiweb":
        from .fortiweb_ops import _path
        from .object_refresh import _read
        return _read(client, _path(path, name))
    if t.product == "fortiadc":
        resp = client._api("GET", path, params=params or None)
        return None if client._device_error(resp) else client._payload(resp)
    if t.product == "fortianalyzer":
        got, err = client.call("get", path)
        return None if err else got
    got, err = client._call("GET", path, params=params)
    if err:
        return _ABSENT if "404" in str(err)[:9] else None
    if isinstance(got, dict):
        got = got.get("results") if t.product == "fortigate" else got.get("objects", got)
    return got


def read(client, t: Target):
    """The object (or the rows of the table) on the device; ``_ABSENT`` when it says
    there is none, ``_FAILED`` when it did not answer, None when the answer is not one object."""
    try:
        got = _get(client, t, t.path, t.params, t.name)
    except Exception:  # noqa: BLE001
        return _FAILED
    if got is _ABSENT or got is None:
        return _FAILED if got is None else got
    if t.sub:
        return [r for r in got if isinstance(r, dict)] if isinstance(got, list) else None
    if isinstance(got, list):
        rows = [r for r in got if isinstance(r, dict)]
        return rows[0] if len(rows) == 1 else None
    return got if isinstance(got, dict) and got else None


def _read_in_list(client, t: Target):
    """The same object as the list of its table shows it, which is how the sync reads
    it: some tables leave a field out of the list or answer nothing by name."""
    path, params = t.path, {k: v for k, v in (t.params or {}).items() if k != "mkey"}
    if t.product == "fortiadc" and t.sub:       # the sync takes the rows from inside the parent
        path = "/api/%s" % t.logical
        params = {**{k: v for k, v in params.items() if k != "pkey"}, "mkey": t.name}
        try:
            got = _get(client, t, path, params, "")
        except Exception:  # noqa: BLE001
            return None
        got = got[0] if isinstance(got, list) and len(got) == 1 else got
        rows = got.get(t.kept) if isinstance(got, dict) else None
        return rows if isinstance(rows, list) else None
    if t.product in ("fortigate", "fortianalyzer", "fortiauthenticator"):
        path = path.rstrip("/").rsplit("/", 1)[0] + ("/" if t.product == "fortiauthenticator" else "")
    try:
        got = _get(client, t, path, params, "")
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(got, list):
        return None
    rows = [r for r in got if isinstance(r, dict) and _is_called(r, t.name)]
    if not rows and t.product != "fortiauthenticator":     # that one answers page by page
        return _ABSENT
    return rows[0] if len(rows) == 1 else None


def _is_called(row: dict, name: str) -> bool:
    """Is ``name`` one of the names or numbers this object goes by?"""
    uri = str(row.get("resource_uri") or "").rstrip("/").rsplit("/", 1)[-1]
    return name == uri or any(str(v).strip("\"'") == name for k, v in row.items()
                              if k in ("mkey", "_edit", "q_origin_key")
                              or str(k).lower().endswith(("id", "name")))


def _tree(rows_by_parent: dict, row) -> dict:
    """A stored object with its tables put back in as lists."""
    out = dict(row.payload or {})
    for kid in rows_by_parent.get(row.id, ()):
        out.setdefault(kid.subtable, [])
        if isinstance(out[kid.subtable], list):
            out[kid.subtable].append(_tree(rows_by_parent, kid))
    return out


def _roots(aid: int, t: Target, live=None) -> list:
    """The rows of SATOM's copy that hold the target, one per layer. The copy names an
    object its own way (name, mkey, id): the name in the write, the one the live object
    carries and, last, the names inside the stored object are tried."""
    from ..extensions import db
    from ..models_cache import DeviceObject as O
    from .device_store import _mkey_of
    for logical in filter(None, (t.logical, t.cli)):
        q = db.session.query(O).filter_by(appliance_id=aid, logical_name=logical, depth=0)
        if t.product == "fortiweb" and t.sub:
            q = q.filter_by(layer="deep")   # the only layer with the rows of a table
        rows = []
        if t.name:
            keys = {t.name} | ({_mkey_of(live)} if isinstance(live, dict) else set())
            other = q if t.product == "fortiauthenticator" else q.filter(
                db.or_(O.mkey.is_(None), O.mkey == ""))
            rows = q.filter(O.mkey.in_(sorted(keys - {""}))).limit(5).all() or [
                r for r in other.all() if _is_called(r.payload or {}, t.name)]
        else:
            rows = q.limit(5).all()
        if rows:
            one_each = len({r.layer for r in rows}) == len(rows)
            return sorted(rows, key=lambda r: r.layer != "config") if one_each else []
    return []


def keeps(aid: int, t: Target) -> bool:
    """Does SATOM keep a copy of this table at all? Asked before the device is read."""
    from ..extensions import db
    from ..models_cache import DeviceObject as O
    return db.session.query(O.id).filter(
        O.appliance_id == aid, O.depth == 0,
        O.logical_name.in_([x for x in (t.logical, t.cli) if x])).first() is not None


def _is_cli(row) -> bool:
    return row.logical_name.startswith("cli:")


def stored(root, t: Target):
    """What SATOM keeps under this row: the object, or the list of a table's rows (None:
    it never read that table)."""
    from ..extensions import db
    from ..models_cache import DeviceObject as O
    kids, frontier = {}, [root.id]
    if _is_cli(root):
        return {k: v.strip("'\"") if isinstance(v, str) else v for k, v in (root.payload or {}).items()
                if v is not None}
    if t.product != "fortiweb" or t.sub:
        while frontier:
            level = (db.session.query(O).filter(O.parent_id.in_(frontier))
                     .order_by(O.idx, O.id).all())
            for k in level:
                kids.setdefault(k.parent_id, []).append(k)
            frontier = [k.id for k in level]
    tree = _tree(kids, root)
    if not t.sub:
        return tree
    if isinstance(tree.get(t.kept), list):
        return tree[t.kept]
    # no rows kept: empty only when the copy says so (``sz_<table>``), else unknown
    return [] if str(tree.get("sz_%s" % t.sub)) == "0" else None


def _skip(key: str, value) -> bool:
    k = str(key).lower()
    return bool(_NOISE.match(k) or secret_mask.is_secret_key(k) or secret_mask._is_enc(value)
                or (isinstance(value, str) and value and (
                    set(value) == {"*"} or value.startswith("-----BEGIN") or len(value) > 4000)))


def _plain(v):
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in sorted(v.items(), key=lambda i: str(i[0]))
                if not _skip(k, x)}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return _snorm(v)


def _show(v) -> str:
    text = v if isinstance(v, str) else json.dumps(v, default=str)
    return text if len(text) <= 120 else text[:117] + "..."


def _names(v):
    """``[{"name": "a"}, {"name": "b"}]`` as the command line writes it: ``a b``."""
    if isinstance(v, list) and all(isinstance(r, dict) and ("q_origin_key" in r or "name" in r)
                                   for r in v):
        return " ".join(str(r.get("q_origin_key", r.get("name"))) for r in v)
    return v


def _same(mine, theirs, cli: bool) -> bool:
    if cli:
        theirs = _names(theirs)
        if isinstance(theirs, (list, dict)) or isinstance(mine, (list, dict)) \
                or len(str(theirs)) > 500:
            return True                     # written differently: cannot be compared
        try:
            mine = " ".join(shlex.split(str(mine))) if '"' in str(mine) else mine
        except ValueError:
            pass
    return _plain(mine) == _plain(theirs)


def differences(ours, device, cli: bool = False) -> dict:
    """``{field: {"satom", "device"}}``. A field only one side has is not a
    difference: a list read and a read by name do not return the same fields."""
    if isinstance(ours, list) and isinstance(device, list):
        out = {}
        mine = {_row_key(r, i): r for i, r in enumerate(ours)}
        theirs = {_row_key(r, i): r for i, r in enumerate(device)}
        for k in list(mine) + [k for k in theirs if k not in mine]:
            if k not in theirs:
                out["row %s" % k] = {"satom": "present", "device": "not there"}
            elif k not in mine:
                out["row %s" % k] = {"satom": "not there", "device": "present"}
            else:
                out.update({"row %s: %s" % (k, f): d
                            for f, d in differences(mine[k], theirs[k]).items()})
        return out
    if not isinstance(ours, dict) or not isinstance(device, dict):
        return {}
    return {k: {"satom": _show(v), "device": _show(device[k])} for k, v in ours.items()
            if k in device and not _skip(k, v) and not _skip(k, device[k])
            and not _same(v, device[k], cli)}


def _row_key(row: dict, i: int) -> str:
    return next((str(row[k]) for k in ("id", "mkey", "_id", "name", "seq-num")
                 if row.get(k) not in (None, "")), "#%d" % (i + 1))


# -- the verdict ------------------------------------------------------------- #
class Unread(Exception):
    """The device could not be read, so nothing is known about it."""


def compare(client, t: Target) -> dict:
    """What differs between SATOM's copy and the device now; {} when nothing does or
    nothing can be compared. :class:`Unread` when the device does not answer."""
    aid = client.appliance.id
    if t.logical in _CLOCKS or (t.op == "create" and not t.sub) or not keeps(aid, t):
        return {}
    live = read(client, t)
    if live in (None, _ABSENT, _FAILED) and t.name and not t.sub:
        listed = _read_in_list(client, t)     # numbered objects do not answer by name
        if isinstance(listed, dict) or (listed is _ABSENT and live is _FAILED):
            live = listed
    if live is _FAILED:
        raise Unread("%s did not answer when SATOM read %s to compare it" % (
            getattr(client.appliance, "name", "") or "the device", t.label))
    if live is _ABSENT:
        gone = t.op == "update" and not t.sub and _roots(aid, t)
        return {"(object)": {"satom": "present", "device": "not there"}} if gone else {}
    if live is None:
        return {}
    roots = _roots(aid, t, live)
    if not roots:
        return {}
    cli = _is_cli(roots[0])
    ours = stored(roots[0], t)
    found = differences(ours, live, cli)
    if found and t.name and not cli and (not t.sub or t.product == "fortiadc"):
        listed = _read_in_list(client, t)
        if isinstance(listed, (dict, list)):
            real = differences(ours, listed)
            found = {k: v for k, v in found.items()
                     if k in real or (not t.sub and k not in listed)}
    return found


def _store(client, t: Target, op: str) -> None:
    """SATOM's copy of the target takes what the device holds now."""
    from ..extensions import db
    from . import gui_products, object_refresh, write_through
    from .fortiweb_ops import _path
    a = client.appliance
    if t.product == "fortiweb":
        object_refresh.after_write(a, client, op, _path(t.path, t.name), None)
        return
    if t.product == "fortiadc" and t.sub:
        rows = read(client, t)
        if isinstance(rows, list):
            gui_products._adc_store_children(a.id, t.logical, t.name, t.sub, rows)
        return
    live = read(client, t)
    if live in (None, _FAILED) and t.name:
        live = _read_in_list(client, t)
    roots = _roots(a.id, t, live if isinstance(live, dict) else None)
    if live is _ABSENT or (op == "delete" and not isinstance(live, dict)):
        for r in roots:
            db.session.query(type(r)).filter(type(r).id.in_(
                gui_products._cache_subtree(db.session, [r.id]))).delete(synchronize_session=False)
        db.session.commit()
    elif isinstance(live, dict):
        if roots and _is_cli(roots[0]):
            row = roots[0]
            row.payload = {k: _names(live[k]) if k in live and not isinstance(_names(live[k]), (list, dict))
                           else v for k, v in (row.payload or {}).items()}
            db.session.commit()
        elif roots and roots[0].mkey in (None, ""):      # a settings page, or named another way
            from .device_store import split_payload
            own, subs = split_payload(live)
            for r in roots:
                r.payload = {**(r.payload or {}), **own}
                for name, rows in subs.items():
                    gui_products._adc_sync_children(db.session, r, name, rows)
            db.session.commit()
        elif t.logical:
            from .device_store import _mkey_of
            for r in roots:                 # it may have another name now
                r.mkey = _mkey_of(live) or r.mkey
            db.session.flush()
            gui_products._adc_store_object(a.id, t.logical, t.name, live,
                                           "update" if roots else "create")


def sentence(name: str, t: Target, found: dict) -> str:
    parts = ["%s (SATOM had %s, the device has %s)" % (k, v["satom"] or "nothing", v["device"] or "nothing")
             for k, v in list(found.items())[:6]]
    more = " and %d more" % (len(found) - 6) if len(found) > 6 else ""
    return ("%s is not the same on %s as in SATOM: %s%s. Nothing was sent. SATOM now shows what "
            "the device has: check it and save again." % (t.label, name, "; ".join(parts), more))


def _guarded(client, method, path, body) -> bool:
    from flask import has_app_context
    return (has_app_context() and getattr(getattr(client, "appliance", None), "id", None) is not None
            and change_freeze.is_write(method, path, body)
            and str(method).upper() not in ("GET", "HEAD", "OPTIONS"))


def check(client, method: str, path: str, body=None, params=None) -> str:
    """"" when the write may go on, else the sentence that says what differs. SATOM's
    copy is brought up to date and the difference audited. What could not be compared
    is not written."""
    _FOUND.set(None)
    if not _guarded(client, method, path, body):
        return ""
    from ..extensions import db
    try:
        with db.session.no_autoflush:
            t = locate(client, method, path, body, params)
            found = compare(client, t) if t is not None else {}
    except Exception as exc:  # noqa: BLE001
        return _unread(client, path, exc)
    if not found:
        return ""
    name = getattr(client.appliance, "name", "") or ""
    passes = change_freeze._PASS.get()
    from .audit import log_action
    try:
        _store(client, t, "update")
        log_action("config.write.device_differs", target=t.label, appliance_id=client.appliance.id,
                   detail=("%s: %s" % ("written anyway, " + passes if passes else "nothing sent",
                                       "; ".join("%s: %s -> %s" % (k, v["satom"], v["device"])
                                                 for k, v in found.items())))[:2000])
    except Exception:  # noqa: BLE001 -- the answer says it anyway
        log.exception("the difference on %s could not be recorded", name)
        db.session.rollback()
    if passes:
        return ""
    why = sentence(name, t, found)
    _FOUND.set((why, found))
    return why


def _unread(client, path: str, exc: Exception) -> str:
    """The write that could not be compared: refused, except a protection's return."""
    from ..extensions import db
    from .audit import log_action
    name = getattr(client.appliance, "name", "") or ""
    passes = change_freeze._PASS.get()
    if isinstance(exc, Unread):
        said = str(exc)
    else:
        log.exception("a write to %s could not be compared", name)
        db.session.rollback()
        said = "SATOM could not compare its copy with %s (%s)" % (name, type(exc).__name__)
    log_action("config.write.device_unread", target=(path or "")[:200], appliance_id=client.appliance.id,
               detail="%s: %s" % ("written anyway, " + passes if passes else "nothing sent", said))
    if passes:
        return ""
    why = said + ". Nothing was sent. Check that the device answers and try again."
    _FOUND.set((why, {}))
    return why


def refused_response(client, method: str, path: str, body=None, params=None):
    """For ``BaseClient._request``: a ready HTTP 409, or None. Nothing left SATOM."""
    why = check(client, method, path, body, params)
    if not why:
        return None
    import httpx
    code = ERRCODE if (_FOUND.get() or ("", {}))[1] else UNREAD
    return httpx.Response(
        409, request=httpx.Request(str(method).upper(),
                                   client.base_url.rstrip("/") + "/" + path.lstrip("/")),
        json={"error": why, "results": {"errcode": code, "message": why}})


def take(sent=None) -> tuple[str, dict | None]:
    """``(sentence, conflict)`` of the write just refused, ``("", None)`` when it was not
    refused here. ``conflict`` is what the pages draw for a refused save: ``{field:
    {"loaded", "device"[, "yours"]}}``, None when the device could not be read."""
    why, found = _FOUND.get() or ("", {})
    _FOUND.set(None)
    if not found:
        return why, None
    mine = sent.get("data", sent) if isinstance(sent, dict) else {}
    return why, {k: {"loaded": v["satom"], "device": v["device"],
                     **({"yours": mine[k]} if isinstance(mine, dict) and k in mine else {})}
                 for k, v in found.items()}


def follow(client, method: str, path: str, body=None, params=None, made: str = "") -> None:
    """After a write the device accepted: SATOM's copy takes what it holds now. A caller
    that does it itself says so with :func:`followed`. ``made``: where the device says it
    put a new object. Never raises."""
    if _FOLLOWED.get() or not _guarded(client, method, path, body):
        return
    from ..extensions import db
    try:
        with db.session.no_autoflush:
            t = locate(client, method, path, body, params)
            if t is None or not keeps(client.appliance.id, t):
                return
            if t.op == "create" and not t.sub and not t.name:
                data = body.get("data", body) if isinstance(body, dict) else {}
                if t.product == "fortianalyzer":
                    data = (body.get("params") or [{}])[0].get("data") or {}
                data = data if isinstance(data, dict) else {}
                # a FortiAuthenticator numbers its objects, a FortiAnalyzer has userid, profileid...
                t.name = (made.rstrip("/").rsplit("/", 1)[-1] if t.product == "fortiauthenticator"
                          else "") or next(
                    (str(data[k]) for k in ("name", "mkey", "id",
                                            *(x for x in data if str(x).endswith(("id", "name"))))
                     if data.get(k) not in (None, "")), "")
                if not t.name:
                    return
                if t.product == "fortiadc":
                    t.params = {**(t.params or {}), "mkey": t.name}
                elif t.product != "fortiweb":
                    from urllib.parse import quote
                    t.path = t.path.rstrip("/") + "/" + quote(t.name, safe="") + (
                        "/" if t.product == "fortiauthenticator" else "")
            _store(client, t, t.op)
    except Exception:  # noqa: BLE001 -- the write itself succeeded
        log.exception("SATOM's copy could not follow a write")
        db.session.rollback()
