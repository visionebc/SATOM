"""The last changes of a device, field by field, and "Undo" for the safe ones.

Two sources, one list (:func:`changes`):

* ``ChangeHistory`` (``h<id>``): every write SATOM made (``FortiWebOps``,
  ``GuiOps``, the FortiADC client).
* ``DeviceChange`` (``s<id>``): what differs between two configuration
  snapshots and no SATOM write explains: made on the device itself.

Undo is one more change: :func:`plan` reads the device and says what would be
written, what else changed and what uses the object; :func:`apply` works the
plan out again, refuses when it is not the one the operator confirmed, writes,
reads back, and leaves its own ``ChangeHistory`` row (``undo_of``), which can be
undone too.

* an update: only its fields go back, and only if the device still holds what
  the change wrote;
* a create: the object is deleted, only if nothing changed on it or uses it;
* a delete: the object and its table rows are created again from what was
  stored, only if the stored copy is complete.
"""
from __future__ import annotations

import hashlib
import json
import re

from flask_babel import gettext as _

from ..extensions import db
from ..models import ChangeHistory
from ..models_emergency import DeviceChange
from .object_refresh import _norm
from .secret_mask import MASK

FULL = ("fortiweb", "fortiadc")          # create and delete can be undone too
#: What the device computes or numbers itself, never a setting somebody changed.
_NOISE = re.compile(r"^(q_.*|_.*|sz_.*|.*_val|.*_count|can_.*|availability|seq|index|flag|ref|"
                    r"is_default|sub_table_.*|(policy|profile|server-pool|vserver|health)-id)$")
#: Objects whose content is a file or a key: the stored body is only its label.
_FILE_BACKED = ("certificate", "xml-schema", "xml-dtd", "xml-wsdl", "openapi-file", "grpc-idl",
                "json-schema.file", "script")
_SECRET_NAME = re.compile(r"[-_]?(passwd|password|secret|passphrase|pwd|psk)$", re.I)


# -- reading a stored change ------------------------------------------------ #
def _load(text):
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def _body(value, key: str = "") -> dict | None:
    """The object inside a stored body: ``{"results": …}`` (FortiWeb read),
    ``{"data": …}`` (FortiWeb write) or the object itself."""
    from .object_refresh import object_at
    if isinstance(value, dict):
        for k in ("results", "data"):
            if isinstance(value.get(k), (dict, list)):
                return object_at(value[k], key)
        return value
    return object_at(value, key)


def _same(a, b) -> bool:
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return a == b
    return _norm("" if a is None else a) == _norm("" if b is None else b)


def _collection(endpoint: str, product: str) -> str:
    """``server-policy/server-pool`` / ``load_balance_pool``: for people."""
    ep = (endpoint or "").split("?", 1)[0]
    if ":" in ep and product != "fortiweb":
        ep = ep.split(":", 1)[1]
    return ep.split("cmdb/", 1)[-1].strip("/")


def _counted(obj: dict) -> list[str]:
    """The tables FortiWeb says have rows (``sz_<table>`` counts them)."""
    return [str(k)[3:] for k, v in obj.items()
            if str(k).startswith("sz_") and str(v or "0") not in ("0", "-1")]


def _filled(obj: dict) -> set:
    """The tables of an object that hold rows, counted or (FortiADC) in it."""
    return set(_counted(obj)) | {k for k, v in obj.items() if isinstance(v, list)
                                 and any(isinstance(r, dict) for r in v)}


def _unset(obj: dict, key: str) -> bool:
    """A secret FortiWeb shows although it was never set (``adfs-password: ENC
    …``): the user name next to it is empty."""
    base = _SECRET_NAME.sub("", key)
    names = [base + s for s in ("-username", "_username", "-user", "_user", "-user-name")] \
        if base else ["username", "user"]
    found = [n for n in names if n in obj]
    return bool(found) and all(obj[n] in ("", None) for n in found)


class Change:
    """One change, wherever it was recorded."""

    def __init__(self, row, product: str):
        self.row, self.product = row, product
        self.outside = isinstance(row, DeviceChange)
        self.ref = "%s%d" % ("s" if self.outside else "h", row.id)
        self.ts, self.action, self.mkey = row.ts, row.action, row.mkey or ""
        self.appliance_id = row.appliance_id
        self.endpoint = row.endpoint or ""
        self.kind = _collection(self.endpoint, product)
        before, after = _load(row.before), _load(row.after)
        if self.outside:
            self.who, self.origin, self.since = "", row.origin, row.since
            self.sub_mkey, self.pkey, self.error, self.undo_of = "", None, "", ""
        else:
            self.who, self.origin, self.since = row.username or "system", "satom", None
            self.sub_mkey, self.pkey = row.sub_mkey or "", row.pkey
            self.error, self.undo_of = row.error or "", row.undo_of or ""
        key = self.sub_mkey or self.mkey
        self.rows = before.get("_rows") if isinstance(before, dict) else None
        self.before = _body(before, key)
        self.after = _body(after, key)
        self.undone_by = None

    @property
    def label(self) -> str:
        """The kind in words: "server pool", "load balance pool"."""
        head, _sep, last = self.kind.rpartition("/")
        return (head if last == "policy" and head else last).replace("-", " ").replace("_", " ")

    @property
    def name(self) -> str:
        if self.pkey not in (None, ""):
            return "%s › %s" % (self.pkey, self.mkey or "?")
        return "%s › %s" % (self.mkey, self.sub_mkey) if self.sub_mkey else self.mkey

    @property
    def is_row(self) -> bool:
        """A row of a table inside an object (its request named the parent)."""
        if self.pkey is not None:
            return True
        return self.product == "fortiweb" and not self.outside and bool(
            self.sub_mkey or (self.action == "create" and self.after is not None
                              and str(self.after.get("name") or "") != self.mkey))

    @property
    def fields(self) -> list[dict]:
        """``[{field, old, new}]`` (old None = not known)."""
        old, new = self.before or {}, self.after or {}
        if self.action == "update":
            keys = sorted({*old, *new}) if self.outside else list(new)
            return [{"field": k, "old": old.get(k), "new": new.get(k)} for k in keys
                    if not _NOISE.match(k)
                    and (self.before is None or not _same(old.get(k), new.get(k)))]
        src, side = (new, "new") if self.action == "create" else (old, "old")
        return [{"field": k, "old": None, "new": None, side: v} for k, v in src.items()
                if not _NOISE.match(k) and v not in ("", None, [], {})]

    @property
    def refusal(self) -> str:
        """Why it can never be undone, from the stored record alone ("" = ask
        the device: :func:`plan`)."""
        if self.error:
            return _("The device did not accept this change, so there is nothing to undo.")
        if self.action not in ("create", "update", "delete") or (
                self.product == "fortiweb" and not self.outside and "cmdb/" not in self.endpoint):
            return _("SATOM cannot undo this kind of change.")
        if self.outside and self.product not in FULL:
            return _("It was made outside SATOM, and SATOM undoes those only on FortiWeb and "
                     "FortiADC.")
        if self.action != "update" and self.product not in FULL:
            return _("On this product SATOM undoes changed fields only, not a created or deleted "
                     "object.")
        if self.action == "update":
            return self._refuse_update()
        if self.action == "delete":
            return self._refuse_delete()
        if not self.mkey or (self.product == "fortiweb" and self.is_row and not self.sub_mkey):
            return _("The record does not say which object was created.")
        return ""

    def _refuse_update(self) -> str:
        if self.before is None:
            return _("The former values were not stored.")
        if not self.fields:
            return _("Nothing changed: the new values were the ones already there.")
        for f in self.fields:
            if MASK in (f["old"], f["new"]):
                return _("It changed a password or key (%(field)s). SATOM does not store secrets, "
                         "so it cannot put the former one back.", field=f["field"])
            if isinstance(f["old"], (dict, list)) or isinstance(f["new"], (dict, list)):
                return _("It changed a list (%(field)s), not a single value.", field=f["field"])
            if f["old"] is None:
                return _("The former value of %(field)s was not stored.", field=f["field"])
        return ""

    def _refuse_delete(self) -> str:
        if not self.before:
            return _("The deleted object was not stored.")
        if any(w in self.endpoint for w in _FILE_BACKED):
            return _("This object holds a file or a private key that the device never gives back.")
        rows = self.rows or {}
        for obj in [self.before] + [r for got in rows.values() for r in got or []]:
            hidden = next((k for k, v in obj.items() if v == MASK and not _unset(obj, k)), "")
            if hidden:
                return _("The stored copy hides a password or key (%(field)s), so the object would "
                         "come back without it.", field=hidden)
        needed = _counted(self.before)
        if self.outside and self.product == "fortiadc":
            from .adc_vstree import child_plan
            needed = [e["sub"] for e in child_plan() if e["parent"] == self.endpoint]
        missing = [t for t in needed if t not in rows] + [t for t, r in rows.items() if r is None]
        if missing:
            return _("The stored copy has no rows of its table %(table)s, so the object would come "
                     "back incomplete.", table=missing[0])
        nested = next((t for t, got in rows.items() if any(_counted(r) for r in got)), "")
        if nested:
            return _("Rows of its table %(table)s hold tables of their own that were not stored.",
                     table=nested)
        return ""


# -- the list ---------------------------------------------------------------- #
def changes(appliance, *, limit: int = 100, since=None, until=None) -> list[Change]:
    """Newest first: what SATOM wrote and what somebody else did."""
    out = []
    for model in (ChangeHistory, DeviceChange):
        q = model.query.filter(model.appliance_id == appliance.id)
        q = q.filter(ChangeHistory.dry_run.is_(False) if model is ChangeHistory
                     else DeviceChange.origin != "satom")
        if since is not None:
            q = q.filter(model.ts >= since)
        if until is not None:
            q = q.filter(model.ts <= until)
        out += [Change(r, appliance.kind or "fortiweb")
                for r in q.order_by(model.ts.desc(), model.id.desc()).limit(limit)]
    out.sort(key=lambda c: (c.ts, c.row.id), reverse=True)
    out = out[:limit]
    _mark_undone(out)
    return out


def _mark_undone(items: list[Change]) -> None:
    """``undone_by``: the undo that still stands (one that was itself undone
    puts the change in effect again)."""
    if not items:
        return
    by: dict = {}
    for r in (ChangeHistory.query.filter(ChangeHistory.appliance_id == items[0].appliance_id,
                                         ChangeHistory.undo_of != "", ChangeHistory.error == "")
              .order_by(ChangeHistory.id)):
        by.setdefault(r.undo_of, []).append(r)

    def standing(ref):
        return next((r for r in reversed(by.get(ref, ())) if standing("h%d" % r.id) is None), None)
    for c in items:
        c.undone_by = standing(c.ref)


def get(appliance, ref: str) -> Change | None:
    """The change ``ref`` of THIS device (never one of another device)."""
    m = re.fullmatch(r"([hs])(\d{1,12})", ref or "")
    if not m:
        return None
    row = db.session.get(ChangeHistory if m.group(1) == "h" else DeviceChange, int(m.group(2)))
    if row is None or row.appliance_id != appliance.id or getattr(row, "dry_run", False):
        return None
    c = Change(row, appliance.kind or "fortiweb")
    _mark_undone([c])
    return c


# -- the device ------------------------------------------------------------- #
class _FortiWeb:
    def __init__(self, appliance, change):
        from .fortiweb_ops import FortiWebOps
        self.ops = FortiWebOps(appliance)
        self.ops._client = appliance.build_client()
        self.ops.undo_of = change.ref
        self.c, self.ep = change, change.endpoint
        if change.outside:
            from ..registry import loader
            self.ep = loader.resolve_for("fortiweb", change.endpoint, loader.version_of(appliance))

    def read(self):
        from . import object_refresh as ob
        from .fortiweb_ops import _path
        sub = self.c.sub_mkey or None
        got = ob._read(self.ops.client, _path(self.ep, self.c.mkey, sub))
        if got is ob._ABSENT:
            return "absent", None
        obj = ob.object_at(got, sub or self.c.mkey)
        if isinstance(obj, dict):
            return "found", obj
        return ("absent", None) if got == [] else ("unread", None)

    def holders(self, obj) -> list[str]:
        named = [h.strip() for h in str(obj.get("q_ref_string") or "").split("\n") if h.strip()]
        count = str(obj.get("q_ref") or "0")
        if named or not count.isdigit() or count == "0":
            return named
        return [_("%(n)s object(s), the device does not name them", n=count)]

    def update(self, values, now):
        return self.ops.update(self.ep, self.c.mkey, {"data": values}, dry_run=False,
                               sub_mkey=self.c.sub_mkey or None, expect=now)

    def delete(self):
        return self.ops.delete(self.ep, self.c.mkey, dry_run=False,
                               sub_mkey=self.c.sub_mkey or None)

    def create(self, body):
        return self.ops.create(self.ep, {"data": body}, dry_run=False,
                               mkey=self.c.mkey if self.c.sub_mkey else None)

    def create_row(self, table, row):
        return self.ops.create("%s/%s" % (self.ep, table), {"data": row}, mkey=self.c.mkey,
                               dry_run=False)

    def drop(self):
        return self.ops.delete(self.ep, self.c.mkey, dry_run=False, check_refs=False)


class _Gui:
    """FortiADC and the other products, through ``GuiOps``."""

    def __init__(self, appliance, change):
        from .gui_products import GuiOps
        self.ap, self.c, self.ep = appliance, change, change.kind
        self.ops = GuiOps(appliance)
        self.ops.undo_of = change.ref

    def read(self):
        from . import gui_products as gp
        state, obj = self.ops.ad.read_back(self.ap, self.ep, self.c.mkey, self.c.pkey)
        return {gp.FOUND: "found", gp.ABSENT: "absent"}.get(state, "unread"), obj

    def holders(self, obj) -> list[str]:
        if self.c.product != "fortiadc" or self.c.pkey is not None:
            return []
        return adc_holders(self.ap, self.ep, self.c.mkey)

    def _run(self, op, ep, mkey, body, pkey):
        return self.ops.run(op, ep, mkey, body, dry_run=False, pkey=pkey)

    def update(self, values, now):
        named = {"mkey": self.c.mkey} if self.c.product == "fortiadc" and self.c.mkey else {}
        return self._run("update", self.ep, self.c.mkey, {**named, **values}, self.c.pkey)

    def delete(self):
        return self._run("delete", self.ep, self.c.mkey, None, self.c.pkey)

    def create(self, body):
        return self._run("create", self.ep, None, {"mkey": self.c.mkey, **body}, self.c.pkey)

    def create_row(self, table, row):
        return self._run("create", table, None, row, self.c.mkey)

    drop = delete


def _names(value) -> set:
    """Names in a FortiADC reference field: one, or several separated by spaces."""
    text = str(value or "").replace('"', " ")
    return {text.strip(), *text.split()} - {""}


def adc_holders(appliance, entity: str, mkey: str) -> list[str]:
    """What names this FortiADC object: its tables read now, their child rows
    from SATOM's copy (the device itself refuses a delete they would break)."""
    from ..models_cache import DeviceObject
    from . import adc_config, gui_products as gp
    ad, out = gp.adapter("fortiadc"), []
    for table, spec in adc_config.refs().items():
        rest = [f for f, targets in spec.values() if entity in targets]
        if not rest:
            continue
        if ad.is_child(table):
            parent, sub = table.split(gp.ADC_CHILD, 1)
            # some parents carry their rows inline (a pool, its members)
            rows = [dict(r, mkey="%s, %s %s" % (p.get("mkey"), sub, r.get("mkey")))
                    for p in ad.rows(appliance, parent)[0] if isinstance(p.get(sub), list)
                    for r in p[sub] if isinstance(r, dict)]
            table = parent
            rows = rows or [dict(r.payload or {}, mkey=sub) for r in DeviceObject.query.filter_by(
                appliance_id=appliance.id, logical_name=parent, subtable=sub)]
        else:
            rows, _meta = ad.rows(appliance, table)
        out += ["%s %s" % (table, r.get("mkey") or "") for r in rows
                if any(mkey in _names(r.get(f)) for f in rest)]
    return sorted(set(out))


def _device(appliance, change):
    if change.product == "fortiweb":
        return _FortiWeb(appliance, change)
    if getattr(appliance, "is_cluster", False):
        from .ha import resolve_write_target
        appliance = resolve_write_target(appliance)
    return _Gui(appliance, change)


# -- plan and apply ----------------------------------------------------------- #
def _clean(obj: dict) -> dict:
    """A stored object as it is sent to be created again."""
    from .fortiweb_ops import _is_readonly_key
    return {k: v for k, v in obj.items()
            if not _is_readonly_key(k) and not _NOISE.match(k) and v is not None and v != MASK
            and not isinstance(v, (dict, list)) and k != "id"}


def _later(change) -> int:
    """How many times SATOM changed the same object (or its rows) afterwards."""
    if change.outside:
        return 0
    H = ChangeHistory
    q = H.query.filter(H.appliance_id == change.appliance_id, H.id > change.row.id,
                       H.dry_run.is_(False), H.error == "")
    if change.undo_of:                   # the rows the same undo put back with it
        q = q.filter(H.undo_of != change.undo_of)
    if change.is_row:
        q = q.filter(H.endpoint == change.endpoint, H.mkey == change.mkey,
                     H.sub_mkey == change.sub_mkey)
        return (q if change.pkey is None else q.filter(H.pkey == change.pkey)).count()
    return q.filter(db.or_(
        db.and_(H.endpoint == change.endpoint, H.mkey == change.mkey),
        db.and_(H.endpoint.startswith(change.endpoint + "/", autoescape=True),
                H.mkey == change.mkey),
        db.and_(H.endpoint.startswith(change.endpoint + "_child_", autoescape=True),
                H.pkey == change.mkey))).count()


def plan(appliance, change: Change) -> dict:
    """Reads the device, writes nothing. ``problem`` = why it cannot be undone;
    otherwise ``op`` / ``writes`` / ``rows`` = what will be sent, ``notes`` and
    ``holders`` for the person who confirms, ``token`` = this very plan."""
    out = {"op": "", "writes": [], "rows": 0, "notes": [], "holders": [],
           "problem": change.refusal, "token": ""}
    if out["problem"]:
        return out
    try:
        dev = _device(appliance, change)
        state, live = dev.read()
    except Exception as exc:  # noqa: BLE001 -- a dead device is an answer
        dev, state, live = None, "unread", None
        out["notes"].append("%s: %s" % (type(exc).__name__, exc))
    if state == "unread":
        out["problem"] = _("%(device)s did not answer, so SATOM cannot check the object. Nothing "
                           "was changed.", device=appliance.name)
        return out
    step = {"update": _plan_update, "create": _plan_delete, "delete": _plan_create}[change.action]
    step(change, dev, state, live, out)
    if not out["problem"]:
        out["token"] = hashlib.sha256(json.dumps(
            [change.ref, out["op"], out["writes"], out["rows"], out["holders"]],
            sort_keys=True, default=str).encode()).hexdigest()[:32]
    return out


def _plan_update(change, dev, state, live, out) -> None:
    out["op"] = "update"
    if state == "absent":
        out["problem"] = _("The object is no longer on the device.")
        return
    for f in change.fields:
        now = live.get(f["field"])
        if _same(now, f["old"]):
            out["notes"].append(_("%(field)s already has its former value.", field=f["field"]))
        elif _same(now, f["new"]):
            out["writes"].append({"field": f["field"], "now": now, "to": f["old"]})
        else:
            out["problem"] = _(
                "%(field)s was changed again since: it is now %(now)s, and this change had set "
                "%(new)s. Undo the later change first.", field=f["field"],
                now=now if now not in ("", None) else _("empty"), new=f["new"])
            return
    if not out["writes"]:
        out["problem"] = _("Nothing to undo: the device already has the former values.")
        return
    mine = {f["field"] for f in change.fields}
    other = [k for k, v in change.before.items()
             if k not in mine and k in live and not _NOISE.match(k) and v != MASK
             and not isinstance(v, (dict, list)) and not _same(v, live[k])]
    if other:
        out["notes"].append(_("Other fields changed since and stay as they are: %(fields)s.",
                              fields=", ".join(sorted(other)[:12])))
    out["holders"] = dev.holders(live)


def _plan_delete(change, dev, state, live, out) -> None:
    out["op"] = "delete"
    if state == "absent":
        out["problem"] = _("Nothing to undo: the object is no longer on the device.")
        return
    later = _later(change)
    if later:
        out["problem"] = _("The object was changed %(n)s more time(s) after it was created. Undo "
                           "those changes first.", n=later)
        return
    changed = [k for k, v in (change.after or {}).items()
               if k in live and not _NOISE.match(k) and v != MASK
               and not isinstance(v, (dict, list)) and not _same(v, live[k])]
    if changed:
        out["problem"] = _("The object changed on the device after it was created (%(fields)s), so "
                           "SATOM does not delete it.", fields=", ".join(sorted(changed)[:12]))
        return
    filled = _filled(live) - _filled(change.after or {})
    if filled:
        out["problem"] = _("Rows were added to it on the device after it was created (%(tables)s), "
                           "so SATOM does not delete it.", tables=", ".join(sorted(filled)[:12]))
        return
    out["holders"] = [] if change.is_row else dev.holders(live)
    if out["holders"]:
        out["problem"] = _("Something uses it: %(names)s. Remove that first.",
                           names=", ".join(out["holders"][:8]))


def _plan_create(change, dev, state, live, out) -> None:
    out["op"] = "create"
    if state == "found":
        out["problem"] = _("An object with this name is on the device again.")
        return
    out["writes"] = [{"field": k, "now": None, "to": v} for k, v in _clean(change.before).items()]
    out["rows"] = sum(len(r) for r in (change.rows or {}).values())
    out["notes"].append(_("Objects that used it before do not use it again by themselves."))


def apply(appliance, change: Change, token: str) -> tuple:
    """``(ok, sentence)``. The plan is worked out again: what the operator
    confirmed is what is written, or nothing."""
    from .audit import log_action
    p = plan(appliance, change)
    if p["problem"]:
        return False, p["problem"]
    if not token or token != p["token"]:
        return False, _("The device changed while you were reading. Nothing was sent: look at the "
                        "new plan and confirm again.")
    dev = _device(appliance, change)
    if p["op"] == "update":
        res = dev.update({w["field"]: w["to"] for w in p["writes"]},
                         {w["field"]: w["now"] for w in p["writes"]})
    elif p["op"] == "delete":
        res = dev.delete()
    else:
        res = _recreate(change, dev, {w["field"]: w["to"] for w in p["writes"]})
    error = "" if res.get("ok") else str(res.get("error") or _("the device refused it"))
    if change.product == "fortiadc" and p["op"] == "delete" and error.endswith("errcode -23"):
        error = _("something on the device still uses it")
    error = error or _not_there(change, dev, p)
    log_action("config.undo", target="%s: %s %s" % (appliance.name, change.kind, change.name),
               extra={"appliance_id": appliance.id, "change": change.ref, "op": p["op"],
                      "ok": not error, **({"error": error} if error else {})})
    if error:
        return False, _("The undo did not work: %(error)s", error=error)
    return True, _("Undone. The device was read again and holds the former state.")


def _recreate(change, dev, body: dict) -> dict:
    """The object, then its rows; a row the device refuses takes the object
    away again: never leave half an object."""
    newest = db.session.query(db.func.max(ChangeHistory.id)).scalar() or 0
    res = dev.create(body)
    error = "" if res.get("ok") else str(res.get("error"))
    for table, rows in (change.rows or {}).items() if not error else ():
        for row in rows:
            got = dev.create_row(table, _clean(row))
            if not got.get("ok"):
                error = "row of %s: %s" % (table, got.get("error"))
                break
        if error:
            break
    if not error:
        return res
    if dev.read()[0] != "absent":        # it was absent before: this run made it
        gone = dev.drop()
        if not gone.get("ok"):
            error += ". The new object could not be removed: %s" % gone.get("error")
    # it did not happen: these writes undo nothing
    ChangeHistory.query.filter(ChangeHistory.undo_of == change.ref,
                               ChangeHistory.id > newest).update({"undo_of": ""})
    db.session.commit()
    return {"ok": False, "error": error}


def _not_there(change, dev, p) -> str:
    """The read back. "" = the device holds what the plan said."""
    if p["op"] == "create" and change.is_row:
        return ""            # the device numbers the new row itself; the write was verified
    state, live = dev.read()
    if state == "unread":
        return _("the device did not answer the check after the change")
    if p["op"] == "delete":
        return "" if state == "absent" else _("the object is still on the device")
    if state == "absent":
        return _("the object is not on the device")
    wrong = [w["field"] for w in p["writes"]
             if w["field"] in live and not _same(live[w["field"]], w["to"])]
    return _("the device still differs in %(fields)s", fields=", ".join(wrong)) if wrong else ""
