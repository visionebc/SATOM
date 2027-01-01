"""Python Studio > Data stores -- tables an administrator defines in the UI.

A data store is a column list plus rows. Rows are JSON documents in
``studio_rows``; every value is coerced to its column's type on the way in,
so what an app reads back has the type the administrator declared.

WHY NOT A REAL TABLE PER STORE
------------------------------
A table per store means DDL driven from a web form, and a database role that
may run DDL. Neither belongs next to the table that holds every device
credential. Rows as checked JSON documents give the same thing to the people
who use it -- typed columns, add/edit/delete, filters, CSV in and out -- with
no SQL and no DDL reachable from the UI, and the rows replicate to the standby
and travel in every backup with the rest of the configuration. The price is
that filtering happens here, in Python, over at most :data:`MAX_ROWS` rows.
"""
from __future__ import annotations

import csv
import io
import json
import math
import re
from datetime import date, datetime

from ..extensions import db
from ..models_studio import StudioDataStore, StudioRow

COLUMN_TYPES = ("text", "number", "boolean", "date", "json")
MAX_COLUMNS = 40
MAX_ROWS = 50000
MAX_VALUE_CHARS = 64 * 1024
#: A query returns at most as many rows as a store holds (FA-0016, 2026-11-11:
#: it was 5000, so a view or an update/delete by match over a 20 000-row store
#: silently worked on the first 5000). The bytes are capped by MAX_STORE_BYTES.
MAX_QUERY_LIMIT = MAX_ROWS
#: The store page (Plugin Studio > Data stores) draws at most this many rows.
PAGE_ROWS = 5000
#: Size caps (2026-10-20). ``query`` reads a whole store into the web worker
#: to filter it, so the store.s size is what one query costs: 40 MiB of JSON (2026-11-12: a full query of 28 MB -- 30,000 VMs -- took 0.6 s and ~110 MB in the worker; 40 MiB keeps the worst case near 450 MB on a 4 GB node)
#: at most, whatever the row count; one row at most 128 KiB; and at most
#: MAX_STORES stores.
MAX_ROW_BYTES = 128 * 1024
MAX_STORE_BYTES = 40 * 1024 * 1024
MAX_STORES = 200
FILTER_OPS = ("eq", "ne", "contains", "gt", "lt", "empty", "not_empty")

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_COL_RE = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
#: Columns every row has without being declared.
SYSTEM_COLUMNS = ("_id", "_created_at", "_updated_at", "_by")


class StoreError(ValueError):
    pass


def validate_slug(slug: str) -> str:
    s = (slug or "").strip()
    if not _SLUG_RE.match(s):
        raise StoreError("Id: lowercase letters, digits, - and _, 2 to 48 characters.")
    return s


def clean_columns(cols) -> list[dict]:
    if not isinstance(cols, list):
        raise StoreError("columns must be a list")
    if len(cols) > MAX_COLUMNS:
        raise StoreError("at most %d columns" % MAX_COLUMNS)
    out, seen = [], set()
    for c in cols:
        if not isinstance(c, dict):
            raise StoreError("each column is an object")
        name = str(c.get("name") or "").strip()
        if not _COL_RE.match(name):
            raise StoreError("column %r: lowercase letters, digits and _, starting with a letter or _"
                             % name)
        if name.startswith("_"):
            raise StoreError("column %r: names starting with _ are reserved" % name)
        if name in seen:
            raise StoreError("column %r is listed twice" % name)
        seen.add(name)
        typ = str(c.get("type") or "text")
        if typ not in COLUMN_TYPES:
            raise StoreError("column %s: unknown type %r" % (name, typ))
        out.append({"name": name, "label": str(c.get("label") or name).strip()[:120] or name,
                    "type": typ, "required": bool(c.get("required"))})
    return out


def coerce(col: dict, value):
    """*value* as *col*'s type. ``None`` for an empty value."""
    typ = col["type"]
    if value is None or (isinstance(value, str) and value.strip() == "" and typ != "text"):
        return None
    if typ == "text":
        s = value if isinstance(value, str) else json.dumps(value) \
            if isinstance(value, (dict, list)) else str(value)
        if len(s) > MAX_VALUE_CHARS:
            raise StoreError("%s: longer than %d characters" % (col["name"], MAX_VALUE_CHARS))
        return s
    if typ == "number":
        if isinstance(value, bool):
            raise StoreError("%s: a number is expected, got true/false" % col["name"])
        if not isinstance(value, (int, float)):
            text = str(value).strip()
            try:
                return int(text)            # exact: a long id is not rounded
            except ValueError:
                pass
            try:
                value = float(text)
            except ValueError:
                raise StoreError("%s: %r is not a number" % (col["name"], text)) from None
            if value.is_integer() and "." not in text:
                value = int(value)
        if isinstance(value, float) and not math.isfinite(value):
            # JSON has no NaN or Infinity: the page that reads the row breaks.
            raise StoreError("%s: %r is not a number" % (col["name"], value))
        return value
    if typ == "boolean":
        if isinstance(value, bool):
            return value
        s = str(value).strip().lower()
        if s in ("1", "true", "yes", "on", "y"):
            return True
        if s in ("0", "false", "no", "off", "n"):
            return False
        raise StoreError("%s: %r is not true/false" % (col["name"], value))
    if typ == "date":
        if isinstance(value, datetime):
            return value.date().isoformat()
        if isinstance(value, date):
            return value.isoformat()
        s = str(value).strip()[:10]
        try:
            return date.fromisoformat(s).isoformat()
        except ValueError:
            raise StoreError("%s: %r is not a date (YYYY-MM-DD)" % (col["name"], value)) from None
    # json
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise StoreError("%s: not valid JSON" % col["name"]) from None
    if len(json.dumps(value, default=str)) > MAX_VALUE_CHARS:
        raise StoreError("%s: larger than %d characters" % (col["name"], MAX_VALUE_CHARS))
    return value


def clean_row(columns: list[dict], values: dict, *, partial: bool = False) -> dict:
    """The row as stored. Unknown keys are refused, not dropped: a typo in an
    app's mapping must not silently write an empty column."""
    if not isinstance(values, dict):
        raise StoreError("a row is an object of column: value")
    known = {c["name"]: c for c in columns}
    unknown = [k for k in values if k not in known and k not in SYSTEM_COLUMNS]
    if unknown:
        raise StoreError("unknown column(s): %s" % ", ".join(sorted(map(str, unknown))))
    out = {}
    for name, col in known.items():
        if name not in values:
            if not partial and col["required"]:
                raise StoreError("%s is required" % name)
            continue
        v = coerce(col, values[name])
        if col["required"] and (v is None or (isinstance(v, str) and not v.strip())):
            raise StoreError("%s is required" % name)
        out[name] = v
    return out


# --------------------------------------------------------------------------- #
#  stores                                                                      #
# --------------------------------------------------------------------------- #
def get(slug: str) -> StudioDataStore | None:
    return StudioDataStore.query.filter_by(slug=slug).first()


def list_stores() -> list[dict]:
    counts = dict(db.session.query(StudioRow.store_id, db.func.count(StudioRow.id))
                  .group_by(StudioRow.store_id).all())
    return [{"slug": s.slug, "name": s.name, "description": s.description,
             "columns": len(s.columns), "rows": counts.get(s.id, 0),
             "updated_at": s.updated_at, "updated_by": s.updated_by}
            for s in StudioDataStore.query.order_by(StudioDataStore.name).all()]


def create(slug: str, name: str, by: str) -> StudioDataStore:
    slug = validate_slug(slug)
    name = (name or "").strip()[:120]
    if not name:
        raise StoreError("a name is required")
    if get(slug) is not None:
        raise StoreError("a data store with id %s already exists" % slug)
    if StudioDataStore.query.count() >= MAX_STORES:
        raise StoreError("there are already %d data stores, the most a node keeps" % MAX_STORES)
    s = StudioDataStore(slug=slug, name=name, columns_json=json.dumps(
        [{"name": "name", "label": "Name", "type": "text", "required": True}]),
        created_by=by, updated_by=by)
    db.session.add(s)
    db.session.commit()
    return s


def save_schema(store: StudioDataStore, name: str, description: str, columns, by: str) -> list[str]:
    """Replace the column list. Returns warnings: a column removed or retyped
    keeps its stored values (nothing is ever deleted by a schema change); they
    are simply not shown or are re-checked on the next write."""
    cols = clean_columns(columns)
    if not cols:
        raise StoreError("a data store needs at least one column")
    old = {c["name"]: c for c in store.columns}
    warnings = []
    for n, c in old.items():
        new = next((x for x in cols if x["name"] == n), None)
        if new is None:
            warnings.append("column %s removed from the list: its stored values are kept "
                            "and come back if you add it again" % n)
        elif new["type"] != c["type"]:
            warnings.append("column %s changed from %s to %s: existing values are not "
                            "converted" % (n, c["type"], new["type"]))
    store.name = (name or store.name).strip()[:120] or store.name
    store.description = (description or "").strip()[:2000]
    store.columns_json = json.dumps(cols)
    store.updated_by = by
    db.session.commit()
    return warnings


def delete_store(store: StudioDataStore) -> int:
    n = StudioRow.query.filter_by(store_id=store.id).count()
    db.session.delete(store)
    db.session.commit()
    return n


# --------------------------------------------------------------------------- #
#  rows                                                                        #
# --------------------------------------------------------------------------- #
def _shape(row: StudioRow) -> dict:
    d = dict(row.data)
    d["_id"] = row.id
    d["_created_at"] = row.created_at.isoformat(timespec="seconds") if row.created_at else ""
    d["_updated_at"] = row.updated_at.isoformat(timespec="seconds") if row.updated_at else ""
    d["_by"] = row.updated_by or row.created_by
    return d


def count(store: StudioDataStore) -> int:
    return StudioRow.query.filter_by(store_id=store.id).count()


def size_bytes(store: StudioDataStore) -> int:
    return int(db.session.query(db.func.coalesce(db.func.sum(db.func.length(StudioRow.data_json)), 0))
               .filter(StudioRow.store_id == store.id).scalar() or 0)


def _lock(store: StudioDataStore) -> None:
    """Serialise writers of one store (Postgres: a row lock on the store), so
    two inserts cannot both read "19 999 rows" and both write."""
    db.session.query(StudioDataStore.id).filter(StudioDataStore.id == store.id) \
        .with_for_update().first()


def _encoded(data: dict) -> str:
    raw = json.dumps(data, default=str)
    if len(raw) > MAX_ROW_BYTES:
        raise StoreError("a row is larger than %d KiB" % (MAX_ROW_BYTES // 1024))
    return raw


def _room(store: StudioDataStore, rows: int, nbytes: int) -> None:
    if count(store) + rows > MAX_ROWS:
        raise StoreError("%s is full (%d rows)" % (store.slug, MAX_ROWS))
    if size_bytes(store) + nbytes > MAX_STORE_BYTES:
        raise StoreError("%s is full (%d MiB)" % (store.slug, MAX_STORE_BYTES // 1024 // 1024))


def _write(store: StudioDataStore, changes: list, new: list, by: str) -> list[dict]:
    """One commit: *changes* ``[(row, its new values)]`` and *new* values. The
    caller holds the store's lock and has checked every value, so this either
    writes them all or none (the store is full). Returns the rows, shaped."""
    changed = [(row, _encoded(data)) for row, data in changes]
    added = [_encoded(data) for data in new]
    grow = sum(len(raw) - len(row.data_json or "") for row, raw in changed) + sum(map(len, added))
    if added or grow > 0:
        _room(store, len(added), grow)
    out = []
    for row, raw in changed:
        row.data_json = raw
        row.updated_by = by
        out.append(row)
    for raw in added:
        out.append(StudioRow(store_id=store.id, data_json=raw, created_by=by, updated_by=by))
        db.session.add(out[-1])
    db.session.flush()
    shaped = [_shape(row) for row in out]   # before the commit expires them, one query per row
    db.session.commit()
    return shaped


def _merged(store: StudioDataStore, row: StudioRow, values: dict) -> dict:
    data = row.data
    data.update(clean_row(store.columns, values, partial=True))
    for col in store.columns:
        v = data.get(col["name"])
        if col["required"] and (v is None or (isinstance(v, str) and not v.strip())):
            raise StoreError("%s is required" % col["name"])
    return data


def insert(store: StudioDataStore, values: dict, by: str) -> dict:
    return insert_many(store, [values], by)[0]


def insert_many(store: StudioDataStore, rows: list, by: str) -> list[dict]:
    """Every row or none."""
    new = [clean_row(store.columns, values) for values in rows]
    _lock(store)
    return _write(store, [], new, by)


def update(store: StudioDataStore, row_id: int, values: dict, by: str) -> dict:
    _lock(store)
    row = _rows(store).filter_by(id=int(row_id)).first()
    if row is None:
        raise StoreError("row %s not found in %s" % (row_id, store.slug))
    return _write(store, [(row, _merged(store, row, values))], [], by)[0]


def update_where(store: StudioDataStore, match: dict, values: dict, by: str) -> list[dict]:
    """Every row matching *match*, or none."""
    _lock(store)
    return _write(store, [(row, _merged(store, row, values))
                          for row, _d in _matching(store, match)], [], by)


def delete_row(store: StudioDataStore, row_id: int) -> bool:
    row = StudioRow.query.filter_by(store_id=store.id, id=int(row_id)).first()
    if row is None:
        return False
    db.session.delete(row)
    db.session.commit()
    return True


def _match(row: dict, flt: dict) -> bool:
    """``flt``: ``{col: value}`` (equality) or ``{col: {"op": .., "value": ..}}``."""
    for col, cond in flt.items():
        v = row.get(col)
        op, want = ("eq", cond)
        if isinstance(cond, dict) and "op" in cond:
            op, want = str(cond.get("op")), cond.get("value")
        if op not in FILTER_OPS:
            raise StoreError("unknown filter operator %r" % op)
        if op == "empty":
            if v not in (None, ""):
                return False
            continue
        if op == "not_empty":
            if v in (None, ""):
                return False
            continue
        if op in ("eq", "ne"):
            same = (v == want) or (v is not None and want is not None and str(v) == str(want))
            if same != (op == "eq"):
                return False
            continue
        if op == "contains":
            if want is None or str(want).lower() not in str(v if v is not None else "").lower():
                return False
            continue
        try:
            a, b = float(v), float(want)
        except (TypeError, ValueError):
            a, b = str(v if v is not None else ""), str(want if want is not None else "")
        if op == "gt" and not a > b:
            return False
        if op == "lt" and not a < b:
            return False
    return True


def _rows(store: StudioDataStore):
    """The store's rows AS THEY ARE NOW: a session that already read one keeps
    its old values otherwise, and would write them back over a newer change."""
    return StudioRow.query.filter_by(store_id=store.id).populate_existing()


def _matching(store: StudioDataStore, flt: dict | None) -> list[tuple[StudioRow, dict]]:
    """``[(row, its shape)]`` of the rows *flt* accepts, oldest first."""
    flt = flt or {}
    if not isinstance(flt, dict):
        raise StoreError("a filter is an object of column: value")
    known = {c["name"] for c in store.columns} | set(SYSTEM_COLUMNS)
    bad = [k for k in flt if k not in known]
    if bad:
        raise StoreError("unknown column(s) in the filter: %s" % ", ".join(sorted(bad)))
    pairs = ((r, _shape(r)) for r in _rows(store).order_by(StudioRow.id))
    return [(r, d) for r, d in pairs if _match(d, flt)]


def _order_key(v) -> tuple:
    """Numbers before everything else, empty last: a column that changed type
    holds both, and Python does not compare them."""
    number = isinstance(v, (int, float))
    return v is None, not number, v if number else str(v)


def query(store: StudioDataStore, flt: dict | None = None, *, limit: int = 500,
          order_by: str = "", desc: bool = False) -> list[dict]:
    limit = max(1, min(int(limit or 500), MAX_QUERY_LIMIT))
    rows = [d for _r, d in _matching(store, flt)]
    if order_by:
        if order_by not in {c["name"] for c in store.columns} | set(SYSTEM_COLUMNS):
            raise StoreError("unknown column %r to order by" % order_by)
        rows.sort(key=lambda r: _order_key(r.get(order_by)), reverse=desc)
    return rows[:limit]


def upsert(store: StudioDataStore, match: dict, values: dict, by: str) -> dict:
    """Update the rows matching *match*, or insert one row when none does."""
    _lock(store)
    found = _matching(store, match)
    if found:
        return {"inserted": [], "updated": _write(
            store, [(r, _merged(store, r, values)) for r, _d in found], [], by)}
    merged = dict(values)
    for k, v in (match or {}).items():
        if not isinstance(v, dict):
            merged.setdefault(k, v)
    return {"inserted": _write(store, [], [clean_row(store.columns, merged)], by), "updated": []}


def upsert_many(store: StudioDataStore, rows: list, keys: list[str], by: str) -> int:
    """Each of *rows* updates the stored rows with the same *keys*, or is added.
    One read and one commit for the whole list: every row or none."""
    def one(v):
        if isinstance(v, (dict, list)):
            return json.dumps(v, sort_keys=True)
        if isinstance(v, float) and v.is_integer():
            v = int(v)                      # 5.0 is 5, as in _match
        return None if v is None else str(v)

    def ident(d):
        return tuple(one(d.get(k)) for k in keys)
    unknown = [k for k in keys if k not in {c["name"] for c in store.columns}]
    if unknown:
        raise StoreError("unknown column(s) to match by: %s" % ", ".join(unknown))
    _lock(store)
    known: dict = {}
    for r in _rows(store).order_by(StudioRow.id):
        known.setdefault(ident(r.data), []).append(r)
    changes, new = {}, {}
    for values in rows:
        partial = clean_row(store.columns, values, partial=True)
        k = ident(partial)
        if k in known:
            for r in known[k]:
                changes[r.id] = (r, {**changes[r.id][1], **partial} if r.id in changes
                                 else _merged(store, r, values))
        else:
            new[k] = clean_row(store.columns, {**new.get(k, {}), **partial})
    _write(store, list(changes.values()), list(new.values()), by)
    return len(rows)


def replace_all(store: StudioDataStore, rows: list, by: str, progress=None) -> dict:
    """The store's rows become exactly *rows* (FA-0016: a scheduled sync that
    mirrors what an API holds). Every row is checked and encoded BEFORE
    anything is deleted, and the delete and the inserts are ONE commit: a bad
    row, or a list over the limits, leaves the old rows as they were.
    ``{"deleted": n, "inserted": m, "check_ms", "write_ms"}``. *progress(n)*
    is called once, after the check and BEFORE the first write: a report
    saves the run, and that commit must never land inside the replace."""
    import time
    t0 = time.monotonic()
    if not isinstance(rows, list):
        raise StoreError("replace writes a list of rows")
    if len(rows) > MAX_ROWS:
        raise StoreError("%d rows: more than the %d a store holds" % (len(rows), MAX_ROWS))
    raws = []
    for i, values in enumerate(rows, start=1):
        try:
            raws.append(_encoded(clean_row(store.columns, values)))
        except StoreError as exc:
            raise StoreError("row %d: %s" % (i, exc)) from None
    if sum(len(r) for r in raws) > MAX_STORE_BYTES:
        raise StoreError("the rows are larger than %d MiB" % (MAX_STORE_BYTES // 1024 // 1024))
    check_ms = int((time.monotonic() - t0) * 1000)
    if progress is not None:
        progress(len(raws))
    t1 = time.monotonic()
    _lock(store)
    try:
        deleted = StudioRow.query.filter_by(store_id=store.id).delete(synchronize_session=False)
        for raw in raws:
            db.session.add(StudioRow(store_id=store.id, data_json=raw,
                                     created_by=by, updated_by=by))
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return {"deleted": int(deleted or 0), "inserted": len(raws), "check_ms": check_ms,
            "write_ms": int((time.monotonic() - t1) * 1000)}


def delete_where(store: StudioDataStore, match: dict) -> int:
    if not match:
        raise StoreError("deleting needs a filter; an empty one would delete every row")
    _lock(store)
    found = _matching(store, match)
    for r, _d in found:
        db.session.delete(r)
    db.session.commit()
    return len(found)


# --------------------------------------------------------------------------- #
#  CSV                                                                         #
# --------------------------------------------------------------------------- #
def to_csv(store: StudioDataStore) -> str:
    from .csv_safe import spreadsheet_safe
    names = [c["name"] for c in store.columns]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["_id"] + names)
    for r in query(store, limit=MAX_QUERY_LIMIT):
        w.writerow([r["_id"]] + [spreadsheet_safe(json.dumps(r.get(n)) if isinstance(r.get(n), (dict, list))
                                                  else ("" if r.get(n) is None else r.get(n)))
                                 for n in names])
    return buf.getvalue()


def from_csv(store: StudioDataStore, text: str, by: str) -> dict:
    """Append the CSV rows (a header row names the columns). ``_id`` and other
    system columns are ignored. All rows are checked before any is written: a
    file with one bad line imports nothing."""
    reader = csv.DictReader(io.StringIO(text))
    names = {c["name"] for c in store.columns}
    header = [h for h in (reader.fieldnames or [])]
    unknown = [h for h in header if h not in names and h not in SYSTEM_COLUMNS]
    if unknown:
        raise StoreError("unknown column(s) in the CSV header: %s" % ", ".join(unknown))
    rows = []
    for i, raw in enumerate(reader, start=2):
        values = {k: v for k, v in raw.items() if k in names}
        try:
            rows.append(clean_row(store.columns, values))
        except StoreError as exc:
            raise StoreError("line %d: %s" % (i, exc)) from None
    raws = []
    for i, data in enumerate(rows, start=2):
        try:
            raws.append(_encoded(data))
        except StoreError as exc:
            raise StoreError("line %d: %s" % (i, exc)) from None
    _lock(store)
    if count(store) + len(rows) > MAX_ROWS:
        raise StoreError("the import would pass the %d-row limit" % MAX_ROWS)
    _room(store, len(rows), sum(len(r) for r in raws))
    for raw in raws:
        db.session.add(StudioRow(store_id=store.id, data_json=raw,
                                 created_by=by, updated_by=by))
    db.session.commit()
    return {"imported": len(rows)}
