"""FORGE device controls on a FortiWeb, a FortiGate or a FortiADC: preview, install, re-read, undo.

A FORGE package can carry, besides custom signatures, the exact objects of any other
control (``forge.control/1``): a custom policy, HTTP limits, an IPS signature, a threat
feed... The payload lists them in creation order, with their child rows, and where they
attach::

    {"product", "kind", "name", "needs": [...],
     "objects": [{"collection", "name", "fields", "children": {table: [row]}, "text"?}],
     "attach":  [{"collection", "field", "merge"?, "sub"?, "set"?, "container"?}]}

Every write goes through the product's own engine (``FortiWebOps`` / ``GuiOps``: change
history + audit) and is re-read here, child rows and nested tables included, because an
accepted write is not proof. The first difference undoes what this attempt did. SATOM only
creates FORGE's own objects: a name that already exists is refused, and what is already
bound to the target is extended or refused, never replaced unless the operator says so.
"""
from __future__ import annotations

import json
import re
from datetime import datetime

from . import ips_catalog, secret_mask

#: The renderings of a package each product can install, preferred first.
ENGINES = {"fortiweb": ("fortiweb",), "fortigate": ("fortigate", "fortigate_ips", "fortigate_waf"),
           "fortiadc": ("fortiadc",)}
PRODUCT = {"fortiweb": "FortiWeb", "fortigate": "FortiGate", "fortiadc": "FortiADC"}
ENGINE_LABEL = {"fortiweb": "FortiWeb", "fortigate": "FortiGate", "fortigate_ips": "FortiGate IPS",
                "fortigate_waf": "FortiGate WAF profile", "fortiadc": "FortiADC"}
#: What a package may write at all. FORGE is trusted to sign, not to reach an admin table.
_WRITES = {
    "fortiweb": re.compile(r"waf/[a-z0-9_.-]+|server-policy/(pattern\.custom-data-type|scripting)"),
    "fortigate": re.compile(r"ips/(custom|sensor)|waf/profile|application/(custom|list)|file-filter/profile"
                            r"|dlp/(data-type|dictionary|sensor|profile)|dnsfilter/(domain-filter|profile)"
                            r"|webfilter/(urlfilter|profile)|firewall/sniffer|system/external-resource"),
    "fortiadc": re.compile(r"security_waf_[a-z0-9_]+|load_balance_content_rewriting|system_scripting"),
}
_ATTACHES = {
    "fortiweb": {"waf/signature", "waf/web-protection-profile.inline-protection", "server-policy/policy"},
    "fortigate": {"firewall/policy", "ips/sensor"},
    "fortiadc": {"security_waf_profile", "load_balance_virtual_server"},
}
#: What only the operator knows: ``$X`` inside the objects.
NEEDS = {
    "INTERFACE": "Interface that receives the mirrored traffic",
    "OPENAPI": "Name of the OpenAPI file already on the device",
    "IDL": "Name of the gRPC IDL file already on the device",
    "SIGPOLICY": "Signature policy that gets the exception",
    "SIGID": "Fortinet signature ID that blocks legitimate traffic",
    "FEEDKEY": "FORGE API key (read scope) the FortiGate uses to read the list",
}
_OWN = re.compile(r"forge-[A-Za-z0-9._-]{1,57}|\d{1,6}")
_ANSWER = re.compile(r"[A-Za-z0-9_][ -!#-\[\]-~]{0,254}")  # printable, no quote or backslash
#: FortiOS tables keyed by something other than ``name``.
_FGT_KEY = {"ips/custom": "tag", "application/custom": "tag", "firewall/sniffer": "id",
            "dnsfilter/domain-filter": "id", "webfilter/urlfilter": "id", "firewall/policy": "policyid"}


def _setting(payload: dict) -> bool:
    """A control without objects: it only turns on a setting of the profile it is attached to."""
    att = payload.get("attach") or []
    return len(att) == 1 and isinstance(att[0], dict) and isinstance(att[0].get("set"), dict) and att[0].get("field") in att[0]["set"]


def shape_errors(payload, kind: str) -> list[str]:
    """Why a payload cannot be installed on a ``kind`` device at all."""
    if not isinstance(payload, dict) or not isinstance(payload.get("objects"), list):
        return ["rendering has no objects"]
    errs = []
    if payload.get("product") != kind:
        errs.append(f"made for {payload.get('product')!r}, not for a {PRODUCT.get(kind, kind)}")
    objs = payload["objects"]
    if len(objs) > 10 or not objs and not _setting(payload):
        errs.append("1 to 10 objects expected")
    for i, o in enumerate(objs):
        where = f"object {i + 1}"
        if not isinstance(o, dict) or not isinstance(o.get("fields"), dict) \
                or not isinstance(o.get("children") or {}, dict) \
                or not all(isinstance(rows, list) and all(isinstance(r, dict) for r in rows)
                           for rows in (o.get("children") or {}).values()):
            errs.append(f"{where}: not an object with fields and child rows")
            continue
        if not _WRITES[kind].fullmatch(str(o.get("collection", ""))):
            errs.append(f"{where}: {o.get('collection')!r} is not something FORGE may write")
        name = str(o.get("name", ""))
        if name != "$SIGPOLICY" and not _OWN.fullmatch(name):
            errs.append(f"{where}: {name!r} is not a FORGE name")
        if name == "$SIGPOLICY" and o["fields"]:
            errs.append(f"{where}: an exception adds rows only")
    for a in payload.get("attach") or []:
        if not isinstance(a, dict) or a.get("collection") not in _ATTACHES[kind] or not a.get("field"):
            errs.append(f"attach: {(a or {}).get('collection') if isinstance(a, dict) else a!r} is not a FORGE target")
    unknown = [n for n in payload.get("needs") or [] if n not in NEEDS]
    if unknown:
        errs.append("needs something this SATOM does not know: %s" % ", ".join(map(str, unknown)))
    return errs


# --------------------------------------------------------------------------- #
#  One device, whatever its product                                            #
# --------------------------------------------------------------------------- #
class _FortiWeb:
    kind = "fortiweb"

    def __init__(self, appliance, ops=None):
        from .fortiweb_ops import FortiWebOps
        self.a, self.ops = appliance, ops or FortiWebOps(appliance)

    def names(self, coll):
        from . import objform
        rows = self.ops.client._safe_list(objform.rest_path(coll)) or []
        return [(r["name"], "") for r in rows if isinstance(r, dict) and r.get("name")]

    def read(self, coll, name):
        from .forge_packages import _read_one
        got = _read_one(self.ops, coll, name)
        if got and coll == "server-policy/scripting":  # the source is only readable once an object names it
            back = self.ops.client.api_call("GET", "/api/v2.0/policy/policy.scripting.file" + self._script_q(name))
            got = {**got, "script": ((back.json() or {}).get("results") or {}).get("text") if back is not None else None}
        return got

    def _script_q(self, name):
        """``vdom`` is mandatory: without it FortiWeb answers -90 (7.6.8 and 8.0.8, 2026-12-28)."""
        from urllib.parse import quote
        return "?name=%s&vdom=%s" % (quote(name, safe=""), quote(getattr(self.a, "vdom", "") or "root", safe=""))

    def rows(self, coll, name, sub):
        from . import objform
        res = (self.ops.client.get(objform.scoped_path(f"{coll}/{sub}", name)).json() or {}).get("results")
        res = res if isinstance(res, list) else [res] if isinstance(res, dict) and res.get("errcode") in (None, 0) else []
        return [r for r in res if isinstance(r, dict)]

    @staticmethod
    def _out(r):
        # a read-back verdict exists only when the device took the write
        return {"accepted": bool(r.ok), "error": r.get("error") or "", "request": r.get("request")}

    def create(self, o, dry):
        from . import objform
        if o.get("text") is not None:
            sent = self._text(o["name"], o["text"], dry)
            if not sent["accepted"]:
                return sent
        return self._out(self.ops.create(objform.rest_path(o["collection"]), {"data": {"name": o["name"], **o["fields"]}},
                                         dry_run=dry))

    def _text(self, name, text, dry):
        """A script's source goes to its own endpoint, then the object names it."""
        from .audit import log_action
        req = {"method": "PUT", "path": "/api/v2.0/policy/policy.scripting.text" + self._script_q(name), "body": {"data": {"text": text}}}
        if dry:
            return {"accepted": True, "error": "", "request": req}
        resp = self.ops.client.api_call("PUT", req["path"], req["body"])
        ok, err = self.ops._response_ok(resp)
        log_action("config.script", target=name, appliance_id=getattr(self.a, "id", None), detail=f"error={err}")
        return {"accepted": ok, "error": err, "request": req}

    def add_row(self, coll, name, sub, row, dry):
        from . import objform
        return self._out(self.ops.create(objform.scoped_path(f"{coll}/{sub}", name), {"data": row}, dry_run=dry))

    def update(self, coll, name, fields, dry):
        from . import objform
        return self._out(self.ops.update(objform.rest_path(coll), name, {"data": fields}, dry_run=dry))

    def delete(self, coll, name):
        from . import objform
        return self._out(self.ops.delete(objform.rest_path(coll), name, dry_run=False, check_refs=False))

    def delete_row(self, coll, name, sub, row):
        from . import objform
        return self._out(self.ops.delete(objform.rest_path(f"{coll}/{sub}"), name, dry_run=False,
                                         sub_mkey=_row_id(row), check_refs=False))


class _Gui:
    """FortiGate and FortiADC, through the engine their own pages write with."""

    def __init__(self, appliance, ops=None):
        from .gui_products import GuiOps
        self.a, self.kind, self.ops = appliance, appliance.kind, ops or GuiOps(appliance)

    def _key(self, coll):
        return "mkey" if self.kind == "fortiadc" else _FGT_KEY.get(coll, "name")

    def _keyed(self, coll, name, fields):
        k = self._key(coll)
        return {k: int(name) if k in ("id", "policyid") else name, **fields}

    def names(self, coll):
        rows, _meta = self.ops.ad.rows(self.a, coll)
        k = self._key(coll)
        return [(str(r[k]), str(r.get("name") or "") if k == "policyid" else "") for r in rows if r.get(k) not in (None, "")]

    def read(self, coll, name):
        from .gui_products import ABSENT, FOUND
        state, obj = self.ops.ad.read_back(self.a, coll, name)
        if state == FOUND:
            return obj
        if state == ABSENT:
            return {}
        why = (self.ops.ad.rows(self.a, coll)[1] or {}).get("error")  # read_back does not say (an expired licence…)
        raise RuntimeError(f"{coll}: {why or 'no answer'}")

    def rows(self, coll, name, sub):
        rows = self.ops.ad.child_all(self.a, f"{coll}_child_{sub}", name)
        if rows is None:
            raise RuntimeError(f"cannot read {coll} {name} {sub}")
        return rows

    @staticmethod
    def _out(r):
        # "accepted, not held" is a refusal for GuiOps, but the device has the write: it must be undone
        took = bool(r.get("ok")) or (r.get("verify") or {}).get("verdict") == "mismatch"
        return {"accepted": took, "error": r.get("error") or "", "request": r.get("request")}

    def create(self, o, dry):
        return self._out(self.ops.run("create", o["collection"], None,
                                      self._keyed(o["collection"], o["name"], o["fields"]), dry_run=dry))

    def add_row(self, coll, name, sub, row, dry):
        return self._out(self.ops.run("create", f"{coll}_child_{sub}", None, row, dry_run=dry, pkey=name))

    def update(self, coll, name, fields, dry):
        body = {"mkey": name, **fields} if self.kind == "fortiadc" else fields
        return self._out(self.ops.run("update", coll, name, body, dry_run=dry))

    def delete(self, coll, name):
        return self._out(self.ops.run("delete", coll, name, None, dry_run=False))

    def delete_row(self, coll, name, sub, row):
        return self._out(self.ops.run("delete", f"{coll}_child_{sub}", str(row.get("mkey")), None, dry_run=False, pkey=name))


def device(appliance, ops=None):
    return (_FortiWeb if (appliance.kind or "fortiweb") == "fortiweb" else _Gui)(appliance, ops)


# --------------------------------------------------------------------------- #
#  Re-read                                                                     #
# --------------------------------------------------------------------------- #
def differences(want: dict, got: dict) -> dict:
    """``{field: {sent, device}}`` of what the device does not hold as sent, nested tables
    included. Several options in one value come back in the device's order and with a
    trailing space, so words are compared as a set; an expression is compared exactly."""
    out = {}
    for k, w in want.items():
        g = (got or {}).get(k)
        if secret_mask.is_secret_key(k):
            continue
        if isinstance(w, dict):
            d = differences(w, g if isinstance(g, dict) else {})
            if d:
                out[k] = {"sent": w, "device": g}
        elif isinstance(w, list):
            rows = [r for r in g or [] if isinstance(r, dict)] if isinstance(g, list) else []
            if any(not any(not differences(r, x) for x in rows) for r in w):
                out[k] = {"sent": w, "device": g}
        else:
            a, b = str(w), "" if g is None else str(g)
            exact = k in ("expression", "signature", "pattern", "regex", "script")
            if a != b and (exact or sorted(a.split()) != sorted(b.split())):
                out[k] = {"sent": w, "device": g}
    return out


def _entry_diff(field: str, want: list, got: dict) -> dict:
    """:func:`differences` for a sensor, plus the order: its first matching entry decides."""
    bad = differences({field: want}, got)
    held = [str(r.get("id")) for r in got.get(field) or []]
    if not bad and held != [str(r["id"]) for r in want]:
        bad = {field: {"sent": [r["id"] for r in want], "device": held}}
    return bad


def _clean(v):
    """A table read from FortiOS without its bookkeeping keys, ready to send back."""
    if isinstance(v, dict):
        return {k: _clean(x) for k, x in v.items() if not str(k).startswith("q_")}
    return [_clean(x) for x in v] if isinstance(v, list) else v


# --------------------------------------------------------------------------- #
#  Undo: plain data, so a control can also be removed later                    #
# --------------------------------------------------------------------------- #
def _undo(dev, u: dict, force: bool) -> None:
    """One undo step. Raises when the device refuses it. ``force``: undoing the deploy that is
    failing right now, so what the target holds is ours whatever it kept of it."""
    coll, name, op = u["coll"], u["name"], u["op"]
    if op == "delete":
        r = dev.delete(coll, name)
    elif op == "delete-row":
        rows = dev.rows(coll, name, u["sub"])
        row = next((x for x in rows if not differences(u["row"], x)), None) \
            or next((x for x in rows if u.get("id") and _row_id(x) == u["id"]), None)
        if row is None:
            return  # already gone
        r = dev.delete_row(coll, name, u["sub"], row)
    elif op == "drop-entry":
        rows = _clean(dev.read(coll, name).get(u["field"]) or [])
        ours = {str(i) for i in u.get("ids") or [u.get("id")]}
        r = dev.update(coll, name, {u["field"]: [x for x in rows if str(x.get("id")) not in ours]}, False)
    else:  # put back the values that were there, unless someone changed them since
        now = {} if force else differences(u["ours"], dev.read(coll, name))
        if now:
            raise RuntimeError("%s was changed since: put it back by hand (%s)" % (
                name, ", ".join(f"{k}={v!r}" for k, v in u["fields"].items())))
        r = dev.update(coll, name, u["fields"], False)
    if not r["accepted"]:
        raise RuntimeError(r["error"] or "refused")


def _row_id(row: dict) -> str:
    return str(row.get("id") or row.get("_id") or row.get("mkey") or "")


def _undo_label(u: dict) -> str:
    return {"delete": "delete {coll} {name}", "delete-row": "remove our row from {coll} {name}",
            "drop-entry": "remove our entry from {coll} {name}", "set": "put back {coll} {name}"}[u["op"]].format(**u)


def _roll(dev, undo: list, force: bool = False) -> list[dict]:
    from .jobs import Rollback
    rb = Rollback()
    for u in undo:
        rb.add(lambda u=u: _undo(dev, u, force), label=_undo_label(u))
    return rb.run()


# --------------------------------------------------------------------------- #
#  Install                                                                     #
# --------------------------------------------------------------------------- #
class _Refused(Exception):
    pass


def _answered(payload: dict, answers: dict) -> tuple[list, list]:
    """``(objects, attach)`` with the operator's answers in place."""
    raw = json.dumps([payload["objects"], payload.get("attach") or []])
    for n in payload.get("needs") or []:
        v = str((answers or {}).get(n) or "").strip()
        if not v:
            raise _Refused(f"missing: {NEEDS[n]}")
        if not _ANSWER.fullmatch(v):
            raise _Refused(f"{NEEDS[n]}: printable characters, no quotes or backslashes, up to 255")
        raw = raw.replace("$" + n, v)
    objs, attach = json.loads(raw)
    return objs, attach


def _bind_plan(dev, attach: dict, objs: list, target: str, replace: bool) -> dict:
    """How ``target`` gets the control: ``{"how": entry|set|append|extend|none, ...}``."""
    coll, field = attach["collection"], attach["field"]
    if dev.kind == "fortigate" and coll == "firewall/policy" and not target.isdigit():
        raise _Refused("a FortiGate firewall policy is chosen by its number")
    now = dev.read(coll, target)
    if not now:
        raise _Refused(f"{coll} {target!r} does not exist on the device")
    if attach.get("sub"):
        return {"how": "entry", "coll": coll, "name": target, "field": field, "rows": _clean(now.get(field) or []), "new": [attach["sub"]]}
    if not objs:  # a list of options: ours are added to the ones already on
        cur = str(now.get(field) or "").split()
        want = {**attach["set"], field: " ".join([*cur, *(x for x in attach["set"][field].split() if x not in cur)])}
        return {"how": "set", "want": want, "prev": {k: str(now.get(k) or "").strip() for k in want}}
    ours = next((o for o in reversed(objs) if attach.get("container") in (None, o["collection"])), objs[-1])
    # what the control brings along (another policy it needs) never replaces one the target already has
    want = {field: ours["name"], **{k: v for k, v in (attach.get("set") or {}).items()
                                    if v != ours["name"] or not str(now.get(k) or "").strip()}}
    raw = now.get(field)
    cur = [str(x.get("name") or "") for x in raw if isinstance(x, dict)] if isinstance(raw, list) else str(raw or "").split()
    cur = [c for c in cur if c]
    if cur and ours["name"] not in cur and not replace:
        if field.endswith("list"):
            want[field] = " ".join([*cur, ours["name"]])
        elif attach.get("merge"):
            box = dev.read(ours["collection"], cur[0])
            if not box:
                raise _Refused(f"{target!r} uses {cur[0]!r} in {field}, which the device does not return")
            return {"how": "extend", "container": cur[0], "ours": ours}
        elif field == "ips-sensor" and ours["collection"] == "ips/sensor":
            # the policy keeps the sensor it has: our entries go into it, ahead of its own
            box = dev.read("ips/sensor", cur[0])
            if not box:
                raise _Refused(f"{target!r} uses the sensor {cur[0]!r}, which the device does not return")
            del want[field]
            also = {k: v for k, v in want.items() if str(now.get(k) or "").strip() != str(v)}
            return {"how": "entry", "coll": "ips/sensor", "name": cur[0], "field": "entries", "ours": ours,
                    "rows": _clean(box.get("entries") or []), "new": ours["fields"].get("entries") or [],
                    "also": also, "prev": {k: str(now.get(k) or "").strip() for k in also}}
        else:
            raise _Refused(f"{target!r} already uses {cur[0]!r} in {field}: add these values there by hand, pick "
                           "another target, or tick Replace (its current value is put back if the deploy fails)")
    prev = {k: (str(now.get(k)).strip() if now.get(k) is not None else "") for k in want}
    prev[field] = " ".join(cur)
    return {"how": "set", "want": want, "prev": prev}


def install(dev, payload: dict, *, apply: bool = False, target: str = "", answers: dict | None = None,
            replace: bool = False, replacing: bool = False) -> dict:
    """``{ok, error, steps, rolled_back, undo}``. Never raises. Without ``target`` the control is
    created but nothing uses it yet. A dry run reads the device and writes nothing."""
    res = {"ok": False, "error": "", "steps": [], "rolled_back": [], "undo": []}
    target = (target or "").strip()

    def step(name, out, reread=None, undo=None):
        """One write: accepted, then held (``reread`` -> what the device keeps differently)."""
        ok, err, bad = out["accepted"], out["error"], {}
        if apply and ok:
            if undo:
                res["undo"].append(undo)
            bad = reread() if reread else {}
            ok = not bad
            err = "" if ok else "the device accepted the write but holds something else: " + ", ".join(sorted(bad))
        req = out.get("request") or {}
        res["steps"].append({"step": name, "ok": ok, "error": "" if ok else err or "refused", "mismatch": secret_mask.mask(bad),
                             "verify": ("verified" if ok else "mismatch" if bad else "") if apply else "",
                             "request": {"method": req.get("method"), "path": req.get("path"),
                                         "body": secret_mask.mask(req.get("body"))}})
        if not ok:
            raise _Refused("")

    def add_rows(coll, name, tables, own):
        for sub, rows in (tables or {}).items():
            for i, row in enumerate(rows):
                # deleting our own object takes its rows with it
                undo = None if own else {"op": "delete-row", "coll": coll, "name": name, "sub": sub, "row": row}
                known = {_row_id(x) for x in dev.rows(coll, name, sub)} if apply and undo else set()

                def held(row=row, sub=sub, undo=undo, known=known):
                    got = dev.rows(coll, name, sub)
                    if undo:
                        undo["id"] = next((_row_id(x) for x in got if _row_id(x) not in known), "")
                    got = [differences(row, x) for x in got]
                    return min(got, key=len) if got else {"(row)": {"sent": row, "device": "no row"}}
                step(f"{sub} {i + 1} → {name}", dev.add_row(coll, name, sub, row, not apply), held, undo)

    try:
        objs, attach = _answered(payload, answers or {})
        extend = [o["name"] for o, raw in zip(objs, payload["objects"]) if raw["name"] == "$SIGPOLICY"]
        for o in objs:
            there = dev.read(o["collection"], o["name"])
            if o["name"] in extend:
                if not there:
                    raise _Refused(f"{o['collection']} {o['name']!r} does not exist on the device")
            elif there and not replacing:  # a preview of the version that takes this one's place
                raise _Refused(f"{o['collection']} {o['name']!r} already exists on the device; SATOM will not merge into "
                               "an object it did not create")
        att = attach[0] if attach else None
        if target and att is None:
            raise _Refused("this control is not bound to anything: leave the target empty")
        if not objs and not target:
            raise _Refused("this control is a setting of a profile: choose which one")
        plan = _bind_plan(dev, att, objs, target, replace) if target else {"how": "none"}
        for o in objs:
            if o is plan.get("ours"):
                continue  # its rows go into the container the target already uses
            if o["name"] not in extend:
                step(f"create {o['collection']} {o['name']}", dev.create(o, not apply),
                     lambda o=o: differences({**o["fields"], **({"script": o["text"]} if o.get("text") else {})}, dev.read(o["collection"], o["name"])),
                     {"op": "delete", "coll": o["collection"], "name": o["name"]})
            add_rows(o["collection"], o["name"], o.get("children"), o["name"] not in extend)
        if plan["how"] == "extend":
            add_rows(plan["ours"]["collection"], plan["container"], plan["ours"].get("children"), False)
        elif plan["how"] == "entry":
            rows, f, coll, name = plan["rows"], plan["field"], plan["coll"], plan["name"]
            top = max([int(r.get("id") or 0) for r in rows] or [0])
            new = [{**e, "id": top + i} for i, e in enumerate(plan["new"], 1)]
            # first: a sensor stops at the first entry that matches
            step(f"add to {coll} {name}", dev.update(coll, name, {f: [*new, *rows]}, not apply),
                 lambda: _entry_diff(f, [*new, *rows], dev.read(coll, name)),
                 {"op": "drop-entry", "coll": coll, "name": name, "field": f, "ids": [e["id"] for e in new]})
            if coll == "ips/sensor":
                res["sensor"] = name
            if plan.get("also"):
                step(f"bind → {att['collection']} {target}", dev.update(att["collection"], target, plan["also"], not apply),
                     lambda: differences(plan["also"], dev.read(att["collection"], target)),
                     {"op": "set", "coll": att["collection"], "name": target, "fields": plan["prev"], "ours": plan["also"]})
        elif plan["how"] == "set":
            step(f"bind → {att['collection']} {target}", dev.update(att["collection"], target, plan["want"], not apply),
                 lambda: differences(plan["want"], dev.read(att["collection"], target)),
                 {"op": "set", "coll": att["collection"], "name": target, "fields": plan["prev"], "ours": plan["want"]})
        res["ok"] = True
    except _Refused as exc:
        res["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001 — a dead device is an answer
        res["error"] = f"cannot read or write the device: {exc}"
    if apply and not res["ok"] and res["undo"]:
        res["rolled_back"] = _roll(dev, res["undo"], force=True)
        left = [x for x in res["rolled_back"] if not x["ok"]]
        if left:
            res["error"] = "rollback incomplete — check the device by hand: " + "; ".join(f"{x['label']}: {x['error']}" for x in left)
        res["undo"] = []
    return res


def deploy(imp, appliance, dev, *, apply=False, target="", answers=None, replace=False, author="", replacing=False) -> dict:
    """:func:`install` for one import, recorded on it (what FORGE reads back)."""
    from ..extensions import db
    from .forge_packages import is_lab
    if apply and imp.deploy_ok:
        return {"ok": False, "dry_run": False, "steps": [], "rolled_back": [], "verdict": "", "lab": is_lab(appliance),
                "error": "already deployed; remove it first (or import a newer package) to deploy again"}
    fgt = appliance.kind == "fortigate"
    nothing = ips_catalog.missing_signature(appliance, imp.control_doc["payload"]) if fgt else ""
    if nothing:
        return {"ok": False, "dry_run": not apply, "steps": [], "rolled_back": [], "verdict": "", "lab": is_lab(appliance), "error": nothing}
    res = install(dev, imp.control_doc["payload"], apply=apply, target=target, answers=answers, replace=replace,
                  replacing=replacing and not apply)
    if res.get("sensor"):
        also = ips_catalog.policies_using(appliance.id, res["sensor"], target)
        res["note"] = "The policy keeps its sensor %s: the entry goes first in it, its own entries stay.%s The FortiGate can need up to a minute to start blocking." % (
            res["sensor"], " It also applies to policy %s, which use the same sensor." % ", ".join(also) if also else "")
    res.update(dry_run=not apply, lab=is_lab(appliance), override=imp.detail.get("override"),
               verdict=("verified" if res["ok"] else "failed") if apply else "")
    if apply and res["steps"]:
        imp.signature_policy, imp.group_name = (target or None), None
        imp.deployed_at, imp.deployed_by, imp.deploy_ok = datetime.utcnow(), author, res["ok"]
        steps = [{**s, "request": {k: s["request"][k] for k in ("method", "path")}} for s in res["steps"]]
        imp.deploy_detail = json.dumps({"steps": steps, "verdict": res["verdict"], "lab": res["lab"], "undo": res["undo"], "replace": replace,
                                        "rolled_back": res["rolled_back"], "override": res["override"]}, default=str)
        db.session.commit()
        if fgt:
            _reread(appliance)
    return res


def remove(imp, dev) -> dict:
    """Undo a deploy, newest first. What could not be undone stays recorded, so it can be retried."""
    from ..extensions import db
    detail = imp.detail
    undo = detail.get("undo") or []
    res = {"ok": False, "dry_run": False, "steps": [], "error": "", "verdict": "", "rolled_back": []}
    if not imp.deploy_ok or not undo:
        res["error"] = "SATOM has no record of what this deploy wrote: remove it on the device"
        return res
    res["rolled_back"] = _roll(dev, undo)
    left = [u for u, r in zip(reversed(undo), res["rolled_back"]) if not r["ok"]]
    res["ok"] = not left
    detail["undo"] = left[::-1]
    if left:
        res["error"] = "not everything could be removed: check the lines below, fix the device and try again"
    else:
        imp.deploy_ok = None
        detail["removed_at"] = datetime.utcnow().isoformat() + "Z"
    imp.deploy_detail = json.dumps(detail, default=str)
    db.session.commit()
    if imp.appliance.kind == "fortigate":
        _reread(imp.appliance)
    return res


def _reread(appliance) -> None:
    """What the unit blocks changed: read it now, not at the next hourly pass. A failure stays on that reading."""
    from ..errors import log_exception
    try:
        ips_catalog.collect(appliance)
    except Exception as exc:  # noqa: BLE001 — the deploy itself is done and verified
        log_exception(exc, context="forge_controls.ips_reading")


def targets(dev, payload: dict) -> list[tuple[str, str]]:
    """``(name, label)`` of what the control can be attached to, for the picker. Best-effort."""
    att = (payload.get("attach") or [None])[0]
    if not att:
        return []
    try:
        return sorted(dev.names(att["collection"]))
    except Exception:  # noqa: BLE001 — the deploy reads the target again and refuses on a fact
        return []
