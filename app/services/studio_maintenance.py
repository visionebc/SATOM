"""Plugin Studio > Apps -- a maintenance page in front of FortiWeb server policies, as steps.

A service "in maintenance" uses two other objects: its replacement message (the page visitors
see) and its Web Protection Profile. The profile is a copy of the one the service has, called
``<name>-wartung``: only its IP list (who may still come in) and its X-Forwarded-For rule are the
ones of the page, everything else keeps protecting as before. Both come back afterwards.

* ``maintenance_look``  -- list: the server policies, the pages an administrator registered and
  the last changes, from SATOM's copy; plan: what turning on or off would write, read from the
  devices; wait: how far a change is;
* ``maintenance_modes`` -- an administrator registers a page: each part is written in the page itself
  (CLI text, filled in with :data:`DEFAULTS`) or is an approved template. Also takes over what the
  standalone FortiWeb Maintenance turned on, from its ``originals.json``;
* ``maintenance_set``   -- turns it on or off, in a background job.

What must hold:

* what a server policy had is stored in the app's data store BEFORE the device is touched;
* turning off gives back exactly that, and never overwrites a value somebody changed by hand;
* an object that the device lacks is created. One it has is brought up to date only when the page
  itself holds its text, and then its name ends in ``-wartung``. An object of a template is never
  changed: when it is not what the template says, the service is not switched, because a different
  IP list could leave the site open;
* the profile the service had is only read. Its copy is brought up to date each time a service is
  turned on, but never gets another IP list while another server policy uses it;
* a write counts when the device, read again, holds it.
"""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import re
import socket
import time

from . import cli_blocks
from . import object_refresh as ob
from . import studio_flow as F
from . import studio_store as SS

GROUP = "satom"
KIND_KEYS = ("maintenance_look", "maintenance_modes", "maintenance_set")
WRITE_KINDS = ("maintenance_modes", "maintenance_set")
DEVICE_KINDS = ("maintenance_set",)
DEFAULT_SAVE_AS = {k: "maintenance" for k in KIND_KEYS}
PERMISSION, ADMIN = "config_write", "user_manage"

POLICY = "server-policy/policy"
MSG, WPP = "replacemsg", "web-protection-profile"
SWITCHED = (MSG, WPP)
#: What a page is made of, in the order the device needs it: ``(key, collection, words)``.
PARTS = (("message", "system/replacemsg", "replacement message"),
         ("xff", "waf/x-forwarded-for", "X-Forwarded-For rule"),
         ("ip_list", "waf/ip-list", "IP list"))
PROFILE = "waf/web-protection-profile.inline-protection"
#: What is different in the copy of a profile: the part and the field that names it.
IN_COPY = {"ip_list": "ip-list-policy", "xff": "x-forwarded-for-rule"}
COPY = "-wartung"       # the same name the standalone FortiWeb Maintenance gives
WRITTEN = "written in the page"
MAX_NAME = 63           # FortiWeb cuts a longer name without a word (8.0.8)
#: Empty only in the predefined profiles: every other profile gets the default value (8.0.8).
FILLED = ("jwt-token-name", "quarantined-ip-action", "quarantined-ip-severity")
#: What a new page starts with: the values of the standalone FortiWeb Maintenance.
DEFAULTS = {
    "message": '''config system replacemsg
  edit "wrm-waf-replacement-message-wartung"
    config page-list
      edit "url-block"
        set code 503
        set msg "<!DOCTYPE html><html lang=\\"en\\"><head><meta charset=\\"utf-8\\"><meta name=\\"viewport\\" content=\\"width=device-width\\"><title>Maintenance</title></head><body style=\\"font-family:Arial,sans-serif;text-align:center;padding:15vh 20px\\"><h1>This website is under maintenance</h1><p>Please try again later.</p></body></html>"
      next
    end
  next
end''',
    "xff": '''config waf x-forwarded-for
  edit "xff-X-Forwarded-For-wartung"
    set tracing-original-ip enable
    set original-ip-header X-FORWARDED-FOR
    set block-based-on-original-ip enable
  next
end''',
    "ip_list": '''config waf ip-list
  edit "ipl-internal-wartung"
    set action alert_deny
    set severity Low
    set ignore-x-forwarded-for disable
  next
end''',
    "addresses": "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16"}
JOB_TYPE = "maintenance_page"
LOCK, LOCK_S = "maintenance-page", 600
MAX_TARGETS = 500
SHOWN = 100             # changes the page shows
WAIT_S = 8              # one answer of "wait"; the page asks again
ON, OFF = "on", "off"
WRITING, DONE, FAILED, NOT_SURE = "writing", "done", "failed", "not sure"


def kinds(ch: dict | None = None) -> list:
    P, K = F.Param, F.Kind
    stores = tuple((ch or {}).get("stores", ()))
    pages = lambda: P("modes", "Data store: pages", "select", True, stores)  # noqa: E731
    log = lambda: P("changes", "Data store: changes", "select", True, stores,  # noqa: E731
                    help="What every server policy had before and got.")
    what = lambda: [  # noqa: E731
        P("action", "On or off", default=ON, help="on or off"),
        P("mode", "Page", help="The id of a registered page; only to turn on."),
        P("targets", "Server policies", "textarea",
          help="<appliance id>|<server policy>, one per line.")]
    return [
        K("maintenance_look", "Maintenance page: look", GROUP,
          "list: the FortiWeb server policies the person may see, the registered pages and the last "
          "changes, from SATOM's copy. plan: what turning on or off would write, read from the "
          "devices. wait: how far a change is. Changes nothing. Needs config_write.",
          [P("operation", "Operation", "select", choices=("list", "plan", "wait"), default="list"),
           pages(), log()] + what() + [P("job", "Job", help="For wait."), F._save_as("maintenance")]),
        K("maintenance_modes", "Maintenance page: register a page", GROUP,
          "Saves or deletes a page: a name and its three parts, each one CLI text or the id of an "
          "approved template. take_look and take: takes over the server policies that the standalone "
          "FortiWeb Maintenance turned on; writes nothing on a device. Needs user_manage.",
          [P("operation", "Operation", "select", choices=("save", "delete", "take_look", "take"), default="save"),
           pages(), P("changes", "Data store: changes", "select", False, stores, help="For take."),
           P("originals", "originals.json", "textarea", help="For take: the file of FortiWeb Maintenance."),
           P("mode", "Page", help="Its id, to change or delete one."),
           P("name", "Name"), P("note", "Note")]
          + [P(k, words[0].upper() + words[1:], "textarea", help="CLI text, or a template id.")
             for k, _c, words in PARTS]
          + [P("addresses", "Addresses that still see the website", "textarea",
               help="Added to an IP list written as CLI text: 10.0.0.0/8, 192.0.2.7 or "
                    "192.0.2.10-192.0.2.20."), F._save_as("maintenance")], writes=True),
        K("maintenance_set", "Maintenance page: turn on or off", GROUP,
          "Stores what each server policy has, creates the objects of the page the device lacks, "
          "copies its Web Protection Profile with the IP list and the X-Forwarded-For rule of the page, "
          "sets the replacement message and that copy, and reads them back. off "
          "gives back what was stored. Runs as a job; maintenance_look (wait) follows it. Needs "
          "config_write.",
          [pages(), log()] + what()
          + [P("seen", "Seen plan", help="The answer of plan, so that nothing else is written."),
             P("reason", "Reason"), F._save_as("maintenance")], writes=True),
    ]


# --------------------------------------------------------------------------- #
#  what a page is made of                                                      #
# --------------------------------------------------------------------------- #
def _collection(t) -> str:
    from . import templates as T
    return T.config_template_collection(t) or "" if t.kind.startswith(t.KIND_CONFIG_PREFIX) else ""


def choices() -> dict:
    """``{part: [{"value", "label"}]}``: the approved templates, the newest of each name."""
    from ..models import Template
    rows = (Template.query.filter_by(status=Template.STATUS_APPROVED, product="fortiweb")
            .order_by(Template.name, Template.version.desc()))
    out, seen = {k: [] for k, _c, _w in PARTS}, set()
    for t in rows:
        coll = _collection(t)
        key = next((k for k, c, _w in PARTS if c == coll), None)
        if key and (key, t.name) not in seen:
            seen.add((key, t.name))
            out[key].append({"value": str(t.id), "label": "%s v%s" % (t.name, t.version)})
    return out


def nodes_of(body, version: str = "") -> list[dict]:
    """The writes of a template in order: ``{"coll", "name" | "parent", "fields"}``. A row names its
    parent with ``?mkey=``."""
    from urllib.parse import unquote
    from .bulk import iter_push_items
    from .clone import _logical_to_urn
    from .fortiweb_ops import sanitize_payload
    from .objform import collection_of
    out = []
    for n in iter_push_items(body):
        path, _q, query = str(n["endpoint"]).partition("?mkey=")
        coll = collection_of(_logical_to_urn(path, version) or path)
        fields = n.get("data") or {}
        fields = sanitize_payload(fields["data"] if isinstance(fields.get("data"), dict) else fields)
        parent = unquote(query)
        out.append({"coll": coll, "parent": parent, "fields": fields} if parent else
                   {"coll": coll, "name": str(fields.get("name") or n.get("mkey") or ""),
                    "fields": fields})
    return out


def _main(nodes: list[dict], coll: str) -> dict | None:
    return next((n for n in reversed(nodes) if n["coll"] == coll and n.get("name")), None)


def addresses_of(text) -> list[str]:
    """``10.0.0.0/8``, ``192.0.2.7`` or ``192.0.2.1-192.0.2.9`` as a FortiWeb IP list takes them: one
    address or first-last."""
    out = []
    for word in re.split(r"[\s,;]+", re.sub(r"\s*-\s*", "-", str(text or "")).strip()):
        if not word:
            continue
        first, dash, last = word.partition("-")
        try:
            if dash:
                lo, hi = ipaddress.ip_address(first), ipaddress.ip_address(last)
            else:
                net = ipaddress.ip_network(word, strict=False)
                lo, hi = net[0], net[-1]
            if lo > hi:
                raise ValueError(word)
        except (ValueError, TypeError):
            raise F.FlowError("“%s” is not an address. Write 10.0.0.0/8, 192.0.2.7 or "
                              "192.0.2.1-192.0.2.9." % word[:60]) from None
        out.append(str(lo) if lo == hi else "%s-%s" % (lo, hi))
    return list(dict.fromkeys(out))


def typed_body(key: str, text: str, addresses: str = "") -> dict:
    """CLI text of one part as the body of a template, so that both go the same way from here on."""
    coll, words = next((c, w) for k, c, w in PARTS if k == key)
    table = coll.replace("/", " ")
    try:
        blocks = cli_blocks.parse(text)
    except ValueError as exc:
        raise F.FlowError("%s: %s." % (words[0].upper() + words[1:], str(exc).rstrip("."))) from None
    if [b["table"] for b in blocks] != [table] or any(r["rows"] for r in blocks[0]["rows"]):
        raise F.FlowError("The box of the %s takes one “config %s” with one “edit”." % (words, table))
    name, rows = blocks[0]["name"], [
        (r["table"], dict(r["fields"]) if r["name"].isdigit() else dict(r["fields"], name=r["name"]))
        for r in blocks[0]["rows"]]
    if not name.endswith(COPY) or len(name) > MAX_NAME:
        raise F.FlowError("The name “%s” of the %s must end with %s and have %d characters at most. SATOM "
                          "writes over objects with this ending, and over no others." % (name, words, COPY, MAX_NAME))
    if key == "ip_list":
        there = {f.get("ip") for _t, f in rows}
        rows += [("members", {"type": "allow-only-ip", "ip": ip}) for ip in addresses_of(addresses) if ip not in there]
        if not any(f.get("type") == "allow-only-ip" for _t, f in rows):
            raise F.FlowError("Write at least one address that still sees the website. Without one the IP "
                              "list stops nobody, and the website stays open.")
    path = "/api/v2.0/cmdb/" + coll
    return {"subobjects": [{"action": "create", "endpoint": path, "data": {"data": dict(blocks[0]["fields"], name=name)}}] + [
        {"action": "create", "endpoint": "%s/%s?mkey=%s" % (path, t, ob.quote(name, safe="")), "data": {"data": f}}
        for t, f in rows]}


def _template(key: str, part: dict, addresses: str):
    """The template of a part. Text of the page itself becomes one that is never stored."""
    from ..models import Template, db
    if part["template"]:
        return db.session.get(Template, int(part["template"]))
    return Template(kind=Template.KIND_CONFIG_PREFIX + "maintenance-page", name=WRITTEN, version=1, product="fortiweb",
                    status=Template.STATUS_APPROVED, body=json.dumps(typed_body(key, part["text"], addresses)))


def page_of(row: dict) -> dict:
    """A stored page with its parts looked up: ``ok`` / ``why`` say if it can be used now."""
    from ..models import Template
    out = {"id": row["_id"], "name": row.get("name") or "", "note": row.get("note") or "",
           "addresses": row.get("addresses") or "", "parts": {}, "why": ""}
    for key, coll, words in PARTS:
        raw = str(row.get(key) or "").strip()
        if not raw:
            out["why"] = out["why"] or "No %s is chosen." % words
            continue
        part = {"template": raw if raw.isdigit() else "", "text": "" if raw.isdigit() else raw}
        try:
            t = _template(key, part, out["addresses"])
        except F.FlowError as exc:
            out["why"] = out["why"] or str(exc)
            continue
        main = _main(nodes_of(t.body_dict), coll) if t is not None and _collection(t) == coll else None
        if main is None:
            out["why"] = out["why"] or "The template of the %s is not there any more." % words
            continue
        if t.status != Template.STATUS_APPROVED:
            out["why"] = out["why"] or "The template %s of the %s is not approved." % (t.name, words)
        out["parts"][key] = dict(part, object=main["name"], label="%s v%s" % (t.name, t.version)
                                 if part["template"] else WRITTEN)
    out["ok"] = not out["why"]
    return out


def pages(store) -> list[dict]:
    return [page_of(r) for r in SS.query(store, order_by="name")]


def _page(store, raw) -> dict:
    row = next((r for r in SS.query(store) if str(r["_id"]) == str(raw).strip()), None)
    if row is None:
        raise F.FlowError("This maintenance page is not registered any more. Reload the page.")
    return page_of(row)


def save_page(store, form: dict, by: str, raw_id: str = "") -> dict:
    name = " ".join(str(form.get("name") or "").split())[:80]
    if not name:
        raise F.FlowError("Give the maintenance page a name.")
    if any(r["name"].lower() == name.lower() and str(r["_id"]) != raw_id for r in SS.query(store)):
        raise F.FlowError("There is already a maintenance page called %s." % name)
    values = dict({k: str(form.get(k) or "").strip() for k in [p[0] for p in PARTS] + ["addresses"]}, name=name,
                  note=str(form.get("note") or "").strip()[:300])
    page = page_of(dict(values, _id=0))
    if not page["ok"]:
        raise F.FlowError(page["why"])
    for other in (p for p in pages(store) if str(p["id"]) != raw_id):
        for key, _coll, words in PARTS:
            a, b = page["parts"][key], other["parts"].get(key)
            if b and a["object"] == b["object"] and (a["text"] or b["text"]) and _template(
                    key, a, page["addresses"]).body_dict != _template(key, b, other["addresses"]).body_dict:
                raise F.FlowError("The page “%s” has another %s with the same name “%s”. Give this one another "
                                  "name." % (other["name"], words, a["object"]))
    try:
        row = (SS.update(store, int(raw_id), values, by) if raw_id.isdigit()
               else SS.insert(store, values, by))
    except SS.StoreError as exc:
        raise F.FlowError(str(exc)) from None
    return page_of(row)


# --------------------------------------------------------------------------- #
#  the devices                                                                 #
# --------------------------------------------------------------------------- #
def _values(obj: dict) -> dict:
    return {f: str((obj or {}).get(f) or "") for f in SWITCHED}


def _one(client, coll: str, name: str):
    """The object, ``None`` when the device has none; no answer is an error."""
    from .objform import rest_path
    got = ob._read(client, "%s?mkey=%s" % (rest_path(coll).lstrip("/"), ob.quote(name, safe="")))
    if got is ob._ABSENT:
        return None
    obj = ob.object_at(got, name)
    if not isinstance(obj, dict):
        raise F.FlowError("the device did not answer for %s" % name)
    return obj


def _all(client, coll: str) -> dict:
    """``{name: object}`` of a collection."""
    from .objform import rest_path
    got = ob._read(client, rest_path(coll).lstrip("/"))
    if not isinstance(got, list):
        raise F.FlowError("the device did not answer")
    return {str(o.get("name")): o for o in got if isinstance(o, dict)}


def _rows(client, coll: str, parent: str) -> list:
    from .objform import scoped_path
    got = ob._read(client, scoped_path(coll, parent).lstrip("/"))
    if got is ob._ABSENT:
        return []
    if not isinstance(got, list):
        raise F.FlowError("the device did not answer for the rows of %s" % parent)
    return got


def _belongs(row: dict, obj: dict) -> bool:
    return row.get("parent") == obj["name"] and row["coll"].rsplit("/", 1)[0] == obj["coll"]


def _different(client, main: dict, held: dict, rows: list[dict]) -> list[str]:
    """The fields of an object that is there and is not what the template says."""
    out = sorted(ob.compare(main["fields"], held)["mismatch"])
    for r in rows:
        if not ob.has_row(_rows(client, r["coll"], main["name"]), r["fields"]):
            out.append("%s %s" % (r["coll"].rsplit("/", 1)[1], r["fields"].get("name")
                                  or r["fields"].get("ip") or ""))
    return [x.strip() for x in out]


def renewal(client, main: dict, held: dict, rows: list[dict]) -> tuple[list[dict], list[str]]:
    """``(writes, words)`` that make an object of the page that is there equal to its text. What is
    removed goes last: an IP list must not stop working in between."""
    coll, name = main["coll"], main["name"]
    diff = sorted(ob.compare(main["fields"], held)["mismatch"])
    todo = [dict(main, fields={k: main["fields"][k] for k in diff}, there=True)] if diff else []
    said, gone = ["changes " + k for k in diff], []
    subs = {r["coll"] for r in rows} | {"%s/%s" % (coll, k[3:]) for k, n in held.items()
                                        if k.startswith("sz_") and str(n or "0") not in ("0", "-1")}
    for sub in sorted(subs):
        have, want = _rows(client, sub, name), [r["fields"] for r in rows if r["coll"] == sub]
        for f in want:
            if ob.has_row(have, f):
                continue
            # The device refuses a second row with the same name or address (8.0.8, errcode -6014).
            row = next((str(h["id"]) for h in have if any(f.get(k) and h.get(k) == f[k] for k in ("name", "ip"))), "")
            todo.append({"coll": sub, "parent": name, "fields": f, "row": row})
            said.append(("changes " if row else "adds ") + _row_name(f))
        kept = {t["row"] for t in todo if t.get("row") and t["coll"] == sub}
        for h in have:                  # a page-list row has a name: the device keeps its other pages
            if not h.get("name") and str(h["id"]) not in kept and not any(ob.has_row([h], f) for f in want):
                gone.append({"coll": sub, "parent": name, "fields": {}, "drop": str(h["id"])})
                said.append("removes " + _row_name(h))
    return todo + gone, said


def _row_name(row: dict) -> str:
    return str(row.get("name") or row.get("ip") or row.get("id") or "a row")


def missing_on(appliance, client, page: dict) -> tuple[list[dict], list[str], list[str], list[dict]]:
    """``(what to write, problems, notes, what is brought up to date)``: the objects of the page on
    one device."""
    from . import secret_mask
    from . import template_bindings as tb
    from . import template_compat as tc
    from .build_compat import strip_skipped
    from .firmware_versions import normalize
    todo, problems, notes, renewed, planned = [], [], [], [], set()
    for key, coll, words in PARTS:
        part = page["parts"][key]
        t = _template(key, part, page["addresses"])
        # Text of the page has no variables: “{{” there is part of somebody's HTML.
        bodies, lacks = tb.render_for_devices(t, [appliance.id]) if part["template"] else ({}, {})
        if lacks:
            problems.append("The template %s has no value for %s on this FortiWeb." % (
                t.name, ", ".join(lacks[appliance.id])))
            continue
        nodes = nodes_of(bodies.get(appliance.id, t.body_dict), normalize(appliance.firmware or ""))
        main = _main(nodes, coll)
        held = _one(client, coll, main["name"])
        if held is not None and part["text"]:
            more, said = renewal(client, main, held, [n for n in nodes if _belongs(n, main)])
            todo += more
            if more:
                renewed.append({"key": key, "words": words, "name": main["name"], "what": ", ".join(
                    said[:12]) + (" and %d more" % (len(said) - 12) if len(said) > 12 else "")})
            continue
        if held is not None:
            diff = _different(client, main, held, [n for n in nodes if _belongs(n, main)])
            if diff:
                problems.append("The %s “%s” on this FortiWeb is not the same as in the template "
                                "(%s). SATOM does not change it." % (words, main["name"], ", ".join(diff[:6])))
            continue
        compat = tc.for_appliances(t, [appliance])
        if compat["blocked"]:
            problems += ["The %s (%s) does not fit this FortiWeb: %s" % (words, part["label"], b)
                         for b in compat["blocks"][:3]]
            continue
        items = [{"endpoint": n["coll"], "node": n, "data": {
            k: v for k, v in n["fields"].items() if v != "" or not secret_mask.is_secret_key(k)}} for n in nodes]
        items, _gone = strip_skipped(items, (compat["skips"] or {}).get(appliance.id) or {})
        items, secrets = secret_mask.prepare(items)
        if secrets["kept"]:
            notes.append("Passwords are not kept in templates. Set these on the FortiWeb afterwards: %s." % (
                ", ".join(secrets["kept"][:4])))
        there = {(n["coll"], n["name"]) for n in nodes if n.get("name") and n is not main
                 and ((n["coll"], n["name"]) in planned or _one(client, n["coll"], n["name"]) is not None)}
        for n in (dict(i["node"], fields=i["data"]) for i in items):
            owner = (n["coll"], n["name"]) if n.get("name") else (n["coll"].rsplit("/", 1)[0], n["parent"])
            if owner not in there:
                todo.append(n)
        planned |= {(n["coll"], n["name"]) for n in todo if n.get("name")}
    return todo, problems, notes, renewed


def users_of(key: str, name: str, policies: dict, profiles: dict) -> list[str]:
    """Pure: the server policies that use the object *name* of a part now."""
    via = {p for p, o in profiles.items() if o.get(IN_COPY.get(key)) == name}
    return sorted(s for s, o in policies.items() if (o.get(WPP) in via if key in IN_COPY else o.get(MSG) == name))


def copy_of(profiles: dict, policies: dict, spo: str, source: str, page: dict) -> tuple[dict, bool]:
    """Pure: ``(fields to write, is the copy there)`` so that the copy of the profile *source* is equal
    to it, except for the IP list and the X-Forwarded-For rule of the page."""
    from .fortiweb_ops import sanitize_payload
    if source not in profiles:
        raise F.FlowError("The Web Protection Profile “%s” is not on this FortiWeb any more." % source)
    name = source + COPY
    if len(name) > MAX_NAME:
        raise F.FlowError("The name “%s” is too long for a FortiWeb (%d characters at most). Give the Web "
                          "Protection Profile a shorter name." % (name, MAX_NAME))
    want = {k: v for k, v in sanitize_payload(profiles[source]).items()
            if k not in ("name", "id") and not isinstance(v, (dict, list))}      # id: the place in the list
    want.update({field: page["parts"][key]["object"] for key, field in IN_COPY.items()})
    held = profiles.get(name)
    if held is None:
        return {k: v for k, v in want.items() if v != ""}, False
    todo = {k: v for k, v in want.items() if str(v) != str(held.get(k, "")) and (v != "" or k not in FILLED)}
    users = sorted(n for n, p in policies.items() if n != spo and p.get(WPP) == name)
    if users and set(todo) & set(IN_COPY.values()):
        raise F.FlowError("The copy “%s” has another IP list or X-Forwarded-For rule and is in use by %s. Turn "
                          "maintenance off there first." % (name, ", ".join(users[:4])))
    return todo, True


def write_copy(ops, client, source: str, todo: dict, there: bool) -> None:
    """Create the copy or bring it up to date, and read it back."""
    from .objform import rest_path
    if not todo:
        return
    path, name = rest_path(PROFILE), source + COPY
    res = (ops.update(path, name, {"data": todo}, dry_run=False) if there else
           ops.create(path, {"data": dict(todo, name=name)}, dry_run=False))
    held = _one(client, PROFILE, name) or {}
    wrong = sorted(k for k, v in todo.items() if v != "" and str(v) != str(held.get(k, "")))
    if res.ok and not wrong:
        return
    left = ""
    if held and not there and not ops.delete(path, name, dry_run=False).ok:
        left = " The unfinished copy is still there."
    raise F.FlowError("Nothing changed: the FortiWeb did not take the copy “%s” (%s).%s" % (
        name, res.get("error") or "different: " + ", ".join(wrong[:6]), left))


def decide(action: str, now: dict, message: str, rec: dict | None, fresh=False) -> tuple[dict, dict, str, list]:
    """Pure: ``(after, originals, why not, notes)`` for one server policy. On: its profile is replaced
    by the copy of it; ``originals`` names the profile to copy.

    *rec* is the stored change that is still on (``after_*`` = what SATOM set, ``original_*`` = what
    comes back). A field that is no longer what SATOM set was changed by hand: on keeps the hand-made
    value as the original, off leaves it alone. *fresh*: objects of the page change on this device, so
    a policy that uses the page already is done again."""
    mine = {f: bool(rec) and now[f] == _rec(rec, "after", f) for f in SWITCHED}
    if action == ON:
        orig = {f: _rec(rec, "original", f) if mine[f] else now[f] for f in SWITCHED}
        if not orig[WPP]:
            return now, {}, "It has no Web Protection Profile, so there is nothing to copy.", []
        if orig[WPP].endswith(COPY):
            return now, {}, ("It already uses the maintenance profile “%s”, but SATOM did not turn it on. SATOM "
                             "does not know what it had before. If the program FortiWeb Maintenance turned it on, an "
                             "administrator can take it over at the end of this page." % orig[WPP]), []
        target = {MSG: message, WPP: orig[WPP] + COPY}
        if now != target:
            return target, orig, "", []
        return (now, orig, "", ["It already uses this page and gets the new values."]) if fresh else (
            now, {}, "It already uses this page.", [])
    if rec is None:
        return now, {}, "SATOM did not turn a maintenance page on here, so there is nothing to give back.", []
    after = {f: _rec(rec, "original", f) if mine[f] else now[f] for f in SWITCHED}
    notes = ["Somebody changed the %s by hand meanwhile. SATOM leaves it as it is." % (
        "replacement message" if f == MSG else "Web Protection Profile")
        for f in SWITCHED if not mine[f] and now[f] != _rec(rec, "original", f)]
    return after, after, "", notes


_COLUMN = {MSG: "message", WPP: "profile"}


def _rec(rec: dict, when: str, field: str) -> str:
    return str(rec.get("%s_%s" % (when, _COLUMN[field])) or "")


def _columns(when: str, values: dict) -> dict:
    return {"%s_%s" % (when, _COLUMN[f]): values[f] for f in SWITCHED}


def open_changes(store) -> dict:
    """``{(appliance id, server policy): the change that is still on}``."""
    return {(str(r["appliance_id"]), r["spo"]): r for r in SS.query(store, {"open": "yes"}, limit=SS.MAX_ROWS)}


# --------------------------------------------------------------------------- #
#  what the standalone FortiWeb Maintenance turned on                          #
# --------------------------------------------------------------------------- #
def _originals(text) -> list[tuple]:
    """``[(host, ADOM, server policy, on, before, time)]`` of the program's ``originals.json``:
    ``{"host:port;adom;spo": {"on": {...}, "before": {...}, "time": "..."}}``."""
    try:
        data = json.loads(str(text or "").strip().lstrip("\ufeff"))
        out = []
        for key, rec in data.items():
            where, adom, spo = key.split(";", 2)
            on, before = ({f: rec[w][f] for f in SWITCHED} for w in ("on", "before"))
            if not all(v is None or isinstance(v, str) and len(v) <= 255 for v in [*on.values(), *before.values()]):
                raise ValueError
            out.append((where.rsplit(":", 1)[0].strip().lower(), adom.strip().lower(), spo, on, before,
                        str(rec.get("time") or "")[:40]))
    except (ValueError, KeyError, TypeError, AttributeError):
        raise F.FlowError("This is not the file originals.json of FortiWeb Maintenance. It is in its folder "
                          "“dependencies”. Paste all of it.") from None
    if not out:
        raise F.FlowError("The file is empty: FortiWeb Maintenance has nothing turned on.")
    if len(out) > MAX_TARGETS:
        raise F.FlowError("%d server policies: take over at most %d at a time." % (len(out), MAX_TARGETS))
    return out


def _addresses(host: str) -> set:
    try:
        return {i[4][0] for i in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return set()


def _device_of(here: list, host: str, adom: str):
    """SATOM's FortiWeb for a line of the program: by its name, its host, or the same address."""
    mine = [a for a in here if (a.vdom or "root").lower() == adom]
    found = ([a for a in mine if a.name.lower() == host] or [a for a in mine if a.host.lower() == host])
    if not found:
        ips = _addresses(host)
        found = [a for a in mine if ips & _addresses(a.host)] if ips else []
    if len(found) == 1:
        return found[0]
    raise F.FlowError(("SATOM has more than one FortiWeb “%s” with the ADOM “%s”." if found else
                       "SATOM has no FortiWeb “%s” with the ADOM “%s” that you may see.") % (host, adom)
                      + " In the text, write the name that it has in SATOM.")


def take_over(text, changes, by: str, write: bool, tell=lambda t: None, deadline=0) -> dict:
    """Stores what the program knows as if SATOM had turned it on, so that SATOM can give it back.
    Only what the device confirms now is taken. Nothing is written on a device."""
    from .audit import log_action
    from .fortiweb_ops import _path
    from .objform import rest_path
    from .service_owners import devices
    here = [a for a in devices() if (a.kind or "fortiweb") == "fortiweb"]
    still, rows, where, read = set(open_changes(changes)), [], {}, {}
    for host, adom, spo, on, before, when in _originals(text):
        row = {"device": host, "spo": spo, "before": {}, "after": {}, "problem": "", "notes": []}
        rows.append(row)
        try:
            if (host, adom) not in where:
                try:
                    where[host, adom] = _device_of(here, host, adom)
                except F.FlowError as exc:
                    where[host, adom] = exc
            a = where[host, adom]
            if isinstance(a, F.FlowError):
                raise a
            row["device"] = a.name
            if a.id not in read:
                tell("Asking %s" % a.name)
                try:
                    if deadline and time.time() > deadline:
                        raise F.FlowError("there was no time left")
                    client = a.build_client()
                    read[a.id] = client, _all(client, POLICY), _all(client, PROFILE)
                except Exception as exc:  # noqa: BLE001 -- one dead device is some lines of the answer
                    read[a.id] = F.FlowError("%s could not be read: %s" % (
                        a.name, str(exc)[:200] or type(exc).__name__))
            if isinstance(read[a.id], F.FlowError):
                raise read[a.id]
            client, policies, profiles = read[a.id]
            if (str(a.id), spo) in still:
                raise F.FlowError("SATOM knows this one already.")
            if spo not in policies:
                raise F.FlowError("This server policy is not on the FortiWeb any more.")
            row["before"] = now = _values(policies[spo])
            if not any(now[f] == on[f] for f in SWITCHED):
                raise F.FlowError("It is not in maintenance now, so there is nothing to take over.")
            if None in before.values():
                raise F.FlowError("The file does not say what it had before. Change it on the FortiWeb.")
            if before[WPP] and before[WPP] not in profiles:
                raise F.FlowError("The Web Protection Profile “%s” that it had before is not on this FortiWeb any "
                                  "more." % before[WPP])
            rec = dict(appliance_id=str(a.id), device=a.name, spo=spo, action=ON, who=by, mode="FortiWeb Maintenance",
                       mode_id=None, reason="Taken over. Turned on there: %s" % (when or "time not known"), job="",
                       state=DONE, note="", open="yes", **_columns("before", before), **_columns("after", on),
                       **_columns("original", before))
            row["after"], _orig, _no, row["notes"] = decide(OFF, now, "", rec)
        except F.FlowError as exc:
            row["problem"] = str(exc)
            continue
        still.add((str(a.id), spo))
        if write:
            SS.insert(changes, rec, by)
            # The program wrote behind SATOM's back. SATOM refuses a write when its copy is not what the device has.
            for coll, name in ((POLICY, spo), (PROFILE, now[WPP])):
                ob.after_write(a, client, "update", _path(rest_path(coll), name))
            log_action("maintenance_page.taken_over", target="%s: %s" % (a.name, spo), appliance_id=a.id,
                       extra={"now": now, "gives_back": before, "time": when})
    n = sum(not r["problem"] for r in rows)
    return {"ok": True, "rows": rows, "ready": n, "taken": write, "message": "%s: %d of %d server policies." % (
        "Taken over" if write else "Can be taken over", n, len(rows))}


def _notes_of(client, name: str, policy: dict) -> list[str]:
    """Why visitors may not see the page although everything is written."""
    out = []
    if policy.get("monitor-mode") == "enable":
        out.append("Monitor Mode is on: FortiWeb only logs, so visitors still see the website.")
    if policy.get("status") == "disable":
        out.append("This server policy is disabled.")
    if policy.get("deployment-mode") == "http-content-routing":
        own = [str(r.get("content-routing-policy-name") or r.get("name") or r.get("id"))
               for r in _rows(client, POLICY + "/http-content-routing-list", name)
               if isinstance(r, dict) and r.get(WPP) and r.get("profile-inherit") != "enable"]
        if own:
            out.append("These content routes have their own profile and are not switched: %s." % ", ".join(own))
    return out


def _targets(raw) -> dict:
    """``{appliance: [server policy, ...]}`` of the lines, only devices the person may use."""
    from .studio_dns import visible_appliance
    lines = list(dict.fromkeys(x.strip() for x in str(raw or "").splitlines() if x.strip()))
    if not lines:
        raise F.FlowError("Choose at least one server policy.")
    if len(lines) > MAX_TARGETS:
        raise F.FlowError("%d server policies: choose at most %d at a time." % (len(lines), MAX_TARGETS))
    out: dict = {}
    for line in lines:
        aid, sep, name = line.partition("|")
        if not sep or not name:
            raise F.FlowError("%r: <appliance id>|<server policy> is expected" % line)
        a = next((x for x in out if str(x.id) == aid), None) or visible_appliance(aid)
        if (a.kind or "fortiweb") != "fortiweb":
            raise F.FlowError("%s is not a FortiWeb" % a.name)
        out.setdefault(a, []).append(name)
    return out


def listing(modes, changes, admin: bool) -> dict:
    """What the page shows first. No device is asked."""
    from ..extensions import db
    from ..models_cache import DeviceObject
    from .service_owners import devices
    here = {a.id: a for a in devices() if (a.kind or "fortiweb") == "fortiweb"}
    regs = pages(modes)
    for p in regs if not admin else ():             # the text is for the people who may change it
        p.pop("addresses")
        for part in p["parts"].values():
            part.pop("text")
    names = {p["id"]: p["name"] for p in regs}
    still, found = open_changes(changes), {}
    rows = (db.session.query(DeviceObject.appliance_id, DeviceObject.mkey, DeviceObject.payload)
            .filter(DeviceObject.logical_name == "server_policy", DeviceObject.depth == 0,
                    DeviceObject.appliance_id.in_(list(here) or [-1])).order_by(DeviceObject.id))
    for aid, name, payload in rows:         # the copy may hold a policy in two layers
        if name:
            found.setdefault((aid, name), payload or {})
    spos = []
    for (aid, name), payload in found.items():
        rec, now = still.get((str(aid), name)), _values(payload)
        spos.append({"key": "%d|%s" % (aid, name), "device": here[aid].name, "spo": name,
                     "message": now[MSG], "profile": now[WPP], "on": bool(rec),
                     "page": (names.get(rec.get("mode_id")) or rec.get("mode") or "") if rec else "",
                     "since": rec["_created_at"] if rec else "", "by": rec["who"] if rec else ""})
    seen = {str(a) for a in here}
    past = [r for r in SS.query(changes, order_by="_id", desc=True, limit=SS.MAX_ROWS)
            if str(r["appliance_id"]) in seen]
    out = {"spos": sorted(spos, key=lambda s: (s["spo"].lower(), s["device"].lower())), "pages": regs,
           "devices": sorted(a.name for a in here.values()), "changes": past[:SHOWN],
           "changes_total": len(past), "admin": admin}
    return dict(out, choices=choices(), defaults=DEFAULTS) if admin else out


def plan(action: str, page: dict | None, targets: dict, changes, tell=lambda t: None, deadline=0) -> dict:
    """What would be written, from the devices as they are now."""
    still, rows, create, update = open_changes(changes), [], [], []
    for a, names in targets.items():
        tell("Asking %s" % a.name)
        why, have, profiles, todo, problems, notes, renewed = "", {}, {}, [], [], [], []
        if deadline and time.time() > deadline:
            why = "There was no time left to ask this FortiWeb. Choose fewer server policies."
        else:
            try:
                client = a.build_client()
                have = _all(client, POLICY)
                if action == ON:
                    profiles = _all(client, PROFILE)
                    todo, problems, notes, renewed = missing_on(a, client, page)
            except Exception as exc:  # noqa: BLE001 -- one dead device is one line of the plan
                why = "%s could not be read: %s" % (a.name, str(exc)[:200] or type(exc).__name__)
        objects = ["%s “%s”" % (_words(n["coll"]), n["name"]) for n in todo if n.get("name") and not n.get("there")]
        ready, copies = False, []
        for name in names:
            row = {"key": "%d|%s" % (a.id, name), "device": a.name, "spo": name, "before": {}, "after": {},
                   "problem": why, "notes": []}
            rows.append(row)
            if why:
                continue
            if name not in have:
                row["problem"] = "This server policy is not on the FortiWeb any more."
                continue
            now = _values(have[name])
            after, orig, no, said = decide(action, now, _message(page), still.get((str(a.id), name)), bool(renewed))
            row.update(before=now, after=after, problem=no or " ".join(problems), notes=said + notes)
            if action == ON and not row["problem"]:
                try:
                    fields, there = copy_of(profiles, have, name, orig[WPP], page)
                    row["notes"] += _notes_of(client, name, have[name])
                    if not there:
                        copies.append("Web Protection Profile “%s” (a copy of “%s”)" % (after[WPP], orig[WPP]))
                    elif fields:
                        row["notes"].append("The copy “%s” is already there. SATOM brings it up to date: %s." % (
                            after[WPP], ", ".join(sorted(fields))))
                except F.FlowError as exc:
                    row["problem"] = str(exc)
            ready = ready or not row["problem"]
        if ready and objects + copies:
            create.append({"device": a.name, "objects": objects + list(dict.fromkeys(copies))})
        for r in renewed if ready else ():
            used = users_of(r["key"], r["name"], have, profiles)
            update.append({"device": a.name, "object": "%s “%s”" % (r["words"], r["name"]), "what": r["what"],
                           "used": used})
    n = sum(not r["problem"] for r in rows)
    return {"ok": True, "action": action, "page": (page or {}).get("name") or "", "rows": rows,
            "create": create, "update": update, "ready": n, "seen": _seen(action, page),
            "message": "%d of %d server policies can be changed." % (n, len(rows))}


def _message(page: dict | None) -> str:
    return page["parts"]["message"]["object"] if page else ""


def _words(coll: str) -> str:
    return next((w for _k, c, w in PARTS if c == coll), coll.rsplit("/", 1)[-1].replace("-", " "))


def _seen(action: str, page: dict | None) -> str:
    parts = [p["template"] or p["text"] for p in ((page or {}).get("parts") or {}).values()]
    made_of = json.dumps(parts + [(page or {}).get("addresses")])
    return "%s:%s:%s" % (action, (page or {}).get("id", ""), hashlib.sha256(made_of.encode()).hexdigest()[:16])


# --------------------------------------------------------------------------- #
#  the change                                                                  #
# --------------------------------------------------------------------------- #
@contextlib.contextmanager
def _alone(appliance, user):
    """One maintenance change at a time per FortiWeb. Yields what keeps the claim."""
    from . import lock_service as L
    token = "maintenance-%d" % time.time_ns()

    def take():
        ok, info = L.acquire(appliance.id, LOCK, user_id=user.id, owner_label=user.username,
                             token=token, ttl=LOCK_S)
        if not ok:
            raise F.FlowError("%s changes maintenance pages on %s just now. Try again in a minute." % (
                (info or {}).get("owner_label") or "Somebody", appliance.name))
    take()
    try:
        yield take
    finally:
        L.release(appliance.id, LOCK, user_id=user.id, token=token)


def write_objects(ops, todo: list[dict]) -> None:
    """Create what the device lacks and bring up to date what the page holds itself. A refusal removes
    again what this call created; an object that was there keeps what it got so far."""
    from . import jobs
    from .objform import rest_path, scoped_path
    undo, touched = jobs.Rollback(), ""
    for n in todo:
        path, owner = rest_path(n["coll"]), n.get("name") or n["parent"]
        if n.get("drop"):
            res = ops.delete(path, owner, sub_mkey=n["drop"], dry_run=False)
        elif n.get("there") or n.get("row"):
            res = ops.update(path, owner, {"data": n["fields"]}, sub_mkey=n.get("row") or None, dry_run=False)
        elif n.get("name"):
            res = ops.create(path, {"data": dict(n["fields"], name=n["name"])}, dry_run=False)
            if res.ok:
                undo.add(lambda p=path, m=n["name"]: _gone(ops.delete(p, m, dry_run=False)),
                         label=n["name"])
        else:
            res = ops.create(scoped_path(n["coll"], n["parent"]), {"data": n["fields"]}, dry_run=False)
        if not res.ok or ob.verdict_of(res) == ob.MISMATCH:
            why = res.get("error") or ob.describe_mismatch(res.get("verify") or {}) or "refused"
            left = [r["label"] for r in undo.run() if not r["ok"]]
            raise F.FlowError("the FortiWeb did not take the %s “%s”: %s. %s%s" % (
                _words(n["coll"]), owner, why,
                "Still there: %s" % ", ".join(left) if left else "What had been created is removed again.",
                " “%s” may have only a part of the new values: turn the page on again." % touched if touched else ""))
        if "drop" in n or "there" in n or "row" in n:
            touched = owner


def _gone(res) -> None:
    if not res.ok:
        raise RuntimeError(res.get("error") or "refused")


def _write(ops, client, name: str, values: dict, before: dict) -> tuple[str, str]:
    """``(state, note)``: DONE, FAILED (the device has what it had) or NOT_SURE."""
    from .objform import rest_path
    changed = {f: v for f, v in values.items() if v != before[f]}

    def send(what):
        try:
            res = ops.update(rest_path(POLICY), name, {"data": what}, dry_run=False)
            return "" if res.ok else res.get("error") or "the FortiWeb refused the change"
        except Exception as exc:  # noqa: BLE001 -- the read below says what happened
            return "%s: %s" % (type(exc).__name__, exc)

    def held():
        try:
            return _values(_one(client, POLICY, name))
        except Exception:  # noqa: BLE001
            return None
    error, now = send(changed), held()
    if now == values:
        return DONE, ""
    error = error or "the FortiWeb accepted the change but holds something else"
    if now is not None and now != before:
        send({f: before[f] for f in changed if now[f] != before[f]})
        now = held()
    if now == before:
        return FAILED, "Nothing changed: %s." % error.rstrip(".")
    return NOT_SURE, "The FortiWeb did not confirm what it has now: %s." % error.rstrip(".")


def switch(ops, client, appliance, name: str, action: str, page: dict | None, changes, *, by: str,
           reason: str, job_id: str, fresh=False) -> dict:
    """One server policy: decide on what the device has NOW, store it, write, read back."""
    policies = _all(client, POLICY)
    if name not in policies:
        return {"state": FAILED, "note": "This server policy is not on the FortiWeb any more."}
    now, rec = _values(policies[name]), open_changes(changes).get((str(appliance.id), name))
    after, originals, no, notes = decide(action, now, _message(page), rec, fresh)
    if no:
        return {"state": FAILED, "note": no, "before": now, "after": now}
    if action == ON:
        write_copy(ops, client, originals[WPP], *copy_of(
            _all(client, PROFILE), policies, name, originals[WPP], page))
    row = SS.insert(changes, dict(
        appliance_id=str(appliance.id), device=appliance.name, spo=name, action=action, who=by,
        mode=(page or {}).get("name") or (rec or {}).get("mode") or "",
        mode_id=(page or {}).get("id") or (rec or {}).get("mode_id"), reason=reason, job=job_id,
        state=WRITING, note="", open="yes" if action == ON else "no",
        **_columns("before", now), **_columns("after", after), **_columns("original", originals)), by)
    state, note = (DONE, "") if after == now else _write(ops, client, name, after, now)
    note = " ".join(notes + ([note] if note else []))
    # Not sure while turning on: the way back stays stored, so that turning off can be tried.
    SS.update(changes, row["_id"], {"state": state, "note": note,
                                    "open": "yes" if action == ON and state != FAILED else "no"}, by)
    if rec and state == DONE:
        SS.update(changes, rec["_id"], {"open": "no"}, by)
    return {"state": state, "note": note, "before": now, "after": after if state == DONE else now}


def _work(app, job_id: str, action: str, page_id, stores: tuple, wanted: list, by: str, user_id,
          product: str, reason: str) -> None:
    from ..extensions import db
    from ..models import Appliance, User
    from . import jobs
    from .audit import log_action
    from .audit_state import store as open_store
    from .fortiweb_ops import FortiWebOps
    from .studio_dns import as_user
    rows = [{"key": "%d|%s" % (aid, n), "device": dev, "spo": n, "state": "waiting", "note": ""}
            for aid, dev, names in wanted for n in names]
    at = {r["key"]: r for r in rows}

    def save(text):
        done = sum(r["state"] not in ("waiting", WRITING) for r in rows)
        jobs.update_job(job_id, result={"rows": rows})
        jobs.set_progress(job_id, int(100 * done / len(rows)), text)
    with app.app_context(), as_user(db.session.get(User, user_id), product):
        user = db.session.get(User, user_id)
        modes, changes = (open_store(s) for s in stores)
        page = _page(modes, page_id) if action == ON else None
        for aid, dev, names in wanted:
            mine = [at["%d|%s" % (aid, n)] for n in names]
            try:
                jobs.checkpoint(job_id)
                a = db.session.get(Appliance, aid)
                with _alone(a, user) as keep:
                    ops, client = FortiWebOps(a), a.build_client()
                    ops._client = client
                    renewed = []
                    if action == ON:
                        save("Preparing %s" % dev)
                        todo, problems, _notes, renewed = missing_on(a, client, page)
                        if problems:
                            raise F.FlowError(" ".join(problems))
                        write_objects(ops, todo)
                    for r in mine:
                        jobs.checkpoint(job_id)
                        keep()
                        r["state"] = WRITING
                        save("%s on %s" % (r["spo"], dev))
                        try:
                            r.update(switch(ops, client, a, r["spo"], action, page, changes, by=by,
                                            reason=reason, job_id=job_id, fresh=bool(renewed)))
                        except Exception as exc:  # noqa: BLE001 -- one policy never stops the others
                            db.session.rollback()
                            r.update(state=FAILED, note=str(exc) or type(exc).__name__)
                        log_action("maintenance_page.%s" % action, target="%s: %s" % (dev, r["spo"]),
                                   appliance_id=aid, extra={
                                       "page": (page or {}).get("name") or "", "reason": reason, "job": job_id,
                                       "result": r["state"], "note": r["note"], "before": r.get("before"),
                                       "after": r.get("after")})
            except jobs.JobCancelled:
                break
            except Exception as exc:  # noqa: BLE001 -- one FortiWeb never stops the others
                db.session.rollback()
                for r in mine:
                    if r["state"] in ("waiting", WRITING):
                        r.update(state=FAILED, note="Nothing changed: %s" % (str(exc) or type(exc).__name__))
            save("Finished %s" % dev)
        for r in rows:
            if r["state"] == "waiting":
                r.update(state=FAILED, note="Stopped before its turn. Nothing changed.")
        text = tally(rows)
        jobs.update_job(job_id, result={"rows": rows})
        if any(r["state"] != DONE for r in rows):
            jobs.finish_error(job_id, text)
        else:
            jobs.finish_success(job_id, message=text, result={"rows": rows})


def tally(rows: list[dict]) -> str:
    n = {s: sum(r["state"] == s for r in rows) for s in (DONE, FAILED, NOT_SURE)}
    return ", ".join("%d %s" % (n[s], s) for s in n if n[s]) or "nothing done"


def wait(job_id: str, by: str, until: float, tell=lambda t: None) -> dict:
    """How far the job is; answers at the end, or when *until* is reached."""
    from . import jobs
    st = jobs.get_job(job_id) if re.fullmatch(r"[\w-]{1,64}", job_id) else None
    if not st or st.get("type") != JOB_TYPE or st.get("by") != by:
        raise F.FlowError("there is no change %s of yours" % job_id)
    while st.get("status") not in ("success", "error", "cancelled") and time.time() < until \
            and jobs.is_alive(job_id):
        tell("%d%% %s" % (st.get("percent") or 0, st.get("message") or ""))
        time.sleep(1)
        st = jobs.get_job(job_id) or st
    rows = [dict(r) for r in (st.get("result") or {}).get("rows") or []]
    over = st.get("status") in ("success", "error", "cancelled") or not jobs.is_alive(job_id)
    if over:
        for r in rows:
            if r["state"] == WRITING:           # SATOM died in the middle: the way back is stored
                r.update(state=NOT_SURE, note="SATOM stopped during this change. Look at the plan again.")
            elif r["state"] == "waiting":
                r.update(state=FAILED, note="SATOM stopped before its turn. Nothing changed.")
    return {"ok": True, "job": job_id, "finished": over, "percent": st.get("percent") or 0, "rows": rows,
            "message": tally(rows) if over and rows else st.get("error") or st.get("message") or ""}


# --------------------------------------------------------------------------- #
#  the steps                                                                   #
# --------------------------------------------------------------------------- #
def _s(node, ctx, name, default="") -> str:
    v = F.render(F._p(node, name, default), ctx.scope())
    return "" if v is None else str(v).strip()


def _need(ctx, permission: str) -> None:
    u = ctx.user_obj
    if u is None or not u.can(permission):
        raise F.FlowError("Only an administrator registers maintenance pages." if permission == ADMIN else
                          "The maintenance page needs the permission to change configurations (config_write).")


def _action(node, ctx) -> str:
    v = _s(node, ctx, "action", ON) or ON
    if v not in (ON, OFF):
        raise F.FlowError("action: on or off is expected, not %r" % v)
    return v


def _asked(node, ctx, modes) -> tuple:
    action = _action(node, ctx)
    page = _page(modes, _s(node, ctx, "mode")) if action == ON else None
    if page and not page["ok"]:
        raise F.FlowError(page["why"])
    return action, page, _targets(_s(node, ctx, "targets"))


def rehearse(node: dict, ctx) -> tuple:
    text = ("would save or delete a maintenance page, or take over server policies" if node.get("kind") == "maintenance_modes" else
            "would turn the maintenance page %s on %d server policies" % (
                _action(node, ctx), len(_s(node, ctx, "targets").split("\n"))))
    return "ok", {"ok": True, "rehearsal": True, "job": "", "message": text}, "rehearsal: " + text


def run(node: dict, ctx) -> tuple:
    from .studio_dns import as_operator
    with as_operator(ctx):
        value = _run(node, ctx, node.get("kind"))
    return "ok", value, str(value.get("message") or "")


def _run(node, ctx, kind) -> dict:
    from .audit import log_action
    from .audit_state import store as open_store
    user, by = ctx.user_obj, ctx.user or ""
    _need(ctx, ADMIN if kind == "maintenance_modes" else PERMISSION)
    modes, what = open_store(F._p(node, "modes")), _s(node, ctx, "operation")
    if kind == "maintenance_modes" and what in ("take_look", "take"):
        return take_over(_s(node, ctx, "originals"), open_store(F._p(node, "changes")), by, what == "take",
                         tell=lambda t: F.report(ctx, t), deadline=ctx.deadline - 30 if ctx.deadline else 0)
    if kind == "maintenance_modes":
        raw = _s(node, ctx, "mode")
        if what == "delete":
            page = _page(modes, raw)
            SS.delete_row(modes, page["id"])
        else:
            page = save_page(modes, {k: _s(node, ctx, k) for k in ("name", "note", "addresses") + tuple(
                p[0] for p in PARTS)}, by, raw)
        log_action("maintenance_page.page_%s" % ("deleted" if what == "delete" else "saved"),
                   target=page["name"], extra={"parts": page["parts"]})
        return {"ok": True, "message": "%s: %s." % ("Deleted" if what == "delete" else "Saved", page["name"]),
                "pages": pages(modes)}
    changes = open_store(F._p(node, "changes"))
    if kind == "maintenance_set":
        return _start(node, ctx, modes, changes, user, by)
    if what == "wait":
        return wait(_s(node, ctx, "job"), by, time.time() + WAIT_S, tell=lambda t: F.report(ctx, t))
    if what == "plan":
        action, page, targets = _asked(node, ctx, modes)
        return plan(action, page, targets, changes, tell=lambda t: F.report(ctx, t),
                    deadline=ctx.deadline - 30 if ctx.deadline else 0)
    got = listing(modes, changes, user.can(ADMIN))
    return dict(got, message="%d server policies" % len(got["spos"]))


def _start(node, ctx, modes, changes, user, by) -> dict:
    from flask import current_app
    from . import jobs
    from .studio_dns import run_product
    action, page, targets = _asked(node, ctx, modes)
    reason = " ".join(_s(node, ctx, "reason").split())[:300]
    if action == ON and not reason:
        raise F.FlowError("Write why: it is kept with the change.")
    if _s(node, ctx, "seen") != _seen(action, page):
        raise F.FlowError("The maintenance page was changed meanwhile. Look at the plan again.")
    wanted = [(a.id, a.name, names) for a, names in targets.items()]
    n = sum(len(names) for _i, _d, names in wanted)
    job = jobs.create_job(JOB_TYPE, "Maintenance page %s: %d server policies%s" % (
        action, n, " (%s)" % page["name"] if page else ""), by=by, cancelable=True,
        meta={"action": action, "page": (page or {}).get("name") or "", "reason": reason})
    args = (action, (page or {}).get("id"), (modes.slug, changes.slug), wanted, by, user.id,
            run_product(ctx), reason)
    # No look at the services before and after: closing them is the purpose.
    jobs.run_async(current_app._get_current_object(), job["id"],
                   lambda app, job_id: _work(app, job_id, *args))
    return {"ok": True, "job": job["id"], "message": "Started for %d server policies." % n}
