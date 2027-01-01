"""Plugin Studio > Apps -- clone published services to other devices.

A FortiWeb server policy or a FortiADC virtual server, with everything under
it, copied from one or more devices to one or more others. Three steps:

* ``spo_clone_plan``  -- reads both sides of every service x destination and
  says what will be created, what is already there and equal, what is there
  with other values (field, old, new) and what makes a copy impossible;
* ``spo_clone_apply`` -- makes those copies in ONE background job, one after
  the other, and waits for it;
* ``spo_clone_wait``  -- waits again for a job that outlived the run's time.

Nothing about cloning is decided here. FortiWeb is the "Clone to" action of
the policy page (``policy_ops.preflight`` / ``perform_one`` with the answers
of ``clone_deps``), FortiADC is ``adc_clone`` (``plan`` / ``resolve`` /
``copy_now``). This module turns a form into the answers those engines ask
for, and their reports into tables.

The engines plan again before they write and refuse an object that needs an
answer nobody gave, so a device that changed after the plan was shown stops
the copy instead of surprising it.

A COPY ARRIVES DISABLED. A FortiWeb owns the address of a VIP as soon as the
object exists, whatever the policy's status, so a FortiWeb copy also gets a
safe address (Settings > Clone / Migrate) unless the person chose another.

A RUN THAT IS CUT leaves a job whose result says, copy by copy, what was done:
every state is saved before and after its writes.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time

from . import studio_flow as F

GROUP = "satom"
KIND_KEYS = ("spo_clone_plan", "spo_clone_apply", "spo_clone_wait")
WRITE_KINDS = ("spo_clone_apply",)
DEVICE_KINDS = ("spo_clone_apply",)
DEFAULT_SAVE_AS = {"spo_clone_plan": "plan", "spo_clone_apply": "copy", "spo_clone_wait": "copy"}
#: What the clone pages ask, preview included.
PERMISSION = "config_write"
JOB_TYPE = "spo_clone"
POLL_S = 2.0
#: Time left to the walk after the wait, to save and draw the result.
SPARE_S = 15
MAX_PAIRS = 60
#: Rows of one copy the page lists; the counts are always complete.
MAX_ROWS = 120
#: A run that waits for an answer keeps at most 256 KB (studio_apps.RUN_VARS_CAP).
MAX_PLAN = 150 * 1024
MAX_FIELDS = 20
MAX_CELL = 160
POLICY_EP = "/api/v2.0/cmdb/server-policy/policy"
VIP_EP = "/api/v2.0/cmdb/system/vip"
POLICY_URN = "cmdb/server-policy/policy"
VIP_URN = "cmdb/system/vip"

#: States of a copy. READY is the only one the apply step acts on.
READY, SAME, DIFFERS, BLOCKED = "ready", "already there", "there, with other values", "not possible"
WAITING, COPYING, COPIED, PARTIAL = "waiting", "copying", "copied", "copied, not complete"
FAILED, NOT_STARTED, STOPPED = "failed", "not started", "interrupted"

#: The words of the exceptions field -> the engines' answers.
WORDS = {"copy": "copy", "leave out": "skip", "skip": "skip", "keep": "keep",
         "new name": "rename"}


# --------------------------------------------------------------------------- #
#  the step kinds                                                              #
# --------------------------------------------------------------------------- #
def kinds() -> list:
    P, K = F.Param, F.Kind
    return [
        K("spo_clone_plan", "Clone services: plan", GROUP,
          "Compare FortiWeb server policies or FortiADC virtual servers with one or more "
          "destination devices: what a copy would create, what is already there and equal, "
          "what is there with other values, and what makes it impossible. Reads only. Saves "
          "{product, pairs, summary, objects, warnings, to_copy, blocked}. Needs config_write.",
          [P("services", "Services", "textarea", True,
             help="One per line, <appliance id>|<name>, e.g. {{ form.services }} (a list field "
                  "of 'Published services')."),
           P("destinations", "Destination appliances", "textarea", True,
             help="One appliance id per line, e.g. {{ form.destinations }}."),
           P("different", "An object is there with other values", "text", default="keep",
             help="keep: use the destination's own. new name: copy the source's beside it."),
           P("certificates", "Missing certificates", "text", default="copy",
             help="copy: with their private key. leave out: the copy has no certificate."),
           P("addresses", "Address of the copies", "text", default="safe",
             help="safe: FortiWeb copies take the address of Settings > Clone / Migrate. "
                  "same: the source's address."),
           P("changes", "Address, interface or name of a copy", "textarea",
             help="One per line: service ; destination ; address ; interface ; new name. "
                  "Empty = as planned, * = every one."),
           P("exceptions", "Another answer for an object", "textarea",
             help="One per line: name = copy | leave out | keep | new name | use <other name>. "
                  "'Kind | name = ...' when two objects share the name."),
           P("enable", "Enable the copies", default="no", help="yes / no. Only for its warning."),
           F._save_as("plan")]),
        K("spo_clone_apply", "Clone services: copy", GROUP,
          "Make the copies of a plan in one background job, one after the other, each read "
          "back, and wait for it. A copy that fails is undone. Copies stay disabled unless "
          "Enable is yes, and then only complete ones are enabled. Saves {job_id, finished, "
          "rows, copied, failed, message}. Writes to the destinations. Needs config_write.",
          [P("plan", "Plan", required=True, help="{{ plan }} -- of the plan step."),
           P("enable", "Enable the copies", default="no", help="yes / no"),
           F._save_as("copy")], writes=True),
        K("spo_clone_wait", "Clone services: wait", GROUP,
          "Wait for a copy job that was still working when its run stopped waiting. Reads "
          "only; the same result as the copy step.",
          [P("job", "Job", required=True, help="{{ copy.job_id }}"), F._save_as("copy")]),
    ]


# --------------------------------------------------------------------------- #
#  what the form says                                                          #
# --------------------------------------------------------------------------- #
def _lines(raw) -> list[str]:
    return [x.strip() for x in str(raw or "").splitlines() if x.strip()]


def parse_changes(raw) -> list[dict]:
    """``service ; destination ; address ; interface ; new name`` per line."""
    out = []
    for line in _lines(raw):
        cells = [c.strip() for c in line.split(";")]
        if len(cells) < 3 or len(cells) > 5:
            raise F.FlowError("%r: write service ; destination ; address ; interface ; new name"
                              % line)
        service, dest, address, iface, name = cells + [""] * (5 - len(cells))
        if address:
            try:
                ipaddress.ip_address(address)
            except ValueError:
                raise F.FlowError("%r: %s is not an IP address" % (line, address)) from None
        if iface and not re.fullmatch(r"[\w.:/-]{1,35}", iface):
            raise F.FlowError("%r: %s is not an interface name" % (line, iface))
        if name and not re.fullmatch(r"[^\s\"'\\<>?#&;|][^\"'\\<>?#&;|]{0,62}", name):
            raise F.FlowError("%r: %s cannot be the name of an object" % (line, name))
        out.append({"service": service or "*", "dest": dest or "*", "address": address,
                    "interface": iface, "name": name, "line": line, "used": False})
    return out


def parse_exceptions(raw) -> list[dict]:
    """``[kind |] name = answer`` per line."""
    out = []
    for line in _lines(raw):
        left, sep, word = line.rpartition("=")
        kind, _, name = left.rpartition("|")
        word = " ".join(word.split())
        answer = WORDS.get(word.lower())
        if word.lower().startswith("use "):
            answer = "use:" + word[4:].strip()
        if not sep or not name.strip() or not answer:
            raise F.FlowError("%r: write name = copy, leave out, keep, new name or use "
                              "<other name>" % line)
        out.append({"kind": kind.strip().lower(), "name": name.strip(), "answer": answer,
                    "line": line, "used": False})
    return out


def _change_for(changes: list[dict], service: str, dest: str) -> dict:
    """What was typed for one copy; a later line wins, field by field."""
    out = {"address": "", "interface": "", "name": ""}
    for c in changes:
        if c["service"] in ("*", service) and c["dest"] in ("*", dest):
            c["used"] = True
            out.update({k: c[k] for k in out if c[k]})
    return out


def _answer(rules: dict, kind: str, name: str, state: str, choices: list) -> str:
    """The person's answer for one object, "" when there is none to give."""
    for e in reversed(rules["exceptions"]):
        if e["name"] == name and e["kind"] in ("", kind.lower()):
            e["used"] = True
            return e["answer"]
    if state == "material":
        want = "copy" if rules["certificates"] == "copy" else "skip"
    elif state == "different":
        want = rules["different"]
    else:
        want = {"missing": "copy", "unsure": "keep"}.get(state, "skip")
    return want if want in choices else ""


# --------------------------------------------------------------------------- #
#  tables                                                                      #
# --------------------------------------------------------------------------- #
def _cell(field: str, value) -> str:
    from .adc_clone import _is_secret
    s = "" if value is None else str(value)
    if s and _is_secret(field):
        return "(hidden)"
    return s if len(s) <= MAX_CELL else s[:MAX_CELL - 1] + "…"


def _object_rows(p: dict, kind: str, name: str, have: str, action: str, diffs=(),
                 note: str = "") -> list[dict]:
    """The lines of the objects table for one object: one per field that
    differs (``diffs``: ``[{where, field, src, dst}]``), else a single one."""
    base = {"Service": p["service"], "To": p["dest"], "Kind": kind, "Object": name,
            "On the destination": have, "What happens": action}
    if not diffs:
        return [dict(base, Field=note, Source="", Destination="")]
    out = [dict(base, Field=" ".join(x for x in (d.get("where") or "", d["field"]) if x),
                Source=_cell(d["field"], d.get("src")),
                Destination=_cell(d["field"], d.get("dst"))) for d in diffs[:MAX_FIELDS]]
    if len(diffs) > MAX_FIELDS:
        out.append(dict(base, Field="%d more" % (len(diffs) - MAX_FIELDS), Source="",
                        Destination=""))
    return out


def _leaf(d: dict) -> dict:
    return {"where": " ".join(x for x in (d.get("object") or "", d.get("table") or "",
                                          d.get("row") or "") if x),
            "field": d.get("field") or "", "src": d.get("src"), "dst": d.get("dst")}


def _block(p: dict, text: str) -> None:
    p["state"] = BLOCKED
    if text not in p["why"]:
        p["why"].append(text)


ACTION = {"copy": "created", "rename": "the source's is created under a new name",
          "keep": "the destination's own is used", "skip": "left out"}


# --------------------------------------------------------------------------- #
#  FortiWeb                                                                    #
# --------------------------------------------------------------------------- #
class _Readers:
    """One memoised reader per FortiWeb and one snapshot per FortiADC for the
    length of a plan: nothing is written while it lives."""

    def __init__(self):
        self._fwb: dict = {}
        self._adc: dict = {}

    def fwb(self, a):
        if a.id not in self._fwb:
            from ..clients.fortiweb import FortiWebClient
            from .clone import ClientReader
            self._fwb[a.id] = ClientReader(FortiWebClient(a), memo=True)
        return self._fwb[a.id]

    def adc(self, a):
        if a.id not in self._adc:
            from ..clients.fortiadc import FortiADCClient
            from . import adc_config
            self._adc[a.id] = adc_config.fetch(FortiADCClient(a))
        return self._adc[a.id]


def _fwb_rows(reader, ep: str) -> dict:
    """``{name: row}`` of one FortiWeb table; a table that was not read raises."""
    try:
        rows, err = reader.client.list_with_error(ep)
    except Exception as exc:  # noqa: BLE001 -- an unreadable box is an answer
        rows, err = None, str(exc)
    if err:
        raise F.FlowError(str(err))
    return {str(r.get("name")): r for r in rows or [] if isinstance(r, dict)}


#: What a copy is meant to have otherwise: it arrives disabled, on its own
#: address and interface.
_EXPECTED = {POLICY_URN: {"status"}, VIP_URN: {"vip", "vip6", "interface"}}


def compare_fortiweb(src_reader, dst_reader, service: str, name: str) -> tuple[list, str]:
    """``(differences, why it could not be read)`` between a policy and the one
    the destination has: Config Compare, minus what a copy has on purpose."""
    from . import config_compare as CC
    known = len(src_reader.failures), len(dst_reader.failures)
    a, err_a = CC.collect_tree(src_reader, service)
    b, err_b = CC.collect_tree(dst_reader, name)
    failed = err_a or err_b or "; ".join((src_reader.failures[known[0]:]
                                          + dst_reader.failures[known[1]:])[:2])
    if failed or not a or not b:
        return [], failed or "one of the two policies was not found"
    out = []
    for r in CC.compare_trees(a, b):
        if r["state"] in ("same", "renamed"):
            continue
        obj = "%s %s" % (r["label"], r["src_name"] or r["dst_name"])
        fields = [d for d in r.get("fields_all") or []
                  if d["field"] not in _EXPECTED.get(r["urn"], ())]
        leaves = (r.get("package") or {}).get("leaves") or []
        out += [dict(d, where=obj) for d in fields]
        out += [_leaf(d) for d in leaves]
        if r["state"] in ("only_source", "only_destination") and not fields:
            out.append({"where": obj, "field": "",
                        "src": "there" if r["state"] == "only_source" else "-",
                        "dst": "there" if r["state"] != "only_source" else "-"})
    return out, ""


def _plan_fortiweb(p: dict, src, dst, rules: dict, seen: dict, readers: _Readers) -> None:
    from . import capacity, clone_rules, policy_ops
    rs, rd = readers.fwb(src), readers.fwb(dst)
    try:
        policies, vips = _fwb_rows(rd, POLICY_EP), _fwb_rows(rd, VIP_EP)
    except F.FlowError as exc:
        return _block(p, "%s does not answer: %s" % (dst.name, exc))
    try:
        mine, my_vips = _fwb_rows(rs, POLICY_EP), _fwb_rows(rs, VIP_EP)
    except F.FlowError as exc:
        return _block(p, "%s does not answer: %s" % (src.name, exc))
    if p["service"] not in mine:
        return _block(p, "%s has no server policy %s" % (src.name, p["service"]))
    p["source_on"] = mine[p["service"]].get("status") != "disable"
    if p["name"] in policies:
        diffs, unread = compare_fortiweb(rs, rd, p["service"], p["name"])
        return _there(p, diffs, unread, policies[p["name"]].get("status") == "disable")

    opts = {"vip_ip": "auto"}
    rep = policy_ops.preflight("clone_to", source_appl=src, dest_appl=dst,
                               policies=[p["service"]], new_name=p["name"],
                               opts=opts)["policies"][0]
    sug = rep["suggest"]
    if sug.get("wpp_status") == "different":
        kind, wpp = "Web Protection Profile", sug["wpp_name"]
        pick = _answer(rules, kind, wpp, "different", ["keep", "rename"])
        diffs = [_leaf(d) for d in sug.get("wpp_diff") or []]
        p["rows"] += _object_rows(p, kind, wpp, "other values", ACTION.get(pick, "?"), diffs)
        p["different"] += 1
        if pick == "keep":
            # The profile stays the destination's own, and so does what is under it.
            p["copy_wpp"] = False
            rep = policy_ops.preflight("clone_to", source_appl=src, dest_appl=dst,
                                       policies=[p["service"]], new_name=p["name"],
                                       opts=dict(opts, copy_wpp=False))["policies"][0]
            sug = rep["suggest"]
        elif pick == "rename":
            p["wpp_new_name"] = sug["wpp_new_name"]
        else:
            _block(p, "%s %s: keep or new name" % (kind, wpp))

    checks = {c["key"]: c for c in rep["checks"]}
    for key, c in checks.items():
        text = c["label"] + (": " + c["detail"] if c["detail"] else "")
        if key in ("name", "iface", "vip", "wpp", "deps", "artifacts"):
            if c["level"] == "block" and key in ("wpp", "deps", "artifacts"):
                _block(p, text)
        elif c["level"] == "block" or (key == "dest" and c["level"] != "ok"):
            _block(p, text)
        elif c["level"] == "warn" and (key != "apiver" or "would lose" in text
                                       or "Renamed" in text):
            p["warnings"].append("%s to %s: %s" % (p["service"], dst.name, text[:600]))

    # Files the source does not hand out: the object cannot be created with its
    # content, so it is left out (or the destination's own is used).
    empty = {"%s|%s" % (r["urn"], r["name"]) for r in sug.get("artifacts_missing") or []}
    for r in sug.get("deps") or []:
        state, choices = r["state"], r["choices"]
        pick = _answer(rules, r["label"], r["name"], state, choices)
        if r["key"] in empty:
            pick = next((c for c in ("keep", "skip") if c in choices), "")
        if pick not in choices:
            _block(p, "%s %s (%s): %s" % (r["label"], r["name"], state,
                                         " or ".join(ANSWER_WORD[c] for c in choices)
                                         or "it cannot be copied"))
            continue
        p["choices"][r["key"]] = pick
        diffs = [_leaf(d) for d in r["diff"]]
        note = "; ".join([str(x) for x in r["detail"]] + ([r["unverified"]] if r["unverified"]
                                                          else []))
        p["rows"] += _object_rows(p, r["label"], r["name"],
                                  "other values" if state == "different" else "missing",
                                  ACTION[pick], diffs, note[:MAX_CELL])
        p["different"] += state == "different"
        p["create"] += pick in ("copy", "rename")
        if pick == "skip":
            p["warnings"].append("%s to %s: %s %s is left out%s" % (
                p["service"], dst.name, r["label"], r["name"],
                ", its file cannot be read from the source" if r["key"] in empty else ""))
        if r["collection"] == "system/vip" and pick in ("copy", "rename"):
            p["vips"].append(r["name"])
    p["create"] += 1            # the policy itself
    p["equal"] = int(sug.get("deps_same") or 0)
    p["accept_missing"] = bool(empty)

    if len(p["vips"]) > 1 and p["typed"]["address"]:
        _block(p, "it has %d addresses; one typed address cannot serve them all"
               % len(p["vips"]))
    taken = seen["addresses"].setdefault(dst.id, {str(v.get("vip") or "").split("/")[0]: n
                                                  for n, v in vips.items()})
    shown = []
    for v in p["vips"]:
        old = str((my_vips.get(v) or {}).get("vip") or "").split("/")[0]
        new = p["typed"]["address"] or (old if rules["addresses"] == "same"
                                        else clone_rules.dummy_ip(old))
        shown.append(new)
        if new in taken:
            _block(p, "address %s is already used on %s by %s: type another one for this copy"
                   % (new, dst.name, taken[new]))
        else:
            taken[new] = "the copy of %s" % p["service"]
        if new == old:
            p["same_address"] = True
        if (my_vips.get(v) or {}).get("vip6") not in (None, "", "::/0"):
            p["warnings"].append("%s to %s: its IPv6 address is copied as it is"
                                 % (p["service"], dst.name))
    p["address"] = ", ".join(shown) or "no address of its own"
    p["vip_ip"] = p["typed"]["address"] or ("" if rules["addresses"] == "same" else "auto")

    ports = {i["name"] for i in sug.get("dest_interfaces") or []}
    want = p["typed"]["interface"]
    for i in sug.get("interfaces") or []:
        port = want or i["source"]
        if port not in ports:
            _block(p, "%s has no interface %s: type one for this copy" % (dst.name, port))
        elif port != i["source"]:
            p["iface_map"][i["source"]] = port
    p["interface"] = want or ", ".join(sorted({i["source"] for i in sug.get("interfaces") or []}))

    seen["new"][dst.id] = seen["new"].get(dst.id, 0) + (p["state"] == READY)
    ok, msg = capacity.check_headroom(dst, "server_policy", want=max(1, seen["new"][dst.id]))
    if not ok:
        _block(p, msg)


ANSWER_WORD = {"copy": "copy", "skip": "leave out", "keep": "keep", "rename": "new name",
               "use": "use <other name>"}


def _there(p: dict, diffs: list, unread: str, disabled: bool) -> None:
    """The destination has a service with this name: nothing is written."""
    if unread:
        return _block(p, "%s is already on %s and could not be compared: %s"
                      % (p["name"], p["dest"], unread))
    p["state"] = DIFFERS if diffs else SAME
    p["different"] = len({d.get("where") for d in diffs})
    p["on_device"] = "disabled" if disabled else "enabled"
    p["why"].append("the same as the source" if not diffs else
                    "nothing is changed; type a new name to copy it beside the one that is there")
    if diffs:
        p["rows"] += _object_rows(p, "Service", p["name"], "other values", "nothing", diffs)


def _copy_fortiweb(p: dict, src, dst, *, renamed: dict, enable: bool, by: str,
                   job_id: str) -> None:
    from . import policy_ops
    opts = {"vip_ip": p["vip_ip"], "copy_wpp": p["copy_wpp"], "iface_map": p["iface_map"],
            "wpp_new_name": p["wpp_new_name"], "additive_only": True, "reconcile_rows": True,
            "accept_missing_artifacts": p["accept_missing"], "by": by,
            "dep_decisions": {"shown": list(p["choices"]), "choices": p["choices"],
                              "renamed": renamed}}
    rec = policy_ops.perform_one("clone_to", source_appl=src, dest_appl=dst,
                                 policy=p["service"], new_name=p["name"], dry_run=False,
                                 opts=opts)
    policy_ops.record_one("clone_to", src, dst, p["service"], p["name"], rec, by=by,
                          job_id=job_id)
    rep = rec["detail"].get("clone") or {}
    made = [r for r in rep.get("created") or [] if r["kind"] == "object"]
    p["objects"] = len(made)
    if not rec["ok"]:
        p["state"] = FAILED
        p["why"] = [rec["error"] or "the copy was not made"]
        if made:
            stuck = undo_fortiweb(dst, made)
            for key, name in list(renamed.items()):     # a later copy must not name it
                if any(r["mkey"] == name for r in made):
                    renamed.pop(key)
            p["why"].append(_undone(len(made) - len(stuck), stuck, dst.name))
        return
    lacks = (["type the password again in %s %s" % (r["label"], r["mkey"])
              for r in rep.get("retype_secrets") or []]
             + ["%s %s kept other values than the source's" % (r["label"], r["mkey"])
                for r in rep.get("leftovers") or []]
             + ["%s %s has no content" % (r["label"], r["mkey"])
                for r in rep.get("skipped_no_content") or []]
             + ["%s %s could not be read back" % (r["label"], r["mkey"])
                for r in (rep.get("verified_missing") or []) + (rep.get("unverifiable") or [])]
             + ["%s was left out" % k.partition("|")[2]
                for k, c in p["choices"].items() if c == "skip"])
    p["state"], p["on_device"] = (PARTIAL if lacks else COPIED), "disabled"
    p["why"] = lacks[:12] + (["%d more" % (len(lacks) - 12)] if len(lacks) > 12 else [])
    if not enable:
        return
    if lacks:
        p["why"].append("not enabled, because it is not complete")
        return
    on = policy_ops.perform_one("enable", source_appl=dst, policy=p["name"], dry_run=False)
    policy_ops.record_one("enable", dst, None, p["name"], p["name"], on, by=by, job_id=job_id)
    if on["ok"]:
        p["on_device"] = "enabled"
    else:
        p["state"] = PARTIAL
        p["why"].append("it could not be enabled: %s" % on["error"])


def undo_fortiweb(dst, made: list[dict]) -> list[str]:
    """Delete what a failed copy created, what names an object before the
    object; the names of those that are still there. The box refuses an object
    in use, so nothing of anybody else can go with them."""
    from . import objform
    from .fortiweb_ops import FortiWebOps
    ops = FortiWebOps(dst)
    left = sorted(made, key=lambda r: r["depth"])
    while left:
        still = []
        for r in left:
            res = ops.delete(objform.rest_path(r["urn"]), r["mkey"], dry_run=False)
            if not getattr(res, "ok", False):
                still.append(r)
        if len(still) == len(left):
            break
        left = still
    return ["%s %s" % (r["label"], r["mkey"]) for r in left]


def _undone(n: int, stuck: list, dest: str) -> str:
    if stuck:
        return "%d object(s) were removed again; still on %s, remove them by hand: %s" % (
            n, dest, ", ".join(stuck[:8]) + ("…" if len(stuck) > 8 else ""))
    return "the %d object(s) it had created were removed again" % n


# --------------------------------------------------------------------------- #
#  FortiADC                                                                    #
# --------------------------------------------------------------------------- #
def compare_fortiadc(src, dst, service: str, name: str) -> list:
    """Every difference between a virtual server's tree and the one another
    FortiADC has, minus what a copy has on purpose (status, address,
    interface). An object copied as ``x-2`` counts as ``x``."""
    from . import adc_clone as A
    mine = {it.key: it for it in A.walk(src, [service])}
    base = {}
    for it in A.walk(dst, [name]):
        key = it.key if it.key in mine else re.sub(r"-\d+\Z", "", it.key)
        base[it.key] = key if key in mine else it.key
    base["%s|%s" % (A.VS, name)] = "%s|%s" % (A.VS, service)
    names = {k: v.partition("|")[2] for k, v in base.items()}
    out = []
    for it in A.walk(dst, [name]):
        twin = mine.get(base[it.key])
        if twin is None or it.table in A.PLACE:
            continue                # its user already differs in the field that names it
        node = A.carry(dst, it.table, it.node, names, [])
        diffs, _blind = A.compare(it.table, twin.node, node, src, dst)
        for d in diffs:
            if it.table == A.VS and not d["where"] and d["field"] in (
                    "status", "ip", "ip6", "interface", "traffic-group"):
                continue
            out.append(dict(d, where=" ".join(x for x in (
                "" if it.table == A.VS else "%s %s" % (A.label(it.table), twin.name),
                d["where"]) if x),
                src=d.get("src", ""), dst=d.get("dst", "")))
    return out


def _plan_fortiadc(p: dict, src, dst, rules: dict, seen: dict, readers: _Readers) -> None:
    from . import adc_clone as A
    sides = []
    for a in (src, dst):
        try:
            sides.append(readers.adc(a))
        except Exception as exc:  # noqa: BLE001 -- an unreadable box is an answer
            return _block(p, "%s does not answer: %s" % (a.name, exc))
    s, d = sides
    if p["service"] not in s.tables.get(A.VS, {}):
        return _block(p, "%s has no virtual server %s" % (src.name, p["service"]))
    node = s.tables[A.VS][p["service"]]
    p["source_on"] = node.fields.get("status") != ["disable"]
    there = d.tables.get(A.VS, {}).get(p["name"])
    if there is not None:
        return _there(p, compare_fortiadc(s, d, p["service"], p["name"]), "",
                      there.fields.get("status") == ["disable"])
    items = A.plan(s, d, [p["service"]],
                   key_known=lambda pem: bool(pem and A.stored_key(pem)))
    choices = {}
    for it in items:
        if it.state in ("root", "same"):
            continue
        kind = A.label(it.table)
        if it.state == "place":
            port = p["typed"]["interface"] if it.table == "system_interface" else ""
            pick = "use:%s" % port if port else (_named(rules, kind, it.name) or it.default)
        else:
            pick = _answer(rules, kind, it.name, it.state, it.choices)
            if it.state == "material" and pick == "copy" and it.detail == "key needed":
                pick = ""
        if pick:
            choices[it.key] = pick
    try:
        todo = A.resolve(items, choices, d, {p["service"]: p["name"]})
    except A.Unanswered as exc:
        by_key = {it.key: it for it in items}
        for key in exc.keys:
            it = by_key[key]
            what = "%s %s" % (A.label(it.table), it.name)
            if it.state == "place":
                _block(p, "%s: %s has none with that name, type one for this copy"
                       % (what, dst.name))
            elif it.state == "material":
                _block(p, "%s: SATOM does not have its private key; import it in Certificate "
                       "Manager, leave it out or use another certificate" % what)
            else:
                _block(p, "%s (%s): %s" % (what, it.detail or it.state, " or ".join(
                    ANSWER_WORD[c] for c in it.choices) or "it cannot be copied"))
        todo = None
    except A.CloneError as exc:
        return _block(p, str(exc))
    reached = {it.key for it in items} if todo is None else set(todo.names)
    for it in items:
        if it.key not in reached or it.state == "root":
            continue
        if it.state == "same" and not (todo and it.key in todo.why):
            p["equal"] += 1
            continue
        verb, _, arg = choices.get(it.key, "").partition(":")
        if it.state == "place":
            continue
        diffs = [dict(x, src=x.get("src", ""), dst=x.get("dst", "")) for x in it.diffs]
        name = (todo.names.get(it.key) if todo else "") or ""
        action = ("%s is used" % arg if verb == "use" else ACTION.get(verb, "")
                  or ("copied as %s, because %s" % (name, todo.why[it.key])
                      if todo and it.key in todo.why else "an answer is needed"))
        if verb == "rename" and name:
            action = "copied as %s" % name
        p["rows"] += _object_rows(
            p, A.label(it.table), it.name,
            {"missing": "missing", "material": "missing", "different": "other values",
             "unsure": "equal, except a secret nobody can compare",
             "same": "equal"}.get(it.state, "not possible there"), action, diffs, it.detail)
        p["different"] += it.state == "different"
        if verb == "skip":
            p["warnings"].append("%s to %s: %s %s is left out" % (
                p["service"], dst.name, A.label(it.table), it.name))
    p["choices"] = choices
    p["tree"] = [it.key for it, _name in todo.create] if todo else []
    p["create"] = len(p["tree"])
    six = node.fields.get("addr-type") == ["ipv6"]
    old = (node.fields.get("ip6" if six else "ip") or [""])[0]
    typed = p["typed"]["address"]
    if typed and (":" in typed) != six:
        _block(p, "%s is not an %s address" % (typed, "IPv6" if six else "IPv4"))
    p["address"] = typed or old
    p["same_address"] = p["address"] == old
    p["interface"] = p["typed"]["interface"] or (node.fields.get("interface") or [""])[0]


def _named(rules: dict, kind: str, name: str) -> str:
    """An exception written for this very object, "" when there is none."""
    for e in reversed(rules["exceptions"]):
        if e["name"] == name and e["kind"] in ("", kind.lower()):
            e["used"] = True
            return e["answer"]
    return ""


def _copy_fortiadc(group: list[dict], src, dst, *, enable: bool, by: str, step) -> None:
    """The copies of one FortiADC to another go together: they may share new
    objects, and the engine undoes all of them when one fails."""
    from . import adc_clone as A
    from .audit import log_action
    choices: dict = {}
    for p in group:
        choices.update(p["choices"])
    rep = A.copy_now(src, dst, [p["service"] for p in group], choices,
                     new_names={p["service"]: p["name"] for p in group},
                     address={p["service"]: p["typed"]["address"] for p in group
                              if p["typed"]["address"]}, enable=enable, step=step)
    log_action("adc.clone", target="%s -> %s" % (src.name, dst.name), appliance_id=dst.id,
               detail=("by=%s vs=%s ok=%s objects=%d %s" % (
                   by, ", ".join(p["service"] for p in group), rep["ok"], len(rep["rows"]),
                   rep["error"]))[:900], via="plugin studio")
    notes = list(rep.get("notes") or [])
    for p in group:
        # A row belongs to the copy whose tree has it; the engine wrote it once.
        rows = [r for r in rep["rows"] if r["key"] in p["tree"]]
        p["objects"] = len(rows)
        if not rep["ok"] and not notes:
            p["state"] = STOPPED if rep.get("stopped") else FAILED
            p["why"] = [rep["error"] or "the copy was not made"]
            if rep["rows"]:
                p["why"].append(_undone(rep["undone"], rep["stuck"], dst.name))
            continue
        lacks = (["%s %s: %s differs" % (r["label"], r["name"], ", ".join(
                    sorted({d["field"] or d["where"] for d in r["diffs"]})[:4]))
                  for r in rows if r["diffs"]]
                 + ["%s %s without %s" % (r["label"], r["name"], ", ".join(r["left_out"][:4]))
                    for r in rows if r["left_out"]])
        refused = [n for n in notes if n.startswith(p["name"] + " was not enabled")]
        p["state"] = PARTIAL if lacks or refused else COPIED
        p["on_device"] = "enabled" if enable and not notes else "disabled"
        p["why"] = lacks[:12] + (refused or (["not enabled, because the copies are not complete"]
                                             if enable and notes else []))


# --------------------------------------------------------------------------- #
#  the plan                                                                    #
# --------------------------------------------------------------------------- #
def _family(a) -> str:
    return (getattr(a, "kind", "") or "fortiweb").lower()


PRODUCT = {"fortiweb": "FortiWeb", "fortiadc": "FortiADC"}


def build_plan(services: list, dests: list, rules: dict, *, enable: bool = False,
               deadline: float = 0.0, tell=lambda text: None) -> dict:
    """``services``: ``[(appliance, name)]``. See the module docstring."""
    families = {_family(a) for a, _n in services} | {_family(a) for a in dests}
    if not services or not dests:
        raise F.FlowError("choose at least one service and one destination")
    if len(families) != 1:
        raise F.FlowError(
            "FortiWeb and FortiADC cannot be mixed: a service is copied between devices of the "
            "same product. Services are on %s; destinations are %s" % (
                ", ".join(sorted({"%s (%s)" % (a.name, PRODUCT.get(_family(a), _family(a)))
                                  for a, _n in services})),
                ", ".join(sorted({"%s (%s)" % (a.name, PRODUCT.get(_family(a), _family(a)))
                                  for a in dests}))))
    family = families.pop()
    if len(services) * len(dests) > MAX_PAIRS:
        raise F.FlowError("%d copies in one run: at most %d. Choose fewer services or "
                          "destinations" % (len(services) * len(dests), MAX_PAIRS))
    one = {"fortiweb": _plan_fortiweb, "fortiadc": _plan_fortiadc}[family]
    readers, pairs = _Readers(), []
    seen: dict = {"addresses": {}, "names": {}, "new": {}}
    total = len(services) * len(dests)
    for dst in dests:
        for src, service in services:
            typed = _change_for(rules["changes"], service, dst.name)
            p = {"service": service, "source": src.name, "source_id": src.id,
                 "dest": dst.name, "dest_id": dst.id, "name": typed["name"] or service,
                 "typed": typed, "state": READY, "why": [], "warnings": [], "rows": [],
                 "choices": {}, "create": 0, "equal": 0, "different": 0, "vips": [],
                 "address": "", "interface": "", "vip_ip": "auto", "iface_map": {},
                 "copy_wpp": True, "wpp_new_name": "", "accept_missing": False,
                 "same_address": False, "source_on": False, "on_device": "", "objects": 0,
                 "tree": []}
            pairs.append(p)
            tell("Comparing %s with %s (%d of %d)" % (service, dst.name, len(pairs), total))
            if src.id == dst.id:
                _block(p, "it is already there: the source and the destination are the same "
                          "device")
                continue
            if deadline and time.time() > deadline:
                raise F.FlowError(
                    "only %d of the %d copies could be compared in the time a run has; choose "
                    "fewer services or destinations. Nothing was changed" % (
                        len(pairs) - 1, total))
            other = seen["names"].setdefault((dst.id, p["name"]), p)
            if other is not p:
                _block(p, "%s from %s would get the same name on %s: type a new name for one "
                          "of them" % (p["name"], other["source"], dst.name))
                continue
            one(p, src, dst, rules, seen, readers)
            if p["state"] == READY:
                p["rows"] += _object_rows(p, "Service", p["name"], "missing",
                                          "created, disabled")
    unused = [x["line"] for x in rules["changes"] + rules["exceptions"] if not x["used"]]
    if unused:
        raise F.FlowError("nothing here matches: %s. Write the service, device and object names "
                          "as the plan shows them" % "; ".join(unused[:5]))
    return _report(family, pairs, enable)


def _summary(p: dict) -> dict:
    return {"Service": p["service"], "From": p["source"], "To": p["dest"], "Name there": p["name"],
            "Address": p["address"], "Interface": p["interface"], "Copy": p["state"],
            "To create": p["create"] if p["state"] == READY else 0, "Equal": p["equal"],
            "Different": p["different"], "Why": "; ".join(p["why"])[:900]}


def _listed(p: dict, rows: list[dict], cap: int) -> list[dict]:
    out = rows[:cap]
    base = {"service": p["service"], "dest": p["dest"]}
    if len(rows) > cap:
        out += _object_rows(base, "", "%d more lines" % (len(rows) - cap), "", "")
    if p["equal"]:
        out += _object_rows(base, "", "%d object(s)" % p["equal"], "equal", "nothing")
    return out


def _report(family: str, pairs: list[dict], enable: bool) -> dict:
    ready = [p for p in pairs if p["state"] == READY]
    blocked = [p for p in pairs if p["state"] == BLOCKED]
    warnings = []
    if blocked and ready:
        warnings.append("%d of the %d copies cannot be made and will be skipped: %s" % (
            len(blocked), len(pairs), ", ".join("%s to %s" % (p["service"], p["dest"])
                                                for p in blocked[:10])))
    for p in ready:
        warnings += p["warnings"]
        if enable and p["same_address"] and p["source_on"]:
            warnings.append("%s would answer on %s on both %s and %s once the copy is enabled"
                            % (p["service"], p["address"], p["source"], p["dest"]))
    rows = [p.pop("rows") for p in pairs]
    for p in pairs:
        p.pop("vips"), p.pop("warnings")
    # shortcut: long lists are cut and say so; a paged page would show them all.
    for cap in (MAX_ROWS, 60, 30, 10, 0):
        objects = [r for p, mine in zip(pairs, rows) for r in _listed(p, mine, cap)]
        if len(json.dumps([pairs, objects])) <= MAX_PLAN:
            break
    else:
        raise F.FlowError("this plan is larger than a run can keep; choose fewer services or "
                          "destinations")
    return {"product": PRODUCT[family], "pairs": pairs, "summary": [_summary(p) for p in pairs],
            "objects": objects, "warnings": list(dict.fromkeys(warnings)),
            "to_copy": len(ready), "blocked": len(blocked), "total": len(pairs)}


# --------------------------------------------------------------------------- #
#  the job                                                                     #
# --------------------------------------------------------------------------- #
def _row(p: dict) -> dict:
    return {"Service": p["service"], "From": p["source"], "To": p["dest"], "Name there": p["name"],
            "Result": p["state"], "On the device": p.get("on_device") or "",
            "Objects created": p.get("objects") or 0, "Notes": "; ".join(p["why"])[:1500]}


def start(flask_app, pairs: list[dict], *, enable: bool, by: str, user_id) -> dict:
    """Copy for real, in the background; the job's result holds one row per
    copy and is saved before and after each one."""
    from . import jobs
    todo = [p for p in pairs if p["state"] == READY]
    for p in todo:
        p.update(state=WAITING, why=[], objects=0, on_device="")
    title = "Clone %d service(s): %s" % (
        len(todo), ", ".join("%s to %s" % (p["service"], p["dest"]) for p in todo))
    job = jobs.create_job(JOB_TYPE, title[:200], by=by, cancelable=True, meta={
        "sources": sorted({p["source"] for p in todo}),
        "destinations": sorted({p["dest"] for p in todo}), "enable": enable, "steps": []})
    jobs.update_job(job["id"], result={"rows": [_row(p) for p in pairs]})
    jobs.run_async(flask_app, job["id"],
                   lambda app, job_id: _work(app, job_id, pairs, enable, by, user_id),
                   check={"ids": sorted({p["dest_id"] for p in todo})})
    return job


def _work(app, job_id: str, pairs: list[dict], enable: bool, by: str, user_id) -> None:
    from ..extensions import db
    from ..models import Appliance
    from . import jobs
    from . import notifications as notify
    with app.app_context():
        def save():
            jobs.update_job(job_id, result={"rows": [_row(p) for p in pairs]})

        groups: dict = {}
        for i, p in enumerate(pairs):
            if p["state"] != WAITING:
                continue
            key = ((p["source_id"], p["dest_id"], p["typed"]["interface"])
                   if p["family"] == "fortiadc" else i)
            groups.setdefault(key, []).append(p)
        renamed: dict = {}      # the copies already made under a new name, per destination
        done = 0
        stopped = False
        for group in groups.values():
            what = ", ".join(p["service"] for p in group)
            try:
                jobs.checkpoint(job_id)
            except jobs.JobCancelled:
                stopped = True
                break
            for p in group:
                p["state"] = COPYING
            save()
            jobs.set_progress(job_id, 2 + int(95 * done / max(1, len(groups))),
                              "Copying %s to %s" % (what, group[0]["dest"]))
            try:
                src = db.session.get(Appliance, group[0]["source_id"])
                dst = db.session.get(Appliance, group[0]["dest_id"])
                if src is None or dst is None:
                    raise RuntimeError("a device is no longer in SATOM")
                if group[0]["family"] == "fortiadc":
                    def step(i, n, text, base=done):
                        jobs.checkpoint(job_id)
                        jobs.set_progress(job_id, 2 + int(95 * (base + i / max(1, n))
                                                          / len(groups)),
                                          "%s on %s (%d/%d)" % (text, dst.name, i + 1, n))
                    _copy_fortiadc(group, src, dst, enable=enable, by=by, step=step)
                else:
                    _copy_fortiweb(group[0], src, dst,
                                   renamed=renamed.setdefault((src.id, dst.id), {}),
                                   enable=enable, by=by, job_id=job_id)
            except Exception as exc:  # noqa: BLE001 -- one copy never stops the others
                db.session.rollback()
                for p in group:
                    p["state"] = FAILED
                    p["why"] = ["%s. Run the plan again to see what is on %s"
                                % (str(exc) or type(exc).__name__, p["dest"])]
            done += 1
            for p in group:
                _log(jobs, job_id, p)
            save()
        for p in pairs:
            if p["state"] == WAITING:
                p["state"] = NOT_STARTED
        rows = [_row(p) for p in pairs]
        text = tally(rows)
        if user_id:
            bad = any(r["Result"] in (FAILED, PARTIAL, STOPPED) for r in rows)
            notify.push(user_id, "Clone services: " + text[:100],
                        kind=(notify.Notification.KIND_ERROR if bad
                              else notify.Notification.KIND_SUCCESS), body=text[:300])
        if stopped:
            jobs.finish_cancelled(job_id, message="Stopped: " + text, result={"rows": rows})
        elif any(r["Result"] == FAILED for r in rows):
            jobs.update_job(job_id, result={"rows": rows})
            jobs.finish_error(job_id, text)
        else:
            jobs.finish_success(job_id, message=text, result={"rows": rows})


def _log(jobs, job_id: str, p: dict) -> None:
    line = "%s to %s: %s%s" % (p["service"], p["dest"], p["state"],
                               " - " + "; ".join(p["why"])[:300] if p["why"] else "")
    jobs.mutate_job(job_id, lambda st: st.setdefault("meta", {}).setdefault("steps", []).append(
        {"key": p["service"], "label": line, "ok": p["state"] in (COPIED, PARTIAL),
         "outcome": p["state"]}))


def tally(rows: list[dict]) -> str:
    """``2 copied, 1 failed`` in the order the states matter."""
    out = []
    for state in (COPIED, PARTIAL, FAILED, STOPPED, COPYING, WAITING, NOT_STARTED, SAME,
                  DIFFERS, BLOCKED):
        n = sum(1 for r in rows if r["Result"] == state)
        if n:
            out.append("%d %s" % (n, state))
    return ", ".join(out) or "nothing to copy"


def wait(job_id: str, deadline: float, tell=lambda text: None) -> dict:
    """The job's rows when it ends, or as they are when the time is over."""
    from . import jobs
    last = ""
    while True:
        jobs.maybe_sweep_orphans()      # a restart kills the worker, not its file
        st = jobs.get_job(job_id)
        if not st or st.get("type") != JOB_TYPE:
            raise F.FlowError("there is no copy job %s" % job_id)
        over = st.get("status") in ("success", "error", "cancelled")
        if over or time.time() > deadline:
            break
        text = "%d%% %s" % (st.get("percent") or 0, st.get("message") or "")
        if text != last:
            tell(text)
            last = text
        time.sleep(POLL_S)
    rows = [dict(r) for r in (st.get("result") or {}).get("rows") or []]
    if over:
        for r in rows:                  # the worker died in the middle
            if r["Result"] == COPYING:
                r["Result"] = STOPPED
                r["Notes"] = ("SATOM stopped while this copy was being made: part of it may be "
                              "on %s, disabled. Run the plan again to see it" % r["To"])
            elif r["Result"] == WAITING:
                r["Result"] = NOT_STARTED
    n = lambda *states: sum(1 for r in rows if r["Result"] in states)  # noqa: E731
    return {"job_id": job_id, "finished": over, "rows": rows,
            "copied": n(COPIED, PARTIAL), "not_complete": n(PARTIAL),
            "failed": n(FAILED, STOPPED, NOT_STARTED), "message": tally(rows)}


# --------------------------------------------------------------------------- #
#  the steps                                                                   #
# --------------------------------------------------------------------------- #
def _s(node, ctx, name, default="") -> str:
    v = F.render(F._p(node, name, default), ctx.scope())
    return "" if v is None else str(v).strip()


def _need(ctx) -> None:
    u = ctx.user_obj
    if not (u is not None and getattr(u, "can", None) and u.can(PERMISSION)):
        raise F.FlowError("copying a service needs the %s permission, as the clone pages do; the "
                          "user running the app does not hold it" % PERMISSION)


def _one_of(value: str, name: str, allowed: dict) -> str:
    """``allowed``: first word typed -> meaning; a list field may show a whole
    sentence that starts with it."""
    v = value.lower()
    for word, meaning in allowed.items():
        if v == word or v.startswith((word + " ", word + ":", word + ",")):
            return meaning
    raise F.FlowError("%s: %s expected, not %r" % (name, " or ".join(allowed), value))


def _plan_step(node, ctx) -> tuple:
    from . import studio_dns as DNS
    rules = {
        "different": _one_of(_s(node, ctx, "different", "keep") or "keep", "Different objects",
                             {"keep": "keep", "new name": "rename"}),
        "certificates": _one_of(_s(node, ctx, "certificates", "copy") or "copy",
                                "Missing certificates", {"copy": "copy", "leave out": "skip"}),
        "addresses": _one_of(_s(node, ctx, "addresses", "safe") or "safe",
                             "Address of the copies", {"safe": "safe", "same": "same"}),
        "changes": parse_changes(_s(node, ctx, "changes")),
        "exceptions": parse_exceptions(_s(node, ctx, "exceptions"))}
    with DNS.as_operator(ctx):
        services = []
        for line in dict.fromkeys(_lines(_s(node, ctx, "services"))):
            aid, sep, name = line.partition("|")
            if not sep or not name.strip():
                raise F.FlowError("%r: <appliance id>|<name of the service> is expected" % line)
            services.append((DNS.visible_appliance(aid), name.strip()))
        dests = [DNS.visible_appliance(x)
                 for x in dict.fromkeys(_lines(_s(node, ctx, "destinations")))]
        res = build_plan(services, dests, rules,
                         enable=DNS._truthy(_s(node, ctx, "enable", "no")),
                         deadline=ctx.deadline - 90 if ctx.deadline else 0,
                         tell=lambda t: F.report(ctx, t))
    return "ok", res, "%d to copy, %d already there, %d not possible" % (
        res["to_copy"], res["total"] - res["to_copy"] - res["blocked"], res["blocked"])


def _pairs_of(node, ctx) -> list[dict]:
    """The plan step's pairs, checked again: the devices must be the person's."""
    from . import studio_dns as DNS
    plan = F.render(F._p(node, "plan", ""), ctx.scope())
    pairs = plan.get("pairs") if isinstance(plan, dict) else None
    if not isinstance(pairs, list) or not all(isinstance(p, dict) for p in pairs):
        raise F.FlowError("the plan of the 'Clone services: plan' step is expected")
    out = []
    for p in pairs:
        src, dst = (DNS.visible_appliance(p.get(k)) for k in ("source_id", "dest_id"))
        if _family(src) != _family(dst):
            raise F.FlowError("%s and %s are not the same product" % (src.name, dst.name))
        out.append(dict(p, family=_family(src)))
    if not any(p["state"] == READY for p in out):
        raise F.FlowError("the plan has nothing to copy")
    return out


def rehearse(node: dict, ctx) -> tuple:
    from . import studio_dns as DNS
    with DNS.as_operator(ctx):
        pairs = _pairs_of(node, ctx)
    rows = [_row(dict(p, why=["rehearsal: would create %d object(s)" % p["create"]]
                      if p["state"] == READY else p["why"])) for p in pairs]
    return "ok", {"job_id": "", "finished": True, "rows": rows, "copied": 0, "not_complete": 0,
                  "failed": 0, "message": "rehearsal", "rehearsal": True}, \
        "rehearsal: would copy %d service(s)" % sum(p["state"] == READY for p in pairs)


def run(node: dict, ctx) -> tuple:
    from flask import current_app
    from . import studio_dns as DNS
    kind = node.get("kind")
    _need(ctx)
    if kind == "spo_clone_plan":
        return _plan_step(node, ctx)
    limit = (ctx.deadline or time.time() + F.RUN_TIMEOUT) - SPARE_S
    if kind == "spo_clone_apply":
        with DNS.as_operator(ctx):
            pairs = _pairs_of(node, ctx)
            job = start(current_app._get_current_object(), pairs,
                        enable=DNS._truthy(_s(node, ctx, "enable", "no")), by=ctx.user or "",
                        user_id=getattr(ctx.user_obj, "id", None))
        job_id = job["id"]
    elif kind == "spo_clone_wait":
        from . import jobs
        job_id = _s(node, ctx, "job")
        st = jobs.get_job(job_id) if re.fullmatch(r"[\w-]{1,64}", job_id) else None
        if not st or st.get("by") != (ctx.user or ""):
            raise F.FlowError("there is no copy job %s of yours" % job_id)
    else:
        raise F.FlowError("unknown step kind %r" % kind)
    res = wait(job_id, limit, tell=lambda t: F.report(ctx, t))
    return "ok", res, res["message"] if res["finished"] else "still copying: " + res["message"]
