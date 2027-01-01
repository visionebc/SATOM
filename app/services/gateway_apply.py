"""API Gateway on the FortiWeb: SATOM makes the service, or completes one that exists.

``api_gateway.render_fortiweb_cli`` stays the only description of what the
service needs: :func:`tree` reads that text back into objects, :func:`plan`
compares them with the device and :func:`apply` writes only what is missing.

A service that exists keeps what it already has: its address, certificate,
pool, health check and profile are found through the policy and used under
their own names. A value the operator chose is reported, not replaced; only
what the gateway cannot work or is not closed without (:data:`MUST`) is.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import socket
from datetime import datetime

from . import api_gateway as gw, forge_controls as fc

POLICY = "server-policy/policy"
ROUTE = "server-policy/http-content-routing-policy"
POOL = "server-policy/server-pool"
HEALTH = "server-policy/health"
VSERVER = "server-policy/vserver"
VIP = "system/vip"
IFACE = "system/interface"
STATIC = "router/static"
CERT = "system/certificate.local"
WPP = "waf/web-protection-profile.inline-protection"
METHODS = "waf/allow-method-policy"
XFF = "waf/x-forwarded-for"
DOS = "waf/application-layer-dos-prevention"
DOS_PARTS = (DOS, "waf/layer4-access-limit-rule", "waf/layer4-connection-flood-check-rule")
MATCH, ROUTES, MEMBERS = "content-routing-match-list", "http-content-routing-list", "pserver-list"

#: Fields of an existing object that are set whatever they hold now. Any other
#: field is only filled in when it is empty or off.
MUST = {POLICY: {"deployment-mode", "web-protection-profile"}, POOL: {"health"},
        ROUTE: {"server-pool"}, METHODS: {"allow-method"}, IFACE: {"allowaccess"}}
#: The same for the objects of one plugin: SATOM's own, and their limits are set in SATOM.
PLUGIN_MUST = {"waf/layer4-access-limit-rule": {"access-limit-standalone-ip", "access-limit-share-ip", "action"},
               DOS: {"layer4-access-limit-rule", "enable-layer4-dos-prevention"},
               WPP: {"application-layer-dos-prevention", "x-forwarded-for-rule"}}
_OFF = ("", "disable", "none")

APPLIED = "gateway.applied.%s"


class GatewayError(RuntimeError):
    """A sentence for the page."""


# ------------------------------------------------------------ what it needs --

def tree(cfg: dict) -> list[dict]:
    """The objects of the CLI text, in its order: ``{coll, name, fields, rows}``."""
    out: dict = {}
    coll = sub = ""
    obj = row = None
    for line in gw.cli_text(cfg).splitlines():
        w = shlex.split(line)
        if not w:
            continue
        if w[0] == "config" and obj is None:
            coll = "/".join(w[1:3]) + "".join("." + x for x in w[3:])
        elif w[0] == "config":
            sub = w[1]
        elif w[0] == "edit" and sub:
            row = {}
            obj["rows"].setdefault(sub, []).append(row)
        elif w[0] == "edit":
            key = (coll, w[1] if w[1] != "0" else len(out))
            obj = out.setdefault(key, {"coll": coll, "name": w[1], "fields": {}, "rows": {}})
        elif w[0] == "set":
            (obj["fields"] if row is None else row)[w[1]] = " ".join(w[2:])
        elif w[0] == "next" and row is not None:
            row = None
        elif w[0] == "next":
            obj = None
        elif w[0] == "end":
            sub = ""
    return list(out.values())


# ------------------------------------------------------------------ device --

class _Device(fc._FortiWeb):
    """The FORGE writer plus the two things it never needed."""

    def update_row(self, coll, name, sub, row_id, fields):
        from . import objform
        return self._out(self.ops.update(objform.rest_path(f"{coll}/{sub}"), name, {"data": fields},
                                         dry_run=False, sub_mkey=row_id))

    def table(self, coll):
        """Every row of a table, or an error: an unread table is not an empty one."""
        from . import objform
        res = self.ops.client.get(objform.rest_path(coll)).json()
        res = res.get("results") if isinstance(res, dict) else None
        if not isinstance(res, list):
            raise GatewayError("The FortiWeb did not return %s." % coll)
        return [r for r in res if isinstance(r, dict)]


def device(appliance):
    from .ha import resolve_write_target
    if getattr(appliance, "is_cluster", False):
        appliance = resolve_write_target(appliance)
    return _Device(appliance)


def _addresses(host: str) -> set[str]:
    try:
        return {i[4][0] for i in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


# ------------------------------------------------------------------- plan --

def _path(row: dict) -> str:
    """The path a match row lets through ("" when it is something else)."""
    if row.get("match-object") != "http-request" or row.get("match-condition") != "match-begin" \
            or row.get("reverse") == "enable":
        return ""
    return str(row.get("match-expression") or "").rstrip("/")


def _row_key(sub: str, row: dict):
    if sub == MATCH:
        what = row.get("match-object")
        return (what, row.get("reverse") == "enable",
                str(row.get("match-expression") or "").rstrip("/") if what == "http-request" else "")
    return row.get({MEMBERS: "ip", ROUTES: "content-routing-policy-name", "health-list": "url-path",
                    "vip-list": "vip"}[sub])


def _adopt(dev, cfg: dict, policy: str, now: dict, out: dict) -> tuple[dict, set, dict]:
    """``(cfg under the names the policy already uses, collections to leave alone,
    {entry: its pool})``."""
    names, skip = {"policy": policy}, set()
    if now.get("vserver"):
        names["vs"] = now["vserver"]
        if dev.rows(VSERVER, now["vserver"], "vip-list"):
            skip |= {VSERVER, VIP, IFACE}
            out["notes"].append("The address of the service stays as it is (virtual server %s)." % now["vserver"])
    entries = {}
    if now.get("deployment-mode") == "http-content-routing":
        for r in dev.rows(POLICY, policy, ROUTES):
            name = r.get("content-routing-policy-name") or ""
            entries[name] = (dev.read(ROUTE, name).get("server-pool") or "", dev.rows(ROUTE, name, MATCH))
    pools = dict.fromkeys(p for p in [e[0] for e in entries.values()] or [now.get("server-pool")] if p)
    for p in pools:
        pools[p] = [str(m.get("ip") or m.get("domain") or "") for m in dev.rows(POOL, p, MEMBERS)]
    nodes = set(cfg["nodes"])
    pool = next((p for p, m in pools.items() if nodes & set(m)), None) \
        or next((p for p, m in pools.items() if not m), None)
    if pools and not pool:
        out["blockers"].append(
            "%s sends to %s and not to a SATOM node (%s). It publishes something else: choose another policy, "
            "or correct the SATOM node addresses above and save." % (
                policy, ", ".join(sorted({x for m in pools.values() for x in m})), ", ".join(cfg["nodes"])))
        return cfg, skip, {}
    if pool:
        names["pool"] = pool
        hc = dev.read(POOL, pool).get("health")
        if hc and any(r.get("url-path") == gw.HEALTH_PATH for r in dev.rows(HEALTH, hc, "health-list")):
            names["hc"] = hc
    for key, prefix in (("cr_api", gw.API_PREFIX), ("cr_docs", gw.DOCS_PREFIX), ("cr_status", gw.STATUS_PREFIX)):
        hit = next((n for n, (p, rows) in entries.items()
                    if p == pool and any(_path(r) == prefix for r in rows)), None)
        if hit:
            names[key] = hit
    wpp = now.get("web-protection-profile")
    if wpp:
        prof = dev.read(WPP, wpp)
        if str(prof.get("can_view")) == "1":
            out["notes"].append("%s is a predefined profile and cannot hold the X-Forwarded-For rule: the policy "
                                "gets the profile %s instead." % (wpp, gw.names(cfg)["wpp"]))
        else:
            names["wpp"] = wpp
            cfg = {**cfg, "wpp_base": {k: str(prof[k]) for k in gw.WPP_BASE if prof.get(k)}}
            if prof.get("bot-mitigate-policy"):
                out["notes"].append("The profile %s uses bot mitigation (%s). Its challenges stop programs: take it "
                                    "off if calls to the API fail." % (wpp, prof["bot-mitigate-policy"]))
            for key, field, coll in (("xff", "x-forwarded-for-rule", XFF), ("methods", "allow-method-policy", METHODS)):
                if prof.get(field):
                    names[key] = prof[field]
                    if str(dev.read(coll, prof[field]).get("can_view")) == "1":
                        skip.add(coll)
            if prof.get("application-layer-dos-prevention"):
                names["dos"] = prof["application-layer-dos-prevention"]
                if names["dos"] != gw.names(cfg)["dos"]:
                    skip |= set(DOS_PARTS)
    return {**cfg, "names": names}, skip, {n: e[0] for n, e in entries.items()}


def _users(obj: dict) -> list[tuple[str, str]]:
    """What uses an object: ``[(kind, name)]`` from the device's own reference list."""
    return re.findall(r"^([\w.-]+)\((.*?)\)(?: -->.*)?$", str(obj.get("q_ref_string") or ""), re.M)


def _kind(coll: str) -> str:
    return re.split(r"[/.]", coll)[-1]


def plan(dev, cfg: dict, policy: str = "", host: str = "") -> dict:
    """What has to change so the service is complete. Reads the device, writes nothing.

    ``{policy, exists, changes, kept, notes, blockers, shared, token}``."""
    policy = policy or gw.names(cfg)["policy"]
    out = {"policy": policy, "exists": False, "changes": [], "kept": [], "notes": [], "blockers": [], "shared": []}
    if not cfg.get("nodes"):
        out["blockers"].append("Write the SATOM node addresses above and save.")
    if not (cfg.get("publish_api") or cfg.get("publish_docs") or cfg.get("status_servers")
            or (cfg.get("own_rules") and cfg.get("plugins"))):
        out["blockers"].append("Nothing is published: tick the REST API or the manual above, open a plugin, or give "
                               "the address of the status server, and save.")
    now = {} if out["blockers"] else dev.read(POLICY, policy)
    out["exists"], skip, entries = bool(now), set(), {}
    if now:
        cfg, skip, entries = _adopt(dev, cfg, policy, now, out)
    if not out["blockers"]:
        _compare(dev, cfg, now, skip, entries, host, out)
    out["token"] = hashlib.sha256(json.dumps([out["policy"], out["changes"]], sort_keys=True).encode()).hexdigest()[:16]
    return out


def _compare(dev, cfg, now, skip, entries, host, out) -> None:
    n, objs, changes = gw.names(cfg), tree(cfg), out["changes"]
    wanted = {o["name"] for o in objs if o["coll"] == ROUTE}
    mine = gw.plugin_name(cfg, "")
    if len(wanted) > gw.MAX_ROUTES:
        out["blockers"].append("This needs %d content routing entries and a server policy holds %d: one for each "
                               "network of each plugin. Close plugins or join networks." % (len(wanted), gw.MAX_ROUTES))
    own = {(_kind(o["coll"]), o["name"]) for o in objs} | {(_kind(ROUTE), e) for e in entries}

    def add(op, o, **more):
        changes.append({"op": op, "coll": o["coll"], "name": o["name"], **more})

    for o in objs:
        coll, name, want, before = o["coll"], o["name"], dict(o["fields"]), len(changes)
        must = MUST.get(coll, set()) | (PLUGIN_MUST.get(coll, set()) if name.startswith(mine) else set())
        if coll in skip and not name.startswith(mine):
            continue
        if coll == STATIC:
            _route_to_node(dev, o, out)
            continue
        got = now if coll == POLICY else dev.read(coll, name)
        if coll == IFACE and not _may_close(dev, name, got, host, out):
            continue
        if coll == METHODS and got:
            have = str(got.get("allow-method") or "").split()
            want["allow-method"] = " ".join([*have, *(m for m in want["allow-method"].split() if m not in have)])
        if coll == POLICY and got and (got.get("multi-certificate") == "enable"
                                       or got.get("certificate-type") not in (None, "", "disable")):
            want.pop("certificate", None)       # it has certificates, chosen another way
        if not got:
            add("create", o, fields=want)
        else:
            bad = {k: got.get(k) for k in fc.differences(want, got)}
            sets = {k: want[k] for k, v in bad.items()
                    if k in must or str(v or "").strip() in _OFF}
            if coll == POLICY and "deployment-mode" in sets and got.get("server-pool"):
                sets["server-pool"] = ""        # the content routing entries hold the pool now
                out["notes"].append("The policy changes from one server pool to content routing. The service can stop "
                                    "for some seconds while SATOM writes it.")
            if sets:
                add("set", o, fields=sets, prev={k: str(got.get(k) or "").strip() for k in sets})
            out["kept"] += ["%s %s: %s stays %s (recommended: %s)" % (
                _kind(coll), name, k, str(v).strip(), want[k]) for k, v in bad.items()
                if k not in sets and not want[k].startswith("<")]
        for sub, rows in o["rows"].items():
            _rows(dev, o, sub, rows, bool(got), wanted, entries, n, cfg, out, add)
        others = sorted({"%s %s" % u for u in _users(got) if u not in own}) if got else []
        if others and coll != IFACE and len(changes) > before:
            out["shared"].append("%s %s is also used by %s" % (_kind(coll), name, ", ".join(others)))
    _refuse(dev, cfg, now, out)


def _rows(dev, o, sub, rows, exists, wanted, entries, n, cfg, out, add) -> None:
    coll, name = o["coll"], o["name"]
    have = dev.rows(coll, name, sub) if exists and not (
        coll == POLICY and any(c["coll"] == POLICY and "deployment-mode" in c["fields"] for c in out["changes"])) else []
    status = coll == ROUTE and any(_path(r) == gw.STATUS_PREFIX for r in rows)
    for want in rows:
        hit = next((h for h in have if _row_key(sub, h) == _row_key(sub, want)), None)
        if hit is None:
            add("add-row", o, sub=sub, fields=want)
            continue
        have.remove(hit)
        check = want
        if sub == ROUTES:
            check = {"is-default": "no", "status": "enable"}
            if want.get("profile-inherit") == "disable":        # a plugin: its own profile
                check.update(want)
            elif hit.get("profile-inherit") == "disable":
                out["notes"].append("The entry %s has its own profile (%s): add the X-Forwarded-For rule there too." % (
                    want["content-routing-policy-name"], hit.get("web-protection-profile") or "none"))
        elif sub == MEMBERS:
            check = {k: v for k, v in want.items() if k != "port"}      # SATOM may answer on another one
        elif sub == "health-list":
            check = {k: v for k, v in want.items() if k in ("type", "url-path", "match-type", "response-code")}
        bad = fc.differences(check, hit)
        if bad:
            add("set-row", o, sub=sub, id=fc._row_id(hit), fields={k: check[k] for k in bad},
                prev={k: str(hit.get(k) or "").strip() for k in bad})
    old = re.compile(r"%s-((status|api|docs)(-\d+)?|app-.+)" % re.escape(cfg.get("prefix") or gw.DEFAULTS["prefix"]))
    for h in have:                              # rows the gateway does not ask for
        entry = h.get("content-routing-policy-name") or ""
        left_out = sub == MATCH and h.get("reverse") == "enable" and str(
            h.get("match-expression") or "").rstrip("/") in (gw.APPS_PREFIX, gw.RUNS_PREFIX)
        if status or left_out or (sub == ROUTES and entry not in wanted and old.fullmatch(entry)):
            # The plugins no longer have their own entries: the general one takes them again.
            # An extra row of the status entry widens it; an entry of an address
            # no longer in the settings still lets that address in.
            add("delete-row", o, sub=sub, id=fc._row_id(h), fields={
                k: v for k, v in h.items() if v not in ("", None) and not str(k).endswith("_val")
                and k not in ("id", "_id", "seq", "q_type")})
        elif sub == ROUTES and entries.get(entry) == n["pool"]:
            out["notes"].append("The entry %s also sends to SATOM. SATOM answers only its published paths there; "
                                "remove the entry if you do not need it." % entry)
            if h.get("is-default") == "yes":
                add("set-row", o, sub=sub, id=fc._row_id(h), fields={"is-default": "no"}, prev={"is-default": "yes"})
        elif sub == MATCH and h.get("concatenate") == "or":
            out["notes"].append("The entry %s has a condition joined with \"or\", which lets more in than the "
                                "settings say: %s." % (name, h.get("match-expression") or h.get("match-object")))
        elif sub == MATCH and h.get("match-object") == "source-ip":
            out["kept"].append("The entry %s lets in only %s" % (name, h.get("ip-range") or h.get("ip-list")))


def _route_to_node(dev, o, out) -> None:
    want = o["fields"]
    same = [r for r in dev.table(STATIC) if r.get("dst") == want["dst"]]
    if not same:
        out["changes"].append({"op": "create", "coll": STATIC, "name": want["dst"], "fields": want})
    elif all(fc.differences(want, r) for r in same):
        out["notes"].append("There is already a route to %s, through %s on %s. It stays." % (
            want["dst"], same[0].get("gateway"), same[0].get("device")))


def _may_close(dev, name, got, host, out) -> bool:
    """Only when another interface is known to hold the address SATOM uses: closing
    the one it manages the FortiWeb through would lock everybody out."""
    if not got:
        out["blockers"].append("The FortiWeb has no interface %s. Correct the SPO interface above and save." % name)
        return False
    ours = _addresses(host)
    at = [r.get("name") for r in dev.table(IFACE) if str(r.get("ip") or "").split("/")[0] in ours]
    if at and name not in at:
        return True
    out["notes"].append("The administrative access of %s stays as it is: %s." % (
        name, "SATOM manages the FortiWeb through it" if at
        else "SATOM cannot tell through which interface it manages the FortiWeb"))
    return False


def _refuse(dev, cfg, now, out) -> None:
    text = json.dumps([c["fields"] for c in out["changes"]])
    what = {"<CERTIFICATE>": "the FortiWeb certificate name", "<VIP-IP>/<MASK>": "the virtual IP"}
    out["blockers"] += ["Write %s above and save." % v for k, v in what.items() if k in text]
    cert = next((c["fields"]["certificate"] for c in out["changes"]
                 if c["coll"] == POLICY and c["fields"].get("certificate")), "")
    if cert and not cert.startswith("<") and cert not in {r.get("name") for r in dev.table(CERT)}:
        out["blockers"].append("The FortiWeb has no local certificate named %s." % cert)
    vip = next((c for c in out["changes"] if c["coll"] == VIP and c["op"] == "create"), None)
    if vip and cfg.get("vip"):
        ip = cfg["vip"].split("/")[0]
        taken = [r.get("name") for r in dev.table(VIP) if str(r.get("vip") or "").split("/")[0] == ip]
        if taken:
            out["blockers"].append("The address %s is already the virtual IP %s." % (ip, ", ".join(map(str, taken))))
    if not cfg.get("enabled"):
        out["notes"].append("SATOM does not trust this FortiWeb yet: write its back-end address above, tick Gateway "
                            "enabled and save. Until then the audit shows the FortiWeb and not the caller.")


# ------------------------------------------------------------------ apply --

def _label(c: dict) -> str:
    verb = {"create": "create", "set": "change", "add-row": "add to", "set-row": "change in",
            "delete-row": "remove from"}[c["op"]]
    return "%s %s %s%s" % (verb, _kind(c["coll"]), c["name"], " (%s)" % c["sub"] if c.get("sub") else "")


def _write(dev, c: dict) -> tuple[dict, dict | None]:
    """``(answer, undo)`` of one change."""
    op, coll, name, sub, fields = c["op"], c["coll"], c["name"], c.get("sub"), c["fields"]
    if op == "create" and coll == STATIC:
        from . import objform
        return dev._out(dev.ops.create(objform.rest_path(coll), {"data": fields}, dry_run=False)), \
            {"op": "route", "dst": fields["dst"], "gateway": fields["gateway"]}
    if op == "create":
        return dev.create({"collection": coll, "name": name, "fields": fields}, False), \
            {"op": "delete", "coll": coll, "name": name}
    if op == "set":
        return dev.update(coll, name, fields, False), \
            {"op": "set", "coll": coll, "name": name, "fields": c["prev"], "ours": fields}
    if op == "add-row":
        return dev.add_row(coll, name, sub, fields, False), \
            {"op": "delete-row", "coll": coll, "name": name, "sub": sub, "row": fields}
    if op == "set-row":
        return dev.update_row(coll, name, sub, c["id"], fields), \
            {"op": "set-row", "coll": coll, "name": name, "sub": sub, "id": c["id"], "fields": c["prev"], "ours": fields}
    return dev.delete_row(coll, name, sub, {"id": c["id"]}), \
        {"op": "add-row", "coll": coll, "name": name, "sub": sub, "fields": fields}


def _held(dev, c: dict) -> list[str]:
    """The fields the device does not hold as sent (an accepted write is no proof)."""
    op, coll, name, fields = c["op"], c["coll"], c["name"], c["fields"]
    if coll == STATIC:
        return [] if any(not fc.differences(fields, r) for r in dev.table(STATIC)) else ["dst"]
    if op in ("create", "set"):
        return sorted(fc.differences(fields, dev.read(coll, name)))
    rows = dev.rows(coll, name, c["sub"])
    if op == "delete-row":
        return ["the row is still there"] if any(fc._row_id(r) == c["id"] for r in rows) else []
    if op == "set-row":
        rows = [r for r in rows if fc._row_id(r) == c["id"]]
    return sorted(min((fc.differences(fields, r) for r in rows), key=len, default={"the row": 1}))


def _undo(dev, u: dict, force: bool) -> None:
    if u["op"] == "route":
        for r in dev.table(STATIC):
            if r.get("dst") == u["dst"] and r.get("gateway") == u["gateway"]:
                res = dev.delete(STATIC, str(r["id"]))
                break
        else:
            return
    elif u["op"] == "set-row":
        row = next((r for r in dev.rows(u["coll"], u["name"], u["sub"]) if fc._row_id(r) == u["id"]), {})
        if not force and fc.differences(u["ours"], row):
            raise GatewayError("a row of %s was changed since: put it back by hand" % u["name"])
        res = dev.update_row(u["coll"], u["name"], u["sub"], u["id"], u["fields"])
    elif u["op"] == "add-row":
        res = dev.add_row(u["coll"], u["name"], u["sub"], u["fields"], False)
    else:
        fc._undo(dev, u, force)
        return
    if not res["accepted"]:
        raise GatewayError(res["error"] or "refused")


def _roll(dev, undo: list, force: bool) -> list[dict]:
    from .jobs import Rollback
    rb = Rollback()
    for u in undo:
        rb.add(lambda u=u: _undo(dev, u, force), label="%s %s" % (_kind(u.get("coll") or STATIC), u.get("name") or u.get("dst")))
    return rb.run()


def _left(rolled: list) -> str:
    return "; ".join("%s: %s" % (r["label"], r["error"]) for r in rolled if not r["ok"])


def apply(dev, p: dict, step=lambda i, n, text: None) -> dict:
    """Write a plan, reading each change back. A failure undoes what this run wrote."""
    done, undo = [], []
    try:
        for i, c in enumerate(p["changes"]):
            step(i, len(p["changes"]), _label(c))
            res, back = _write(dev, c)
            if res["accepted"]:
                undo.append(back)
            bad = _held(dev, c)
            if not res["accepted"]:
                if not bad:                     # the answer was lost, not the write
                    undo.append(back)
                raise GatewayError("%s: %s" % (_label(c), res["error"] or "refused"))
            if bad:
                raise GatewayError("%s: the FortiWeb accepted it but does not hold %s" % (_label(c), ", ".join(bad)))
            done.append(_label(c))
    except Exception as exc:  # noqa: BLE001 - also a dead device and Stop: put back what was written
        from .jobs import JobCancelled
        left = _left(_roll(dev, undo, True))
        why = "Stopped" if isinstance(exc, JobCancelled) else str(exc) or type(exc).__name__
        return {"ok": False, "done": [], "undo": [], "error": why.rstrip(". ") + (
            ". Not everything could be put back, look at the FortiWeb: " + left if left
            else ". Everything this run wrote was put back." if undo else ". Nothing was written.")}
    return {"ok": True, "done": done, "undo": undo, "error": ""}


# -------------------------------------------------------------- the job --

def last(appliance_id: int) -> dict:
    from . import settings_store as store
    return store.get_json(APPLIED % appliance_id, {}) or {}


def start_job(flask_app, appliance, *, policy: str = "", token: str = "", shared_ok: bool = False,
              by: str = "", undo: bool = False) -> dict:
    """Apply (or undo the last apply) in the background."""
    from . import jobs
    aid, name = appliance.id, appliance.name
    job = jobs.create_job("gateway_apply", "API Gateway on %s: %s" % (name, "undo" if undo else "apply"), by=by,
                          cancelable=not undo, reversible=True, meta={"appliance_id": aid, "appliance": name})

    def _worker(app, job_id):
        with app.app_context():
            from ..extensions import db
            from ..models import Appliance
            from . import settings_store as store
            from .audit import log_action

            def step(i, n, text):
                jobs.checkpoint(job_id)
                jobs.set_progress(job_id, 5 + int(90 * i / max(1, n)), "%s (%d/%d)" % (text, i + 1, n))

            appl = db.session.get(Appliance, aid)
            target = policy
            try:
                dev = device(appl)
                if undo:
                    rec = last(aid)
                    target = rec.get("policy") or ""
                    rolled = _roll(dev, rec.get("undo") or [], False)
                    left = _left(rolled)
                    keep = [u for u, r in zip(reversed(rec.get("undo") or []), rolled) if not r["ok"]][::-1]
                    store.set_json(APPLIED % aid, {**rec, "undo": keep} if keep else {})
                    res = {"ok": not left, "done": [r["label"] for r in rolled if r["ok"]],
                           "error": "Not everything could be put back: " + left if left else ""}
                else:
                    p = plan(dev, gw.load(), policy, appl.host)
                    if p["blockers"] or p["token"] != token:
                        raise GatewayError(" ".join(p["blockers"])
                                           or "The FortiWeb or the settings changed since the check: check again.")
                    if p["shared"] and not shared_ok:
                        raise GatewayError("Other services use what would change: tick the box and apply again.")
                    res = apply(dev, p, step)
                    if res["ok"] and res["done"]:
                        store.set_json(APPLIED % aid, {"policy": p["policy"], "undo": res["undo"], "by": by,
                                                       "at": datetime.utcnow().isoformat(timespec="seconds")})
            except Exception as exc:  # noqa: BLE001 - an unreachable box is an answer here
                res = {"ok": False, "done": [], "error": str(exc) or type(exc).__name__}
            res.pop("undo", None)
            log_action("gateway.undo" if undo else "gateway.apply", target=target, appliance_id=aid,
                       detail=("by=%s ok=%s changes=%d %s" % (by, res["ok"], len(res["done"]), res["error"]))[:900])
            if res["ok"]:
                jobs.finish_success(job_id, result=res, message="%d changes, each read back" % len(res["done"]))
            else:
                jobs.update_job(job_id, result=res)
                jobs.finish_error(job_id, res["error"][:900])

    jobs.run_async(flask_app, job["id"], _worker, check={"ids": [aid]})
    return job
