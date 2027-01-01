"""Plugin Studio > Apps -- one name, several sites (GSLB), as steps.

* ``gslb_names``   -- the names and the choices of the form, from SATOM's cache;
* ``gslb_state``   -- one name as its FortiADCs have it now: the sites, which are healthy,
  the address DNS answers, whether the company's DNS leads to them (asks the devices);
* ``gslb_plan``    -- what saving or deleting a name would change (reads only);
* ``gslb_apply``   -- plans again, refuses a plan that moved, keeps a copy, writes on one or two
  FortiADCs, puts everything back when one write is refused, reads back, and asks for the name;
* ``gslb_records`` -- creates the records that delegate the name, in a DNS backend of SATOM.

What is written, and why in that order, is in :mod:`gslb`. The steps answer for the person who
runs the app, in the ADOM of the run: a name needs FortiADCs and mostly FortiWebs, so the app is
opened in the Global console; in a FortiADC ADOM the FortiWeb policies are not offered.
"""
from __future__ import annotations

import contextlib
import time

from . import gslb as G
from . import studio_flow as F

GROUP = "satom"
KIND_KEYS = ("gslb_names", "gslb_state", "gslb_plan", "gslb_apply", "gslb_records")
WRITE_KINDS = ("gslb_apply", "gslb_records")
DEVICE_KINDS = ("gslb_apply",)
DEFAULT_SAVE_AS = {k: "gslb" for k in KIND_KEYS}
#: What the pages that show or change the same ask.
PERMISSION = {"gslb_names": "network.view", "gslb_state": "network.view",
              "gslb_plan": "config_write", "gslb_apply": "config_write",
              "gslb_records": "user_manage"}
LOCK = "gslb"
LOCK_S = 600
#: How long the proof waits for the DNS server of the device to answer.
PROOF_S = 40
SAVE, DELETE = "save", "delete"


def kinds() -> list:
    P, K = F.Param, F.Kind
    request = lambda: P("request", "Request (JSON)", "json", True,  # noqa: E731
                        help="{name, domain, method: failover | weight | geo, ttl, path, status, "
                             "fallback, targets: [{site, source, address, public, port, check, "
                             "weight, country, out}], adcs: [{id, interface, public}]}. To delete: "
                             "{name, adcs: [{id}], dns_off}.")
    operation = lambda: P("operation", "Operation", default=SAVE, help="save or delete")  # noqa: E731
    return [
        K("gslb_names", "GSLB: names and choices", GROUP,
          "The names FortiADCs answer with the address of a healthy site, and what the form "
          "offers: FortiADCs with their interfaces, services, DNS backends. From SATOM's cache. "
          "Needs network.view.", [F._save_as("gslb")]),
        K("gslb_state", "GSLB: state of one name", GROUP,
          "Asks its FortiADCs: sites, which are healthy, the address DNS answers now, and whether "
          "the company's DNS leads to them. Saves {request, sites, devices, records, delegation}. "
          "Needs network.view.",
          [P("name", "Name", required=True, help="{{ form.name }}"), F._save_as("gslb")]),
        K("gslb_plan", "GSLB: plan", GROUP,
          "What saving or deleting a name would create, change, reuse and delete on its FortiADCs, "
          "with warnings and what makes it impossible. Reads only. Needs config_write.",
          [operation(), request(), F._save_as("gslb")]),
        K("gslb_apply", "GSLB: write the plan", GROUP,
          "Plans again and writes when the fingerprint is the one shown and the warnings were "
          "acknowledged; one refusal puts everything back; reads back and asks for the name. "
          "Needs config_write.",
          [operation(), request(),
           P("confirm", "Confirmed fingerprint", required=True, help="{{ plan.fingerprint }}"),
           P("acknowledge", "Warnings acknowledged", default="no", help="yes / no"),
           F._save_as("gslb")], writes=True),
        K("gslb_records", "GSLB: delegate the name", GROUP,
          "Creates the NS and A records that give the name to its FortiADCs, in a DNS backend of "
          "SATOM. Refuses when the name has another record there. Needs user_manage.",
          [P("name", "Name", required=True), P("backend", "DNS backend"),
           P("confirm", "Name typed again", required=True), F._save_as("gslb")], writes=True),
    ]


# --------------------------------------------------------------------------- #
#  the devices                                                                 #
# --------------------------------------------------------------------------- #
def _adcs() -> list:
    """The FortiADCs of the run's ADOM: an HA pair once, as its cluster."""
    from ..models import Appliance, visible_appliances
    return visible_appliances(Appliance.query.filter(
        Appliance.kind == "fortiadc", Appliance.is_cluster_member.is_(False))).order_by(
        Appliance.name).all()


def _adc(raw):
    a = next((a for a in _adcs() if str(a.id) == str(raw)), None)
    if a is None:
        raise F.FlowError("There is no FortiADC %s here. Open this app in the Global console."
                          % raw)
    return a


def _cache_ids(a) -> list[int]:
    return [m.id for m in a.members] if a.is_cluster else [a.id]


def _cached(adcs) -> dict:
    """``{appliance id: {table: {name: payload}}}`` of what the lists need."""
    from .url_check import _cached as rows
    owner = {cid: a.id for a in adcs for cid in _cache_ids(a)}
    out: dict = {a.id: {} for a in adcs}
    for o in rows(set(owner), ("system_interface", G.GENERAL, G.HOST, G.SERVER,
                               G.SERVER + "/server_member")):
        out[owner[o.appliance_id]].setdefault(o.logical_name, []).append(o.payload or {})
    return out


def _names(adcs, cache) -> dict:
    """``{name: {"devices": [appliance], "sites": n, "made": SATOM made it}}`` in the cache."""
    out: dict = {}
    for a in adcs:
        got = cache[a.id]
        known = [m for m in (G.read_mark(r.get("description"))
                             for r in got.get(G.SERVER + "/server_member", [])) if m]
        for h in got.get(G.HOST, []):
            label, dom = str(h.get("host-name") or ""), str(h.get("domain-name") or "").rstrip(".")
            mine = [m for m in known if m["name"] == h.get("mkey")]
            name = h.get("mkey") if mine else dom if label == "@" else "%s.%s" % (label, dom)
            e = out.setdefault(name, {"devices": [], "sites": 0, "made": False})
            if a not in e["devices"]:
                e["devices"].append(a)
            e["made"], e["sites"] = e["made"] or bool(mine), max(e["sites"], len(mine))
    return out


def _services() -> list[dict]:
    """Server policies and virtual servers with the address and port SATOM knows."""
    from . import url_check
    out = []
    for s in url_check.services():
        if not s["name"]:
            continue
        vip = next((v for v in s["vips"] if ":" not in v), "")
        check, port = ("https", s["https"]) if s["https"] else ("http", s["http"])
        out.append({"value": "%s: %s" % (s["device"], s["name"]), "address": vip, "check": check,
                    "public": s["public"] or vip, "port": port or "", "enabled": s["enabled"]})
    return sorted(out, key=lambda s: s["value"].lower())


def names(user) -> dict:
    from . import dns_providers
    adcs = _adcs()
    cache = _cached(adcs)
    rows = [{"name": n, "devices": [a.name for a in e["devices"]], "sites": e["sites"],
             "made": e["made"]} for n, e in sorted(_names(adcs, cache).items())]
    boxes = [{"id": a.id, "name": a.name, "ha": bool(a.is_cluster),
              "dns_on": any(g.get("gds_status") == "enable"
                            for g in cache[a.id].get(G.GENERAL, [])),
              "interfaces": [{"name": n, "address": ip} for n, ip in sorted(G.interfaces(
                  {"system_interface": {str(r.get("mkey")): r for r in
                                        cache[a.id].get("system_interface", [])}}).items())]}
             for a in adcs]
    writer = user.can("config_write")
    return {"names": rows, "adcs": boxes, "services": _services() if writer else [],
            "can_write": writer,
            "backends": [{"id": b.id, "name": b.name} for b in dns_providers.enabled_backends("dns")]
            if user.can("user_manage") else []}


# --------------------------------------------------------------------------- #
#  the state                                                                   #
# --------------------------------------------------------------------------- #
def _dns_address(st: dict, public: str) -> str:
    """Where SATOM asks the DNS server of the device: the address the zone names when the device
    has it itself, else (NAT) an interface it listens on."""
    ifaces = G.interfaces(st)
    if public in ifaces.values():
        return public
    listed = str(st[G.GENERAL].get("interface_list") or "").split()
    return next((ifaces[i] for i in listed if i in ifaces), next(iter(ifaces.values()), ""))


def _ask(name: str, server: str) -> list[str]:
    from . import dns_tool
    return dns_tool.answer_ips(dns_tool.dig_lookup(name, server))


def _sites(spec: dict, health: dict) -> list[dict]:
    return [{"site": t["site"], "source": t["source"], "public": t["public"],
             "state": G.OUT if t["out"] else
             health.get(G.object_name(spec["name"], t["site"]), G.UNKNOWN)}
            for t in spec["targets"]]


def _delegated(spec: dict) -> dict:
    """What the company's resolvers say: do they lead to one of the sites?"""
    from . import dns_tool
    servers = [s for s in dns_tool.dns_servers() if s.get("enabled", True)]
    if not servers:
        return {"checked": False, "ok": False, "rows": [],
                "text": "No DNS resolver is configured, so SATOM cannot check it."}
    good = {t["public"] for t in spec["targets"]} | {spec["fallback"]}
    want = {("gslb%d.%s" % (i, spec["domain"])) for i in (1, 2)}
    ns = spec["domain"] + " NS"
    got = dns_tool.lookup_many([spec["name"], ns], servers)
    rows = []
    for s in servers:
        ips = dns_tool.answer_ips(got.get((spec["name"], s["name"])))
        to = {str(v).rstrip(".").lower() for v in got.get((ns, s["name"])) or []}
        rows.append({"server": s["name"], "answer": ", ".join(ips) or "no address",
                     "ok": bool(ips) and set(ips) <= good and bool(to & want)})
    ok = all(r["ok"] for r in rows)
    return {"checked": True, "ok": ok, "rows": rows,
            "text": "The company's DNS leads to the FortiADC." if ok else
            "The company's DNS does not lead to the FortiADC yet."}


def state(name: str) -> dict:
    adcs = _adcs()
    found = _names(adcs, _cached(adcs)).get(name)
    if not found:
        raise F.FlowError("SATOM knows no FortiADC with the name %s. Read the FortiADC again "
                          "first." % name)
    first, devices, dns = None, [], {}
    for a in found["devices"]:
        row = {"id": a.id, "name": a.name, "error": "", "sites": [], "answer": [], "dns_on": False}
        devices.append(row)
        try:
            client = a.build_client()
            st = G.read(client)
            spec = G.spec_of(st, name)
            if spec is None:
                row["error"] = "This name was made by hand. SATOM shows it, but does not change it." \
                    if name in st[G.HOST] or not found["made"] else "The name is not there any more."
                continue
            row["sites"] = _sites(spec, G.tree(client, name))
        except Exception as exc:  # noqa: BLE001 -- one dead device does not hide the other
            row["error"] = "%s does not answer: %s" % (a.name, str(exc)[:200])
            continue
        zone = st[G.ZONE].get(G.zone_name(spec["domain"])) or {}
        public = str(zone.get("primary_server_ip") or "")
        ask = _dns_address(st, public)
        row.update(dns_on=st[G.GENERAL].get("gds_status") == "enable", public=public,
                   order=str(zone.get("primary_server_name") or ""),
                   interface=next((n for n, ip in G.interfaces(st).items() if ip == ask), ""))
        row["answer"] = _ask(name, ask) if row["dns_on"] else []
        dns.update({s["name"]: s["address"] for s in spec["dns"]})
        if first is None:
            first = spec
        elif [first[k] for k in ("targets", "method", "ttl", "fallback")] != \
                [spec[k] for k in ("targets", "method", "ttl", "fallback")]:
            row["error"] = "It is not the same as on %s. Open the name and save it again." % \
                devices[0]["name"]
    out = {"name": name, "devices": devices, "request": None, "records": [], "delegation": None}
    if first is None:
        return dict(out, message="SATOM cannot show this name. See the reason of each device.")
    good = sorted((d for d in devices if d["sites"]), key=lambda d: d["order"])
    first["adcs"] = [{"id": d["id"], "interface": d["interface"], "public": d["public"]}
                     for d in good]
    servers = [{"name": n, "address": ip} for n, ip in sorted(dns.items())]
    first["dns"] = servers
    answers = sorted({ip for d in good for ip in d["answer"]})
    where = {t["public"]: t["site"] for t in first["targets"]}
    return dict(out, request=first, records=G.delegation(first, servers),
                delegation=_delegated(first), message="DNS answers now: %s." % ", ".join(
                    "%s (%s)" % (ip, where.get(ip, "address when no site is healthy"))
                    for ip in answers) if answers else "DNS gives no address for this name now.")


# --------------------------------------------------------------------------- #
#  the plan                                                                    #
# --------------------------------------------------------------------------- #
def _request(node, ctx) -> tuple[str, dict]:
    raw = F._json(node, ctx, "request", "Request")
    op = _s(node, ctx, "operation", SAVE)
    if op == SAVE:
        return op, G.clean(raw)
    if op != DELETE or not isinstance(raw, dict):
        raise F.FlowError("operation: save or delete")
    adcs = [{"id": int(a.get("id") or 0)} for a in raw.get("adcs") or []]
    name = str(raw.get("name") or "").strip()
    if not name or not adcs:
        raise F.FlowError("Which name, and on which FortiADC?")
    return op, {"name": name, "adcs": adcs, "dns_off": bool(raw.get("dns_off"))}


def _plans(op: str, spec: dict) -> list[tuple]:
    """``[(appliance, client, state, plan)]``, every device read now."""
    out = []
    for i, adc in enumerate(spec["adcs"]):
        a = _adc(adc["id"])
        if a.maintenance:
            raise F.FlowError("%s is in maintenance." % a.name)
        try:
            client = a.build_client()
            st = G.read(client)
        except Exception as exc:  # noqa: BLE001
            raise F.FlowError("%s does not answer: %s" % (a.name, str(exc)[:300])) from None
        plan = G.plan_save(st, spec, i) if op == SAVE else \
            G.plan_delete(st, spec["name"], spec["dns_off"])
        if op == SAVE and spec["method"] == G.GEO:
            _countries(client, spec, plan)
        out.append((a, client, st, plan))
    if op == SAVE and len(out) == 1 and not out[0][0].is_cluster and out[0][3].changes:
        out[0][3].warnings.append(
            "Only one FortiADC answers for this name. If it stops, nobody finds %s, even when all "
            "sites work. Add a second FortiADC if you can." % spec["name"])
    return out


def _countries(client, spec: dict, plan) -> None:
    rows, err = client.list_with_error("system_geoip_override", vdom="root")
    if err:                        # the device takes a wrong code without a word
        plan.blockers.append("The list of countries could not be read: %s" % err)
        return
    known = {str(r.get("mkey") or "") for r in rows}
    for t in spec["targets"]:
        if t["country"] not in known:
            plan.blockers.append("%s: the FortiADC does not know the country %s."
                                 % (t["site"], t["country"]))


def _probe(spec: dict) -> tuple[list, list]:
    """``(what is wrong, what SATOM could not see)`` when it asks each site for the name."""
    from . import txn_trace, url_check
    known = {v for s in url_check.services() for v in s["vips"] + [s["public"]]}
    known |= set(url_check.nat_map())
    out, unseen = [], []
    for t in spec["targets"]:
        if t["out"] or t["check"] == "tcp":
            continue
        why = url_check.refusal(t["address"], t["port"], known)
        if why:
            unseen.append("%s: SATOM did not ask %s itself (%s). The FortiADC does." % (
                t["site"], t["address"], why))
            continue
        got = _get(txn_trace, t["address"], t, spec)
        if got["status"] is None:
            out.append("%s: SATOM gets no answer from %s port %d (%s). If the FortiADC gets none "
                       "either, this site is never used." % (t["site"], t["address"], t["port"],
                                                            got["error"][:120] or "no answer"))
        elif got["status"] != spec["status"]:
            out.append("%s answers %d for %s%s, but you say %d is good. The FortiADC would never "
                       "use this site: change the page or the good answer." % (
                           t["site"], got["status"], spec["name"], spec["path"], spec["status"]))
    return out, unseen


def _get(txn_trace, ip: str, t: dict, spec: dict) -> dict:
    return txn_trace.send(ip, t["port"], host=spec["name"], sni=spec["name"], path=spec["path"],
                          scheme=t["check"], timeout=5)


def plan(op: str, spec: dict, probe: bool = True) -> dict:
    plans = _plans(op, spec)
    changes = sum(len(p.changes) for _a, _c, _s, p in plans)

    def lines(what):
        found = [(a.name, x) for a, _c, _s, p in plans for x in getattr(p, what)]
        return list(dict.fromkeys(x if len(plans) == 1 else "%s: %s" % (n, x) for n, x in found))
    blockers = lines("blockers")
    hints, unseen = _probe(spec) if op == SAVE and probe and not blockers else ([], [])
    return {"operation": op, "name": spec["name"], "changes": changes, "blockers": blockers,
            "warnings": lines("warnings"), "hints": hints, "notes": unseen + lines("notes"),
            "rows": [r for a, _c, _s, p in plans for r in G.rows_of(p, a.name)],
            "records": G.delegation(spec) if op == SAVE else [],
            "fingerprint": G.fingerprint([(a.id, p) for a, _c, _s, p in plans]),
            "message": "This is not possible yet." if blockers else
            "Nothing to do: it is already exactly like this." if not changes else
            "%d change(s). Nothing is written yet." % changes, "_plans": plans}


# --------------------------------------------------------------------------- #
#  the write                                                                   #
# --------------------------------------------------------------------------- #
@contextlib.contextmanager
def _alone(adcs, user):
    """One GSLB change at a time per FortiADC, whoever makes it."""
    from . import lock_service as L
    token, held = "gslb-%d" % time.time_ns(), []
    try:
        for a in adcs:
            ok, info = L.acquire(a.id, LOCK, user_id=user.id, owner_label=user.username,
                                 token=token, ttl=LOCK_S)
            if not ok:
                raise F.FlowError("%s changes a name on %s just now. Try again in a minute." % (
                    (info or {}).get("owner_label") or "Somebody", a.name))
            held.append(a)
        yield
    finally:
        for a in held:
            L.release(a.id, LOCK, user_id=user.id, token=token)


def _copy(a, client, plan_, op: str, name: str, by: str) -> str:
    """The kept copy of what is there and will change or go; '' when nothing is."""
    from . import adc_config, spo_tree
    rows = G.copied_rows(plan_)
    if not rows:
        return ""
    return spo_tree.keep_copy(a, name, rows, by=by, snap=adc_config.fetch(client),
                              verb="deleted" if op == DELETE else "changed")["filename"]


def apply(op: str, spec: dict, confirm: str, acknowledged: bool, user, tell) -> dict:
    from . import jobs
    from .audit import log_action
    with _alone([_adc(a["id"]) for a in spec["adcs"]], user):
        tell("Reading the FortiADC")
        got = plan(op, spec, probe=False)
        plans = got.pop("_plans")
        if got["blockers"]:
            raise F.FlowError(" ".join(got["blockers"]))
        if confirm != got["fingerprint"]:
            raise F.FlowError("The FortiADC changed since you saw the plan. Nothing was written. "
                              "Look at the new plan.")
        if got["warnings"] and got["changes"] and not acknowledged:
            raise F.FlowError("Tick the warnings first. Nothing was written.")
        copies, undo, now = [], jobs.Rollback(), ""
        who = "%s on %s" % (spec["name"], ", ".join(a.name for a, _c, _s, _p in plans))
        try:
            for a, client, st, p in plans:
                if not p.changes:
                    continue
                now = a.name + ": "
                kept = _copy(getattr(client, "appliance", None) or a, client, p, op, spec["name"],
                             user.username)
                copies += [kept] if kept else []
                G.write(client, p, undo, st, tell=lambda t, n=a.name: tell("%s: %s" % (n, t)))
            now = ""
            tell("Reading it back")
            left = [(a.name, c) for a, _c, _s, p in _plans(op, spec) for c in p.changes]
            if left:
                raise G.GslbError("%s accepted the changes but does not have this: %s %s." % (
                    left[0][0], G.WORDS[left[0][1]["table"]].lower(),
                    left[0][1]["pkey"] or left[0][1]["name"]))
        except Exception as exc:  # noqa: BLE001 -- everything goes back, then the reason
            tell("Putting everything back")
            bad = [r for r in undo.run() if not r["ok"]]
            log_action("gslb.%s" % op, target=who, extra={
                "ok": False, "error": str(exc)[:300], "not_put_back": [r["label"] for r in bad]})
            raise F.FlowError("%s%s. %s" % (now, str(exc)[:400].rstrip(". "), "Everything was put back as it was."
                              if not bad else "SATOM could NOT put back: %s. Look at the FortiADC."
                              % "; ".join("%s (%s)" % (r["label"], r["error"]) for r in bad))
                              ) from None
        if got["changes"]:
            log_action("gslb.%s" % op, target=who, extra={
                "ok": True, "changes": got["changes"], "copies": copies,
                "dns_server": [dict(p_["data"], before={k: p_["before"].get(k) for k in p_["data"]})
                               for _a, _c, _s, p in plans for p_ in p.changes
                               if p_["table"] == G.GENERAL]})
            _refresh(plans, user)
    got.update(copies=copies, message=("Saved." if op == SAVE else "Deleted.") if got["changes"]
               else got["message"])
    if op == SAVE:
        got["proof"] = prove(plans, spec, fresh=bool(got["changes"]), tell=tell)
        got["delegation"] = _delegated(spec)
    return got


def _refresh(plans, user) -> None:
    """The cache of the devices just written: the list of names is drawn from it."""
    import logging
    from . import device_sync
    for a, client, _st, p in plans:
        if p.changes:
            try:
                device_sync.sync_device(getattr(client, "appliance", None) or a, trigger="gslb",
                                        user_label=user.username)
            except Exception:  # noqa: BLE001 -- the change is made; the next sync shows it
                logging.getLogger(__name__).exception("cache of %s after a GSLB change", a.name)


def prove(plans, spec: dict, fresh: bool, tell, sleep=time.sleep, clock=time.monotonic) -> list[dict]:
    """Per FortiADC: the health of the sites, the address its DNS answers, and what that address
    says to the name."""
    from . import txn_trace, url_check
    if fresh:
        tell("Waiting %d seconds for the health checks" % G.SETTLE_S)
        sleep(G.SETTLE_S)
    known = {v for s in url_check.services() for v in s["vips"] + [s["public"]]}
    out = []
    for (a, client, _st, _p), adc in zip(plans, spec["adcs"]):
        tell("Asking %s for %s" % (a.name, spec["name"]))
        row = {"device": a.name, "answer": "", "site": "", "page": "", "ok": False, "sites": []}
        out.append(row)
        try:
            st = G.read(client)
            row["sites"] = _sites(spec, G.tree(client, spec["name"]))
        except Exception as exc:  # noqa: BLE001
            row["page"] = "The FortiADC does not answer: %s" % str(exc)[:200]
            continue
        server, end = _dns_address(st, adc["public"]), clock() + PROOF_S
        ips = _ask(spec["name"], server)
        while not ips and clock() < end:
            sleep(3)
            ips = _ask(spec["name"], server)
        if not ips:
            row["page"] = "Its DNS server gives no address to SATOM (asked at %s)." % server
            continue
        row["answer"] = ", ".join(ips)
        t = next((t for t in spec["targets"] if t["public"] == ips[0]), None)
        up = {s["site"] for s in row["sites"] if s["state"] == G.UP}
        row["site"] = t["site"] if t else ""
        if t is None or t["site"] not in up:
            row["page"] = "No site is healthy for this FortiADC. It gives the address you chose " \
                          "for that case."
            continue
        row["ok"] = True
        if t["check"] == "tcp":
            row["page"] = "The port answers the FortiADC."
            continue
        why = url_check.refusal(ips[0], t["port"], known)
        if why:
            row["page"] = "Healthy for the FortiADC. SATOM did not open the page itself: %s." % why
            continue
        page = _get(txn_trace, ips[0], t, spec)
        row["page"] = "The page answers %d." % page["status"] if page["status"] else \
            "Healthy for the FortiADC, but SATOM cannot open the page from here."
    return out


# --------------------------------------------------------------------------- #
#  the company's DNS                                                           #
# --------------------------------------------------------------------------- #
def records(name: str, backend, confirm: str) -> dict:
    """Create the records that delegate *name*, the addresses first."""
    from . import studio_dns as DNS
    if confirm.strip().rstrip(".").lower() != name:
        raise F.FlowError("Type the name again to confirm. Nothing was created.")
    now = state(name)
    if not now["records"]:
        raise F.FlowError(now["message"])
    row = DNS.backend_row(backend)
    caps = DNS.capabilities(row)
    can = caps["capabilities"]
    if not can.get("can_write") or "NS" not in (can.get("record_types") or []):
        raise F.FlowError("%s cannot create NS records. Create them by hand." % row.name)
    domain = now["request"]["domain"]
    zone = max((str(z).strip(".").lower() for z in caps["backend"]["zones"]
                if domain.endswith("." + str(z).strip(".").lower())), key=len, default="")
    made, kept = [], []
    todo = []
    for r in now["records"]:
        have = [x for x in DNS.list_records(row, name=r["name"], zone=zone)["records"]
                if str(x["name"]).rstrip(".").lower() == r["name"]]
        if any(x["type"] == r["type"] and str(x["value"]).rstrip(".").lower() == r["value"]
               for x in have):
            kept.append(r)
            continue
        other = [x for x in have if (x["type"], str(x["value"]).rstrip(".").lower()) not in
                 {(w["type"], w["value"]) for w in now["records"] if w["name"] == r["name"]}]
        if other:
            raise F.FlowError(
                "%s already has the record %s %s in %s. Visitors use it now. Delete it in the app "
                "DNS records at the moment of the change, then come back. Nothing was created." % (
                    r["name"], other[0]["type"], other[0]["value"], row.name))
        todo.append(r)
    for r in todo:
        try:
            # NetBox reads a name without the last dot as one inside the zone
            value = r["value"] + ("." if r["type"] == "NS" and row.provider == "netbox" else "")
            DNS.change_record(row, "create", DNS.record_of(
                dict(r, value=value, ttl="300", zone=zone)))
        except F.FlowError as exc:
            raise F.FlowError("%s Created before that: %s." % (exc, ", ".join(
                "%s %s" % (m["type"], m["name"]) for m in made) or "nothing")) from None
        made.append(r)
    return {"created": made, "kept": kept, "delegation": _delegated(now["request"]),
            "message": "%d record(s) created in %s, %d already there. The other DNS servers may "
                       "need some minutes." % (len(made), row.name, len(kept))}


# --------------------------------------------------------------------------- #
#  the steps                                                                   #
# --------------------------------------------------------------------------- #
def _s(node, ctx, name, default="") -> str:
    v = F.render(F._p(node, name, default), ctx.scope())
    return default if v is None else str(v).strip()


def _need(ctx, kind: str) -> None:
    u, perm = ctx.user_obj, PERMISSION[kind]
    if not (u is not None and getattr(u, "can", None) and u.can(perm)):
        raise F.FlowError("this step needs the %s permission; the user running the app does not "
                          "hold it" % perm)


def rehearse(node: dict, ctx) -> tuple:
    kind = node.get("kind")
    if kind == "gslb_records":
        text = "would create the records that delegate %s" % _s(node, ctx, "name")
        return "ok", {"created": [], "kept": [], "message": text, "rehearsal": True}, text
    _state, value, text = run(dict(node, kind="gslb_plan"), ctx)
    return "ok", dict(value, rehearsal=True), "rehearsal: " + text


def run(node: dict, ctx) -> tuple:
    from . import studio_dns as DNS
    kind = node.get("kind")
    _need(ctx, kind)
    with DNS.as_operator(ctx):
        try:
            value = _run(node, ctx, kind)
        except G.GslbError as exc:
            raise F.FlowError(str(exc)) from None
    value.pop("_plans", None)
    return "ok", value, str(value.get("message") or "")


def _run(node, ctx, kind) -> dict:
    if kind == "gslb_names":
        return names(ctx.user_obj)
    if kind == "gslb_state":
        return state(_s(node, ctx, "name").rstrip(".").lower())
    if kind == "gslb_records":
        return records(_s(node, ctx, "name").rstrip(".").lower(), _s(node, ctx, "backend"),
                       _s(node, ctx, "confirm"))
    op, spec = _request(node, ctx)
    if kind == "gslb_plan":
        return plan(op, spec)
    if kind == "gslb_apply":
        return apply(op, spec, _s(node, ctx, "confirm"),
                     _s(node, ctx, "acknowledge", "no").lower() in ("yes", "true", "1"),
                     ctx.user_obj, lambda t: F.report(ctx, t))
    raise F.FlowError("unknown step kind %r" % kind)
